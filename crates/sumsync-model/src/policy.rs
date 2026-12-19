//! Job configuration, sync policies, and pure in-memory filter compilation.

use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};

use crate::error::{ConfigError, FilterError};
use crate::path::RelPath;
use crate::types::EntryKind;

/// Default versioned trash folder name excluded by system rules.
pub const DEFAULT_VERSIONS_FOLDER: &str = ".sumsync-versions";

/// Temporary file prefixes reserved exclusively for SumSync atomic operations
/// (matches both plain and job-scoped `.sumsync.tmp.<job8>.<op_id>` variants).
pub const SYSTEM_TEMP_PREFIXES: &[&str] = &[".sumsync.tmp.", ".sumsync.case.", ".sumsync.swap."];

/// Synchronization direction and deletion semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    /// Propagate changes & deletes both ways using the SQLite baseline.
    #[default]
    TwoWay,
    /// Left -> Right exact mirror (requires explicit creation confirmation).
    Mirror,
    /// Left -> Right additive only (creates & newer updates; never deletes on Right).
    Update,
}

/// File equality comparison strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareMethod {
    /// Fast opt-in metadata heuristic (in-place edits preserving both size and `mtime_ms` may go undetected).
    TimeAndSize,
    /// Balanced default: prefer common content hash; never silently fall back on mismatched hash algorithms.
    #[default]
    HashIfAvailable,
    /// Strict: always require matching-algorithm content hash (never falls back to `TimeAndSize`).
    ContentHashAlways,
}

/// Strategy for resolving concurrent conflicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    /// Default: do not mutate conflicted entries until the user chooses.
    #[default]
    MarkForReview,
    /// Rename loser to `stem (conflict YYYY-MM-DD HH-MM-SS <side>).ext` and keep both.
    KeepBothRename,
    PreferLeft,
    PreferRight,
    /// Higher `mtime_ms` wins; ties within tolerance and `ModifyDelete` fall back to `MarkForReview`.
    PreferNewerMtime,
}

/// Policy controlling how symbolic links are treated during planning and execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymlinkPolicy {
    /// Default: ignore symlinks safely and record `SymlinkSkippedByPolicy`.
    #[default]
    Skip,
    /// Endpoint dereferences symlinks during scan (root-contained, cycle-guarded) into `File`/`Directory`.
    Follow,
    /// Preserve symlinks via `create_symlink` when both endpoints support them; emit `UnsupportedSymlink` otherwise.
    PreserveIfSupported,
}

/// Post-copy content verification strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyPolicy {
    /// Default: streaming BLAKE3 (local/integrity) or QuickXor (OneDrive provider check) + byte count check.
    #[default]
    StreamHash,
    /// Paranoid mode: re-read target temp file BEFORE atomic rename (BLAKE3) or re-verify target hash.
    VerifyReadBack,
    /// Explicit opt-in only: verify transferred byte count without content hash.
    SizeOnly,
}

/// Backup versioning policy applied before overwrites and deletes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersioningPolicy {
    PermanentDelete,
    MoveToTrashFolder {
        folder_name: String,
        retention_days: u32,
    },
    /// Local endpoints only; automatically falls back to `MoveToTrashFolder` on remotes.
    OsRecycleBin,
}

impl Default for VersioningPolicy {
    fn default() -> Self {
        Self::MoveToTrashFolder {
            folder_name: DEFAULT_VERSIONS_FOLDER.to_owned(),
            retention_days: 30,
        }
    }
}

impl VersioningPolicy {
    /// Returns the configured trash folder name when `MoveToTrashFolder` is selected.
    pub fn trash_folder_name(&self) -> Option<&str> {
        match self {
            Self::MoveToTrashFolder { folder_name, .. } => Some(folder_name.as_str()),
            Self::PermanentDelete | Self::OsRecycleBin => None,
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Self::MoveToTrashFolder {
            folder_name,
            retention_days,
        } = self
        {
            if folder_name.is_empty()
                || folder_name == "."
                || folder_name == ".."
                || folder_name.contains('/')
                || folder_name.contains('\\')
                || folder_name.contains('\0')
            {
                return Err(ConfigError::InvalidTrashFolderName(folder_name.clone()));
            }
            if *retention_days == 0 {
                return Err(ConfigError::InvalidRetentionDays);
            }
        }
        Ok(())
    }
}

/// Circuit breakers and guardrails protecting against accidental mass deletion or unsafe overwrites.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SafetyPolicy {
    /// Maximum number of deletes allowed in a single run without explicit override.
    pub max_delete_count: Option<usize>,
    /// Maximum percentage of baseline entries deleted when baseline has >= 20 entries (`0.0..=100.0`).
    pub max_delete_percent: Option<f32>,
    /// Block execution if baseline is non-empty and an endpoint reports 0 entries.
    pub block_if_root_empty: bool,
    /// Unattended/daemon runs block deletes unless explicitly opted in.
    pub allow_unattended_deletes: bool,
    /// Block overwriting existing files on non-atomic endpoints unless versioning is active or opted in.
    pub allow_non_atomic_overwrite: bool,
}

impl Default for SafetyPolicy {
    fn default() -> Self {
        Self {
            max_delete_count: Some(500),
            max_delete_percent: Some(25.0),
            block_if_root_empty: true,
            allow_unattended_deletes: false,
            allow_non_atomic_overwrite: false,
        }
    }
}

impl SafetyPolicy {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(pct) = self.max_delete_percent {
            if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
                return Err(ConfigError::InvalidDeletePercent(pct));
            }
        }
        Ok(())
    }
}

/// Declarative include/exclude glob and size filter configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRules {
    pub include_globs: Vec<String>,
    pub exclude_globs: Vec<String>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
}

impl FilterRules {
    /// Compiles glob patterns and validates size bounds into a reusable [`CompiledFilterRules`].
    ///
    /// Each `exclude_globs` entry ending in `/**` additionally contributes its stripped form
    /// (e.g. `**/node_modules/**` -> `**/node_modules`) to a directory-only exclusion set, so
    /// bare directory paths are excluded too and never leave empty excluded directories on the
    /// target (issue #88). The original patterns are never mutated.
    pub fn compile(
        &self,
        extra_trash_folder: Option<&str>,
    ) -> Result<CompiledFilterRules, FilterError> {
        if let (Some(min), Some(max)) = (self.min_size, self.max_size) {
            if min > max {
                return Err(FilterError::InvalidSizeRange {
                    min_size: min,
                    max_size: max,
                });
            }
        }

        let include_set = build_glob_set(&self.include_globs)?;
        let exclude_set = build_glob_set(&self.exclude_globs)?;

        // Directory-aware derived exclusions (issue #88): globset never matches a bare
        // directory path like `node_modules` against `**/node_modules/**` (the trailing
        // `/**` requires at least one descendant segment), so an empty excluded directory
        // would otherwise survive pre-filtering and get `CreateDir` on the target. For
        // every exclude pattern ending in `/**`, also match the stripped pattern, but
        // ONLY for `EntryKind::Directory` entries so file-level semantics of `**/dir/**`
        // are unchanged (a *file* named `node_modules` is never excluded by it).
        let dir_exclude_patterns: Vec<String> = self
            .exclude_globs
            .iter()
            .filter_map(|pattern| pattern.strip_suffix("/**"))
            .filter(|stripped| !stripped.is_empty())
            .map(str::to_owned)
            .collect();
        let dir_exclude_set = build_glob_set(&dir_exclude_patterns)?;

        let mut reserved_folders = vec![DEFAULT_VERSIONS_FOLDER.to_owned()];
        if let Some(custom) = extra_trash_folder {
            if custom != DEFAULT_VERSIONS_FOLDER {
                reserved_folders.push(custom.to_owned());
            }
        }

        Ok(CompiledFilterRules {
            include_set,
            has_includes: !self.include_globs.is_empty(),
            exclude_set,
            dir_exclude_set,
            min_size: self.min_size,
            max_size: self.max_size,
            reserved_folders,
        })
    }
}

fn build_glob_set(patterns: &[String]) -> Result<GlobSet, FilterError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = Glob::new(pattern).map_err(|source| FilterError::InvalidGlob {
            pattern: pattern.clone(),
            source,
        })?;
        builder.add(glob);
    }
    builder.build().map_err(|source| FilterError::InvalidGlob {
        pattern: patterns.join(", "),
        source,
    })
}

/// Outcome of evaluating system and user filter rules against a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterDecision {
    Included,
    ExcludedBySystemRule,
    ExcludedByUserFilter,
}

/// Scan-time traversal decision for a directory (`docs/specs/model.md` §3.3, issue #104).
///
/// Returned by [`CompiledFilterRules::classify_directory_prune`] so endpoint scanners can
/// skip descending into subtrees the planner would exclude wholesale anyway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryPruneDecision {
    /// The scanner MUST descend into this directory.
    Traverse,
    /// Hard system exclusion (version trash folder or reserved temp artifact): the scanner
    /// emits the bare directory entry and does not descend.
    PruneSystemExcluded,
    /// User `exclude_globs` exclusion (including the directory-only `/**`-derived set):
    /// the scanner MUST emit the bare directory entry, record the path in
    /// `EndpointSnapshot::pruned_excluded_dirs`, and not descend.
    PruneUserExcluded,
}

/// Pure, compiled filter evaluator used by `sumsync-engine` prior to 3-way classification.
#[derive(Debug, Clone)]
pub struct CompiledFilterRules {
    include_set: GlobSet,
    has_includes: bool,
    exclude_set: GlobSet,
    /// Derived from `exclude_globs` entries ending in `/**` (trailing `/**` stripped);
    /// consulted ONLY for `EntryKind::Directory` so `**/dir/**` also excludes the bare
    /// directory `dir` itself without changing file-level semantics (issue #88).
    dir_exclude_set: GlobSet,
    min_size: Option<u64>,
    max_size: Option<u64>,
    reserved_folders: Vec<String>,
}

impl CompiledFilterRules {
    /// Returns `true` if any path segment matches a non-overridable SumSync system exclusion
    /// (version trash folders or `.sumsync.tmp.*` / `.sumsync.case.*` / `.sumsync.swap.*`).
    pub fn is_system_excluded(&self, path: &RelPath) -> bool {
        path.segments().any(|seg| {
            self.reserved_folders.iter().any(|folder| seg == folder)
                || SYSTEM_TEMP_PREFIXES
                    .iter()
                    .any(|prefix| seg.starts_with(prefix))
        })
    }

    /// Evaluates path-based rules only (system exclusions and include/exclude globs),
    /// ignoring `min_size` / `max_size` so `sumsync-engine` can perform cross-side size boundary checks.
    ///
    /// For `EntryKind::Directory`, exclude patterns ending in `/**` are additionally matched
    /// with the trailing `/**` stripped (directory-only derived set), so `**/node_modules/**`
    /// excludes the bare `node_modules` directory itself and never leaves an empty excluded
    /// directory on the target (issue #88). File-level semantics are unchanged.
    pub fn evaluate_path(&self, path: &RelPath, kind: EntryKind) -> FilterDecision {
        if self.is_system_excluded(path) {
            return FilterDecision::ExcludedBySystemRule;
        }

        if self.exclude_set.is_match(path.as_str()) {
            return FilterDecision::ExcludedByUserFilter;
        }

        if kind == EntryKind::Directory && self.dir_exclude_set.is_match(path.as_str()) {
            return FilterDecision::ExcludedByUserFilter;
        }

        if kind != EntryKind::Directory
            && self.has_includes
            && !self.include_set.is_match(path.as_str())
        {
            return FilterDecision::ExcludedByUserFilter;
        }

        FilterDecision::Included
    }

    /// Returns `true` when `size` satisfies the configured `min_size` and `max_size` bounds.
    pub fn matches_size(&self, size: u64) -> bool {
        self.min_size.is_none_or(|min| size >= min) && self.max_size.is_none_or(|max| size <= max)
    }

    /// Evaluates system exclusions, user exclude/include globs, and file size filters for a single entry.
    ///
    /// Size bounds and `include_globs` apply to non-directory entries only; directories are kept
    /// unless explicitly matched by `exclude_globs` (including the directory-only derived set for
    /// `/**`-suffixed patterns, see [`Self::evaluate_path`]) or system rules so nested included
    /// files stay reachable. Size bounds apply strictly to `EntryKind::File` — `Directory` and
    /// `Symlink` entries are never size-filtered (`docs/specs/engine.md` §6.1.3).
    pub fn evaluate(&self, path: &RelPath, kind: EntryKind, size: Option<u64>) -> FilterDecision {
        let path_decision = self.evaluate_path(path, kind);
        if path_decision != FilterDecision::Included {
            return path_decision;
        }

        if kind == EntryKind::File {
            if let Some(sz) = size {
                if !self.matches_size(sz) {
                    return FilterDecision::ExcludedByUserFilter;
                }
            }
        }

        FilterDecision::Included
    }

    /// Canonical ancestor-aware per-side user-filter exclusion evaluator (issue #103).
    ///
    /// This single helper is shared by `sumsync-engine` Step 0 (`docs/specs/engine.md` §6.1)
    /// and `sumsync-runner` per-side scan counting (`docs/specs/runner.md` §8.6) so scan
    /// reporting never drifts from planning. It returns `true` when a planner-visible entry
    /// at `path` is excluded by the user's `FilterRules` — hard system exclusions
    /// ([`Self::is_system_excluded`]) are a separate, non-overridable gate: callers drop
    /// them before counting, and this helper rejects them outright (see below):
    ///
    /// 1. **Ancestor-directory exclusion:** any ancestor `anc` of `path` evaluates as
    ///    [`EntryKind::Directory`] to [`FilterDecision::ExcludedByUserFilter`], so bare
    ///    directory excludes (`**/vendor` without trailing `/**`) exclude descendants and
    ///    `/**`-suffixed excludes cover the whole subtree (issue #88).
    /// 2. **Self path/glob exclusion:** [`Self::evaluate_path`] on `(path, kind)` returns
    ///    [`FilterDecision::ExcludedByUserFilter`] (covers `exclude_globs`, directory-derived
    ///    `/**` excludes, and `include_globs` on non-directory entries; directories remain
    ///    included under include-only jobs so nested matching files stay reachable).
    /// 3. **Per-side file size bounds:** `kind == EntryKind::File` and the entry's `size`
    ///    fails [`Self::matches_size`]. Size bounds apply strictly to `File` — never to
    ///    `Directory` or `Symlink`. `SymlinkPolicy::Skip` is a symlink policy, NOT a user
    ///    `FilterRules` exclusion, so skipped symlinks are excluded here only when they
    ///    also fail path/glob rules.
    ///
    /// Pass `size: None` to evaluate path/glob rules only — `sumsync-engine` does so
    /// because cross-side size boundary protection (`docs/specs/engine.md` §6.1.3) is
    /// evaluated jointly across Left, Right, and Baseline instead of per side.
    ///
    /// Hard system exclusions are a separate non-overridable gate (#94): a system-excluded
    /// path is NEVER a user-filter exclusion — callers drop such paths via
    /// [`Self::is_system_excluded`] before counting — so this helper returns `false` for
    /// them immediately, even with an out-of-bounds `File` size or a user-excluded
    /// ancestor (e.g. `vendor/.sumsync.tmp.*`).
    pub fn is_user_excluded(&self, path: &RelPath, kind: EntryKind, size: Option<u64>) -> bool {
        if self.is_system_excluded(path) {
            return false;
        }

        if path.ancestors().iter().any(|anc| {
            self.evaluate_path(anc, EntryKind::Directory) == FilterDecision::ExcludedByUserFilter
        }) {
            return true;
        }

        if self.evaluate_path(path, kind) == FilterDecision::ExcludedByUserFilter {
            return true;
        }

        kind == EntryKind::File && size.is_some_and(|sz| !self.matches_size(sz))
    }

    /// Canonical scan-pruning predicate for a directory at `dir` (issue #104).
    ///
    /// Pruning is sound because `exclude_globs` (and the directory-only `/**`-derived set)
    /// are evaluated strictly before `include_globs` and `FilterRules` has no negation
    /// rules, so nothing can re-admit a descendant of an excluded directory:
    /// [`Self::is_user_excluded`] marks every such descendant excluded via ancestor
    /// matching. File-only excludes, include-only rules, and size bounds never exclude a
    /// directory and therefore never prune.
    pub fn classify_directory_prune(&self, dir: &RelPath) -> DirectoryPruneDecision {
        match self.evaluate_path(dir, EntryKind::Directory) {
            FilterDecision::Included => DirectoryPruneDecision::Traverse,
            FilterDecision::ExcludedBySystemRule => DirectoryPruneDecision::PruneSystemExcluded,
            FilterDecision::ExcludedByUserFilter => DirectoryPruneDecision::PruneUserExcluded,
        }
    }
}

/// Complete pure job policy bundle passed into `sumsync-engine`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct JobConfig {
    pub mode: SyncMode,
    pub compare_method: CompareMethod,
    pub conflict_policy: ConflictPolicy,
    pub symlink_policy: SymlinkPolicy,
    pub verify_policy: VerifyPolicy,
    pub versioning: VersioningPolicy,
    pub safety: SafetyPolicy,
    pub filters: FilterRules,
}

impl JobConfig {
    /// Validates all nested policy invariants and ensures filter globs compile cleanly.
    pub fn validate(&self) -> Result<CompiledFilterRules, ConfigError> {
        self.versioning.validate()?;
        self.safety.validate()?;
        let compiled = self.filters.compile(self.versioning.trash_folder_name())?;
        Ok(compiled)
    }
}
