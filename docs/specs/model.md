# SumSync Spec — Core Domain Model (`sumsync-model`)

> **Parent Index:** [docs/SPEC.md](../SPEC.md) (SPEC.md v0.3.3, §3)  
> **Scope & Context:** Pure domain crate — zero I/O (see [`../SPEC.md` §2.2](../SPEC.md#22-strict-dependency-dag-enforced-by-code-review--ci))

---

## 3. Core Domain Model (`sumsync-model`)

### 3.1 Normalized Relative Paths (`RelPath`)
All internal paths inside `sumsync-engine` and `sumsync-state` MUST be represented as `RelPath`:
- Always `/` separated (even on Windows & SMB).
- Never empty, never starts with `/` or ends with `/`, never contains empty segments (`//`), `.`, `..`, or NUL (`\0`) bytes.
- Unicode normalized to **NFC** upon construction and deserialization.
- Endpoint-configured case folding via `CaseFoldingMode` (`None` on `ext4`; 1-to-1 `UnicodeSimple` `C+S` via compile-time shared `icu_casemap::CaseMapper` on known 1-to-1 endpoints NTFS/FAT32/OneDrive so distinct German names like `Straße.txt`/`STRASSE.txt` and `Maße.txt`/`Masse.txt` do NOT trigger false `CaseCollision` errors; conservative `UnicodeFull` `C+F` on `macos_apfs` and server-dependent remote endpoints like SMB NAS, SFTP, and WebDAV — with `probe_root` dynamically probing case sensitivity when writable and falling back conservatively to `UnicodeFull` if probing is unavailable), exposed through `EndpointCapabilities::case_fold(&self, path)` / `paths_case_collide(&self, a, b)` / `is_case_only_rename(&self, from, to)` (plus `RelPath::case_folded_full()`, `case_folded_simple()`, `case_folded_with()`), NFC-normalized and verified via exhaustive Unicode scalar + `proptest` monotonicity/idempotency tests plus the cross-FS one-sided soundness harness (`real_fs_collision ==> model_collision`, sharing an NFC-distinct candidate corpus in `tests/`) covering real Windows NTFS (`windows-latest`), dynamic Windows `FAT32`/`exFAT` VHDs (`windows-latest` CI, `#[ignore]`-gated with opt-in root env vars and `try`/`finally` cleanup, with `FAT32` probed via an OEM-unmappable `>8`-char LFN prefix to isolate LFN Unicode case folding from host-codepage 8.3 OEM best-fit short-name aliasing), auditable pure-Rust historical legacy-NTFS `$UpCase` tables (Windows XP / Vista / Windows 7 across all platforms, with exhaustive BMP equivalence-class and `proptest` checks), and real `macos-latest` case-insensitive APFS (`statfs` + runtime probe).
- Structural helpers: `parent()`, `ancestors()`, `file_name()`, `stem_and_extension()`, `depth()`, `is_descendant_of()`, `strip_prefix()`, `join()`, `join_path()`. *(Case-only rename detection lives strictly on `EndpointCapabilities::is_case_only_rename` so planners cannot misuse endpoint-agnostic full folding on NTFS/OneDrive.)*

### 3.2 Core Types

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashStrength {
    /// Cryptographically collision-resistant integrity hash (BLAKE3, SHA-256).
    CryptographicIntegrity,
    /// Non-cryptographic backend checksum used for fast cloud comparison (OneDrive QuickXorHash).
    ProviderChecksum,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashAlgorithm {
    Blake3,   // HashStrength::CryptographicIntegrity
    QuickXor, // HashStrength::ProviderChecksum (OneDrive Personal + Business + SharePoint)
    Sha256,   // HashStrength::CryptographicIntegrity
}

impl HashAlgorithm {
    pub const fn strength(self) -> HashStrength {
        match self {
            Self::Blake3 | Self::Sha256 => HashStrength::CryptographicIntegrity,
            Self::QuickXor => HashStrength::ProviderChecksum,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ContentHash {
    pub alg: HashAlgorithm,
    pub value: String, // lowercase hex (Blake3/Sha256) or standard base64 (QuickXor)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: RelPath,
    pub kind: EntryKind,
    pub size: u64,
    pub mtime_ms: i64,                  // Unix epoch milliseconds UTC
    pub file_id: Option<String>,        // Stable backend ID (OneDrive item_id, Linux dev:ino, Windows FileId)
    pub etag: Option<String>,           // Metadata+content revision tag (OneDrive eTag, S3/WebDAV ETag; for If-Match)
    pub ctag: Option<String>,           // Optional content-only tag (OneDrive cTag; may be absent on folders / Business delta)
    pub hash: Option<ContentHash>,      // Present if endpoint returns it cheaply or after content-compare
    pub symlink_target: Option<String>, // Populated only when kind == Symlink
    pub unix_mode: Option<u32>,         // Informational/diagnostic POSIX mode bits ONLY in v0.1-v0.5 (not part of diff equality)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub path: RelPath,
    pub kind: EntryKind,
    pub size: u64,
    pub left_file_id: Option<String>,
    pub right_file_id: Option<String>,
    pub left_mtime_ms: i64,
    pub right_mtime_ms: i64,
    pub left_etag: Option<String>,
    pub right_etag: Option<String>,
    pub left_ctag: Option<String>,
    pub right_ctag: Option<String>,
    pub hash: Option<ContentHash>,
    pub symlink_target: Option<String>, // Persisted when kind == Symlink so PreserveIfSupported is fully stateful
    pub synced_at_ms: i64,
}

/// Target precondition passed to conditional StorageEndpoint mutation methods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedEntryState {
    pub exists: bool,
    pub kind: Option<EntryKind>,
    pub size: Option<u64>,
    pub mtime_ms: Option<i64>,
    pub file_id: Option<String>,
    pub etag: Option<String>,
    pub ctag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_hash: Option<ContentHash>, // Optional content-hash guard for volatile-`file_id` / `ContentHashAlways` endpoints
}

/// Non-fatal scan observations propagated into the pure planner so no entry is silently dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanIssue {
    NormalizationCollision {
        normalized_path: RelPath,
        raw_names: Vec<String>,
    },
    /// When `is_directory == true`, acts as a subtree barrier blocking `path` AND all descendants.
    PermissionDenied {
        path: RelPath,
        is_directory: bool,
        message: String,
    },
    InvalidLocalPath {
        raw_path: String,
        reason: String,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointSnapshot {
    pub entries: BTreeMap<RelPath, FileEntry>,
    pub issues: Vec<ScanIssue>,
    /// User-excluded directories whose contents were intentionally not traversed during scan (issue #104).
    /// Every path here MUST also be present in `entries` as `EntryKind::Directory`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub pruned_excluded_dirs: BTreeSet<RelPath>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootInfo {
    pub fingerprint: String,
    pub root_id: Option<String>,
}
```

> **Opaque Pruned Subtrees (`EndpointSnapshot::pruned_excluded_dirs`, issue #104):** A scanner that skips traversal of a user-excluded directory (`DirectoryPruneDecision::PruneUserExcluded`, §3.3) MUST still emit the bare directory `FileEntry` in `entries` and record its path in `pruned_excluded_dirs`. The surviving directory entry is what keeps every planner safety pass sound (**I2/I6/I8/I10**, `docs/specs/engine.md` §6.1); the set tells the planner that the absence of descendants in `entries` means "not looked at", never "deleted". The field is additive and backwards compatible: it defaults to empty on deserialization and is omitted from serialized output when empty. Hard system-excluded directories (`PruneSystemExcluded`) are never recorded here because the planner ignores system-excluded paths wholesale.

### 3.3 Job Configuration & Policies

#### Comparison Method Guarantee Tiers
| Mode | Strategy | Guarantee Level |
|---|---|---|
| `HashIfAvailable` (**Default — Balanced**) | Uses matching-algorithm content hash whenever available; falls back to metadata only if endpoints cannot compute a common hash. | Strong; detects content changes on hash-capable endpoints (Local, OneDrive). |
| `ContentHashAlways` (**Strict**) | Requires matching-algorithm content hash on both sides; never falls back to mtime. | Strongest content-level detection (use `Blake3` for cryptographic integrity). |
| `TimeAndSize` (**Fast — Explicit Opt-In**) | Compares file size and `mtime_ms` within tolerance. | Fast heuristic; **explicit limitation:** in-place edits that preserve both size and `mtime_ms` may go undetected. |

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    #[default]
    TwoWay, // Propagate changes & deletes both ways using SQLite baseline
    Mirror, // Left -> Right exact mirror (requires explicit creation confirmation)
    Update, // Left -> Right additive only (creates & newer updates; never deletes on Right)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareMethod {
    TimeAndSize,        // Fast opt-in heuristic (size+mtime-preserving edits may go undetected)
    #[default]
    HashIfAvailable,    // Balanced default: prefer common content hash; never silently fall back on mismatched hash algs
    ContentHashAlways,  // Strict: always require matching-algorithm content hash (never falls back to TimeAndSize)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    #[default]
    MarkForReview,      // Default: do not mutate conflicted item until user chooses
    KeepBothRename,     // Rename loser to `stem (conflict YYYY-MM-DD HH-MM-SS <side>).ext`
    PreferLeft,
    PreferRight,
    PreferNewerMtime,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymlinkPolicy {
    #[default]
    Skip,                // Default: ignore symlinks safely and record audit reason
    Follow,              // Endpoint dereferences symlink during scan (root-contained, cycle-guarded) into File/Directory entry
    PreserveIfSupported, // Preserve symlink via `create_symlink` when both sides support it; emit UnsupportedSymlink otherwise
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyPolicy {
    #[default]
    StreamHash,     // Default: streaming BLAKE3 (local/integrity) or QuickXor (OneDrive provider check) + byte count verification
    VerifyReadBack, // Paranoid mode: re-read temp file on target BEFORE atomic rename (BLAKE3) or re-verify target hash
    SizeOnly,       // Explicit opt-in only
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersioningPolicy {
    PermanentDelete,
    MoveToTrashFolder {
        folder_name: String,    // Default: ".sumsync-versions"
        retention_days: u32,    // Default: 30
    },
    OsRecycleBin,               // Local endpoints only; falls back to MoveToTrashFolder on remotes
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SafetyPolicy {
    pub max_delete_count: Option<usize>,     // Default: Some(500)
    pub max_delete_percent: Option<f32>,     // Default: Some(25.0) unconditionally; enforced only when baseline_count >= 20 entries (engine evaluation guard, engine.md §6.6); validated finite and within 0.0..=100.0
    pub block_if_root_empty: bool,           // Default: true (catches unmounted NAS/USB)
    pub allow_unattended_deletes: bool,      // Default: false (must be explicitly enabled for unattended runs)
    pub allow_non_atomic_overwrite: bool,    // Default: false (blocks overwrite on non-atomic endpoints unless versioning active or opted in)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRules {
    pub include_globs: Vec<String>,
    pub exclude_globs: Vec<String>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
```

> **Validation Rule:** On config load/deserialization, `SafetyPolicy::max_delete_percent` MUST be validated to be finite (`!is_nan()`, `!is_infinite()`) and within `0.0..=100.0`, rejecting invalid configs early.

> **Filter Compilation Rule (directory-aware `/**` excludes):** `FilterRules::compile` derives a directory-only exclusion set from every `exclude_globs` entry ending in `/**` by stripping the trailing `/**` (e.g. `**/node_modules/**` additionally matches the bare directory `node_modules` itself; `**/vendor` patterns are untouched). The derived set is consulted **only** for `EntryKind::Directory` entries, so file-level semantics of `**/dir/**` patterns are unchanged — a *file* named `node_modules` is never excluded by `**/node_modules/**`, only directories and their descendants are. This guarantees `--exclude "**/node_modules/**"` never creates an empty `node_modules/` (or `.git/`) directory on the target endpoint and that subtree exclusion via ancestor matching in `sumsync-engine` fires for the directory itself (issue #88). The stored `FilterRules` config keeps the user's original patterns verbatim.

> **Canonical User-Exclusion Helper (issue #103):** `CompiledFilterRules::is_user_excluded(path, kind, size)` is the single ancestor-aware, per-side user-`FilterRules` exclusion evaluator, shared by `sumsync-engine` Step 0 (`docs/specs/engine.md` §6.1) and `sumsync-runner` per-side scan counting (`docs/specs/runner.md` §8.6) so scan reporting never drifts from planning. It returns `true` for a planner-visible entry (callers must drop hard system exclusions via `is_system_excluded` first — those are a separate non-overridable gate and are never counted in `entries_scanned`/`entries_excluded`, #94) when any of the following holds:
> 1. Any ancestor `anc` in `path.ancestors()` satisfies `evaluate_path(&anc, EntryKind::Directory) == FilterDecision::ExcludedByUserFilter` (bare-directory excludes like `**/vendor` exclude descendants; `/**`-derived excludes cover the subtree).
> 2. `evaluate_path(path, entry.kind) == FilterDecision::ExcludedByUserFilter` (covers `exclude_globs`, directory-derived `/**` excludes, and `include_globs` on non-directory entries; directories remain included under include-only jobs so nested matching files stay reachable).
> 3. `entry.kind == EntryKind::File && !matches_size(entry.size)` — size bounds apply strictly to `EntryKind::File`, never `Directory` or `Symlink`. Pass `size: None` to evaluate path/glob rules only (engine Step 0 evaluates cross-side size boundary protection jointly per `docs/specs/engine.md` §6.1.3 instead of per side).
>
> `SymlinkPolicy::Skip` is a symlink policy, **not** a user `FilterRules` exclusion, so skipped symlinks are user-excluded only when they also fail path/glob rules. Consistent with this rule, `CompiledFilterRules::evaluate` applies `min_size`/`max_size` strictly to `EntryKind::File` entries — `Symlink` entries are never size-filtered.

> **Canonical Directory-Pruning Predicate (issue #104):** `CompiledFilterRules::classify_directory_prune(dir) -> DirectoryPruneDecision` is the single predicate endpoint scanners consult before descending into a directory. It maps `evaluate_path(dir, EntryKind::Directory)` one-to-one:
>
> ```rust
> pub enum DirectoryPruneDecision {
>     Traverse,             // FilterDecision::Included: MUST descend
>     PruneSystemExcluded,  // ExcludedBySystemRule: emit bare directory entry, do not descend
>     PruneUserExcluded,    // ExcludedByUserFilter: emit bare directory entry, record it in
>                           // `EndpointSnapshot::pruned_excluded_dirs`, do not descend
> }
> ```
>
> **Soundness:** pruning never changes which paths the planner treats as in scope, because
> 1. `exclude_globs` and the directory-only `/**`-derived set are evaluated strictly **before** `include_globs`, and `FilterRules` has no negation (`!`) re-include rules, so `include_globs` can never re-admit a descendant of an excluded directory;
> 2. `is_user_excluded` (above) already excludes every descendant of such a directory via ancestor matching, including `baseline_entries` descendants that need no live scan data;
> 3. file-only excludes (`*.exe`), include-only rules, and `min_size`/`max_size` never yield `ExcludedByUserFilter` for `EntryKind::Directory` (a directory literally named `foo.exe` is excluded as a whole subtree by rule 2 either way);
> 4. scanner and planner evaluate the same `CompiledFilterRules`, so glob matching cannot diverge. A caller that nevertheless passes mismatched scan/plan filters is caught by the planner's fail-closed barrier (`docs/specs/engine.md` §6.1).

### 3.4 Formal Planning, Conflict, Issue, Safety & Audit Contracts

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareOutcome {
    Equal,
    Different,
    NeedsCommonHash { target_alg: HashAlgorithm },
    UnknownHashUnavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    BothCreatedDifferent,
    BothModified,
    ModifyDelete { modified_side: Side },
    TypeMismatch { left_kind: EntryKind, right_kind: EntryKind },
    DeleteModifySubtree { deleted_side: Side },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueSeverity {
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IssueScope {
    Path,
    Subtree,
    EntireRun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideRequirement {
    NotOverridable,
    InteractiveFlag { flag: String },
    ExplicitPolicyConfig { field: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanIssueKind {
    CaseCollision { target_side: Side, case_folded_key: String, paths: Vec<RelPath> },
    NormalizationCollision { side: Side, normalized_path: RelPath, raw_names: Vec<String> },
    InvalidRemoteName { target_side: Side, path: RelPath, reason: String },
    UnsupportedSymlink { target_side: Side, path: RelPath },
    UpdateTypeConflict { path: RelPath, left_kind: EntryKind, right_kind: EntryKind },
    HashUnavailable { path: RelPath, reason: String },
    SubtreeScanIncomplete { side: Side, barrier_path: RelPath, affected_path: RelPath, message: String },
    ScanPermissionDenied { side: Side, path: RelPath, message: String },
    InvalidLocalPath { side: Side, raw_path: String, reason: String },
    SizeFilterBoundaryConflict { path: RelPath, left_size: Option<u64>, right_size: Option<u64> },
    NonAtomicOverwriteBlocked { target_side: Side, path: RelPath },
}

/// Standardized pre-flight issue descriptor with explicit blocking and override semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanIssue {
    pub kind: PlanIssueKind,
    pub severity: IssueSeverity,
    pub scope: IssueScope,
    pub can_be_overridden: bool,
    pub override_requirement: OverrideRequirement,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyViolation {
    PossibleUnmountedRoot { empty_side: Side, baseline_count: usize },
    DeleteThresholdExceeded {
        planned_deletes: usize,
        baseline_count: usize,
        delete_percent: f32,
        max_count: Option<usize>,
        max_percent: Option<f32>,
    },
    UnattendedDeletesDisabled { planned_deletes: usize },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionReason {
    UnchangedBothSides,
    UnchangedFileIdRefreshed,
    CreatedOnSource,
    ModifiedOnSource,
    DeletedOnSource,
    DeletedOnBothSides,
    ConvergedIdentical,
    MirrorLeftToRight,
    MirrorDeleteExtraneousRight,
    UpdateAdditiveCopy,
    UpdateSkippedDestructive,
    PromotedToFileMove,
    PromotedToDirMove,
    PromotedToCaseOnlyRename,
    PreservedNonEmptyAncestor,
    ReplacedEntryKind,
    ExcludedBySystemRule,
    ExcludedByUserFilter,
    ExcludedBySizeBoundaryMismatch,
    SymlinkSkippedByPolicy,
    NeedsHashComparison,
    BlockedByUnreadableAncestor,
    ConflictDetected(ConflictKind),
    ConflictResolvedByPolicy(ConflictPolicy),
    BlockedByPlanIssue,
}

/// Atomic execution step inside a `DiffPlan`.
/// Compound operations (e.g. `Directory -> File` replacement) share a common `action_group_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    CreateDir {
        side: Side,
        path: RelPath,
        action_group_id: Option<String>,
    },
    CreateSymlink {
        side: Side,
        path: RelPath,
        target: String,
        expected_target: ExpectedEntryState,
        action_group_id: Option<String>,
    },
    Copy {
        from: Side,
        to: Side,
        path: RelPath,
        expected_target: ExpectedEntryState,
        action_group_id: Option<String>,
    },
    Move {
        side: Side,
        from: RelPath,
        to: RelPath,
        kind: EntryKind,
        case_only: bool,
        expected_source: ExpectedEntryState,
        expected_target: ExpectedEntryState,
        action_group_id: Option<String>,
    },
    Delete {
        side: Side,
        path: RelPath,
        kind: EntryKind,
        expected_target: ExpectedEntryState,
        pre_replace: bool,
        action_group_id: Option<String>,
    },
    /// Compound Directory -> File replacement: moves entire old subtree to `.sumsync-versions`
    /// (or removes deepest-first under PermanentDelete) before copying the replacement File.
    ReplaceSubtree {
        target_side: Side,
        path: RelPath,
        descendants_deepest_first: Vec<(RelPath, EntryKind)>,
        replacement_kind: EntryKind,
        action_group_id: String,
    },
    RecordBaselineOnly {
        path: RelPath,
    },
    RefreshFileIdOnly {
        path: RelPath,
    },
    ForgetBaseline {
        path: RelPath,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    pub path: RelPath,
    pub kind: ConflictKind,
    pub left: Option<FileEntry>,
    pub right: Option<FileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathDecision {
    pub path: RelPath,
    pub reason: DecisionReason,
    pub action_indices: Vec<usize>,
    pub conflict: Option<Conflict>,
    pub issue_indices: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffPlan {
    pub actions: Vec<Action>,
    pub hash_requests: Vec<(Side, RelPath, HashAlgorithm)>,
    pub conflicts: Vec<Conflict>,
    pub issues: Vec<PlanIssue>,
    pub safety_violations: Vec<SafetyViolation>,
    /// By default, `UnchangedBothSides` entries are summarized via `unchanged_count`
    /// and plain `ExcludedBySystemRule` entries (SumSync's own `.sumsync-versions` /
    /// reserved temp artifacts) are omitted entirely, rather than materializing 500k
    /// `PathDecision` rows, unless verbose diagnostics are requested.
    pub unchanged_count: usize,
    pub decisions: Vec<PathDecision>,
}
```
