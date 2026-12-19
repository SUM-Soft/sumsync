#![forbid(unsafe_code)]
//! Pure, zero-I/O domain model for **SumSync**.
//!
//! This crate strictly contains only data types, normalized paths, policy
//! definitions, filter evaluation, endpoint capability descriptors, and
//! planning/audit contracts. It MUST NOT depend on any async runtime, filesystem
//! I/O (`std::fs`), network stack, or database driver.

pub mod audit;
pub mod capabilities;
pub mod error;
pub mod path;
pub mod plan;
pub mod policy;
pub mod types;

pub use audit::{
    AuditOutcome, CompareOutcome, ConflictKind, DecisionReason, ExecutionEvent, IssueScope,
    IssueSeverity, JournalStatus, OverrideRequirement, PlanIssue, PlanIssueKind, SafetyViolation,
};
pub use capabilities::{CaseFoldingMode, EndpointCapabilities};
pub use error::{ConfigError, FilterError, HashError, PathError};
pub use path::RelPath;
pub use plan::{Action, Conflict, DiffPlan, PathDecision};
pub use policy::{
    CompareMethod, CompiledFilterRules, ConflictPolicy, DirectoryPruneDecision, FilterDecision,
    FilterRules, JobConfig, SafetyPolicy, SymlinkPolicy, SyncMode, VerifyPolicy, VersioningPolicy,
};
pub use types::{
    BaselineEntry, ContentHash, DeltaBatch, DeltaItem, EndpointSnapshot, EntryKind,
    ExpectedEntryState, FileEntry, HashAlgorithm, HashStrength, RemoteItemMetadata, RootInfo,
    ScanIssue, Side,
};
