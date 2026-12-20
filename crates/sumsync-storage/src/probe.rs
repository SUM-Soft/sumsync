//! Raw, non-staging probe operations for dynamic capability probing
//! (`docs/specs/remote.md` §8.3.1).
//!
//! The shared case-sensitivity probe driver lives in
//! `sumsync_remote::common::probe_case_sensitivity` and is generic over [`CaseProbeOps`].

use async_trait::async_trait;
use sumsync_model::RelPath;

use crate::error::StorageError;

/// Upper bound for [`CaseProbeOps::probe_read`]: probe markers are single bytes, so any
/// larger file at a reserved probe path indicates external interference or corruption —
/// implementations fail closed instead of buffering unbounded data.
pub const CASE_PROBE_MAX_BYTES: u64 = 64 * 1024;

/// Thin raw probe-operation contract for dynamic capability probing
/// (`docs/specs/remote.md` §8.3.1, Invariant **I6**).
///
/// Deliberately NOT [`crate::StorageEndpoint::write_stream`] /
/// [`crate::StorageEndpoint::cleanup_temp_files`]:
///
/// - **No temp staging:** [`Self::probe_write`] creates/overwrites the reserved probe file
///   DIRECTLY at `path`. A `write_stream` staging rename would self-collide whenever the
///   staging op-id equals the probe filename (the staged temp file is created AT the target
///   path and then detected as an "existing" entry by the no-clobber commit precondition).
/// - **No case-folding preconditions:** the probe IS the case-behavior detector. Applying
///   `ExpectedEntryState` / case-collision checks would force every endpoint that has not
///   been probed yet — which starts at `CaseFoldingMode::UnicodeFull` per §8.3.1 — to
///   reject its own probe writes as "case-colliding siblings", pinning it to
///   `UnicodeFull` even on case-sensitive roots.
/// - **O(1) cleanup:** [`Self::probe_remove`] deletes the single reserved file directly;
///   recursive `cleanup_temp_files` scans must never run per `probe_root()`.
///
/// Implementations: [`crate::LocalEndpoint`] (direct filesystem ops) and the
/// `sumsync-remote` protocol backends (SFTP/WebDAV/SMB/S3 raw object ops, Steps 8b–8e).
#[async_trait]
pub trait CaseProbeOps: Send + Sync {
    /// Creates or overwrites the reserved probe file at `path` with the exact `content`
    /// bytes, writing DIRECTLY at `path` (no temp staging, no case-folding preconditions).
    async fn probe_write(&self, path: &RelPath, content: &[u8]) -> Result<(), StorageError>;

    /// Reads the full content of the reserved probe file at `path`, bounded by
    /// [`CASE_PROBE_MAX_BYTES`] (fail closed above the budget).
    async fn probe_read(&self, path: &RelPath) -> Result<Vec<u8>, StorageError>;

    /// Returns `true` iff a regular file currently exists at `path` (`Ok(false)` when
    /// absent; other access errors propagate so the probe fails closed).
    async fn probe_exists(&self, path: &RelPath) -> Result<bool, StorageError>;

    /// Removes the reserved probe file at `path` in O(1) (idempotent: `Ok(())` when
    /// absent). Never triggers a recursive cleanup scan.
    async fn probe_remove(&self, path: &RelPath) -> Result<(), StorageError>;
}
