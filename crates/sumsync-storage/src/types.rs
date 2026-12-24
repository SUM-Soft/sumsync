//! Supporting request, response, stream, and callback types for [`crate::StorageEndpoint`].

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use sumsync_model::{
    CompiledFilterRules, ContentHash, DeltaBatch, DirectoryPruneDecision, EndpointSnapshot,
    FileEntry, RelPath,
};
use tokio::io::AsyncRead;

use crate::error::StorageError;

/// Options for [`crate::StorageEndpoint::scan_with_options`].
#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// When set, full scans do not descend into directories these rules exclude wholesale
    /// (`docs/specs/storage.md` §4.3). `None` scans every directory.
    pub prune_rules: Option<Arc<CompiledFilterRules>>,
    /// When set, scanners add the number of directory entries they discover as the scan
    /// proceeds, for live progress only (`docs/specs/storage.md` §4.3). The count is raw and
    /// indicative: it never affects the scan result.
    pub discovered: Option<Arc<AtomicUsize>>,
}

impl ScanOptions {
    /// Adds `count` newly listed entries to the [`Self::discovered`] counter, if any.
    pub fn record_discovered(&self, count: usize) {
        if let Some(counter) = &self.discovered {
            counter.fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Options that prune directories excluded by `rules`.
    #[must_use]
    pub fn pruned_by(rules: Arc<CompiledFilterRules>) -> Self {
        Self {
            prune_rules: Some(rules),
            discovered: None,
        }
    }
}

/// Applies the scan-pruning contract to a directory whose entry was just emitted into
/// `snapshot`: returns `true` when the scanner must descend into `dir`, and records
/// user-excluded directories in `pruned_excluded_dirs` otherwise.
pub(crate) fn should_descend(
    prune_rules: Option<&CompiledFilterRules>,
    dir: &RelPath,
    snapshot: &mut EndpointSnapshot,
) -> bool {
    match prune_rules.map(|rules| rules.classify_directory_prune(dir)) {
        None | Some(DirectoryPruneDecision::Traverse) => true,
        Some(DirectoryPruneDecision::PruneSystemExcluded) => false,
        Some(DirectoryPruneDecision::PruneUserExcluded) => {
            snapshot.pruned_excluded_dirs.insert(dir.clone());
            false
        }
    }
}

/// Boxed, pinned `Send` future alias used by async storage callbacks.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Type-erased async byte stream returned by [`crate::StorageEndpoint::read_stream`]
/// and consumed by [`crate::StorageEndpoint::write_stream`].
pub type BoxAsyncRead = Pin<Box<dyn AsyncRead + Send>>;

/// Result returned by [`crate::StorageEndpoint::scan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanResult {
    /// Complete immutable snapshot of the endpoint (local filesystems, SMB, SFTP, S3, WebDAV).
    Full {
        snapshot: EndpointSnapshot,
        new_cursor: Option<String>,
    },
    /// Pathless, deduplicated delta feed merged into `remote_item_index` by `sumsync-runner`.
    Delta(DeltaBatch),
}

/// In-memory resumable upload context.
///
/// Intentionally never derives `Serialize`, `Deserialize`, or plain `Debug` so upload
/// session URLs cannot accidentally leak into logs or plaintext configuration files.
#[derive(Clone)]
pub struct ResumeContext {
    pub upload_session_url: SecretString,
    pub bytes_transferred: u64,
    pub session_expires_ms: i64,
}

impl fmt::Debug for ResumeContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResumeContext")
            .field("upload_session_url", &"<redacted>")
            .field("bytes_transferred", &self.bytes_transferred)
            .field("session_expires_ms", &self.session_expires_ms)
            .finish()
    }
}

/// Metadata and verification receipt returned after a committed [`crate::StorageEndpoint::write_stream`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteReceipt {
    pub entry: FileEntry,
    pub bytes_written: u64,
    pub verified_hash: Option<ContentHash>,
}

type CheckpointFn =
    Box<dyn FnMut(ResumeContext) -> BoxFuture<'static, Result<(), StorageError>> + Send>;

/// Async callback invoked by resumable uploads after each accepted chunk to persist updated
/// `bytes_transferred` and refreshed `session_expires_ms` checkpoints.
pub struct CheckpointCallback(CheckpointFn);

impl CheckpointCallback {
    /// Wraps an async checkpoint closure.
    pub fn new<F, Fut>(mut f: F) -> Self
    where
        F: FnMut(ResumeContext) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), StorageError>> + Send + 'static,
    {
        Self(Box::new(move |ctx| Box::pin(f(ctx))))
    }

    /// Returns a no-op checkpoint callback that always succeeds.
    pub fn noop() -> Self {
        Self::new(|_| async { Ok(()) })
    }

    /// Invokes the checkpoint callback with the latest [`ResumeContext`].
    pub async fn call(&mut self, ctx: ResumeContext) -> Result<(), StorageError> {
        (self.0)(ctx).await
    }
}

impl Default for CheckpointCallback {
    fn default() -> Self {
        Self::noop()
    }
}

impl fmt::Debug for CheckpointCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CheckpointCallback(<fn>)")
    }
}

type PreCommitFn =
    Box<dyn FnOnce() -> BoxFuture<'static, Result<Option<ContentHash>, StorageError>> + Send>;

/// Async hook invoked after streaming source EOF and strictly BEFORE target atomic rename
/// (or transmitting a cloud upload session's final chunk).
///
/// Typically runs the `source.stat()` stability guard to catch mid-read source mutations
/// (**I12**) and returns the computed source [`ContentHash`] so `VerifyReadBack` can verify
/// `.sumsync.tmp.<job8>.<op_id>` prior to atomic commit.
pub struct PreCommitHook(PreCommitFn);

impl PreCommitHook {
    /// Wraps an async pre-commit closure.
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Option<ContentHash>, StorageError>> + Send + 'static,
    {
        Self(Box::new(move || Box::pin(f())))
    }

    /// Returns a no-op pre-commit hook yielding `Ok(None)`.
    pub fn noop() -> Self {
        Self::new(|| async { Ok(None) })
    }

    /// Returns a pre-commit hook yielding the given expected source [`ContentHash`].
    pub fn with_hash(hash: ContentHash) -> Self {
        Self::new(move || async move { Ok(Some(hash)) })
    }

    /// Executes the pre-commit hook.
    pub async fn run(self) -> Result<Option<ContentHash>, StorageError> {
        (self.0)().await
    }
}

impl Default for PreCommitHook {
    fn default() -> Self {
        Self::noop()
    }
}

impl fmt::Debug for PreCommitHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreCommitHook(<fn>)")
    }
}

tokio::task_local! {
    static IN_CLEANUP_SCOPE: bool;
}

/// Runs `fut` inside a task-local cleanup/rollback scope where cooperative cancellation tokens
/// MUST NOT short-circuit best-effort victim restores, swap rollbacks, unverified target cleanup,
/// or temp-file deletion (Invariant **I3**).
pub async fn with_uncancellable_cleanup<F, T>(fut: F) -> T
where
    F: Future<Output = T>,
{
    IN_CLEANUP_SCOPE.scope(true, fut).await
}

/// Returns `true` when the current task is executing inside [`with_uncancellable_cleanup`].
#[must_use]
pub fn is_in_cleanup_scope() -> bool {
    IN_CLEANUP_SCOPE.try_with(|&v| v).unwrap_or(false)
}
