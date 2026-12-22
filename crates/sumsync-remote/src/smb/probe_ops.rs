//! Raw, non-staging [`CaseProbeOps`] implementation for [`SmbEndpoint`]
//! (`docs/specs/remote.md` §8.3.1, Invariant **I6**).
//!
//! Enforces `validate_smb_segment`, exclusive no-follow creation (`FILE_CREATE` +
//! `FILE_OPEN_REPARSE_POINT`), bounded non-reparse reads, and non-link/non-directory identity
//! checks before removal.

use async_trait::async_trait;
use sumsync_model::RelPath;
use sumsync_storage::{CASE_PROBE_MAX_BYTES, CaseProbeOps, StorageError};

use super::SmbEndpoint;

#[async_trait]
impl CaseProbeOps for SmbEndpoint {
    async fn probe_write(&self, path: &RelPath, content: &[u8]) -> Result<(), StorageError> {
        let remote = self.remote_path(path)?;
        let data = content.to_vec();
        self.with_session(|session| async move { session.write_direct(&remote, &data).await })
            .await
    }

    async fn probe_read(&self, path: &RelPath) -> Result<Vec<u8>, StorageError> {
        let remote = self.remote_path(path)?;
        self.with_session(|session| async move {
            session.read_bounded(&remote, CASE_PROBE_MAX_BYTES).await
        })
        .await
    }

    async fn probe_exists(&self, path: &RelPath) -> Result<bool, StorageError> {
        let remote = self.remote_path(path)?;
        self.with_session(|session| async move {
            Ok(session
                .stat(&remote, Some(path))
                .await?
                .is_some_and(|meta| !meta.is_directory && !meta.is_link))
        })
        .await
    }

    async fn probe_remove(&self, path: &RelPath) -> Result<(), StorageError> {
        let remote = self.remote_path(path)?;
        self.with_session(|session| async move {
            // Non-symlink / regular-file identity check before removal.
            match session.stat(&remote, Some(path)).await? {
                None => return Ok(()),
                Some(meta) if meta.is_link || meta.is_directory => {
                    return Err(StorageError::PermissionDenied(format!(
                        "refusing to remove non-regular or symlink probe path '{path}'"
                    )));
                }
                Some(_) => {}
            }
            match session.delete_file(&remote, Some(path)).await {
                // Idempotent cleanup: removing an already-absent probe file succeeds.
                Ok(()) | Err(StorageError::PreconditionFailed { .. }) => Ok(()),
                Err(err @ (StorageError::RootUnavailable(_) | StorageError::Transient(_))) => {
                    Err(err)
                }
                Err(err) => {
                    // Re-stat to confirm absence (different backends may report missing files as Permanent).
                    if matches!(session.stat(&remote, Some(path)).await, Ok(None)) {
                        Ok(())
                    } else {
                        Err(err)
                    }
                }
            }
        })
        .await
    }
}
