//! Raw, non-staging [`CaseProbeOps`] implementation for [`SftpEndpoint`]
//! (`docs/specs/remote.md` §8.3.1). The shared case-sensitivity probe driver
//! ([`crate::common::probe_case_sensitivity`]) writes/reads/removes the two reserved probe files
//! DIRECTLY at the probe path — no `write_stream` temp staging (which would self-collide when the
//! staging op-id equals the probe filename) and no case-folding preconditions.
//!
//! Enforces ancestor symlink & root containment, `lstat` + `CREATE | EXCLUDE` exclusive creation,
//! bounded non-symlink reads, and non-symlink checks before removal.

use async_trait::async_trait;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, FileType, OpenFlags, StatusCode};
use sumsync_model::RelPath;
use sumsync_storage::{CASE_PROBE_MAX_BYTES, CaseProbeOps, StorageError};

use super::SftpEndpoint;
use super::ops::verify_ancestors_no_symlink_and_contained;

/// Read chunk size for bounded probe reads (probe markers are short nonce tokens; the budget guard
/// below fails closed above [`CASE_PROBE_MAX_BYTES`]).
const PROBE_READ_CHUNK: u32 = 4096;

#[async_trait]
impl CaseProbeOps for SftpEndpoint {
    async fn probe_write(&self, path: &RelPath, content: &[u8]) -> Result<(), StorageError> {
        let mut guard = self.acquire().await?;
        verify_ancestors_no_symlink_and_contained(&mut guard, self, path).await?;
        let remote = self.remote_path(path);

        // Pre-check via `lstat`: refuse symlinks/non-regular files (PermissionDenied) and existing
        // entries (PreconditionFailed) before attempting exclusive creation.
        match guard.call_raw(|s| Box::pin(s.lstat(remote.clone()))).await {
            Ok(attr_packet) if matches!(attr_packet.attrs.file_type(), FileType::Symlink) => {
                return Err(StorageError::PermissionDenied(format!(
                    "refusing to write through symlink probe path '{path}'"
                )));
            }
            Ok(attr_packet) if !matches!(attr_packet.attrs.file_type(), FileType::File) => {
                return Err(StorageError::PermissionDenied(format!(
                    "refusing to overwrite non-regular probe path '{path}'"
                )));
            }
            Ok(_) => {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!("probe file '{path}' already exists (exclusive create)"),
                });
            }
            Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => {}
            Err(err) => return Err(super::connect::map_sftp_error(&err)),
        }

        // Direct exclusive create at the probe path (`CREATE | EXCLUDE | WRITE`, NO `TRUNCATE`).
        let handle = match guard
            .call_raw(|s| {
                Box::pin({
                    s.open(
                        remote.clone(),
                        OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
                        FileAttributes::default(),
                    )
                })
            })
            .await
        {
            Ok(handle) => handle,
            Err(raw_err) => {
                if let SftpError::Status(ref status) = raw_err
                    && status.status_code == StatusCode::Failure
                    && !guard.is_broken()
                    && let Ok(attr_packet) =
                        guard.call_raw(|s| Box::pin(s.lstat(remote.clone()))).await
                {
                    if matches!(attr_packet.attrs.file_type(), FileType::Symlink) {
                        return Err(StorageError::PermissionDenied(format!(
                            "refusing to write through symlink probe path '{path}'"
                        )));
                    }
                    return Err(StorageError::PreconditionFailed {
                        path: path.clone(),
                        reason: format!("probe file '{path}' already exists (exclusive create)"),
                    });
                }
                return Err(super::connect::map_sftp_error(&raw_err));
            }
        };

        let file_handle = handle.handle;
        let write_result = guard
            .call(|s| Box::pin(s.write(file_handle.clone(), 0, content.to_vec())))
            .await;
        let close_result = if guard.is_broken() {
            Ok(())
        } else {
            guard
                .call(|s| Box::pin(s.close(file_handle)))
                .await
                .map(|_| ())
        };
        write_result?;
        close_result?;
        Ok(())
    }

    async fn probe_read(&self, path: &RelPath) -> Result<Vec<u8>, StorageError> {
        let mut guard = self.acquire().await?;
        verify_ancestors_no_symlink_and_contained(&mut guard, self, path).await?;
        let remote = self.remote_path(path);

        // Verify regular non-symlink entry and size budget before opening.
        let attr_packet = guard.call(|s| Box::pin(s.lstat(remote.clone()))).await?;
        if !matches!(attr_packet.attrs.file_type(), FileType::File) {
            return Err(StorageError::PermissionDenied(format!(
                "refusing to read non-regular or symlink probe path '{path}'"
            )));
        }
        if attr_packet.attrs.size.unwrap_or(0) > CASE_PROBE_MAX_BYTES {
            return Err(StorageError::Permanent(format!(
                "probe file '{path}' exceeds the {CASE_PROBE_MAX_BYTES}-byte probe budget"
            )));
        }

        let handle = guard
            .call(|s| Box::pin(s.open(remote, OpenFlags::READ, FileAttributes::default())))
            .await?;
        let file_handle = handle.handle;

        let mut data: Vec<u8> = Vec::new();
        let mut offset: u64 = 0;
        loop {
            let budget_left = CASE_PROBE_MAX_BYTES.saturating_sub(data.len() as u64);
            let chunk_len =
                PROBE_READ_CHUNK.min(u32::try_from(budget_left).unwrap_or(u32::MAX).max(1));
            match guard
                .call_raw(|s| Box::pin(s.read(file_handle.clone(), offset, chunk_len)))
                .await
            {
                Ok(packet) => {
                    if packet.data.is_empty() {
                        break;
                    }
                    data.extend_from_slice(&packet.data);
                    offset = offset.saturating_add(packet.data.len() as u64);
                    if data.len() as u64 > CASE_PROBE_MAX_BYTES {
                        if !guard.is_broken() {
                            let _ = guard.call(|s| Box::pin(s.close(file_handle.clone()))).await;
                        }
                        return Err(StorageError::Permanent(format!(
                            "probe file '{path}' exceeds the {CASE_PROBE_MAX_BYTES}-byte probe budget"
                        )));
                    }
                }
                Err(SftpError::Status(status)) if status.status_code == StatusCode::Eof => {
                    break;
                }
                Err(err) => {
                    if !guard.is_broken() {
                        let _ = guard.call(|s| Box::pin(s.close(file_handle.clone()))).await;
                    }
                    return Err(super::connect::map_sftp_error(&err));
                }
            }
        }

        if !guard.is_broken() {
            guard.call(|s| Box::pin(s.close(file_handle))).await?;
        }
        Ok(data)
    }

    async fn probe_exists(&self, path: &RelPath) -> Result<bool, StorageError> {
        let mut guard = self.acquire().await?;
        verify_ancestors_no_symlink_and_contained(&mut guard, self, path).await?;
        let remote = self.remote_path(path);
        match guard.call_raw(|s| Box::pin(s.lstat(remote))).await {
            Ok(attr_packet) => Ok(matches!(attr_packet.attrs.file_type(), FileType::File)),
            Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => {
                Ok(false)
            }
            Err(err) => Err(super::connect::map_sftp_error(&err)),
        }
    }

    async fn probe_remove(&self, path: &RelPath) -> Result<(), StorageError> {
        let mut guard = self.acquire().await?;
        verify_ancestors_no_symlink_and_contained(&mut guard, self, path).await?;
        let remote = self.remote_path(path);

        // Identity / non-symlink guard: refuse to unlink symlinks or non-regular entries.
        match guard.call_raw(|s| Box::pin(s.lstat(remote.clone()))).await {
            Ok(attr_packet) if !matches!(attr_packet.attrs.file_type(), FileType::File) => {
                return Err(StorageError::PermissionDenied(format!(
                    "refusing to remove non-regular or symlink probe path '{path}'"
                )));
            }
            Ok(_) => {}
            // Idempotent: removing an already-absent probe file is a success.
            Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => {
                return Ok(());
            }
            Err(err) => return Err(super::connect::map_sftp_error(&err)),
        }

        match guard.call_raw(|s| Box::pin(s.remove(remote))).await {
            Ok(_) => Ok(()),
            // Idempotent: concurrent removal between lstat and remove.
            Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => {
                Ok(())
            }
            Err(err) => Err(super::connect::map_sftp_error(&err)),
        }
    }
}
