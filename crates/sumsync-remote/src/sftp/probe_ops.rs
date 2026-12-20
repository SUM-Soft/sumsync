//! Raw, non-staging [`CaseProbeOps`] implementation for [`SftpEndpoint`]
//! (`docs/specs/remote.md` §8.3.1). The shared case-sensitivity probe driver
//! ([`crate::common::probe_case_sensitivity`]) writes/reads/removes the two reserved probe files
//! DIRECTLY at the probe path — no `write_stream` temp staging (which would self-collide when the
//! staging op-id equals the probe filename) and no case-folding preconditions.

use async_trait::async_trait;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use sumsync_model::RelPath;
use sumsync_storage::{CASE_PROBE_MAX_BYTES, CaseProbeOps, StorageError};

use super::SftpEndpoint;

/// Read chunk size for bounded probe reads (probe markers are single bytes; the budget guard below
/// fails closed above [`CASE_PROBE_MAX_BYTES`]).
const PROBE_READ_CHUNK: u32 = 4096;

#[async_trait]
impl CaseProbeOps for SftpEndpoint {
    async fn probe_write(&self, path: &RelPath, content: &[u8]) -> Result<(), StorageError> {
        let mut guard = self.acquire().await?;
        let remote = self.remote_path(path);
        // Direct create/overwrite at the probe path (CREATE|TRUNCATE|WRITE), NO temp staging.
        let handle = guard
            .call(|s| {
                Box::pin({
                    s.open(
                        remote.clone(),
                        OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                        FileAttributes::default(),
                    )
                })
            })
            .await?;
        let handle_str = handle.handle;
        let write_result = guard
            .call(|s| Box::pin(s.write(handle_str.clone(), 0, content.to_vec())))
            .await;
        let close_result = guard.call(|s| Box::pin(s.close(handle_str))).await;
        write_result?;
        close_result?;
        Ok(())
    }

    async fn probe_read(&self, path: &RelPath) -> Result<Vec<u8>, StorageError> {
        let mut guard = self.acquire().await?;
        let remote = self.remote_path(path);
        let handle = guard
            .call(|s| Box::pin(s.open(remote, OpenFlags::READ, FileAttributes::default())))
            .await?;
        let handle_str = handle.handle;

        let mut data: Vec<u8> = Vec::new();
        let mut offset: u64 = 0;
        loop {
            let budget_left = CASE_PROBE_MAX_BYTES.saturating_sub(data.len() as u64);
            let chunk_len =
                PROBE_READ_CHUNK.min(u32::try_from(budget_left).unwrap_or(u32::MAX).max(1));
            match guard
                .call_raw(|s| Box::pin(s.read(handle_str.clone(), offset, chunk_len)))
                .await
            {
                Ok(packet) => {
                    if packet.data.is_empty() {
                        break;
                    }
                    data.extend_from_slice(&packet.data);
                    offset = offset.saturating_add(packet.data.len() as u64);
                    if data.len() as u64 > CASE_PROBE_MAX_BYTES {
                        let _ = guard.call(|s| Box::pin(s.close(handle_str.clone()))).await;
                        return Err(StorageError::Permanent(format!(
                            "probe file '{path}' exceeds the {CASE_PROBE_MAX_BYTES}-byte probe budget"
                        )));
                    }
                }
                Err(SftpError::Status(status)) if status.status_code == StatusCode::Eof => {
                    break;
                }
                Err(err) => {
                    let _ = guard.call(|s| Box::pin(s.close(handle_str.clone()))).await;
                    return Err(super::connect::map_sftp_error(&err));
                }
            }
        }

        guard.call(|s| Box::pin(s.close(handle_str))).await?;
        Ok(data)
    }

    async fn probe_exists(&self, path: &RelPath) -> Result<bool, StorageError> {
        let mut guard = self.acquire().await?;
        let remote = self.remote_path(path);
        match guard.call_raw(|s| Box::pin(s.lstat(remote))).await {
            Ok(attr_packet) => Ok(matches!(
                attr_packet.attrs.file_type(),
                russh_sftp::protocol::FileType::File
            )),
            Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => {
                Ok(false)
            }
            Err(err) => Err(super::connect::map_sftp_error(&err)),
        }
    }

    async fn probe_remove(&self, path: &RelPath) -> Result<(), StorageError> {
        let mut guard = self.acquire().await?;
        let remote = self.remote_path(path);
        match guard.call_raw(|s| Box::pin(s.remove(remote))).await {
            Ok(_) => Ok(()),
            // Idempotent: removing an already-absent probe file is a success.
            Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => {
                Ok(())
            }
            Err(err) => Err(super::connect::map_sftp_error(&err)),
        }
    }
}
