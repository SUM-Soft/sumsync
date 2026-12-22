//! Raw, non-staging [`CaseProbeOps`] implementation for [`WebDavEndpoint`]
//! (`docs/specs/remote.md` §8.3.1).
//!
//! Writes/reads/removes the two reserved `.sumsync.tmp.<job8>.caseprobe-<nonce>-{a,A}` files
//! directly at the probe path — no `write_stream` staging and no case-folding preconditions.
//! Uses `If-None-Match: *` for exclusive creation, panic-free RFC 4918 `PROPFIND` metadata
//! checks, bounded regular-file reads, and strong `If-Match` identity checks before removal.

use async_trait::async_trait;
use bytes::Bytes;
use sumsync_model::{EntryKind, RelPath};
use sumsync_storage::{CASE_PROBE_MAX_BYTES, CaseProbeOps, StorageError};

use super::http::{HttpRequestOverrides, with_http_context};
use super::ops::stat_wire;
use super::{WebDavEndpoint, map_webdav_error, strong_if_match_value};

#[async_trait]
impl CaseProbeOps for WebDavEndpoint {
    async fn probe_write(&self, path: &RelPath, content: &[u8]) -> Result<(), StorageError> {
        let op = self.operator().await?;
        let wire = self.wire_path(path);
        let payload = Bytes::copy_from_slice(content);
        // Exclusive creation: `If-None-Match: *` rejects overwriting any existing resource (412 ->
        // `PreconditionFailed`).
        let overrides = HttpRequestOverrides {
            if_none_match: Some("*"),
            ..HttpRequestOverrides::default()
        };
        let (res, cap) = with_http_context(overrides, op.write(&wire, payload)).await;
        res.map(|_| ())
            .map_err(|err| map_webdav_error(&err, &cap, Some(path), false))
    }

    async fn probe_read(&self, path: &RelPath) -> Result<Vec<u8>, StorageError> {
        let op = self.operator().await?;
        let wire = self.wire_path(path);
        let entry = stat_wire(self, path, &wire, false)
            .await?
            .ok_or_else(|| StorageError::Transient(format!("probe file '{path}' not found")))?;
        if entry.kind != EntryKind::File {
            return Err(StorageError::PermissionDenied(format!(
                "refusing to read non-regular probe path '{path}'"
            )));
        }
        if entry.size > CASE_PROBE_MAX_BYTES {
            return Err(StorageError::Permanent(format!(
                "probe file '{path}' exceeds the {CASE_PROBE_MAX_BYTES}-byte probe budget"
            )));
        }
        if entry.size == 0 {
            return Ok(Vec::new());
        }
        let (res, cap) = with_http_context(HttpRequestOverrides::default(), op.read(&wire)).await;
        let data = res.map_err(|err| map_webdav_error(&err, &cap, Some(path), false))?;
        let bytes = data.to_bytes();
        if bytes.len() as u64 > CASE_PROBE_MAX_BYTES {
            return Err(StorageError::Permanent(format!(
                "probe file '{path}' exceeds the {CASE_PROBE_MAX_BYTES}-byte probe budget"
            )));
        }
        Ok(bytes.to_vec())
    }

    async fn probe_exists(&self, path: &RelPath) -> Result<bool, StorageError> {
        let wire = self.wire_path(path);
        Ok(stat_wire(self, path, &wire, false)
            .await?
            .is_some_and(|e| e.kind == EntryKind::File))
    }

    async fn probe_remove(&self, path: &RelPath) -> Result<(), StorageError> {
        let op = self.operator().await?;
        let wire = self.wire_path(path);
        let Some(entry) = stat_wire(self, path, &wire, false).await? else {
            return Ok(());
        };
        if entry.kind != EntryKind::File {
            return Err(StorageError::PermissionDenied(format!(
                "refusing to remove non-regular probe path '{path}'"
            )));
        }
        let overrides = HttpRequestOverrides {
            if_match: strong_if_match_value(entry.etag.as_deref()),
            ..HttpRequestOverrides::default()
        };
        let (res, cap) = with_http_context(overrides, op.delete(&wire)).await;
        match res {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == opendal::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(map_webdav_error(&err, &cap, Some(path), false)),
        }
    }
}
