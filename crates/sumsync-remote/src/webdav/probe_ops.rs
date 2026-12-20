//! Raw, non-staging [`CaseProbeOps`] implementation for [`WebDavEndpoint`]
//! (`docs/specs/remote.md` §8.3.1).
//!
//! Writes/reads/removes the two reserved `.sumsync.tmp.<job8>.caseprobe-{a,A}` files directly at
//! the probe path via `opendal::Operator` — no `write_stream` staging and no case-folding
//! preconditions.

use async_trait::async_trait;
use bytes::Bytes;
use sumsync_model::RelPath;
use sumsync_storage::{CASE_PROBE_MAX_BYTES, CaseProbeOps, StorageError};

use super::WebDavEndpoint;
use super::http::{HttpRequestOverrides, with_http_context};
use super::map_webdav_error;

#[async_trait]
impl CaseProbeOps for WebDavEndpoint {
    async fn probe_write(&self, path: &RelPath, content: &[u8]) -> Result<(), StorageError> {
        let op = self.operator().await?;
        let wire = self.wire_path(path);
        let payload = Bytes::copy_from_slice(content);
        let (res, cap) =
            with_http_context(HttpRequestOverrides::default(), op.write(&wire, payload)).await;
        res.map(|_| ())
            .map_err(|err| map_webdav_error(&err, &cap, Some(path), false))
    }

    async fn probe_read(&self, path: &RelPath) -> Result<Vec<u8>, StorageError> {
        let op = self.operator().await?;
        let wire = self.wire_path(path);
        // Check size before reading so oversized files never blow past CASE_PROBE_MAX_BYTES,
        // and avoid `range(0..=MAX)` which makes opendal::Reader error on shorter files.
        let (stat_res, stat_cap) =
            with_http_context(HttpRequestOverrides::default(), op.stat(&wire)).await;
        let meta = stat_res.map_err(|err| map_webdav_error(&err, &stat_cap, Some(path), false))?;
        let len = meta.content_length();
        if len > CASE_PROBE_MAX_BYTES {
            return Err(StorageError::Permanent(format!(
                "probe file '{path}' exceeds the {CASE_PROBE_MAX_BYTES}-byte probe budget"
            )));
        }
        if len == 0 {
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
        let op = self.operator().await?;
        let wire = self.wire_path(path);
        let (res, cap) = with_http_context(HttpRequestOverrides::default(), op.stat(&wire)).await;
        match res {
            Ok(meta) => Ok(meta.is_file()),
            Err(err) if err.kind() == opendal::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(map_webdav_error(&err, &cap, Some(path), false)),
        }
    }

    async fn probe_remove(&self, path: &RelPath) -> Result<(), StorageError> {
        let op = self.operator().await?;
        let wire = self.wire_path(path);
        let (res, cap) = with_http_context(HttpRequestOverrides::default(), op.delete(&wire)).await;
        match res {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == opendal::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(map_webdav_error(&err, &cap, Some(path), false)),
        }
    }
}
