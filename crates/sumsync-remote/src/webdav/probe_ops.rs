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
use super::{
    WebDavEndpoint, map_webdav_error, map_webdav_http_status, parse_retry_after_secs,
    strong_if_match_value,
};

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

    #[allow(clippy::too_many_lines)]
    async fn probe_read(&self, path: &RelPath) -> Result<Vec<u8>, StorageError> {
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

        // Bounded ranged GET + incremental chunk cap so neither concurrent growth nor a server
        // ignoring `Range` can allocate beyond `CASE_PROBE_MAX_BYTES + 1` bytes in RAM.
        let client = self.stream_client().await?;
        let auth = self.basic_auth_header().await?;
        let url = self.full_url_for_wire(&wire);
        let strong_etag = strong_if_match_value(entry.etag.as_deref());
        let mut attempt = 0_u32;
        let (mut resp, status) = loop {
            let mut req = client.get(&url).header(
                reqwest::header::RANGE,
                format!("bytes=0-{CASE_PROBE_MAX_BYTES}"),
            );
            if let Some(ref auth_val) = auth {
                req = req.header(
                    reqwest::header::AUTHORIZATION,
                    WebDavEndpoint::sensitive_auth_header(auth_val)?,
                );
            }
            if let Some(ref etag) = strong_etag {
                req = req.header(reqwest::header::IF_MATCH, etag);
            }

            let resp = match req.send().await {
                Ok(resp) => resp,
                Err(err) => {
                    let storage_err =
                        StorageError::Transient(crate::common::format_http_transport_error(
                            err,
                            &format!("probe GET '{wire}'"),
                            self.connect_timeout,
                            self.read_timeout,
                        ));
                    if !crate::common::is_cancel_active(self.cancel.as_ref())
                        && self.retry_policy.should_retry(attempt, true)
                    {
                        let delay = self.retry_policy.jittered_delay(attempt, None);
                        attempt = attempt.saturating_add(1);
                        if crate::common::sleep_backoff_cancellable(delay, self.cancel.as_ref())
                            .await
                        {
                            return Err(StorageError::Transient(format!(
                                "probe GET '{wire}' cancelled during retry backoff"
                            )));
                        }
                        continue;
                    }
                    return Err(storage_err);
                }
            };
            let status = resp.status().as_u16();
            if crate::common::is_retryable_http_status(status)
                && !crate::common::is_cancel_active(self.cancel.as_ref())
                && self.retry_policy.should_retry(attempt, true)
            {
                let retry_after = resp
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_retry_after_secs)
                    .map(std::time::Duration::from_secs);
                let delay = self.retry_policy.jittered_delay(attempt, retry_after);
                attempt = attempt.saturating_add(1);
                drop(resp);
                if crate::common::sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                    return Err(StorageError::Transient(format!(
                        "probe GET '{wire}' cancelled during retry backoff"
                    )));
                }
                continue;
            }
            break (resp, status);
        };
        if !matches!(status, 200 | 206) {
            let retry_after = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_retry_after_secs);
            return Err(map_webdav_http_status(
                status,
                &format!("probe GET '{wire}' returned HTTP {status}"),
                Some(path),
                retry_after,
                false,
            ));
        }

        let limit = usize::try_from(CASE_PROBE_MAX_BYTES).unwrap_or(usize::MAX);
        let mut out = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|err| {
            StorageError::Transient(crate::common::format_http_transport_error(
                err,
                &format!("probe GET '{wire}'"),
                self.connect_timeout,
                self.read_timeout,
            ))
        })? {
            if out.len().saturating_add(chunk.len()) > limit {
                return Err(StorageError::Permanent(format!(
                    "probe file '{path}' exceeds the {CASE_PROBE_MAX_BYTES}-byte probe budget"
                )));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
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
