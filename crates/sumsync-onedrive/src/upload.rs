//! Resumable 320 KiB chunked Microsoft Graph uploads, final-chunk source mutation guard,
//! per-chunk `session_expires_ms` refresh, `416` range recovery, and post-upload `QuickXorHash`
//! verification (`docs/specs/onedrive.md` §5.2, Issue #65).
//!
//! # Safety Guarantees
//! - **Conditional only:** Refuses `expected_target == None`. Uses `If-Match: <eTag>` on overwrites
//!   and `@microsoft.graph.conflictBehavior: "fail"` on absent targets via `createUploadSession`.
//! - **320 KiB alignment:** Every non-final fragment is a positive multiple of `320 KiB` (default
//!   `32 * 320 KiB = 10 MiB`, adapting downward to `4 * 320 KiB = 1.28 MiB` on throttling/failures).
//! - **Secret hygiene:** Upload session URLs are wrapped in [`SecretString`] and redacted in all
//!   logs and error messages; pre-authenticated upload-session requests never send `Authorization`.
//! - **Final-chunk source guard (I12):** Computes streaming [`QuickXorHash`] across chunks, buffers
//!   the final chunk in memory and verifies exact EOF, then invokes [`PreCommitHook`] strictly
//!   BEFORE transmitting the final byte. On mutation or abort, the final chunk is NOT sent and
//!   best-effort `DELETE uploadUrl` cleans up the session.
//! - **Post-upload verification (I9):** Asserts Graph's returned `file.hashes.quickXorHash` equals
//!   the computed `QuickXorHash`, returning [`StorageError::VerificationMismatch`] on mismatch.

use std::time::SystemTime;

use bytes::{Buf, Bytes};
use reqwest::StatusCode;
use reqwest::header::{CONTENT_RANGE, HeaderValue};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sumsync_model::{
    ContentHash, EntryKind, ExpectedEntryState, HashAlgorithm, RelPath, VerifyPolicy,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, PreCommitHook, ResumeContext, StorageError, WriteReceipt,
};
use tokio::io::AsyncReadExt;

use crate::delta::{
    GraphDriveItem, format_unix_ms_to_rfc3339, map_drive_item_to_resolved, parse_rfc3339_to_unix_ms,
};
use crate::error::{map_graph_error, redact_secret_url_for_log};
use crate::http::{
    GraphClient, GraphRequest, SingleAttemptError, extract_retry_after, is_retryable_status,
};
use crate::mutations::{self, UploadSession};
use crate::quickxor::QuickXorHash;
use crate::retry::{compute_backoff_delay, compute_jitter, duration_to_retry_after_secs};
use crate::validate::validate_onedrive_path;

/// Mandatory Microsoft Graph upload fragment alignment unit: **320 KiB** (`327,680` bytes).
pub const UPLOAD_CHUNK_ALIGNMENT: usize = 320 * 1024;

/// Default upload chunk size multiplier (`32 * 320 KiB = 10 MiB`).
pub const DEFAULT_UPLOAD_CHUNK_UNITS: usize = 32;

/// Minimum adaptive chunk size multiplier (`4 * 320 KiB = 1.28 MiB`).
pub const MIN_ADAPTIVE_CHUNK_UNITS: usize = 4;

/// Maximum Microsoft Graph upload fragment multiplier (`192 * 320 KiB = 60 MiB`).
pub const MAX_UPLOAD_CHUNK_UNITS: usize = 192;

/// Default chunk size in bytes (`32 * 320 KiB = 10,485,760` bytes = 10 MiB).
pub const DEFAULT_UPLOAD_CHUNK_SIZE: usize = DEFAULT_UPLOAD_CHUNK_UNITS * UPLOAD_CHUNK_ALIGNMENT;

/// Minimum adaptive chunk size in bytes (`4 * 320 KiB = 1,310,720` bytes = 1.28 MiB).
pub const MIN_ADAPTIVE_CHUNK_SIZE: usize = MIN_ADAPTIVE_CHUNK_UNITS * UPLOAD_CHUNK_ALIGNMENT;

/// Bounded stream read scratch size (64 KiB).
const STREAM_READ_STEP: usize = 64 * 1024;

/// Validates that `chunk_size` is a positive multiple of [`UPLOAD_CHUNK_ALIGNMENT`] (320 KiB)
/// within Microsoft Graph's 60 MiB per-fragment ceiling, returning the unit count (`chunk_size / 320 KiB`).
pub fn validate_upload_chunk_size(chunk_size: usize) -> Result<usize, StorageError> {
    if chunk_size == 0 || !chunk_size.is_multiple_of(UPLOAD_CHUNK_ALIGNMENT) {
        return Err(StorageError::Permanent(format!(
            "OneDrive upload chunk size ({chunk_size} bytes) must be a positive multiple of 320 KiB ({UPLOAD_CHUNK_ALIGNMENT} bytes)"
        )));
    }
    let units = chunk_size / UPLOAD_CHUNK_ALIGNMENT;
    if units > MAX_UPLOAD_CHUNK_UNITS {
        return Err(StorageError::Permanent(format!(
            "OneDrive upload chunk size ({chunk_size} bytes) exceeds Graph maximum of {} bytes (60 MiB)",
            MAX_UPLOAD_CHUNK_UNITS * UPLOAD_CHUNK_ALIGNMENT
        )));
    }
    Ok(units)
}

/// Adaptive 320 KiB-aligned chunk sizer for Microsoft Graph resumable uploads.
///
/// Starts at `initial_bytes` (default `32 * 320 KiB = 10 MiB`) and halves on throttling (`429`/`503`)
/// or transient failures down to `min(initial_bytes, 4 * 320 KiB = 1.28 MiB)`, preserving exact
/// `320 KiB` alignment on every step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveChunkSizer {
    current_units: usize,
    min_units: usize,
}

impl AdaptiveChunkSizer {
    /// Creates a new sizer starting at `initial_bytes` (must be a valid multiple of 320 KiB).
    pub fn new(initial_bytes: usize) -> Result<Self, StorageError> {
        let initial_units = validate_upload_chunk_size(initial_bytes)?;
        let min_units = initial_units.min(MIN_ADAPTIVE_CHUNK_UNITS);
        Ok(Self {
            current_units: initial_units,
            min_units,
        })
    }

    /// Creates a sizer with the spec default (`32 * 320 KiB = 10 MiB`, floor `4 * 320 KiB = 1.28 MiB`).
    pub const fn default_sizer() -> Self {
        Self {
            current_units: DEFAULT_UPLOAD_CHUNK_UNITS,
            min_units: MIN_ADAPTIVE_CHUNK_UNITS,
        }
    }

    /// Returns the current target chunk size in bytes (always a multiple of 320 KiB).
    pub const fn current_bytes(self) -> usize {
        self.current_units * UPLOAD_CHUNK_ALIGNMENT
    }

    /// Returns the minimum adaptive chunk size in bytes (always a multiple of 320 KiB).
    pub const fn min_bytes(self) -> usize {
        self.min_units * UPLOAD_CHUNK_ALIGNMENT
    }

    /// Computes the next chunk length for `remaining` unsent bytes.
    ///
    /// Guarantees:
    /// - For every non-final chunk (`remaining > current_bytes()`): returns an exact multiple of 320 KiB.
    /// - For the final chunk (`remaining <= current_bytes()`): returns `remaining`.
    pub fn next_chunk_len(self, remaining: u64) -> usize {
        let current = self.current_bytes();
        usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(current)
    }

    /// Steps the chunk size down by half on throttling (`429`/`503`) or transient failure,
    /// floored at [`Self::min_bytes`], and returns the updated chunk size in bytes.
    pub fn on_throttle_or_failure(&mut self) -> usize {
        self.current_units = (self.current_units / 2).max(self.min_units);
        self.current_bytes()
    }
}

impl Default for AdaptiveChunkSizer {
    fn default() -> Self {
        Self::default_sizer()
    }
}

/// Validates a pre-authenticated Microsoft Graph upload session URL (http/https, valid host,
/// no embedded userinfo). Never includes secret URL path or query parameters in error messages.
pub(crate) fn validate_upload_session_url(raw_url: &str) -> Result<(), StorageError> {
    let trimmed = raw_url.trim();
    let parsed_url = reqwest::Url::parse(trimmed).map_err(|_| {
        StorageError::Permanent(format!(
            "invalid OneDrive upload session URL: {}",
            redact_secret_url_for_log(trimmed)
        ))
    })?;
    if !matches!(parsed_url.scheme(), "https" | "http") {
        return Err(StorageError::Permanent(format!(
            "OneDrive upload session URL has unsupported scheme: {}",
            redact_secret_url_for_log(trimmed)
        )));
    }
    if parsed_url.host_str().is_none() {
        return Err(StorageError::Permanent(format!(
            "OneDrive upload session URL is missing host: {}",
            redact_secret_url_for_log(trimmed)
        )));
    }
    if !parsed_url.username().is_empty() || parsed_url.password().is_some() {
        return Err(StorageError::Permanent(
            "OneDrive upload session URL must not contain embedded userinfo".to_owned(),
        ));
    }
    Ok(())
}

/// Parses Microsoft Graph's `nextExpectedRanges` array (e.g. `["327680-"]` or
/// `["327680-655359", "983040-"]`) and returns the earliest expected byte offset strictly
/// less than `total_size`, or `Ok(None)` when `ranges` is empty.
pub fn parse_next_expected_offset(
    ranges: &[String],
    total_size: u64,
) -> Result<Option<u64>, StorageError> {
    if ranges.is_empty() {
        return Ok(None);
    }

    let mut min_start: Option<u64> = None;
    for raw in ranges {
        let trimmed = raw.trim();
        let Some((start_str, end_str)) = trimmed.split_once('-') else {
            return Err(StorageError::Permanent(format!(
                "malformed Graph nextExpectedRanges entry '{trimmed}'"
            )));
        };
        if end_str.contains('-') {
            return Err(StorageError::Permanent(format!(
                "malformed Graph nextExpectedRanges entry '{trimmed}'"
            )));
        }
        let start: u64 = start_str.trim().parse().map_err(|_| {
            StorageError::Permanent(format!(
                "invalid start offset in Graph nextExpectedRanges entry '{trimmed}'"
            ))
        })?;
        if start >= total_size {
            return Err(StorageError::Permanent(format!(
                "Graph nextExpectedRanges start offset {start} is out of bounds for total_size {total_size}"
            )));
        }
        let end_trimmed = end_str.trim();
        if !end_trimmed.is_empty() {
            let end: u64 = end_trimmed.parse().map_err(|_| {
                StorageError::Permanent(format!(
                    "invalid end offset in Graph nextExpectedRanges entry '{trimmed}'"
                ))
            })?;
            if end < start || end >= total_size {
                return Err(StorageError::Permanent(format!(
                    "Graph nextExpectedRanges entry '{trimmed}' has invalid range for total_size {total_size}"
                )));
            }
        }
        min_start = Some(min_start.map_or(start, |cur| cur.min(start)));
    }

    Ok(min_start)
}

/// Formats an HTTP `Content-Range: bytes <start>-<end>/<total_size>` header for a chunk PUT.
pub(crate) fn format_content_range(
    start: u64,
    len: usize,
    total_size: u64,
) -> Result<HeaderValue, StorageError> {
    if len == 0 || total_size == 0 {
        return Err(StorageError::Permanent(
            "cannot build Content-Range for empty upload chunk".to_owned(),
        ));
    }
    let len_u64 = len as u64;
    let end_exclusive = start
        .checked_add(len_u64)
        .ok_or_else(|| StorageError::Permanent("Content-Range byte offset overflow".to_owned()))?;
    if end_exclusive > total_size {
        return Err(StorageError::Permanent(format!(
            "Content-Range {start}..{end_exclusive} exceeds total_size {total_size}"
        )));
    }
    let end_inclusive = end_exclusive - 1;
    let header_str = format!("bytes {start}-{end_inclusive}/{total_size}");
    HeaderValue::from_str(&header_str).map_err(|_| {
        StorageError::Permanent(format!("invalid Content-Range header '{header_str}'"))
    })
}

#[derive(Debug, Deserialize)]
struct GraphUploadSessionStatus {
    #[serde(rename = "expirationDateTime", default)]
    expiration_date_time: String,
    #[serde(rename = "nextExpectedRanges", default)]
    next_expected_ranges: Vec<String>,
}

/// Queries an active Microsoft Graph upload session via pre-authenticated `GET <uploadUrl>`
/// to retrieve its refreshed `expirationDateTime` and `nextExpectedRanges`.
///
/// Returns `Ok(None)` when Graph reports `404 Not Found`, `410 Gone`, or empty `nextExpectedRanges`
/// (indicating the session has expired or been completed/cancelled).
pub(crate) async fn query_upload_session(
    client: &GraphClient,
    upload_url: &SecretString,
    context_path: Option<&RelPath>,
) -> Result<Option<UploadSession>, StorageError> {
    validate_upload_session_url(upload_url.expose_secret())?;

    let mut req = GraphRequest::get_preauthenticated(upload_url.clone());
    if let Some(path) = context_path {
        req = req.with_context_path(path.clone());
    }

    let resp = client.send_raw(req).await?;
    if matches!(resp.status, StatusCode::NOT_FOUND | StatusCode::GONE) {
        return Ok(None);
    }

    let status: GraphUploadSessionStatus = resp.into_result(context_path)?.json()?;
    if status.next_expected_ranges.is_empty() {
        return Ok(None);
    }
    let session_expires_ms = parse_rfc3339_to_unix_ms(&status.expiration_date_time)?;

    Ok(Some(UploadSession {
        upload_url: upload_url.clone(),
        session_expires_ms,
        next_expected_ranges: status.next_expected_ranges,
    }))
}

/// Cancels a Microsoft Graph upload session via pre-authenticated `DELETE <uploadUrl>`.
///
/// Treats `204 No Content`, `200 OK`, `202 Accepted`, `404 Not Found`, and `410 Gone` as
/// idempotent success so cleanup never fails when a session already expired.
pub(crate) async fn cancel_upload_session(
    client: &GraphClient,
    upload_url: &SecretString,
    context_path: Option<&RelPath>,
) -> Result<(), StorageError> {
    validate_upload_session_url(upload_url.expose_secret())?;

    let mut req = GraphRequest::delete_preauthenticated(upload_url.clone());
    if let Some(path) = context_path {
        req = req.with_context_path(path.clone());
    }

    let resp = client.send_raw_cleanup(req).await?;
    if resp.status.is_success() || matches!(resp.status, StatusCode::NOT_FOUND | StatusCode::GONE) {
        return Ok(());
    }

    match resp.into_result(context_path) {
        Ok(_) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Best-effort upload session cleanup logging only the redacted URL on failure so the primary
/// error is never masked.
pub(crate) async fn best_effort_cancel_upload_session(
    client: &GraphClient,
    upload_url: &SecretString,
    context_path: Option<&RelPath>,
) {
    if let Err(err) = cancel_upload_session(client, upload_url, context_path).await {
        tracing::warn!(
            url = %redact_secret_url_for_log(upload_url.expose_secret()),
            error = %err,
            "best-effort OneDrive upload session DELETE failed"
        );
    }
}

/// Resumable 320 KiB chunked upload implementation for non-empty OneDrive files
/// (`docs/specs/onedrive.md` §5.2, Issue #65).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn write_chunked_file(
    client: &GraphClient,
    drive_prefix: &str,
    root_path: Option<&RelPath>,
    root_prefix_len: usize,
    initial_chunk_size: usize,
    path: &RelPath,
    total_size: u64,
    mtime_ms: i64,
    mut stream: BoxAsyncRead,
    expected_target: Option<&ExpectedEntryState>,
    _verify: VerifyPolicy,
    resume_ctx: Option<ResumeContext>,
    mut on_checkpoint: CheckpointCallback,
    before_commit: PreCommitHook,
) -> Result<WriteReceipt, StorageError> {
    if total_size == 0 {
        return Err(StorageError::Permanent(
            "write_chunked_file requires total_size > 0".to_owned(),
        ));
    }

    validate_onedrive_path(path, EntryKind::File, root_prefix_len)?;
    let _ = format_unix_ms_to_rfc3339(mtime_ms)?;
    let mut sizer = AdaptiveChunkSizer::new(initial_chunk_size)?;

    let Some(expected_target) = expected_target else {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "OneDrive write_stream requires an explicit expected_target precondition (no unconditional overwrite)"
                .to_owned(),
        });
    };

    // Phase 1: Establish or resume the Microsoft Graph upload session.
    let (
        mut upload_url,
        mut session_expires_ms,
        mut window_start,
        mut streaming_hasher,
        mut checkpoint_persisted,
        mut last_checkpointed_bytes,
    ) = if let Some(rctx) = resume_ctx {
        validate_upload_session_url(rctx.upload_session_url.expose_secret())?;
        let stream_start = rctx.bytes_transferred;
        if stream_start >= total_size {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "resumable upload offset {stream_start} is >= total_size {total_size}"
                ),
            });
        }

        let queried = query_upload_session(client, &rctx.upload_session_url, Some(path)).await?;
        let active_offset = match queried {
            Some(active) => parse_next_expected_offset(&active.next_expected_ranges, total_size)?
                .map(|offset| (active, offset)),
            None => None,
        };

        if let Some((active, server_offset)) = active_offset {
            if server_offset < stream_start {
                best_effort_cancel_upload_session(client, &rctx.upload_session_url, Some(path))
                    .await;
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!(
                        "OneDrive upload session nextExpectedRanges offset {server_offset} is behind stream offset {stream_start}; restart from offset 0 required"
                    ),
                });
            }

            let mut hasher = (stream_start == 0).then(QuickXorHash::new);
            let skip_bytes = server_offset - stream_start;
            if skip_bytes > 0
                && let Err(err) = skip_stream_bytes(
                    &mut stream,
                    skip_bytes,
                    hasher.as_mut(),
                    path,
                    total_size,
                    stream_start,
                )
                .await
            {
                if matches!(err, StorageError::VerificationMismatch { .. }) || stream_start == 0 {
                    best_effort_cancel_upload_session(client, &rctx.upload_session_url, Some(path))
                        .await;
                }
                return Err(err);
            }

            let refreshed_expires = active.session_expires_ms;
            if server_offset > stream_start || refreshed_expires != rctx.session_expires_ms {
                on_checkpoint
                    .call(ResumeContext {
                        upload_session_url: rctx.upload_session_url.clone(),
                        bytes_transferred: server_offset,
                        session_expires_ms: refreshed_expires,
                    })
                    .await?;
            }

            (
                rctx.upload_session_url,
                refreshed_expires,
                server_offset,
                hasher,
                server_offset > 0,
                server_offset,
            )
        } else if stream_start == 0 {
            // Session expired before any stream bytes were skipped: restart cleanly from byte 0.
            tracing::debug!(
                path = %path,
                url = %redact_secret_url_for_log(rctx.upload_session_url.expose_secret()),
                "OneDrive upload session expired; restarting cleanly with a new createUploadSession"
            );
            let fresh = mutations::create_upload_session(
                client,
                drive_prefix,
                root_path,
                root_prefix_len,
                path,
                total_size,
                mtime_ms,
                expected_target,
            )
            .await?;
            (
                fresh.upload_url,
                fresh.session_expires_ms,
                0u64,
                Some(QuickXorHash::new()),
                false,
                0u64,
            )
        } else {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "OneDrive upload session expired at stream offset {stream_start}; restart from offset 0 required"
                ),
            });
        }
    } else {
        let session = mutations::create_upload_session(
            client,
            drive_prefix,
            root_path,
            root_prefix_len,
            path,
            total_size,
            mtime_ms,
            expected_target,
        )
        .await?;
        (
            session.upload_url,
            session.session_expires_ms,
            0u64,
            Some(QuickXorHash::new()),
            false,
            0u64,
        )
    };

    // Phase 2: Bounded chunk upload loop with adaptive sizing, final-chunk source guard,
    // per-chunk expiry refresh, 429/503 Retry-After, and 416 range recovery.
    let mut pending_bytes = Bytes::new();
    let mut stream_eof_verified = false;
    let mut computed_quickxor: Option<ContentHash> = None;
    let mut pre_commit_hook: Option<PreCommitHook> = Some(before_commit);
    let mut pre_commit_source_hash: Option<ContentHash> = None;

    let mut chunk_attempt: u32 = 0;
    let mut range_recoveries: u32 = 0;
    let mut session_restarts: u32 = 0;

    while window_start < total_size {
        if client.is_cancelled() {
            if !checkpoint_persisted {
                best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
            }
            return Err(StorageError::Transient(format!(
                "OneDrive chunked upload cancelled at offset {window_start} for '{path}'"
            )));
        }
        let remaining = total_size - window_start;
        let target_chunk_len = sizer.next_chunk_len(remaining);

        // Ensure `pending_bytes` holds at least `target_chunk_len` bytes starting at `window_start`.
        if pending_bytes.len() < target_chunk_len {
            let needed = target_chunk_len - pending_bytes.len();
            let mut buf = Vec::with_capacity(target_chunk_len);
            if !pending_bytes.is_empty() {
                let prev = std::mem::take(&mut pending_bytes);
                buf.extend_from_slice(&prev);
                drop(prev);
            }

            let bytes_before_read = window_start + buf.len() as u64;
            if let Err(err) = read_exact_into(
                &mut stream,
                &mut buf,
                needed,
                streaming_hasher.as_mut(),
                path,
                total_size,
                bytes_before_read,
            )
            .await
            {
                if matches!(err, StorageError::VerificationMismatch { .. }) || !checkpoint_persisted
                {
                    best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
                }
                return Err(err);
            }
            pending_bytes = Bytes::from(buf);
        }

        // Check whether all remaining bytes up to `total_size` are now buffered in `pending_bytes`.
        let buffered_end = window_start + pending_bytes.len() as u64;
        if buffered_end == total_size && !stream_eof_verified {
            // Confirm exact EOF (guard against mid-read source growth beyond `total_size`, I12).
            let mut probe = [0u8; 1];
            match stream.read(&mut probe).await {
                Ok(0) => {
                    stream_eof_verified = true;
                    if let Some(hasher) = streaming_hasher.take() {
                        computed_quickxor = Some(hasher.finalize());
                    }
                }
                Ok(n) => {
                    best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
                    return Err(StorageError::VerificationMismatch {
                        path: path.clone(),
                        expected: format!("{total_size} bytes"),
                        actual: format!(
                            "at least {} bytes (source grew during read)",
                            total_size.saturating_add(n as u64)
                        ),
                    });
                }
                Err(io_err) => {
                    if !checkpoint_persisted {
                        best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
                    }
                    return Err(StorageError::Transient(format!(
                        "failed reading source stream EOF for '{path}': {io_err}"
                    )));
                }
            }
        }

        let chunk_end = window_start + target_chunk_len as u64;
        let is_final_chunk = chunk_end == total_size;

        // Final-chunk source mutation guard (I12): invoke `PreCommitHook` strictly AFTER buffering
        // the final chunk + verifying EOF and strictly BEFORE transmitting the final chunk.
        if is_final_chunk && let Some(hook) = pre_commit_hook.take() {
            match hook.run().await {
                Ok(src_hash_opt) => {
                    if let (Some(computed), Some(src_hash)) = (&computed_quickxor, &src_hash_opt)
                        && src_hash.alg == HashAlgorithm::QuickXor
                        && src_hash.value != computed.value
                    {
                        best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
                        return Err(StorageError::VerificationMismatch {
                            path: path.clone(),
                            expected: src_hash.value.clone(),
                            actual: computed.value.clone(),
                        });
                    }
                    pre_commit_source_hash = src_hash_opt;
                }
                Err(err) => {
                    // NEVER transmit the final chunk when `before_commit` fails.
                    // Cancel the upload session with `DELETE uploadUrl` on source mutation /
                    // non-transient aborts, or when no checkpoint has been persisted yet.
                    // When a checkpoint IS persisted and `before_commit` returns a transient /
                    // throttled error (e.g. `LeaseLost` split-brain fencing I12, cooperative
                    // cancel I4/§13, or transient `source.stat()` error), preserve the remote
                    // session so we never destroy a session another lease holder or a resumed
                    // run may adopt.
                    if !matches!(
                        err,
                        StorageError::Transient(_) | StorageError::Throttled { .. }
                    ) || !checkpoint_persisted
                    {
                        best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
                    }
                    return Err(err);
                }
            }
        }

        let content_range = format_content_range(window_start, target_chunk_len, total_size)?;
        let chunk_slice = pending_bytes.slice(..target_chunk_len);
        let req = GraphRequest::put_preauthenticated(upload_url.clone())
            .with_context_path(path.clone())
            .with_header(CONTENT_RANGE, content_range)
            .with_body("application/octet-stream", chunk_slice);

        // Never abort an in-flight final-chunk commit once `before_commit` approved it; still
        // pass through normal shared `429`/`503` throttling inside `send_once` (§5.2).
        let resp = match client.send_once(&req, !is_final_chunk).await {
            Ok(resp) => resp,
            Err(SingleAttemptError::RetryableTransport(msg)) => {
                let next_size = sizer.on_throttle_or_failure();
                if chunk_attempt < client.config().max_retries {
                    let base = compute_backoff_delay(
                        chunk_attempt,
                        client.config().base_backoff,
                        client.config().max_backoff,
                    );
                    let delay = base.saturating_add(compute_jitter(client.config().max_jitter));
                    tracing::debug!(
                        path = %path,
                        url = %redact_secret_url_for_log(upload_url.expose_secret()),
                        attempt = chunk_attempt,
                        delay_ms = delay.as_millis(),
                        adaptive_chunk_bytes = next_size,
                        "retrying transient OneDrive chunk PUT transport error"
                    );
                    if let Err(cancel_err) = client.sleep_or_cancel(delay).await {
                        if !checkpoint_persisted {
                            best_effort_cancel_upload_session(client, &upload_url, Some(path))
                                .await;
                        }
                        return Err(cancel_err);
                    }
                    chunk_attempt += 1;
                    continue;
                }
                if !checkpoint_persisted {
                    best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
                }
                return Err(StorageError::Transient(msg));
            }
            Err(SingleAttemptError::Fatal(err)) => {
                if !checkpoint_persisted {
                    best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
                }
                return Err(err);
            }
        };

        // 1. Non-final chunk accepted (`202 Accepted`): refresh `session_expires_ms` & checkpoint.
        if resp.status == StatusCode::ACCEPTED {
            if is_final_chunk {
                best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
                return Err(StorageError::VerificationMismatch {
                    path: path.clone(),
                    expected: format!("final commit (HTTP 200/201) at {total_size} bytes"),
                    actual: format!("HTTP 202 Accepted: {}", resp.body_text()),
                });
            }

            let ack: GraphUploadSessionStatus = resp.json()?;
            if !ack.expiration_date_time.trim().is_empty() {
                session_expires_ms = parse_rfc3339_to_unix_ms(&ack.expiration_date_time)?;
            }

            let expected_after = chunk_end;
            let new_offset = if ack.next_expected_ranges.is_empty() {
                expected_after
            } else {
                match parse_next_expected_offset(&ack.next_expected_ranges, total_size)? {
                    Some(offset) if offset > window_start => offset,
                    Some(offset) => {
                        return Err(StorageError::Transient(format!(
                            "OneDrive chunk PUT 202 nextExpectedRanges offset {offset} did not advance past {window_start}"
                        )));
                    }
                    None => expected_after,
                }
            };

            if let Err(err) = advance_upload_window(
                &mut window_start,
                &mut pending_bytes,
                &mut stream,
                streaming_hasher.as_mut(),
                new_offset,
                path,
                total_size,
            )
            .await
            {
                if matches!(err, StorageError::VerificationMismatch { .. }) || !checkpoint_persisted
                {
                    best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
                }
                return Err(err);
            }

            chunk_attempt = 0;

            // Persist refreshed `session_expires_ms` and `bytes_transferred` on EVERY chunk checkpoint.
            on_checkpoint
                .call(ResumeContext {
                    upload_session_url: upload_url.clone(),
                    bytes_transferred: window_start,
                    session_expires_ms,
                })
                .await?;
            checkpoint_persisted = true;
            last_checkpointed_bytes = window_start;
            continue;
        }

        // 2. Final chunk committed (`200 OK` overwrite or `201 Created` new file): verify QuickXorHash (I9).
        if matches!(resp.status, StatusCode::OK | StatusCode::CREATED) {
            if !is_final_chunk {
                return Err(StorageError::VerificationMismatch {
                    path: path.clone(),
                    expected: format!("{total_size} bytes"),
                    actual: format!(
                        "premature HTTP {} commit at {chunk_end} bytes",
                        resp.status.as_u16()
                    ),
                });
            }

            let item: GraphDriveItem = resp.json()?;
            let resolved = map_drive_item_to_resolved(item, path)?;

            if resolved.entry.kind != EntryKind::File {
                return Err(StorageError::VerificationMismatch {
                    path: path.clone(),
                    expected: "File".to_owned(),
                    actual: format!("{:?}", resolved.entry.kind),
                });
            }
            if resolved.entry.size != total_size {
                return Err(StorageError::VerificationMismatch {
                    path: path.clone(),
                    expected: total_size.to_string(),
                    actual: resolved.entry.size.to_string(),
                });
            }

            let expected_qx = computed_quickxor
                .or_else(|| pre_commit_source_hash.filter(|h| h.alg == HashAlgorithm::QuickXor));

            let verified_hash = if let Some(expected) = expected_qx {
                match resolved.entry.hash.as_ref() {
                    Some(actual)
                        if actual.alg == HashAlgorithm::QuickXor
                            && actual.value == expected.value =>
                    {
                        Some(expected)
                    }
                    Some(other) => {
                        return Err(StorageError::VerificationMismatch {
                            path: path.clone(),
                            expected: expected.value,
                            actual: other.value.clone(),
                        });
                    }
                    None => {
                        return Err(StorageError::VerificationMismatch {
                            path: path.clone(),
                            expected: expected.value,
                            actual: "<missing quickXorHash>".to_owned(),
                        });
                    }
                }
            } else {
                None
            };

            return Ok(WriteReceipt {
                entry: resolved.entry,
                bytes_written: total_size,
                verified_hash,
            });
        }

        // 3. Throttling (`429 Too Many Requests` / `503 Service Unavailable`): honor Retry-After +
        //    jitter AND adapt chunk size down toward `4 * 320 KiB`.
        if matches!(
            resp.status,
            StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
        ) {
            let parsed_retry_after = extract_retry_after(&resp.headers, SystemTime::now());
            let base_wait = parsed_retry_after.unwrap_or_else(|| {
                compute_backoff_delay(
                    chunk_attempt,
                    client.config().base_backoff,
                    client.config().max_backoff,
                )
            });
            let next_size = sizer.on_throttle_or_failure();

            if chunk_attempt < client.config().max_retries {
                let delay = base_wait.saturating_add(compute_jitter(client.config().max_jitter));
                tracing::debug!(
                    path = %path,
                    url = %redact_secret_url_for_log(upload_url.expose_secret()),
                    status = resp.status.as_u16(),
                    attempt = chunk_attempt,
                    delay_ms = delay.as_millis(),
                    adaptive_chunk_bytes = next_size,
                    "throttled during OneDrive chunk PUT; honoring Retry-After + jitter and shrinking chunk size"
                );
                if let Err(cancel_err) = client.sleep_for_throttle(delay).await {
                    if !checkpoint_persisted {
                        best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
                    }
                    return Err(cancel_err);
                }
                chunk_attempt += 1;
                continue;
            }

            client.record_exhausted_throttle(base_wait);
            if !checkpoint_persisted {
                best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
            }
            let retry_after_secs = duration_to_retry_after_secs(base_wait);
            return Err(map_graph_error(
                resp.status,
                &resp.body_text(),
                Some(retry_after_secs),
                Some(path),
            ));
        }

        // 4. `416 Range Not Satisfiable`: query `GET uploadUrl` (`nextExpectedRanges`) and
        //    resynchronize our upload window cleanly.
        if resp.status == StatusCode::RANGE_NOT_SATISFIABLE {
            range_recoveries += 1;
            if range_recoveries > client.config().max_retries.max(1) {
                if !checkpoint_persisted {
                    best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
                }
                return Err(StorageError::Transient(format!(
                    "OneDrive HTTP 416 range recovery limit exceeded for '{path}'"
                )));
            }

            let queried = query_upload_session(client, &upload_url, Some(path)).await?;
            let recovered = match queried {
                Some(status) => {
                    match parse_next_expected_offset(&status.next_expected_ranges, total_size)? {
                        Some(offset) => Some((status.session_expires_ms, offset)),
                        None => None,
                    }
                }
                None => None,
            };

            let Some((refreshed_expires, server_offset)) = recovered else {
                if window_start == 0 && !checkpoint_persisted && session_restarts == 0 {
                    let fresh = mutations::create_upload_session(
                        client,
                        drive_prefix,
                        root_path,
                        root_prefix_len,
                        path,
                        total_size,
                        mtime_ms,
                        expected_target,
                    )
                    .await?;
                    upload_url = fresh.upload_url;
                    session_expires_ms = fresh.session_expires_ms;
                    session_restarts += 1;
                    chunk_attempt = 0;
                    continue;
                }
                return Err(StorageError::Transient(format!(
                    "OneDrive upload session expired during HTTP 416 range recovery for '{path}'"
                )));
            };

            session_expires_ms = refreshed_expires;
            if server_offset < window_start {
                return Err(StorageError::Transient(format!(
                    "OneDrive HTTP 416 range recovery requested offset {server_offset} behind buffered window {window_start} for '{path}'"
                )));
            }

            if server_offset > window_start
                && let Err(err) = advance_upload_window(
                    &mut window_start,
                    &mut pending_bytes,
                    &mut stream,
                    streaming_hasher.as_mut(),
                    server_offset,
                    path,
                    total_size,
                )
                .await
            {
                if matches!(err, StorageError::VerificationMismatch { .. }) || !checkpoint_persisted
                {
                    best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
                }
                return Err(err);
            }

            if window_start > last_checkpointed_bytes {
                on_checkpoint
                    .call(ResumeContext {
                        upload_session_url: upload_url.clone(),
                        bytes_transferred: window_start,
                        session_expires_ms,
                    })
                    .await?;
                checkpoint_persisted = true;
                last_checkpointed_bytes = window_start;
            }

            chunk_attempt = 0;
            continue;
        }

        // 5. `404 Not Found` / `410 Gone`: upload session expired mid-upload.
        if matches!(resp.status, StatusCode::NOT_FOUND | StatusCode::GONE) {
            if window_start == 0 && !checkpoint_persisted && session_restarts == 0 {
                tracing::debug!(
                    path = %path,
                    status = resp.status.as_u16(),
                    "OneDrive upload session expired at offset 0; restarting cleanly with a new createUploadSession"
                );
                let fresh = mutations::create_upload_session(
                    client,
                    drive_prefix,
                    root_path,
                    root_prefix_len,
                    path,
                    total_size,
                    mtime_ms,
                    expected_target,
                )
                .await?;
                upload_url = fresh.upload_url;
                session_expires_ms = fresh.session_expires_ms;
                session_restarts += 1;
                chunk_attempt = 0;
                continue;
            }

            return Err(StorageError::Transient(format!(
                "OneDrive upload session expired mid-upload (HTTP {}) at offset {window_start} for '{path}'",
                resp.status.as_u16()
            )));
        }

        // 6. Retryable `408` / `5xx` server errors: backoff + jitter + shrink adaptive chunk size.
        if is_retryable_status(resp.status) {
            let next_size = sizer.on_throttle_or_failure();
            if chunk_attempt < client.config().max_retries {
                let base = compute_backoff_delay(
                    chunk_attempt,
                    client.config().base_backoff,
                    client.config().max_backoff,
                );
                let delay = base.saturating_add(compute_jitter(client.config().max_jitter));
                tracing::debug!(
                    path = %path,
                    url = %redact_secret_url_for_log(upload_url.expose_secret()),
                    status = resp.status.as_u16(),
                    attempt = chunk_attempt,
                    delay_ms = delay.as_millis(),
                    adaptive_chunk_bytes = next_size,
                    "retrying transient OneDrive chunk PUT server error with smaller chunk size"
                );
                if let Err(cancel_err) = client.sleep_or_cancel(delay).await {
                    if !checkpoint_persisted {
                        best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
                    }
                    return Err(cancel_err);
                }
                chunk_attempt += 1;
                continue;
            }

            if !checkpoint_persisted {
                best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
            }
            return Err(map_graph_error(
                resp.status,
                &resp.body_text(),
                None,
                Some(path),
            ));
        }

        // 7. Non-retryable `4xx` / unexpected `2xx` / other error: best-effort session cleanup and
        //    return a mapped error without panicking on unexpected `2xx` statuses (e.g. `204`/`206`).
        best_effort_cancel_upload_session(client, &upload_url, Some(path)).await;
        return match resp.into_result(Some(path)) {
            Err(err) => Err(err),
            Ok(unexpected) => Err(StorageError::Permanent(format!(
                "unexpected HTTP {} response during OneDrive chunk upload for '{path}'",
                unexpected.status.as_u16()
            ))),
        };
    }

    Err(StorageError::Permanent(format!(
        "OneDrive chunked upload exited unexpectedly without final commit for '{path}'"
    )))
}

async fn read_exact_into(
    stream: &mut BoxAsyncRead,
    out: &mut Vec<u8>,
    mut needed: usize,
    mut hasher: Option<&mut QuickXorHash>,
    path: &RelPath,
    total_size: u64,
    mut current_stream_offset: u64,
) -> Result<(), StorageError> {
    let mut scratch = vec![0u8; STREAM_READ_STEP];
    while needed > 0 {
        let to_read = needed.min(scratch.len());
        let n = stream.read(&mut scratch[..to_read]).await.map_err(|err| {
            StorageError::Transient(format!("failed reading source stream for '{path}': {err}"))
        })?;
        if n == 0 {
            return Err(StorageError::VerificationMismatch {
                path: path.clone(),
                expected: format!("{total_size} bytes"),
                actual: format!("{current_stream_offset} bytes (source truncated during read)"),
            });
        }
        let slice = &scratch[..n];
        out.extend_from_slice(slice);
        if let Some(ref mut h) = hasher {
            h.update(slice);
        }
        needed -= n;
        current_stream_offset = current_stream_offset.saturating_add(n as u64);
    }
    Ok(())
}

async fn skip_stream_bytes(
    stream: &mut BoxAsyncRead,
    mut to_skip: u64,
    mut hasher: Option<&mut QuickXorHash>,
    path: &RelPath,
    total_size: u64,
    mut current_stream_offset: u64,
) -> Result<(), StorageError> {
    let mut scratch = vec![0u8; STREAM_READ_STEP];
    while to_skip > 0 {
        let step = usize::try_from(to_skip)
            .unwrap_or(scratch.len())
            .min(scratch.len());
        let n = stream.read(&mut scratch[..step]).await.map_err(|err| {
            StorageError::Transient(format!(
                "failed advancing source stream for '{path}': {err}"
            ))
        })?;
        if n == 0 {
            return Err(StorageError::VerificationMismatch {
                path: path.clone(),
                expected: format!("{total_size} bytes"),
                actual: format!("{current_stream_offset} bytes (source truncated during resume)"),
            });
        }
        if let Some(ref mut h) = hasher {
            h.update(&scratch[..n]);
        }
        to_skip -= n as u64;
        current_stream_offset = current_stream_offset.saturating_add(n as u64);
    }
    Ok(())
}

async fn advance_upload_window(
    window_start: &mut u64,
    pending_bytes: &mut Bytes,
    stream: &mut BoxAsyncRead,
    hasher: Option<&mut QuickXorHash>,
    target_offset: u64,
    path: &RelPath,
    total_size: u64,
) -> Result<(), StorageError> {
    debug_assert!(target_offset >= *window_start);
    let delta = target_offset - *window_start;
    let buffered_len = pending_bytes.len() as u64;
    if delta <= buffered_len {
        let advance_len = usize::try_from(delta).expect("delta <= pending_bytes.len() fits usize");
        pending_bytes.advance(advance_len);
        *window_start = target_offset;
        return Ok(());
    }

    let buffered_end = *window_start + buffered_len;
    *pending_bytes = Bytes::new();
    let extra_skip = target_offset - buffered_end;
    skip_stream_bytes(stream, extra_skip, hasher, path, total_size, buffered_end).await?;
    *window_start = target_offset;
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn adaptive_chunk_sizer_steps_down_by_halves_to_min_floor() {
        let mut sizer = AdaptiveChunkSizer::default();
        assert_eq!(sizer.current_bytes(), 32 * UPLOAD_CHUNK_ALIGNMENT);
        assert_eq!(sizer.min_bytes(), 4 * UPLOAD_CHUNK_ALIGNMENT);

        assert_eq!(sizer.on_throttle_or_failure(), 16 * UPLOAD_CHUNK_ALIGNMENT);
        assert_eq!(sizer.on_throttle_or_failure(), 8 * UPLOAD_CHUNK_ALIGNMENT);
        assert_eq!(sizer.on_throttle_or_failure(), 4 * UPLOAD_CHUNK_ALIGNMENT);
        // Floor holds at 4 * 320 KiB = 1.28 MiB.
        assert_eq!(sizer.on_throttle_or_failure(), 4 * UPLOAD_CHUNK_ALIGNMENT);
        assert_eq!(sizer.current_bytes(), MIN_ADAPTIVE_CHUNK_SIZE);
    }

    #[test]
    fn validate_upload_chunk_size_enforces_320kib_multiples_and_bounds() {
        assert_eq!(
            validate_upload_chunk_size(UPLOAD_CHUNK_ALIGNMENT).unwrap(),
            1
        );
        assert_eq!(
            validate_upload_chunk_size(DEFAULT_UPLOAD_CHUNK_SIZE).unwrap(),
            32
        );
        assert_eq!(
            validate_upload_chunk_size(MAX_UPLOAD_CHUNK_UNITS * UPLOAD_CHUNK_ALIGNMENT).unwrap(),
            MAX_UPLOAD_CHUNK_UNITS
        );
        assert!(validate_upload_chunk_size(0).is_err());
        assert!(validate_upload_chunk_size(UPLOAD_CHUNK_ALIGNMENT - 1).is_err());
        assert!(validate_upload_chunk_size(UPLOAD_CHUNK_ALIGNMENT + 1).is_err());
        assert!(
            validate_upload_chunk_size((MAX_UPLOAD_CHUNK_UNITS + 1) * UPLOAD_CHUNK_ALIGNMENT)
                .is_err()
        );
    }

    #[test]
    fn parse_next_expected_offset_handles_single_bounded_multi_and_invalid_ranges() {
        assert_eq!(parse_next_expected_offset(&[], 1_000_000).unwrap(), None);
        assert_eq!(
            parse_next_expected_offset(&["0-".to_owned()], 1_000_000).unwrap(),
            Some(0)
        );
        assert_eq!(
            parse_next_expected_offset(&["327680-".to_owned()], 1_000_000).unwrap(),
            Some(327_680)
        );
        assert_eq!(
            parse_next_expected_offset(
                &["655360-983039".to_owned(), "327680-655359".to_owned()],
                1_000_000
            )
            .unwrap(),
            Some(327_680)
        );
        // Reject malformed or out-of-bounds ranges.
        assert!(parse_next_expected_offset(&["327680".to_owned()], 1_000_000).is_err());
        assert!(parse_next_expected_offset(&["1000000-".to_owned()], 1_000_000).is_err());
        assert!(parse_next_expected_offset(&["500-400".to_owned()], 1_000_000).is_err());
        assert!(parse_next_expected_offset(&["0-1000000".to_owned()], 1_000_000).is_err());
        assert!(parse_next_expected_offset(&["abc-".to_owned()], 1_000_000).is_err());
    }

    #[test]
    fn format_content_range_formats_valid_ranges_and_rejects_invalid() {
        assert_eq!(
            format_content_range(0, 1, 1).unwrap().to_str().unwrap(),
            "bytes 0-0/1"
        );
        assert_eq!(
            format_content_range(0, UPLOAD_CHUNK_ALIGNMENT, 700_000)
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes 0-327679/700000"
        );
        assert_eq!(
            format_content_range(655_360, 44_640, 700_000)
                .unwrap()
                .to_str()
                .unwrap(),
            "bytes 655360-699999/700000"
        );
        assert!(format_content_range(0, 0, 100).is_err());
        assert!(format_content_range(90, 20, 100).is_err());
    }

    proptest! {
        #[test]
        fn proptest_adaptive_chunk_plan_always_aligns_non_final_chunks_to_320kib_and_covers_exact_total(
            total_size in 1u64..(40 * 1024 * 1024),
            initial_units in 1usize..=64,
            throttle_steps in prop::collection::vec(any::<bool>(), 0..32),
        ) {
            let mut sizer = AdaptiveChunkSizer::new(initial_units * UPLOAD_CHUNK_ALIGNMENT)
                .expect("valid initial chunk size");
            let mut offset = 0u64;
            let mut step_idx = 0usize;

            while offset < total_size {
                if step_idx < throttle_steps.len() && throttle_steps[step_idx] {
                    let shrunk = sizer.on_throttle_or_failure();
                    prop_assert_eq!(shrunk % UPLOAD_CHUNK_ALIGNMENT, 0);
                    prop_assert!(shrunk >= sizer.min_bytes());
                }
                step_idx += 1;

                let remaining = total_size - offset;
                let chunk_len = sizer.next_chunk_len(remaining);
                prop_assert!(chunk_len > 0);
                prop_assert!((chunk_len as u64) <= remaining);

                if offset + (chunk_len as u64) < total_size {
                    prop_assert_eq!(chunk_len % UPLOAD_CHUNK_ALIGNMENT, 0);
                }
                let header = format_content_range(offset, chunk_len, total_size)
                    .expect("valid Content-Range");
                prop_assert!(header.to_str().unwrap().starts_with("bytes "));
                offset += chunk_len as u64;
            }
            prop_assert_eq!(offset, total_size);
        }
    }
}
