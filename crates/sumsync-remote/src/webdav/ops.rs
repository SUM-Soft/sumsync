//! [`StorageEndpoint`] implementation for [`WebDavEndpoint`] (`docs/specs/remote.md` §8.3,
//! §8.4.2).

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::Bytes;
use opendal::Operator;
use sumsync_model::{
    ContentHash, DirectoryPruneDecision, EndpointSnapshot, EntryKind, ExpectedEntryState,
    FileEntry, HashAlgorithm, RelPath, RootInfo, ScanIssue, VerifyPolicy,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, ContentHasher, PreCommitHook, ResumeContext, ScanOptions,
    ScanResult, StorageEndpoint, StorageError, WriteReceipt, is_matching_temp_file, temp_file_name,
};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::sync::mpsc;

use super::http::{HttpRequestOverrides, with_http_context};
use super::{
    WebDavEndpoint, entry_from_metadata, map_webdav_error, strong_if_match_value,
    verify_expected_state,
};
use crate::common::{is_system_scan_entry, normalize_sibling_names, probe_case_sensitivity};

/// Bounded streaming chunk size (`64 KiB`).
const STREAM_CHUNK_SIZE: usize = 64 * 1024;
/// Bounded in-flight chunk channel capacity for `read_stream`.
const READER_CAPACITY: usize = 8;

/// Job-scoped reserved probe suffixes for the atomic `MOVE Overwrite: T` probe (§8.3.2).
const ATOMIC_PROBE_SRC_SUFFIX: &str = "atomprobe-src";
const ATOMIC_PROBE_DST_SUFFIX: &str = "atomprobe-dst";
const ATOMIC_PROBE_SRC_MARKER: &[u8] = b"sumsync-atomic-src";
const ATOMIC_PROBE_DST_MARKER: &[u8] = b"sumsync-atomic-dst";

// ============================================================================
// Bounded streaming reader
// ============================================================================

struct WebDavStreamReader {
    rx: mpsc::Receiver<Result<Bytes, StorageError>>,
    buf: Bytes,
    pos: usize,
    done: bool,
}

impl AsyncRead for WebDavStreamReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.pos < this.buf.len() {
                let avail = this.buf.len() - this.pos;
                let n = avail.min(buf.remaining());
                buf.put_slice(&this.buf[this.pos..this.pos + n]);
                this.pos += n;
                return Poll::Ready(Ok(()));
            }
            if this.done {
                return Poll::Ready(Ok(()));
            }
            match this.rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    this.buf = chunk;
                    this.pos = 0;
                }
                Poll::Ready(Some(Err(err))) => {
                    this.done = true;
                    this.buf = Bytes::new();
                    this.pos = 0;
                    return Poll::Ready(Err(io::Error::other(err.to_string())));
                }
                Poll::Ready(None) => {
                    this.done = true;
                    this.buf = Bytes::new();
                    this.pos = 0;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

// ============================================================================
// Helper routines
// ============================================================================

/// Returns `dir` with a trailing `/` (unless empty/root, which becomes `"/"`).
fn dir_wire_path(path: &str) -> String {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        format!("{trimmed}/")
    }
}

/// Extracts the single entry segment name from a WebDAV listing entry path relative to `parent`.
fn entry_segment_name<'a>(entry_path: &'a str, parent_wire: &str) -> Option<&'a str> {
    let stripped_entry = entry_path.trim_matches('/');
    let stripped_parent = parent_wire.trim_matches('/');
    let rel = if stripped_parent.is_empty() {
        stripped_entry
    } else {
        stripped_entry
            .strip_prefix(stripped_parent)?
            .strip_prefix('/')?
    };
    if rel.is_empty() || rel.contains('/') {
        return None;
    }
    Some(rel)
}

/// Dynamically probes atomic `PUT` temp + `MOVE Overwrite: T` (§8.3.2).
///
/// Always cleans up both probe files in a finally-style cleanup step before returning.
async fn probe_atomic_move_overwrite(endpoint: &WebDavEndpoint, op: &Operator) -> bool {
    let (Ok(src), Ok(dst)) = (
        RelPath::new(temp_file_name(&endpoint.job8, ATOMIC_PROBE_SRC_SUFFIX)),
        RelPath::new(temp_file_name(&endpoint.job8, ATOMIC_PROBE_DST_SUFFIX)),
    ) else {
        return false;
    };

    let src_wire = src.as_str().to_owned();
    let dst_wire = dst.as_str().to_owned();

    let verified = run_atomic_move_probe(op, &src_wire, &dst_wire).await;

    // Guaranteed cleanup regardless of probe outcome.
    let _ = with_http_context(HttpRequestOverrides::default(), op.delete(&src_wire)).await;
    let _ = with_http_context(HttpRequestOverrides::default(), op.delete(&dst_wire)).await;
    verified
}

async fn run_atomic_move_probe(op: &Operator, src_wire: &str, dst_wire: &str) -> bool {
    let (w1, _) = with_http_context(
        HttpRequestOverrides::default(),
        op.write(src_wire, Bytes::from_static(ATOMIC_PROBE_SRC_MARKER)),
    )
    .await;
    if w1.is_err() {
        return false;
    }

    let (w2, _) = with_http_context(
        HttpRequestOverrides::default(),
        op.write(dst_wire, Bytes::from_static(ATOMIC_PROBE_DST_MARKER)),
    )
    .await;
    if w2.is_err() {
        return false;
    }

    // Issue MOVE with Overwrite: T and verify status is 201 Created or 204 No Content.
    let (mv, cap) = with_http_context(
        HttpRequestOverrides {
            if_match: None,
            if_none_match: None,
            overwrite: Some("T"),
        },
        op.rename(src_wire, dst_wire),
    )
    .await;
    if mv.is_err() {
        return false;
    }
    if !matches!(cap.last_status, Some(201 | 204)) {
        return false;
    }

    // Destination MUST contain the source marker bytes.
    let (read_res, _) = with_http_context(HttpRequestOverrides::default(), op.read(dst_wire)).await;
    let Ok(buf) = read_res else {
        return false;
    };
    if buf.to_bytes().as_ref() != ATOMIC_PROBE_SRC_MARKER {
        return false;
    }

    // Source MUST no longer exist.
    let (stat_src, _) = with_http_context(HttpRequestOverrides::default(), op.stat(src_wire)).await;
    matches!(stat_src, Err(err) if err.kind() == opendal::ErrorKind::NotFound)
}

async fn stat_wire(
    op: &Operator,
    path: &RelPath,
    wire: &str,
    is_dir_hint: bool,
) -> Result<Option<FileEntry>, StorageError> {
    let (res, cap) = with_http_context(HttpRequestOverrides::default(), op.stat(wire)).await;
    match res {
        Ok(meta) => Ok(Some(entry_from_metadata(
            path,
            &meta,
            cap.last_etag.as_deref(),
        ))),
        Err(err)
            if (err.kind() == opendal::ErrorKind::NotFound
                || matches!(cap.last_status, Some(301 | 308)))
                && !is_dir_hint =>
        {
            // Try trailing `/` in case the server requires a trailing slash for collections
            // (e.g., Apache mod_dav redirects `PROPFIND /dir` -> `301 /dir/`).
            let dir_wire = dir_wire_path(wire);
            let (dir_res, dir_cap) =
                with_http_context(HttpRequestOverrides::default(), op.stat(&dir_wire)).await;
            match dir_res {
                Ok(meta) if meta.is_dir() => Ok(Some(entry_from_metadata(
                    path,
                    &meta,
                    dir_cap.last_etag.as_deref(),
                ))),
                Ok(_) => Ok(None),
                Err(e) if e.kind() == opendal::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(map_webdav_error(&e, &dir_cap, Some(path), false)),
            }
        }
        Err(err) if err.kind() == opendal::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(map_webdav_error(&err, &cap, Some(path), false)),
    }
}

async fn ensure_parent_dirs(
    op: &Operator,
    wire_path: &str,
    rel: &RelPath,
) -> Result<(), StorageError> {
    if let Some((parent, _)) = wire_path.rsplit_once('/') {
        let dir = dir_wire_path(parent);
        if dir != "/" {
            let (res, cap) =
                with_http_context(HttpRequestOverrides::default(), op.create_dir(&dir)).await;
            if let Err(err) = res {
                let mapped = map_webdav_error(&err, &cap, Some(rel), false);
                // Ignore already-exists / 405 Method Not Allowed on MKCOL for existing collections.
                if !matches!(cap.last_status, Some(405)) {
                    return Err(mapped);
                }
            }
        }
    }
    Ok(())
}

async fn read_all_with_hash(
    mut stream: BoxAsyncRead,
    total_size: u64,
    _on_checkpoint: &mut CheckpointCallback,
) -> Result<(Bytes, ContentHash), StorageError> {
    let mut hasher = ContentHasher::new(HashAlgorithm::Blake3);
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    let mut collected = bytes::BytesMut::new();
    let mut bytes_written: u64 = 0;

    loop {
        let n = stream.read(&mut buf).await.map_err(|err| {
            StorageError::Transient(format!("error reading source stream: {err}"))
        })?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        hasher.update(chunk);
        collected.extend_from_slice(chunk);
        bytes_written = bytes_written.saturating_add(n as u64);
    }

    if bytes_written != total_size {
        return Err(StorageError::VerificationMismatch {
            path: RelPath::new("stream").unwrap_or_else(|_| unreachable!()),
            expected: format!("{total_size} bytes"),
            actual: format!("{bytes_written} bytes"),
        });
    }

    Ok((collected.freeze(), hasher.finalize()))
}

// ============================================================================
// StorageEndpoint implementation
// ============================================================================

#[async_trait]
#[allow(clippy::too_many_lines)]
impl StorageEndpoint for WebDavEndpoint {
    fn id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> sumsync_model::EndpointCapabilities {
        self.capabilities_snapshot()
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        let op = self.operator().await?;

        // 1. Verify root reachability via `op.list("/")` (real PROPFIND Depth: 1; OpenDAL
        //    short-circuits `op.stat("/")` locally without hitting the server!).
        //    NOTE: `opendal-service-webdav`'s `WebdavLister` also turns HTTP 404 on a trailing-`/`
        //    path into `Ok(vec![])`, so we explicitly inspect `cap.last_status` (**I8**).
        let (list_res, cap) =
            with_http_context(HttpRequestOverrides::default(), op.list("/")).await;
        if let Err(err) = list_res {
            return Err(map_webdav_error(&err, &cap, None, true));
        }
        if cap.last_status == Some(404) {
            return Err(StorageError::RootUnavailable(format!(
                "WebDAV root '{}' does not exist (HTTP 404)",
                self.normalized_root
            )));
        }
        if let Some(status) = cap.last_status
            && status >= 400
        {
            return Err(crate::common::classify_remote_failure(
                crate::common::RemoteFailureKind::from_http_status(status),
                format!(
                    "HTTP {status} probing WebDAV root '{}'",
                    self.normalized_root
                ),
                None,
                cap.last_retry_after_secs,
            ));
        }

        // 2. Dynamic case-sensitivity probe (§8.3.1, Invariant I6).
        let case_mode = probe_case_sensitivity(self, &self.job_id).await;
        self.set_case_folding(case_mode);

        // 3. Dynamic atomic `PUT` temp + `MOVE Overwrite: T` probe (§8.3.2).
        let atomic_ok = probe_atomic_move_overwrite(self, op).await;
        self.set_atomic_rename(atomic_ok);

        let fingerprint = format!(
            "webdav:{}:{}",
            self.config.endpoint_url.trim_end_matches('/'),
            self.normalized_root
        );
        self.set_root_fingerprint(fingerprint.clone());

        Ok(RootInfo {
            fingerprint,
            root_id: None,
        })
    }

    async fn scan(&self, cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        self.scan_with_options(cursor, &ScanOptions::default())
            .await
    }

    async fn scan_with_options(
        &self,
        _cursor: Option<&str>,
        options: &ScanOptions,
    ) -> Result<ScanResult, StorageError> {
        let op = self.operator().await?;

        let mut entries: BTreeMap<RelPath, FileEntry> = BTreeMap::new();
        let mut issues: Vec<ScanIssue> = Vec::new();
        let mut pruned_excluded_dirs: BTreeSet<RelPath> = BTreeSet::new();
        let mut new_raw_rel = std::collections::HashMap::new();

        // BFS queue of `(nfc_parent, raw_wire_parent)`.
        let mut stack: Vec<(Option<RelPath>, String)> = vec![(None, "/".to_owned())];

        while let Some((nfc_parent, raw_parent_wire)) = stack.pop() {
            let (list_res, list_cap) =
                with_http_context(HttpRequestOverrides::default(), op.list(&raw_parent_wire)).await;

            let raw_entries = match list_res {
                Ok(list) => {
                    // `WebdavLister` turns HTTP 404 on trailing-`/` paths into `Ok(vec![])`;
                    // fail closed on a missing root (**I8**).
                    if nfc_parent.is_none() && list_cap.last_status == Some(404) {
                        return Err(StorageError::RootUnavailable(format!(
                            "WebDAV root '{}' does not exist (HTTP 404)",
                            self.normalized_root
                        )));
                    }
                    if nfc_parent.is_none()
                        && let Some(status) = list_cap.last_status
                        && status >= 400
                    {
                        return Err(crate::common::classify_remote_failure(
                            crate::common::RemoteFailureKind::from_http_status(status),
                            format!(
                                "HTTP {status} listing WebDAV root '{}'",
                                self.normalized_root
                            ),
                            None,
                            list_cap.last_retry_after_secs,
                        ));
                    }
                    list
                }
                Err(err) => {
                    let mapped = map_webdav_error(
                        &err,
                        &list_cap,
                        nfc_parent.as_ref(),
                        nfc_parent.is_none(),
                    );
                    if let (Some(parent_rel), StorageError::PermissionDenied(reason)) =
                        (nfc_parent.as_ref(), &mapped)
                    {
                        // **I10**: unreadable subtree barrier — record and continue siblings.
                        issues.push(ScanIssue::PermissionDenied {
                            path: parent_rel.clone(),
                            is_directory: true,
                            message: reason.clone(),
                        });
                        continue;
                    }
                    return Err(mapped);
                }
            };

            // Filter self-entry and system folders/temp prefixes, keeping metadata keyed by raw name.
            let mut by_raw_name: BTreeMap<String, opendal::Entry> = BTreeMap::new();
            for item in raw_entries {
                let item_path = item.path();
                let Some(raw_seg) = entry_segment_name(item_path, &raw_parent_wire) else {
                    continue;
                };
                if is_system_scan_entry(raw_seg, &self.version_folder) {
                    continue;
                }
                by_raw_name.insert(raw_seg.to_owned(), item);
            }

            let normalized = normalize_sibling_names(by_raw_name.keys());
            // Prefix nested `ScanIssue` paths with `nfc_parent` so collisions and invalid names
            // in subdirectories protect the exact nested path (**I2** / **I11**).
            for issue in normalized.issues {
                let prefixed = match (&nfc_parent, issue) {
                    (
                        Some(parent),
                        ScanIssue::NormalizationCollision {
                            normalized_path,
                            raw_names,
                        },
                    ) => {
                        let full_norm = parent.join(&normalized_path).unwrap_or(normalized_path);
                        ScanIssue::NormalizationCollision {
                            normalized_path: full_norm,
                            raw_names,
                        }
                    }
                    (Some(parent), ScanIssue::InvalidLocalPath { raw_path, reason }) => {
                        ScanIssue::InvalidLocalPath {
                            raw_path: format!("{}/{raw_path}", parent.as_str()),
                            reason,
                        }
                    }
                    (_, other) => other,
                };
                issues.push(prefixed);
            }

            for (nfc_seg, raw_seg) in normalized.unique {
                let Some(item) = by_raw_name.remove(&raw_seg) else {
                    continue;
                };
                let rel_path = match &nfc_parent {
                    Some(parent) => match parent.join(&nfc_seg) {
                        Ok(p) => p,
                        Err(err) => {
                            issues.push(ScanIssue::InvalidLocalPath {
                                raw_path: format!("{}/{raw_seg}", parent.as_str()),
                                reason: err.to_string(),
                            });
                            continue;
                        }
                    },
                    None => nfc_seg.clone(),
                };

                let raw_rel_str = if raw_parent_wire == "/" {
                    raw_seg.clone()
                } else {
                    format!("{}/{}", raw_parent_wire.trim_matches('/'), raw_seg)
                };
                if raw_rel_str != rel_path.as_str() {
                    new_raw_rel.insert(rel_path.clone(), raw_rel_str.clone());
                }

                let meta = item.metadata();
                let entry = entry_from_metadata(&rel_path, meta, None);
                let is_dir = entry.kind == EntryKind::Directory;
                entries.insert(rel_path.clone(), entry);

                if is_dir {
                    if let Some(rules) = options.prune_rules.as_ref() {
                        match rules.classify_directory_prune(&rel_path) {
                            DirectoryPruneDecision::Traverse => {}
                            DirectoryPruneDecision::PruneSystemExcluded => continue,
                            DirectoryPruneDecision::PruneUserExcluded => {
                                pruned_excluded_dirs.insert(rel_path);
                                continue;
                            }
                        }
                    }
                    stack.push((Some(rel_path), dir_wire_path(&raw_rel_str)));
                }
            }
        }

        // Replace sparse raw_rel overrides with the freshly scanned state.
        self.write_state().raw_rel = new_raw_rel;

        Ok(ScanResult::Full {
            snapshot: EndpointSnapshot {
                entries,
                issues,
                pruned_excluded_dirs,
            },
            new_cursor: None,
        })
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        let op = self.operator().await?;
        let wire = self.wire_path(path);
        stat_wire(op, path, &wire, false).await
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        let op = self.operator().await?;
        let wire = self.wire_path(path);
        // Fetch content length first so bounded range reads never overshoot EOF (opendal::Reader
        // treats `end > total_size` as an unexpected short-read error).
        let (stat_res, stat_cap) =
            with_http_context(HttpRequestOverrides::default(), op.stat(&wire)).await;
        let meta = stat_res.map_err(|err| map_webdav_error(&err, &stat_cap, Some(path), false))?;
        let total_size = meta.content_length();

        let (reader_res, cap) =
            with_http_context(HttpRequestOverrides::default(), op.reader(&wire)).await;
        let reader = reader_res.map_err(|err| map_webdav_error(&err, &cap, Some(path), false))?;

        let (tx, rx) = mpsc::channel::<Result<Bytes, StorageError>>(READER_CAPACITY);
        let path_owned = path.clone();

        tokio::spawn(async move {
            let mut pos = offset;
            while pos < total_size {
                let end = pos.saturating_add(STREAM_CHUNK_SIZE as u64).min(total_size);
                let (res, cap) =
                    with_http_context(HttpRequestOverrides::default(), reader.read(pos..end)).await;
                match res {
                    Ok(buf) => {
                        let bytes = buf.to_bytes();
                        if bytes.is_empty() {
                            break;
                        }
                        pos = pos.saturating_add(bytes.len() as u64);
                        if tx.send(Ok(bytes)).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        if cap.last_status == Some(416) {
                            break;
                        }
                        let _ = tx
                            .send(Err(map_webdav_error(&err, &cap, Some(&path_owned), false)))
                            .await;
                        break;
                    }
                }
            }
        });

        Ok(Box::pin(WebDavStreamReader {
            rx,
            buf: Bytes::new(),
            pos: 0,
            done: false,
        }))
    }

    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        _mtime_ms: i64,
        stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        _resume_ctx: Option<ResumeContext>,
        on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        let op = self.operator().await?;
        let caps = self.capabilities_snapshot();
        let target_wire = self.wire_path(path);
        let temp_rel = self.temp_rel_path(op_id)?;
        let temp_wire = temp_rel.as_str().to_owned();

        // 1. Pre-check expected_target if provided.
        let mut target_strong_etag: Option<String> = None;
        if let Some(expected) = expected_target {
            let actual = stat_wire(op, path, &target_wire, false).await?;
            verify_expected_state(path, expected, actual.as_ref(), &caps)?;
            target_strong_etag = strong_if_match_value(
                expected
                    .etag
                    .as_deref()
                    .or_else(|| actual.as_ref().and_then(|e| e.etag.as_deref())),
            );
        }

        let mut on_checkpoint = on_checkpoint;
        // 2. Read stream into Bytes while computing streaming Blake3 & verifying exact byte count.
        let (payload, stream_hash) =
            match read_all_with_hash(stream, total_size, &mut on_checkpoint).await {
                Ok(v) => v,
                Err(StorageError::VerificationMismatch {
                    expected, actual, ..
                }) => {
                    return Err(StorageError::VerificationMismatch {
                        path: path.clone(),
                        expected,
                        actual,
                    });
                }
                Err(err) => return Err(err),
            };
        let bytes_written = payload.len() as u64;

        // 3. Ensure parent collection exists before staging / commit.
        ensure_parent_dirs(op, &target_wire, path).await?;

        if caps.supports_atomic_rename {
            // --- Atomic path: PUT temp -> before_commit -> optional VerifyReadBack -> MOVE Overwrite ---
            let (w_res, w_cap) = with_http_context(
                HttpRequestOverrides::default(),
                op.write(&temp_wire, payload),
            )
            .await;
            if let Err(err) = w_res {
                let _ =
                    with_http_context(HttpRequestOverrides::default(), op.delete(&temp_wire)).await;
                return Err(map_webdav_error(&err, &w_cap, Some(path), false));
            }

            // Strictly after source EOF and BEFORE final MOVE commit (**I12**).
            let source_hash = match before_commit.run().await {
                Ok(h) => h.unwrap_or_else(|| stream_hash.clone()),
                Err(err) => {
                    let _ =
                        with_http_context(HttpRequestOverrides::default(), op.delete(&temp_wire))
                            .await;
                    return Err(err);
                }
            };

            if verify == VerifyPolicy::VerifyReadBack {
                let readback = self.compute_temp_hash(op_id, path, source_hash.alg).await;
                match readback {
                    Ok(actual_hash) if actual_hash == source_hash => {}
                    Ok(actual_hash) => {
                        let _ = with_http_context(
                            HttpRequestOverrides::default(),
                            op.delete(&temp_wire),
                        )
                        .await;
                        return Err(StorageError::VerificationMismatch {
                            path: path.clone(),
                            expected: source_hash.value,
                            actual: actual_hash.value,
                        });
                    }
                    Err(err) => {
                        let _ = with_http_context(
                            HttpRequestOverrides::default(),
                            op.delete(&temp_wire),
                        )
                        .await;
                        return Err(err);
                    }
                }
            }

            let overwrite = match expected_target {
                Some(e) if !e.exists => "F",
                _ => "T",
            };
            let (mv_res, mv_cap) = with_http_context(
                HttpRequestOverrides {
                    if_match: None,
                    if_none_match: None,
                    overwrite: Some(overwrite),
                },
                op.rename(&temp_wire, &target_wire),
            )
            .await;
            if let Err(err) = mv_res {
                let _ =
                    with_http_context(HttpRequestOverrides::default(), op.delete(&temp_wire)).await;
                return Err(map_webdav_error(&err, &mv_cap, Some(path), false));
            }
        } else {
            // --- Non-atomic fallback: before_commit -> direct PUT (If-Match) -> optional VerifyReadBack ---
            // Avoids a redundant temp upload on non-atomic endpoints; `before_commit` still runs
            // strictly after source EOF and before target overwrite (**I12**).
            let source_hash = before_commit
                .run()
                .await?
                .unwrap_or_else(|| stream_hash.clone());

            let put_overrides = HttpRequestOverrides {
                if_match: target_strong_etag,
                if_none_match: None,
                overwrite: None,
            };
            let (put_res, put_cap) =
                with_http_context(put_overrides, op.write(&target_wire, payload)).await;
            if let Err(err) = put_res {
                return Err(map_webdav_error(&err, &put_cap, Some(path), false));
            }

            if verify == VerifyPolicy::VerifyReadBack {
                let actual_hash = self.compute_hash(path, source_hash.alg).await?;
                if actual_hash != source_hash {
                    return Err(StorageError::VerificationMismatch {
                        path: path.clone(),
                        expected: source_hash.value,
                        actual: actual_hash.value,
                    });
                }
            }
        }

        // Capture fresh post-write server Last-Modified and ETag so preserves_mtime = false
        // converges with 0 actions on immediate re-plan (**I1**).
        let entry = stat_wire(op, path, &target_wire, false)
            .await?
            .ok_or_else(|| {
                StorageError::Transient(format!(
                    "WebDAV file '{path}' vanished immediately after write"
                ))
            })?;

        let verified_hash = match verify {
            VerifyPolicy::SizeOnly => None,
            VerifyPolicy::StreamHash | VerifyPolicy::VerifyReadBack => Some(stream_hash),
        };

        Ok(WriteReceipt {
            entry,
            bytes_written,
            verified_hash,
        })
    }

    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
        let op = self.operator().await?;
        let dir_wire = dir_wire_path(&self.wire_path(path));
        let (res, cap) =
            with_http_context(HttpRequestOverrides::default(), op.create_dir(&dir_wire)).await;
        if let Err(err) = res {
            if matches!(cap.last_status, Some(405)) {
                return Ok(());
            }
            return Err(map_webdav_error(&err, &cap, Some(path), false));
        }
        Ok(())
    }

    async fn create_symlink(
        &self,
        _path: &RelPath,
        _target: &str,
        _expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        Err(StorageError::Unsupported {
            endpoint: self.id.clone(),
            op: "create_symlink".to_owned(),
        })
    }

    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        let op = self.operator().await?;
        let caps = self.capabilities_snapshot();
        let from_wire = self.wire_path(from);
        let to_wire = self.wire_path(to);

        let src_actual = stat_wire(op, from, &from_wire, false).await?;
        verify_expected_state(from, expected_source, src_actual.as_ref(), &caps)?;

        let dst_actual = stat_wire(op, to, &to_wire, false).await?;
        verify_expected_state(to, expected_target, dst_actual.as_ref(), &caps)?;

        let is_dir = src_actual
            .as_ref()
            .is_some_and(|e| e.kind == EntryKind::Directory);
        // `opendal::Operator::rename` rejects trailing-`/` paths with `IsADirectory`, so pass
        // normalized paths without a trailing slash for both files and collections.
        let move_from = from_wire.trim_end_matches('/').to_owned();
        let move_to = to_wire.trim_end_matches('/').to_owned();

        ensure_parent_dirs(op, &to_wire, to).await?;

        // Never send `If-Match` for collections: servers (Nextcloud/SabreDAV/Apache mod_dav)
        // rotate a directory's ETag whenever child entries change earlier in the same run.
        let if_match = if is_dir {
            None
        } else {
            strong_if_match_value(
                expected_source
                    .etag
                    .as_deref()
                    .or_else(|| src_actual.as_ref().and_then(|e| e.etag.as_deref())),
            )
        };
        let overwrite = if expected_target.exists { "T" } else { "F" };
        let (res, cap) = with_http_context(
            HttpRequestOverrides {
                if_match,
                if_none_match: None,
                overwrite: Some(overwrite),
            },
            op.rename(&move_from, &move_to),
        )
        .await;
        res.map_err(|err| map_webdav_error(&err, &cap, Some(to), false))?;

        self.forget_raw_rel(from);

        let stat_target = if is_dir {
            dir_wire_path(&to_wire)
        } else {
            to_wire
        };
        stat_wire(op, to, &stat_target, is_dir)
            .await?
            .ok_or_else(|| {
                StorageError::Transient(format!(
                    "WebDAV entry '{to}' vanished immediately after MOVE"
                ))
            })
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        let op = self.operator().await?;
        let caps = self.capabilities_snapshot();
        let wire = self.wire_path(path);

        let actual = stat_wire(op, path, &wire, false).await?;
        verify_expected_state(path, expected, actual.as_ref(), &caps)?;

        let Some(entry) = actual else {
            self.forget_raw_rel(path);
            return Ok(());
        };

        let delete_wire = if entry.kind == EntryKind::Directory {
            let dir_wire = dir_wire_path(&wire);
            // RFC 4918 §9.6.1 collection DELETE is `Depth: infinity`: verify the directory is
            // empty first so we never recursively delete concurrent or I10-protected descendants.
            let (list_res, list_cap) =
                with_http_context(HttpRequestOverrides::default(), op.list(&dir_wire)).await;
            let children =
                list_res.map_err(|err| map_webdav_error(&err, &list_cap, Some(path), false))?;
            let has_child = children
                .iter()
                .any(|item| entry_segment_name(item.path(), &dir_wire).is_some());
            if has_child {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: "refusing to delete non-empty WebDAV directory".to_owned(),
                });
            }
            dir_wire
        } else {
            wire
        };
        let if_match = if entry.kind == EntryKind::Directory {
            None
        } else {
            strong_if_match_value(expected.etag.as_deref().or(entry.etag.as_deref()))
        };

        let (res, cap) = with_http_context(
            HttpRequestOverrides {
                if_match,
                if_none_match: None,
                overwrite: None,
            },
            op.delete(&delete_wire),
        )
        .await;
        match res {
            Ok(()) => {
                self.forget_raw_rel(path);
                Ok(())
            }
            Err(err) if err.kind() == opendal::ErrorKind::NotFound => {
                self.forget_raw_rel(path);
                Ok(())
            }
            Err(err) => Err(map_webdav_error(&err, &cap, Some(path), false)),
        }
    }

    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        let op = self.operator().await?;
        let (list_res, list_cap) =
            with_http_context(HttpRequestOverrides::default(), op.list("/")).await;
        let entries = match list_res {
            Ok(list) => list,
            Err(err) => return Err(map_webdav_error(&err, &list_cap, None, true)),
        };

        let mut removed = 0usize;
        for entry in entries {
            let Some(name) = entry_segment_name(entry.path(), "/") else {
                continue;
            };
            if is_matching_temp_file(name, &self.job8, op_id_filter) {
                let (del_res, _) =
                    with_http_context(HttpRequestOverrides::default(), op.delete(name)).await;
                if del_res.is_ok() {
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    async fn compute_hash(
        &self,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        let mut reader = self.read_stream(path, 0).await?;
        let mut hasher = ContentHasher::new(alg);
        let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
        loop {
            let n = reader.read(&mut buf).await.map_err(|err| {
                StorageError::Transient(format!("error hashing WebDAV file '{path}': {err}"))
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hasher.finalize())
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        _path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        let temp_rel = self.temp_rel_path(op_id)?;
        self.compute_hash(&temp_rel, alg).await
    }
}
