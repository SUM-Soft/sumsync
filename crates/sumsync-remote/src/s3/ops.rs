//! [`StorageEndpoint`] implementation for [`S3Endpoint`] (`docs/specs/remote.md` §8.3, §8.4.3).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::poll_fn;
use std::io;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use futures_core::Stream as _;
use opendal::raw::oio::List as _;
use opendal::raw::{Access as _, OpList, normalize_path};
use opendal::{Metadata, Operator};
use sumsync_model::{
    ContentHash, DirectoryPruneDecision, EndpointCapabilities, EndpointSnapshot, EntryKind,
    ExpectedEntryState, FileEntry, HashAlgorithm, RelPath, RootInfo, ScanIssue, VerifyPolicy,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, ContentHasher, PreCommitHook, ResumeContext, ScanOptions,
    ScanResult, StorageEndpoint, StorageError, WriteReceipt, is_matching_temp_file, temp_file_name,
};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::sync::{Mutex, mpsc};

use super::http::{CapturedS3HttpResponse, S3HttpRequestOverrides, with_s3_http_context};
use super::sigv4::{
    SignedCopyObjectParams, SignedGetObjectParams, build_signed_copy_object_request,
    build_signed_get_object_request,
};
use super::{
    S3_MULTIPART_PART_SIZE, S3Endpoint, entry_from_metadata, map_s3_error, multipart_part_size_for,
    verify_expected_state,
};
use crate::common::{
    RemoteFailureKind, classify_remote_failure, format_http_transport_error, is_cancel_active,
    is_retryable_http_status, is_system_scan_entry, normalize_sibling_names,
    sleep_backoff_cancellable,
};
use crate::webdav::{
    etags_match, parse_content_range, parse_retry_after_secs, strong_if_match_value,
};

/// Bounded streaming chunk size (`64 KiB`).
const STREAM_CHUNK_SIZE: usize = 64 * 1024;
/// Bounded in-flight chunk channel capacity for `read_stream` (`<= 512 KiB` queued in channel,
/// strictly `<= 10 MiB` per worker per `docs/SPEC.md` §13).
const READER_CAPACITY: usize = 8;

const _: () = assert!(STREAM_CHUNK_SIZE * READER_CAPACITY <= 10 * 1024 * 1024);

// ============================================================================
// Bounded streaming reader
// ============================================================================

struct S3StreamReader {
    rx: mpsc::Receiver<Result<Bytes, StorageError>>,
    buf: Bytes,
    pos: usize,
    done: bool,
}

impl AsyncRead for S3StreamReader {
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
// Multipart abort guard (I4, I12)
// ============================================================================

/// Ensures an in-flight S3 multipart upload is aborted if `write_stream` is dropped/cancelled
/// before completion. Explicit error paths call [`Self::abort_now`] so `AbortMultipartUpload`
/// completes synchronously before returning `Err`.
struct MultipartAbortGuard {
    slot: Arc<Mutex<Option<opendal::Writer>>>,
    armed: bool,
}

impl MultipartAbortGuard {
    fn new(writer: opendal::Writer) -> Self {
        Self {
            slot: Arc::new(Mutex::new(Some(writer))),
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    async fn abort_now(&mut self) {
        self.armed = false;
        if let Some(mut writer) = self.slot.lock().await.take() {
            // Run AbortMultipartUpload inside an uncancellable cleanup scope so an active
            // cancel signal never short-circuits abort and leaks the multipart upload (**I4**).
            let _ = sumsync_storage::with_uncancellable_cleanup(with_s3_http_context(
                S3HttpRequestOverrides::default(),
                writer.abort(),
            ))
            .await;
        }
    }
}

impl Drop for MultipartAbortGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let slot = Arc::clone(&self.slot);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Some(mut writer) = slot.lock().await.take() {
                    let _ = sumsync_storage::with_uncancellable_cleanup(with_s3_http_context(
                        S3HttpRequestOverrides::default(),
                        writer.abort(),
                    ))
                    .await;
                }
            });
        }
    }
}

// ============================================================================
// Path & metadata helpers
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

fn synthetic_dir_entry(path: &RelPath) -> FileEntry {
    FileEntry {
        path: path.clone(),
        kind: EntryKind::Directory,
        size: 0,
        mtime_ms: 0,
        file_id: None,
        etag: None,
        ctag: None,
        hash: None,
        symlink_target: None,
        unix_mode: None,
    }
}

/// Probes S3 conditional `PutObject If-None-Match: *`, `PutObject If-Match`, and
/// `DeleteObject If-Match` enforcement using a CSPRNG nonce-scoped
/// `.sumsync.tmp.<job8>.condprobe-<nonce>` key with guaranteed cleanup
/// (`docs/specs/remote.md` §8.3.2, §8.4.3).
///
/// Returns `true` ONLY when ALL THREE conditional rejections (`412`/`409`) are enforced by the
/// server. Never fails `probe_root()`.
async fn probe_s3_conditionals(endpoint: &S3Endpoint, op: &Operator) -> bool {
    let mut nonce_bytes = [0u8; 16];
    if getrandom::fill(&mut nonce_bytes).is_err() {
        return false;
    }
    let mut nonce = String::with_capacity(32);
    for b in nonce_bytes {
        use std::fmt::Write as _;
        let _ = write!(nonce, "{b:02x}");
    }
    let probe_name = temp_file_name(&endpoint.job8, &format!("condprobe-{nonce}"));
    let Ok(probe_rel) = RelPath::new(probe_name) else {
        return false;
    };
    let wire = probe_rel.as_str().to_owned();
    let bogus_etag = format!("\"sumsync-condprobe-bogus-{nonce}\"");

    let (put1_res, put1_cap) = with_s3_http_context(
        S3HttpRequestOverrides::default(),
        op.write_with(&wire, Bytes::from_static(b"sumsync-condprobe-v1"))
            .if_not_exists(true),
    )
    .await;
    if put1_res.is_err() {
        // Best-effort cleanup if `put1` committed server-side before a transient error/timeout.
        let _ = with_s3_http_context(S3HttpRequestOverrides::default(), op.delete(&wire)).await;
        return false;
    }
    let mut latest_etag = strong_if_match_value(put1_cap.last_etag.as_deref());

    // Step 1: verify `PutObject If-None-Match: *` rejects overwriting the existing probe key.
    let (put2_res, put2_cap) = with_s3_http_context(
        S3HttpRequestOverrides::default(),
        op.write_with(&wire, Bytes::from_static(b"sumsync-condprobe-v2"))
            .if_not_exists(true),
    )
    .await;
    let put_inm_enforced = match put2_res {
        Ok(_) => {
            // Server ignored `If-None-Match: *` and clobbered the probe object.
            if let Some(new_etag) = strong_if_match_value(put2_cap.last_etag.as_deref()) {
                latest_etag = Some(new_etag);
            }
            false
        }
        Err(_) => matches!(put2_cap.last_status, Some(409 | 412)),
    };

    // Step 1b: verify `PutObject If-Match: <bogus>` rejects overwriting the existing probe key.
    let (put3_res, put3_cap) = with_s3_http_context(
        S3HttpRequestOverrides::default(),
        op.write_with(&wire, Bytes::from_static(b"sumsync-condprobe-v3"))
            .if_match(&bogus_etag),
    )
    .await;
    let put_if_match_enforced = match put3_res {
        Ok(_) => {
            // Server ignored `PutObject If-Match` and clobbered the probe object.
            if let Some(new_etag) = strong_if_match_value(put3_cap.last_etag.as_deref()) {
                latest_etag = Some(new_etag);
            }
            false
        }
        Err(_) => matches!(put3_cap.last_status, Some(409 | 412)),
    };

    // Step 2: verify `DeleteObject If-Match: <bogus>` rejects deleting the probe key.
    let (del_bogus_res, del_bogus_cap) = with_s3_http_context(
        S3HttpRequestOverrides {
            delete_if_match: Some(bogus_etag),
            ..S3HttpRequestOverrides::default()
        },
        op.delete(&wire),
    )
    .await;
    let mut already_deleted = false;
    let delete_enforced = match del_bogus_res {
        Ok(()) => {
            // Server ignored `DeleteObject If-Match` and deleted our probe key!
            already_deleted = true;
            false
        }
        Err(_) => matches!(del_bogus_cap.last_status, Some(409 | 412)),
    };

    // Guaranteed cleanup of the nonce-scoped probe key.
    if !already_deleted {
        let cleanup_if_match = if delete_enforced { latest_etag } else { None };
        let _ = with_s3_http_context(
            S3HttpRequestOverrides {
                delete_if_match: cleanup_if_match,
                ..S3HttpRequestOverrides::default()
            },
            op.delete(&wire),
        )
        .await;
    }

    put_inm_enforced && put_if_match_enforced && delete_enforced
}

/// Checks exact object key, explicit 0-byte `dir/` marker, and virtual prefix existence.
async fn stat_wire(
    op: &Operator,
    path: &RelPath,
    wire: &str,
    is_dir_hint: bool,
) -> Result<Option<FileEntry>, StorageError> {
    if !is_dir_hint {
        let (res, cap) =
            with_s3_http_context(S3HttpRequestOverrides::default(), op.stat(wire)).await;
        match res {
            Ok(meta) => {
                return Ok(Some(entry_from_metadata(
                    path,
                    &meta,
                    cap.last_etag.as_deref(),
                )));
            }
            Err(err) if err.kind() == opendal::ErrorKind::NotFound => {}
            Err(err) => return Err(map_s3_error(&err, &cap, Some(path), false)),
        }
    }

    let dir_wire = dir_wire_path(wire);
    let (dir_res, dir_cap) =
        with_s3_http_context(S3HttpRequestOverrides::default(), op.stat(&dir_wire)).await;
    match dir_res {
        Ok(meta) => {
            let mut entry = entry_from_metadata(path, &meta, dir_cap.last_etag.as_deref());
            entry.kind = EntryKind::Directory;
            entry.size = 0;
            return Ok(Some(entry));
        }
        Err(err) if err.kind() == opendal::ErrorKind::NotFound => {}
        Err(err) => return Err(map_s3_error(&err, &dir_cap, Some(path), false)),
    }

    // Virtual directory check: stream with `max-keys=1` and stop after the very first entry
    // (using `op.list_with(...).limit(1)` would drain every page in OpenDAL 0.57).
    let dir_norm_wire = normalize_path(&dir_wire);
    let list_args = OpList::new().with_recursive(true).with_limit(1);
    let (list_res, list_cap) = with_s3_http_context(S3HttpRequestOverrides::default(), async {
        let (_, mut lister) = op.inner().list(&dir_norm_wire, list_args).await?;
        lister.next().await
    })
    .await;
    match list_res {
        Ok(Some(item)) => {
            if !item.path().trim_matches('/').is_empty() && item.path() != "/" {
                Ok(Some(synthetic_dir_entry(path)))
            } else {
                Ok(None)
            }
        }
        Ok(None) => Ok(None),
        Err(err) if err.kind() == opendal::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(map_s3_error(&err, &list_cap, Some(path), false)),
    }
}

/// Checks whether a directory prefix has any non-marker child objects underneath it.
///
/// Requests a single page with `max-keys=2` (at most the `dir/` marker itself plus one real
/// child) and stops immediately without draining subsequent pages.
async fn has_non_marker_children(
    op: &Operator,
    dir_wire: &str,
    path: &RelPath,
) -> Result<bool, StorageError> {
    let dir_norm = dir_wire.trim_matches('/');
    let dir_norm_wire = normalize_path(dir_wire);
    let list_args = OpList::new().with_recursive(true).with_limit(2);
    let (list_res, list_cap) = with_s3_http_context(S3HttpRequestOverrides::default(), async {
        let (_, mut lister) = op.inner().list(&dir_norm_wire, list_args).await?;
        for _ in 0..2 {
            let Some(item) = lister.next().await? else {
                return Ok(false);
            };
            let p = item.path().trim_matches('/');
            if !p.is_empty() && p != dir_norm {
                return Ok(true);
            }
        }
        Ok(false)
    })
    .await;
    list_res.map_err(|err| map_s3_error(&err, &list_cap, Some(path), false))
}

/// Reads a single-part upload (`<= 8 MiB`) from `stream`, computing streaming `Blake3` and
/// failing closed on length mismatches or unexpected overflow past `S3_MULTIPART_PART_SIZE`.
async fn read_single_part_with_hash(
    mut stream: BoxAsyncRead,
    path: &RelPath,
    total_size: u64,
) -> Result<(Bytes, ContentHash), StorageError> {
    let mut hasher = ContentHasher::new(HashAlgorithm::Blake3);
    let mut buf = vec![0u8; STREAM_CHUNK_SIZE];
    let capacity = usize::try_from(total_size)
        .unwrap_or(S3_MULTIPART_PART_SIZE)
        .min(S3_MULTIPART_PART_SIZE);
    let mut collected = BytesMut::with_capacity(capacity);
    let mut bytes_written: u64 = 0;

    loop {
        let n = stream.read(&mut buf).await.map_err(|err| {
            StorageError::Transient(format!("error reading source stream: {err}"))
        })?;
        if n == 0 {
            break;
        }
        let next_total = bytes_written.saturating_add(n as u64);
        if next_total > S3_MULTIPART_PART_SIZE as u64 {
            return Err(StorageError::VerificationMismatch {
                path: path.clone(),
                expected: format!("{total_size} bytes"),
                actual: format!(">{S3_MULTIPART_PART_SIZE} bytes"),
            });
        }
        let chunk = &buf[..n];
        hasher.update(chunk);
        collected.extend_from_slice(chunk);
        bytes_written = next_total;
    }

    if bytes_written != total_size {
        return Err(StorageError::VerificationMismatch {
            path: path.clone(),
            expected: format!("{total_size} bytes"),
            actual: format!("{bytes_written} bytes"),
        });
    }

    Ok((collected.freeze(), hasher.finalize()))
}

/// Tree node built during S3 recursive listing to run per-directory NFC collision detection,
/// virtual directory synthesis, and `options.prune_rules` skipping in exact top-down order.
#[derive(Default)]
struct RawListingTree {
    /// Raw parent path (`""` for root) -> set of raw immediate child segment names.
    children: BTreeMap<String, BTreeSet<String>>,
    /// Explicit metadata for file keys (without trailing `/`).
    files: HashMap<String, Metadata>,
    /// Explicit metadata for 0-byte `dir/` marker keys (stored without trailing `/`).
    dir_markers: HashMap<String, Metadata>,
}

impl RawListingTree {
    fn insert_key(&mut self, raw_key: &str, is_dir_marker: bool, meta: Metadata) {
        let segments: Vec<&str> = raw_key
            .trim_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        if segments.is_empty() {
            return;
        }

        // Synthesize intermediate directory parent->child links.
        let mut parent = String::new();
        for (idx, seg) in segments.iter().enumerate() {
            self.children
                .entry(parent.clone())
                .or_default()
                .insert((*seg).to_owned());
            let full = if parent.is_empty() {
                (*seg).to_owned()
            } else {
                format!("{parent}/{seg}")
            };
            if idx + 1 < segments.len() {
                parent = full;
            } else if is_dir_marker {
                self.dir_markers.insert(full, meta);
                return;
            } else {
                self.files.insert(full, meta);
                return;
            }
        }
    }

    fn is_dir(&self, raw_path: &str) -> bool {
        self.dir_markers.contains_key(raw_path) || self.children.contains_key(raw_path)
    }
}

/// Non-recursive directory listing (`StorageEndpoint::list_dir` / `list_root_dir`) using
/// delimiter-based `ListObjectsV2` (`recursive(false)`), enforcing NFC normalization and failing
/// closed on NFC or file/directory collisions (`docs/specs/storage.md` §4).
#[allow(clippy::too_many_lines)]
async fn list_dir_impl(
    endpoint: &S3Endpoint,
    path: Option<&RelPath>,
) -> Result<Option<Vec<FileEntry>>, StorageError> {
    let op = endpoint.operator().await?;
    let (list_wire, prefix_no_slash, is_root) = match path {
        Some(p) => {
            let wire = endpoint.wire_path(p);
            let dir_wire = dir_wire_path(&wire);
            let pfx = dir_wire.trim_matches('/').to_owned();
            (dir_wire, pfx, false)
        }
        None => ("/".to_owned(), String::new(), true),
    };

    let (list_res, list_cap) = with_s3_http_context(S3HttpRequestOverrides::default(), async {
        let mut lister = pin!(op.lister_with(&list_wire).recursive(false).await?);
        let mut entries = Vec::new();
        while let Some(entry) = poll_fn(|cx| lister.as_mut().poll_next(cx)).await {
            entries.push(entry?);
        }
        Ok::<_, opendal::Error>(entries)
    })
    .await;
    let raw_entries = list_res.map_err(|err| map_s3_error(&err, &list_cap, path, is_root))?;
    if let Some(status) = list_cap.last_status
        && status >= 400
    {
        return Err(crate::common::classify_remote_failure(
            crate::common::RemoteFailureKind::from_http_status(status),
            format!(
                "HTTP {status} listing S3 bucket '{}' prefix '{}'",
                endpoint.config.bucket, endpoint.normalized_root
            ),
            path.cloned(),
            list_cap.last_retry_after_secs,
        ));
    }

    let mut saw_self_marker = false;
    let mut files: HashMap<String, Metadata> = HashMap::new();
    let mut dirs: HashMap<String, Option<Metadata>> = HashMap::new();
    let mut all_raw: BTreeSet<String> = BTreeSet::new();

    for item in raw_entries {
        let item_path = item.path().trim_start_matches('/');
        if item_path.is_empty() {
            continue;
        }
        let trimmed_no_slash = item_path.trim_end_matches('/');
        if !is_root && trimmed_no_slash == prefix_no_slash {
            saw_self_marker = true;
            continue;
        }
        let child_part = if is_root {
            item_path
        } else if let Some(rest) = item_path.strip_prefix(&format!("{prefix_no_slash}/")) {
            rest
        } else {
            continue;
        };
        let is_dir_entry = child_part.ends_with('/') || item.metadata().is_dir();
        let raw_seg = child_part.trim_end_matches('/');
        if raw_seg.is_empty() || raw_seg.contains('/') {
            continue;
        }
        all_raw.insert(raw_seg.to_owned());
        if is_dir_entry {
            dirs.insert(raw_seg.to_owned(), Some(item.metadata().clone()));
        } else {
            files.insert(raw_seg.to_owned(), item.metadata().clone());
        }
    }

    if !is_root && !saw_self_marker && files.is_empty() && dirs.is_empty() {
        return Ok(None);
    }

    let normalization = normalize_sibling_names(all_raw.iter());
    for issue in normalization.issues {
        match issue {
            ScanIssue::NormalizationCollision {
                normalized_path,
                raw_names,
            } => {
                let full_path = match path {
                    Some(p) => p.join_path(&normalized_path),
                    None => normalized_path,
                };
                return Err(StorageError::Permanent(format!(
                    "NFC normalization collision at '{full_path}': {raw_names:?}"
                )));
            }
            ScanIssue::InvalidLocalPath { raw_path, reason } => {
                return Err(StorageError::Permanent(format!(
                    "invalid S3 child name '{raw_path}': {reason}"
                )));
            }
            ScanIssue::PermissionDenied { .. } => {}
        }
    }

    let mut children = Vec::with_capacity(normalization.unique.len());
    let mut new_raw_rels: Vec<(RelPath, String)> = Vec::new();
    for (seg_rel, raw_seg) in normalization.unique {
        let child_rel = match path {
            Some(p) => p.join_path(&seg_rel),
            None => seg_rel,
        };
        let raw_rel_str = if prefix_no_slash.is_empty() {
            raw_seg.clone()
        } else {
            format!("{prefix_no_slash}/{raw_seg}")
        };
        if raw_rel_str != child_rel.as_str() {
            new_raw_rels.push((child_rel.clone(), raw_rel_str));
        }

        let is_file = files.contains_key(&raw_seg);
        let is_dir = dirs.contains_key(&raw_seg);
        if is_file && is_dir {
            return Err(StorageError::Permanent(format!(
                "S3 key/prefix collision at '{child_rel}' (both file object and directory prefix exist)"
            )));
        }
        if is_dir {
            let entry = match dirs.get(&raw_seg).and_then(Option::as_ref) {
                Some(meta) => {
                    let mut e = entry_from_metadata(&child_rel, meta, None);
                    e.kind = EntryKind::Directory;
                    e.size = 0;
                    e
                }
                None => synthetic_dir_entry(&child_rel),
            };
            children.push(entry);
        } else if let Some(meta) = files.get(&raw_seg) {
            children.push(entry_from_metadata(&child_rel, meta, None));
        }
    }

    if !new_raw_rels.is_empty() {
        let mut st = endpoint.write_state();
        for (rel_p, raw_p) in new_raw_rels {
            st.raw_rel.insert(rel_p, raw_p);
        }
    }

    Ok(Some(children))
}

// ============================================================================
// StorageEndpoint implementation
// ============================================================================

#[async_trait]
#[allow(clippy::too_many_lines)]
impl StorageEndpoint for S3Endpoint {
    fn id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> EndpointCapabilities {
        let mut caps = EndpointCapabilities::s3_object_store();
        caps.root_prefix_len = self.normalized_root.trim_matches('/').len();
        caps.supports_atomic_rename = self.read_state().supports_atomic_rename;
        caps
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        let op = self.operator().await?;

        // Verify bucket/endpoint reachability & credentials via a single `ListObjectsV2?max-keys=1`
        // request (streaming lister stopped after 1 item so OpenDAL never drains subsequent pages).
        // S3 keys are strictly byte/UTF-8 case-sensitive (`CaseFoldingMode::None`), so no
        // write-based case probe is needed (§8.3.1).
        let list_args = OpList::new().with_limit(1);
        let (list_res, cap) = with_s3_http_context(S3HttpRequestOverrides::default(), async {
            let (_, mut lister) = op.inner().list("/", list_args).await?;
            let _ = lister.next().await?;
            Ok::<(), opendal::Error>(())
        })
        .await;
        if let Err(err) = list_res {
            return Err(map_s3_error(&err, &cap, None, true));
        }
        if let Some(status) = cap.last_status
            && status >= 400
        {
            return Err(crate::common::classify_remote_failure(
                crate::common::RemoteFailureKind::from_http_status(status),
                format!(
                    "HTTP {status} probing S3 bucket '{}' prefix '{}'",
                    self.config.bucket, self.normalized_root
                ),
                None,
                cap.last_retry_after_secs,
            ));
        }

        // Probe conditional `PutObject If-None-Match: *` and `DeleteObject If-Match` enforcement
        // using a nonce-scoped `.sumsync.tmp.<job8>.condprobe-<nonce>` key with guaranteed cleanup
        // (§8.3.2, §8.4.3, I2/I12). Downgrade `supports_atomic_rename = false` when absent.
        let conditionals_ok = probe_s3_conditionals(self, op).await;
        self.set_supports_atomic_rename(conditionals_ok);

        let endpoint_label = self
            .config
            .endpoint_url
            .as_deref()
            .map_or("aws", |u| u.trim_end_matches('/'));
        let fingerprint = format!(
            "s3:{endpoint_label}:{}:{}:{}",
            self.config.region, self.config.bucket, self.normalized_root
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

        // Entries are pulled one by one so the discovery counter moves while pages arrive.
        let (list_res, list_cap) = with_s3_http_context(S3HttpRequestOverrides::default(), async {
            let mut lister = pin!(op.lister_with("/").recursive(true).await?);
            let mut entries = Vec::new();
            while let Some(entry) = poll_fn(|cx| lister.as_mut().poll_next(cx)).await {
                entries.push(entry?);
                options.record_discovered(1);
            }
            Ok::<_, opendal::Error>(entries)
        })
        .await;
        let raw_entries = list_res.map_err(|err| map_s3_error(&err, &list_cap, None, true))?;
        if let Some(status) = list_cap.last_status
            && status >= 400
        {
            return Err(crate::common::classify_remote_failure(
                crate::common::RemoteFailureKind::from_http_status(status),
                format!(
                    "HTTP {status} listing S3 bucket '{}' prefix '{}'",
                    self.config.bucket, self.normalized_root
                ),
                None,
                list_cap.last_retry_after_secs,
            ));
        }

        let mut tree = RawListingTree::default();
        for item in raw_entries {
            let item_path = item.path();
            let trimmed = item_path.trim_start_matches('/');
            if trimmed.is_empty() {
                continue;
            }
            let is_dir_marker = item_path.ends_with('/');
            let key_no_slash = trimmed.trim_end_matches('/');
            if key_no_slash.is_empty() {
                continue;
            }
            // Skip `<version_folder>/` prefix and reserved temp prefixes at any depth (§8.3.3, §8.4.3).
            if key_no_slash
                .split('/')
                .any(|seg| is_system_scan_entry(seg, &self.version_folder))
            {
                continue;
            }
            tree.insert_key(key_no_slash, is_dir_marker, item.metadata().clone());
        }

        let mut entries: BTreeMap<RelPath, FileEntry> = BTreeMap::new();
        let mut issues: Vec<ScanIssue> = Vec::new();
        let mut pruned_excluded_dirs: BTreeSet<RelPath> = BTreeSet::new();
        let mut new_raw_rel: HashMap<RelPath, String> = HashMap::new();

        // Top-down BFS: `(nfc_parent, raw_parent)` so sibling NFC collisions omit both colliding
        // entries AND their descendants, and `prune_rules` skip pruned subtrees cleanly.
        let mut queue: Vec<(Option<RelPath>, String)> = vec![(None, String::new())];
        while let Some((nfc_parent, raw_parent)) = queue.pop() {
            let Some(raw_children) = tree.children.get(&raw_parent) else {
                continue;
            };
            let normalized = normalize_sibling_names(raw_children.iter());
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
                let raw_rel_str = if raw_parent.is_empty() {
                    raw_seg.clone()
                } else {
                    format!("{raw_parent}/{raw_seg}")
                };
                if raw_rel_str != rel_path.as_str() {
                    new_raw_rel.insert(rel_path.clone(), raw_rel_str.clone());
                }

                let is_dir = tree.is_dir(&raw_rel_str);
                let is_file = tree.files.contains_key(&raw_rel_str);
                if is_dir && is_file {
                    // File + prefix collision (e.g. both `"foo"` and `"foo/bar.txt"` exist in S3):
                    // emit a ScanIssue and omit BOTH conflicting forms so neither silently hides
                    // or deletes the other.
                    issues.push(ScanIssue::NormalizationCollision {
                        normalized_path: rel_path.clone(),
                        raw_names: vec![raw_rel_str.clone(), format!("{raw_rel_str}/")],
                    });
                    continue;
                }
                if is_dir {
                    let dir_entry = if let Some(meta) = tree.dir_markers.get(&raw_rel_str) {
                        let mut e = entry_from_metadata(&rel_path, meta, None);
                        e.kind = EntryKind::Directory;
                        e.size = 0;
                        e
                    } else {
                        synthetic_dir_entry(&rel_path)
                    };
                    entries.insert(rel_path.clone(), dir_entry);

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
                    queue.push((Some(rel_path), raw_rel_str));
                } else if let Some(meta) = tree.files.get(&raw_rel_str) {
                    entries.insert(rel_path.clone(), entry_from_metadata(&rel_path, meta, None));
                }
            }
        }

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

    async fn list_dir(&self, path: &RelPath) -> Result<Option<Vec<FileEntry>>, StorageError> {
        list_dir_impl(self, Some(path)).await
    }

    async fn list_root_dir(&self) -> Result<Vec<FileEntry>, StorageError> {
        list_dir_impl(self, None).await?.ok_or_else(|| {
            StorageError::RootUnavailable(format!(
                "S3 bucket '{}' prefix '{}' is unavailable",
                self.config.bucket, self.normalized_root
            ))
        })
    }

    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        let op = self.operator().await?;
        let wire = self.wire_path(path);

        let (stat_res, stat_cap) =
            with_s3_http_context(S3HttpRequestOverrides::default(), op.stat(&wire)).await;
        let meta = stat_res.map_err(|err| map_s3_error(&err, &stat_cap, Some(path), false))?;
        let total_size = meta.content_length();
        if offset > total_size {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "requested offset {offset} exceeds remote object size {total_size}"
                ),
            });
        }
        if offset == total_size {
            return Ok(Box::pin(S3StreamReader {
                rx: mpsc::channel(1).1,
                buf: Bytes::new(),
                pos: 0,
                done: true,
            }));
        }

        let strong_etag = strong_if_match_value(meta.etag().or(stat_cap.last_etag.as_deref()));
        let expected_len = total_size - offset;
        let range_header = (offset > 0).then(|| format!("bytes={offset}-"));

        let secret_key = self.secret_access_key().await?;
        let bucket_key = self.bucket_relative_key(&wire);
        let client = self.copy_client().await?;
        let op_label = format!("S3 GET '{path}'");
        let mut attempt = 0_u32;

        let (mut resp, status, retry_after_secs) = loop {
            if is_cancel_active(self.cancel.as_ref()) {
                return Err(StorageError::Transient(format!("{op_label} cancelled")));
            }
            let get_req = build_signed_get_object_request(&SignedGetObjectParams {
                endpoint_url: self.config.endpoint_url.as_deref(),
                region: &self.config.region,
                bucket: &self.config.bucket,
                path_style: self.config.path_style,
                access_key_id: &self.config.access_key_id,
                secret_access_key: &secret_key,
                key: &bucket_key,
                if_match: strong_etag.as_deref(),
                range: range_header.as_deref(),
            })
            .map_err(|err| {
                StorageError::Permanent(format!("failed to sign S3 GetObject: {err}"))
            })?;

            let (parts, _) = get_req.into_parts();
            let get_url = reqwest::Url::parse(&parts.uri.to_string()).map_err(|_| {
                StorageError::Permanent("failed to parse signed S3 GetObject URL".to_owned())
            })?;
            let req = client.request(parts.method, get_url).headers(parts.headers);
            let send_res = if sumsync_storage::is_in_cleanup_scope() {
                req.send().await
            } else {
                tokio::select! {
                    biased;
                    () = crate::common::wait_for_cancel_watch(self.cancel.as_ref()) => {
                        return Err(StorageError::Transient(format!(
                            "{op_label} cancelled in flight"
                        )));
                    }
                    res = req.send() => res,
                }
            };
            let resp = match send_res {
                Ok(resp) => resp,
                Err(err) => {
                    let storage_err = StorageError::Transient(format_http_transport_error(
                        err,
                        &op_label,
                        self.connect_timeout,
                        self.read_timeout,
                    ));
                    if !is_cancel_active(self.cancel.as_ref())
                        && self.retry_policy.should_retry(attempt, true)
                    {
                        let delay = self.retry_policy.jittered_delay(attempt, None);
                        attempt = attempt.saturating_add(1);
                        if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                            return Err(StorageError::Transient(format!(
                                "{op_label} cancelled during retry backoff"
                            )));
                        }
                        continue;
                    }
                    return Err(storage_err);
                }
            };
            let status = resp.status().as_u16();
            let retry_after_secs = resp
                .headers()
                .get(http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_retry_after_secs);
            if is_retryable_http_status(status)
                && !is_cancel_active(self.cancel.as_ref())
                && self.retry_policy.should_retry(attempt, true)
            {
                let retry_after = retry_after_secs.map(std::time::Duration::from_secs);
                let delay = self.retry_policy.jittered_delay(attempt, retry_after);
                attempt = attempt.saturating_add(1);
                drop(resp);
                if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                    return Err(StorageError::Transient(format!(
                        "{op_label} cancelled during retry backoff"
                    )));
                }
                continue;
            }
            break (resp, status, retry_after_secs);
        };

        if status == 416 {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "HTTP 416 Range Not Satisfiable at offset {offset}/{total_size} (remote object shrank or mutated)"
                ),
            });
        }
        if status == 412 {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!("HTTP 412 Precondition Failed on GET '{path}' (ETag changed)"),
            });
        }
        if status == 404 {
            return Err(StorageError::Transient(format!(
                "S3 object not found (HTTP 404): {path}"
            )));
        }
        if status == 409 {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!("HTTP 409 conflict on GET '{path}'"),
            });
        }
        if status >= 400 {
            return Err(classify_remote_failure(
                RemoteFailureKind::from_http_status(status),
                format!("HTTP {status} on S3 GET '{path}'"),
                Some(path.clone()),
                retry_after_secs,
            ));
        }

        // Reject response ETag mismatch whenever a strong ETag was expected and echoed.
        if let Some(ref expected_etag) = strong_etag
            && let Some(actual_etag) = resp
                .headers()
                .get(http::header::ETAG)
                .and_then(|v| v.to_str().ok())
            && !etags_match(expected_etag, actual_etag)
        {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "ETag mismatch on S3 GET (expected {expected_etag}, found {actual_etag})"
                ),
            });
        }

        // Strictly validate HTTP status, Content-Range, and Content-Length.
        if offset > 0 {
            if status != 206 {
                return Err(StorageError::Transient(format!(
                    "S3 GET '{path}' with Range bytes={offset}- returned HTTP {status} instead of 206"
                )));
            }
            let Some(cr_raw) = resp
                .headers()
                .get(http::header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
            else {
                return Err(StorageError::Transient(format!(
                    "S3 GET '{path}' returned 206 without valid Content-Range header"
                )));
            };
            let Some((start, end, cr_total)) = parse_content_range(cr_raw) else {
                return Err(StorageError::Transient(format!(
                    "S3 GET '{path}' returned invalid Content-Range '{cr_raw}'"
                )));
            };
            if cr_total != total_size {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: format!(
                        "remote object size changed during S3 GET (expected {total_size}, Content-Range total {cr_total})"
                    ),
                });
            }
            if start != offset || end != total_size - 1 {
                return Err(StorageError::Transient(format!(
                    "S3 GET '{path}' returned unexpected Content-Range '{cr_raw}' (expected bytes {offset}-{}/{total_size})",
                    total_size - 1
                )));
            }
        } else {
            if !matches!(status, 200 | 206) {
                return Err(StorageError::Transient(format!(
                    "S3 GET '{path}' returned unexpected HTTP {status}"
                )));
            }
            if status == 206 {
                let Some(cr_raw) = resp
                    .headers()
                    .get(http::header::CONTENT_RANGE)
                    .and_then(|v| v.to_str().ok())
                else {
                    return Err(StorageError::Transient(format!(
                        "S3 GET '{path}' returned 206 without valid Content-Range header"
                    )));
                };
                let Some((start, end, cr_total)) = parse_content_range(cr_raw) else {
                    return Err(StorageError::Transient(format!(
                        "S3 GET '{path}' returned invalid Content-Range '{cr_raw}'"
                    )));
                };
                if start != 0 || cr_total != total_size || end != total_size - 1 {
                    return Err(StorageError::PreconditionFailed {
                        path: path.clone(),
                        reason: format!(
                            "S3 GET '{path}' returned mismatched Content-Range '{cr_raw}' (expected bytes 0-{}/{total_size})",
                            total_size - 1
                        ),
                    });
                }
            }
        }
        if let Some(len) = resp.content_length()
            && len != expected_len
        {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: format!(
                    "remote object size changed on S3 GET (expected {expected_len}, Content-Length {len})"
                ),
            });
        }

        let (tx, rx) = mpsc::channel::<Result<Bytes, StorageError>>(READER_CAPACITY);
        let path_owned = path.clone();
        let connect_timeout = self.connect_timeout;
        let read_timeout = self.read_timeout;
        let cancel = self.cancel.clone();

        tokio::spawn(async move {
            let mut bytes_read: u64 = 0;
            loop {
                let chunk_res = if sumsync_storage::is_in_cleanup_scope() {
                    resp.chunk().await
                } else {
                    tokio::select! {
                        biased;
                        () = crate::common::wait_for_cancel_watch(cancel.as_ref()) => {
                            let _ = tx
                                .send(Err(StorageError::Transient(format!(
                                    "S3 GET '{path_owned}' cancelled in flight"
                                ))))
                                .await;
                            return;
                        }
                        res = resp.chunk() => res,
                    }
                };
                match chunk_res {
                    Ok(Some(chunk)) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        let next_total = bytes_read.saturating_add(chunk.len() as u64);
                        if next_total > expected_len {
                            let _ = tx
                                .send(Err(StorageError::PreconditionFailed {
                                    path: path_owned,
                                    reason: format!(
                                        "S3 GET exceeded expected length ({next_total} > {expected_len} bytes)"
                                    ),
                                }))
                                .await;
                            return;
                        }
                        bytes_read = next_total;

                        // Bound channel item sizes to `STREAM_CHUNK_SIZE` (zero-copy `Bytes::slice`)
                        // so buffered memory remains strictly <= 10 MiB per worker (`SPEC.md` §13).
                        let mut pos = 0;
                        while pos < chunk.len() {
                            let end = (pos + STREAM_CHUNK_SIZE).min(chunk.len());
                            if tx.send(Ok(chunk.slice(pos..end))).await.is_err() {
                                return;
                            }
                            pos = end;
                        }
                    }
                    Ok(None) => {
                        if bytes_read < expected_len {
                            let _ = tx
                                .send(Err(StorageError::Transient(format!(
                                    "premature EOF on S3 object '{path_owned}': read {bytes_read}/{expected_len} bytes"
                                ))))
                                .await;
                        }
                        break;
                    }
                    Err(err) => {
                        let _ = tx
                            .send(Err(StorageError::Transient(format_http_transport_error(
                                err,
                                &op_label,
                                connect_timeout,
                                read_timeout,
                            ))))
                            .await;
                        break;
                    }
                }
            }
        });

        Ok(Box::pin(S3StreamReader {
            rx,
            buf: Bytes::new(),
            pos: 0,
            done: false,
        }))
    }

    async fn write_stream(
        &self,
        _op_id: &str,
        path: &RelPath,
        total_size: u64,
        _mtime_ms: i64,
        stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        _resume_ctx: Option<ResumeContext>,
        _on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        let op = self.operator().await?;
        let caps = self.capabilities();
        let target_wire = self.wire_path(path);

        // 1. Pre-check `expected_target` and derive conditional write headers.
        let mut if_not_exists = false;
        let mut if_match: Option<String> = None;
        if let Some(expected) = expected_target {
            let actual = stat_wire(op, path, &target_wire, false).await?;
            verify_expected_state(path, expected, actual.as_ref(), &caps)?;
            if expected.exists {
                if_match = strong_if_match_value(
                    expected
                        .etag
                        .as_deref()
                        .or_else(|| actual.as_ref().and_then(|e| e.etag.as_deref())),
                );
            } else {
                if_not_exists = true;
            }
        }

        let (bytes_written, stream_hash, source_hash, committed_etag) = if total_size
            <= S3_MULTIPART_PART_SIZE as u64
        {
            // --- Single-part PutObject (`<= 8 MiB`) ---
            let (payload, stream_hash) =
                read_single_part_with_hash(stream, path, total_size).await?;
            let bytes_written = payload.len() as u64;

            // Strictly after source EOF and BEFORE `PutObject` (**I12**).
            let source_hash = before_commit
                .run()
                .await?
                .unwrap_or_else(|| stream_hash.clone());

            let mut fut = op.write_with(&target_wire, payload);
            if if_not_exists {
                fut = fut.if_not_exists(true);
            } else if let Some(ref etag) = if_match {
                fut = fut.if_match(etag);
            }

            let disable_put_retry = expected_target.is_some_and(|exp| {
                !caps.supports_atomic_rename || (exp.exists && if_match.is_none())
            });
            let (put_res, put_cap) = with_s3_http_context(
                S3HttpRequestOverrides {
                    disable_retry: disable_put_retry,
                    ..S3HttpRequestOverrides::default()
                },
                fut,
            )
            .await;
            put_res.map_err(|err| map_s3_error(&err, &put_cap, Some(path), false))?;

            (bytes_written, stream_hash, source_hash, put_cap.last_etag)
        } else {
            // --- Multipart Upload (`> 8 MiB`, dynamically scaled >= 8 MiB parts for > 80 GiB) ---
            let part_size = multipart_part_size_for(total_size);
            let mut w_fut = op.writer_with(&target_wire).chunk(part_size).concurrent(1);
            if if_not_exists {
                w_fut = w_fut.if_not_exists(true);
            } else if let Some(ref etag) = if_match {
                w_fut = w_fut.if_match(etag);
            }
            let writer = w_fut.await.map_err(|err| {
                map_s3_error(&err, &CapturedS3HttpResponse::default(), Some(path), false)
            })?;

            let mut guard = MultipartAbortGuard::new(writer);
            let mut stream = stream;
            let mut hasher = ContentHasher::new(HashAlgorithm::Blake3);
            let mut read_buf = vec![0u8; STREAM_CHUNK_SIZE];
            let mut part_buf = BytesMut::with_capacity(part_size.min(S3_MULTIPART_PART_SIZE));
            let mut bytes_written: u64 = 0;

            loop {
                let n = match stream.read(&mut read_buf).await {
                    Ok(n) => n,
                    Err(err) => {
                        guard.abort_now().await;
                        return Err(StorageError::Transient(format!(
                            "error reading source stream: {err}"
                        )));
                    }
                };
                if n == 0 {
                    break;
                }

                let next_total = bytes_written.saturating_add(n as u64);
                if next_total > total_size {
                    guard.abort_now().await;
                    return Err(StorageError::VerificationMismatch {
                        path: path.clone(),
                        expected: format!("{total_size} bytes"),
                        actual: format!(">{total_size} bytes"),
                    });
                }

                let mut remaining = &read_buf[..n];
                hasher.update(remaining);
                bytes_written = next_total;

                while !remaining.is_empty() {
                    let space = part_size - part_buf.len();
                    let take = space.min(remaining.len());
                    part_buf.extend_from_slice(&remaining[..take]);
                    remaining = &remaining[take..];

                    if part_buf.len() == part_size {
                        let part = part_buf.split().freeze();
                        let write_res = {
                            let mut locked = guard.slot.lock().await;
                            if let Some(ref mut w) = *locked {
                                with_s3_http_context(
                                    S3HttpRequestOverrides::default(),
                                    w.write(part),
                                )
                                .await
                            } else {
                                unreachable!("multipart writer unexpectedly missing")
                            }
                        };
                        if let (Err(err), cap) = write_res {
                            guard.abort_now().await;
                            return Err(map_s3_error(&err, &cap, Some(path), false));
                        }
                    }
                }
            }

            // Queue the final partial part (OpenDAL holds the last written part in memory
            // and only sends `CompleteMultipartUpload` when `writer.close()` is called).
            if !part_buf.is_empty() {
                let final_part = part_buf.freeze();
                let write_res = {
                    let mut locked = guard.slot.lock().await;
                    if let Some(ref mut w) = *locked {
                        with_s3_http_context(S3HttpRequestOverrides::default(), w.write(final_part))
                            .await
                    } else {
                        unreachable!("multipart writer unexpectedly missing")
                    }
                };
                if let (Err(err), cap) = write_res {
                    guard.abort_now().await;
                    return Err(map_s3_error(&err, &cap, Some(path), false));
                }
            }

            if bytes_written != total_size {
                guard.abort_now().await;
                return Err(StorageError::VerificationMismatch {
                    path: path.clone(),
                    expected: format!("{total_size} bytes"),
                    actual: format!("{bytes_written} bytes"),
                });
            }

            let stream_hash = hasher.finalize();

            // Strictly after source EOF and BEFORE `CompleteMultipartUpload` (**I12**).
            let source_hash = match before_commit.run().await {
                Ok(h) => h.unwrap_or_else(|| stream_hash.clone()),
                Err(err) => {
                    guard.abort_now().await;
                    return Err(err);
                }
            };

            let disable_complete_retry = expected_target.is_some_and(|exp| {
                !caps.supports_atomic_rename || (exp.exists && if_match.is_none())
            });
            let (close_res, close_cap) = {
                let mut locked = guard.slot.lock().await;
                if let Some(ref mut w) = *locked {
                    with_s3_http_context(
                        S3HttpRequestOverrides {
                            disable_retry: disable_complete_retry,
                            ..S3HttpRequestOverrides::default()
                        },
                        w.close(),
                    )
                    .await
                } else {
                    unreachable!("multipart writer unexpectedly missing")
                }
            };
            if let Err(err) = close_res {
                guard.abort_now().await;
                return Err(map_s3_error(&err, &close_cap, Some(path), false));
            }

            guard.disarm();
            let committed_etag = close_cap.last_complete_etag.or(close_cap.last_etag);
            (bytes_written, stream_hash, source_hash, committed_etag)
        };

        let readback_hash = if verify == VerifyPolicy::VerifyReadBack {
            let actual_hash = self.compute_hash(path, source_hash.alg).await?;
            if actual_hash != source_hash {
                return Err(StorageError::VerificationMismatch {
                    path: path.clone(),
                    expected: source_hash.value,
                    actual: actual_hash.value,
                });
            }
            Some(actual_hash)
        } else {
            None
        };

        // Capture fresh post-write server LastModified + ETag so `preserves_mtime = false`
        // converges with 0 actions on immediate re-plan (**I1**).
        let entry = stat_wire(op, path, &target_wire, false)
            .await?
            .ok_or_else(|| {
                StorageError::Transient(format!(
                    "S3 object '{path}' vanished immediately after write"
                ))
            })?;

        // Fail closed if a concurrent writer replaced the object between commit and post-write stat.
        if let Some(ref expected_etag) = committed_etag
            && let Some(ref actual_etag) = entry.etag
            && expected_etag.trim() != actual_etag.trim()
        {
            return Err(StorageError::Transient(format!(
                "S3 object '{path}' ETag changed between commit ({expected_etag}) and post-write stat ({actual_etag})"
            )));
        }

        let verified_hash = match verify {
            VerifyPolicy::SizeOnly => None,
            VerifyPolicy::StreamHash => Some(stream_hash),
            VerifyPolicy::VerifyReadBack => readback_hash,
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
        // OpenDAL's `SimulateLayer` creates an explicit 0-byte `dir/` marker object on S3.
        let (res, cap) =
            with_s3_http_context(S3HttpRequestOverrides::default(), op.create_dir(&dir_wire)).await;
        res.map_err(|err| map_s3_error(&err, &cap, Some(path), false))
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
        let caps = self.capabilities();
        let from_wire = self.wire_path(from);
        let to_wire = self.wire_path(to);

        let src_actual = stat_wire(op, from, &from_wire, false).await?;
        verify_expected_state(from, expected_source, src_actual.as_ref(), &caps)?;

        let Some(src_entry) = src_actual else {
            return Err(StorageError::PreconditionFailed {
                path: from.clone(),
                reason: "source object does not exist".to_owned(),
            });
        };
        if src_entry.kind == EntryKind::Directory {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: "move_entry_if_unchanged (directory move is unsupported on S3)".to_owned(),
            });
        }

        let dst_actual = stat_wire(op, to, &to_wire, false).await?;
        verify_expected_state(to, expected_target, dst_actual.as_ref(), &caps)?;

        if from_wire == to_wire {
            return Ok(src_entry);
        }

        let src_if_match = strong_if_match_value(
            expected_source
                .etag
                .as_deref()
                .or(src_entry.etag.as_deref()),
        );

        let dst_if_match = if expected_target.exists {
            strong_if_match_value(
                expected_target
                    .etag
                    .as_deref()
                    .or_else(|| dst_actual.as_ref().and_then(|e| e.etag.as_deref())),
            )
        } else {
            None
        };

        // Sign `CopyObject` directly with AWS SigV4 so `x-amz-copy-source-if-match` is included in
        // `SignedHeaders` (avoiding 403 SignatureDoesNotMatch and closing the source TOCTOU gap,
        // **I12**). Retry transient HTTP (`408`/`429`/`500`/`502`/`503`/`504`) and transport errors,
        // re-signing each attempt so `x-amz-date` stays fresh while preserving all preconditions.
        // When the server lacks a verified precondition header for source or destination, re-verify
        // `stat_wire` + `verify_expected_state` after backoff before retrying (**I2**/**I12**).
        let copy_reverify_src = !caps.supports_atomic_rename || src_if_match.is_none();
        let copy_reverify_dst =
            !caps.supports_atomic_rename || (expected_target.exists && dst_if_match.is_none());
        let secret_key = self.secret_access_key().await?;
        let from_bucket_key = self.bucket_relative_key(&from_wire);
        let to_bucket_key = self.bucket_relative_key(&to_wire);
        let copy_client = self.copy_client().await?;
        let copy_label = format!("S3 CopyObject '{from}' -> '{to}'");
        let mut attempt = 0_u32;

        let copy_body_bytes = loop {
            if is_cancel_active(self.cancel.as_ref()) {
                return Err(StorageError::Transient(format!("{copy_label} cancelled")));
            }
            let copy_req = build_signed_copy_object_request(&SignedCopyObjectParams {
                endpoint_url: self.config.endpoint_url.as_deref(),
                region: &self.config.region,
                bucket: &self.config.bucket,
                path_style: self.config.path_style,
                access_key_id: &self.config.access_key_id,
                secret_access_key: &secret_key,
                from_key: &from_bucket_key,
                to_key: &to_bucket_key,
                copy_source_if_match: src_if_match.as_deref(),
                dest_if_match: dst_if_match.as_deref(),
                dest_if_not_exists: !expected_target.exists,
            })
            .map_err(|err| {
                StorageError::Permanent(format!("failed to sign S3 CopyObject: {err}"))
            })?;

            let (parts, body) = copy_req.into_parts();
            let copy_url = reqwest::Url::parse(&parts.uri.to_string()).map_err(|_| {
                StorageError::Permanent("failed to parse signed S3 CopyObject URL".to_owned())
            })?;
            let req = copy_client
                .request(parts.method, copy_url)
                .headers(parts.headers)
                .body(body.to_bytes());
            let send_res = if sumsync_storage::is_in_cleanup_scope() {
                req.send().await
            } else {
                tokio::select! {
                    biased;
                    () = crate::common::wait_for_cancel_watch(self.cancel.as_ref()) => {
                        return Err(StorageError::Transient(format!(
                            "{copy_label} cancelled in flight"
                        )));
                    }
                    res = req.send() => res,
                }
            };
            let copy_resp = match send_res {
                Ok(resp) => resp,
                Err(err) => {
                    let storage_err = StorageError::Transient(format_http_transport_error(
                        err,
                        &copy_label,
                        self.connect_timeout,
                        self.read_timeout,
                    ));
                    if !is_cancel_active(self.cancel.as_ref())
                        && self.retry_policy.should_retry(attempt, true)
                    {
                        let delay = self.retry_policy.jittered_delay(attempt, None);
                        attempt = attempt.saturating_add(1);
                        if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                            return Err(StorageError::Transient(format!(
                                "{copy_label} cancelled during retry backoff"
                            )));
                        }
                        if copy_reverify_src {
                            let refreshed = stat_wire(op, from, &from_wire, false).await?;
                            verify_expected_state(
                                from,
                                expected_source,
                                refreshed.as_ref(),
                                &caps,
                            )?;
                        }
                        if copy_reverify_dst {
                            let refreshed = stat_wire(op, to, &to_wire, false).await?;
                            verify_expected_state(to, expected_target, refreshed.as_ref(), &caps)?;
                        }
                        continue;
                    }
                    return Err(storage_err);
                }
            };
            let copy_status = copy_resp.status().as_u16();
            let copy_retry_after = copy_resp
                .headers()
                .get(http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_retry_after_secs);
            if is_retryable_http_status(copy_status)
                && !is_cancel_active(self.cancel.as_ref())
                && self.retry_policy.should_retry(attempt, true)
            {
                let retry_after = copy_retry_after.map(std::time::Duration::from_secs);
                let delay = self.retry_policy.jittered_delay(attempt, retry_after);
                attempt = attempt.saturating_add(1);
                drop(copy_resp);
                if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                    return Err(StorageError::Transient(format!(
                        "{copy_label} cancelled during retry backoff"
                    )));
                }
                if copy_reverify_src {
                    let refreshed = stat_wire(op, from, &from_wire, false).await?;
                    verify_expected_state(from, expected_source, refreshed.as_ref(), &caps)?;
                }
                if copy_reverify_dst {
                    let refreshed = stat_wire(op, to, &to_wire, false).await?;
                    verify_expected_state(to, expected_target, refreshed.as_ref(), &caps)?;
                }
                continue;
            }
            if copy_status >= 400 {
                let cap = CapturedS3HttpResponse {
                    last_status: Some(copy_status),
                    last_retry_after_secs: copy_retry_after,
                    ..CapturedS3HttpResponse::default()
                };
                let op_err = opendal::Error::new(
                    opendal::ErrorKind::Unexpected,
                    format!("S3 CopyObject returned HTTP {copy_status}"),
                );
                return Err(map_s3_error(&op_err, &cap, Some(to), false));
            }
            if !(200..300).contains(&copy_status) {
                return Err(StorageError::Transient(format!(
                    "{copy_label} returned unexpected non-2xx HTTP {copy_status}"
                )));
            }
            // S3 `CopyObject` can report failures inside a `200 OK` XML `<Error>` body; verify
            // `<CopyObjectResult>` is present before deleting `from_wire` (**I2**).
            match copy_resp.bytes().await {
                Ok(bytes) => break bytes,
                Err(err) => {
                    let storage_err = StorageError::Transient(format_http_transport_error(
                        err,
                        &format!("reading S3 CopyObject response '{from}' -> '{to}'"),
                        self.connect_timeout,
                        self.read_timeout,
                    ));
                    if !is_cancel_active(self.cancel.as_ref())
                        && self.retry_policy.should_retry(attempt, true)
                    {
                        let delay = self.retry_policy.jittered_delay(attempt, None);
                        attempt = attempt.saturating_add(1);
                        if sleep_backoff_cancellable(delay, self.cancel.as_ref()).await {
                            return Err(StorageError::Transient(format!(
                                "{copy_label} cancelled during retry backoff"
                            )));
                        }
                        if copy_reverify_src {
                            let refreshed = stat_wire(op, from, &from_wire, false).await?;
                            verify_expected_state(
                                from,
                                expected_source,
                                refreshed.as_ref(),
                                &caps,
                            )?;
                        }
                        if copy_reverify_dst {
                            let refreshed = stat_wire(op, to, &to_wire, false).await?;
                            verify_expected_state(to, expected_target, refreshed.as_ref(), &caps)?;
                        }
                        continue;
                    }
                    return Err(storage_err);
                }
            }
        };
        let copy_body = String::from_utf8_lossy(&copy_body_bytes);
        if copy_body.contains("<Error>")
            || copy_body.contains(":Error>")
            || !(copy_body.contains("<CopyObjectResult") || copy_body.contains(":CopyObjectResult"))
        {
            return Err(StorageError::Transient(format!(
                "S3 CopyObject '{from}' -> '{to}' returned 2xx without valid CopyObjectResult (refusing to delete source)"
            )));
        }

        let disable_src_del_retry = !caps.supports_atomic_rename || src_if_match.is_none();
        let (del_res, del_cap) = with_s3_http_context(
            S3HttpRequestOverrides {
                delete_if_match: src_if_match,
                disable_retry: disable_src_del_retry,
            },
            op.delete(&from_wire),
        )
        .await;
        del_res.map_err(|err| map_s3_error(&err, &del_cap, Some(from), false))?;

        self.forget_raw_rel(from);

        stat_wire(op, to, &to_wire, false).await?.ok_or_else(|| {
            StorageError::Transient(format!(
                "S3 object '{to}' vanished immediately after CopyObject+DeleteObject"
            ))
        })
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        let op = self.operator().await?;
        let caps = self.capabilities();
        let wire = self.wire_path(path);

        // When deleting a directory, check exact file-key conflict with `op.stat(&wire)` and then
        // run a single `max-keys=2` `ListObjectsV2` check (`has_non_marker_children`) instead of
        // also letting `SimulateLayer::simulate_stat` issue a separate `max-keys=1` LIST request.
        if expected.exists && expected.kind == Some(EntryKind::Directory) {
            let (file_res, file_cap) =
                with_s3_http_context(S3HttpRequestOverrides::default(), op.stat(&wire)).await;
            match file_res {
                Ok(meta) => {
                    let file_entry =
                        entry_from_metadata(path, &meta, file_cap.last_etag.as_deref());
                    return Err(StorageError::PreconditionFailed {
                        path: path.clone(),
                        reason: format!("expected kind Directory, found {:?}", file_entry.kind),
                    });
                }
                Err(err) if err.kind() == opendal::ErrorKind::NotFound => {}
                Err(err) => return Err(map_s3_error(&err, &file_cap, Some(path), false)),
            }

            let dir_wire = dir_wire_path(&wire);
            if has_non_marker_children(op, &dir_wire, path).await? {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: "refusing to delete non-empty S3 directory".to_owned(),
                });
            }
            let (del_res, del_cap) =
                with_s3_http_context(S3HttpRequestOverrides::default(), op.delete(&dir_wire)).await;
            return match del_res {
                Ok(()) => {
                    self.forget_raw_rel(path);
                    Ok(())
                }
                Err(err) if err.kind() == opendal::ErrorKind::NotFound => {
                    self.forget_raw_rel(path);
                    Ok(())
                }
                Err(err) => Err(map_s3_error(&err, &del_cap, Some(path), false)),
            };
        }

        let actual = stat_wire(op, path, &wire, false).await?;
        verify_expected_state(path, expected, actual.as_ref(), &caps)?;

        let Some(entry) = actual else {
            self.forget_raw_rel(path);
            return Ok(());
        };

        if entry.kind == EntryKind::Directory {
            let dir_wire = dir_wire_path(&wire);
            if has_non_marker_children(op, &dir_wire, path).await? {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: "refusing to delete non-empty S3 directory".to_owned(),
                });
            }
            let (del_res, del_cap) =
                with_s3_http_context(S3HttpRequestOverrides::default(), op.delete(&dir_wire)).await;
            return match del_res {
                Ok(()) => {
                    self.forget_raw_rel(path);
                    Ok(())
                }
                Err(err) if err.kind() == opendal::ErrorKind::NotFound => {
                    self.forget_raw_rel(path);
                    Ok(())
                }
                Err(err) => Err(map_s3_error(&err, &del_cap, Some(path), false)),
            };
        }

        let delete_if_match =
            strong_if_match_value(expected.etag.as_deref().or(entry.etag.as_deref()));
        let disable_del_retry = !caps.supports_atomic_rename || delete_if_match.is_none();
        let (del_res, del_cap) = with_s3_http_context(
            S3HttpRequestOverrides {
                delete_if_match,
                disable_retry: disable_del_retry,
            },
            op.delete(&wire),
        )
        .await;
        match del_res {
            Ok(()) => {
                self.forget_raw_rel(path);
                Ok(())
            }
            Err(err) if err.kind() == opendal::ErrorKind::NotFound => {
                self.forget_raw_rel(path);
                Ok(())
            }
            Err(err) => Err(map_s3_error(&err, &del_cap, Some(path), false)),
        }
    }

    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        let op = self.operator().await?;
        let (list_res, list_cap) = with_s3_http_context(
            S3HttpRequestOverrides::default(),
            op.list_with("/").recursive(true),
        )
        .await;
        let entries = list_res.map_err(|err| map_s3_error(&err, &list_cap, None, true))?;

        let mut removed = 0usize;
        for entry in entries {
            let key = entry.path().trim_start_matches('/');
            if key.is_empty() || key.ends_with('/') {
                continue;
            }
            let file_name = key.rsplit('/').next().unwrap_or(key);
            if is_matching_temp_file(file_name, &self.job8, op_id_filter) {
                let (del_res, _) =
                    with_s3_http_context(S3HttpRequestOverrides::default(), op.delete(key)).await;
                if del_res.is_ok() {
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    async fn cleanup_temp_file(
        &self,
        _target_path: &RelPath,
        _op_id: &str,
    ) -> Result<bool, StorageError> {
        // S3 `write_stream` uses atomic `PutObject` / multipart upload (aborted via
        // `AbortMultipartUpload`) and never stages `.sumsync.tmp.*` data objects for `Copy`.
        Ok(false)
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
                StorageError::Transient(format!("error hashing S3 object '{path}': {err}"))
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
