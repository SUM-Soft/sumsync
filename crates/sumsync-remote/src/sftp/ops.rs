//! [`StorageEndpoint`] implementation for [`SftpEndpoint`] (`docs/specs/remote.md` §8.3–§8.4.1).
//!
//! Covers root probing (dynamic case sensitivity **I6** + `posix-rename` atomicity §8.3.2), full
//! recursive scanning (§8.3.3: NFC collisions, **I10** permission barriers, system-folder /
//! reserved-temp skipping, `SymlinkPolicy`), streaming reads, streaming atomic / non-atomic
//! writes (**I4**, **I12**), conditional mutations, temp hygiene, and on-demand hashing.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Poll};

use async_trait::async_trait;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::client::rawsession::PendingWrite;
use russh_sftp::protocol::{Data, FileAttributes, FileType, OpenFlags, SftpHandle, StatusCode};
use sumsync_model::{
    CaseFoldingMode, CompiledFilterRules, ContentHash, DirectoryPruneDecision, EndpointSnapshot,
    EntryKind, ExpectedEntryState, FileEntry, HashAlgorithm, RelPath, RootInfo, ScanIssue,
    SymlinkPolicy, VerifyPolicy,
};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, ContentHasher, PreCommitHook, ResumeContext, ScanOptions,
    ScanResult, StorageEndpoint, StorageError, WriteReceipt,
};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use super::connect::{
    POSIX_RENAME_EXTENSION, PoisonOnDrop, SessionGuard, SftpPool, map_sftp_error,
    sftp_error_is_transport,
};
use super::{
    SFTP_READ_PIPELINE_DEPTH, SFTP_READER_CAPACITY, SFTP_STREAM_CHUNK_SIZE,
    SFTP_WRITE_PIPELINE_DEPTH, SftpEndpoint, entry_from_attrs, join_server_paths,
    validate_host_segment, verify_expected_state, write_state,
};
use crate::case_cache::{CacheEpoch, DirCaseCache};
use crate::common::{
    RetryPolicy, is_cancel_active, is_system_scan_entry, normalize_sibling_names,
    probe_case_sensitivity, sleep_backoff_cancellable, sort_scan_issues, wait_for_cancel_watch,
};

/// Bounded read-ahead chunk size for `read_stream` and `hash_remote_file` pipelining.
#[allow(clippy::cast_possible_truncation)]
const READER_CHUNK_SIZE: u32 = {
    assert!(SFTP_STREAM_CHUNK_SIZE <= u32::MAX as usize);
    SFTP_STREAM_CHUNK_SIZE as u32
};

// Compile-time check that SFTP per-worker streaming buffers stay strictly within the `<= 10 MiB`
// budget (`docs/SPEC.md` §13).
const _: () = {
    const PER_WORKER_BUDGET: usize = 10 * 1024 * 1024;
    // Write path: up to `SFTP_WRITE_PIPELINE_DEPTH` in-flight packets + accumulation buffer +
    // framing slack.
    assert!((SFTP_WRITE_PIPELINE_DEPTH + 2) * SFTP_STREAM_CHUNK_SIZE <= PER_WORKER_BUDGET);
    // Read path: up to `SFTP_READ_PIPELINE_DEPTH` in-flight reads + channel buffer + active
    // consumer buffer + slack.
    assert!(
        (SFTP_READ_PIPELINE_DEPTH + SFTP_READER_CAPACITY + 2) * SFTP_STREAM_CHUNK_SIZE
            <= PER_WORKER_BUDGET
    );
};

// ============================================================================
// Pipelined SFTP read & write helpers (§8.3.4 / §8.4.1 / Issue #153)
// ============================================================================

enum PendingReadState<'a> {
    Pending {
        fut: Pin<Box<dyn Future<Output = Result<Data, SftpError>> + Send + 'a>>,
        started: bool,
    },
    Ready(Result<Data, SftpError>),
}

struct PendingRead<'a> {
    offset: u64,
    requested_len: u32,
    is_eof_probe: bool,
    state: PendingReadState<'a>,
}

/// Bounded, offset-ordered SFTP read pipeliner shared by `read_stream` and `hash_remote_file`.
///
/// Probes the server's effective read size with a single request first (`chunk_len == None`), then
/// keeps up to `pipeline_depth` requests in flight concurrently. `size_hint` is strictly a
/// speculative fan-out cap — NEVER a substitute for real SFTP `StatusCode::Eof` / empty `Data`!
/// Once queued up to or past `size_hint`, the driver issues a single trailing EOF-confirmation
/// read (switching to full unbounded pipelining if trailing bytes are unexpectedly present so
/// oversized/grown files are detected and read completely). Any short read (`< requested_len`)
/// before EOF discards queued speculative requests past the gap, rewinds `next_offset` to
/// `req_offset + data.len()`, and either locks the initial cap or resets to a single probe read so
/// servers capping `SSH_FXP_READ` below `64 KiB` (e.g. `32 KiB`) or emitting transient short reads
/// never drop gaps, duplicate bytes, or terminate early.
struct PipelinedReadDriver<'a, F> {
    issue: F,
    next_offset: u64,
    size_hint: Option<u64>,
    max_chunk_size: u32,
    pipeline_depth: usize,
    chunk_len: Option<u32>,
    trailing_probe_in_flight: bool,
    eof: bool,
    pending: VecDeque<PendingRead<'a>>,
}

impl<'a, F, Fut> PipelinedReadDriver<'a, F>
where
    F: FnMut(u64, u32) -> Fut,
    Fut: Future<Output = Result<Data, SftpError>> + Send + 'a,
{
    fn new(
        start_offset: u64,
        size_hint: Option<u64>,
        max_chunk_size: u32,
        pipeline_depth: usize,
        issue: F,
    ) -> Self {
        Self {
            issue,
            next_offset: start_offset,
            size_hint,
            max_chunk_size: max_chunk_size.max(1),
            pipeline_depth: pipeline_depth.max(1),
            chunk_len: None,
            trailing_probe_in_flight: false,
            eof: false,
            pending: VecDeque::new(),
        }
    }

    fn clear_pending(&mut self) {
        self.pending.clear();
        self.trailing_probe_in_flight = false;
    }

    fn fill_pipeline(&mut self) {
        if self.eof {
            return;
        }
        let target_depth = if self.chunk_len.is_some() {
            self.pipeline_depth
        } else {
            // Probe the server's effective max read length with a single request before fanning out.
            1
        };
        let desired = self.chunk_len.unwrap_or(self.max_chunk_size).max(1);
        while self.pending.len() < target_depth {
            let (len, is_eof_probe) = match self.size_hint {
                Some(size) if self.next_offset < size => {
                    let rem = size - self.next_offset;
                    (u32::try_from(rem).unwrap_or(u32::MAX).min(desired), false)
                }
                Some(_) => {
                    // Already queued up to or past `size_hint`: issue at most one trailing EOF
                    // confirmation read at a time rather than fanning out speculative past-EOF
                    // requests on unchanged files.
                    if self.trailing_probe_in_flight {
                        break;
                    }
                    (desired, true)
                }
                None => (desired, false),
            };
            let req_offset = self.next_offset;
            let fut = Box::pin((self.issue)(req_offset, len));
            self.pending.push_back(PendingRead {
                offset: req_offset,
                requested_len: len,
                is_eof_probe,
                state: PendingReadState::Pending {
                    fut,
                    started: false,
                },
            });
            if is_eof_probe {
                self.trailing_probe_in_flight = true;
            }
            self.next_offset = self.next_offset.saturating_add(u64::from(len));
        }
    }

    async fn poll_front(&mut self) -> Option<(u64, u32, bool, Result<Data, SftpError>)> {
        std::future::poll_fn(|cx| {
            if self.pending.is_empty() {
                return Poll::Ready(None);
            }

            // Ensure every newly queued request is polled once so its wire packet is sent
            // immediately. Track whether index 0 was already polled in this tick to avoid polling
            // it twice unnecessarily.
            let mut polled_front = false;
            for (idx, entry) in self.pending.iter_mut().enumerate() {
                if let PendingReadState::Pending { fut, started } = &mut entry.state
                    && !*started
                {
                    *started = true;
                    if idx == 0 {
                        polled_front = true;
                    }
                    if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                        entry.state = PendingReadState::Ready(res);
                    }
                }
            }

            let front_ready = match self.pending.front_mut() {
                Some(entry) => match &mut entry.state {
                    PendingReadState::Ready(_) => true,
                    PendingReadState::Pending { fut, .. } => {
                        if polled_front {
                            false
                        } else if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                            entry.state = PendingReadState::Ready(res);
                            true
                        } else {
                            false
                        }
                    }
                },
                None => return Poll::Ready(None),
            };

            if front_ready {
                let entry = self.pending.pop_front().expect("checked non-empty");
                if entry.is_eof_probe {
                    self.trailing_probe_in_flight = false;
                }
                let PendingReadState::Ready(res) = entry.state else {
                    unreachable!("front_ready implies Ready state");
                };
                Poll::Ready(Some((
                    entry.offset,
                    entry.requested_len,
                    entry.is_eof_probe,
                    res,
                )))
            } else {
                Poll::Pending
            }
        })
        .await
    }

    async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, SftpError> {
        if self.eof {
            return Ok(None);
        }
        self.fill_pipeline();
        let Some((req_offset, req_len, is_eof_probe, res)) = self.poll_front().await else {
            self.eof = true;
            return Ok(None);
        };
        match res {
            Ok(data) => {
                if data.data.is_empty() {
                    self.clear_pending();
                    self.eof = true;
                    return Ok(None);
                }
                if data.data.len() > req_len as usize {
                    // Protocol violation: never emit overlapping/duplicated bytes when speculative
                    // reads may already be queued at `req_offset + req_len`.
                    self.clear_pending();
                    self.eof = true;
                    return Err(SftpError::UnexpectedBehavior(format!(
                        "SFTP server returned {} bytes for a {req_len}-byte read at offset {req_offset}",
                        data.data.len()
                    )));
                }
                let actual_len = data.data.len();
                let actual_end = req_offset.saturating_add(actual_len as u64);
                let is_short = actual_len < req_len as usize;

                if is_eof_probe {
                    // Trailing EOF probe returned actual bytes: the file is larger than
                    // `size_hint`! Clear the stale hint so remaining reads pipeline to true EOF.
                    self.size_hint = None;
                }

                if is_short {
                    // Discard any speculative requests queued beyond this short read so we never
                    // skip the gap between `actual_end` and `req_offset + req_len`.
                    self.clear_pending();
                    self.next_offset = actual_end;
                    if self.chunk_len.is_none() {
                        // Initial probe discovered the server's max read chunk size.
                        self.chunk_len = Some(u32::try_from(actual_len).unwrap_or(u32::MAX).max(1));
                    } else {
                        // Mid-stream short read: re-probe with a single request to adapt to either
                        // a reduced server cap or a transient short packet.
                        self.chunk_len = None;
                    }
                } else if self.chunk_len.is_none() {
                    self.chunk_len = Some(req_len);
                }

                Ok(Some(data.data))
            }
            Err(SftpError::Status(status)) if status.status_code == StatusCode::Eof => {
                self.clear_pending();
                self.eof = true;
                Ok(None)
            }
            Err(err) => {
                self.clear_pending();
                self.eof = true;
                Err(err)
            }
        }
    }
}

/// Drains remaining in-flight `PendingWrite` acknowledgements after an error or abort so
/// concurrent SFTP servers finish processing already-transmitted writes before `close`/`remove`.
/// Stops immediately and returns `true` (broken) if any reply hits a transport-level failure.
async fn drain_pending_writes(in_flight: &mut VecDeque<PendingWrite>) -> bool {
    while let Some(pending) = in_flight.pop_front() {
        if let Err(err) = pending.await
            && sftp_error_is_transport(&err)
        {
            in_flight.clear();
            return true;
        }
    }
    false
}

async fn fail_write_after_drain(
    in_flight: &mut VecDeque<PendingWrite>,
    err: &SftpError,
) -> (bool, StorageError) {
    let transport_broken = if sftp_error_is_transport(err) {
        in_flight.clear();
        true
    } else {
        drain_pending_writes(in_flight).await
    };
    (transport_broken, map_sftp_error(err))
}

/// Streams `stream` into `handle` with bounded pipelined `write_nowait` RPCs
/// (`<= SFTP_WRITE_PIPELINE_DEPTH` in flight), accumulating short source reads up to
/// `SFTP_STREAM_CHUNK_SIZE` (`64 KiB`), enforcing `bytes_written <= total_size` on every read
/// return (**I4**), and awaiting every in-flight write ACK before returning (**I12**).
///
/// On any write error, source read error, or size overflow, drains remaining in-flight writes
/// (stopping immediately on transport failure) so `close` and temp cleanup never race with
/// already-queued packets. Holds [`PoisonOnDrop`] armed until all in-flight writes settle so
/// future cancellation poisons the pooled session instead of returning it dirty.
async fn write_stream_pipelined(
    guard: &mut SessionGuard,
    handle: &SftpHandle,
    path: &RelPath,
    total_size: u64,
    stream: &mut BoxAsyncRead,
    hasher: &mut Option<ContentHasher>,
) -> Result<u64, StorageError> {
    let (sftp, broken) = guard.sftp_raw_parts();
    let mut poison = PoisonOnDrop::new(broken);
    let mut in_flight: VecDeque<PendingWrite> = VecDeque::with_capacity(SFTP_WRITE_PIPELINE_DEPTH);
    let mut buf = vec![0u8; SFTP_STREAM_CHUNK_SIZE];
    let mut filled: usize = 0;
    let mut bytes_written: u64 = 0;
    let mut offset: u64 = 0;
    let mut eof = false;

    let res: Result<u64, (bool, StorageError)> = async {
        loop {
            while !eof && filled < buf.len() {
                let n = match stream.read(&mut buf[filled..]).await {
                    Ok(n) => n,
                    Err(err) => {
                        let transport_broken = drain_pending_writes(&mut in_flight).await;
                        return Err((
                            transport_broken,
                            StorageError::Transient(format!(
                                "failed reading source stream for '{path}': {err}"
                            )),
                        ));
                    }
                };
                if n == 0 {
                    eof = true;
                    break;
                }
                let next_total = bytes_written.saturating_add(n as u64);
                if next_total > total_size {
                    let transport_broken = drain_pending_writes(&mut in_flight).await;
                    return Err((
                        transport_broken,
                        StorageError::VerificationMismatch {
                            path: path.clone(),
                            expected: format!("{total_size} bytes"),
                            actual: format!("at least {next_total} bytes"),
                        },
                    ));
                }
                bytes_written = next_total;
                filled += n;
            }

            if filled == 0 {
                break;
            }

            // Free a pipeline slot after accumulating the next chunk so reading from the source
            // overlaps with waiting for the oldest SFTP write acknowledgement.
            if in_flight.len() >= SFTP_WRITE_PIPELINE_DEPTH {
                let oldest = in_flight.pop_front().expect("checked non-empty");
                if let Err(err) = oldest.await {
                    return Err(fail_write_after_drain(&mut in_flight, &err).await);
                }
            }

            if let Some(h) = hasher.as_mut() {
                h.update(&buf[..filled]);
            }
            let pending = match sftp.write_nowait(handle.as_bytes(), offset, &buf[..filled]) {
                Ok(pending) => pending,
                Err(err) => return Err(fail_write_after_drain(&mut in_flight, &err).await),
            };
            in_flight.push_back(pending);
            offset = offset.saturating_add(filled as u64);
            filled = 0;

            if eof {
                break;
            }
        }

        // Wait for every pipelined write to succeed cleanly before close / setstat /
        // before_commit / VerifyReadBack / posix-rename (**I12**).
        while let Some(pending) = in_flight.pop_front() {
            if let Err(err) = pending.await {
                return Err(fail_write_after_drain(&mut in_flight, &err).await);
            }
        }

        Ok(bytes_written)
    }
    .await;

    match res {
        Ok(written) => {
            poison.disarm();
            Ok(written)
        }
        Err((transport_broken, err)) => {
            if !transport_broken {
                poison.disarm();
            }
            Err(err)
        }
    }
}

// ============================================================================
// Background SFTP read stream
// ============================================================================

/// [`AsyncRead`] adapter pumped by a background task that issues bounded SFTP `READ` requests into
/// a bounded channel, so `read_stream` never buffers a whole file in RAM and `poll_read` never
/// blocks an executor thread.
struct SftpStreamReader {
    rx: mpsc::Receiver<Result<Vec<u8>, StorageError>>,
    buf: Vec<u8>,
    pos: usize,
    done: bool,
}

impl AsyncRead for SftpStreamReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.pos < this.buf.len() {
                let available = this.buf.len() - this.pos;
                let n = available.min(buf.remaining());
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
                    this.buf.clear();
                    this.pos = 0;
                    return Poll::Ready(Err(io::Error::other(err.to_string())));
                }
                Poll::Ready(None) => {
                    // Sender dropped (clean EOF or the background pump finished).
                    this.done = true;
                    this.buf.clear();
                    this.pos = 0;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

// ============================================================================
// Shared helpers
// ============================================================================

/// Verifies the SFTP root is reachable and is a directory (**I8**: never an empty snapshot on an
/// unreachable / missing root).
async fn verify_root_reachable(guard: &mut SessionGuard, root: &str) -> Result<(), StorageError> {
    match guard.call_raw(|s| Box::pin(s.lstat(root.to_owned()))).await {
        Ok(attrs) if matches!(attrs.attrs.file_type(), FileType::Dir) => Ok(()),
        Ok(_) => Err(StorageError::RootUnavailable(format!(
            "SFTP root '{root}' is not a directory"
        ))),
        Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => {
            Err(StorageError::RootUnavailable(format!(
                "SFTP root '{root}' does not exist or appears unmounted"
            )))
        }
        Err(SftpError::Status(status)) if status.status_code == StatusCode::PermissionDenied => {
            Err(StorageError::PermissionDenied(format!(
                "SFTP root '{root}' is not accessible: {}",
                status.error_message
            )))
        }
        Err(err) => Err(map_sftp_error(&err)),
    }
}

/// Verifies that every ancestor directory of `rel` is a non-symlink directory contained inside
/// the canonical sync root (`lstat` + `REALPATH` containment). Returns the canonical root path.
///
/// Fails closed on any symlinked ancestor, non-directory ancestor, escaping `REALPATH`, or
/// non-`NoSuchFile` `lstat` error. Stops walking at the first missing (`NoSuchFile`) ancestor
/// (since no deeper ancestor can exist beneath it).
pub(crate) async fn verify_ancestors_no_symlink_and_contained(
    guard: &mut SessionGuard,
    endpoint: &SftpEndpoint,
    rel: &RelPath,
) -> Result<String, StorageError> {
    let canonical_root = canonicalize_path(guard, &endpoint.remote_root()).await?;
    for anc in rel.ancestors() {
        let anc_remote = endpoint.remote_path(&anc);
        match guard
            .call_raw(|s| Box::pin(s.lstat(anc_remote.clone())))
            .await
        {
            Ok(attr_packet) => match attr_packet.attrs.file_type() {
                FileType::Symlink => {
                    return Err(StorageError::PermissionDenied(format!(
                        "refusing to traverse symlink ancestor '{anc}' for '{rel}'"
                    )));
                }
                FileType::Dir => {
                    let canonical_anc = canonicalize_path(guard, &anc_remote).await?;
                    if !follow_contained(&canonical_root, &canonical_anc) {
                        return Err(StorageError::PermissionDenied(format!(
                            "ancestor '{anc}' for '{rel}' escapes the canonical sync root"
                        )));
                    }
                }
                _ => {
                    return Err(StorageError::PreconditionFailed {
                        path: anc.clone(),
                        reason: format!("ancestor '{anc}' for '{rel}' is not a directory"),
                    });
                }
            },
            Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => {
                break;
            }
            Err(err) => return Err(map_sftp_error(&err)),
        }
    }
    Ok(canonical_root)
}

/// Closes `handle` on `guard` only when the session is still healthy, avoiding a 30–60 s hang
/// after a transport timeout.
async fn close_if_healthy(guard: &mut SessionGuard, handle: SftpHandle) {
    if !guard.is_broken() {
        let _ = guard.call(|s| Box::pin(s.close(handle))).await;
    }
}

/// Converts Unix epoch milliseconds to an SFTP v3 `u32` timestamp in seconds, clamping negative
/// (pre-1970) timestamps to `0` instead of wrapping to `u32::MAX` (year 2106).
pub(crate) fn mtime_ms_to_sftp_secs(mtime_ms: i64) -> u32 {
    let secs = mtime_ms.div_euclid(1_000);
    if secs <= 0 {
        0
    } else {
        u32::try_from(secs).unwrap_or(u32::MAX)
    }
}

/// Resolves `remote` to its canonical absolute path via `REALPATH`.
///
/// FAILS CLOSED on a `REALPATH` error (including `NoSuchFile`, which real OpenSSH answers
/// when the path cannot be canonicalized) and on an empty/whitespace reply: the containment
/// guards (`follow_contained`) must NEVER observe an uncanonicalized or blank path —
/// echoing the input on failure would let `<root>/../outside/missing`-style or
/// vanished/dangling paths under an escaping symlink directory falsely pass containment
/// (issue #108). Callers handle `Err` per contract: absent entries never reach the guard
/// (`stat` returns `Ok(None)` from `lstat` first), and dangling symlinks under `Follow`
/// record the raw entry (scan/stat) or fail closed (`read_stream`).
async fn canonicalize_path(guard: &mut SessionGuard, remote: &str) -> Result<String, StorageError> {
    let name = guard
        .call(|s| Box::pin(s.realpath(remote.to_owned())))
        .await?;
    name.files
        .first()
        .map(|file| file.filename.clone())
        // A blank filename is as unusable as an empty reply: reject it (issue #108).
        .filter(|path| !path.trim().is_empty())
        .ok_or_else(|| {
            StorageError::Permanent(format!("REALPATH returned an empty reply for '{remote}'"))
        })
}

/// LSTATs `remote` and builds a [`FileEntry`] (populating `symlink_target` for symlinks), or
/// `Ok(None)` when the entry is absent.
async fn lstat_entry(
    guard: &mut SessionGuard,
    rel: &RelPath,
    remote: &str,
) -> Result<Option<FileEntry>, StorageError> {
    match guard
        .call_raw(|s| Box::pin(s.lstat(remote.to_owned())))
        .await
    {
        Ok(attr_packet) => {
            let mut entry = entry_from_attrs(rel.clone(), &attr_packet.attrs);
            if entry.kind == EntryKind::Symlink {
                match read_link(guard, remote).await {
                    Ok(target) => entry.symlink_target = Some(target),
                    Err(err) if guard.is_broken() => return Err(err),
                    Err(_) => {}
                }
            }
            Ok(Some(entry))
        }
        Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => Ok(None),
        Err(err) => Err(map_sftp_error(&err)),
    }
}

async fn read_link(guard: &mut SessionGuard, remote: &str) -> Result<String, StorageError> {
    guard
        .call(|s| Box::pin(s.readlink(remote.to_owned())))
        .await
        .map(|name| {
            name.files
                .first()
                .map_or_else(String::new, |file| file.filename.clone())
        })
}

/// Lists a directory's raw entry names (`opendir` + `readdir` until EOF), closing the handle on
/// every path. Returns `Ok(None)` when the directory is missing or unreadable so callers never
/// cache a fake empty directory listing.
async fn list_dir_names_opt(
    guard: &mut SessionGuard,
    remote: &str,
) -> Result<Option<Vec<String>>, StorageError> {
    let dir = match guard
        .call_raw(|s| Box::pin(s.opendir(remote.to_owned())))
        .await
    {
        Ok(dir) => dir,
        Err(SftpError::Status(status))
            if status.status_code == StatusCode::NoSuchFile
                || status.status_code == StatusCode::PermissionDenied =>
        {
            return Ok(None);
        }
        Err(err) => return Err(map_sftp_error(&err)),
    };
    let handle = dir.handle;
    let mut names = Vec::new();
    let mut result = Ok(());
    loop {
        match guard
            .call_raw(|s| Box::pin(s.readdir(handle.clone())))
            .await
        {
            Ok(packet) => {
                if packet.files.is_empty() {
                    break;
                }
                for file in packet.files {
                    if file.filename != "." && file.filename != ".." {
                        names.push(file.filename);
                    }
                }
            }
            Err(SftpError::Status(status)) if status.status_code == StatusCode::Eof => break,
            Err(err) => {
                result = Err(map_sftp_error(&err));
                break;
            }
        }
    }
    close_if_healthy(guard, handle).await;
    result?;
    Ok(Some(names))
}

/// Returns `true` when a case-colliding sibling (same case-fold under `capabilities.case_folding`,
/// different raw name) exists in the parent directory of `target` — used to refuse no-clobber
/// writes that would silently alias on case-insensitive servers. `exclude_file_name` skips one
/// raw sibling name (the move source's own name for same-parent case-only renames, which must
/// not self-block the destination check, issue #108).
async fn case_collision_exists(
    guard: &mut SessionGuard,
    endpoint: &SftpEndpoint,
    target: &RelPath,
    capabilities: &sumsync_model::EndpointCapabilities,
    exclude_file_name: Option<&str>,
) -> Result<bool, StorageError> {
    if capabilities.is_case_sensitive() {
        return Ok(false);
    }
    if let Some(collides) =
        endpoint
            .case_cache
            .check_collision(target, capabilities.case_folding, exclude_file_name)
    {
        return Ok(collides);
    }
    let parent_rel = target.parent();
    let parent_remote = match parent_rel {
        Some(ref parent) => endpoint.remote_path(parent),
        None => endpoint.remote_root(),
    };
    let target_key = RelPath::from_segments([target.file_name()])
        .map(|seg| seg.case_folded_with(capabilities.case_folding))
        .ok();
    let Some(target_key) = target_key else {
        return Ok(false);
    };
    let epoch = endpoint
        .case_cache
        .current_epoch_for(parent_rel.as_ref(), capabilities.case_folding);
    let Some(names) = list_dir_names_opt(guard, &parent_remote).await? else {
        return Ok(false);
    };
    endpoint.case_cache.populate_dir_if_fresh(
        parent_rel.as_ref(),
        names.iter().map(String::as_str),
        epoch,
        capabilities.case_folding,
    );
    Ok(names.iter().any(|name| {
        if name == target.file_name() || Some(name.as_str()) == exclude_file_name {
            return false;
        }
        RelPath::from_segments([name.as_str()])
            .is_ok_and(|seg| seg.case_folded_with(capabilities.case_folding) == target_key)
    }))
}

// ============================================================================
// StorageEndpoint implementation
// ============================================================================

/// Immutable parent-linked ancestor canonical-path chain carried by each queued directory
/// during concurrent [`SftpEndpoint::scan_with_options`] under `SymlinkPolicy::Follow`
/// (issue #108, **I2**).
///
/// O(1) to extend when queuing a child directory, `Send + Sync`, and avoids the false-skip bug
/// of a global `visited` set (a directory reached via two non-ancestor paths such as a sibling
/// symlink `a_link -> z_real` and `z_real` is scanned under both, while any true ancestor cycle
/// terminates cleanly).
#[derive(Clone, Default)]
struct AncestorChain {
    head: Option<Arc<AncestorNode>>,
}

struct AncestorNode {
    canonical: String,
    parent: Option<Arc<AncestorNode>>,
}

impl AncestorChain {
    fn push(&self, canonical: String) -> Self {
        Self {
            head: Some(Arc::new(AncestorNode {
                canonical,
                parent: self.head.clone(),
            })),
        }
    }

    fn contains(&self, canonical: &str) -> bool {
        let mut cursor = self.head.as_deref();
        while let Some(node) = cursor {
            if node.canonical == canonical {
                return true;
            }
            cursor = node.parent.as_deref();
        }
        false
    }
}

/// One queued directory task for concurrent [`SftpEndpoint::scan_with_options`].
struct PendingSftpDir {
    rel_dir: Option<RelPath>,
    opendir_path: String,
    parent_raw_rel: String,
    ancestors: AncestorChain,
}

/// Per-directory scan output merged deterministically on the coordinator task.
enum DirScanOutcome {
    Listed {
        rel_dir: Option<RelPath>,
        dir_epoch: CacheEpoch,
        raw_names: Vec<String>,
        issues: Vec<ScanIssue>,
        raw_rels: Vec<(RelPath, String)>,
        entries: Vec<(RelPath, FileEntry)>,
        pruned_dirs: Vec<RelPath>,
        children: Vec<PendingSftpDir>,
    },
    DeniedSubdir {
        rel_dir: RelPath,
        message: String,
    },
}

/// Shared cloneable context passed into concurrent SFTP directory-scan worker tasks.
#[derive(Clone)]
struct SftpScanCtx {
    pool: SftpPool,
    case_cache: Arc<DirCaseCache>,
    version_folder: Arc<str>,
    symlink_policy: SymlinkPolicy,
    follow: bool,
    canonical_root: Arc<str>,
    base_path: Option<Arc<str>>,
    root_path: Option<RelPath>,
    prune_rules: Option<Arc<CompiledFilterRules>>,
    discovered: Option<Arc<AtomicUsize>>,
    case_mode: CaseFoldingMode,
    retry_policy: RetryPolicy,
    cancel: Option<tokio::sync::watch::Receiver<bool>>,
}

impl SftpScanCtx {
    fn from_endpoint(
        endpoint: &SftpEndpoint,
        options: &ScanOptions,
        canonical_root: String,
        case_mode: CaseFoldingMode,
        cancel: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Self {
        Self {
            pool: endpoint.pool.clone(),
            case_cache: Arc::clone(&endpoint.case_cache),
            version_folder: Arc::from(endpoint.version_folder.as_str()),
            symlink_policy: endpoint.symlink_policy,
            follow: endpoint.symlink_policy == SymlinkPolicy::Follow,
            canonical_root: Arc::from(canonical_root),
            base_path: endpoint.base_path.as_deref().map(Arc::from),
            root_path: endpoint.root_path.clone(),
            prune_rules: options.prune_rules.clone(),
            discovered: options.discovered.clone(),
            case_mode,
            retry_policy: endpoint.retry_policy.clone(),
            cancel,
        }
    }

    fn remote_path_from_raw(&self, raw_rel: &str) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if let Some(ref base) = self.base_path {
            parts.push(base.as_ref());
        }
        if let Some(ref root) = self.root_path {
            for seg in root.segments() {
                parts.push(seg);
            }
        }
        if !raw_rel.is_empty() {
            parts.push(raw_rel);
        }
        join_server_paths(&parts)
    }

    fn record_discovered(&self, count: usize) {
        if let Some(ref counter) = self.discovered {
            counter.fetch_add(count, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn is_cancelled(&self) -> bool {
        is_cancel_active(self.cancel.as_ref())
    }
}

/// Scans one directory on `guard` (with bounded retry when `guard` breaks with a transport
/// `Transient` error), returning `(outcome, optional_healthy_guard)` so the coordinator can
/// bounce warm sessions directly across `JoinSet` tasks without extra `realpath(".")` probes.
async fn scan_one_sftp_dir_with_retry(
    ctx: SftpScanCtx,
    task: PendingSftpDir,
    mut initial_guard: Option<SessionGuard>,
) -> (Result<DirScanOutcome, StorageError>, Option<SessionGuard>) {
    let mut attempt = 0_u32;
    loop {
        if ctx.is_cancelled() {
            return (
                Err(StorageError::Transient("SFTP scan cancelled".to_owned())),
                initial_guard,
            );
        }
        let mut guard = match initial_guard.take() {
            Some(g) => g,
            None => match ctx.pool.acquire().await {
                Ok(g) => g,
                Err(err) => {
                    let retryable = matches!(err, StorageError::Transient(ref msg) if !msg.contains("timed out after"));
                    if !retryable
                        || ctx.is_cancelled()
                        || !ctx.retry_policy.should_retry(attempt, true)
                    {
                        return (Err(err), None);
                    }
                    let delay = ctx.retry_policy.jittered_delay(attempt, None);
                    attempt = attempt.saturating_add(1);
                    if sleep_backoff_cancellable(delay, ctx.cancel.as_ref()).await {
                        return (
                            Err(StorageError::Transient(
                                "SFTP scan cancelled during reconnect backoff".to_owned(),
                            )),
                            None,
                        );
                    }
                    continue;
                }
            },
        };

        let res = scan_one_sftp_dir_on_guard(&ctx, &mut guard, &task).await;
        let broken = guard.is_broken();
        match res {
            Ok(outcome) => {
                let healthy = (!broken).then_some(guard);
                return (Ok(outcome), healthy);
            }
            Err(err) => {
                if !broken
                    || !matches!(err, StorageError::Transient(_))
                    || ctx.is_cancelled()
                    || !ctx.retry_policy.should_retry(attempt, true)
                {
                    let healthy = (!broken).then_some(guard);
                    return (Err(err), healthy);
                }
                // Drop broken guard immediately so it closes off-thread instead of returning to idle.
                drop(guard);
                let delay = ctx.retry_policy.jittered_delay(attempt, None);
                attempt = attempt.saturating_add(1);
                if sleep_backoff_cancellable(delay, ctx.cancel.as_ref()).await {
                    return (
                        Err(StorageError::Transient(
                            "SFTP scan cancelled during reconnect backoff".to_owned(),
                        )),
                        None,
                    );
                }
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn scan_one_sftp_dir_on_guard(
    ctx: &SftpScanCtx,
    guard: &mut SessionGuard,
    task: &PendingSftpDir,
) -> Result<DirScanOutcome, StorageError> {
    let dir_epoch = ctx
        .case_cache
        .current_epoch_for(task.rel_dir.as_ref(), ctx.case_mode);
    let opendir_path = task.opendir_path.clone();
    let dir = match guard.call_raw(|s| Box::pin(s.opendir(opendir_path))).await {
        Ok(dir) => dir,
        Err(SftpError::Status(status)) if status.status_code == StatusCode::PermissionDenied => {
            // **I10** unreadable SUBDIRECTORY barrier: emit the issue and continue siblings.
            // An unreadable ROOT fails closed (**I8**) — never an empty snapshot.
            if let Some(rel) = &task.rel_dir {
                return Ok(DirScanOutcome::DeniedSubdir {
                    rel_dir: rel.clone(),
                    message: status.error_message,
                });
            }
            return Err(StorageError::PermissionDenied(status.error_message));
        }
        Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => {
            // Fail closed if a previously-observed subdirectory vanished mid-scan (**I10**),
            // or if the root itself disappeared (**I8**).
            if let Some(rel) = &task.rel_dir {
                return Err(StorageError::Transient(format!(
                    "subdirectory '{rel}' vanished during scan; aborting to prevent false deletions (I10): {}",
                    status.error_message
                )));
            }
            return Err(StorageError::RootUnavailable(format!(
                "SFTP root '{}' does not exist",
                task.opendir_path
            )));
        }
        Err(err) => {
            // Transport/protocol errors abort the scan (fail closed) on the root or any
            // subdirectory — only `PermissionDenied` barriers a subtree (**I10**).
            return Err(map_sftp_error(&err));
        }
    };

    let handle = dir.handle;
    let mut raw_names: Vec<String> = Vec::new();
    let mut readdir_dirs: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut collect_err = None;
    let mut root_denied = None;
    let mut dir_denied_msg = None;
    loop {
        if ctx.is_cancelled() {
            close_if_healthy(guard, handle).await;
            return Err(StorageError::Transient("SFTP scan cancelled".to_owned()));
        }
        match guard
            .call_raw(|s| Box::pin(s.readdir(handle.clone())))
            .await
        {
            Ok(packet) => {
                if packet.files.is_empty() {
                    break;
                }
                let listed_before = raw_names.len();
                for file in packet.files {
                    if file.filename != "." && file.filename != ".." {
                        if file.attrs.file_type().is_dir() {
                            readdir_dirs.insert(file.filename.clone());
                        }
                        raw_names.push(file.filename);
                    }
                }
                ctx.record_discovered(raw_names.len() - listed_before);
            }
            Err(SftpError::Status(status)) if status.status_code == StatusCode::Eof => {
                break;
            }
            Err(SftpError::Status(status))
                if status.status_code == StatusCode::PermissionDenied =>
            {
                if task.rel_dir.is_some() {
                    dir_denied_msg = Some(status.error_message);
                    break;
                }
                // Root readdir denied => close handle first, then fail closed (**I8**).
                root_denied = Some(StorageError::PermissionDenied(status.error_message));
                break;
            }
            Err(err) => {
                collect_err = Some(map_sftp_error(&err));
                break;
            }
        }
    }
    close_if_healthy(guard, handle).await;
    if let Some(err) = root_denied {
        return Err(err);
    }
    if let Some(err) = collect_err {
        return Err(err);
    }
    if let Some(message) = dir_denied_msg
        && let Some(rel) = &task.rel_dir
    {
        // Never process partial `raw_names` from a denied directory (**I10**).
        return Ok(DirScanOutcome::DeniedSubdir {
            rel_dir: rel.clone(),
            message,
        });
    }

    // NFC-normalize + collision-detect siblings (shared helper, §8.3.3).
    let normalization = normalize_sibling_names(raw_names.iter().map(String::as_str));
    let mut issues = Vec::with_capacity(normalization.issues.len());
    for mut issue in normalization.issues {
        if let Some(parent) = &task.rel_dir {
            match &mut issue {
                ScanIssue::NormalizationCollision {
                    normalized_path, ..
                } => {
                    let joined = parent.join_path(normalized_path);
                    *normalized_path = joined;
                }
                ScanIssue::InvalidLocalPath { raw_path, .. } => {
                    let prefixed = format!("{}/{}", parent.as_str(), raw_path);
                    *raw_path = prefixed;
                }
                ScanIssue::PermissionDenied { .. } => {}
            }
        }
        issues.push(issue);
    }

    // Process children in deterministic (sorted) order.
    let mut sorted_unique: BTreeMap<&RelPath, &String> = BTreeMap::new();
    for (rel, raw) in &normalization.unique {
        sorted_unique.insert(rel, raw);
    }
    let mut raw_rels: Vec<(RelPath, String)> = Vec::new();
    let mut entries: Vec<(RelPath, FileEntry)> = Vec::new();
    let mut pruned_dirs: Vec<RelPath> = Vec::new();
    let mut children: Vec<PendingSftpDir> = Vec::new();

    for (seg_rel, raw_name) in sorted_unique {
        if ctx.is_cancelled() {
            return Err(StorageError::Transient("SFTP scan cancelled".to_owned()));
        }
        let child_rel = match task.rel_dir.as_ref() {
            Some(parent) => parent.join_path(seg_rel),
            None => seg_rel.clone(),
        };
        let system_excluded = ctx
            .prune_rules
            .as_ref()
            .is_some_and(|rules| rules.is_system_excluded(&child_rel))
            || is_system_scan_entry(child_rel.file_name(), &ctx.version_folder);
        if system_excluded {
            continue;
        }

        let child_raw_rel = if task.parent_raw_rel.is_empty() {
            raw_name.clone()
        } else {
            format!("{}/{raw_name}", task.parent_raw_rel)
        };
        if child_raw_rel != child_rel.as_str() {
            raw_rels.push((child_rel.clone(), child_raw_rel.clone()));
        }

        let was_dir = readdir_dirs.contains(raw_name);
        let child_remote = ctx.remote_path_from_raw(&child_raw_rel);
        let Some(entry) = lstat_entry(guard, &child_rel, &child_remote).await? else {
            if was_dir {
                return Err(StorageError::Transient(format!(
                    "directory '{child_rel}' vanished between readdir and lstat during scan"
                )));
            }
            continue;
        };

        if entry.kind == EntryKind::Symlink {
            match ctx.symlink_policy {
                SymlinkPolicy::Skip | SymlinkPolicy::PreserveIfSupported => {
                    entries.push((child_rel, entry));
                    continue;
                }
                SymlinkPolicy::Follow => {
                    let canonical_target = match canonicalize_path(guard, &child_remote).await {
                        Ok(target) => target,
                        // Never downgrade a transport disconnect into a raw/dangling symlink —
                        // propagate so the retry loop reconnects or fails closed (**I2**).
                        Err(err) if guard.is_broken() => return Err(err),
                        Err(_) => {
                            // Broken / dangling / looping symlink: record raw entry.
                            entries.push((child_rel, entry));
                            continue;
                        }
                    };
                    if !follow_contained(&ctx.canonical_root, &canonical_target) {
                        // Escape guard: never dereference outside the canonical root.
                        entries.push((child_rel, entry));
                        continue;
                    }
                    if task.ancestors.contains(&canonical_target) {
                        // True cycle: canonical target is an ACTIVE ancestor in this path's chain.
                        entries.push((child_rel, entry));
                        continue;
                    }
                    match lstat_entry(guard, &child_rel, &canonical_target).await? {
                        Some(target_entry) => {
                            let mut followed = target_entry;
                            followed.path = child_rel.clone();
                            followed.symlink_target = None;
                            let is_dir = followed.kind == EntryKind::Directory;
                            entries.push((child_rel.clone(), followed));
                            if is_dir {
                                if let Some(rules) = ctx.prune_rules.as_ref() {
                                    match rules.classify_directory_prune(&child_rel) {
                                        DirectoryPruneDecision::Traverse => {}
                                        DirectoryPruneDecision::PruneSystemExcluded => continue,
                                        DirectoryPruneDecision::PruneUserExcluded => {
                                            pruned_dirs.push(child_rel);
                                            continue;
                                        }
                                    }
                                }
                                children.push(PendingSftpDir {
                                    rel_dir: Some(child_rel),
                                    opendir_path: child_remote,
                                    parent_raw_rel: child_raw_rel,
                                    ancestors: task.ancestors.push(canonical_target),
                                });
                            }
                        }
                        None => {
                            entries.push((child_rel, entry));
                        }
                    }
                    continue;
                }
            }
        }

        let is_dir = entry.kind == EntryKind::Directory;
        entries.push((child_rel.clone(), entry));

        if is_dir {
            if let Some(rules) = ctx.prune_rules.as_ref() {
                match rules.classify_directory_prune(&child_rel) {
                    DirectoryPruneDecision::Traverse => {}
                    DirectoryPruneDecision::PruneSystemExcluded => continue,
                    DirectoryPruneDecision::PruneUserExcluded => {
                        pruned_dirs.push(child_rel);
                        continue;
                    }
                }
            }
            let child_ancestors = if ctx.follow {
                let canonical = canonicalize_path(guard, &child_remote).await?;
                if task.ancestors.contains(&canonical) {
                    // Self-referencing subtree / bind-mount alias in this path's ancestor chain.
                    continue;
                }
                task.ancestors.push(canonical)
            } else {
                AncestorChain::default()
            };
            children.push(PendingSftpDir {
                rel_dir: Some(child_rel),
                opendir_path: child_remote,
                parent_raw_rel: child_raw_rel,
                ancestors: child_ancestors,
            });
        }
    }

    Ok(DirScanOutcome::Listed {
        rel_dir: task.rel_dir.clone(),
        dir_epoch,
        raw_names,
        issues,
        raw_rels,
        entries,
        pruned_dirs,
        children,
    })
}

/// Non-recursive directory listing (`StorageEndpoint::list_dir` / `list_root_dir`) without
/// following symlinks, enforcing NFC normalization and failing closed on NFC collisions and
/// permission errors (`docs/specs/storage.md` §4).
#[allow(clippy::too_many_lines)]
async fn list_dir_impl(
    endpoint: &SftpEndpoint,
    path: Option<&RelPath>,
) -> Result<Option<Vec<FileEntry>>, StorageError> {
    let remote_root = endpoint.remote_root();
    let parent_raw_rel = path.map(|p| {
        endpoint
            .raw_rel_override(p)
            .unwrap_or_else(|| p.as_str().to_owned())
    });
    let remote_dir = match path {
        Some(p) => endpoint.remote_path(p),
        None => remote_root,
    };
    let path_owned = path.cloned();

    endpoint
        .with_idempotent_session_retry("SFTP list_dir", |mut guard| {
            let remote_dir = remote_dir.clone();
            let parent_raw_rel = parent_raw_rel.clone();
            let path_owned = path_owned.clone();
            async move {
                let res: Result<Option<Vec<FileEntry>>, StorageError> = async {
                    if let Some(ref p) = path_owned {
                        match verify_ancestors_no_symlink_and_contained(&mut guard, endpoint, p)
                            .await
                        {
                            Ok(_) => {}
                            Err(StorageError::PreconditionFailed { .. }) => return Ok(None),
                            Err(err) => return Err(err),
                        }
                        let Some(entry) = lstat_entry(&mut guard, p, &remote_dir).await? else {
                            return Ok(None);
                        };
                        if entry.kind != EntryKind::Directory {
                            return Ok(None);
                        }
                    } else {
                        verify_root_reachable(&mut guard, &remote_dir).await?;
                    }

                    let dir = match guard
                        .call_raw(|s| Box::pin(s.opendir(remote_dir.clone())))
                        .await
                    {
                        Ok(dir) => dir,
                        Err(SftpError::Status(status))
                            if status.status_code == StatusCode::NoSuchFile =>
                        {
                            if path_owned.is_some() {
                                return Ok(None);
                            }
                            return Err(StorageError::RootUnavailable(format!(
                                "SFTP root '{remote_dir}' does not exist"
                            )));
                        }
                        Err(SftpError::Status(status))
                            if status.status_code == StatusCode::PermissionDenied =>
                        {
                            let desc = path_owned
                                .as_ref()
                                .map_or_else(|| remote_dir.clone(), ToString::to_string);
                            return Err(StorageError::PermissionDenied(format!(
                                "permission denied listing SFTP directory '{desc}'"
                            )));
                        }
                        Err(err) => return Err(map_sftp_error(&err)),
                    };

                    let handle = dir.handle;
                    let mut raw_names = Vec::new();
                    let mut read_res = Ok(());
                    loop {
                        match guard
                            .call_raw(|s| Box::pin(s.readdir(handle.clone())))
                            .await
                        {
                            Ok(packet) => {
                                if packet.files.is_empty() {
                                    break;
                                }
                                for file in packet.files {
                                    if file.filename != "." && file.filename != ".." {
                                        raw_names.push(file.filename);
                                    }
                                }
                            }
                            Err(SftpError::Status(status))
                                if status.status_code == StatusCode::Eof =>
                            {
                                break;
                            }
                            Err(err) => {
                                read_res = Err(map_sftp_error(&err));
                                break;
                            }
                        }
                    }
                    close_if_healthy(&mut guard, handle).await;
                    read_res?;

                    let normalization = normalize_sibling_names(raw_names.iter());
                    for issue in normalization.issues {
                        match issue {
                            ScanIssue::NormalizationCollision {
                                normalized_path,
                                raw_names,
                            } => {
                                let full_path = match &path_owned {
                                    Some(p) => p.join_path(&normalized_path),
                                    None => normalized_path,
                                };
                                return Err(StorageError::Permanent(format!(
                                    "NFC normalization collision at '{full_path}': {raw_names:?}"
                                )));
                            }
                            ScanIssue::InvalidLocalPath { raw_path, reason } => {
                                return Err(StorageError::Permanent(format!(
                                    "invalid SFTP child name '{raw_path}': {reason}"
                                )));
                            }
                            ScanIssue::PermissionDenied { .. } => {}
                        }
                    }

                    let mut children = Vec::with_capacity(normalization.unique.len());
                    for (seg_rel, raw_name) in normalization.unique {
                        let child_rel = match &path_owned {
                            Some(p) => p.join_path(&seg_rel),
                            None => seg_rel,
                        };
                        let child_raw_rel = match parent_raw_rel.as_deref() {
                            Some(pr) if !pr.is_empty() => format!("{pr}/{raw_name}"),
                            _ => raw_name.clone(),
                        };
                        if child_raw_rel != child_rel.as_str() {
                            endpoint.record_raw_rel(&child_rel, &child_raw_rel);
                        }
                        let child_remote = join_server_paths(&[&remote_dir, raw_name.as_str()]);
                        let Some(entry) =
                            lstat_entry(&mut guard, &child_rel, &child_remote).await?
                        else {
                            continue;
                        };
                        children.push(entry);
                    }

                    Ok(Some(children))
                }
                .await;
                let broken = guard.is_broken();
                res.map_err(|err| (broken, err))
            }
        })
        .await
}

#[async_trait]
impl StorageEndpoint for SftpEndpoint {
    fn id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> sumsync_model::EndpointCapabilities {
        self.capabilities_snapshot()
    }

    async fn probe_root(&self) -> Result<RootInfo, StorageError> {
        let root = self.remote_root();
        let (canonical, posix_rename) = self
            .with_idempotent_session_retry("SFTP probe_root", |mut guard| {
                let root = root.clone();
                async move {
                    let res = async {
                        verify_root_reachable(&mut guard, &root).await?;
                        let canonical = canonicalize_path(&mut guard, &root).await?;
                        let posix_rename = guard.extensions().contains_key(POSIX_RENAME_EXTENSION);
                        Ok((canonical, posix_rename))
                    }
                    .await;
                    let broken = guard.is_broken();
                    res.map_err(|err| (broken, err))
                }
            })
            .await?;

        let fingerprint = if canonical.trim().is_empty() {
            root.clone()
        } else {
            canonical
        };
        {
            let mut state = write_state(&self.state);
            if !self.force_non_atomic {
                state.capabilities.supports_atomic_rename = posix_rename;
            }
            state.root_fingerprint = Some(fingerprint.clone());
        }

        // Dynamic two-file case-sensitivity probe (§8.3.1, **I6**) through the shared helper, which
        // drives the raw [`sumsync_storage::CaseProbeOps`] ops (each acquiring its own session).
        let mode = probe_case_sensitivity(self, &self.job8).await;
        {
            let mut state = write_state(&self.state);
            state.capabilities.case_folding = mode;
            state.capabilities.supports_case_only_rename = matches!(mode, CaseFoldingMode::None);
        }
        self.case_cache.reset_for_mode(mode);

        Ok(RootInfo {
            fingerprint,
            root_id: None,
        })
    }

    async fn scan(&self, _cursor: Option<&str>) -> Result<ScanResult, StorageError> {
        self.scan_with_options(_cursor, &ScanOptions::default())
            .await
    }

    #[allow(clippy::too_many_lines)]
    async fn scan_with_options(
        &self,
        _cursor: Option<&str>,
        options: &ScanOptions,
    ) -> Result<ScanResult, StorageError> {
        let root = self.remote_root();
        let follow = self.symlink_policy == SymlinkPolicy::Follow;
        let max_concurrency = self.max_concurrency.max(1);
        let case_mode = self.capabilities_snapshot().case_folding;
        // Capture the caller's task-local cleanup scope before spawning: `tokio::task_local!`
        // does NOT cross `JoinSet::spawn`.
        let in_cleanup = sumsync_storage::is_in_cleanup_scope();
        let cancel = if in_cleanup {
            None
        } else {
            self.cancel.clone()
        };

        if !in_cleanup && is_cancel_active(cancel.as_ref()) {
            return Err(StorageError::Transient("SFTP scan cancelled".to_owned()));
        }

        // Verify root reachability (and canonical root when `Follow`) on one pooled session
        // before spawning any child directory tasks (**I8**). Retain the healthy guard to reuse
        // immediately for the root directory listing (zero wasted `realpath(".")` round-trip).
        let (canonical_root, root_guard) = self
            .with_idempotent_session_retry("SFTP scan root", |mut guard| {
                let root = root.clone();
                async move {
                    let res = async {
                        verify_root_reachable(&mut guard, &root).await?;
                        if follow {
                            canonicalize_path(&mut guard, &root).await
                        } else {
                            Ok(String::new())
                        }
                    }
                    .await;
                    let broken = guard.is_broken();
                    match res {
                        Ok(canonical) => Ok((canonical, guard)),
                        Err(err) => Err((broken, err)),
                    }
                }
            })
            .await?;

        self.clear_raw_rel();
        self.case_cache.reset_for_mode(case_mode);

        let root_ancestors = if follow {
            AncestorChain::default().push(canonical_root.clone())
        } else {
            AncestorChain::default()
        };
        let ctx =
            SftpScanCtx::from_endpoint(self, options, canonical_root, case_mode, cancel.clone());
        let root_task = PendingSftpDir {
            rel_dir: None,
            opendir_path: root,
            parent_raw_rel: String::new(),
            ancestors: root_ancestors,
        };

        // List root first so root PermissionDenied / errors fail immediately without fanning out.
        let (root_res, root_guard_out) = if in_cleanup {
            scan_one_sftp_dir_with_retry(ctx.clone(), root_task, Some(root_guard)).await
        } else {
            tokio::select! {
                biased;
                () = wait_for_cancel_watch(cancel.as_ref()) => {
                    return Err(StorageError::Transient("SFTP scan cancelled in flight".to_owned()));
                }
                out = scan_one_sftp_dir_with_retry(ctx.clone(), root_task, Some(root_guard)) => out,
            }
        };
        let root_outcome = root_res?;

        let mut snapshot = EndpointSnapshot::default();
        let mut queue: VecDeque<PendingSftpDir> = VecDeque::new();
        let mut idle_guards: Vec<SessionGuard> = Vec::new();
        if let Some(guard) = root_guard_out {
            idle_guards.push(guard);
        }
        let mut pending_outcomes: VecDeque<DirScanOutcome> = VecDeque::new();
        pending_outcomes.push_back(root_outcome);

        let mut join_set: JoinSet<(Result<DirScanOutcome, StorageError>, Option<SessionGuard>)> =
            JoinSet::new();

        loop {
            while let Some(outcome) = pending_outcomes.pop_front() {
                match outcome {
                    DirScanOutcome::DeniedSubdir { rel_dir, message } => {
                        snapshot.issues.push(ScanIssue::PermissionDenied {
                            path: rel_dir,
                            is_directory: true,
                            message,
                        });
                    }
                    DirScanOutcome::Listed {
                        rel_dir,
                        dir_epoch,
                        raw_names,
                        issues,
                        raw_rels,
                        entries,
                        pruned_dirs,
                        children,
                    } => {
                        // Populate `DirCaseCache` from the COMPLETE raw sibling listing (including
                        // NFC-colliding siblings, symlinks, and system artifacts) so subsequent
                        // uploads incur zero extra `opendir`/`readdir` RPCs (**I6**).
                        self.case_cache.populate_dir_if_fresh(
                            rel_dir.as_ref(),
                            raw_names.iter().map(String::as_str),
                            dir_epoch,
                            case_mode,
                        );
                        snapshot.issues.extend(issues);
                        for (rel, raw_rel) in raw_rels {
                            self.record_raw_rel(&rel, &raw_rel);
                        }
                        for (rel, entry) in entries {
                            snapshot.entries.insert(rel, entry);
                        }
                        for rel in pruned_dirs {
                            snapshot.pruned_excluded_dirs.insert(rel);
                        }
                        queue.extend(children);
                    }
                }
            }

            // Fill in-flight subdirectory scan fan-out up to `max_concurrency`.
            while join_set.len() < max_concurrency
                && let Some(next_task) = queue.pop_front()
            {
                if !in_cleanup && is_cancel_active(cancel.as_ref()) {
                    join_set.abort_all();
                    while join_set.join_next().await.is_some() {}
                    return Err(StorageError::Transient("SFTP scan cancelled".to_owned()));
                }
                let task_ctx = ctx.clone();
                let recycled_guard = idle_guards.pop();
                let task_cancel = cancel.clone();
                join_set.spawn(async move {
                    if task_cancel.is_none() {
                        scan_one_sftp_dir_with_retry(task_ctx, next_task, recycled_guard).await
                    } else {
                        tokio::select! {
                            biased;
                            () = wait_for_cancel_watch(task_cancel.as_ref()) => {
                                (Err(StorageError::Transient("SFTP scan cancelled in flight".to_owned())), None)
                            }
                            out = scan_one_sftp_dir_with_retry(task_ctx, next_task, recycled_guard) => out,
                        }
                    }
                });
            }

            if join_set.is_empty() {
                break;
            }

            let joined = if in_cleanup {
                join_set.join_next().await
            } else {
                tokio::select! {
                    biased;
                    () = wait_for_cancel_watch(cancel.as_ref()) => {
                        join_set.abort_all();
                        while join_set.join_next().await.is_some() {}
                        return Err(StorageError::Transient("SFTP scan cancelled in flight".to_owned()));
                    }
                    res = join_set.join_next() => res,
                }
            };

            match joined {
                Some(Ok((Ok(outcome), guard_opt))) => {
                    if let Some(guard) = guard_opt {
                        idle_guards.push(guard);
                    }
                    pending_outcomes.push_back(outcome);
                }
                Some(Ok((Err(err), _guard_opt))) => {
                    join_set.abort_all();
                    while join_set.join_next().await.is_some() {}
                    return Err(err);
                }
                Some(Err(err)) => {
                    join_set.abort_all();
                    while join_set.join_next().await.is_some() {}
                    return Err(StorageError::Transient(format!(
                        "SFTP concurrent scan task failed: {err}"
                    )));
                }
                None => break,
            }
        }

        // Return any warm idle sessions cleanly to `SftpPool`.
        drop(idle_guards);

        sort_scan_issues(&mut snapshot.issues);

        Ok(ScanResult::Full {
            snapshot,
            new_cursor: None,
        })
    }

    async fn stat(&self, path: &RelPath) -> Result<Option<FileEntry>, StorageError> {
        let remote = self.remote_path(path);
        let follow = self.symlink_policy == SymlinkPolicy::Follow;
        self.with_idempotent_session_retry("SFTP stat", |mut guard| {
            let remote = remote.clone();
            async move {
                let res: Result<Option<FileEntry>, StorageError> = async {
        if !follow {
            verify_ancestors_no_symlink_and_contained(&mut guard, self, path).await?;
        }
        // A missing path NEVER reaches the containment guard below: `lstat` already
        // returned `Ok(None)` (issue #108).
        let Some(entry) = lstat_entry(&mut guard, path, &remote).await? else {
            return Ok(None);
        };

        if follow {
            // Root-containment guard for EVERY entry (issue #108): `stat`/`read_stream` only
            // checked containment when `lstat` itself reported a symlink, so a REGULAR FILE
            // beneath an escaping symlink directory (`escape_dir/secret.txt` with
            // `escape_dir -> /outside`) leaked metadata outside the canonical sync root.
            // Canonicalize via `REALPATH` (dereferences ancestor symlinks AND the final
            // component) and fail closed whenever the canonical path escapes the root.
            let canonical_root = canonicalize_path(&mut guard, &self.remote_root()).await?;

            if entry.kind == EntryKind::Symlink {
                // Ancestor containment for the LINK ITSELF (issue #108): a dangling symlink
                // under an escaping symlink directory (`escape_dir/dangle`) must NEVER leak
                // its own metadata/`symlink_target` via `Ok(Some(entry))`, and a link under
                // `escape_dir/` pointing back INTO the root must not bypass ancestor
                // containment — verify the parent directory's canonical path stays inside
                // the sync root BEFORE returning or following the symlink leaf.
                if let Some(parent) = path.parent() {
                    let canonical_parent =
                        canonicalize_path(&mut guard, &self.remote_path(&parent)).await?;
                    if !follow_contained(&canonical_root, &canonical_parent) {
                        return Err(StorageError::PermissionDenied(format!(
                            "'{path}' lives outside the canonical sync root through a symlinked ancestor"
                        )));
                    }
                }
                // Dereference the link itself to its root-contained target metadata:
                // `REALPATH` on the link's OWN SFTP path natively follows the link
                // (relative, absolute, multi-hop, Windows `C:\...` drive-letter) and
                // answers with the canonical target — or `NoSuchFile` for a
                // dangling/looping link, which records the raw entry. Client-side
                // READLINK + target resolution broke on Windows targets and on chrooted
                // servers clamping escaping absolute targets (issue #108 CI fix).
                let Ok(canonical_target) = canonicalize_path(&mut guard, &remote).await else {
                    return Ok(Some(entry));
                };
                if !follow_contained(&canonical_root, &canonical_target) {
                    return Err(StorageError::PermissionDenied(format!(
                        "symlink target for '{path}' escapes the canonical sync root"
                    )));
                }
                if let Some(target_entry) = lstat_entry(&mut guard, path, &canonical_target).await?
                {
                    let mut followed = target_entry;
                    followed.path = path.clone();
                    followed.symlink_target = None;
                    return Ok(Some(followed));
                }
                return Ok(Some(entry));
            }

            // Non-symlink entry: enforce containment of its canonical (ancestor-dereferenced)
            // path BEFORE returning metadata.
            let canonical_target = canonicalize_path(&mut guard, &remote).await?;
            if !follow_contained(&canonical_root, &canonical_target) {
                return Err(StorageError::PermissionDenied(format!(
                    "'{path}' escapes the canonical sync root through a symlinked ancestor"
                )));
            }
        }

        Ok(Some(entry))
                }
                .await;
                let broken = guard.is_broken();
                res.map_err(|err| (broken, err))
            }
        })
        .await
    }

    async fn list_dir(&self, path: &RelPath) -> Result<Option<Vec<FileEntry>>, StorageError> {
        list_dir_impl(self, Some(path)).await
    }

    async fn list_root_dir(&self) -> Result<Vec<FileEntry>, StorageError> {
        list_dir_impl(self, None).await?.ok_or_else(|| {
            StorageError::RootUnavailable(format!(
                "SFTP root '{}' is unavailable",
                self.remote_root()
            ))
        })
    }

    #[allow(clippy::too_many_lines)]
    async fn read_stream(&self, path: &RelPath, offset: u64) -> Result<BoxAsyncRead, StorageError> {
        let remote = self.remote_path(path);
        let (guard, file_handle, size) = self
            .with_idempotent_session_retry("SFTP read_stream", |mut guard| {
                let remote = remote.clone();
                async move {
                    let res: Result<(SftpHandle, Option<u64>), StorageError> = async {
                        if self.symlink_policy != SymlinkPolicy::Follow {
                            verify_ancestors_no_symlink_and_contained(&mut guard, self, path)
                                .await?;
                        }

                        // Validate the entry exists and resolve the regular file to stream. Under
                        // `SymlinkPolicy::Follow`, a symlink is dereferenced to its root-contained
                        // canonical target (fail closed when the target escapes the root) and THAT
                        // regular file is streamed; a regular file's canonical (ancestor-
                        // dereferenced) path is likewise containment-checked before opening — a
                        // regular file beneath an escaping symlink directory
                        // (`escape_dir/secret.txt`) must NEVER be streamed (issue #108). Under any
                        // other policy, symlinks are rejected as non-regular files.
                        let read_remote = match guard
                            .call_raw(|s| Box::pin(s.lstat(remote.clone())))
                            .await
                        {
                            Ok(attr_packet) => match attr_packet.attrs.file_type() {
                                FileType::File if self.symlink_policy == SymlinkPolicy::Follow => {
                                    let canonical_root =
                                        canonicalize_path(&mut guard, &self.remote_root()).await?;
                                    let canonical_target =
                                        canonicalize_path(&mut guard, &remote).await?;
                                    if !follow_contained(&canonical_root, &canonical_target) {
                                        return Err(StorageError::PermissionDenied(format!(
                                            "read_stream target '{path}' escapes the canonical sync root"
                                        )));
                                    }
                                    canonical_target
                                }
                                FileType::File => remote.clone(),
                                FileType::Symlink
                                    if self.symlink_policy == SymlinkPolicy::Follow =>
                                {
                                    resolve_follow_read_target(&mut guard, self, path, &remote)
                                        .await?
                                }
                                _ => {
                                    return Err(StorageError::Permanent(format!(
                                        "read_stream target '{path}' is not a regular file"
                                    )));
                                }
                            },
                            Err(SftpError::Status(status))
                                if status.status_code == StatusCode::NoSuchFile =>
                            {
                                return Err(StorageError::Permanent(format!(
                                    "file not found: '{path}'"
                                )));
                            }
                            Err(err) => return Err(map_sftp_error(&err)),
                        };

                        // Validate the offset is in range when the server supplies `SSH_FILEXFER_ATTR_SIZE`.
                        // Preserve `None` (never coerce to `Some(0)`) so servers omitting `attrs.size`
                        // stream until true SFTP `StatusCode::Eof` / empty `Data`.
                        let size: Option<u64> = match guard
                            .call_raw(|s| Box::pin(s.lstat(read_remote.clone())))
                            .await
                        {
                            Ok(attr_packet) => attr_packet.attrs.size,
                            Err(SftpError::Status(status))
                                if status.status_code == StatusCode::NoSuchFile =>
                            {
                                return Err(StorageError::Permanent(format!(
                                    "file not found: '{path}'"
                                )));
                            }
                            Err(err) => return Err(map_sftp_error(&err)),
                        };
                        if let Some(s) = size
                            && offset > s
                        {
                            return Err(StorageError::Permanent(format!(
                                "read offset {offset} exceeds file length {s} for '{path}'"
                            )));
                        }

                        let handle = guard
                            .call(|s| {
                                Box::pin(s.open(
                                    read_remote.clone(),
                                    OpenFlags::READ,
                                    FileAttributes::default(),
                                ))
                            })
                            .await?;
                        Ok((handle.handle, size))
                    }
                    .await;
                    match res {
                        Ok((file_handle, size)) => Ok((guard, file_handle, size)),
                        Err(err) => {
                            let broken = guard.is_broken();
                            Err((broken, err))
                        }
                    }
                }
            })
            .await?;

        let (tx, rx) = mpsc::channel(SFTP_READER_CAPACITY);
        let error_path = path.clone();
        let expected_len = size.map(|s| s.saturating_sub(offset));
        tokio::spawn(async move {
            let mut guard = guard;
            let mut failure = None;
            // Exact-EOF reads (`offset == size`) return 0 bytes immediately without issuing wasted
            // `SSH_FXP_READ` RPCs; non-empty ranges confirm true EOF past `size` and verify exact
            // byte length (**I12**).
            if expected_len != Some(0) {
                let (sftp, broken) = guard.sftp_raw_parts();
                let mut poison = PoisonOnDrop::new(broken);
                let mut transport_broken = false;
                let mut bytes_read: u64 = 0;
                let mut driver = PipelinedReadDriver::new(
                    offset,
                    size,
                    READER_CHUNK_SIZE,
                    SFTP_READ_PIPELINE_DEPTH,
                    |req_offset, req_len| sftp.read(file_handle.clone(), req_offset, req_len),
                );
                loop {
                    match driver.next_chunk().await {
                        Ok(Some(chunk)) => {
                            let next_total = bytes_read.saturating_add(chunk.len() as u64);
                            if let Some(expected) = expected_len
                                && next_total > expected
                            {
                                failure = Some(StorageError::Transient(format!(
                                    "file '{error_path}' grew during read_stream: expected \
                                     {expected} bytes, received at least {next_total} bytes"
                                )));
                                break;
                            }
                            bytes_read = next_total;
                            if tx.send(Ok(chunk)).await.is_err() {
                                break; // consumer dropped
                            }
                        }
                        Ok(None) => {
                            if let Some(expected) = expected_len
                                && bytes_read < expected
                            {
                                failure = Some(StorageError::Transient(format!(
                                    "file '{error_path}' was truncated during read_stream: \
                                     expected {expected} bytes, got {bytes_read} bytes"
                                )));
                            }
                            break;
                        }
                        Err(err) => {
                            transport_broken = sftp_error_is_transport(&err);
                            failure = Some(map_sftp_error(&err));
                            break;
                        }
                    }
                }
                drop(driver);
                if !transport_broken {
                    poison.disarm();
                }
            }
            close_if_healthy(&mut guard, file_handle).await;
            if let Some(err) = failure {
                let _ = tx.send(Err(err)).await;
            }
            // `guard` drops here: healthy sessions return to the idle pool, broken ones close.
        });

        Ok(Box::pin(SftpStreamReader {
            rx,
            buf: Vec::new(),
            pos: 0,
            done: false,
        }) as BoxAsyncRead)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn write_stream(
        &self,
        op_id: &str,
        path: &RelPath,
        total_size: u64,
        mtime_ms: i64,
        mut stream: BoxAsyncRead,
        expected_target: Option<&ExpectedEntryState>,
        verify: VerifyPolicy,
        _resume_ctx: Option<ResumeContext>,
        _on_checkpoint: CheckpointCallback,
        before_commit: PreCommitHook,
    ) -> Result<WriteReceipt, StorageError> {
        validate_host_segment(op_id)?;
        let capabilities = self.capabilities_snapshot();
        let atomic = capabilities.supports_atomic_rename;

        // Stage the temp file in `path.parent()` — the SAME directory as the target entry —
        // so the final `posix-rename` / `rename` commit stays within one filesystem /
        // subvolume (never `EXDEV` across NAS subvolumes, issue #108, §8.3.4). `raw_rel`
        // note (§8.3.3): the commit renames the temp onto `target_remote` — the sparse
        // override path when `scan()` recorded one (so any recorded override keeps naming
        // the real wire entry and stays consistent through overwrite/create), or the plain
        // NFC path otherwise (nothing to record). No stale override can survive the
        // mutation.
        let temp_remote = self.temp_remote_path(path, op_id)?;
        let target_remote = self.remote_path(path);

        let mut guard = self.acquire().await?;
        verify_ancestors_no_symlink_and_contained(&mut guard, self, path).await?;

        // ---- Phase 1: preconditions (target kind + `ExpectedEntryState` + case collision). ----
        let existing = lstat_entry(&mut guard, path, &target_remote).await?;
        let need_in_flight = matches!(expected_target, Some(exp) if !exp.exists)
            || (expected_target.is_none() && existing.is_none());
        let mut _in_flight_guard = if need_in_flight {
            Some(
                self.case_cache
                    .try_reserve_in_flight(path, capabilities.case_folding)
                    .map_err(|other| StorageError::PreconditionFailed {
                        path: path.clone(),
                        reason: format!(
                            "concurrent in-flight write to case-colliding sibling '{other}'"
                        ),
                    })?,
            )
        } else {
            None
        };
        precondition_check(
            path,
            expected_target,
            existing.as_ref(),
            &mut guard,
            self,
            &capabilities,
            true,
        )
        .await?;

        // ---- Phase 2: exclusive temp creation. ----
        let open_result = guard
            .call_raw(|s| {
                Box::pin({
                    s.open(
                        temp_remote.clone(),
                        OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
                        FileAttributes::default(),
                    )
                })
            })
            .await;
        let handle = match open_result {
            Ok(handle) => handle,
            Err(raw_err) => {
                // `EXCLUDE` violation often surfaces as a generic `StatusCode::Failure` on
                // OpenSSH and `TestSftpServer` (without `"File exists"` text): confirm via `lstat`
                // and surface `PreconditionFailed` without deleting the pre-existing temp.
                return Err(map_open_temp_error(&mut guard, raw_err, path, &temp_remote).await);
            }
        };
        let file_handle = handle.handle;

        // SFTP advertises `preferred_hash == None` (§8.4.1), so BOTH hashing verify policies
        // stream Blake3 locally while uploading (§8.3.4) — never gate `StreamHash` on the
        // absent server preference and never re-download the temp over SFTP just to hash it.
        let streaming_alg = match verify {
            VerifyPolicy::SizeOnly => None,
            VerifyPolicy::StreamHash | VerifyPolicy::VerifyReadBack => Some(HashAlgorithm::Blake3),
        };
        let mut hasher = streaming_alg.map(ContentHasher::new);

        // From here until the temp is renamed away, EVERY error path MUST delete the staged
        // temp file (no leaks on NAS subvolumes or after crashed/cancelled plans, issue
        // #108). The trailing `match outcome` below guarantees that cleanup on every failure.
        let outcome: Result<WriteReceipt, StorageError> = async {
            // ---- Phase 2b: bounded pipelined streaming upload + streaming hash. ----
            let bytes_written = match write_stream_pipelined(
                &mut guard,
                &file_handle,
                path,
                total_size,
                &mut stream,
                &mut hasher,
            )
            .await
            {
                Ok(written) => written,
                Err(err) => {
                    close_if_healthy(&mut guard, file_handle.clone()).await;
                    return Err(err);
                }
            };
            if bytes_written != total_size {
                close_if_healthy(&mut guard, file_handle.clone()).await;
                return Err(StorageError::VerificationMismatch {
                    path: path.clone(),
                    expected: format!("{total_size} bytes"),
                    actual: format!("{bytes_written} bytes"),
                });
            }

            // ---- Phase 3: flush (close) + SETSTAT mtime at 1s granularity. ----
            guard
                .call(|s| Box::pin(s.close(file_handle.clone())))
                .await?;
            let mtime_secs = mtime_ms_to_sftp_secs(mtime_ms);
            let stat_attrs = FileAttributes {
                atime: Some(mtime_secs),
                mtime: Some(mtime_secs),
                ..FileAttributes::default()
            };
            guard
                .call(|s| Box::pin(s.setstat(temp_remote.clone(), stat_attrs)))
                .await?;

            // ---- Phase 4: `before_commit` strictly AFTER source EOF + flush, BEFORE commit (**I12**). ----
            let source_hash = before_commit.run().await?;

            // ---- Phase 5: content verification per `VerifyPolicy`. ----
            let verified_hash: Option<ContentHash> = match verify {
                VerifyPolicy::SizeOnly => None,
                VerifyPolicy::StreamHash => {
                    // The streaming Blake3 computed WHILE uploading IS the verification
                    // hash (§8.3.4): populate `WriteReceipt.verified_hash` from it and never
                    // re-download the temp over SFTP. Compare against the pre-commit source
                    // hash only when the algorithms match — cross-protocol sources may hash
                    // with a different algorithm (e.g. OneDrive QuickXor), in which case the
                    // `bytes_written == total_size` check above is the guarantee.
                    let computed = match hasher {
                        Some(h) => h.finalize(),
                        None => {
                            return Err(StorageError::Transient(
                                "StreamHash verify policy requires a streaming hasher".to_owned(),
                            ));
                        }
                    };
                    if let Some(expected) = source_hash
                        .as_ref()
                        .filter(|h| h.alg == HashAlgorithm::Blake3)
                        && computed != *expected
                    {
                        return Err(StorageError::VerificationMismatch {
                            path: path.clone(),
                            expected: expected.value.clone(),
                            actual: computed.value.clone(),
                        });
                    }
                    Some(computed)
                }
                VerifyPolicy::VerifyReadBack => {
                    // Paranoid mode (§8.3.4): read the staged temp back BEFORE the rename
                    // and compare against `before_commit`'s source hash — the
                    // `compute_temp_hash` contract. The held session is reused here (rather
                    // than calling the standalone `compute_temp_hash`, which would acquire a
                    // second pool lease) so the bounded pool can never deadlock on a nested
                    // acquire while every worker holds its own write lease.
                    let alg = source_hash
                        .as_ref()
                        .map_or(HashAlgorithm::Blake3, |h| h.alg);
                    let (computed, bytes_hashed) =
                        hash_remote_file(&mut guard, &temp_remote, alg, Some(total_size)).await?;
                    if bytes_hashed != total_size {
                        return Err(StorageError::VerificationMismatch {
                            path: path.clone(),
                            expected: format!("{total_size} bytes"),
                            actual: format!("{bytes_hashed} bytes"),
                        });
                    }
                    if let Some(expected) = source_hash
                        && computed != expected
                    {
                        return Err(StorageError::VerificationMismatch {
                            path: path.clone(),
                            expected: expected.value,
                            actual: computed.value,
                        });
                    }
                    Some(computed)
                }
            };

            // ---- Phase 6: final ancestor containment + precondition re-check (TOCTOU) + commit. ----
            // Re-verify ancestor containment right before commit in case an ancestor directory
            // was swapped to a symlink escaping the sync root during upload or `PreCommitHook`
            // (Invariant I12).
            verify_ancestors_no_symlink_and_contained(&mut guard, self, path).await?;
            let existing_final = lstat_entry(&mut guard, path, &target_remote).await?;
            if let Some(ref entry) = existing_final
                && entry.kind == EntryKind::Directory
            {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: "target became a directory before commit".to_owned(),
                });
            }
            precondition_check(
                path,
                expected_target,
                existing_final.as_ref(),
                &mut guard,
                self,
                &capabilities,
                false,
            )
            .await?;

            let overwrite = existing_final.is_some();
            let rename_res = if atomic {
                guard
                    .posix_rename(&temp_remote, &target_remote, overwrite)
                    .await
            } else if overwrite {
                // Non-atomic authorized overwrite (versioned or `allow_non_atomic_overwrite`):
                // delete the old target then rename. The crash window is recovered by Startup
                // Reconciliation Case C (**I4**).
                if let Err(err) = guard
                    .call(|s| Box::pin(s.remove(target_remote.clone())))
                    .await
                {
                    self.case_cache.invalidate_dir(path.parent().as_ref());
                    return Err(err);
                }
                guard
                    .call(|s| Box::pin(s.rename(temp_remote.clone(), target_remote.clone())))
                    .await
                    .map(|_| ())
            } else {
                // Non-atomic no-clobber create: standard RENAME fails if the destination
                // appeared.
                guard
                    .call(|s| Box::pin(s.rename(temp_remote.clone(), target_remote.clone())))
                    .await
                    .map(|_| ())
            };
            if let Err(err) = rename_res {
                // Unconditionally invalidate parent dir on any commit error (including lost-ACK
                // `Transient` disconnects where the server may have already committed — **I6**).
                self.case_cache.invalidate_dir(path.parent().as_ref());
                if !overwrite
                    && matches!(err, StorageError::Transient(_))
                    && !guard.is_broken()
                    && matches!(
                        lstat_entry(&mut guard, path, &target_remote).await,
                        Ok(Some(_))
                    )
                {
                    return Err(StorageError::PreconditionFailed {
                        path: path.clone(),
                        reason: "target or case-colliding sibling appeared before commit"
                            .to_owned(),
                    });
                }
                return Err(err);
            }
            if !overwrite {
                self.case_cache.record_entry(
                    path.parent().as_ref(),
                    path.file_name(),
                    capabilities.case_folding,
                );
            }
            drop(_in_flight_guard.take());

            // ---- Phase 7: post-commit stat => accurate `WriteReceipt`. ----
            let mut committed = lstat_entry(&mut guard, path, &target_remote)
                .await?
                .ok_or_else(|| {
                    StorageError::Transient(format!(
                        "committed file '{path}' vanished immediately after commit"
                    ))
                })?;
            let verified_for_entry = verified_hash.clone();
            committed.hash = verified_for_entry;

            Ok(WriteReceipt {
                entry: committed,
                bytes_written,
                verified_hash,
            })
        }
        .await;

        match outcome {
            Ok(receipt) => Ok(receipt),
            Err(err) => {
                // Best-effort temp cleanup on EVERY error path after temp creation (skipped when
                // the session is already broken to avoid hanging on another timeout, and only
                // after re-verifying ancestor containment so a swapped symlink ancestor cannot
                // unlink outside the sync root — Invariant I12).
                if !guard.is_broken()
                    && verify_ancestors_no_symlink_and_contained(&mut guard, self, path)
                        .await
                        .is_ok()
                {
                    let _ = guard
                        .call(|s| Box::pin(s.remove(temp_remote.clone())))
                        .await;
                }
                Err(err)
            }
        }
    }

    async fn create_dir_all(&self, path: &RelPath) -> Result<(), StorageError> {
        self.with_idempotent_session_retry("SFTP create_dir_all", |mut guard| async move {
            let res: Result<(), StorageError> = async {
                let mut rel_prefix: Option<RelPath> = None;

                for segment in path.segments() {
                    validate_host_segment(segment)?;
                    let seg_rel = RelPath::from_segments([segment]).map_err(|err| {
                        StorageError::Permanent(format!("invalid path segment '{segment}': {err}"))
                    })?;
                    let step_rel = match rel_prefix {
                        Some(ref prev) => prev.join_path(&seg_rel),
                        None => seg_rel.clone(),
                    };
                    let step_remote = self.remote_path(&step_rel);

                    match guard
                        .call_raw(|s| Box::pin(s.lstat(step_remote.clone())))
                        .await
                    {
                        Ok(attr_packet)
                            if matches!(attr_packet.attrs.file_type(), FileType::Dir) =>
                        {
                            // Existing directory: continue.
                        }
                        Ok(attr_packet)
                            if matches!(attr_packet.attrs.file_type(), FileType::Symlink) =>
                        {
                            return Err(StorageError::PermissionDenied(format!(
                                "refusing to traverse a symlink while creating directory '{path}'"
                            )));
                        }
                        Ok(_) => {
                            return Err(StorageError::PreconditionFailed {
                                path: step_rel.clone(),
                                reason: format!(
                                    "non-directory entry exists at segment '{segment}' of '{path}'"
                                ),
                            });
                        }
                        Err(SftpError::Status(status))
                            if status.status_code == StatusCode::NoSuchFile =>
                        {
                            let case_mode = self.capabilities_snapshot().case_folding;
                            let mkdir_epoch = self
                                .case_cache
                                .current_epoch_for(Some(&step_rel), case_mode);
                            let mkdir_result = guard
                                .call(|s| {
                                    Box::pin({
                                        s.mkdir(
                                            step_remote.clone(),
                                            FileAttributes {
                                                permissions: Some(0o755 | 0x4000),
                                                ..FileAttributes::default()
                                            },
                                        )
                                    })
                                })
                                .await;
                            match mkdir_result {
                                Ok(_) => {
                                    self.case_cache.populate_dir_if_fresh(
                                        Some(&step_rel),
                                        std::iter::empty::<&str>(),
                                        mkdir_epoch,
                                        case_mode,
                                    );
                                    self.case_cache.record_entry(
                                        step_rel.parent().as_ref(),
                                        segment,
                                        case_mode,
                                    );
                                }
                                Err(err) => {
                                    // Race: another creator won. Invalidate parent cache and re-lstat.
                                    self.case_cache.invalidate_dir(step_rel.parent().as_ref());
                                    if let Some(entry) =
                                        lstat_entry(&mut guard, &step_rel, &step_remote).await?
                                        && entry.kind == EntryKind::Directory
                                    {
                                        rel_prefix = Some(step_rel);
                                        continue;
                                    }
                                    return Err(err);
                                }
                            }
                        }
                        Err(err) => return Err(map_sftp_error(&err)),
                    }
                    rel_prefix = Some(step_rel);
                }
                Ok(())
            }
            .await;
            let broken = guard.is_broken();
            res.map_err(|err| (broken, err))
        })
        .await
    }

    async fn create_symlink(
        &self,
        path: &RelPath,
        target: &str,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        if !self.capabilities_snapshot().supports_symlinks {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: "create_symlink".to_owned(),
            });
        }
        let mut guard = self.acquire().await?;
        verify_ancestors_no_symlink_and_contained(&mut guard, self, path).await?;
        let capabilities = self.capabilities_snapshot();
        let remote = self.remote_path(path);

        let existing = lstat_entry(&mut guard, path, &remote).await?;
        if let Some(ref entry) = existing
            && entry.kind == EntryKind::Directory
        {
            return Err(StorageError::PreconditionFailed {
                path: path.clone(),
                reason: "cannot replace a directory with a symlink".to_owned(),
            });
        }
        // Case-collision guard (§8.3.3 / **I6**, issue #108): mirror `write_stream` — on
        // case-insensitive servers a no-clobber symlink create (`expected_target.exists ==
        // false`) must refuse when a case-colliding sibling in the parent would alias the
        // destination. There is no move source here, so no sibling name is excluded.
        let need_in_flight =
            !expected_target.exists && capabilities.case_folding != CaseFoldingMode::None;
        let mut _in_flight_guard = if need_in_flight {
            Some(
                self.case_cache
                    .try_reserve_in_flight(path, capabilities.case_folding)
                    .map_err(|other| StorageError::PreconditionFailed {
                        path: path.clone(),
                        reason: format!(
                            "concurrent in-flight write to case-colliding sibling '{other}'"
                        ),
                    })?,
            )
        } else {
            None
        };
        let case_collision = need_in_flight
            && case_collision_exists(&mut guard, self, path, &capabilities, None).await?;
        verify_expected_state(
            path,
            expected_target,
            existing.as_ref(),
            case_collision,
            &capabilities,
        )?;

        if existing.is_some() {
            // SFTP has no atomic symlink replace: remove the verified old entry, then create.
            // `raw_rel` note (§8.3.3): the symlink is created at `remote` — the sparse
            // override path when `scan()` recorded one (so any recorded override keeps naming
            // the real wire entry), or the plain NFC path otherwise. No stale override can
            // survive the create.
            guard.call(|s| Box::pin(s.remove(remote.clone()))).await?;
        }
        // OpenSSH's SSH_FXP_SYMLINK carries (targetpath, linkpath) on the wire, while
        // russh-sftp's `symlink(path, target)` sends its args as (linkpath, targetpath); pass the
        // symlink target first and the link to create second so real OpenSSH creates the link at
        // `remote` pointing to `target`.
        if let Err(raw_err) = guard
            .call_raw(|s| Box::pin(s.symlink(target.to_owned(), remote.clone())))
            .await
        {
            // Unconditionally invalidate parent dir on any symlink failure (including lost-ACK
            // disconnects where the server may have already created the symlink — **I6**).
            self.case_cache.invalidate_dir(path.parent().as_ref());
            if is_already_exists_sftp(&mut guard, &raw_err, &remote).await {
                return Err(StorageError::PreconditionFailed {
                    path: path.clone(),
                    reason: "target already exists while creating symlink".to_owned(),
                });
            }
            return Err(map_sftp_error(&raw_err));
        }
        if existing.is_none() {
            self.case_cache.record_entry(
                path.parent().as_ref(),
                path.file_name(),
                capabilities.case_folding,
            );
        }
        drop(_in_flight_guard.take());

        lstat_entry(&mut guard, path, &remote)
            .await?
            .ok_or_else(|| {
                StorageError::Transient(format!(
                    "symlink '{path}' vanished immediately after creation"
                ))
            })
    }

    #[allow(clippy::too_many_lines)]
    async fn move_entry_if_unchanged(
        &self,
        from: &RelPath,
        to: &RelPath,
        expected_source: &ExpectedEntryState,
        expected_target: &ExpectedEntryState,
    ) -> Result<FileEntry, StorageError> {
        let capabilities = self.capabilities_snapshot();
        if !capabilities.supports_server_side_move {
            return Err(StorageError::Unsupported {
                endpoint: self.id.clone(),
                op: "move_entry_if_unchanged".to_owned(),
            });
        }
        let mut guard = self.acquire().await?;
        verify_ancestors_no_symlink_and_contained(&mut guard, self, from).await?;
        verify_ancestors_no_symlink_and_contained(&mut guard, self, to).await?;
        let from_remote = self.remote_path(from);
        let to_remote = self.remote_path(to);

        let source = lstat_entry(&mut guard, from, &from_remote).await?;
        verify_expected_state(from, expected_source, source.as_ref(), false, &capabilities)?;
        let Some(source_entry) = source else {
            return Err(StorageError::PreconditionFailed {
                path: from.clone(),
                reason: "move source does not exist".to_owned(),
            });
        };

        if source_entry.kind == EntryKind::Directory {
            if !capabilities.supports_dir_move {
                return Err(StorageError::Unsupported {
                    endpoint: self.id.clone(),
                    op: "move_directory".to_owned(),
                });
            }
            if to.is_descendant_of(from) {
                return Err(StorageError::Permanent(format!(
                    "cannot move directory '{from}' into its own descendant '{to}'"
                )));
            }
        }

        let target = lstat_entry(&mut guard, to, &to_remote).await?;
        // Case-collision guard (§8.3.3 / **I6**, issue #108): on case-insensitive servers a
        // no-clobber move (`expected_target.exists == false`) must refuse when a case-colliding
        // sibling in the destination parent would alias the target. The source's own raw name
        // is EXCLUDED for same-parent case-only renames (`from.parent() == to.parent()`): the
        // source is about to BE the destination's new name, so it must not self-block.
        let need_in_flight =
            !expected_target.exists && capabilities.case_folding != CaseFoldingMode::None;
        let mut _in_flight_guard = if need_in_flight {
            Some(
                self.case_cache
                    .try_reserve_in_flight(to, capabilities.case_folding)
                    .map_err(|other| StorageError::PreconditionFailed {
                        path: to.clone(),
                        reason: format!(
                            "concurrent in-flight write to case-colliding sibling '{other}'"
                        ),
                    })?,
            )
        } else {
            None
        };
        let case_collision = if need_in_flight {
            let exclude_file_name = if from.parent() == to.parent() {
                Some(from.file_name())
            } else {
                None
            };
            case_collision_exists(&mut guard, self, to, &capabilities, exclude_file_name).await?
        } else {
            false
        };
        verify_expected_state(
            to,
            expected_target,
            target.as_ref(),
            case_collision,
            &capabilities,
        )?;

        if from == to {
            return Ok(source_entry);
        }

        if let Some(ref existing_target) = target {
            if existing_target.kind == EntryKind::Directory {
                return Err(StorageError::PreconditionFailed {
                    path: to.clone(),
                    reason: "cannot overwrite an existing directory via move".to_owned(),
                });
            }
            if source_entry.kind == EntryKind::Directory {
                return Err(StorageError::PreconditionFailed {
                    path: to.clone(),
                    reason: "cannot replace a non-directory entry with a directory via move"
                        .to_owned(),
                });
            }
        }

        let rename_res = if capabilities.supports_atomic_rename {
            // `posix-rename`: REPLACE only when the target is authorized to be overwritten. When
            // `expected_target.exists == false`, the bare RENAME flag fails closed on an occupied
            // destination (§8.4.1 no-clobber guard).
            guard
                .posix_rename(&from_remote, &to_remote, expected_target.exists)
                .await
        } else if target.is_some() {
            // Non-atomic authorized overwrite: delete the destination then rename.
            if let Err(err) = guard.call(|s| Box::pin(s.remove(to_remote.clone()))).await {
                self.case_cache.invalidate_dir(from.parent().as_ref());
                self.case_cache.invalidate_dir(to.parent().as_ref());
                return Err(err);
            }
            guard
                .call(|s| Box::pin(s.rename(from_remote.clone(), to_remote.clone())))
                .await
                .map(|_| ())
        } else {
            // Non-atomic no-clobber: standard RENAME fails on an existing destination.
            guard
                .call(|s| Box::pin(s.rename(from_remote.clone(), to_remote.clone())))
                .await
                .map(|_| ())
        };
        if let Err(err) = rename_res {
            // Unconditionally invalidate source/target parents (and subtrees for directory moves)
            // on any failed rename, including lost-ACK disconnects (**I6**).
            self.case_cache.invalidate_dir(from.parent().as_ref());
            self.case_cache.invalidate_dir(to.parent().as_ref());
            if source_entry.kind == EntryKind::Directory {
                self.case_cache.invalidate_subtree(from);
                self.case_cache.invalidate_subtree(to);
            }
            if !expected_target.exists
                && matches!(err, StorageError::Transient(_))
                && !guard.is_broken()
                && matches!(lstat_entry(&mut guard, to, &to_remote).await, Ok(Some(_)))
            {
                return Err(StorageError::PreconditionFailed {
                    path: to.clone(),
                    reason: "destination or case-colliding sibling appeared before rename"
                        .to_owned(),
                });
            }
            return Err(err);
        }

        // `raw_rel` & `case_cache` maintenance (§8.3.3, issue #108): re-home the source's (and its
        // descendants') sparse raw-name overrides under the destination so later operations
        // keep resolving the moved subtree's real wire names; no stale override survives the
        // move.
        let from_raw_leaf = self.raw_leaf(from);
        self.case_cache.rename_entry(
            from.parent().as_ref(),
            &from_raw_leaf,
            to.parent().as_ref(),
            to.file_name(),
            target.is_some(),
            capabilities.case_folding,
        );
        if source_entry.kind == EntryKind::Directory {
            self.case_cache.invalidate_subtree(from);
            self.case_cache.invalidate_subtree(to);
        }
        drop(_in_flight_guard.take());
        self.move_raw_rel(from, to);

        lstat_entry(&mut guard, to, &to_remote)
            .await?
            .ok_or_else(|| {
                StorageError::Transient(format!(
                    "moved entry '{to}' vanished immediately after rename"
                ))
            })
    }

    async fn delete_entry_if_unchanged(
        &self,
        path: &RelPath,
        expected: &ExpectedEntryState,
    ) -> Result<(), StorageError> {
        let mut guard = self.acquire().await?;
        verify_ancestors_no_symlink_and_contained(&mut guard, self, path).await?;
        let remote = self.remote_path(path);
        let actual = lstat_entry(&mut guard, path, &remote).await?;
        verify_expected_state(
            path,
            expected,
            actual.as_ref(),
            false,
            &self.capabilities_snapshot(),
        )?;

        let raw_leaf = self.raw_leaf(path);
        let case_mode = self.capabilities_snapshot().case_folding;
        let Some(entry) = actual else {
            // `expected.exists == false` and already absent: idempotent success. Drop any
            // stale override so the map never outlives the entry it names (§8.3.3).
            self.case_cache
                .remove_entry(path.parent().as_ref(), &raw_leaf, case_mode);
            self.forget_raw_rel(path);
            return Ok(());
        };

        if entry.kind == EntryKind::Directory {
            match guard.call_raw(|s| Box::pin(s.rmdir(remote.clone()))).await {
                Ok(_) => {
                    // `raw_rel` maintenance (§8.3.3): the entry AND its descendants are gone;
                    // drop every override so no stale raw name survives the delete.
                    self.case_cache.invalidate_subtree(path);
                    self.case_cache
                        .remove_entry(path.parent().as_ref(), &raw_leaf, case_mode);
                    self.forget_raw_rel(path);
                    Ok(())
                }
                Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => {
                    self.case_cache.invalidate_subtree(path);
                    self.case_cache
                        .remove_entry(path.parent().as_ref(), &raw_leaf, case_mode);
                    Ok(())
                }
                Err(err) => Err(map_sftp_error(&err)),
            }
        } else {
            match guard.call_raw(|s| Box::pin(s.remove(remote.clone()))).await {
                Ok(_) => {
                    // `raw_rel` maintenance (§8.3.3): no stale raw override survives the delete.
                    self.case_cache
                        .remove_entry(path.parent().as_ref(), &raw_leaf, case_mode);
                    self.forget_raw_rel(path);
                    Ok(())
                }
                Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => {
                    self.case_cache
                        .remove_entry(path.parent().as_ref(), &raw_leaf, case_mode);
                    Ok(())
                }
                Err(err) => Err(map_sftp_error(&err)),
            }
        }
    }

    async fn cleanup_temp_files(&self, op_id_filter: Option<&str>) -> Result<usize, StorageError> {
        let mut removed = 0usize;
        let mut guard = self.acquire().await?;
        let root = self.remote_root();
        cleanup_temps_recursive(
            &mut guard,
            &root,
            &self.job8,
            &self.version_folder,
            op_id_filter,
            &mut removed,
        )
        .await?;
        Ok(removed)
    }

    async fn cleanup_temp_file(
        &self,
        target_path: &RelPath,
        op_id: &str,
    ) -> Result<bool, StorageError> {
        let temp_remote = self.temp_remote_path(target_path, op_id)?;
        let mut guard = self.acquire().await?;
        verify_ancestors_no_symlink_and_contained(&mut guard, self, target_path).await?;

        // Identity / non-symlink guard: refuse to unlink symlinks or non-regular entries.
        match guard
            .call_raw(|s| Box::pin(s.lstat(temp_remote.clone())))
            .await
        {
            Ok(attr_packet) if !matches!(attr_packet.attrs.file_type(), FileType::File) => {
                return Err(StorageError::PermissionDenied(format!(
                    "refusing to remove non-regular or symlink temp file '{temp_remote}' for '{target_path}'"
                )));
            }
            Ok(_) => {}
            Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => {
                return Ok(false);
            }
            Err(err) => return Err(map_sftp_error(&err)),
        }

        match guard.call_raw(|s| Box::pin(s.remove(temp_remote))).await {
            Ok(_) => Ok(true),
            Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => {
                Ok(false)
            }
            Err(err) => Err(map_sftp_error(&err)),
        }
    }

    async fn compute_hash(
        &self,
        _path: &RelPath,
        _alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        // SFTP advertises no server-side hashes (`supported_hashes == []`, §8.3.4); the runner
        // falls back to streaming `read_stream` hashes via `read_back_hash`.
        Err(StorageError::Unsupported {
            endpoint: self.id.clone(),
            op: format!("compute_hash({_alg:?})"),
        })
    }

    async fn compute_temp_hash(
        &self,
        op_id: &str,
        path: &RelPath,
        alg: HashAlgorithm,
    ) -> Result<ContentHash, StorageError> {
        // The staged temp lives in `path.parent()` — the same directory `write_stream` stages
        // into (§8.3.4 / issue #108) — and is stream-hashed with a fresh session lease. This
        // backs `VerifyPolicy::VerifyReadBack` (pre-rename temp read-back) and startup
        // reconciliation / diagnostics of uncommitted `.sumsync.tmp.<job8>.<op_id>` files.
        let temp_remote = self.temp_remote_path(path, op_id)?;
        self.with_idempotent_session_retry("SFTP compute_temp_hash", |mut guard| {
            let temp_remote = temp_remote.clone();
            async move {
                let res: Result<ContentHash, StorageError> = async {
                    verify_ancestors_no_symlink_and_contained(&mut guard, self, path).await?;
                    // Fail closed when the staged temp is absent (never hash a missing entry).
                    let temp_size = match guard
                        .call_raw(|s| Box::pin(s.lstat(temp_remote.clone())))
                        .await
                    {
                        Ok(attr_packet) => attr_packet.attrs.size,
                        Err(SftpError::Status(status))
                            if status.status_code == StatusCode::NoSuchFile =>
                        {
                            return Err(StorageError::Permanent(format!(
                                "temp file '{temp_remote}' (op '{op_id}' for '{path}') does not exist"
                            )));
                        }
                        Err(err) => return Err(map_sftp_error(&err)),
                    };
                    let (computed, _bytes_hashed) =
                        hash_remote_file(&mut guard, &temp_remote, alg, temp_size).await?;
                    Ok(computed)
                }
                .await;
                let broken = guard.is_broken();
                res.map_err(|err| (broken, err))
            }
        })
        .await
    }
}

// ============================================================================
// write_stream / scan helpers
// ============================================================================

async fn is_already_exists_sftp(
    guard: &mut SessionGuard,
    raw_err: &SftpError,
    remote: &str,
) -> bool {
    let text = raw_err.to_string();
    if text.contains("File exists") || text.contains("already exists") {
        return true;
    }
    if let SftpError::Status(status) = raw_err
        && status.status_code == StatusCode::Failure
        && !guard.is_broken()
    {
        return guard
            .call_raw(|s| Box::pin(s.lstat(remote.to_owned())))
            .await
            .is_ok();
    }
    false
}

async fn map_open_temp_error(
    guard: &mut SessionGuard,
    raw_err: SftpError,
    path: &RelPath,
    temp_remote: &str,
) -> StorageError {
    // An `EXCLUDE` (create_new) violation surfaces as a generic SFTP `Failure` status on OpenSSH
    // and `TestSftpServer` without `"File exists"` text; confirm via `lstat` so the runner can
    // distinguish a stale temp collision from a real I/O error.
    if is_already_exists_sftp(guard, &raw_err, temp_remote).await {
        StorageError::PreconditionFailed {
            path: path.clone(),
            reason: format!("temp file '{temp_remote}' already exists (exclusive create)"),
        }
    } else {
        map_sftp_error(&raw_err)
    }
}

/// Returns `true` when `path` looks like a Windows absolute/verbatim path (`\\...`, `//?/...`, or
/// drive-letter `X:\...` / `X:/...`), regardless of the CLIENT OS.
fn looks_like_windows_server_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with(r"\\")
        || path.starts_with("//?/")
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/'))
}

/// Returns `true` when `canonical_target` is the canonical root itself or nested inside it.
///
/// FAILS CLOSED on empty/whitespace inputs (issue #108): a blank canonical root or target
/// (e.g. from an empty server reply) must NEVER pass containment. The filesystem root `"/"`
/// is handled explicitly: when the normalized root IS `"/"`, only absolute targets starting
/// with `"/"` are contained (a relative target would resolve against the server's effective
/// CWD, not the root).
///
/// Windows servers answer `REALPATH` with backslash / verbatim (`\\?\C:\...`) paths even when
/// contacted from a Unix/macOS client, so separator normalization is keyed off the server path
/// shape rather than `#[cfg(windows)]`. Backslashes stay literal filename characters on POSIX
/// server paths.
fn follow_contained(canonical_root: &str, canonical_target: &str) -> bool {
    if canonical_root.trim().is_empty() || canonical_target.trim().is_empty() {
        // Fail closed: an empty root NEVER contains anything (issue #108).
        return false;
    }
    let (canonical_root, canonical_target) = if looks_like_windows_server_path(canonical_root)
        || looks_like_windows_server_path(canonical_target)
    {
        (
            canonical_root.replace('\\', "/"),
            canonical_target.replace('\\', "/"),
        )
    } else {
        (canonical_root.to_owned(), canonical_target.to_owned())
    };
    if canonical_root == "/" {
        // Filesystem root: every absolute target is contained; relative targets are not.
        return canonical_target.starts_with('/');
    }
    canonical_target == canonical_root
        || canonical_target.starts_with(&format!("{}/", canonical_root.trim_end_matches('/')))
}

/// Resolves a symlink `remote` to its root-contained canonical regular-file target under
/// [`SymlinkPolicy::Follow`] (issue #108): `REALPATH` on the link's OWN SFTP path (the server
/// dereferences the link natively — relative, absolute, multi-hop, Windows `C:\...`
/// drive-letter) -> root-containment guard (fail closed when the target escapes the root) ->
/// `stat` the resolved target (confirming a regular file). Client-side READLINK + target
/// resolution broke on Windows targets and on chrooted servers clamping escaping absolute
/// targets (issue #108 CI fix).
async fn resolve_follow_read_target(
    guard: &mut SessionGuard,
    endpoint: &SftpEndpoint,
    path: &RelPath,
    remote: &str,
) -> Result<String, StorageError> {
    let canonical_root = canonicalize_path(guard, &endpoint.remote_root()).await?;
    // Ancestor containment for the LINK ITSELF (issue #108): never stream through a symlink
    // beneath an escaping symlink directory (`escape_dir/dangle`) or one pointing back into
    // the root — verify the parent directory's canonical path stays inside the sync root
    // BEFORE following anything.
    if let Some(parent) = path.parent() {
        let canonical_parent = canonicalize_path(guard, &endpoint.remote_path(&parent)).await?;
        if !follow_contained(&canonical_root, &canonical_parent) {
            return Err(StorageError::PermissionDenied(format!(
                "read_stream target '{path}' lives outside the canonical sync root through a symlinked ancestor"
            )));
        }
    }
    // `REALPATH` on the link's own path: the server answers with the canonical target inside
    // root (passes the guard below), the canonical target OUTSIDE root (fails the guard ->
    // fail closed), or `NoSuchFile` for a dangling/looping link (propagated as an error —
    // `read_stream` never streams or opens an uncanonicalized path).
    let canonical_target = canonicalize_path(guard, remote).await?;
    if !follow_contained(&canonical_root, &canonical_target) {
        // Escape guard: never dereference outside the canonical root.
        return Err(StorageError::PermissionDenied(format!(
            "symlink target for '{path}' escapes the canonical sync root"
        )));
    }
    // `stat` (server-side dereference) the resolved target: it MUST be a regular file before
    // streaming it.
    match guard
        .call_raw(|s| Box::pin(s.stat(canonical_target.clone())))
        .await
    {
        Ok(statted) if matches!(statted.attrs.file_type(), FileType::File) => Ok(canonical_target),
        Ok(_) => Err(StorageError::Permanent(format!(
            "read_stream target '{path}' is not a regular file"
        ))),
        Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => {
            Err(StorageError::Permanent(format!("file not found: '{path}'")))
        }
        Err(err) => Err(map_sftp_error(&err)),
    }
}

/// Phase-1/6 precondition check: target-kind guard + `ExpectedEntryState` + case-collision sibling
/// guard for no-clobber writes on case-insensitive servers.
async fn precondition_check(
    path: &RelPath,
    expected_target: Option<&ExpectedEntryState>,
    existing: Option<&FileEntry>,
    guard: &mut SessionGuard,
    endpoint: &SftpEndpoint,
    capabilities: &sumsync_model::EndpointCapabilities,
    allow_remote_list: bool,
) -> Result<(), StorageError> {
    if let Some(entry) = existing
        && entry.kind == EntryKind::Directory
    {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "cannot overwrite a directory with a file".to_owned(),
        });
    }
    let need_case_check = matches!(expected_target, Some(exp) if !exp.exists)
        || (expected_target.is_none() && existing.is_none());
    let case_collision = need_case_check
        && if allow_remote_list {
            case_collision_exists(guard, endpoint, path, capabilities, None).await?
        } else {
            // Phase 6 re-check: avoid a second `opendir`/`readdir` round-trip when Phase 1
            // already checked the cache and Phase 6's no-clobber rename (`replace = false`)
            // fails closed on the server. Still consult the warm cache in-memory (`0` RPCs) to
            // catch any non-native UnicodeFull sibling committed concurrently in-process.
            endpoint
                .case_cache
                .check_collision(path, capabilities.case_folding, None)
                .unwrap_or(false)
        };
    if let Some(exp) = expected_target {
        verify_expected_state(path, exp, existing, case_collision, capabilities)?;
    } else if existing.is_none() && case_collision {
        return Err(StorageError::PreconditionFailed {
            path: path.clone(),
            reason: "case-colliding sibling exists at target".to_owned(),
        });
    }
    Ok(())
}

/// Streams a remote file into a streaming [`ContentHasher`] using bounded pipelined SFTP reads
/// all the way to true SFTP `StatusCode::Eof` / empty `Data`, returning `(hash, bytes_hashed)`.
async fn hash_remote_file(
    guard: &mut SessionGuard,
    remote: &str,
    alg: HashAlgorithm,
    size_hint: Option<u64>,
) -> Result<(ContentHash, u64), StorageError> {
    let handle = guard
        .call(|s| {
            Box::pin(s.open(
                remote.to_owned(),
                OpenFlags::READ,
                FileAttributes::default(),
            ))
        })
        .await?;
    let file_handle = handle.handle;
    let mut hasher = ContentHasher::new(alg);
    let mut bytes_hashed: u64 = 0;
    let mut read_err: Option<(bool, StorageError)> = None;
    {
        let (sftp, broken) = guard.sftp_raw_parts();
        let mut poison = PoisonOnDrop::new(broken);
        let mut transport_broken = false;
        let mut driver = PipelinedReadDriver::new(
            0,
            size_hint,
            READER_CHUNK_SIZE,
            SFTP_READ_PIPELINE_DEPTH,
            |req_offset, req_len| sftp.read(file_handle.clone(), req_offset, req_len),
        );
        loop {
            match driver.next_chunk().await {
                Ok(Some(chunk)) => {
                    hasher.update(&chunk);
                    bytes_hashed = bytes_hashed.saturating_add(chunk.len() as u64);
                }
                Ok(None) => break,
                Err(err) => {
                    transport_broken = sftp_error_is_transport(&err);
                    read_err = Some((transport_broken, map_sftp_error(&err)));
                    break;
                }
            }
        }
        drop(driver);
        if !transport_broken {
            poison.disarm();
        }
    }
    if let Some((_broken, err)) = read_err {
        close_if_healthy(guard, file_handle).await;
        return Err(err);
    }
    guard.call(|s| Box::pin(s.close(file_handle))).await?;
    Ok((hasher.finalize(), bytes_hashed))
}

/// Recursively removes ONLY `.sumsync.tmp.<job8>.*` temp files (never `.sumsync.swap.*` /
/// `.sumsync.case.*`), mirroring `LocalEndpoint::cleanup_temps_recursive`. Symlinks are never
/// followed, and system-excluded directories (the version folder) are never descended into since
/// committed version artifacts never carry temp names.
async fn cleanup_temps_recursive(
    guard: &mut SessionGuard,
    remote_dir: &str,
    job8: &str,
    version_folder: &str,
    op_id_filter: Option<&str>,
    removed: &mut usize,
) -> Result<(), StorageError> {
    // Iterative depth-first traversal (an explicit stack avoids async-fn recursion boxing).
    let mut stack = vec![remote_dir.to_owned()];
    while let Some(dir) = stack.pop() {
        let is_root = dir == remote_dir;
        let dir_handle = match guard.call_raw(|s| Box::pin(s.opendir(dir.clone()))).await {
            Ok(dir_handle) => dir_handle,
            Err(SftpError::Status(status)) if status.status_code == StatusCode::NoSuchFile => {
                if is_root {
                    return Err(StorageError::RootUnavailable(format!(
                        "SFTP root '{dir}' does not exist"
                    )));
                }
                continue;
            }
            Err(SftpError::Status(status))
                if status.status_code == StatusCode::PermissionDenied =>
            {
                if is_root {
                    return Err(StorageError::PermissionDenied(status.error_message));
                }
                continue;
            }
            Err(err) => return Err(map_sftp_error(&err)),
        };
        let handle = dir_handle.handle;
        let mut files = Vec::new();
        let mut read_err = None;
        let mut dir_denied = false;
        loop {
            match guard
                .call_raw(|s| Box::pin(s.readdir(handle.clone())))
                .await
            {
                Ok(packet) => {
                    if packet.files.is_empty() {
                        break;
                    }
                    for file in packet.files {
                        if file.filename != "." && file.filename != ".." {
                            files.push(file);
                        }
                    }
                }
                Err(SftpError::Status(status)) if status.status_code == StatusCode::Eof => break,
                Err(SftpError::Status(status))
                    if status.status_code == StatusCode::PermissionDenied =>
                {
                    if is_root {
                        read_err = Some(StorageError::PermissionDenied(status.error_message));
                    } else {
                        dir_denied = true;
                    }
                    break;
                }
                Err(err) => {
                    read_err = Some(map_sftp_error(&err));
                    break;
                }
            }
        }
        close_if_healthy(guard, handle).await;
        if let Some(err) = read_err {
            return Err(err);
        }
        if dir_denied {
            continue;
        }

        for file in files {
            let child_remote = join_child(&dir, &file.filename);
            let file_type = file.attrs.file_type();
            if matches!(file_type, FileType::Dir) {
                // Skip system-excluded subtrees (version folder); temp files never live there.
                if is_system_scan_entry(&file.filename, version_folder) {
                    continue;
                }
                stack.push(child_remote);
                continue;
            }
            if matches!(file_type, FileType::Symlink) {
                // Never follow or delete temp-suffixed symlinks recursively.
                continue;
            }
            if sumsync_storage::is_matching_temp_file(&file.filename, job8, op_id_filter) {
                match guard
                    .call_raw(|s| Box::pin(s.remove(child_remote.clone())))
                    .await
                {
                    Ok(_) => *removed += 1,
                    Err(SftpError::Status(status))
                        if status.status_code == StatusCode::NoSuchFile => {}
                    Err(err) => return Err(map_sftp_error(&err)),
                }
            }
        }
    }
    Ok(())
}

fn join_child(parent: &str, child: &str) -> String {
    if parent.is_empty() || parent == "." {
        child.to_owned()
    } else {
        format!("{}/{child}", parent.trim_end_matches('/'))
    }
}

#[cfg(test)]
mod tests {
    use super::follow_contained;

    /// Issue #108 (Cycle 4): `follow_contained` must FAIL CLOSED on empty/whitespace
    /// inputs and treat the filesystem root `"/"` explicitly (only absolute targets are
    /// contained under `"/"`).
    #[test]
    fn follow_contained_fails_closed_on_empty_and_handles_root_explicitly() {
        // Empty/whitespace inputs NEVER contain anything.
        assert!(!follow_contained("", "/anything"));
        assert!(!follow_contained("/root", ""));
        assert!(!follow_contained("   ", "/anything"));
        assert!(!follow_contained("/root", "   "));
        assert!(!follow_contained("", ""));

        // Filesystem root: absolute targets are contained; relative targets are not.
        assert!(follow_contained("/", "/foo"));
        assert!(follow_contained("/", "/"));
        assert!(!follow_contained("/", "relative"));
        assert!(!follow_contained("/", "foo/bar"));

        // Nested containment + separator-bounded prefix matching.
        assert!(follow_contained("/root", "/root"));
        assert!(follow_contained("/root", "/root/child"));
        assert!(follow_contained("/root", "/root/child/grandchild"));
        assert!(follow_contained("/root/", "/root/child"));
        assert!(!follow_contained("/root", "/other"));
        assert!(!follow_contained("/root", "/rootlookalike"));
        assert!(!follow_contained("/root", "relative"));
        assert!(!follow_contained("/root", "/"));
    }

    /// Server paths using Windows verbatim (`\\?\`) or drive-letter (`C:\`) separators are
    /// normalized regardless of the CLIENT OS (issue #134).
    #[test]
    fn follow_contained_normalizes_windows_verbatim_paths() {
        assert!(follow_contained(r"\\?\C:\root", r"\\?\C:\root\child.txt"));
        assert!(follow_contained(r"\\?\C:\root", r"\\?\C:\root"));
        assert!(!follow_contained(r"\\?\C:\root", r"\\?\C:\other\x.txt"));
        assert!(follow_contained(r"\\?\C:\", r"\\?\C:\foo"));
        assert!(follow_contained(r"C:\root", r"C:\root\nested\file.txt"));
        assert!(!follow_contained(r"C:\root", r"C:\root2\file.txt"));
    }

    #[test]
    fn mtime_ms_to_sftp_secs_clamps_negative_and_overflow() {
        use super::mtime_ms_to_sftp_secs;
        assert_eq!(mtime_ms_to_sftp_secs(i64::MIN), 0);
        assert_eq!(mtime_ms_to_sftp_secs(-86_400_000), 0);
        assert_eq!(mtime_ms_to_sftp_secs(-1_000), 0);
        assert_eq!(mtime_ms_to_sftp_secs(-1), 0);
        assert_eq!(mtime_ms_to_sftp_secs(0), 0);
        assert_eq!(mtime_ms_to_sftp_secs(1_700_000_500), 1_700_000);
        assert_eq!(mtime_ms_to_sftp_secs(i64::MAX), u32::MAX);
    }

    // ---- PipelinedReadDriver unit & proptest coverage (Issue #153) ----

    fn deterministic_bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from((i.wrapping_mul(37).wrapping_add(13)) & 0xff).expect("masked"))
            .collect()
    }

    fn make_data(data: Vec<u8>) -> russh_sftp::protocol::Data {
        russh_sftp::protocol::Data { id: 0, data }
    }

    #[tokio::test]
    async fn pipelined_read_driver_handles_out_of_order_and_short_read_discard() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::oneshot;

        let payload = Arc::new(deterministic_bytes(64 * 1024 * 4));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak_in_flight = Arc::new(AtomicUsize::new(0));
        let call_idx = Arc::new(AtomicUsize::new(0));
        let (tx_0, rx_0) = oneshot::channel();
        let (tx_1, rx_1) = oneshot::channel();
        let (tx_2, rx_2) = oneshot::channel();
        let rx_slots = Arc::new(std::sync::Mutex::new(vec![
            Some(rx_0),
            Some(rx_1),
            Some(rx_2),
        ]));

        let payload_c = Arc::clone(&payload);
        let in_flight_c = Arc::clone(&in_flight);
        let peak_c = Arc::clone(&peak_in_flight);
        let call_idx_c = Arc::clone(&call_idx);
        let rx_slots_c = Arc::clone(&rx_slots);

        let mut driver = super::PipelinedReadDriver::new(
            0,
            Some(payload.len() as u64),
            64 * 1024,
            3,
            move |offset, len| {
                let idx = call_idx_c.fetch_add(1, Ordering::SeqCst);
                let cur = in_flight_c.fetch_add(1, Ordering::SeqCst) + 1;
                peak_c.fetch_max(cur, Ordering::SeqCst);
                let in_flight_inner = Arc::clone(&in_flight_c);
                let payload_inner = Arc::clone(&payload_c);
                let rx = if (1..=3).contains(&idx) {
                    rx_slots_c.lock().expect("lock")[idx - 1].take()
                } else {
                    None
                };
                async move {
                    let out = if let Some(rx) = rx {
                        rx.await.expect("sender delivered")
                    } else {
                        let start = usize::try_from(offset).expect("offset fits");
                        let end = start.saturating_add(len as usize).min(payload_inner.len());
                        Ok(make_data(payload_inner[start..end].to_vec()))
                    };
                    in_flight_inner.fetch_sub(1, Ordering::SeqCst);
                    out
                }
            },
        );

        // Call 0 probes offset 0 (full 64 KiB).
        let c0 = driver.next_chunk().await.expect("chunk 0").expect("bytes");
        assert_eq!(c0, payload[0..64 * 1024]);

        // Now pipeline issues 3 concurrent reads:
        //   idx=1: offset 64K, len 64K -> SHORT read of 20K (delivered LAST!)
        //   idx=2: offset 128K, len 64K -> resolved FIRST with STALE/GARBAGE bytes
        //   idx=3: offset 192K, len 64K -> resolved SECOND with STALE/GARBAGE bytes
        let next_fut = tokio::spawn({
            let payload_ref = Arc::clone(&payload);
            let mut out = c0;
            async move {
                while let Some(chunk) = driver.next_chunk().await.expect("read ok") {
                    out.extend_from_slice(&chunk);
                }
                assert_eq!(
                    out, *payload_ref,
                    "short read must discard stale later replies"
                );
            }
        });

        // Give the task a moment to queue all 3 requests concurrently.
        tokio::task::yield_now().await;
        assert_eq!(
            call_idx.load(Ordering::SeqCst),
            4,
            "probe + 3 pipelined reads"
        );
        assert_eq!(
            peak_in_flight.load(Ordering::SeqCst),
            3,
            "must pipeline 3 in flight"
        );

        // Resolve idx=2 and idx=3 FIRST (out of order) with bogus bytes.
        tx_1.send(Ok(make_data(vec![0xAA; 64 * 1024])))
            .expect("send 1");
        tx_2.send(Ok(make_data(vec![0xBB; 64 * 1024])))
            .expect("send 2");
        tokio::task::yield_now().await;

        // Now resolve idx=1 with a short read of 20 KiB — driver must emit it, discard idx=2 and
        // idx=3, rewind to 64K + 20K, and finish cleanly with exact payload!
        let short_end = 64 * 1024 + 20 * 1024;
        tx_0.send(Ok(make_data(payload[64 * 1024..short_end].to_vec())))
            .expect("send 0");

        next_fut.await.expect("reader task finished cleanly");
    }

    #[tokio::test]
    async fn pipelined_read_driver_rejects_oversized_server_reply() {
        let mut driver = super::PipelinedReadDriver::new(0, Some(1024), 512, 4, |_offset, _len| {
            std::future::ready(Ok(make_data(vec![0u8; 600])))
        });
        let err = driver
            .next_chunk()
            .await
            .expect_err("oversized read reply must fail closed");
        assert!(matches!(
            err,
            russh_sftp::client::error::Error::UnexpectedBehavior(_)
        ));
    }

    #[tokio::test]
    async fn pipelined_read_driver_propagates_protocol_and_transport_errors() {
        // Non-transport status error: Failure must not be classified as transport.
        let mut proto_driver =
            super::PipelinedReadDriver::new(0, Some(1024), 512, 4, |_offset, _len| {
                std::future::ready(Err(russh_sftp::client::error::Error::Status(
                    russh_sftp::protocol::Status {
                        id: 1,
                        status_code: russh_sftp::protocol::StatusCode::Failure,
                        error_message: "disk error".to_owned(),
                        language_tag: "en-US".to_owned(),
                    },
                )))
            });
        let err = proto_driver.next_chunk().await.expect_err("protocol error");
        assert!(!super::sftp_error_is_transport(&err));

        // Transport error: Timeout must be classified as transport.
        let mut transport_driver =
            super::PipelinedReadDriver::new(0, Some(1024), 512, 4, |_offset, _len| {
                std::future::ready(Err(russh_sftp::client::error::Error::Timeout))
            });
        let err = transport_driver
            .next_chunk()
            .await
            .expect_err("transport error");
        assert!(super::sftp_error_is_transport(&err));
    }

    #[tokio::test]
    async fn pipelined_read_driver_confirms_eof_past_size_hint_and_streams_grown_files() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. At `start_offset == size_hint` (including `0`), a trailing EOF probe MUST be issued
        //    to confirm true EOF rather than stopping blindly at `size_hint`.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);
        let mut empty_driver = super::PipelinedReadDriver::new(0, Some(0), 64, 4, move |_, _| {
            calls_c.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Err(russh_sftp::client::error::Error::Status(
                russh_sftp::protocol::Status {
                    id: 0,
                    status_code: russh_sftp::protocol::StatusCode::Eof,
                    error_message: "Eof".to_owned(),
                    language_tag: "en-US".to_owned(),
                },
            )))
        });
        assert!(empty_driver.next_chunk().await.expect("eof").is_none());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "size_hint Some(0) must issue a trailing EOF-confirmation read"
        );

        // 2. When `size_hint` under-reports actual bytes (e.g. `Some(0)` or truncated `lstat`),
        //    the trailing EOF probe discovers the extra bytes and continues streaming to true EOF.
        let payload = Arc::new(deterministic_bytes(100_000));
        for hint in [Some(0), Some(10), Some(64 * 1024), None] {
            let p = Arc::clone(&payload);
            let mut driver =
                super::PipelinedReadDriver::new(0, hint, 16 * 1024, 4, move |off, len| {
                    let start = usize::try_from(off).expect("offset fits");
                    let data = if start >= p.len() {
                        Vec::new()
                    } else {
                        let end = start.saturating_add(len as usize).min(p.len());
                        p[start..end].to_vec()
                    };
                    async move {
                        if data.is_empty() {
                            Err(russh_sftp::client::error::Error::Status(
                                russh_sftp::protocol::Status {
                                    id: 0,
                                    status_code: russh_sftp::protocol::StatusCode::Eof,
                                    error_message: "Eof".to_owned(),
                                    language_tag: "en-US".to_owned(),
                                },
                            ))
                        } else {
                            Ok(make_data(data))
                        }
                    }
                });
            let mut out = Vec::new();
            while let Some(chunk) = driver.next_chunk().await.expect("read ok") {
                out.extend_from_slice(&chunk);
            }
            assert_eq!(
                out, *payload,
                "driver with size_hint={hint:?} must read all bytes to true EOF"
            );
        }
    }

    proptest::proptest! {
        #[test]
        fn pipelined_read_driver_preserves_exact_bytes_under_variable_short_reads(
            file_len in 0usize..200_000usize,
            start_offset_raw in 0usize..200_000usize,
            max_chunk in 1usize..70_000usize,
            depth in 1usize..8usize,
            cap_pattern in proptest::collection::vec(1usize..70_000usize, 1..16),
            with_known_size in proptest::bool::ANY,
        ) {
            let start_offset = start_offset_raw.min(file_len);
            let payload = deterministic_bytes(file_len);
            let expected = payload[start_offset..].to_vec();
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build runtime");
            rt.block_on(async move {
                let seq = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let payload_arc = std::sync::Arc::new(payload);
                let expected_size = with_known_size.then_some(file_len as u64);
                let mut driver = super::PipelinedReadDriver::new(
                    start_offset as u64,
                    expected_size,
                    u32::try_from(max_chunk).expect("fits u32"),
                    depth,
                    move |offset, len| {
                        let i = seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let cap = cap_pattern[i % cap_pattern.len()];
                        let start = usize::try_from(offset).expect("offset fits usize");
                        let take = (len as usize).min(cap);
                        let data = if start >= payload_arc.len() {
                            Vec::new()
                        } else {
                            let end = start.saturating_add(take).min(payload_arc.len());
                            payload_arc[start..end].to_vec()
                        };
                        async move {
                            if data.is_empty() {
                                Err(russh_sftp::client::error::Error::Status(
                                    russh_sftp::protocol::Status {
                                        id: 0,
                                        status_code: russh_sftp::protocol::StatusCode::Eof,
                                        error_message: "Eof".to_owned(),
                                        language_tag: "en-US".to_owned(),
                                    },
                                ))
                            } else {
                                Ok(make_data(data))
                            }
                        }
                    },
                );
                let mut collected = Vec::new();
                while let Some(chunk) = driver.next_chunk().await.expect("read succeeds") {
                    collected.extend_from_slice(&chunk);
                }
                assert_eq!(collected, expected);
            });
        }
    }
}
