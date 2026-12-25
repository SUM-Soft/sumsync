//! Bounded streaming buffer budget regression tests for `WebDavEndpoint` (`docs/SPEC.md` §13
//! "Memory & Scale Budgets", `docs/specs/remote.md` §8.3.4 / §8.4.2, Issue #135).
//!
//! Verifies that a synthetic stream larger than 32 MiB is uploaded through
//! [`WebDavEndpoint::write_stream`] (both atomic temp-`PUT` + `MOVE` AND non-atomic direct `PUT`
//! modes) using bounded per-worker chunk buffers (`<= 10 MiB`, in practice `64 KiB` chunks with
//! `<= 256 KiB` in flight) without ever materializing the whole file in RAM.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};

use sumsync_model::{ExpectedEntryState, HashAlgorithm, RelPath, VerifyPolicy};
use sumsync_remote::webdav::{WEBDAV_STREAM_BUFFER_BYTES, WebDavEndpoint, WebDavEndpointConfig};
use sumsync_remote::webdav_mock::{MockEtagMode, MockWebDavConfig, TestWebDavServer};
use sumsync_storage::{
    BoxAsyncRead, CheckpointCallback, ContentHasher, MemorySecretStore, PreCommitHook,
    StorageEndpoint,
};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

/// `docs/SPEC.md` §13 budget: bounded chunk buffers (`<= 10 MiB` per worker).
const PER_WORKER_CHUNK_BUDGET_BYTES: usize = 10 * 1024 * 1024;

/// Synthetic transfer size: strictly greater than 32 MiB (matching `sumsync-storage` budget test).
const SYNTHETIC_STREAM_BYTES: u64 = 33 * 1024 * 1024 + 7;

const _: () = assert!(SYNTHETIC_STREAM_BYTES > 32 * 1024 * 1024);
const _: () = assert!(WEBDAV_STREAM_BUFFER_BYTES <= 8 * 1024 * 1024);

const PATTERN_LEN: usize = 4 * 1024;

fn rel(path: &str) -> RelPath {
    RelPath::new(path).expect("valid RelPath")
}

fn pattern_bytes() -> Vec<u8> {
    (0..PATTERN_LEN)
        .map(|index| u8::try_from((index * 31 + 7) & 0xff).expect("masked to u8"))
        .collect()
}

#[derive(Debug, Default)]
struct StreamGenStats {
    emitted: AtomicU64,
}

#[derive(Debug)]
struct SyntheticStreamReader {
    pattern: Vec<u8>,
    pos: u64,
    total: u64,
    stats: Arc<StreamGenStats>,
}

impl SyntheticStreamReader {
    fn new(total: u64) -> Self {
        Self {
            pattern: pattern_bytes(),
            pos: 0,
            total,
            stats: Arc::new(StreamGenStats::default()),
        }
    }

    fn peak_retained_bytes(&self) -> usize {
        self.pattern.len()
    }
}

impl AsyncRead for SyntheticStreamReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let filled_before = buf.filled().len();
        while buf.filled().len() < buf.capacity() && this.pos < this.total {
            let pattern_idx = usize::try_from(this.pos % u64::try_from(PATTERN_LEN).expect("fit"))
                .expect("pattern index fits usize");
            let take = (buf.capacity() - buf.filled().len())
                .min(usize::try_from(this.total - this.pos).expect("delta fits usize"))
                .min(PATTERN_LEN - pattern_idx);
            buf.put_slice(&this.pattern[pattern_idx..pattern_idx + take]);
            this.pos = this
                .pos
                .saturating_add(u64::try_from(take).expect("take fits u64"));
        }
        let emitted = u64::try_from(buf.filled().len() - filled_before).expect("delta fits u64");
        this.stats.emitted.fetch_add(emitted, Ordering::AcqRel);
        Poll::Ready(Ok(()))
    }
}

#[derive(Debug, Default)]
struct ProbeStats {
    max_read_buf_capacity: AtomicUsize,
    max_bytes_per_read: AtomicUsize,
}

struct BufferProbe {
    inner: BoxAsyncRead,
    stats: Arc<ProbeStats>,
}

impl BufferProbe {
    fn wrap(reader: impl AsyncRead + Send + 'static, stats: Arc<ProbeStats>) -> BoxAsyncRead {
        Box::pin(Self {
            inner: Box::pin(reader),
            stats,
        })
    }
}

impl AsyncRead for BufferProbe {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let capacity = buf.capacity();
        let polled = self.inner.as_mut().poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &polled {
            let filled = buf.filled().len() - before;
            self.stats
                .max_read_buf_capacity
                .fetch_max(capacity, Ordering::AcqRel);
            self.stats
                .max_bytes_per_read
                .fetch_max(filled, Ordering::AcqRel);
        }
        polled
    }
}

async fn expected_stream_hash(total: u64) -> sumsync_model::ContentHash {
    let mut reader = SyntheticStreamReader::new(total);
    let mut hasher = ContentHasher::new(HashAlgorithm::Blake3);
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut chunk).await.expect("synthetic read");
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
    }
    hasher.finalize()
}

async fn run_webdav_33mib_upload_budget_test(atomic_move_overwrite: bool) {
    let srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;
    srv.set_discard_large_put_bodies(true).await;

    let ep = WebDavEndpoint::new(
        "dav-stream-budget",
        WebDavEndpointConfig {
            profile_name: "dav-stream-budget".to_owned(),
            endpoint_url: srv.endpoint_url(),
            username: None,
            base_path: None,
            root_path: None,
            allow_insecure_http: false,
            secret_store: Arc::new(MemorySecretStore::new()),
        },
    )
    .expect("construct WebDavEndpoint")
    .with_job_id("job-dav-stream-budget");

    ep.probe_root().await.expect("probe_root succeeds");
    assert_eq!(
        ep.capabilities().supports_atomic_rename,
        atomic_move_overwrite
    );

    let expected_hash = expected_stream_hash(SYNTHETIC_STREAM_BYTES).await;
    let probe_stats = Arc::new(ProbeStats::default());
    let source = SyntheticStreamReader::new(SYNTHETIC_STREAM_BYTES);
    let peak_retained = source.peak_retained_bytes();
    let gen_stats = Arc::clone(&source.stats);
    let stream = BufferProbe::wrap(source, Arc::clone(&probe_stats));

    let receipt = ep
        .write_stream(
            "op-33mib",
            &rel("big.bin"),
            SYNTHETIC_STREAM_BYTES,
            1_700_000_000_000,
            stream,
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::noop(),
        )
        .await
        .expect("WebDAV 33 MiB streaming upload succeeds");

    assert_eq!(receipt.bytes_written, SYNTHETIC_STREAM_BYTES);
    assert_eq!(receipt.entry.size, SYNTHETIC_STREAM_BYTES);
    assert_eq!(receipt.verified_hash, Some(expected_hash));

    let max_capacity = probe_stats.max_read_buf_capacity.load(Ordering::Acquire);
    let max_filled = probe_stats.max_bytes_per_read.load(Ordering::Acquire);
    assert!(
        max_capacity <= PER_WORKER_CHUNK_BUDGET_BYTES,
        "consumer handed a {max_capacity} byte buffer exceeding 10 MiB budget"
    );
    assert!(
        max_filled <= WEBDAV_STREAM_BUFFER_BYTES,
        "single poll_read filled {max_filled} bytes exceeding 8 MiB budget"
    );
    assert!(peak_retained <= PER_WORKER_CHUNK_BUDGET_BYTES);
    assert_eq!(
        gen_stats.emitted.load(Ordering::Acquire),
        SYNTHETIC_STREAM_BYTES
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webdav_atomic_write_stream_streams_33mib_without_whole_file_buffering() {
    run_webdav_33mib_upload_budget_test(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webdav_non_atomic_write_stream_streams_33mib_without_whole_file_buffering() {
    run_webdav_33mib_upload_budget_test(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webdav_non_atomic_large_stream_aborts_before_commit_on_hook_rejection() {
    let srv = TestWebDavServer::start(MockWebDavConfig {
        atomic_move_overwrite: false,
        case_sensitive: true,
        etag_mode: MockEtagMode::Strong,
        ..Default::default()
    })
    .await;
    srv.set_discard_large_put_bodies(true).await;

    let ep = WebDavEndpoint::new(
        "dav-na-hook-abort",
        WebDavEndpointConfig {
            profile_name: "dav-na-hook-abort".to_owned(),
            endpoint_url: srv.endpoint_url(),
            username: None,
            base_path: None,
            root_path: None,
            allow_insecure_http: false,
            secret_store: Arc::new(MemorySecretStore::new()),
        },
    )
    .expect("construct WebDavEndpoint")
    .with_job_id("job-dav-na-hook");
    ep.probe_root().await.expect("probe_root succeeds");
    assert!(!ep.capabilities().supports_atomic_rename);

    let size = (WEBDAV_STREAM_BUFFER_BYTES as u64) + 256 * 1024;
    let source = SyntheticStreamReader::new(size);
    let err = ep
        .write_stream(
            "op-abort-large",
            &rel("should-not-commit.bin"),
            size,
            1_700_000_000_000,
            Box::pin(source),
            Some(&ExpectedEntryState::absent()),
            VerifyPolicy::StreamHash,
            None,
            CheckpointCallback::noop(),
            PreCommitHook::new(|| async {
                Err(sumsync_storage::StorageError::PreconditionFailed {
                    path: rel("should-not-commit.bin"),
                    reason: "source mutated mid-read".to_owned(),
                })
            }),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            sumsync_storage::StorageError::PreconditionFailed { .. }
        ),
        "expected PreconditionFailed from withheld final-chunk hook abort, got {err:?}"
    );
    assert!(
        ep.stat(&rel("should-not-commit.bin"))
            .await
            .unwrap()
            .is_none(),
        "aborted non-atomic PUT must NOT commit target on server"
    );
}

#[test]
fn smb_streaming_constants_stay_within_per_worker_budget() {
    use sumsync_remote::smb::{
        SMB_MAX_STREAM_CHUNK_SIZE, SMB_MIN_STREAM_CHUNK_SIZE, SMB_READER_CAPACITY,
    };

    const {
        assert!(SMB_MIN_STREAM_CHUNK_SIZE == 64 * 1024);
        assert!(SMB_MAX_STREAM_CHUNK_SIZE <= 1024 * 1024);
        assert!(SMB_MAX_STREAM_CHUNK_SIZE >= SMB_MIN_STREAM_CHUNK_SIZE);
        assert!(SMB_READER_CAPACITY >= 1);
        assert!(SMB_READER_CAPACITY * SMB_MAX_STREAM_CHUNK_SIZE <= 8 * 1024 * 1024);
        assert!(
            (SMB_READER_CAPACITY + 2) * SMB_MAX_STREAM_CHUNK_SIZE <= PER_WORKER_CHUNK_BUDGET_BYTES
        );
    }
    assert_eq!(SMB_MIN_STREAM_CHUNK_SIZE, 64 * 1024);
    assert_eq!(SMB_MAX_STREAM_CHUNK_SIZE, 1024 * 1024);
    assert_eq!(SMB_READER_CAPACITY, 4);
}

#[test]
fn sftp_streaming_constants_stay_within_per_worker_budget() {
    use sumsync_remote::sftp::{
        SFTP_READ_PIPELINE_DEPTH, SFTP_READER_CAPACITY, SFTP_STREAM_CHUNK_SIZE,
        SFTP_WRITE_PIPELINE_DEPTH,
    };

    const {
        assert!(SFTP_STREAM_CHUNK_SIZE == 64 * 1024);
        assert!(SFTP_WRITE_PIPELINE_DEPTH >= 8);
        assert!(SFTP_READ_PIPELINE_DEPTH >= 8);
        assert!(SFTP_READER_CAPACITY >= 1);
        assert!((SFTP_WRITE_PIPELINE_DEPTH + 2) * SFTP_STREAM_CHUNK_SIZE <= 8 * 1024 * 1024);
        assert!(
            (SFTP_WRITE_PIPELINE_DEPTH + 2) * SFTP_STREAM_CHUNK_SIZE
                <= PER_WORKER_CHUNK_BUDGET_BYTES
        );
        assert!(
            (SFTP_READ_PIPELINE_DEPTH + SFTP_READER_CAPACITY + 2) * SFTP_STREAM_CHUNK_SIZE
                <= 8 * 1024 * 1024
        );
        assert!(
            (SFTP_READ_PIPELINE_DEPTH + SFTP_READER_CAPACITY + 2) * SFTP_STREAM_CHUNK_SIZE
                <= PER_WORKER_CHUNK_BUDGET_BYTES
        );
    }
    assert_eq!(SFTP_STREAM_CHUNK_SIZE, 64 * 1024);
    assert_eq!(SFTP_WRITE_PIPELINE_DEPTH, 16);
    assert_eq!(SFTP_READ_PIPELINE_DEPTH, 16);
    assert_eq!(SFTP_READER_CAPACITY, 8);
}
