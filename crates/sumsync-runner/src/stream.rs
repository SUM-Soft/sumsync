//! Streaming hash + progress + cancellation adapter wrapping `StorageEndpoint::read_stream`.

use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use sumsync_model::{ContentHash, ExecutionEvent, HashAlgorithm, RelPath};
use sumsync_storage::{BoxAsyncRead, ContentHasher};
use tokio::io::{AsyncRead, ReadBuf};
use tokio_util::sync::CancellationToken;

use crate::events::EventEmitter;

pub(crate) const PROGRESS_EMIT_STEP_BYTES: u64 = 256 * 1024;
/// Upper bound between progress events while data still arrives, so slow links show movement.
pub(crate) const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(500);

/// Shared state populated while streaming a source file into `write_stream`.
#[derive(Debug)]
pub(crate) struct StreamHashState {
    hasher: Mutex<Option<ContentHasher>>,
    bytes_read: AtomicU64,
}

impl StreamHashState {
    pub(crate) fn new(alg: Option<HashAlgorithm>) -> Arc<Self> {
        Arc::new(Self {
            hasher: Mutex::new(alg.map(ContentHasher::new)),
            bytes_read: AtomicU64::new(0),
        })
    }

    pub(crate) fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Acquire)
    }

    pub(crate) fn update_prefix(&self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        {
            let mut guard = self.hasher.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(ref mut hasher) = *guard {
                hasher.update(chunk);
            }
        }
        self.bytes_read
            .fetch_add(chunk.len() as u64, Ordering::AcqRel);
    }

    pub(crate) fn finalize_hash(&self) -> Option<ContentHash> {
        let mut guard = self.hasher.lock().unwrap_or_else(PoisonError::into_inner);
        guard.take().map(ContentHasher::finalize)
    }
}

/// [`AsyncRead`] wrapper computing a streaming [`ContentHash`], checking cooperative
/// [`CancellationToken`], and emitting throttled [`ExecutionEvent::TransferProgress`] events.
pub(crate) struct HashingProgressStream {
    inner: BoxAsyncRead,
    state: Arc<StreamHashState>,
    op_id: String,
    path: RelPath,
    total_bytes: u64,
    last_emitted_bytes: u64,
    last_emitted_at: Instant,
    emitter: EventEmitter,
    cancel: CancellationToken,
}

impl HashingProgressStream {
    pub(crate) fn new(
        inner: BoxAsyncRead,
        state: Arc<StreamHashState>,
        op_id: String,
        path: RelPath,
        total_bytes: u64,
        emitter: EventEmitter,
        cancel: CancellationToken,
    ) -> Self {
        let last_emitted_bytes = state.bytes_read();
        Self {
            inner,
            state,
            op_id,
            path,
            total_bytes,
            last_emitted_bytes,
            last_emitted_at: Instant::now(),
            emitter,
            cancel,
        }
    }
}

impl AsyncRead for HashingProgressStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.cancel.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(
                ErrorKind::Interrupted,
                "transfer cancelled",
            )));
        }

        let before = buf.filled().len();
        match self.inner.as_mut().poll_read(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {
                let after = buf.filled().len();
                let chunk = &buf.filled()[before..after];
                if !chunk.is_empty() {
                    {
                        let mut guard = self
                            .state
                            .hasher
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        if let Some(ref mut hasher) = *guard {
                            hasher.update(chunk);
                        }
                    }
                    let total_read = self
                        .state
                        .bytes_read
                        .fetch_add(chunk.len() as u64, Ordering::AcqRel)
                        + chunk.len() as u64;

                    if total_read >= self.total_bytes
                        || total_read.saturating_sub(self.last_emitted_bytes)
                            >= PROGRESS_EMIT_STEP_BYTES
                        || self.last_emitted_at.elapsed() >= PROGRESS_EMIT_INTERVAL
                    {
                        self.last_emitted_bytes = total_read;
                        self.last_emitted_at = Instant::now();
                        self.emitter.emit(ExecutionEvent::TransferProgress {
                            op_id: self.op_id.clone(),
                            path: self.path.clone(),
                            bytes_transferred: total_read,
                            total_bytes: self.total_bytes,
                        });
                    }
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test]
    async fn slow_reads_emit_progress_after_the_interval() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let mut stream = HashingProgressStream::new(
            Box::pin(&b"abcdefgh"[..]),
            StreamHashState::new(None),
            "op".to_owned(),
            RelPath::new("slow.bin").unwrap(),
            1024,
            EventEmitter::from_callback(move |event| sink.lock().unwrap().push(event)),
            CancellationToken::new(),
        );
        let mut chunk = [0_u8; 4];

        stream.read_exact(&mut chunk).await.unwrap();
        assert!(events.lock().unwrap().is_empty());

        stream.last_emitted_at -= PROGRESS_EMIT_INTERVAL;
        stream.read_exact(&mut chunk).await.unwrap();
        assert!(matches!(
            events.lock().unwrap()[..],
            [ExecutionEvent::TransferProgress {
                bytes_transferred: 8,
                ..
            }]
        ));
    }
}
