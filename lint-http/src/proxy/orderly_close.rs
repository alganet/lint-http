// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! A client stream that is shut down in order however its connection ends.
//!
//! hyper shuts a connection's stream down when the connection finishes
//! cleanly, and drops it unshut when it finishes with an error -- among them a
//! response body that failed because the origin stopped part-way. Over TLS,
//! dropping the stream closes the socket with no `close_notify`, and the client
//! is told its stream may have been cut by somebody else, though the origin
//! ended its own connection in order: a client that trusts only an orderly
//! end throws away octets it was handed (apt drops what it has not yet written
//! to its partial file, and fetches the package whole). This wrapper remembers
//! whether the stream was shut down, and if it was not when it is dropped,
//! finishes the shutdown on a task of its own: the alert, then the close of
//! the write side.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

/// How long a dropped stream's shutdown may wait on a client that does not
/// read: the alert is a few octets, so only a peer with a full window holds it.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(2);

// cite(RFC 9846 § 6.1): "Each party MUST send a "close_notify" alert before closing its write side of the connection, unless it has already sent some error alert."
// cite(RFC 9846 § 6.1): "If a transport-level close is received prior to a "close_notify", the receiver cannot know that all the data that was sent has been received."
pub(super) struct OrderlyClose<S>
where
    S: AsyncWrite + Unpin + Send + 'static,
{
    /// `Some` until the drop takes it to shut it down.
    inner: Option<S>,
    /// Whether the stream's own shutdown has run to completion.
    shut: bool,
}

impl<S> OrderlyClose<S>
where
    S: AsyncWrite + Unpin + Send + 'static,
{
    pub(super) fn new(inner: S) -> Self {
        Self {
            inner: Some(inner),
            shut: false,
        }
    }

    fn inner(&mut self) -> Pin<&mut S> {
        Pin::new(
            self.inner
                .as_mut()
                .expect("the stream is held until the wrapper is dropped"),
        )
    }
}

impl<S> AsyncRead for OrderlyClose<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.get_mut().inner().poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for OrderlyClose<S>
where
    S: AsyncWrite + Unpin + Send + 'static,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.get_mut().inner().poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.get_mut().inner().poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.as_ref().is_some_and(|s| s.is_write_vectored())
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.get_mut().inner().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let done = this.inner().poll_shutdown(cx);
        if done.is_ready() {
            this.shut = true;
        }
        done
    }
}

impl<S> Drop for OrderlyClose<S>
where
    S: AsyncWrite + Unpin + Send + 'static,
{
    fn drop(&mut self) {
        if self.shut {
            return;
        }
        let Some(mut stream) = self.inner.take() else {
            return;
        };
        // Outside a runtime there is nothing to run the shutdown on, and the
        // stream closes as it always did.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = tokio::time::timeout(SHUTDOWN_WAIT, stream.shutdown()).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    /// A stream that records whether it was shut down.
    struct Recorded(Arc<AtomicBool>);

    impl AsyncWrite for Recorded {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.0.store(true, Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }
    }

    /// A stream dropped without a shutdown -- a connection that ended in an
    /// error -- is shut down anyway, on a task of its own.
    #[tokio::test]
    async fn a_stream_dropped_unshut_is_shut_down() {
        let shut = Arc::new(AtomicBool::new(false));
        drop(OrderlyClose::new(Recorded(shut.clone())));
        for _ in 0..50 {
            if shut.load(Ordering::SeqCst) {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("the dropped stream was never shut down");
    }

    /// A stream its owner shut down is not shut down a second time.
    #[tokio::test]
    async fn a_stream_shut_down_by_its_owner_is_left_alone() {
        let shut = Arc::new(AtomicBool::new(false));
        let mut wrapped = OrderlyClose::new(Recorded(shut.clone()));
        wrapped.shutdown().await.unwrap();
        shut.store(false, Ordering::SeqCst);
        drop(wrapped);
        tokio::task::yield_now().await;
        assert!(!shut.load(Ordering::SeqCst));
    }
}
