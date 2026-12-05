// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Whether what hyper was handed for a client connection has reached its
//! socket.
//!
//! A response body cut short upstream has to reach the client up to the cut,
//! and then the cut. hyper's HTTP/1.1 connection queues each frame it is
//! handed and writes the queue when it flushes; handed a body's failure, it
//! closes the connection with whatever it still queues unwritten. Under a
//! client slower than the origin the queue is long when the failure arrives
//! (hundreds of kilobytes, as much as hyper buffers), and the client resumes
//! from short of what the origin sent. So the body says when it hands hyper a
//! frame, the connection's stream says when a flush has written everything,
//! and a failure waits until nothing handed is still unwritten.
//!
//! hyper's buffered stream calls `poll_flush` on the stream beneath it only
//! once its own queue is empty, so a completed flush there is the moment
//! everything handed has gone to the socket.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// One client connection's drain state, shared by its stream and the
/// response bodies written on it.
#[derive(Clone, Default)]
pub(crate) struct Drain(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    /// A frame was handed to hyper since the last completed flush.
    owed: bool,
    /// The body waiting for that flush.
    waiting: Option<Waker>,
}

impl Drain {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A frame is being handed to hyper for this connection.
    pub(super) fn handed(&self) {
        self.state().owed = true;
    }

    /// Ready once nothing handed is still unwritten; otherwise the caller is
    /// woken when a flush completes.
    pub(super) fn poll_drained(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = self.state();
        if state.owed {
            state.waiting = Some(cx.waker().clone());
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }

    /// The stream has written everything it was given, or can write nothing
    /// more: either way nothing is owed that waiting would deliver.
    fn flushed(&self) {
        let waiting = {
            let mut state = self.state();
            state.owed = false;
            state.waiting.take()
        };
        if let Some(w) = waiting {
            w.wake();
        }
    }
}

/// Give `req` its connection's drain, where hyper writes the response itself:
/// an HTTP/1.x one, written by the same task that flushes. hyper's HTTP/2
/// server writes a body from a task of its own, so a flush there can fall
/// between a frame being marked and being queued, and the drain would say
/// nothing is owed when something is.
pub(super) fn offer<B>(req: &mut hyper::Request<B>, drain: &Drain) {
    if req.version() < hyper::Version::HTTP_2 {
        req.extensions_mut().insert(drain.clone());
    }
}

/// A client connection's stream, telling its [`Drain`] when a flush completes.
pub(super) struct DrainTap<S> {
    inner: S,
    drain: Drain,
}

impl<S> DrainTap<S> {
    pub(super) fn new(inner: S, drain: Drain) -> Self {
        Self { inner, drain }
    }
}

impl<S> Drop for DrainTap<S> {
    fn drop(&mut self) {
        // The connection is gone, and with it anything a body waited to see written.
        self.drain.flushed();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for DrainTap<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DrainTap<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let written = Pin::new(&mut this.inner).poll_write(cx, buf);
        if matches!(written, Poll::Ready(Err(_))) {
            this.drain.flushed();
        }
        written
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let written = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if matches!(written, Poll::Ready(Err(_))) {
            this.drain.flushed();
        }
        written
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let flushed = Pin::new(&mut this.inner).poll_flush(cx);
        if flushed.is_ready() {
            this.drain.flushed();
        }
        flushed
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let shut = Pin::new(&mut this.inner).poll_shutdown(cx);
        if shut.is_ready() {
            this.drain.flushed();
        }
        shut
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// Nothing handed: a failure need not wait.
    #[test]
    fn nothing_handed_is_drained() {
        let drain = Drain::default();
        let waker = futures_util::task::noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(drain.poll_drained(&mut cx).is_ready());
    }

    /// A frame handed waits for the stream's flush, which wakes the waiter.
    #[tokio::test]
    async fn a_frame_handed_waits_for_the_flush() {
        let drain = Drain::default();
        let (near, _far) = tokio::io::duplex(64);
        let mut tap = DrainTap::new(near, drain.clone());
        drain.handed();
        let woken = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let waker = futures_util::task::waker(Arc::new(Flag(woken.clone())));
        let mut cx = Context::from_waker(&waker);
        assert!(drain.poll_drained(&mut cx).is_pending());
        tap.write_all(b"abc").await.unwrap();
        tap.flush().await.unwrap();
        assert!(woken.load(std::sync::atomic::Ordering::SeqCst));
        assert!(drain.poll_drained(&mut cx).is_ready());
    }

    struct Flag(Arc<std::sync::atomic::AtomicBool>);
    impl futures_util::task::ArcWake for Flag {
        fn wake_by_ref(this: &Arc<Self>) {
            this.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
}
