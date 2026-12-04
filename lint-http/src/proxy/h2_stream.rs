// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! A body sent on an HTTP/2 stream and a body read off one, as hyper sends
//! and reads them, for the proxy's own HTTP/2 end ([`super::upstream_h2`]).
//!
//! `h2` keeps the peer's flow-control windows itself: a chunk handed to it
//! whole is sent as the windows allow, and held until they do.
// cite(RFC 9113 § 6.9.1): "The sender MUST NOT send a flow-controlled frame with a length that exceeds the space available in either of the flow-control windows advertised by the receiver."

use std::future::poll_fn;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Body, Frame};
use tracing::debug;

use super::BoxError;

/// Send `body` on `stream` as hyper sends one: before each frame is read, at
/// least one octet of capacity is waited for, and the frame is then handed to
/// `h2` whole, which sends it as the peer's flow control allows; trailers end
/// the stream when there are any. Asking for a chunk's whole length and
/// sending each grant as it came, as this once did, sent about a megabyte a
/// second where hyper sends the same body in milliseconds. A body that
/// fails resets the stream, so the peer is not left waiting for the rest; a
/// peer that resets the stream stops the sending, and `body` is dropped then
/// rather than at its next chunk.
pub(super) async fn send_body<B>(mut body: B, mut stream: h2::SendStream<Bytes>)
where
    B: Body<Data = Bytes, Error = BoxError> + Unpin,
{
    let result: Result<(), BoxError> = async {
        loop {
            stream.reserve_capacity(1);
            while stream.capacity() == 0 {
                match poll_fn(|cx| stream.poll_capacity(cx)).await {
                    Some(granted) => {
                        granted?;
                    }
                    None => return Err("the peer closed the stream".into()),
                }
            }
            let frame = poll_fn(|cx| {
                if let Poll::Ready(reset) = stream.poll_reset(cx) {
                    let reset: BoxError = match reset {
                        Ok(reason) => format!("the peer reset the stream ({reason:?})").into(),
                        Err(error) => error.into(),
                    };
                    return Poll::Ready(Some(Err(reset)));
                }
                Pin::new(&mut body).poll_frame(cx)
            })
            .await;
            let Some(frame) = frame else {
                stream.send_data(Bytes::new(), true)?;
                return Ok(());
            };
            match frame?.into_data() {
                Ok(data) => {
                    let end = body.is_end_stream();
                    stream.send_data(data, end)?;
                    if end {
                        return Ok(());
                    }
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        stream.reserve_capacity(0);
                        stream.send_trailers(trailers)?;
                        return Ok(());
                    }
                }
            }
        }
    }
    .await;
    if let Err(error) = result {
        debug!(error = %error, "a body sent over HTTP/2 ended early; resetting the stream");
        stream.send_reset(h2::Reason::CANCEL);
    }
}

/// A message's content as it arrives on a stream, each chunk's flow-control
/// capacity released once read, then its trailers.
pub(super) struct ReceivedBody {
    recv: h2::RecvStream,
    data_done: bool,
}

impl ReceivedBody {
    pub(super) fn new(recv: h2::RecvStream) -> Self {
        Self {
            recv,
            data_done: false,
        }
    }
}

impl Body for ReceivedBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if !self.data_done {
            match self.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(data))) => {
                    let _ = self.recv.flow_control().release_capacity(data.len());
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Some(Err(error.into()))),
                Poll::Ready(None) => self.data_done = true,
                Poll::Pending => return Poll::Pending,
            }
        }
        match self.recv.poll_trailers(cx) {
            Poll::Ready(Ok(Some(trailers))) => Poll::Ready(Some(Ok(Frame::trailers(trailers)))),
            Poll::Ready(Ok(None)) => Poll::Ready(None),
            Poll::Ready(Err(error)) => Poll::Ready(Some(Err(error.into()))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.recv.is_end_stream()
    }
}
