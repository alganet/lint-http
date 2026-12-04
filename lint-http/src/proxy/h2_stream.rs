// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! What both of the proxy's own HTTP/2 ends do with a stream, the one facing
//! an origin ([`super::upstream_h2`]) and the one facing a client
//! ([`super::http2`]): a header section made fit to send, a body sent on a
//! stream, and a body read off one, each as hyper does it in the same place.
//!
//! `h2` keeps the peer's flow-control windows itself: a chunk handed to it
//! whole is sent as the windows allow, and held until they do.
// cite(RFC 9113 § 6.9.1): "The sender MUST NOT send a flow-controlled frame with a length that exceeds the space available in either of the flow-control windows advertised by the receiver."
// cite(RFC 9113 § 8.2.2): "An endpoint MUST NOT generate an HTTP/2 message containing connection-specific header fields."
// cite(RFC 9113 § 8.2.2): "The only exception to this is the TE header field, which MAY be present in an HTTP/2 request; when it is, it MUST NOT contain any value other than "trailers"."

use std::future::poll_fn;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use hyper::header::{CONNECTION, TE};
use hyper::HeaderMap;
use tracing::debug;

use super::BoxError;

/// The fields RFC 9113 § 8.2.2 names connection-specific, as hyper removes
/// them. `Connection` takes the fields each of its lines names with it.
const CONNECTION_SPECIFIC: [&str; 4] = [
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

/// Which message a header section heads: `TE: trailers` may stay on a
/// request, and `TE` on a response not at all.
#[derive(Clone, Copy)]
pub(super) enum Message {
    Request,
    Response,
}

/// Remove the connection-specific fields from a section about to be sent.
pub(super) fn strip_connection_specific(headers: &mut HeaderMap, message: Message) {
    for name in CONNECTION_SPECIFIC {
        headers.remove(name);
    }
    let te_kept = matches!(message, Message::Request)
        && headers.get_all(TE).iter().all(|te| te == "trailers");
    if !te_kept {
        headers.remove(TE);
    }
    // Every `Connection` line names fields, not the first alone: `remove`
    // hands back only the first value of the lines it removes.
    let named: Vec<String> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(','))
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .collect();
    headers.remove(CONNECTION);
    for name in named {
        headers.remove(name.as_str());
    }
}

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
    /// What `content-length` declared, less what has arrived: the exact
    /// size hint hyper gives the same body.
    remaining: Option<u64>,
}

impl ReceivedBody {
    pub(super) fn new(recv: h2::RecvStream, headers: &HeaderMap) -> Self {
        let declared = headers
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok());
        let remaining = if recv.is_end_stream() {
            Some(0)
        } else {
            declared
        };
        Self {
            recv,
            data_done: false,
            remaining,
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
                    if let Some(remaining) = self.remaining.as_mut() {
                        *remaining = remaining.saturating_sub(data.len() as u64);
                    }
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

    fn size_hint(&self) -> SizeHint {
        match self.remaining {
            Some(n) => SizeHint::with_exact(n),
            None => SizeHint::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request keeps `TE: trailers` and loses any other `TE`; a response
    /// loses `TE` whatever it says; both lose the fields every `Connection`
    /// line names.
    #[test]
    fn connection_specific_fields_are_removed_as_the_message_allows() {
        let section = |te: &str| {
            let mut h = HeaderMap::new();
            h.insert(TE, te.parse().unwrap());
            h.insert(CONNECTION, "x-hop, keep-alive".parse().unwrap());
            h.append(CONNECTION, "x-second".parse().unwrap());
            h.insert("x-hop", "1".parse().unwrap());
            h.insert("x-second", "1".parse().unwrap());
            h.insert("keep-alive", "timeout=5".parse().unwrap());
            h.insert("upgrade", "websocket".parse().unwrap());
            h.insert("x-end", "2".parse().unwrap());
            h
        };
        let mut req = section("trailers");
        strip_connection_specific(&mut req, Message::Request);
        assert_eq!(req.get(TE).map(|v| v.as_bytes()), Some(&b"trailers"[..]));
        let mut gzip = section("gzip");
        strip_connection_specific(&mut gzip, Message::Request);
        assert!(gzip.get(TE).is_none());
        let mut resp = section("trailers");
        strip_connection_specific(&mut resp, Message::Response);
        assert!(resp.get(TE).is_none());
        for h in [&req, &gzip, &resp] {
            assert!(h.get(CONNECTION).is_none());
            assert!(h.get("x-hop").is_none());
            assert!(
                h.get("x-second").is_none(),
                "named by a second Connection line"
            );
            assert!(h.get("keep-alive").is_none());
            assert!(h.get("upgrade").is_none());
            assert_eq!(h.get("x-end").map(|v| v.as_bytes()), Some(&b"2"[..]));
        }
    }
}
