// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Octets an origin sent past the end of a response that ends at its header
//! section, on an HTTP/1.x upstream connection.
//!
//! A response to `HEAD`, a `204`, a `304` and an interim response end where
//! their header section does, whatever fields they carry (RFC 9112 § 6.3).
//! hyper's client reads exactly that, and when the origin wrote content after
//! it, hyper discards the connection rather than read the next response out of
//! those octets. That keeps the proxy safe, and it kept the record silent: the
//! response was recorded with no content, so `method_head_content_forbidden`
//! and `status_content_forbidden`, whose whole subject those octets are, never
//! met them on a live exchange.
//!
//! [`TapConnector`] wraps every upstream connection in a [`Tapped`] stream that
//! sees what hyper writes and reads. The write side is the request-head reader
//! the accept path uses, which yields each request's method; the read side
//! frames the responses by those methods, and counts the octets that arrive
//! after a response ending at its header section while no further request has
//! been written. The count reaches the exchange through the connection's
//! extras, which hyper's pooled client copies into each response. Anything the
//! readers do not frame as hyper does (an HTTP/2 preface, an upgrade, a body
//! read to close) stops the tap for good, and the record is then what it was
//! before the tap existed.
//!
//! The count is what arrived with, or before, the response's header section
//! was handed over: octets an origin sends after a pause are discarded by
//! hyper unseen by the exchange, whose record is written by then.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use hyper::rt::{Read, ReadBuf, ReadBufCursor, Write};
use hyper_util::client::legacy::connect::{Connected, Connection};

use super::written_head::{Framer, WrittenHeads};

/// The longest response head the tap holds while it waits for the rest.
const MAX_HEAD_OCTETS: usize = super::upstream::MAX_FIELD_SECTION_OCTETS as usize;

/// The longest chunk-size or trailer line the tap holds.
const MAX_LINE_OCTETS: usize = 64 * 1024;

/// What the exchange asks of the connection its response came over.
#[derive(Debug, Clone, Default)]
pub(super) struct PastEnd(Arc<Mutex<Count>>);

#[derive(Debug, Default)]
struct Count {
    /// Responses whose header section has been read, interim ones included.
    heads: u64,
    /// The octets past the end of the response numbered here, if any.
    past: Option<(u64, u64)>,
}

impl PastEnd {
    /// The octets the origin sent past the end of the latest response read on
    /// this connection, where that response ends at its header section.
    pub(super) fn latest(&self) -> u64 {
        self.0
            .lock()
            .ok()
            .and_then(|c| {
                c.past
                    .filter(|(n, _)| *n == c.heads)
                    .map(|(_, octets)| octets)
            })
            .unwrap_or(0)
    }

    fn head_read(&self) {
        if let Ok(mut c) = self.0.lock() {
            c.heads += 1;
        }
    }

    fn add_past(&self, octets: usize) {
        if let Ok(mut c) = self.0.lock() {
            let n = c.heads;
            let before = c.past.filter(|(m, _)| *m == n).map_or(0, |(_, o)| o);
            c.past = Some((n, before + octets as u64));
        }
    }
}

/// Where the response reader is in the connection's octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Collecting a response head.
    Head,
    /// After a response that ends at its header section, before anything else.
    Ended,
    /// Counting what the origin wrote past that end: nothing after it is a
    /// response, and hyper discards the connection.
    Past,
    /// Stepping over this many octets of a `Content-Length` body.
    Fixed(u64),
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailers,
    /// Stopped: nothing after this point is read.
    Off,
}

/// Frames the responses read on one connection by the methods written on it.
#[derive(Debug)]
struct ResponseFramer {
    state: State,
    pending: Vec<u8>,
    methods: WrittenHeads,
    past: PastEnd,
}

impl ResponseFramer {
    fn feed(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            input = match self.state {
                State::Off => return,
                State::Ended if self.methods.is_empty() => {
                    // No request is waiting on this connection, so nothing the
                    // origin writes now is a response: it is content written
                    // past the end of the one before, and the connection is
                    // done for hyper and for this reader alike.
                    self.state = State::Past;
                    input
                }
                State::Past => {
                    self.past.add_past(input.len());
                    return;
                }
                State::Ended => {
                    self.state = State::Head;
                    input
                }
                State::Head => match self.head(input) {
                    Some(rest) => rest,
                    None => return,
                },
                State::Fixed(n) | State::ChunkData(n) => {
                    let step = n.min(input.len() as u64);
                    let left = n - step;
                    self.state = match (self.state, left) {
                        (State::Fixed(_), 0) => State::Head,
                        (State::Fixed(_), _) => State::Fixed(left),
                        (_, 0) => State::ChunkEnd,
                        _ => State::ChunkData(left),
                    };
                    &input[step as usize..]
                }
                State::ChunkSize | State::ChunkEnd | State::Trailers => match self.line(input) {
                    Some(rest) => rest,
                    None => return,
                },
            };
        }
    }

    fn head<'a>(&mut self, input: &'a [u8]) -> Option<&'a [u8]> {
        let had = self.pending.len();
        self.pending.extend_from_slice(input);
        let mut fields = vec![httparse::EMPTY_HEADER; super::upstream::MAX_FIELD_LINES];
        let mut resp = httparse::Response::new(&mut fields);
        match resp.parse(&self.pending) {
            Ok(httparse::Status::Complete(len)) => {
                let status = resp.code.unwrap_or(0);
                let field = |name: &str| {
                    resp.headers
                        .iter()
                        .filter(|f| f.name.eq_ignore_ascii_case(name))
                        .map(|f| f.value)
                        .collect::<Vec<_>>()
                };
                let next = body_after(
                    status,
                    &self.methods,
                    &field("transfer-encoding"),
                    &field("content-length"),
                );
                self.past.head_read();
                self.pending.clear();
                self.state = next;
                Some(&input[len - had..])
            }
            Ok(httparse::Status::Partial) if self.pending.len() <= MAX_HEAD_OCTETS => None,
            _ => {
                self.stop();
                None
            }
        }
    }

    fn line<'a>(&mut self, input: &'a [u8]) -> Option<&'a [u8]> {
        let Some(end) = input.iter().position(|&b| b == b'\n') else {
            self.pending.extend_from_slice(input);
            if self.pending.len() > MAX_LINE_OCTETS {
                self.stop();
            }
            return None;
        };
        self.pending.extend_from_slice(&input[..end]);
        let line = std::mem::take(&mut self.pending);
        let line = line.strip_suffix(b"\r").unwrap_or(&line);
        self.state = match self.state {
            State::ChunkSize => match chunk_size(line) {
                Some(0) => State::Trailers,
                Some(n) => State::ChunkData(n),
                None => State::Off,
            },
            State::ChunkEnd if line.is_empty() => State::ChunkSize,
            State::Trailers if line.is_empty() => State::Head,
            State::Trailers => State::Trailers,
            _ => State::Off,
        };
        Some(&input[end + 1..])
    }

    fn stop(&mut self) {
        self.state = State::Off;
        self.pending = Vec::new();
    }
}

/// What follows a response head with `status`, by RFC 9112 § 6.3 as hyper's
/// client applies it, consuming the method of the request it answers unless it
/// is interim.
fn body_after(status: u16, methods: &WrittenHeads, te: &[&[u8]], cl: &[&[u8]]) -> State {
    match status {
        101 => return State::Off,
        100..=199 => return State::Ended,
        _ => {}
    }
    let Some(method) = methods.next_method() else {
        return State::Off;
    };
    if method == "CONNECT" && (200..300).contains(&status) {
        return State::Off;
    }
    if method == "HEAD" || status == 204 || status == 304 {
        return State::Ended;
    }
    if let Some(last) = te.last() {
        let chunked = last
            .rsplit(|&b| b == b',')
            .next()
            .is_some_and(|c| c.trim_ascii().eq_ignore_ascii_case(b"chunked"));
        // A coding other than chunked last is read to the close.
        return if chunked {
            State::ChunkSize
        } else {
            State::Off
        };
    }
    let mut lengths = cl.iter().flat_map(|v| v.split(|&b| b == b',')).map(|n| {
        std::str::from_utf8(n.trim_ascii())
            .ok()?
            .parse::<u64>()
            .ok()
    });
    match lengths.next() {
        // Read to the close: nothing after it on this connection.
        None => State::Off,
        Some(Some(n)) if lengths.all(|m| m == Some(n)) => {
            if n == 0 {
                State::Head
            } else {
                State::Fixed(n)
            }
        }
        _ => State::Off,
    }
}

fn chunk_size(line: &[u8]) -> Option<u64> {
    let size = line.split(|&b| b == b';').next()?.trim_ascii();
    u64::from_str_radix(std::str::from_utf8(size).ok()?, 16).ok()
}

/// An upstream connection whose octets are also read by the tap.
pub(super) struct Tapped<T> {
    inner: T,
    written: Framer,
    read: ResponseFramer,
    scratch: Vec<u8>,
}

impl<T> Tapped<T> {
    fn new(inner: T) -> Self {
        let methods = WrittenHeads::default();
        Self {
            inner,
            written: Framer::new(methods.clone()),
            read: ResponseFramer {
                state: State::Head,
                pending: Vec::new(),
                methods,
                past: PastEnd::default(),
            },
            scratch: Vec::new(),
        }
    }

    fn tapping(&self) -> bool {
        self.read.state != State::Off && (self.written.reading() || self.read.state == State::Past)
    }
}

impl<T: Read + Unpin> Read for Tapped<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.tapping() {
            this.read.stop();
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        // hyper's cursor exposes no view of what the inner stream filled, so
        // the read lands in a buffer of the same capacity and is copied on.
        this.scratch.resize(buf.remaining(), 0);
        let mut staged = ReadBuf::new(&mut this.scratch);
        match Pin::new(&mut this.inner).poll_read(cx, staged.unfilled()) {
            Poll::Ready(Ok(())) => {
                let got = staged.filled();
                this.read.feed(got);
                buf.put_slice(got);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<T: Write + Unpin> Write for Tapped<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = polled {
            this.written.feed(&buf[..n]);
        }
        polled
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(mut n)) = polled {
            for slice in bufs {
                let take = n.min(slice.len());
                this.written.feed(&slice[..take]);
                n -= take;
                if n == 0 {
                    break;
                }
            }
        }
        polled
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<T: Connection> Connection for Tapped<T> {
    fn connected(&self) -> Connected {
        self.inner.connected().extra(self.read.past.clone())
    }
}

/// Wraps every connection the inner connector makes in a [`Tapped`] stream.
#[derive(Clone)]
pub(super) struct TapConnector<C>(pub(super) C);

impl<C> tower_service::Service<hyper::Uri> for TapConnector<C>
where
    C: tower_service::Service<hyper::Uri>,
    C::Future: Send + 'static,
{
    type Response = Tapped<C::Response>;
    type Error = C::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, uri: hyper::Uri) -> Self::Future {
        let connecting = self.0.call(uri);
        Box::pin(async move { connecting.await.map(Tapped::new) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// Write `requests`, then read `responses` in pieces of `step` octets, and
    /// return the octets counted past the end of the last response.
    fn past_end(requests: &[u8], responses: &[u8], step: usize) -> u64 {
        let mut tap = Tapped::new(());
        tap.written.feed(requests);
        for piece in responses.chunks(step) {
            tap.read.feed(piece);
        }
        tap.read.past.latest()
    }

    /// Content after a response that ends at its header section is counted;
    /// a body its framing covers, and the next response, are not.
    #[rstest]
    fn content_past_a_bodiless_response_is_counted(#[values(1, 3, 4096)] step: usize) {
        let head = b"HEAD / HTTP/1.1\r\nHost: o\r\n\r\n";
        assert_eq!(
            past_end(
                head,
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
                step
            ),
            5
        );
        assert_eq!(
            past_end(head, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", step),
            0
        );
        let get = b"GET / HTTP/1.1\r\nHost: o\r\n\r\n";
        assert_eq!(
            past_end(get, b"HTTP/1.1 204 No Content\r\n\r\nxyz", step),
            3
        );
        assert_eq!(
            past_end(
                get,
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
                step
            ),
            0
        );
        assert_eq!(
            past_end(
                get,
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                step
            ),
            0
        );
    }

    /// A HEAD and then a GET on one connection: the GET's response is the next
    /// response, not content past the HEAD's end.
    #[test]
    fn the_next_response_is_not_past_the_end() {
        let requests = b"HEAD / HTTP/1.1\r\nHost: o\r\n\r\nGET / HTTP/1.1\r\nHost: o\r\n\r\n";
        let responses = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        assert_eq!(past_end(requests, responses, 4096), 0);
    }

    /// An interim response is followed by the final one to the same request.
    #[test]
    fn an_interim_response_keeps_its_request() {
        let head = b"HEAD / HTTP/1.1\r\nHost: o\r\n\r\n";
        let responses = b"HTTP/1.1 103 Early Hints\r\nLink: </s>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody";
        assert_eq!(past_end(head, responses, 4096), 4);
    }

    /// What the tap does not frame stops it: an HTTP/2 preface on the write
    /// side, and a body read to the close.
    #[test]
    fn what_the_tap_does_not_frame_stops_it() {
        let mut tap = Tapped::new(());
        tap.written.feed(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        assert!(!tap.tapping());
        let get = b"GET / HTTP/1.1\r\nHost: o\r\n\r\n";
        assert_eq!(
            past_end(get, b"HTTP/1.1 200 OK\r\n\r\nread to the close", 4096),
            0
        );
    }
}
