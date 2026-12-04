// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Interim (1xx) responses an upstream leg received, carried to the client's
//! transport while the final response is still on its way.
//!
//! **A proxy forwards them.** RFC 9110 § 15.2 asks it of every proxy, save for
//! a 1xx the proxy itself asked for, and this one asks for none: it adds no
//! `Expect`. Each upstream leg used to step over an interim response and hand
//! back only the final one, so a client behind the proxy lost a `103 Early
//! Hints` a direct connection delivers.
//!
//! **Which legs can carry one, and why not all.** hyper's HTTP/1 client calls
//! back with each 1xx it reads (`hyper::ext::on_informational`), and the
//! HTTP/3 upstream reads them itself. hyper's HTTP/2 client surfaces none, so
//! an `https` request starts on [`super::upstream_h2`], which reads them from
//! the `h2` crate beneath when the origin speaks HTTP/2.
//! Towards the client, `h3`'s server sends a HEADERS frame with any status, so
//! an HTTP/3 client is handed them. hyper's HTTP/2 server exposes no way to
//! send one, so a client that negotiates `h2` inside an intercepted tunnel is
//! served by [`super::http2`] instead, on the `h2` crate, which sends each
//! one ([`InterimFrames`]). An HTTP/2 client hyper still serves -- one
//! speaking cleartext HTTP/2 -- is sent none.
//!
//! **An HTTP/1.1 client is written to beneath hyper.** Its server refuses a 1xx
//! as a response, so the octets go through the connection's own wrapper
//! ([`super::written_head::HeadTap`]), which an [`InterimWriter`] feeds. While
//! the service is pending, hyper's dispatcher keeps polling the connection for
//! reads (to see the client go away), so the wrapper writes what is queued
//! from there, once everything hyper wrote has been flushed; and it drains the
//! queue before any octet hyper writes, so an interim response always precedes
//! the final head. An HTTP/1.0 client is sent none: it defined no 1xx.
//!
//! Nothing here reaches the record: whether a capture should carry an interim
//! response is a question about the record format, not about what reaches the
//! client.
// cite(RFC 9110 § 15.2): "A proxy MUST forward 1xx responses unless the proxy itself requested the generation of the 1xx response."
// cite(RFC 9110 § 15.2): "Since HTTP/1.0 did not define any 1xx status codes, a server MUST NOT send a 1xx response to an HTTP/1.0 client."

use hyper::{HeaderMap, StatusCode};
use std::sync::{Arc, Mutex};
use std::task::Waker;
use tokio::sync::mpsc;

/// The interim responses an HTTP/1.1 connection owes its client, as octets,
/// shared between the service that learns of them and the connection wrapper
/// that writes them. One per connection; cloned into each request.
#[derive(Clone, Default)]
pub(super) struct InterimWriter(Arc<Mutex<Outbound>>);

#[derive(Default)]
struct Outbound {
    queued: Vec<u8>,
    reader: Option<Waker>,
}

impl InterimWriter {
    /// Queue one interim response for the client and wake the connection, so
    /// it is written while the final response is still being awaited.
    pub(super) fn push(&self, status: StatusCode, fields: &HeaderMap) {
        let mut octets = format!(
            "HTTP/1.1 {} {}\r\n",
            status.as_u16(),
            status.canonical_reason().unwrap_or("")
        )
        .into_bytes();
        for (name, value) in fields {
            octets.extend_from_slice(name.as_str().as_bytes());
            octets.extend_from_slice(b": ");
            octets.extend_from_slice(value.as_bytes());
            octets.extend_from_slice(b"\r\n");
        }
        octets.extend_from_slice(b"\r\n");
        let reader = match self.0.lock() {
            Ok(mut out) => {
                out.queued.extend_from_slice(&octets);
                out.reader.take()
            }
            Err(_) => None,
        };
        if let Some(waker) = reader {
            waker.wake();
        }
    }

    /// What is queued, taken, with the waker to call when more arrives.
    pub(super) fn take(&self, reader: &Waker) -> Vec<u8> {
        match self.0.lock() {
            Ok(mut out) => {
                out.reader = Some(reader.clone());
                std::mem::take(&mut out.queued)
            }
            Err(_) => Vec::new(),
        }
    }
}

/// The interim responses one HTTP/2 stream owes its client, handed to the
/// task holding the stream's response half ([`super::http2`]), which sends
/// each as a HEADERS frame of its own.
#[derive(Clone)]
pub(super) struct InterimFrames(mpsc::Sender<(StatusCode, HeaderMap)>);

impl InterimFrames {
    pub(super) fn channel() -> (Self, InterimReceiver) {
        let (tx, rx) = mpsc::channel(BACKLOG);
        (Self(tx), rx)
    }
}

/// Where the interim responses a client is owed go, by the version it speaks.
pub(super) enum ToClient {
    /// An HTTP/1.1 connection's octets, beneath hyper.
    Written(InterimWriter),
    /// An HTTP/2 stream's frames.
    Framed(InterimFrames),
}

impl ToClient {
    /// The way to `req`'s client, if it has one: an HTTP/1.1 request carries
    /// its connection's [`InterimWriter`], an HTTP/2 request served by
    /// [`super::http2`] its stream's [`InterimFrames`]. Anything else has
    /// none: HTTP/1.0 defined no 1xx, and hyper's HTTP/2 server sends none.
    pub(super) fn of<B>(req: &hyper::Request<B>) -> Option<Self> {
        match req.version() {
            hyper::Version::HTTP_11 => req
                .extensions()
                .get::<InterimWriter>()
                .cloned()
                .map(Self::Written),
            hyper::Version::HTTP_2 => req
                .extensions()
                .get::<InterimFrames>()
                .cloned()
                .map(Self::Framed),
            _ => None,
        }
    }

    /// Whether a `100` answering the client's own `Expect: 100-continue` is
    /// already sent by the server beneath: hyper's HTTP/1 server sends one
    /// when the body is first read, so the origin's would be a second.
    pub(super) fn continues_itself(&self) -> bool {
        matches!(self, Self::Written(_))
    }

    pub(super) fn push(&self, status: StatusCode, fields: &HeaderMap) {
        match self {
            Self::Written(writer) => writer.push(status, fields),
            Self::Framed(frames) => {
                let _ = frames.0.try_send((status, fields.clone()));
            }
        }
    }
}

/// How many interim responses may wait for the client's transport at once.
/// The transport drains them as they come, so this bounds a backlog, not a
/// count: past it a further 1xx is dropped rather than queued without limit.
const BACKLOG: usize = 16;

/// The receiving half a transport drains: each interim response's status and
/// its header section, already stripped of hop-by-hop fields.
pub(super) type InterimReceiver = mpsc::Receiver<(StatusCode, HeaderMap)>;

/// The sending half, attached to one upstream request.
#[derive(Clone)]
pub(super) struct InterimSink(mpsc::Sender<(StatusCode, HeaderMap)>);

impl InterimSink {
    pub(super) fn channel() -> (Self, InterimReceiver) {
        let (tx, rx) = mpsc::channel(BACKLOG);
        (Self(tx), rx)
    }

    /// Offer one response an upstream leg read. Only an interim response is
    /// carried: a `101` ends the exchange as an upgrade rather than preceding
    /// a final response, and anything else is the final response itself.
    pub(super) fn offer(&self, status: StatusCode, headers: &HeaderMap) {
        if !status.is_informational() || status == StatusCode::SWITCHING_PROTOCOLS {
            return;
        }
        let fields = super::exchange::filter_response_headers(headers, status.as_u16());
        let _ = self.0.try_send((status, fields));
    }

    /// Attach to an upstream request: hyper's HTTP/1 client calls back with
    /// each 1xx it reads, and the HTTP/2 and HTTP/3 upstreams find the sink in
    /// the request's extensions.
    pub(super) fn attach<B>(&self, req: &mut hyper::Request<B>) {
        let sink = self.clone();
        hyper::ext::on_informational(req, move |res| sink.offer(res.status(), res.headers()));
        req.extensions_mut().insert(self.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pushed interim response is an HTTP/1.1 status line, its fields and
    /// the empty line, and pushing wakes the connection.
    #[test]
    fn a_pushed_interim_response_is_its_octets_and_a_wake() {
        let writer = InterimWriter::default();
        let woken = Arc::new(std::sync::atomic::AtomicBool::new(false));
        struct Flag(Arc<std::sync::atomic::AtomicBool>);
        impl std::task::Wake for Flag {
            fn wake(self: Arc<Self>) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let waker = Waker::from(Arc::new(Flag(woken.clone())));
        assert!(writer.take(&waker).is_empty());
        let mut fields = HeaderMap::new();
        fields.insert("link", "</s.css>; rel=preload".parse().expect("value"));
        writer.push(StatusCode::EARLY_HINTS, &fields);
        assert!(woken.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(
            writer.take(&waker),
            b"HTTP/1.1 103 Early Hints\r\nlink: </s.css>; rel=preload\r\n\r\n"
        );
    }

    /// A `103` and a `100` are carried, stripped of hop-by-hop fields; a `101`
    /// and a final status are not.
    #[test]
    fn only_an_interim_response_is_carried() {
        let (sink, mut rx) = InterimSink::channel();
        let mut headers = HeaderMap::new();
        headers.insert("link", "</s.css>; rel=preload".parse().expect("value"));
        headers.insert("connection", "close".parse().expect("value"));
        sink.offer(StatusCode::EARLY_HINTS, &headers);
        sink.offer(StatusCode::CONTINUE, &HeaderMap::new());
        sink.offer(StatusCode::SWITCHING_PROTOCOLS, &HeaderMap::new());
        sink.offer(StatusCode::OK, &headers);
        let (status, fields) = rx.try_recv().expect("the 103");
        assert_eq!(status, StatusCode::EARLY_HINTS);
        assert!(fields.contains_key("link"));
        assert!(!fields.contains_key("connection"));
        assert_eq!(rx.try_recv().expect("the 100").0, StatusCode::CONTINUE);
        assert!(rx.try_recv().is_err(), "neither a 101 nor a 200 is interim");
    }

    /// An origin sending interim responses faster than the client's transport
    /// drains them is bounded: the backlog fills and the rest are dropped.
    #[test]
    fn the_backlog_is_bounded() {
        let (sink, mut rx) = InterimSink::channel();
        for _ in 0..BACKLOG * 2 {
            sink.offer(StatusCode::EARLY_HINTS, &HeaderMap::new());
        }
        let mut queued = 0;
        while rx.try_recv().is_ok() {
            queued += 1;
        }
        assert_eq!(queued, BACKLOG);
    }
}
