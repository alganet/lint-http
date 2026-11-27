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
//! HTTP/3 upstream reads them itself; hyper's HTTP/2 client surfaces none.
//! Towards the client, `h3`'s server sends a HEADERS frame with any status, so
//! an HTTP/3 client is handed them; hyper's HTTP/1 server refuses a 1xx as a
//! response and its HTTP/2 server exposes no way to send one, so those two
//! transports attach no sink and behave as before.
//!
//! Nothing here reaches the record: whether a capture should carry an interim
//! response is a question about the record format, not about what reaches the
//! client.
// cite(RFC 9110 § 15.2): "A proxy MUST forward 1xx responses unless the proxy itself requested the generation of the 1xx response."

use hyper::{HeaderMap, StatusCode};
use tokio::sync::mpsc;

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
    /// each 1xx it reads, and the HTTP/3 upstream finds the sink in the
    /// request's extensions.
    pub(super) fn attach<B>(&self, req: &mut hyper::Request<B>) {
        let sink = self.clone();
        hyper::ext::on_informational(req, move |res| sink.offer(res.status(), res.headers()));
        req.extensions_mut().insert(self.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
