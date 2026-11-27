// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! The field lines a client wrote in each HTTP/1.x request head, read from the
//! connection's bytes beside hyper's own parser.
//!
//! hyper's server parser hands over a `Request` its framing has already
//! decided, and two of its decisions remove a field line before any service
//! sees the request: a `Content-Length` beside a `Transfer-Encoding`, which
//! RFC 9112 § 6.3 has a recipient ignore, and the second of two `Content-Length`
//! lines that agree. Forwarding without them is right. A record without them
//! is not: a client that sent both framings broke § 6.2's MUST NOT, the pair
//! request smuggling is built from, one that wrote the length twice broke RFC
//! 9110 § 5.3's singleton rule, and the record is the only place a rule can
//! read either from.
//!
//! [`HeadTap`] sees every octet hyper reads and hands it to a [`Framer`] that
//! only finds where each head starts and ends: it copies a head's field lines,
//! steps over the body that head frames, and stops for good at anything it does
//! not frame the way hyper does (an HTTP/2 preface, a tunnel, an upgrade, a
//! head it cannot parse or that is too large). A stopped tap leaves the record
//! as hyper's request has it, which is what it was before the tap existed.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The largest head the tap holds while it waits for the rest; past it the tap
/// stops. hyper refuses a head this large on its own.
const MAX_HEAD_OCTETS: usize = super::upstream::MAX_FIELD_SECTION_OCTETS as usize;

/// The longest chunk-size line or trailer line the tap holds before it stops.
const MAX_LINE_OCTETS: usize = 64 * 1024;

/// One request head as its client wrote it.
#[derive(Debug, Clone)]
pub(super) struct WrittenHead {
    method: String,
    target: String,
    fields: Vec<(HeaderName, HeaderValue)>,
}

impl WrittenHead {
    /// The field lines this head carried that `parsed` does not hold: what the
    /// server-side parser removed before the request was handed over.
    ///
    /// Line by line, not name by name. The parser removes a `Content-Length`
    /// beside `Transfer-Encoding`, and also keeps one of two `Content-Length`
    /// lines that agree, dropping the second; a name `parsed` still holds can
    /// have lost a line. Each written line is matched against one parsed line
    /// of its name and value, and what is left over is what was removed.
    pub(super) fn removed_from(&self, parsed: &HeaderMap) -> HeaderMap {
        let mut unmatched: Vec<(&HeaderName, &HeaderValue)> = parsed.iter().collect();
        let mut removed = HeaderMap::new();
        for (name, value) in &self.fields {
            match unmatched
                .iter()
                .position(|(n, v)| *n == name && *v == value)
            {
                Some(at) => {
                    unmatched.swap_remove(at);
                }
                None => {
                    removed.append(name.clone(), value.clone());
                }
            }
        }
        removed
    }
}

/// The field lines a request's head carried that hyper's parser removed: what
/// the record holds beside the request's own fields, and the forwarded request
/// never does.
#[derive(Debug, Clone)]
struct RemovedByParser(HeaderMap);

/// The field lines `req`'s client wrote and hyper's parser removed, or none.
pub(super) fn removed_by_parser<B>(req: &hyper::Request<B>) -> HeaderMap {
    req.extensions()
        .get::<RemovedByParser>()
        .map(|r| r.0.clone())
        .unwrap_or_default()
}

/// The heads read on one connection and not yet claimed by their request.
#[derive(Debug, Clone, Default)]
pub(super) struct WrittenHeads(Arc<Mutex<VecDeque<WrittenHead>>>);

impl WrittenHeads {
    /// The head written for the request hyper parsed as `method` and `uri`.
    ///
    /// Requests on an HTTP/1.x connection are handed over in the order their
    /// heads arrived, so it is the oldest one queued; one naming another method
    /// or target means the two readings have parted, and it is dropped rather
    /// than credited to the wrong request.
    pub(super) fn take_for(&self, method: &hyper::Method, uri: &hyper::Uri) -> Option<WrittenHead> {
        let head = self.0.lock().ok()?.pop_front()?;
        let same_target = head.target.parse::<hyper::Uri>().is_ok_and(|t| t == *uri);
        (head.method == method.as_str() && same_target).then_some(head)
    }

    /// `req`, carrying the field lines its head held and hyper's parser
    /// removed, when there are any. An HTTP/2 request has no head here.
    pub(super) fn credit<B>(&self, mut req: hyper::Request<B>) -> hyper::Request<B> {
        if req.version() > hyper::Version::HTTP_11 {
            return req;
        }
        if let Some(head) = self.take_for(req.method(), req.uri()) {
            let removed = head.removed_from(req.headers());
            if !removed.is_empty() {
                req.extensions_mut().insert(RemovedByParser(removed));
            }
        }
        req
    }

    /// The method of the oldest head queued, taken off the queue: the request
    /// the next response on an upstream connection answers.
    pub(super) fn next_method(&self) -> Option<String> {
        self.0.lock().ok()?.pop_front().map(|head| head.method)
    }

    /// Whether no written head is waiting for its response.
    pub(super) fn is_empty(&self) -> bool {
        self.0.lock().map_or(true, |heads| heads.is_empty())
    }

    fn push(&self, head: WrittenHead) {
        if let Ok(mut heads) = self.0.lock() {
            heads.push_back(head);
        }
    }
}

/// Where the framer is in the request stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Collecting a request head.
    Head,
    /// Stepping over this many octets of a `Content-Length` body.
    Fixed(u64),
    /// Reading a chunk-size line.
    ChunkSize,
    /// Stepping over this many octets of chunk data.
    ChunkData(u64),
    /// Reading the line break that ends a chunk's data.
    ChunkEnd,
    /// Reading trailer lines up to the empty one.
    Trailers,
    /// Stopped: nothing after this point is read.
    Off,
}

/// Finds each request head in a connection's octets and copies its fields.
#[derive(Debug)]
pub(super) struct Framer {
    state: State,
    pending: Vec<u8>,
    heads: WrittenHeads,
}

impl Framer {
    pub(super) fn new(heads: WrittenHeads) -> Self {
        Self {
            state: State::Head,
            pending: Vec::new(),
            heads,
        }
    }

    /// Whether the framer is still reading, rather than stopped for good.
    pub(super) fn reading(&self) -> bool {
        self.state != State::Off
    }

    /// Read the next octets the connection delivered.
    pub(super) fn feed(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            input = match self.state {
                State::Off => return,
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

    /// Collect `input` into the pending head; once it is whole, record it,
    /// take up the body it frames, and give back what follows it.
    fn head<'a>(&mut self, input: &'a [u8]) -> Option<&'a [u8]> {
        let had = self.pending.len();
        self.pending.extend_from_slice(input);
        let mut fields = vec![httparse::EMPTY_HEADER; super::upstream::MAX_FIELD_LINES];
        let mut req = httparse::Request::new(&mut fields);
        match req.parse(&self.pending) {
            Ok(httparse::Status::Complete(len)) => {
                let head = WrittenHead {
                    method: req.method.unwrap_or_default().to_string(),
                    target: req.path.unwrap_or_default().to_string(),
                    fields: req
                        .headers
                        .iter()
                        .filter_map(|f| {
                            Some((
                                HeaderName::from_bytes(f.name.as_bytes()).ok()?,
                                HeaderValue::from_bytes(f.value).ok()?,
                            ))
                        })
                        .collect(),
                };
                self.state = body_after(&head);
                self.heads.push(head);
                self.pending.clear();
                Some(&input[len - had..])
            }
            Ok(httparse::Status::Partial) if self.pending.len() <= MAX_HEAD_OCTETS => None,
            _ => {
                self.stop();
                None
            }
        }
    }

    /// Collect one line of the chunked framing; once it ends, act on it and
    /// give back what follows it.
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

/// What follows `head` on the connection, by RFC 9112 § 6.3 as hyper's server
/// applies it: a tunnel or an upgrade is no longer HTTP/1.1, a chunked body is
/// stepped over chunk by chunk, a `Content-Length` body by its length, and
/// anything else is the next head.
fn body_after(head: &WrittenHead) -> State {
    let values = |name: HeaderName| {
        head.fields
            .iter()
            .filter(move |(n, _)| *n == name)
            .map(|(_, v)| v.as_bytes())
    };
    if head.method == "CONNECT" || values(hyper::header::UPGRADE).next().is_some() {
        return State::Off;
    }
    if let Some(last) = values(hyper::header::TRANSFER_ENCODING).last() {
        let chunked = last
            .rsplit(|&b| b == b',')
            .next()
            .is_some_and(|c| c.trim_ascii().eq_ignore_ascii_case(b"chunked"));
        return if chunked {
            State::ChunkSize
        } else {
            State::Off
        };
    }
    let mut lengths = values(hyper::header::CONTENT_LENGTH)
        .flat_map(|v| v.split(|&b| b == b','))
        .map(|n| {
            std::str::from_utf8(n.trim_ascii())
                .ok()?
                .parse::<u64>()
                .ok()
        });
    let Some(first) = lengths.next() else {
        return State::Head;
    };
    match first {
        Some(n) if lengths.all(|m| m == Some(n)) => {
            if n == 0 {
                State::Head
            } else {
                State::Fixed(n)
            }
        }
        _ => State::Off,
    }
}

/// The size a chunk-size line states, its extensions set aside.
fn chunk_size(line: &[u8]) -> Option<u64> {
    let size = line.split(|&b| b == b';').next()?.trim_ascii();
    u64::from_str_radix(std::str::from_utf8(size).ok()?, 16).ok()
}

/// A connection whose reads are also handed to a [`Framer`].
pub(super) struct HeadTap<T> {
    inner: T,
    framer: Framer,
    /// Interim responses the service queued for the client
    /// ([`super::interim`]), and what of them is taken but not yet written.
    interim: super::interim::InterimWriter,
    outbox: Vec<u8>,
    /// Whether everything hyper wrote has been flushed, so octets written
    /// from the read side cannot land inside something of hyper's.
    flushed: bool,
}

impl<T> HeadTap<T> {
    pub(super) fn new(
        inner: T,
        heads: WrittenHeads,
        interim: super::interim::InterimWriter,
    ) -> Self {
        Self {
            inner,
            framer: Framer::new(heads),
            interim,
            outbox: Vec::new(),
            flushed: true,
        }
    }
}

impl<T: AsyncWrite + Unpin> HeadTap<T> {
    /// Write the interim responses queued so far. `Ready(Ok)` once nothing is
    /// left, `Pending` while the connection takes no more.
    fn write_interim(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let queued = self.interim.take(cx.waker());
        self.outbox.extend_from_slice(&queued);
        let wrote = !self.outbox.is_empty();
        while !self.outbox.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.outbox) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => {
                    self.outbox.drain(..n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if wrote {
            // A TLS stream holds records until flushed; an interim response
            // that waits there has not been sent early.
            return Pin::new(&mut self.inner).poll_flush(cx);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for HeadTap<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // hyper polls for reads while the service awaits the origin, which is
        // when an interim response is due; it is written only once hyper's
        // own octets are flushed.
        if this.flushed {
            if let Poll::Ready(Err(e)) = this.write_interim(cx) {
                return Poll::Ready(Err(e));
            }
        }
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = polled {
            this.framer.feed(&buf.filled()[before..]);
        }
        polled
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for HeadTap<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Every interim response goes out ahead of anything hyper writes.
        std::task::ready!(this.write_interim(cx))?;
        this.flushed = false;
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.write_interim(cx))?;
        std::task::ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
        this.flushed = true;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        std::task::ready!(this.write_interim(cx))?;
        this.flushed = false;
        Pin::new(&mut this.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// Feed `wire` to a framer in pieces of `step` octets and return the
    /// heads it queued, as (method, target, field names).
    fn heads(wire: &[u8], step: usize) -> Vec<(String, String, Vec<String>)> {
        let queued = WrittenHeads::default();
        let mut framer = Framer::new(queued.clone());
        for piece in wire.chunks(step) {
            framer.feed(piece);
        }
        let got = queued.0.lock().unwrap().drain(..).collect::<Vec<_>>();
        got.into_iter()
            .map(|h| {
                (
                    h.method,
                    h.target,
                    h.fields.iter().map(|(n, _)| n.to_string()).collect(),
                )
            })
            .collect()
    }

    /// Each head on a kept-alive connection is found past the body the one
    /// before it framed, whichever way the octets were split into reads.
    #[rstest]
    fn every_head_is_found_past_its_body(#[values(1, 2, 7, 4096)] step: usize) {
        let wire = b"POST /a HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nGET /\r\n\
POST /b HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n\
3;ext=1\r\nGET\r\n0\r\nX-T: 1\r\n\r\n\
\r\nGET /c HTTP/1.1\r\nHost: h\r\n\r\n";
        let got = heads(wire, step);
        let targets: Vec<_> = got.iter().map(|(m, t, _)| format!("{m} {t}")).collect();
        assert_eq!(targets, ["POST /a", "POST /b", "GET /c"]);
        assert_eq!(got[1].2, ["host", "transfer-encoding", "content-length"]);
    }

    /// What hyper does not read as HTTP/1.1 framing stops the tap: an HTTP/2
    /// preface, a tunnel, an upgrade, a coding other than chunked last, and two
    /// lengths that disagree. Nothing after it is credited to a request.
    #[rstest]
    #[case(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\nGET / HTTP/1.1\r\n\r\n", 0)]
    #[case(
        b"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\nGET / HTTP/1.1\r\n\r\n",
        1
    )]
    #[case(
        b"GET / HTTP/1.1\r\nUpgrade: websocket\r\n\r\nGET / HTTP/1.1\r\n\r\n",
        1
    )]
    #[case(
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\nGET / HTTP/1.1\r\n\r\n",
        1
    )]
    #[case(
        b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nGET / HTTP/1.1\r\n\r\n",
        1
    )]
    fn framing_hyper_does_not_follow_stops_the_tap(#[case] wire: &[u8], #[case] found: usize) {
        assert_eq!(heads(wire, 4096).len(), found);
    }

    /// A head larger than the tap holds stops it instead of growing.
    #[test]
    fn an_endless_head_stops_the_tap() {
        let queued = WrittenHeads::default();
        let mut framer = Framer::new(queued);
        framer.feed(b"GET / HTTP/1.1\r\n");
        let line = [b'a'; 4096];
        while framer.state == State::Head {
            framer.feed(&line);
        }
        assert_eq!(framer.state, State::Off);
        assert!(framer.pending.capacity() == 0);
    }

    /// The fields the parser removed are the head's lines under a name the
    /// parsed request has none of, every line of each.
    #[test]
    fn what_the_parser_removed_is_named_by_absence() {
        let queued = WrittenHeads::default();
        Framer::new(queued.clone()).feed(
            b"POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n",
        );
        let mut parsed = HeaderMap::new();
        parsed.insert("host", HeaderValue::from_static("h"));
        parsed.insert("transfer-encoding", HeaderValue::from_static("chunked"));
        let head = queued
            .take_for(&hyper::Method::POST, &"/p".parse().unwrap())
            .expect("the head");
        let removed = head.removed_from(&parsed);
        assert_eq!(removed.get_all("content-length").iter().count(), 2);
        assert_eq!(removed.len(), 2);
    }

    /// A second line the parser dropped under a name it kept is removed too:
    /// two `Content-Length` lines that agree reach the request as one.
    #[test]
    fn a_dropped_repeat_is_removed_under_a_kept_name() {
        let queued = WrittenHeads::default();
        Framer::new(queued.clone()).feed(
            b"POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\nContent-Length: 0\r\nX-A: 1\r\nX-A: 1\r\n\r\n",
        );
        let mut parsed = HeaderMap::new();
        parsed.insert("host", HeaderValue::from_static("h"));
        parsed.insert("content-length", HeaderValue::from_static("0"));
        parsed.append("x-a", HeaderValue::from_static("1"));
        parsed.append("x-a", HeaderValue::from_static("1"));
        let head = queued
            .take_for(&hyper::Method::POST, &"/p".parse().unwrap())
            .expect("the head");
        let removed = head.removed_from(&parsed);
        assert_eq!(removed.len(), 1);
        assert_eq!(removed.get("content-length").unwrap(), "0");
    }

    /// A queued head is credited only to the request it names.
    #[rstest]
    #[case("GET", "/p", true)]
    #[case("POST", "/p", false)]
    #[case("GET", "/q", false)]
    fn a_head_is_credited_only_to_its_own_request(
        #[case] method: &str,
        #[case] target: &str,
        #[case] credited: bool,
    ) {
        let queued = WrittenHeads::default();
        Framer::new(queued.clone()).feed(b"GET /p HTTP/1.1\r\nHost: h\r\n\r\n");
        let got = queued.take_for(&method.parse().unwrap(), &target.parse().unwrap());
        assert_eq!(got.is_some(), credited);
        assert!(queued.0.lock().unwrap().is_empty());
    }
}
