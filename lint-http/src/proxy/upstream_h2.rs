// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Requests to an `https` origin, sent over HTTP/2 through the `h2` crate
//! directly so that each interim response the origin sends reaches the client.
//!
//! **Why not hyper's client.** hyper's HTTP/2 client reads a `1xx` and hands
//! back only the final response: `hyper::ext::on_informational` is called by
//! its HTTP/1 code alone. So a `103 Early Hints` from an origin speaking
//! HTTP/2, which is most origins behind TLS, never reached a client of the
//! proxy, whatever version that client spoke. The `h2` crate beneath hyper
//! queues each one for its client, and [`h2::client::ResponseFuture::poll_informational`]
//! returns them ahead of the final response; this path offers each to the
//! request's [`InterimSink`].
//!
//! **Which origins.** Every `https` request starts here, offering `h2` and
//! `http/1.1` by ALPN as hyper's client does. An origin that picks `h2` is
//! held one pooled connection, multiplexed across its requests. An origin that
//! picks `http/1.1` is sent this one request over the connection just opened,
//! with the settings hyper's client gives its own, and is left to hyper's
//! client after that, which pools HTTP/1.1; should hyper's client then bring
//! back an answer over HTTP/2, the origin comes back here
//! ([`H2Upstream::learn`]). A plaintext origin never negotiates HTTP/2, and is
//! never sent here.
//!
//! **What is kept from hyper's client.** The same connection settings (window
//! sizes, frame size, the header-list bound hyper is configured with), push
//! refused, connection-specific fields removed before the request is sent, and
//! a `content-length` added for a body of known length. A connection idle past
//! [`IDLE`] is closed when the next request is checked out. A failure reads as
//! hyper's client's does: `client error (Connect)` or `client error
//! (SendRequest)`, then its causes.
// cite(RFC 9113 § 9.1): "Clients SHOULD NOT open more than one HTTP/2 connection to a given host and port pair, where the host is derived from a URI, a selected alternative service [ALT-SVC], or a configured proxy."
// cite(RFC 9110 § 15.2): "A proxy MUST forward 1xx responses unless the proxy itself requested the generation of the 1xx response."
// cite(RFC 9113 § 8.2.2): "An endpoint MUST NOT generate an HTTP/2 message containing connection-specific header fields."

use std::collections::HashMap;
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use futures_util::FutureExt;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame};
use hyper::header::{HeaderValue, CONNECTION, CONTENT_LENGTH, HOST, TE};
use hyper::{HeaderMap, Method, Request, Response, Uri, Version};
use hyper_util::client::legacy::connect::{Connection, HttpConnector};
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use tower_service::Service;
use tracing::debug;

use super::interim::InterimSink;
use super::upstream_tap::{TapConnector, Tapped};
use super::{BoxError, ClientBody, ResponseBody};

/// hyper's HTTP/2 client defaults, kept so a request sent here meets the
/// origin with the same connection settings it met through hyper.
const CONN_WINDOW: u32 = 5 * 1024 * 1024;
const STREAM_WINDOW: u32 = 2 * 1024 * 1024;
const MAX_FRAME_SIZE: u32 = 16 * 1024;
const MAX_SEND_BUFFER: usize = 1024 * 1024;
const INITIAL_MAX_SEND_STREAMS: usize = 100;

/// How long a pooled connection may sit unused before it is closed: hyper's
/// pool default.
const IDLE: Duration = Duration::from_secs(90);

/// The fields RFC 9113 § 8.2.2 names connection-specific, as hyper's HTTP/2
/// client removes them. `TE` is kept when it is `trailers`, the one value the
/// section allows, and `Connection` takes the fields it names with it.
const CONNECTION_SPECIFIC: [&str; 4] = [
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

/// The connector hyper's forwarding client is built on, the same one.
type Connector = TapConnector<hyper_rustls::HttpsConnector<HttpConnector>>;

/// A connection the connector opened.
type Io = Tapped<hyper_rustls::MaybeHttpsStream<TokioIo<tokio::net::TcpStream>>>;

struct Pooled {
    send: h2::client::SendRequest<Bytes>,
    used: Instant,
}

/// One origin's place in the pool. Locked across a connect, so requests
/// arriving together wait for the connection the first of them opens rather
/// than each opening their own.
type Slot = std::sync::Arc<tokio::sync::Mutex<Option<Pooled>>>;

/// What an origin was last found to speak.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Speaks {
    Http2,
    Http1,
}

/// The HTTPS path: what each origin speaks, and one HTTP/2 connection to each
/// origin speaking it.
pub(super) struct H2Upstream {
    connector: Connector,
    max_header_list_size: u32,
    max_field_lines: usize,
    speaks: Mutex<HashMap<String, Speaks>>,
    pool: Mutex<HashMap<String, Slot>>,
}

/// What [`H2Upstream::forward`] did with a request.
pub(super) enum H2Outcome {
    /// The request was sent here, and this is the origin's answer or why
    /// there is none.
    Answered(Result<Response<ResponseBody>, BoxError>),
    /// Not a request this path sends: the request is handed back unsent.
    NotServed(Request<ClientBody>),
}

/// The connection a request goes out on.
enum Conn {
    Http2(h2::client::SendRequest<Bytes>),
    /// A connection on which the origin chose HTTP/1.1, for this request.
    Http1(Box<Io>),
    /// The origin is known to speak HTTP/1.1: hyper's client sends it.
    Hyper,
}

/// A failure, named as hyper's client names its own.
#[derive(Debug)]
struct ClientError {
    kind: &'static str,
    cause: BoxError,
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "client error ({})", self.kind)
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.cause)
    }
}

fn client_error(kind: &'static str) -> impl FnOnce(BoxError) -> BoxError {
    move |cause| Box::new(ClientError { kind, cause })
}

/// The pool's key for `uri`: its host and port, for an `https` target only.
fn origin_key(uri: &Uri) -> Option<String> {
    if uri.scheme_str() != Some("https") {
        return None;
    }
    let host = uri.host()?.to_ascii_lowercase();
    Some(format!("{host}:{}", uri.port_u16().unwrap_or(443)))
}

impl H2Upstream {
    pub(super) fn new(
        connector: Connector,
        max_header_list_size: u32,
        max_field_lines: usize,
    ) -> Self {
        Self {
            connector,
            max_header_list_size,
            max_field_lines,
            speaks: Mutex::new(HashMap::new()),
            pool: Mutex::new(HashMap::new()),
        }
    }

    /// Record that the origin of `uri` answered hyper's client over HTTP/2.
    pub(super) fn learn(&self, uri: &Uri) {
        if let Some(key) = origin_key(uri) {
            self.speaks.lock().insert(key, Speaks::Http2);
        }
    }

    fn speaks(&self, key: &str) -> Option<Speaks> {
        self.speaks.lock().get(key).copied()
    }

    /// Send an `https` request, unless its origin is known to speak HTTP/1.1.
    pub(super) async fn forward(&self, req: Request<ClientBody>) -> H2Outcome {
        let Some(key) = origin_key(req.uri())
            .filter(|_| req.method() != Method::CONNECT)
            .filter(|key| self.speaks(key) != Some(Speaks::Http1))
        else {
            return H2Outcome::NotServed(req);
        };
        let answer = match self.checkout(&key, req.uri()).await {
            Ok(Conn::Http2(send)) => self
                .send(&key, send, req)
                .await
                .map_err(client_error("SendRequest")),
            Ok(Conn::Http1(io)) => self.send_http1(*io, req).await,
            Ok(Conn::Hyper) => return H2Outcome::NotServed(req),
            Err(error) => Err(client_error("Connect")(error)),
        };
        H2Outcome::Answered(answer)
    }

    /// The pooled connection to `key`, or a new one, opened once for every
    /// request waiting on it, as RFC 9113 § 9.1 asks (quoted above). Closes
    /// every connection idle past [`IDLE`] on the way.
    async fn checkout(&self, key: &str, uri: &Uri) -> Result<Conn, BoxError> {
        let slot = {
            let mut pool = self.pool.lock();
            // A slot being connected is locked, and kept.
            pool.retain(|_, slot| {
                slot.try_lock().map_or(true, |held| {
                    held.as_ref().is_some_and(|p| p.used.elapsed() < IDLE)
                })
            });
            pool.entry(key.to_owned()).or_default().clone()
        };
        let mut held = slot.lock().await;
        // Learned while this request waited on the slot.
        if self.speaks(key) == Some(Speaks::Http1) {
            return Ok(Conn::Hyper);
        }
        if let Some(pooled) = held.as_mut() {
            pooled.used = Instant::now();
            if let Ok(ready) = pooled.send.clone().ready().await {
                return Ok(Conn::Http2(ready));
            }
        }
        *held = None;
        let io = self.connect(uri).await?;
        if !io.connected().is_negotiated_h2() {
            self.speaks.lock().insert(key.to_owned(), Speaks::Http1);
            return Ok(Conn::Http1(Box::new(io)));
        }
        let send = self.handshake(io).await?;
        self.speaks.lock().insert(key.to_owned(), Speaks::Http2);
        *held = Some(Pooled {
            send: send.clone(),
            used: Instant::now(),
        });
        drop(held);
        Ok(Conn::Http2(send.ready().await?))
    }

    async fn connect(&self, uri: &Uri) -> Result<Io, BoxError> {
        let mut connector = self.connector.clone();
        poll_fn(|cx| connector.poll_ready(cx)).await?;
        connector.call(uri.clone()).await
    }

    async fn handshake(&self, io: Io) -> Result<h2::client::SendRequest<Bytes>, BoxError> {
        let (send, connection) = h2::client::Builder::new()
            .initial_max_send_streams(INITIAL_MAX_SEND_STREAMS)
            .initial_window_size(STREAM_WINDOW)
            .initial_connection_window_size(CONN_WINDOW)
            .max_frame_size(MAX_FRAME_SIZE)
            .max_header_list_size(self.max_header_list_size)
            .max_send_buffer_size(MAX_SEND_BUFFER)
            .enable_push(false)
            .handshake::<_, Bytes>(TokioIo::new(io))
            .await?;
        tokio::spawn(async move {
            if let Err(error) = connection.await {
                debug!(error = %error, "upstream HTTP/2 connection ended");
            }
        });
        Ok(send)
    }

    /// Send one request over a connection on which the origin chose HTTP/1.1,
    /// as hyper's client sends one: the same parser settings, `Host` added when
    /// absent, the target in origin form, and the connection's extras (what
    /// the tap counted past a response's end) copied onto the response. The
    /// connection closes once the response has been read.
    async fn send_http1(
        &self,
        io: Io,
        mut req: Request<ClientBody>,
    ) -> Result<Response<ResponseBody>, BoxError> {
        let connected = io.connected();
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .max_headers(self.max_field_lines)
            .handshake(io)
            .await
            .map_err(|e| client_error("Connect")(e.into()))?;
        tokio::spawn(connection.with_upgrades().map(|result| {
            if let Err(error) = result {
                debug!(error = %error, "upstream HTTP/1.1 connection ended");
            }
        }));
        let uri = req.uri().clone();
        if let Some(host) = uri.host() {
            let value = match uri.port_u16().filter(|&p| p != 443) {
                Some(port) => HeaderValue::from_str(&format!("{host}:{port}")),
                None => HeaderValue::from_str(host),
            };
            if let Ok(value) = value {
                req.headers_mut().entry(HOST).or_insert(value);
            }
        }
        let path = uri.path_and_query().map_or("/", |p| p.as_str());
        if let Ok(origin_form) = path.parse() {
            *req.uri_mut() = origin_form;
        }
        let mut response = sender
            .send_request(req)
            .await
            .map_err(|e| client_error("SendRequest")(e.into()))?;
        connected.get_extras(response.extensions_mut());
        Ok(response.map(|b| b.map_err(|e| -> BoxError { e.into() }).boxed_unsync()))
    }

    /// Send the request on `send`, offering each interim response to the
    /// request's sink, and return the final response. A bodyless idempotent
    /// request the origin refused unprocessed is sent once more, on a fresh
    /// connection, as the hyper path sends one again.
    // cite(RFC 9113 § 8.7): "The REFUSED_STREAM error code can be included in a RST_STREAM frame to indicate that the stream is being closed prior to any processing having occurred."
    async fn send(
        &self,
        key: &str,
        send: h2::client::SendRequest<Bytes>,
        req: Request<ClientBody>,
    ) -> Result<Response<ResponseBody>, BoxError> {
        let sink = req.extensions().get::<InterimSink>().cloned();
        let replay = (req.method().is_idempotent() && req.body().is_end_stream()).then(|| {
            let mut head = Request::new(());
            *head.method_mut() = req.method().clone();
            *head.uri_mut() = req.uri().clone();
            *head.headers_mut() = req.headers().clone();
            head
        });
        let replay = match (exchange(send, req, sink.as_ref()).await, replay) {
            (Err(error), Some(replay)) if unprocessed(&error) => {
                debug!(origin = %key, error = %error, "the origin refused the request unprocessed; sending it once more");
                replay
            }
            (result, _) => return result,
        };
        self.pool.lock().remove(key);
        let Conn::Http2(send) = self.checkout(key, replay.uri()).await? else {
            return Err("the origin no longer speaks HTTP/2".into());
        };
        let (parts, ()) = replay.into_parts();
        let empty = http_body_util::Empty::<Bytes>::new()
            .map_err(|e| -> BoxError { match e {} })
            .boxed_unsync();
        exchange(send, Request::from_parts(parts, empty), sink.as_ref()).await
    }
}

/// A request the connection refused to open a stream for: nothing of it was
/// written, as when the connection closed between checkout and send.
#[derive(Debug)]
struct NotSent(h2::Error);

impl std::fmt::Display for NotSent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the request could not be sent on the HTTP/2 connection")
    }
}

impl std::error::Error for NotSent {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Whether the request is known never to have been processed: never written,
/// refused by the origin's stream reset, or past the last stream a `GOAWAY`
/// named.
fn unprocessed(error: &BoxError) -> bool {
    error.is::<NotSent>()
        || error.downcast_ref::<h2::Error>().is_some_and(|e| {
            e.reason() == Some(h2::Reason::REFUSED_STREAM) || (e.is_go_away() && e.is_remote())
        })
}

/// The request's header section as HTTP/2 carries it.
fn head_for_h2(head: &mut Request<()>, body_length: Option<u64>) {
    strip_connection_specific(head.headers_mut());
    if let Some(length) = body_length {
        let defined = !matches!(
            *head.method(),
            Method::GET | Method::HEAD | Method::DELETE | Method::CONNECT
        );
        if length != 0 || defined {
            head.headers_mut()
                .entry(CONTENT_LENGTH)
                .or_insert_with(|| HeaderValue::from(length));
        }
    }
    *head.version_mut() = Version::HTTP_2;
}

fn strip_connection_specific(headers: &mut HeaderMap) {
    for name in CONNECTION_SPECIFIC {
        headers.remove(name);
    }
    if headers.get(TE).is_some_and(|te| te != "trailers") {
        headers.remove(TE);
    }
    if let Some(named) = headers.remove(CONNECTION) {
        if let Ok(named) = named.to_str() {
            for name in named.split(',') {
                headers.remove(name.trim());
            }
        }
    }
}

/// One request and its response on an open connection.
async fn exchange(
    send: h2::client::SendRequest<Bytes>,
    req: Request<ClientBody>,
    sink: Option<&InterimSink>,
) -> Result<Response<ResponseBody>, BoxError> {
    let (parts, body) = req.into_parts();
    let mut head = Request::from_parts(parts, ());
    head_for_h2(&mut head, body.size_hint().exact());
    let end = body.is_end_stream();
    let mut send = send;
    let (mut response, stream) = send
        .send_request(head, end)
        .map_err(|e| -> BoxError { Box::new(NotSent(e)) })?;
    if !end {
        tokio::spawn(pump(body, stream));
    }
    let response = poll_fn(|cx| {
        while let Poll::Ready(Some(interim)) = response.poll_informational(cx) {
            let interim = interim?;
            if let Some(sink) = sink {
                sink.offer(interim.status(), interim.headers());
            }
        }
        Pin::new(&mut response).poll(cx)
    })
    .await?;
    let (mut parts, recv) = response.into_parts();
    parts.version = Version::HTTP_2;
    Ok(Response::from_parts(
        parts,
        ReceivedBody {
            recv,
            data_done: false,
        }
        .boxed_unsync(),
    ))
}

/// Send `body` on `stream` as the origin's flow control allows: each chunk
/// waits for capacity, trailers end the stream when there are any. A body
/// that fails resets the stream, so the origin is not left waiting for the
/// rest.
async fn pump(mut body: ClientBody, mut stream: h2::SendStream<Bytes>) {
    let result: Result<(), BoxError> = async {
        while let Some(frame) = body.frame().await {
            let frame = frame?;
            match frame.into_data() {
                Ok(mut data) => {
                    let end = body.is_end_stream();
                    if !data.has_remaining() {
                        stream.send_data(data, end)?;
                        if end {
                            return Ok(());
                        }
                        continue;
                    }
                    while data.has_remaining() {
                        stream.reserve_capacity(data.remaining());
                        let granted = match poll_fn(|cx| stream.poll_capacity(cx)).await {
                            Some(granted) => granted?,
                            None => return Err("the origin closed the request stream".into()),
                        };
                        let chunk = data.split_to(granted.min(data.remaining()));
                        if !chunk.is_empty() {
                            stream.send_data(chunk, end && !data.has_remaining())?;
                        }
                    }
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
        stream.send_data(Bytes::new(), true)?;
        Ok(())
    }
    .await;
    if let Err(error) = result {
        debug!(error = %error, "request body to an HTTP/2 origin ended early; resetting the stream");
        stream.send_reset(h2::Reason::CANCEL);
    }
}

/// The response's content as it arrives, each chunk's flow-control capacity
/// released once read, then its trailers.
struct ReceivedBody {
    recv: h2::RecvStream,
    data_done: bool,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::proxy::test_support::{test_certs, TempFiles};
    use crate::proxy::upstream::Upstream;
    use hyper::StatusCode;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// How long the origin holds a final response after its `103`.
    const HOLD: Duration = Duration::from_millis(400);

    /// A TLS origin offering `alpn`. Over HTTP/2 it answers `/hint` with a
    /// `103` and, after [`HOLD`], the rest; every response's content is the
    /// number of request octets it read, its `x-seen` field the request's
    /// field names, and its trailer `x-done`. Counts the connections accepted.
    async fn spawn_origin(
        alpn: &[&[u8]],
    ) -> (std::net::SocketAddr, Arc<AtomicUsize>, Config, TempFiles) {
        let (ca_pem, leaf, key) = test_certs();
        let mut temp = TempFiles::new();
        let ca_path = temp.path("lint_upstream_h2_ca", "pem");
        tokio::fs::write(&ca_path, ca_pem.as_bytes()).await.unwrap();
        let mut cfg = Config::default();
        cfg.general.upstream_extra_ca_certs = vec![ca_path.to_string_lossy().to_string()];

        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![leaf], key)
            .unwrap();
        tls.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(sock).await else {
                        return;
                    };
                    if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                        let service = hyper::service::service_fn(|_req| async {
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                http_body_util::Full::new(Bytes::from_static(b"h1")),
                            ))
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                        return;
                    }
                    let Ok(mut conn) = h2::server::handshake(stream).await else {
                        return;
                    };
                    while let Some(Ok((req, respond))) = conn.accept().await {
                        tokio::spawn(answer(req, respond));
                    }
                });
            }
        });
        (addr, accepted, cfg, temp)
    }

    async fn answer(req: Request<h2::RecvStream>, mut respond: h2::server::SendResponse<Bytes>) {
        let hint = req.uri().path() == "/hint";
        let seen = req
            .headers()
            .keys()
            .map(|k| k.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let mut body = req.into_body();
        let mut read = 0usize;
        while let Some(Ok(chunk)) = body.data().await {
            read += chunk.len();
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        if hint {
            let early = Response::builder()
                .status(StatusCode::EARLY_HINTS)
                .header("link", "</s.css>; rel=preload")
                .body(())
                .unwrap();
            respond.send_informational(early).unwrap();
            tokio::time::sleep(HOLD).await;
        }
        let head = Response::builder().header("x-seen", seen).body(()).unwrap();
        let mut send = respond.send_response(head, false).unwrap();
        send.send_data(Bytes::from(read.to_string()), false)
            .unwrap();
        let mut trailers = HeaderMap::new();
        trailers.insert("x-done", HeaderValue::from_static("yes"));
        send.send_trailers(trailers).unwrap();
    }

    fn request(
        method: Method,
        addr: std::net::SocketAddr,
        path: &str,
        body: Bytes,
    ) -> Request<ClientBody> {
        Request::builder()
            .method(method)
            .uri(format!("https://{addr}{path}"))
            .body(
                http_body_util::Full::new(body)
                    .map_err(|e| -> BoxError { match e {} })
                    .boxed_unsync(),
            )
            .unwrap()
    }

    fn answered(outcome: H2Outcome) -> Response<ResponseBody> {
        match outcome {
            H2Outcome::Answered(response) => response.expect("an answer"),
            H2Outcome::NotServed(_) => panic!("handed back"),
        }
    }

    /// An `https` origin speaking HTTP/2 hands its `103` to the request's sink
    /// on the first request, while the final response is still held; the
    /// content and trailers follow, and a second request shares the
    /// connection.
    #[tokio::test]
    async fn an_http_2_origins_interim_response_is_handed_on_from_the_first_request() {
        let (addr, accepted, cfg, _temp) = spawn_origin(&[b"h2"]).await;
        let upstream = Arc::new(Upstream::new(&cfg).unwrap());
        let get = || request(Method::GET, addr, "/hint", Bytes::new());
        let (sink, mut interim) = InterimSink::channel();
        let mut req = get();
        sink.attach(&mut req);
        let pending = tokio::spawn({
            let upstream = upstream.clone();
            async move { answered(upstream.h2.forward(req).await) }
        });
        let (status, fields) = tokio::time::timeout(HOLD / 2, interim.recv())
            .await
            .expect("the 103 before the final response")
            .expect("a 103");
        assert_eq!(status, StatusCode::EARLY_HINTS);
        assert_eq!(fields["link"], "</s.css>; rel=preload");
        assert!(!pending.is_finished());

        let response = pending.await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.version(), Version::HTTP_2);
        let collected = response.into_body().collect().await.unwrap();
        assert_eq!(collected.trailers().expect("trailers")["x-done"], "yes");
        assert_eq!(collected.to_bytes(), "0");

        answered(upstream.h2.forward(get()).await);
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            1,
            "both requests on one connection"
        );
    }

    /// A body larger than the origin's stream window is sent whole, as the
    /// origin releases capacity, and the fields RFC 9113 § 8.2.2 names
    /// connection-specific are not sent.
    #[tokio::test]
    async fn a_large_body_is_sent_whole_without_connection_specific_fields() {
        let (addr, _, cfg, _temp) = spawn_origin(&[b"h2"]).await;
        let upstream = Upstream::new(&cfg).unwrap();
        let size = 3 * 1024 * 1024;
        let mut req = request(Method::POST, addr, "/up", Bytes::from(vec![b'x'; size]));
        for (name, value) in [
            ("connection", "x-hop"),
            ("x-hop", "1"),
            ("keep-alive", "timeout=5"),
            ("te", "gzip"),
            ("x-kept", "1"),
        ] {
            req.headers_mut()
                .insert(name, HeaderValue::from_static(value));
        }
        let response = answered(upstream.h2.forward(req).await);
        let seen = response.headers()["x-seen"].to_str().unwrap().to_owned();
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            size.to_string()
        );
        assert!(seen.split(',').any(|n| n == "x-kept"), "{seen}");
        assert!(seen.split(',').any(|n| n == "content-length"), "{seen}");
        for gone in ["connection", "x-hop", "keep-alive", "te"] {
            assert!(
                !seen.split(',').any(|n| n == gone),
                "{gone} was sent: {seen}"
            );
        }
    }

    /// Requests arriving together for a learned origin with no connection
    /// open, as a page's subresources do, share the one connection the first
    /// of them opens: RFC 9113 § 9.1 asks a client for one per origin.
    #[tokio::test]
    async fn concurrent_requests_open_one_connection() {
        let (addr, accepted, cfg, _temp) = spawn_origin(&[b"h2"]).await;
        let upstream = Arc::new(Upstream::new(&cfg).unwrap());
        let requests: Vec<_> = (0..8)
            .map(|i| {
                let upstream = upstream.clone();
                tokio::spawn(async move {
                    let req = request(Method::GET, addr, &format!("/{i}"), Bytes::new());
                    answered(upstream.h2.forward(req).await).status()
                })
            })
            .collect();
        for request in requests {
            assert_eq!(request.await.unwrap(), StatusCode::OK);
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }

    /// An origin choosing HTTP/1.1 is sent the request over the connection
    /// just opened, as hyper's client sends one, the tap's count on the
    /// response; its next request is left to hyper's client.
    #[tokio::test]
    async fn an_http_1_1_origin_is_answered_over_it_then_left_to_hyper() {
        let (addr, accepted, cfg, _temp) = spawn_origin(&[b"http/1.1"]).await;
        let upstream = Upstream::new(&cfg).unwrap();
        let response = answered(
            upstream
                .h2
                .forward(request(Method::GET, addr, "/", Bytes::new()))
                .await,
        );
        assert_eq!(response.version(), Version::HTTP_11);
        assert!(response
            .extensions()
            .get::<super::super::upstream_tap::PastEnd>()
            .is_some());
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "h1"
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        let req = request(Method::GET, addr, "/", Bytes::new());
        assert!(matches!(
            upstream.h2.forward(req).await,
            H2Outcome::NotServed(_)
        ));
    }

    /// An origin that cannot be reached is answered with the connect failure,
    /// named as hyper's client names it, and not tried a second time.
    #[tokio::test]
    async fn an_unreachable_origin_reads_as_hyper_reads_it() {
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = closed.local_addr().unwrap();
        drop(closed);
        let upstream = Upstream::new(&Config::default()).unwrap();
        let req = request(Method::GET, addr, "/", Bytes::new());
        let H2Outcome::Answered(Err(error)) = upstream.h2.forward(req).await else {
            panic!("not answered with the failure");
        };
        assert_eq!(error.to_string(), "client error (Connect)");
        assert!(std::error::Error::source(&*error).is_some());
    }

    /// Only an `https` origin is keyed, by its host and port.
    #[test]
    fn only_an_https_origin_is_keyed() {
        let key = |u: &str| origin_key(&u.parse().unwrap());
        assert_eq!(
            key("https://Example.com/p"),
            Some("example.com:443".to_owned())
        );
        assert_eq!(
            key("https://example.com:8443/"),
            Some("example.com:8443".to_owned())
        );
        assert_eq!(key("http://example.com/"), None);
    }
}
