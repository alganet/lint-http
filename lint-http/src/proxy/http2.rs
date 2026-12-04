// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! HTTP/2 served to a client inside an intercepted tunnel, on the `h2` crate
//! directly, so that each interim response the origin sends reaches it.
//!
//! **Why not hyper's server.** hyper's HTTP/2 server sends a response once,
//! the final one, and exposes no way to send a `1xx` before it. So a client
//! speaking HTTP/2 through the proxy, which is every browser behind TLS, lost
//! the `103 Early Hints` a direct connection hands it, though the proxy had
//! read it from the origin. The `h2` crate beneath hyper sends one with
//! [`h2::server::SendResponse::send_informational`]; each interim response the
//! exchange is offered is sent so, as the stream's own HEADERS frame, before
//! the final one.
//!
//! **Which connections.** A tunnel whose client chose `h2` by ALPN. A client
//! that chose `http/1.1`, or none, stays on hyper, which serves HTTP/1.1 and
//! handles an HTTP/2 preface sent without asking; so does a tunnel carrying
//! cleartext HTTP.
//!
//! **What is kept from hyper's server.** Each request goes through the same
//! [`handle_inner_request`] a tunnel's hyper connection calls, as the same
//! `Request` hyper would hand it: version, target, fields, and a body that
//! streams with its flow-control capacity released as it is read and a size
//! taken from its `content-length`. The connection's settings are hyper's
//! server defaults, with the header-list bound the hyper server is given. A
//! response is sent as hyper sends one: connection-specific fields removed, a
//! `content-length` added for a body of known length, the stream ended with
//! the head when there is no body. A stream the client resets abandons its
//! exchange, and a cancelled run sends GOAWAY and finishes the streams open.
// cite(RFC 9110 § 15.2): "A proxy MUST forward 1xx responses unless the proxy itself requested the generation of the 1xx response."
// cite(RFC 9113 § 8.1): "An HTTP request/response exchange fully consumes a single stream."
// cite(RFC 9113 § 8.1): "For a response only, a server MAY send any number of interim responses before the HEADERS frame containing a final response."
// cite(RFC 9113 § 8.1): "A HEADERS frame with the END_STREAM flag set that carries an informational status code is malformed (Section 8.1.1)."

use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use bytes::Bytes;
use hyper::body::Body;
use hyper::header::{HeaderValue, CONTENT_LENGTH};
use hyper::{HeaderMap, Request, Response, StatusCode};
use tracing::debug;

use super::h2_stream::{send_body, strip_connection_specific, Message, ReceivedBody};
use super::http::handle_inner_request;
use super::interim::{InterimFrames, ToClient};
use super::upstream::MAX_FIELD_SECTION_OCTETS;
use super::Shared;

/// hyper's HTTP/2 server defaults, kept so a client served here meets the
/// same connection settings it met through hyper.
const CONN_WINDOW: u32 = 1024 * 1024;
const STREAM_WINDOW: u32 = 1024 * 1024;
const MAX_FRAME_SIZE: u32 = 16 * 1024;
const MAX_SEND_BUFFER: usize = 400 * 1024;
const MAX_CONCURRENT_STREAMS: u32 = 200;
const MAX_LOCAL_ERROR_RESET_STREAMS: usize = 1024;

/// Serve the HTTP/2 a tunnel's client speaks until it closes or the run is
/// cancelled. `tunnel` is the authority the client asked the tunnel for.
pub(super) async fn serve_tunnel<S>(
    stream: S,
    tunnel: Option<hyper::http::uri::Authority>,
    shared: Arc<Shared>,
    conn_metadata: Arc<crate::connection::ConnectionMetadata>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let connection_id = conn_metadata.id;
    let shutdown = shared.shutdown.clone();
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONN_WINDOW)
        .max_frame_size(MAX_FRAME_SIZE)
        .max_header_list_size(MAX_FIELD_SECTION_OCTETS)
        .max_local_error_reset_streams(Some(MAX_LOCAL_ERROR_RESET_STREAMS))
        .max_send_buffer_size(MAX_SEND_BUFFER)
        .max_concurrent_streams(MAX_CONCURRENT_STREAMS);
    let mut conn = match builder.handshake::<_, Bytes>(stream).await {
        Ok(conn) => conn,
        Err(e) => {
            super::log_connection_error("tunnel connection error", &e);
            super::record_unparseable_request(&shared, connection_id, &e);
            return;
        }
    };
    let mut closing = false;
    loop {
        tokio::select! {
            next = conn.accept() => match next {
                Some(Ok((req, respond))) => {
                    tokio::spawn(serve_stream(
                        req,
                        respond,
                        shared.clone(),
                        conn_metadata.clone(),
                        tunnel.clone(),
                    ));
                }
                Some(Err(e)) => {
                    super::log_connection_error("tunnel connection error", &e);
                    super::record_unparseable_request(&shared, connection_id, &e);
                    break;
                }
                None => break,
            },
            // Finish the streams open but take no new ones.
            _ = shutdown.cancelled(), if !closing => {
                closing = true;
                conn.graceful_shutdown();
            }
        }
    }
}

/// One request and its response, on the stream the client opened for it.
async fn serve_stream(
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    shared: Arc<Shared>,
    conn_metadata: Arc<crate::connection::ConnectionMetadata>,
    tunnel: Option<hyper::http::uri::Authority>,
) {
    let (parts, recv) = req.into_parts();
    let body = ReceivedBody::new(recv, &parts.headers);
    let mut req = Request::from_parts(parts, body);
    let (frames, mut owed) = InterimFrames::channel();
    req.extensions_mut().insert(frames);
    debug_assert!(ToClient::of(&req).is_some());

    let answered = handle_inner_request(
        req,
        shared,
        conn_metadata,
        hyper::http::uri::Scheme::HTTPS,
        tunnel,
    );
    tokio::pin!(answered);
    let answered = poll_fn(|cx| {
        while let Poll::Ready(Some((status, fields))) = owed.poll_recv(cx) {
            send_interim(&mut respond, status, fields);
        }
        if let Poll::Ready(reset) = respond.poll_reset(cx) {
            debug!(
                ?reset,
                "an HTTP/2 client reset its stream before the response"
            );
            return Poll::Ready(None);
        }
        Pin::new(&mut answered).poll(cx).map(Some)
    })
    .await;
    let Some(Ok(response)) = answered else {
        return;
    };
    // Any that arrived beside the final response still precede it.
    while let Ok((status, fields)) = owed.try_recv() {
        send_interim(&mut respond, status, fields);
    }

    let (parts, body) = super::dated_if_own(response).into_parts();
    let mut head = Response::from_parts(parts, ());
    strip_connection_specific(head.headers_mut(), Message::Response);
    if body.is_end_stream() {
        if let Err(e) = respond.send_response(head, true) {
            debug!(error = %e, "the response to an HTTP/2 client was not sent");
        }
        return;
    }
    if let Some(length) = body.size_hint().exact() {
        head.headers_mut()
            .entry(CONTENT_LENGTH)
            .or_insert_with(|| HeaderValue::from(length));
    }
    match respond.send_response(head, false) {
        Ok(stream) => send_body(body, stream).await,
        Err(e) => debug!(error = %e, "the response to an HTTP/2 client was not sent"),
    }
}

/// Send one interim response on the stream, ahead of the final one.
fn send_interim(
    respond: &mut h2::server::SendResponse<Bytes>,
    status: StatusCode,
    mut fields: HeaderMap,
) {
    strip_connection_specific(&mut fields, Message::Response);
    let mut interim = Response::new(());
    *interim.status_mut() = status;
    *interim.headers_mut() = fields;
    if let Err(e) = respond.send_informational(interim) {
        debug!(error = %e, %status, "an interim response to an HTTP/2 client was not sent");
    }
}
