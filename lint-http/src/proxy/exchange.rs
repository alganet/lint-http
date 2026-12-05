// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Transport-agnostic request-handling core shared by the H1/H2 and H3
//! handlers.
//!
//! Each transport's handler does its own front half — reading the request and
//! its body in protocol-specific ways — then hands a [`ProxiedRequest`] to
//! [`exchange`], which forwards upstream, collects the response, builds and
//! commits the [`HttpTransaction`], and returns a [`ProxiedResponse`] the
//! transport delivers in its own way. This keeps lint coverage, capture, and
//! header handling identical across protocols instead of relying on two copies
//! staying in sync.

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::{HeaderMap, Method, Request, Uri};
use std::sync::Arc;
use tokio::sync::oneshot;
use tokio::time::Instant;
use tracing::{debug, error, warn};
use uuid::Uuid;

use crate::state::ClientIdentifier;

use super::h3_policy::{self, H3Action, H3Failure, H3Selection};
use super::hop_by_hop::{format_http_version, is_hop_by_hop_header, parse_connection_tokens};
use super::tee_body::{self, CapturedBody};
use super::upstream_h2::H2Outcome;
use super::upstream_h3::H3UpstreamClient;
use super::{boxed_full, BoxError, ClientBody, ResponseBody, Shared};

/// The request-side facts every transaction record needs: computed once by the
/// transport front half, consumed by the exchange, the WebSocket handshake,
/// and every error path.
pub(super) struct RequestFacts {
    pub method: Method,
    /// Value recorded in `tx.request.uri` — the transport's original request
    /// target (H1 keeps the possibly origin-form `req.uri()`).
    pub uri_str: String,
    /// Original client request headers; suppression is applied only when
    /// building the upstream request.
    pub headers: HeaderMap,
    /// Request version string ("HTTP/1.1", "HTTP/3.0", …).
    pub version: String,
    /// Field lines the client wrote that the server-side parser removed before
    /// the request was handed over: recorded beside `headers`, never forwarded.
    pub unforwarded: HeaderMap,
    pub client_id: ClientIdentifier,
    pub connection_id: Uuid,
    pub sequence_number: u32,
}

/// The post-front-half request inputs both transports compute, ready for the
/// shared upstream exchange.
pub(super) struct ProxiedRequest {
    pub facts: RequestFacts,
    /// Absolute URI used for the upstream request line.
    pub uri: Uri,
    /// The request body, already wrapped so it streams to the upstream while a
    /// bounded prefix is teed for capture (H3 wraps a buffered body).
    pub body: ClientBody,
    /// Resolves with the teed request-body capture (prefix, total length,
    /// trailers) once the body has finished streaming to the upstream.
    pub body_done: oneshot::Receiver<CapturedBody>,
    /// Where an interim response the upstream leg reads is carried, for a
    /// client transport that can send one (see [`super::interim`]).
    pub interim: Option<super::interim::InterimSink>,
    /// The client request's extensions, given to the upstream request: among
    /// them hyper's record of each field name's original case, which hyper
    /// keeps in a type of its own and writes from.
    pub extensions: hyper::http::Extensions,
}

/// What the transport should deliver to the client. Headers are already
/// hop-by-hop filtered (with the 101 carve-out); proxy-generated error
/// responses carry only a `Content-Type`. The body streams: for a successful
/// exchange it tees a bounded prefix into the transaction (committed at
/// stream-end); for a proxy error it is the buffered error message.
pub(super) struct ProxiedResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: ResponseBody,
    /// The origin's reason phrase, when it was not the canonical one: hyper
    /// writes a status's canonical phrase otherwise, and a literal `<none>`
    /// for a status it has none for, so `599 Whatever` reached the client as
    /// `599 <none>`. The phrase is the origin's to choose.
    pub reason: Option<hyper::ext::ReasonPhrase>,
    /// Whether the origin wrote this response, which is then sent as received;
    /// `false` for this proxy's own reply, which gets its own `Date`.
    pub from_origin: bool,
    /// The origin response's extensions, given to the forwarded response: the
    /// field names' original case among them.
    pub extensions: hyper::http::Extensions,
}

/// The response-side facts of a completed upstream exchange, ready for
/// [`assemble_transaction`].
pub(super) struct ResponseFacts {
    pub status: u16,
    pub version: String,
    /// Response headers as received (not hop-by-hop filtered — the record
    /// holds what the upstream wrote).
    pub headers: HeaderMap,
    pub body_length: Option<u64>,
    /// Whether the body reached end-of-stream. False makes `body_length` a count
    /// of what arrived rather than a measure of the body, which is a difference
    /// every rule reading it against a declared length depends on.
    pub body_interrupted: bool,
    pub trailers: Option<HeaderMap>,
}

/// The one place a transaction skeleton is built from request and response
/// facts — and the one derivation of `was_upgraded`/`upgrade_protocol`.
/// Callers add only what genuinely differs between paths: captured bodies,
/// over-limit flags, request body length and trailers.
pub(super) fn assemble_transaction(
    facts: &RequestFacts,
    response: ResponseFacts,
    duration_ms: u64,
) -> crate::http_transaction::HttpTransaction {
    let mut tx = crate::http_transaction::HttpTransaction::new(
        facts.client_id.clone(),
        facts.method.as_str().to_string(),
        facts.uri_str.clone(),
    );
    tx.request.headers = facts.headers.clone();
    for (name, value) in &facts.unforwarded {
        tx.request.headers.append(name, value.clone());
    }
    tx.request.version = facts.version.clone();
    tx.connection_id = Some(facts.connection_id);
    tx.sequence_number = Some(facts.sequence_number);
    tx.timing = crate::http_transaction::TimingInfo { duration_ms };
    if response.status == 101 {
        tx.was_upgraded = true;
        tx.upgrade_protocol = response
            .headers
            .get("upgrade")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
    }
    tx.response = Some(crate::http_transaction::ResponseInfo {
        status: response.status,
        version: response.version,
        headers: response.headers,
        body_length: response.body_length,
        body_interrupted: response.body_interrupted,
        trailers: response.trailers,
    });
    tx
}

/// Forward `req` upstream, collect the response, build + commit the
/// transaction, and return the response to deliver. Internal errors (upstream
/// failure, over-limit / failed response body, request build failure) are
/// recorded directly to captures (bypassing lint/state, as before) and turned
/// into a proxy error `ProxiedResponse`.
pub(super) async fn exchange(
    req: ProxiedRequest,
    shared: &Arc<Shared>,
    started: Instant,
) -> ProxiedResponse {
    let ProxiedRequest {
        facts,
        uri,
        body,
        body_done,
        interim,
        mut extensions,
    } = req;
    // The client connection's drain is the response body's, not the upstream
    // request's.
    let drain = extensions.remove::<super::drain::Drain>();

    let mut upstream_req = match build_upstream_request(
        &facts.method,
        &uri,
        &facts.headers,
        &facts.version,
        body,
        shared,
    ) {
        Ok(r) => r,
        Err(e) => {
            error!("failed to build upstream request: {}", e);
            let duration = started.elapsed().as_millis() as u64;
            record_exchange_error(shared, &facts, 500, duration, body_done.await.ok()).await;
            return error_response(500, format!("request build error: {}", e));
        }
    };

    upstream_req.extensions_mut().extend(extensions);
    if let Some(sink) = &interim {
        sink.attach(&mut upstream_req);
    }

    let awaiting = AwaitingOrigin {
        shared: shared.clone(),
        started,
        pending: Some((facts, body_done)),
    };
    let resp = forward_upstream(shared, &uri, upstream_req, awaiting.facts()).await;
    let (facts, body_done) = awaiting.answered();
    let resp = match resp {
        Ok(r) => r,
        Err(e) => {
            error!("upstream error for {}: {}", uri, e);
            let duration = started.elapsed().as_millis() as u64;
            let req_body = body_done.await.ok();
            // A client whose chunked body broke its framing made the forward
            // fail, and the fault is its own: a 400, as a server answers a
            // request whose framing it cannot read, and not a 502 that blames
            // an origin which received the request cut short.
            let client_fault = req_body.as_ref().and_then(|c| c.malformed.clone());
            let status = if client_fault.is_some() { 400 } else { 502 };
            record_error_transaction(
                shared,
                &facts,
                ErrorFacts {
                    status,
                    duration_ms: duration,
                    req_body,
                    upstream_unparseable: e.unparseable.clone().filter(|_| client_fault.is_none()),
                    ..Default::default()
                },
            )
            .await;
            return match client_fault {
                Some(reason) => {
                    error_response(400, format!("request body framing invalid: {reason}"))
                }
                None => error_response(502, format!("upstream error: {}", e)),
            };
        }
    };

    let status = resp.status().as_u16();
    let upstream_headers = resp.headers().clone();
    // Octets the origin wrote past the end of a response that ends at its
    // header section, which hyper's client reads past and discards with the
    // connection: they are the content a HEAD, 204 or 304 response may not
    // carry, and the record counts them as the content that arrived.
    // cite(RFC 9112 § 6.3): "Any response to a HEAD request and any response with a 1xx (Informational), 204 (No Content), or 304 (Not Modified) status code is always terminated by the first empty line after the header fields, regardless of the header fields present in the message, and thus cannot contain a message body or trailer section."
    let past_end = resp
        .extensions()
        .get::<super::upstream_tap::PastEnd>()
        .map_or(0, super::upstream_tap::PastEnd::latest);
    let reason = resp.extensions().get::<hyper::ext::ReasonPhrase>().cloned();
    let extensions = resp.extensions().clone();
    let resp_ver = format_http_version(resp.version());

    // Feed any `Alt-Svc` advertisement (seen on whichever leg served this
    // response) into the H3 discovery cache, so a later request to this origin
    // can opportunistically use H3 (RFC 7838 / RFC 9114 §3.1.1). An `https`
    // origin's alone: the cache is keyed on host and port, and an `http`
    // origin's advertisement written there would speak for the `https` one.
    if let Some(h3) = shared
        .upstream
        .h3
        .as_ref()
        .filter(|_| h3_policy::is_https(&uri))
    {
        if let Some(a) = uri.authority() {
            h3.policy()
                .record_alt_svc(a.as_str(), a.host(), &upstream_headers);
        }
    }

    let refused = codings_this_client_cannot_be_told(&upstream_headers, &facts, status).map(|codings| {
        format!(
            "upstream answered with the transfer coding {} applied, which an {} connection cannot carry",
            String::from_utf8_lossy(codings.as_bytes()),
            facts.version
        )
    });

    // Status, headers, and upgrade info are known immediately. The body streams
    // to the client unbuffered while `TeeBody` copies a bounded prefix and sums
    // the real total; the transaction is committed once the stream ends.
    let out_headers = reframed_response_headers(
        filter_response_headers(&upstream_headers, status),
        &upstream_headers,
        &facts.version,
    );

    let prefix_cap = shared.cfg.general.captures_max_body_bytes;
    // Already a `ResponseBody` from both upstream branches above.
    let inner = resp.into_body();
    let (resp_body, done_rx) = tee_body::tee_to_client(inner, prefix_cap, drain);

    let response = ResponseFacts {
        status,
        version: resp_ver,
        headers: upstream_headers,
        // Filled in from the tee once the body has finished streaming.
        body_length: None,
        body_interrupted: false,
        trailers: None,
    };
    // The client reads this header section as it arrives, before the body
    // this exchange's record waits for: it stores a `Set-Cookie` and keeps an
    // `ETag` now, and may send them on a request that completes first. The
    // exchange is held in flight under the id its record will carry, so a
    // reading of what the client may have been handed sees it until then.
    let mut in_flight = assemble_transaction(
        &facts,
        ResponseFacts {
            status: response.status,
            version: response.version.clone(),
            headers: response.headers.clone(),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        },
        started.elapsed().as_millis() as u64,
    );
    in_flight.withheld_from_client = refused.clone();
    shared.state.begin_in_flight(&in_flight);

    // Commit once both body halves have finished streaming — the request body
    // (already sent upstream) and the response body (just read by the client) —
    // so each `body_length` reflects the real total and each captured body is a
    // bounded prefix.
    spawn_commit(
        shared.clone(),
        facts,
        started,
        in_flight,
        ResponseFacts {
            // Until the tee resolves, the octets counted past the response's
            // end are the only content known; the commit adds the body's.
            body_length: Some(past_end),
            ..response
        },
        body_done,
        done_rx,
    );

    if let Some(message) = refused {
        warn!(%uri, "{message}");
        // The origin's message is still read whole, so its record is the
        // message it sent and not one cut short by the refusal.
        shared.commits.spawn(async move {
            let mut drained = resp_body;
            while let Some(Ok(_)) = drained.frame().await {}
        });
        return error_response(502, message);
    }

    ProxiedResponse {
        status,
        headers: out_headers,
        body: resp_body,
        reason,
        from_origin: true,
        extensions,
    }
}

/// Forward `req` to the origin, over HTTP/3 where that origin is routable and
/// currently believed reachable, else over the hyper H1/H2 client.
///
/// Both arms yield the same `Response<ResponseBody>`, which is what lets the
/// tee/commit machinery in [`exchange`] be written once.
async fn forward_upstream(
    shared: &Arc<Shared>,
    uri: &Uri,
    req: Request<ClientBody>,
    facts: &RequestFacts,
) -> Result<hyper::Response<ResponseBody>, UpstreamError> {
    // No H3 client configured is the ordinary H1/H2 path and says nothing; the
    // other reasons an origin is skipped are the policy's to log. A request
    // carrying a transfer coding other than chunked skips HTTP/3, which has no
    // field to carry it in (`forward_via_hyper` sends it over HTTP/1.1).
    let coded = transfer_codings_not_undone(&facts.headers).is_some();
    let Some(h3) = shared.upstream.h3.as_ref().filter(|_| !coded) else {
        return forward_via_hyper(shared, req, &facts.headers).await;
    };
    let (authority, route) = match h3.policy().select(uri) {
        H3Selection::Attempt { authority, route } => (authority, route),
        H3Selection::Skip(skip) => {
            skip.log();
            return forward_via_hyper(shared, req, &facts.headers).await;
        }
    };

    debug!(%authority, "forwarding upstream over HTTP/3");
    match h3.forward(req, &route, shared).await {
        Ok(response) => {
            h3.policy().record_success(&authority);
            Ok(response)
        }
        Err(failure) => recover_from_h3(shared, h3, &authority, facts, failure).await,
    }
}

/// Execute the recovery [`h3_policy::recover`] chose for this failure: suppress
/// the origin when the failure proved it unreachable over H3, then either replay
/// the request over the hyper client or surface the error as a 502.
async fn recover_from_h3(
    shared: &Arc<Shared>,
    h3: &H3UpstreamClient,
    authority: &str,
    facts: &RequestFacts,
    failure: H3Failure,
) -> Result<hyper::Response<ResponseBody>, UpstreamError> {
    let recovery = h3_policy::recover(&facts.method, failure);
    if recovery.mark_unreachable {
        h3.policy().record_failure(authority);
    }
    match recovery.action {
        H3Action::FallBack {
            request,
            error,
            note,
        } => {
            warn!(%authority, error = %error, "{note}");
            forward_via_hyper(shared, *request, &facts.headers).await
        }
        H3Action::Fail(error) => Err(error.into()),
    }
}

/// Commit the transaction once both body halves have finished streaming — the
/// request body (already sent upstream) and the response body (just read by the
/// client) — so each `body_length` is the real total and each captured body is a
/// bounded prefix.
fn spawn_commit(
    shared: Arc<Shared>,
    facts: RequestFacts,
    started: Instant,
    in_flight: crate::http_transaction::HttpTransaction,
    response: ResponseFacts,
    body_done: oneshot::Receiver<CapturedBody>,
    done_rx: oneshot::Receiver<CapturedBody>,
) {
    // Tracked, not detached: the capture writer waits for these before it
    // shuts down. See `Shared::commits`.
    let commits = shared.commits.clone();
    commits.spawn(async move {
        let (req_cap, resp_cap) = tokio::join!(body_done, done_rx);
        let (Ok(req_cap), Ok(resp_cap)) = (req_cap, resp_cap) else {
            // A tee was dropped without finalizing (should not happen — Drop
            // always sends). Surface it so a lost capture is diagnosable.
            warn!(
                connection_id = %facts.connection_id,
                sequence_number = facts.sequence_number,
                "dropped transaction: body capture never resolved"
            );
            shared.state.abandon_in_flight(in_flight.id);
            return;
        };
        let mut tx = assemble_transaction(
            &facts,
            ResponseFacts {
                // Plus any octets counted past the end of a response that ends
                // at its header section, which `response` carries in.
                body_length: Some(resp_cap.total + response.body_length.unwrap_or(0)),
                body_interrupted: !resp_cap.complete,
                trailers: resp_cap.trailers,
                ..response
            },
            started.elapsed().as_millis() as u64,
        );
        // The record of the exchange held in flight since its header section.
        tx.id = in_flight.id;
        tx.withheld_from_client = in_flight.withheld_from_client;
        tx.request.body_length = Some(req_cap.total);
        tx.request.body_interrupted = !req_cap.complete;
        tx.request.trailers = req_cap.trailers;
        tx.request_body = Some(req_cap.prefix);
        tx.request_body_over_limit = req_cap.truncated;
        tx.response_body_malformed = resp_cap.malformed;
        tx.request_body_malformed = req_cap.malformed;
        tx.response_body = Some(resp_cap.prefix);
        tx.response_body_over_limit = resp_cap.truncated;

        shared.pipeline().commit(tx).await;
    });
}

/// Send `req` through the hyper H1/H2 client, boxing its response body into the
/// shared [`ResponseBody`] shape. Used both for non-H3 origins and as the H3
/// fall-back path, so the two produce an identical result type.
///
/// The request is given back the transfer codings the client applied beneath
/// its chunked framing, which the client connection undid and nothing else did:
/// a `gzip, chunked` request reached the origin as a gzip member under a bare
/// `chunked`, labelled as whatever its `Content-Type` named. It is added here
/// and not where the request is built because only this client can carry it:
/// over HTTP/1.1 it frames the codings with its own `chunked`, and over HTTP/2
/// it removes the field as connection-specific. So such a request goes through
/// the client that offers HTTP/1.1 alone, whatever the origin would have
/// negotiated, and the HTTP/3 client is never handed one: over either other
/// version the origin read the coded octets as the content.
// cite(RFC 9112 § 6.1): "Any recipient along the request/response chain MAY decode the received transfer coding(s) or apply additional transfer coding(s) to the message body, assuming that corresponding changes are made to the Transfer-Encoding field value."
async fn forward_via_hyper(
    shared: &Arc<Shared>,
    mut req: Request<ClientBody>,
    client_headers: &HeaderMap,
) -> Result<hyper::Response<ResponseBody>, UpstreamError> {
    let coded = transfer_codings_not_undone(client_headers);
    let h1_only = coded.is_some();
    let client = if h1_only {
        &shared.upstream.client_h1
    } else {
        &shared.upstream.client
    };
    if let Some(codings) = coded {
        req.headers_mut()
            .insert(hyper::header::TRANSFER_ENCODING, codings);
    } else {
        // An `https` request starts on the path that hands an HTTP/2
        // origin's interim responses on; an HTTP/1.1 origin is left here.
        match shared.upstream.h2.forward(req).await {
            H2Outcome::Answered(response) => {
                return response.map_err(|e| UpstreamError {
                    message: with_causes(&*e),
                    unparseable: unparseable_answer(&*e),
                });
            }
            H2Outcome::NotServed(unsent) => req = unsent,
        }
    }
    // Over HTTP/1.1, `TE` travels with the connection option that keeps the
    // next hop from forwarding it. hyper's HTTP/2 client would remove both, as
    // the HTTP/2 path above keeps `TE: trailers` and never sends `Connection`.
    // cite(RFC 9110 § 10.1.4): "A sender of TE MUST also send a "TE" connection option within the Connection header field (Section 7.6.1) to inform intermediaries not to forward this field."
    if req.headers().contains_key(hyper::header::TE) {
        req.headers_mut().append(
            hyper::header::CONNECTION,
            hyper::header::HeaderValue::from_static("te"),
        );
    }
    let target = req.uri().clone();
    // A connection the origin closed or reset after the request went out, and
    // before any response: the keep-alive race, where a pooled connection is
    // reused just as the origin closes it, which hyper retries only when the
    // request was never written. A client talking to the origin directly sends
    // the request again on a fresh connection, so the proxy does too, once, for
    // a request that can be replayed whole: an idempotent method whose body has
    // already ended, rebuilt here before hyper consumes it.
    // cite(RFC 9110 § 9.2.2): "Idempotent methods are distinguished because the request can be repeated automatically if a communication failure occurs before the client is able to read the server's response."
    // Never a non-idempotent one, whatever the failure, and never a second time:
    // the copy is sent once and its failure is the answer.
    // cite(RFC 9110 § 9.2.2): "A proxy MUST NOT automatically retry non-idempotent requests."
    // The proxy is the client on the upstream leg, and has no means to know a
    // non-idempotent request was never applied.
    // cite(RFC 9110 § 9.2.2): "A client SHOULD NOT automatically retry a request with a non-idempotent method unless it has some means to know that the request semantics are actually idempotent, regardless of the method, or some means to detect that the original request was never applied."
    // cite(RFC 9110 § 9.2.2): "A client SHOULD NOT automatically retry a failed automatic retry."
    let replay = (req.method().is_idempotent() && hyper::body::Body::is_end_stream(req.body()))
        .then(|| {
            let mut copy = Request::new(boxed_empty());
            *copy.method_mut() = req.method().clone();
            *copy.uri_mut() = req.uri().clone();
            *copy.version_mut() = req.version();
            *copy.headers_mut() = req.headers().clone();
            copy
        });
    let response = match (client.request(req).await, replay) {
        (Err(error), Some(replay)) if closed_before_the_response(&error) => {
            warn!(
                uri = %replay.uri(),
                error = %with_causes(&error),
                "upstream connection closed before a response; retrying the idempotent request once"
            );
            client.request(replay).await
        }
        (result, _) => result,
    };
    if !h1_only
        && response
            .as_ref()
            .is_ok_and(|r| r.version() == hyper::Version::HTTP_2)
    {
        shared.upstream.h2.learn(&target);
    }
    response
        .map(|r| r.map(|b| b.map_err(|e| -> BoxError { e.into() }).boxed_unsync()))
        .map_err(|e| UpstreamError {
            message: with_causes(&e),
            unparseable: unparseable_answer(&e),
        })
}

/// An empty request body in the client's body type.
fn boxed_empty() -> ClientBody {
    http_body_util::Empty::<Bytes>::new()
        .map_err(|e| -> BoxError { match e {} })
        .boxed_unsync()
}

/// Whether the request reached a connection that then closed or reset with
/// no response: a hyper message left incomplete, or an I/O reset, abort or
/// broken pipe among the causes. A failure to connect is not one: no request
/// was sent, nothing was lost to a race, and a refused handshake refuses again.
fn closed_before_the_response(error: &hyper_util::client::legacy::Error) -> bool {
    if error.is_connect() {
        return false;
    }
    let mut cause: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(error);
    while let Some(c) = cause {
        if c.downcast_ref::<hyper::Error>()
            .is_some_and(hyper::Error::is_incomplete_message)
        {
            return true;
        }
        if c.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            )
        }) {
            return true;
        }
        cause = c.source();
    }
    false
}

/// An error's message followed by every cause beneath it. The hyper client's
/// own message names only the stage that failed (`client error (Connect)`),
/// so a refused TLS handshake or an unresolved host is known only from its
/// causes, and a 502 printing the top line alone says nothing about which.
fn with_causes(error: &(dyn std::error::Error + 'static)) -> String {
    let mut message = error.to_string();
    let mut cause = error.source();
    while let Some(c) = cause {
        let text = c.to_string();
        // An I/O error wrapping another prints the inner one's message as its
        // own, so the same words would otherwise appear twice in a row.
        if !message.ends_with(&text) {
            message.push_str(": ");
            message.push_str(&text);
        }
        cause = c.source();
    }
    message
}

/// Build the upstream request line + headers (method, URI, client headers minus
/// `suppress_headers`), leaving the body for the caller to attach — the exchange
/// path uses a boxed [`ClientBody`], the WebSocket path a raw `Full<Bytes>` for
/// its own upgrade connection.
///
/// RFC 9110 §7.6.1 hop-by-hop request headers (and any header the client names
/// in `Connection:`) are dropped instead of relayed to the origin — the
/// request-side mirror of [`filter_response_headers`]. That holds on the
/// WebSocket path too, which adds back only the two fields its upgrade travels
/// in, from [`upgrade_fields`].
///
/// **No `Via` is added, deliberately, against § 7.6.3's MUST.** This proxy
/// exists to show the traffic a client and an origin exchange without it, and
/// a `Via` changes what the origin sends back: nginx's default
/// `gzip_proxied off` stops compressing any request that carries one, and a
/// CDN may route or cache it differently, so the response linted would be one
/// the client never receives unproxied. The findings `via_header_syntax` and
/// its siblings make are about the `Via` the traffic itself carries.
///
/// **`Max-Forwards` is forwarded as received, for the same reason.** § 7.6.2
/// has an intermediary decrement it on a `TRACE` or `OPTIONS` and answer
/// itself at zero, and a user sending `TRACE` with `Max-Forwards: 0` through
/// this proxy is asking about the origin, which would then never be asked.
// cite(RFC 9110 § 7.6.3): "A proxy MUST send an appropriate Via header field, as described below, in each message that it forwards."
// cite(RFC 9110 § 7.6.2): "Each intermediary that receives a TRACE or OPTIONS request containing a Max-Forwards header field MUST check and update its value prior to forwarding the request."
///
/// **An HTTP/1.0 request goes upstream as HTTP/1.0, for the same reason,
/// against § 2.3's MUST.** Sent as HTTP/1.1, it let the origin answer with
/// what only an HTTP/1.1 client may be sent (a transfer coding, a persistent
/// connection), and the record paired that answer with the client's
/// HTTP/1.0 request, so the origin was reported for sending it. The origin
/// now answers the version the client spoke. An HTTP/2 origin is sent an
/// HTTP/2 request whatever the client spoke.
// cite(RFC 9112 § 2.3): "Intermediaries that process HTTP messages (i.e., all intermediaries other than those acting as tunnels) MUST send their own HTTP-version in forwarded messages, unless it is purposefully downgraded as a workaround for an upstream issue."
///
/// **A request that came over HTTP/2 or HTTP/3 has its `cookie` fields joined
/// into one.** Both let a client split the field into crumbs, and Chrome does,
/// and both require the crumbs joined with `"; "` before the message enters an
/// HTTP/1.1 connection: forwarded as they arrived, an HTTP/1.1 origin got one
/// `Cookie` line per crumb, and one reading only the first lost the rest. One
/// field is as valid to an HTTP/2 origin, so the join does not wait to learn
/// which version the origin speaks. Over HTTP/1.1 a client is allowed one
/// `Cookie` line, and a second is its own defect, forwarded as written.
// cite(RFC 9113 § 8.2.3): "If there are multiple Cookie header fields after decompression, these MUST be concatenated into a single octet string using the two-octet delimiter of 0x3b, 0x20 (the ASCII string "; ") before being passed into a non-HTTP/2 context, such as an HTTP/1.1 connection, or a generic HTTP server application."
// cite(RFC 9114 § 4.2.1): "If a decompressed field section contains multiple cookie field lines, these MUST be concatenated into a single byte string using the two-byte delimiter of "; " (ASCII 0x3b, 0x20) before being passed into a context other than HTTP/2 or HTTP/3, such as an HTTP/1.1 connection, or a generic HTTP server application."
pub(super) fn upstream_request_builder(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    client_version: &str,
    shared: &Arc<Shared>,
) -> hyper::http::request::Builder {
    let mut builder = Request::builder().method(method).uri(uri);
    if client_version == "HTTP/1.0" {
        builder = builder.version(hyper::Version::HTTP_10);
    }
    let generated_host = forwarded_host(uri);
    let mut host_written = false;
    let joined_cookie = matches!(client_version, "HTTP/2.0" | "HTTP/3.0")
        .then(|| joined_cookie(headers))
        .flatten();
    let mut cookie_written = false;
    let connection_hop_headers = parse_connection_tokens(headers);
    for (name, value) in headers.iter() {
        // `HeaderName::as_str()` is already lowercase, so it can be matched
        // against the (lowercase) hop-by-hop set directly without normalizing.
        let name_str = name.as_str();
        if is_hop_by_hop_header(name_str, &connection_hop_headers) {
            continue;
        }
        if shared
            .cfg
            .tls
            .suppress_headers
            .iter()
            .any(|h| h.eq_ignore_ascii_case(name_str))
        {
            continue;
        }
        if let Some(joined) = joined_cookie
            .as_ref()
            .filter(|_| name == hyper::header::COOKIE)
        {
            if !std::mem::replace(&mut cookie_written, true) {
                builder = builder.header(name, joined.clone());
            }
            continue;
        }
        if name == hyper::header::HOST {
            if let Some(host) = &generated_host {
                if !std::mem::replace(&mut host_written, true) {
                    builder = builder.header(name, host.clone());
                }
                continue;
            }
        }
        builder = builder.header(name, value);
    }
    builder
}

/// The `cookie` fields joined with `"; "`, when there is more than one.
fn joined_cookie(headers: &HeaderMap) -> Option<hyper::header::HeaderValue> {
    let crumbs: Vec<&[u8]> = headers
        .get_all(hyper::header::COOKIE)
        .iter()
        .map(|v| v.as_bytes())
        .collect();
    if crumbs.len() < 2 {
        return None;
    }
    hyper::header::HeaderValue::from_bytes(&crumbs.join(&b"; "[..])).ok()
}

/// The `Host` a forwarded request carries in place of the one the client wrote:
/// the target URI's authority, less any userinfo and its `@`.
///
/// A target the client sent in absolute-form is the target URI, and a recipient
/// takes the authority from it and ignores `Host`; forwarding the client's field
/// beside it sent the origin a request whose `Host` named a different authority
/// from the one it was dialled for, which an origin reading `Host` serves from
/// whichever site that names. A target in origin-form was reconstructed from
/// `Host` in the first place, so the value generated here is the one received.
/// Only a request that carried the field has it replaced: one that did not is
/// given its `Host` by the client connection, from the same URI.
// cite(RFC 9112 § 3.2.2): "When a proxy receives a request with an absolute-form of request-target, the proxy MUST ignore the received Host header field (if any) and instead replace it with the host information of the request-target."
// cite(RFC 9112 § 3.2.2): "A proxy that forwards such a request MUST generate a new Host field value based on the received request-target rather than forward the received Host field value."
// cite(RFC 9112 § 3.2): "If the target URI includes an authority component, then a client MUST send a field value for Host that is identical to that authority component, excluding any userinfo subcomponent and its "@" delimiter (Section 4.2 of [HTTP])."
fn forwarded_host(uri: &Uri) -> Option<hyper::header::HeaderValue> {
    let authority = uri.authority()?.as_str();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    hyper::header::HeaderValue::from_str(host).ok()
}

/// The request an exchange sends the origin.
///
/// **A client that will not discard trailers has the proxy say so for it.**
/// `TE` is the client's field about its own hop, removed with the other
/// hop-by-hop fields, and the request reached the origin with no `TE` at all
/// where a direct connection carries `TE: trailers`. gRPC sends the member for
/// exactly this reason, to detect a proxy that would lose a trailer section,
/// and a gRPC origin may refuse a request without it. This proxy forwards a
/// response's trailers to the client that asked, so when the client's `TE`
/// lists `trailers`, the proxy sends a `TE: trailers` of its own, the one value
/// HTTP/2 and HTTP/3 allow the field. The transfer codings a client's `TE`
/// also lists are about its own connection, and are not passed on.
// cite(RFC 9110 § 10.1.4): "As described in Section 6.5, a TE field with a "trailers" member sent in a request indicates that the client will not discard trailer fields."
// cite(RFC 9113 § 8.2.2): "The only exception to this is the TE header field, which MAY be present in an HTTP/2 request; when it is, it MUST NOT contain any value other than "trailers"."
pub(super) fn build_upstream_request(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    client_version: &str,
    body: ClientBody,
    shared: &Arc<Shared>,
) -> Result<Request<ClientBody>, hyper::http::Error> {
    let mut builder = upstream_request_builder(method, uri, headers, client_version, shared);
    if keeps_trailers(headers) {
        builder = builder.header(hyper::header::TE, "trailers");
    }
    builder.body(body)
}

/// Whether a request's `TE` lists the `trailers` member, in any of its lines
/// and in any case: `t-codings` spells it as a quoted literal, which ABNF
/// matches without regard to case.
fn keeps_trailers(headers: &HeaderMap) -> bool {
    headers
        .get_all(hyper::header::TE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(','))
        .any(|member| {
            member
                .split(';')
                .next()
                .is_some_and(|name| name.trim().eq_ignore_ascii_case("trailers"))
        })
}

/// Filter response headers before returning them to the client: hop-by-hop
/// headers, and any the origin names in `Connection:`, are stripped, and
/// `append` preserves repeated headers (e.g. `set-cookie`). A 101 is stripped
/// the same way and then given back the two fields its upgrade travels in, from
/// [`upgrade_fields`]; it used to be exempt whole, which relayed every other
/// field the origin meant for this hop alone.
pub(super) fn filter_response_headers(headers: &HeaderMap, status: u16) -> HeaderMap {
    let connection_hop_headers = parse_connection_tokens(headers);
    let mut out = HeaderMap::new();
    for (name, value) in headers.iter() {
        // `HeaderName::as_str()` is already lowercase (no normalization needed).
        if is_hop_by_hop_header(name.as_str(), &connection_hop_headers) {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    // Why a 101 gets these back: Upgrade is a connection-specific field an
    // intermediary would normally remove, and a 101 is the one response that
    // cannot survive losing it.
    // cite(RFC 9110 § 15.2.2): "The 101 (Switching Protocols) status code indicates that the server understands and is willing to comply with the client's request, via the Upgrade header field"
    if status == 101 {
        for (name, value) in upgrade_fields(headers) {
            out.append(name, value);
        }
    }
    out
}

/// The framing fields a forwarded response carries in place of the origin's.
///
/// `Transfer-Encoding` is hop-by-hop and goes with the rest, but the only coding
/// the upstream connection undoes is `chunked`, which is framing: a `gzip`
/// beneath it is still on the octets relayed. Dropping the field left the client
/// holding a gzip member as the representation its `Content-Type` named. So the
/// codings nobody undid are forwarded, framed by the `chunked` the HTTP/1.1
/// client connection applies. That `chunked` is written into the value here
/// rather than left to the connection: hyper's server appends it when the
/// value lacks it, and then appends it again to every field line after
/// `Transfer-Encoding` that it writes itself, so the client read
/// `connection: close, chunked`. A connection of any other version
/// cannot carry the field at all -- HTTP/1.0 predates it, and HTTP/2 and 3
/// forbid it as connection-specific -- and there it is not added.
///
/// A received `Content-Length` goes whenever a `Transfer-Encoding` came with
/// it. The response was framed by the transfer coding, and the length the
/// origin wrote beside it is a number nothing measured: forwarded, it framed
/// the dechunked content for the client with the origin's figure.
// cite(RFC 9112 § 6.1): "Any recipient along the request/response chain MAY decode the received transfer coding(s) or apply additional transfer coding(s) to the message body, assuming that corresponding changes are made to the Transfer-Encoding field value."
// cite(RFC 9112 § 6.3): "An intermediary that chooses to forward the message MUST first remove the received Content-Length field and process the Transfer-Encoding (as described below) prior to forwarding the message downstream."
fn reframed_response_headers(
    mut out: HeaderMap,
    upstream: &HeaderMap,
    client_version: &str,
) -> HeaderMap {
    if !upstream.contains_key(hyper::header::TRANSFER_ENCODING) {
        return out;
    }
    out.remove(hyper::header::CONTENT_LENGTH);
    if client_version == "HTTP/1.1" {
        if let Some(framed) = transfer_codings_not_undone(upstream).and_then(|codings| {
            hyper::header::HeaderValue::from_bytes(&[codings.as_bytes(), b", chunked"].concat())
                .ok()
        }) {
            out.insert(hyper::header::TRANSFER_ENCODING, framed);
        }
    }
    out
}

/// The codings beneath `chunked` on an answer whose content this client's
/// connection cannot be told of, or `None` when the answer can be relayed.
///
/// Only an HTTP/1.1 connection carries `Transfer-Encoding`. To an HTTP/1.0
/// client the proxy is a server that may not send the field, and an HTTP/2 or
/// HTTP/3 connection drops it with the other connection-specific fields. Either
/// way the octets still coded would reach the client as the representation its
/// `Content-Type` names. The proxy does not decode them, so it refuses the
/// answer with a 502 where it cannot relay it. An answer with no content (to a
/// HEAD, or a 1xx, 204 or 304) loses only the field, and is relayed.
// cite(RFC 9112 § 6.1): "A server MUST NOT send a response containing Transfer-Encoding unless the corresponding request indicates HTTP/1.1 (or later minor revisions)."
// cite(RFC 9113 § 8.2.2): "An intermediary transforming an HTTP/1.x message to HTTP/2 MUST remove connection-specific header fields as discussed in Section 7.6.1 of [HTTP], or their messages will be treated by other HTTP/2 endpoints as malformed (Section 8.1.1)."
fn codings_this_client_cannot_be_told(
    upstream: &HeaderMap,
    facts: &RequestFacts,
    status: u16,
) -> Option<hyper::header::HeaderValue> {
    let no_content =
        facts.method == Method::HEAD || (100..200).contains(&status) || matches!(status, 204 | 304);
    if facts.version == "HTTP/1.1" || no_content {
        return None;
    }
    transfer_codings_not_undone(upstream)
}

/// Every member of a message's `Transfer-Encoding` but `chunked`, in the order
/// it was applied and with its parameters, as one field value; `None` when
/// `chunked` is all there was. A field line that is not visible ASCII is taken
/// whole, since its members cannot be told apart and none of them is undone.
// cite(RFC 9112 § 6.1): "Transfer-Encoding = #transfer-coding"
// cite(RFC 9112 § 7): "All transfer-coding names are case-insensitive and ought to be registered within the HTTP Transfer Coding registry, as defined in Section 7.3."
fn transfer_codings_not_undone(headers: &HeaderMap) -> Option<hyper::header::HeaderValue> {
    let mut kept: Vec<&[u8]> = Vec::new();
    for line in headers.get_all(hyper::header::TRANSFER_ENCODING) {
        let Ok(text) = line.to_str() else {
            kept.push(line.as_bytes());
            continue;
        };
        for member in text.split(',').map(str::trim).filter(|m| !m.is_empty()) {
            let name = member.split(';').next().unwrap_or_default().trim();
            if !name.eq_ignore_ascii_case("chunked") {
                kept.push(member.as_bytes());
            }
        }
    }
    if kept.is_empty() {
        return None;
    }
    hyper::header::HeaderValue::from_bytes(&kept.join(&b", "[..])).ok()
}

/// The two fields an upgrade travels in, for a message this proxy forwards
/// after stripping the hop-by-hop ones: the sender's `Upgrade` lines as it wrote
/// them, and a `Connection` carrying only the `upgrade` option. Nothing when
/// the sender wrote no `Upgrade`.
///
/// Both fields are this hop's, so what goes out is this proxy's own on the next
/// hop -- the same offer, or the same answer, relayed -- and every other option
/// the sender's `Connection` named stays behind with the field it named.
// cite(RFC 9110 § 7.6.1): "Intermediaries MUST parse a received Connection header field before a message is forwarded and, for each connection-option in this field, remove any header or trailer field(s) from the message with the same name as the connection-option, and then remove the Connection header field itself (or replace it with the intermediary's own control options for the forwarded message)."
// cite(RFC 9110 § 7.8): "A sender of Upgrade MUST also send an "Upgrade" connection option in the Connection header field (Section 7.6.1) to inform intermediaries not to forward this field."
pub(super) fn upgrade_fields(
    headers: &HeaderMap,
) -> Vec<(hyper::header::HeaderName, hyper::header::HeaderValue)> {
    let mut out: Vec<_> = headers
        .get_all(hyper::header::UPGRADE)
        .iter()
        .map(|value| (hyper::header::UPGRADE, value.clone()))
        .collect();
    if !out.is_empty() {
        out.push((
            hyper::header::CONNECTION,
            hyper::header::HeaderValue::from_static("upgrade"),
        ));
    }
    out
}

/// Build the plaintext error reply shared by every proxy error path: status,
/// a `Content-Type` describing the message, and the message.
///
/// The `Content-Type` is not decoration. These responses carry a line of US-ASCII
/// text and used to carry no media type at all, which is exactly what
/// `content_type_present` reports -- RFC 9110 § 8.3 leaves such a
/// recipient to assume `application/octet-stream` or to sniff the bytes. A proxy
/// that lints for a missing Content-Type should not be answering with one.
pub(super) fn error_response(status: u16, body: String) -> ProxiedResponse {
    let mut headers = HeaderMap::new();
    headers.insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    ProxiedResponse {
        status,
        headers,
        body: boxed_full(Bytes::from(body)),
        reason: None,
        from_origin: false,
        extensions: hyper::http::Extensions::new(),
    }
}

/// Convert a [`ProxiedResponse`] into the hyper response the H1/H2 transport
/// hands back to the client. (The H3 transport drives the body itself and does
/// not come through here.)
pub(super) fn into_response(proxied: ProxiedResponse) -> hyper::Response<ResponseBody> {
    let mut resp_builder = hyper::Response::builder().status(proxied.status);
    for (name, value) in proxied.headers.iter() {
        resp_builder = resp_builder.header(name, value);
    }
    if let Some(reason) = proxied.reason {
        resp_builder = resp_builder.extension(reason);
    }
    if proxied.from_origin {
        resp_builder = resp_builder.extension(super::OriginAnswer);
    }
    // The streaming body can't be cloned, so fall back to a fresh error
    // response if building fails (it shouldn't: status + filtered headers are
    // valid). The fallback's own build cannot fail the same way -- its status
    // and header are constants -- so the recursion is one level deep.
    if let Some(extensions) = resp_builder.extensions_mut() {
        let mut origin = proxied.extensions;
        // What was set above is this proxy's reading; the origin's own
        // extensions go under it, so neither is replaced by the other's copy.
        origin.extend(std::mem::take(extensions));
        *extensions = origin;
    }
    resp_builder.body(proxied.body).unwrap_or_else(|e| {
        error!("failed to build client response: {}", e);
        into_response(error_response(502, "failed to build response".to_string()))
    })
}

/// Why an upstream exchange failed, for the client's 502 and for the record.
#[derive(Debug)]
pub(super) struct UpstreamError {
    message: String,
    /// The parser's reason when the origin answered with a message no parser
    /// here reads: see [`unparseable_answer`].
    unparseable: Option<String>,
}

impl std::fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// A failure that is no answer the origin sent: the HTTP/3 leg's, which
/// arrives as its message alone.
impl From<String> for UpstreamError {
    fn from(message: String) -> Self {
        Self {
            message,
            unparseable: None,
        }
    }
}

/// The parser's reason, when an upstream failure is an answer the origin did
/// send and no parser here reads; `None` for one that never arrived (a refused
/// connection, a reset, a timeout).
///
/// hyper calls the first a parse error, and keeps it a kind of its own: an
/// invalid status line, an invalid or conflicting `Content-Length`. A message
/// over the parser's own size limit is a parse error too, and is not the
/// origin's: no HTTP document bounds a field section, so a refusal for size is
/// this proxy's limit and is left out.
// cite(RFC 9112 § 6.3): "If it is in a response message received by a proxy, the proxy MUST close the connection to the server, discard the received response, and send a 502 (Bad Gateway) response to the client."
pub(super) fn unparseable_answer(error: &(dyn std::error::Error + 'static)) -> Option<String> {
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(c) = cause {
        if let Some(h) = c
            .downcast_ref::<hyper::Error>()
            .filter(|h| (h.is_parse() || h.is_parse_status()) && !h.is_parse_too_large())
        {
            return Some(h.to_string());
        }
        // HTTP/2 has no parse error: the h2 client resets the stream itself
        // with PROTOCOL_ERROR when the origin's header block is malformed (a
        // connection-specific field, a pseudo-header out of place). A reset
        // the origin sent carries its own reason and is no answer of its.
        // h2 resets a field section over its size limit with the same
        // error, so that limit is set far above any HTTP/1.1 head
        // (`MAX_FIELD_SECTION_OCTETS`); a section past it is still read as
        // malformed, since the error does not say which it was.
        // cite(RFC 9113 § 8.1.1): "Malformed requests or responses that are detected MUST be treated as a stream error (Section 5.4.2) of type PROTOCOL_ERROR."
        // A field name with an uppercase letter is refused while the header
        // block is decoded, which h2 makes a connection error: every stream
        // on that connection ends with it, so the reason says the connection.
        // The size limits h2 enforces raise other reasons (ENHANCE_YOUR_CALM,
        // COMPRESSION_ERROR), so PROTOCOL_ERROR raised here is always the
        // origin's frames.
        // cite(RFC 9113 § 8.2.1): "A field name MUST NOT contain characters in the ranges 0x00-0x20, 0x41-0x5a, or 0x7f-0xff (all ranges inclusive)."
        if let Some(h) = c.downcast_ref::<h2::Error>() {
            if !h.is_library() || h.reason() != Some(h2::Reason::PROTOCOL_ERROR) {
                return None;
            }
            return Some(match h.is_reset() {
                true => "an HTTP/2 response the client side rejects as malformed (stream error PROTOCOL_ERROR)",
                false => "HTTP/2 frames from the origin the client side rejects, closing the connection that carried this request (connection error PROTOCOL_ERROR)",
            }
            .to_string());
        }
        cause = c.source();
    }
    None
}

/// Record an error transaction from inside [`exchange`] (build / upstream
/// failure), with whatever the tee had read of the request body when the
/// request was dropped.
async fn record_exchange_error(
    shared: &Arc<Shared>,
    facts: &RequestFacts,
    status: u16,
    duration_ms: u64,
    req_captured: Option<CapturedBody>,
) {
    record_error_transaction(
        shared,
        facts,
        ErrorFacts {
            status,
            duration_ms,
            req_body: req_captured,
            ..Default::default()
        },
    )
    .await;
}

/// The response-side facts of a failed exchange: everything
/// [`record_error_transaction`] cannot read from the request facts.
///
/// There are no response headers here, and there never were any to carry: every
/// caller of [`record_error_transaction`] is a path where the upstream produced
/// nothing, so the status is the whole of what the client was told. The field
/// that used to sit here was `Option<HeaderMap>` and no caller ever set it —
/// which made the empty map it defaulted to look like an origin's field section
/// to every rule that read one.
///
/// The request body is the tee's whole account of it and not only the octets
/// it kept. A failed upstream is the one exchange most likely to stop reading
/// a body early -- one whose connection was never made never reads it at all --
/// and the octets kept are neither the count, once the body outgrew the capture
/// bound, nor any sign of whether the reading finished. A record built from the
/// prefix alone said a client that declared five octets and sent five had sent
/// none, and every reader comparing the two reported the client's framing.
#[derive(Default)]
pub(super) struct ErrorFacts {
    pub status: u16,
    /// The parser's reason when the origin answered with a message nothing
    /// here reads: see [`unparseable_answer`].
    pub upstream_unparseable: Option<String>,
    pub duration_ms: u64,
    pub req_body: Option<CapturedBody>,
    pub request_body_over_limit: bool,
    pub response_body_over_limit: bool,
    /// The client went away before any answer, so no response was sent to
    /// anyone and the record has none: see [`AwaitingOrigin`].
    pub abandoned: bool,
}

/// The wait for the origin's answer, recorded if the client goes first.
///
/// hyper drops a request's future when its client closes the connection, and
/// the record was written only once the origin answered or failed: a client
/// that gave up on an origin that never answered (a timeout, a closed tab)
/// left nothing, and the run reported nothing about that request, its own
/// findings included. Dropped while still holding the request, this records
/// it with no response and `upstream_never_answered`, so the rules about the
/// request still run and none about a response does.
struct AwaitingOrigin {
    shared: Arc<Shared>,
    started: Instant,
    pending: Option<(RequestFacts, oneshot::Receiver<CapturedBody>)>,
}

impl AwaitingOrigin {
    fn facts(&self) -> &RequestFacts {
        &self.pending.as_ref().expect("held until answered").0
    }

    /// The origin answered or failed: the exchange records it from here.
    fn answered(mut self) -> (RequestFacts, oneshot::Receiver<CapturedBody>) {
        self.pending.take().expect("held until answered")
    }
}

impl Drop for AwaitingOrigin {
    fn drop(&mut self) {
        let Some((facts, body_done)) = self.pending.take() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let shared = self.shared.clone();
        let duration_ms = self.started.elapsed().as_millis() as u64;
        runtime.spawn(async move {
            record_error_transaction(
                &shared,
                &facts,
                ErrorFacts {
                    duration_ms,
                    req_body: body_done.await.ok(),
                    abandoned: true,
                    ..Default::default()
                },
            )
            .await;
        });
    }
}

/// Build a minimal `HttpTransaction` (request + response status only) and route
/// it through the full pipeline (lint → state record → capture), so error
/// exchanges are linted and enter `TransactionHistory` like any other traffic.
/// Used on the error paths where the upstream exchange never completes
/// normally. Shared by both transports and the WebSocket handshake.
///
/// The response half it builds is **this proxy's own reply** — an empty field
/// section and the request's version, because the origin wrote nothing to copy.
/// `upstream_never_answered` says so on the record, and the engine reads it: a
/// rule that needs a response is not dispatched against one the origin never
/// sent. Without that flag every "the response is missing X" rule in the
/// catalogue fired on every 502, and the party campaign then attributed each
/// one to a peer that had not spoken.
pub(super) async fn record_error_transaction(
    shared: &Arc<Shared>,
    facts: &RequestFacts,
    err: ErrorFacts,
) {
    let mut tx = assemble_transaction(
        facts,
        ResponseFacts {
            status: err.status,
            version: facts.version.clone(),
            headers: HeaderMap::new(),
            // No body was read, which is not the same as one whose reading was
            // cut short: there was nothing here to interrupt.
            body_length: None,
            body_interrupted: false,
            trailers: None,
        },
        err.duration_ms,
    );
    tx.upstream_never_answered = true;
    if err.abandoned {
        tx.response = None;
    }
    tx.upstream_unparseable = err.upstream_unparseable;
    tx.request_body_over_limit = err.request_body_over_limit;
    if let Some(c) = err.req_body {
        tx.request.body_length = Some(c.total);
        tx.request.body_interrupted = !c.complete;
        tx.request.trailers = c.trailers;
        tx.request_body = Some(c.prefix);
        tx.request_body_over_limit |= c.truncated;
        tx.request_body_malformed = c.malformed;
    }
    tx.response_body_over_limit = err.response_body_over_limit;
    // Lint, record to state, and capture — error exchanges are real traffic.
    shared.pipeline().commit(tx).await;
}

/// Record the CONNECT that opened a tunnel — or the refusal that did not.
///
/// **A tunnel request is the one message a proxy is certain to see and was the
/// one it never judged.** It arrives before any exchange, is consumed by the
/// upgrade, and produced no record at all: a capture of an HTTPS session held
/// every request that went *through* the tunnel and nothing about the request
/// that asked for it. The defects about a CONNECT's target — a missing
/// authority, a colon with no port — were unreachable in consequence, not for
/// want of traffic but because the traffic was discarded before the rules.
///
/// It shares [`record_error_transaction`]'s mechanism and not its meaning. The
/// response half here is a `200` the proxy wrote itself, exactly as a `502`
/// there is, and `upstream_never_answered` is what keeps every
/// response-reading rule off a message no origin sent. The status is not an
/// error; the authorship is the same.
pub(super) async fn record_tunnel_transaction(
    shared: &Arc<Shared>,
    facts: &RequestFacts,
    status: u16,
) {
    let mut tx = assemble_transaction(
        facts,
        ResponseFacts {
            status,
            version: facts.version.clone(),
            headers: HeaderMap::new(),
            // No body was read, which is not the same as one whose reading was
            // cut short: there was nothing here to interrupt.
            body_length: None,
            body_interrupted: false,
            trailers: None,
        },
        0,
    );
    tx.upstream_never_answered = true;
    shared.pipeline().commit(tx).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One set of request facts, enough for a transaction skeleton.
    fn test_facts() -> RequestFacts {
        RequestFacts {
            method: Method::GET,
            uri_str: "http://origin.test/chat".to_string(),
            headers: {
                let mut h = HeaderMap::new();
                h.insert("x-req", "1".parse().unwrap());
                h
            },
            version: "HTTP/1.1".to_string(),
            unforwarded: HeaderMap::new(),
            client_id: ClientIdentifier::new("127.0.0.1".parse().unwrap(), "test".to_string()),
            connection_id: Uuid::new_v4(),
            sequence_number: 7,
        }
    }

    /// A 101 is the one response whose assembly derives the upgrade facts, and
    /// this is the only place they are derived at all.
    #[test]
    fn assemble_transaction_derives_the_upgrade_facts_from_a_101() {
        let facts = test_facts();
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert("upgrade", "websocket".parse().unwrap());
        let tx = assemble_transaction(
            &facts,
            ResponseFacts {
                status: 101,
                version: "HTTP/1.1".to_string(),
                headers: resp_headers,
                body_length: Some(0),
                body_interrupted: false,
                trailers: None,
            },
            12,
        );
        assert!(tx.was_upgraded);
        assert_eq!(tx.upgrade_protocol.as_deref(), Some("websocket"));
        assert_eq!(tx.request.headers.get("x-req").unwrap(), "1");
        assert_eq!(tx.connection_id, Some(facts.connection_id));
        assert_eq!(tx.sequence_number, Some(7));
        assert_eq!(tx.timing.duration_ms, 12);
        let resp = tx.response.expect("assembled response");
        assert_eq!(resp.status, 101);
        assert_eq!(resp.body_length, Some(0));
    }

    /// The response `record_error_transaction` builds is this proxy's, and the
    /// record says so.
    ///
    /// The flag is what keeps a response-reading rule off it — see
    /// `engine.rs` — and the assertion that matters is not the flag alone but
    /// the field section beside it: an empty one that a rule would read as an
    /// origin's message that omitted everything.
    #[tokio::test]
    async fn an_error_record_says_the_upstream_never_answered() {
        let facts = test_facts();
        let mut tx = assemble_transaction(
            &facts,
            ResponseFacts {
                status: 502,
                version: facts.version.clone(),
                headers: HeaderMap::new(),
                body_length: None,
                body_interrupted: false,
                trailers: None,
            },
            3,
        );
        tx.upstream_never_answered = true;
        let resp = tx.response.as_ref().expect("a status to report");
        assert_eq!(resp.status, 502);
        assert!(resp.headers.is_empty());
        assert!(tx.upstream_never_answered);
    }

    /// A non-101 assembles with the upgrade facts at rest.
    #[test]
    fn assemble_transaction_leaves_a_plain_response_unupgraded() {
        let tx = assemble_transaction(
            &test_facts(),
            ResponseFacts {
                status: 200,
                version: "HTTP/1.1".to_string(),
                headers: HeaderMap::new(),
                body_length: None,
                body_interrupted: false,
                trailers: None,
            },
            5,
        );
        assert!(!tx.was_upgraded);
        assert_eq!(tx.upgrade_protocol, None);
        assert_eq!(tx.response.expect("assembled response").body_length, None);
    }

    #[derive(Debug)]
    struct Layer(&'static str, Option<Box<Layer>>);

    impl std::fmt::Display for Layer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::error::Error for Layer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.1.as_deref().map(|l| l as _)
        }
    }

    fn chain(messages: &[&'static str]) -> Layer {
        messages
            .iter()
            .rev()
            .fold(None, |below, m| Some(Layer(m, below.map(Box::new))))
            .expect("at least one message")
    }

    #[rstest::rstest]
    #[case::no_cause(&["client error (Connect)"], "client error (Connect)")]
    #[case::handshake_refused(
        &["client error (Connect)", "peer is incompatible: no shared cipher suite"],
        "client error (Connect): peer is incompatible: no shared cipher suite"
    )]
    #[case::wrapper_repeats_its_cause(
        &["client error (Connect)", "dns error: no such host", "no such host", "no such host"],
        "client error (Connect): dns error: no such host"
    )]
    fn with_causes_names_every_cause_once(
        #[case] messages: &[&'static str],
        #[case] expected: &str,
    ) {
        assert_eq!(with_causes(&chain(messages)), expected);
    }

    /// An origin that closes the first connection after reading the request,
    /// and answers on the next, is answered for a bodyless GET: the proxy
    /// sends it again once. A POST is not sent twice.
    /// The origin's own reason phrase reaches the client: hyper keeps a
    /// non-canonical one as an extension, and the response written to the
    /// client carries it.
    #[tokio::test]
    async fn the_origins_reason_phrase_is_kept() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 599 Whatever\r\ncontent-length: 2\r\n\r\nok")
                    .await;
            }
        });
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, _tmp, _cw) = crate::proxy::test_support::make_shared_with_cfg(
            Arc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await
        .unwrap();
        let req = Request::builder()
            .method("GET")
            .uri(format!("http://{addr}/"))
            .body(boxed_empty())
            .unwrap();
        let upstream = forward_via_hyper(&shared, req, &HeaderMap::new())
            .await
            .expect("a response");
        let reason = upstream
            .extensions()
            .get::<hyper::ext::ReasonPhrase>()
            .cloned();
        assert_eq!(
            reason.as_ref().map(|r| r.as_bytes()),
            Some(&b"Whatever"[..])
        );
        let out = into_response(ProxiedResponse {
            status: 599,
            headers: HeaderMap::new(),
            body: boxed_full(Bytes::new()),
            reason,
            from_origin: true,
            extensions: hyper::http::Extensions::new(),
        });
        assert_eq!(
            out.extensions()
                .get::<hyper::ext::ReasonPhrase>()
                .map(|r| r.as_bytes()),
            Some(&b"Whatever"[..])
        );
    }

    /// A legal response with more field lines than hyper's default allows is
    /// forwarded, not refused: no HTTP document bounds the count.
    #[tokio::test]
    async fn a_response_with_many_field_lines_is_forwarded() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let mut head = b"HTTP/1.1 200 OK\r\n".to_vec();
                for i in 0..150 {
                    head.extend_from_slice(format!("set-cookie: c{i}=v\r\n").as_bytes());
                }
                head.extend_from_slice(b"content-length: 2\r\n\r\nok");
                let _ = sock.write_all(&head).await;
            }
        });
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, _tmp, _cw) = crate::proxy::test_support::make_shared_with_cfg(
            Arc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await
        .unwrap();
        let req = Request::builder()
            .method("GET")
            .uri(format!("http://{addr}/"))
            .body(boxed_empty())
            .unwrap();
        let response = forward_via_hyper(&shared, req, &HeaderMap::new())
            .await
            .expect("a legal response is forwarded");
        assert_eq!(response.headers().get_all("set-cookie").iter().count(), 150);
    }

    /// An answer the origin sent and no parser here reads carries the
    /// parser's reason; a connection refused before any answer carries none.
    #[tokio::test]
    async fn an_unparseable_answer_is_told_from_no_answer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\ncontent-length: 6\r\n\r\nhello!",
                    )
                    .await;
            }
        });
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, _tmp, _cw) = crate::proxy::test_support::make_shared_with_cfg(
            Arc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await
        .unwrap();
        for (uri, unparseable) in [
            (format!("http://{addr}/"), true),
            ("http://127.0.0.1:1/".to_string(), false),
        ] {
            let req = Request::builder()
                .method("GET")
                .uri(&uri)
                .body(boxed_empty())
                .unwrap();
            let error = forward_via_hyper(&shared, req, &HeaderMap::new())
                .await
                .expect_err("neither is a response this proxy can forward");
            assert_eq!(error.unparseable.is_some(), unparseable, "{uri}: {error}");
        }
    }

    /// A client that gives up while the origin has not answered used to leave
    /// no record; the exchange is recorded with no response, and the request's
    /// own facts are kept.
    #[tokio::test]
    async fn a_request_the_client_abandoned_is_recorded_without_a_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // Accept and hold the connection, answering nothing.
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, cw) = crate::proxy::test_support::make_shared_with_cfg(
            Arc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await
        .unwrap();
        let (body, body_done) = tee_body::tee(boxed_empty(), 1024);
        let mut facts = test_facts();
        facts.uri_str = format!("http://{addr}/hang");
        let req = ProxiedRequest {
            facts,
            uri: format!("http://{addr}/hang").parse().unwrap(),
            body,
            body_done,
            interim: None,
            extensions: hyper::http::Extensions::new(),
        };
        let abandoned = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            exchange(req, &shared, Instant::now()),
        )
        .await;
        assert!(abandoned.is_err(), "the origin answered nothing");

        let mut recorded = Vec::new();
        for _ in 0..50 {
            cw.flush().await.unwrap();
            recorded = crate::capture::load_capture_records(&tmp).await.unwrap();
            if !recorded.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let [crate::capture::CaptureRecord::HttpTransaction(tx)] = recorded.as_slice() else {
            panic!("one transaction, got {}", recorded.len());
        };
        assert!(tx.response.is_none());
        assert!(tx.upstream_never_answered);
        assert_eq!(tx.request.uri, format!("http://{addr}/hang"));
        assert_eq!(tx.request.headers.get("x-req").unwrap(), "1");
    }

    /// A TLS origin speaking HTTP/2 from raw frames, answering each request's
    /// HEADERS with `answer(stream_id)`.
    async fn spawn_raw_h2_origin(answer: fn(u32) -> Vec<u8>) -> (std::net::SocketAddr, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (ca_pem, leaf, key) = crate::proxy::test_support::test_certs();
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![leaf], key)
            .unwrap();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let Ok(mut stream) = acceptor.accept(sock).await else {
                    continue;
                };
                tokio::spawn(async move {
                    let mut preface = [0u8; 24];
                    if stream.read_exact(&mut preface).await.is_err() {
                        return;
                    }
                    let _ = stream.write_all(&h2_frame(4, 0, 0, &[])).await;
                    let mut head = [0u8; 9];
                    while stream.read_exact(&mut head).await.is_ok() {
                        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
                        let mut payload = vec![0u8; len];
                        if stream.read_exact(&mut payload).await.is_err() {
                            return;
                        }
                        let id =
                            u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
                        let reply = match (head[3], head[4] & 1) {
                            (4, 0) => h2_frame(4, 1, 0, &[]),
                            (1, _) => answer(id),
                            _ => continue,
                        };
                        if stream.write_all(&reply).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (addr, ca_pem)
    }

    fn h2_frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut frame = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        frame.extend([kind, flags]);
        frame.extend(stream.to_be_bytes());
        frame.extend(payload);
        frame
    }

    /// A literal header field, not indexed, with a new name and no Huffman.
    fn hpack_literal(name: &[u8], value: &[u8]) -> Vec<u8> {
        let mut field = vec![0, name.len() as u8];
        field.extend(name);
        field.push(value.len() as u8);
        field.extend(value);
        field
    }

    /// DATA summing to other than the `content-length` is a malformed HTTP/2
    /// message found after the head was forwarded: it was recorded as a
    /// connection that dropped, and is now the origin's broken framing.
    #[tokio::test]
    async fn an_http2_body_disagreeing_with_its_length_is_the_origins_framing() {
        let (addr, ca_pem) = spawn_raw_h2_origin(|id| {
            let mut block = vec![0x88];
            block.extend(hpack_literal(b"content-type", b"text/plain"));
            block.extend(hpack_literal(b"content-length", b"5"));
            let mut frames = h2_frame(1, 0x4, id, &block);
            frames.extend(h2_frame(0, 0x1, id, b"ok"));
            frames
        })
        .await;
        let mut temp = crate::temp_files::TempFiles::new();
        let ca_path = temp.path("lint_h2_length_ca", "pem");
        tokio::fs::write(&ca_path, ca_pem.as_bytes()).await.unwrap();
        let mut cfg = crate::config::Config::default();
        cfg.general.upstream_extra_ca_certs = vec![ca_path.to_string_lossy().to_string()];
        let (shared, tmp, cw) =
            crate::proxy::test_support::make_shared_with_cfg(Arc::new(cfg), None, &mut temp)
                .await
                .unwrap();
        let (body, body_done) = tee_body::tee(boxed_empty(), 1024);
        let mut facts = test_facts();
        facts.uri_str = format!("https://{addr}/");
        let req = ProxiedRequest {
            facts,
            uri: format!("https://{addr}/").parse().unwrap(),
            body,
            body_done,
            interim: None,
            extensions: hyper::http::Extensions::new(),
        };
        let resp = into_response(exchange(req, &shared, Instant::now()).await);
        assert_eq!(resp.status(), 200);
        assert!(resp.into_body().collect().await.is_err());

        let mut recorded = Vec::new();
        for _ in 0..50 {
            cw.flush().await.unwrap();
            recorded = crate::capture::load_capture_records(&tmp).await.unwrap();
            if !recorded.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let [crate::capture::CaptureRecord::HttpTransaction(tx)] = recorded.as_slice() else {
            panic!("one transaction, got {}", recorded.len());
        };
        assert!(tx.response_body_malformed.is_some(), "{tx:?}");
    }

    /// HTTP/2 has no parse error, so a malformed header block was a 502 with
    /// no reason, blamed on nobody: the h2 client's own PROTOCOL_ERROR reset is
    /// the origin's malformed answer, and a reset the origin sent is not.
    #[rstest::rstest]
    #[case::connection_field(true, |id| {
        let mut block = vec![0x88]; // :status 200
        block.extend(hpack_literal(b"connection", b"close"));
        h2_frame(1, 0x5, id, &block)
    })]
    #[case::origin_resets(false, |id| h2_frame(3, 0, id, &1u32.to_be_bytes()))]
    #[case::uppercase_name(true, |id| {
        let mut block = vec![0x88];
        block.extend(hpack_literal(b"X-Up", b"1"));
        h2_frame(1, 0x5, id, &block)
    })]
    #[case::origin_goes_away(false, |_| {
        let mut payload = 0u32.to_be_bytes().to_vec();
        payload.extend(1u32.to_be_bytes()); // PROTOCOL_ERROR, the origin's own
        h2_frame(7, 0, 0, &payload)
    })]
    #[case::large_but_legal(false, |id| {
        // One 3900-octet field added to the dynamic table, then named again
        // by its index: a section over 16 KiB in a frame of 4 KiB.
        let mut block = vec![0x88, 0x40, 5];
        block.extend(b"x-big");
        block.extend([0x7f, 0xad, 0x1d]); // 127 + 3757 = 3884
        block.extend(std::iter::repeat_n(b'a', 3884));
        block.extend([0xbe; 5]);
        let mut frames = h2_frame(1, 0x4, id, &block);
        frames.extend(h2_frame(0, 0x1, id, b""));
        frames
    })]
    #[tokio::test]
    async fn a_malformed_http2_answer_is_told_from_a_reset(
        #[case] malformed: bool,
        #[case] answer: fn(u32) -> Vec<u8>,
    ) {
        let (addr, ca_pem) = spawn_raw_h2_origin(answer).await;
        let mut temp = crate::temp_files::TempFiles::new();
        let ca_path = temp.path("lint_h2_malformed_ca", "pem");
        tokio::fs::write(&ca_path, ca_pem.as_bytes()).await.unwrap();
        let mut cfg = crate::config::Config::default();
        cfg.general.upstream_extra_ca_certs = vec![ca_path.to_string_lossy().to_string()];
        let (shared, _tmp, _cw) =
            crate::proxy::test_support::make_shared_with_cfg(Arc::new(cfg), None, &mut temp)
                .await
                .unwrap();
        let req = Request::builder()
            .method("GET")
            .uri(format!("https://{addr}/"))
            .body(boxed_empty())
            .unwrap();
        match forward_via_hyper(&shared, req, &HeaderMap::new()).await {
            Ok(resp) => assert!(!malformed, "forwarded {}", resp.status()),
            Err(error) => assert_eq!(error.unparseable.is_some(), malformed, "{error}"),
        }
    }

    #[rstest::rstest]
    #[case::get_is_retried("GET", true)]
    #[case::post_is_not("POST", false)]
    #[tokio::test]
    async fn a_connection_closed_before_the_response_retries_an_idempotent_request(
        #[case] method: &str,
        #[case] answered: bool,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = accepted.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let n = seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                if n == 0 {
                    // Read the request, answer nothing, close.
                    drop(sock);
                    continue;
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                    .await;
            }
        });

        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, _tmp, _cw) = crate::proxy::test_support::make_shared_with_cfg(
            Arc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await
        .unwrap();
        let req = Request::builder()
            .method(method)
            .uri(format!("http://{addr}/"))
            .body(boxed_empty())
            .unwrap();
        let result = forward_via_hyper(&shared, req, &HeaderMap::new()).await;
        assert_eq!(result.is_ok(), answered, "{:?}", result.as_ref().err());
        let expected_connections = if answered { 2 } else { 1 };
        assert_eq!(
            accepted.load(std::sync::atomic::Ordering::SeqCst),
            expected_connections
        );
    }

    /// A field the origin names on its second `Connection` line is this hop's
    /// as much as one named on the first, and is not relayed.
    #[test]
    fn a_field_named_on_a_second_connection_line_is_not_relayed() {
        let mut headers = HeaderMap::new();
        headers.append(hyper::header::CONNECTION, "close".parse().unwrap());
        headers.append(hyper::header::CONNECTION, "X-Internal".parse().unwrap());
        headers.insert("x-internal", "secret".parse().unwrap());
        headers.insert("x-public", "kept".parse().unwrap());
        let out = filter_response_headers(&headers, 200);
        assert!(out.get("x-internal").is_none(), "{out:?}");
        assert!(out.get("connection").is_none(), "{out:?}");
        assert_eq!(out.get("x-public").unwrap(), "kept");
    }

    /// The shared error reply names its media type; see the builder's doc for
    /// why a linting proxy must not answer without one.
    #[tokio::test]
    async fn error_response_carries_status_content_type_and_message() {
        let proxied = error_response(502, "upstream error: nope".to_string());
        assert_eq!(proxied.status, 502);
        assert_eq!(
            proxied.headers.get(hyper::header::CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        let resp = into_response(proxied);
        assert_eq!(resp.status().as_u16(), 502);
        assert_eq!(
            resp.headers().get(hyper::header::CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"upstream error: nope");
    }

    #[rstest::rstest]
    #[case("http://example.com/x", Some("example.com"))]
    #[case("http://example.com:8080/x", Some("example.com:8080"))]
    #[case("https://user:pass@example.com/x", Some("example.com"))]
    #[case("/x", None)]
    fn forwarded_host_is_the_target_authority_without_userinfo(
        #[case] target: &str,
        #[case] expected: Option<&str>,
    ) {
        let uri: Uri = target.parse().unwrap();
        assert_eq!(
            forwarded_host(&uri).as_ref().map(|v| v.to_str().unwrap()),
            expected
        );
    }

    /// Cookie crumbs an HTTP/2 or HTTP/3 client split are joined into one
    /// field before the request is forwarded; an HTTP/1.1 client's second
    /// `Cookie` line is its own and is forwarded as written.
    #[rstest::rstest]
    #[case::http2("HTTP/2.0", &["a=1; b=2"])]
    #[case::http3("HTTP/3.0", &["a=1; b=2"])]
    #[case::http1("HTTP/1.1", &["a=1", "b=2"])]
    #[tokio::test]
    async fn split_cookies_are_joined_for_the_origin(
        #[case] version: &str,
        #[case] forwarded: &[&str],
    ) -> anyhow::Result<()> {
        let cfg = Arc::new(crate::config::Config::default());
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, _tmp, _cw) =
            crate::proxy::test_support::make_shared_with_cfg(cfg, None, &mut temp).await?;
        let mut headers = HeaderMap::new();
        headers.append("cookie", "a=1".parse()?);
        headers.append("x-between", "1".parse()?);
        headers.append("cookie", "b=2".parse()?);
        let uri: Uri = "http://example.com/".parse()?;
        let req =
            upstream_request_builder(&Method::GET, &uri, &headers, version, &shared).body(())?;
        let got: Vec<&str> = req
            .headers()
            .get_all("cookie")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(got, forwarded);
        assert_eq!(req.headers().get("x-between").unwrap(), "1");
        Ok(())
    }

    /// A client whose `TE` lists `trailers`, in whatever case and among
    /// whatever codings, has the origin sent `TE: trailers` and nothing else of
    /// its `TE`; one that lists no `trailers` has the origin sent no `TE`.
    #[rstest::rstest]
    #[case::trailers(&["trailers"], Some("trailers"))]
    #[case::among_codings(&["gzip;q=0.5, Trailers"], Some("trailers"))]
    #[case::second_line(&["deflate", "trailers"], Some("trailers"))]
    #[case::codings_only(&["gzip, deflate"], None)]
    #[case::none(&[], None)]
    #[tokio::test]
    async fn a_client_keeping_trailers_has_the_origin_told(
        #[case] te: &[&str],
        #[case] forwarded: Option<&str>,
    ) -> anyhow::Result<()> {
        let cfg = Arc::new(crate::config::Config::default());
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, _tmp, _cw) =
            crate::proxy::test_support::make_shared_with_cfg(cfg, None, &mut temp).await?;
        let mut headers = HeaderMap::new();
        for line in te {
            headers.append("te", line.parse()?);
        }
        let uri: Uri = "https://example.com/".parse()?;
        let req = build_upstream_request(
            &Method::POST,
            &uri,
            &headers,
            "HTTP/2.0",
            boxed_empty(),
            &shared,
        )?;
        let got: Vec<&str> = req
            .headers()
            .get_all("te")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(got, forwarded.into_iter().collect::<Vec<_>>());
        Ok(())
    }

    /// An HTTP/1.1 origin is sent `TE: trailers` with its connection option,
    /// so the next hop knows not to forward it.
    #[tokio::test]
    async fn an_http_1_origin_is_sent_te_with_its_connection_option() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let origin = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await?;
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut buf).await?;
                anyhow::ensure!(n > 0, "EOF before the head");
                head.extend_from_slice(&buf[..n]);
            }
            sock.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await?;
            Ok(String::from_utf8_lossy(&head).to_ascii_lowercase())
        });
        let cfg = Arc::new(crate::config::Config::default());
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, _tmp, _cw) =
            crate::proxy::test_support::make_shared_with_cfg(cfg, None, &mut temp).await?;
        let mut headers = HeaderMap::new();
        headers.insert("te", "trailers, gzip".parse()?);
        let uri: Uri = format!("http://{addr}/").parse()?;
        let req = build_upstream_request(
            &Method::GET,
            &uri,
            &headers,
            "HTTP/1.1",
            boxed_empty(),
            &shared,
        )?;
        let response = forward_via_hyper(&shared, req, &headers).await;
        assert!(response.is_ok());
        let head = origin.await??;
        assert!(head.contains("\r\nte: trailers\r\n"), "{head}");
        assert!(head.contains("\r\nconnection: te\r\n"), "{head}");
        Ok(())
    }

    /// A client's `Host` naming another authority than its absolute-form target
    /// does not reach the origin: the forwarded request carries one `Host`, the
    /// target's, and a request that sent none is left for the client connection.
    #[tokio::test]
    async fn a_forwarded_request_carries_the_host_its_target_names() -> anyhow::Result<()> {
        let cfg = Arc::new(crate::config::Config::default());
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, _cw) =
            crate::proxy::test_support::make_shared_with_cfg(cfg, None, &mut temp).await?;
        let uri: Uri = "http://example.com:8080/x".parse()?;

        let mut headers = HeaderMap::new();
        headers.append("host", "other.example".parse()?);
        headers.append("host", "third.example".parse()?);
        headers.insert("x-app", "1".parse()?);
        let req =
            upstream_request_builder(&Method::GET, &uri, &headers, "HTTP/1.1", &shared).body(())?;
        let hosts: Vec<_> = req.headers().get_all("host").iter().collect();
        assert_eq!(hosts, ["example.com:8080"]);
        assert_eq!(req.headers().get("x-app").unwrap(), "1");

        let mut headers = HeaderMap::new();
        headers.insert("x-app", "1".parse()?);
        let req =
            upstream_request_builder(&Method::GET, &uri, &headers, "HTTP/1.1", &shared).body(())?;
        assert!(req.headers().get("host").is_none());

        let _ = tokio::fs::remove_file(&tmp).await;
        Ok(())
    }

    /// A 101 keeps the two fields its upgrade travels in and loses, like every
    /// other response, what the origin meant for this hop alone.
    #[test]
    fn filter_response_headers_keeps_a_101_upgrade_and_strips_the_rest_of_the_hop() {
        let mut headers = HeaderMap::new();
        headers.insert("connection", "Upgrade, X-Hop".parse().unwrap());
        headers.insert("upgrade", "websocket".parse().unwrap());
        headers.insert("x-hop", "1".parse().unwrap());
        headers.insert("keep-alive", "timeout=5".parse().unwrap());
        headers.insert("sec-websocket-accept", "abc".parse().unwrap());

        let kept = filter_response_headers(&headers, 101);
        assert_eq!(kept.get("upgrade").unwrap(), "websocket");
        assert_eq!(kept.get("connection").unwrap(), "upgrade");
        assert!(kept.contains_key("sec-websocket-accept"));
        assert!(!kept.contains_key("x-hop"));
        assert!(!kept.contains_key("keep-alive"));

        let stripped = filter_response_headers(&headers, 200);
        assert!(!stripped.contains_key("connection"));
        assert!(!stripped.contains_key("upgrade"));
        assert!(stripped.contains_key("sec-websocket-accept"));
    }

    /// Which framing fields reach the client, by what the origin framed with
    /// and the version of the connection the client is on.
    #[rstest::rstest]
    #[case::no_transfer_coding(&[("content-length", "2")], "HTTP/1.1", None, Some("2"))]
    #[case::chunked(&[("transfer-encoding", "chunked")], "HTTP/1.1", None, None)]
    #[case::gzip_under_chunked(&[("transfer-encoding", "gzip, chunked")], "HTTP/1.1", Some("gzip, chunked"), None)]
    #[case::two_lines(&[("transfer-encoding", "deflate"), ("transfer-encoding", "Chunked")], "HTTP/1.1", Some("deflate, chunked"), None)]
    #[case::parameters_kept(&[("transfer-encoding", "x-custom;a=1, chunked")], "HTTP/1.1", Some("x-custom;a=1, chunked"), None)]
    #[case::length_beside(&[("content-length", "9"), ("transfer-encoding", "gzip, chunked")], "HTTP/1.1", Some("gzip, chunked"), None)]
    #[case::http_1_0_client(&[("transfer-encoding", "gzip, chunked")], "HTTP/1.0", None, None)]
    #[case::http_2_client(&[("transfer-encoding", "gzip, chunked")], "HTTP/2.0", None, None)]
    #[case::http_3_client(&[("content-length", "9"), ("transfer-encoding", "gzip, chunked")], "HTTP/3.0", None, None)]
    fn a_forwarded_response_is_reframed(
        #[case] upstream: &[(&str, &str)],
        #[case] client_version: &str,
        #[case] transfer_encoding: Option<&str>,
        #[case] content_length: Option<&str>,
    ) {
        let mut headers = HeaderMap::new();
        for (name, value) in upstream {
            headers.append(
                hyper::header::HeaderName::from_bytes(name.as_bytes()).expect("a test name"),
                value.parse().expect("a test value"),
            );
        }
        let out = reframed_response_headers(
            filter_response_headers(&headers, 200),
            &headers,
            client_version,
        );
        let get = |name| out.get(name).map(|v| v.to_str().expect("ascii"));
        assert_eq!(get("transfer-encoding"), transfer_encoding);
        assert_eq!(get("content-length"), content_length);
    }

    /// What the client reads: the forwarded codings framed once by `chunked`,
    /// and no `chunked` on any other field line. hyper's server, handed a
    /// `Transfer-Encoding` lacking it, wrote `connection: close, chunked`.
    #[tokio::test]
    async fn a_forwarded_transfer_coding_is_framed_once_on_the_wire() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut origin = HeaderMap::new();
        origin.insert("transfer-encoding", "gzip, chunked".parse().unwrap());
        origin.insert("content-type", "text/plain".parse().unwrap());
        let headers =
            reframed_response_headers(filter_response_headers(&origin, 200), &origin, "HTTP/1.1");
        let (mut client, server) = tokio::io::duplex(4096);
        let service = hyper::service::service_fn(move |_req| {
            let mut resp = hyper::Response::new(http_body_util::Full::new(
                bytes::Bytes::from_static(b"\x1f\x8b"),
            ));
            *resp.headers_mut() = headers.clone();
            async move { Ok::<_, std::convert::Infallible>(resp) }
        });
        tokio::spawn(async move {
            let _ = super::super::client_side_builder()
                .serve_connection(hyper_util::rt::TokioIo::new(server), service)
                .await;
        });
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut read = Vec::new();
        client.read_to_end(&mut read).await.unwrap();
        let text = String::from_utf8_lossy(&read).to_ascii_lowercase();
        let head = text.split("\r\n\r\n").next().unwrap_or_default();
        assert!(
            head.contains("\r\ntransfer-encoding: gzip, chunked\r\n"),
            "{head:?}"
        );
        assert_eq!(head.matches("chunked").count(), 1, "{head:?}");
    }

    /// The origin is asked in the version an HTTP/1.x client spoke: an HTTP/1.0
    /// request sent on as HTTP/1.1 drew an answer only an HTTP/1.1 client may be
    /// sent.
    #[rstest::rstest]
    #[case::http_1_0("HTTP/1.0", "GET /line HTTP/1.0")]
    #[case::http_1_1("HTTP/1.1", "GET /line HTTP/1.1")]
    #[tokio::test]
    async fn the_origin_is_asked_in_the_clients_http_1_version(
        #[case] version: &str,
        #[case] line: &str,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let first = head.lines().next().unwrap_or_default().to_string();
                let answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{first}",
                    first.len()
                );
                let _ = sock.write_all(answer.as_bytes()).await;
            }
        });
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, _tmp, _cw) = crate::proxy::test_support::make_shared_with_cfg(
            Arc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await
        .unwrap();
        let (body, body_done) = tee_body::tee(boxed_empty(), 1024);
        let mut facts = test_facts();
        facts.version = version.to_string();
        facts.uri_str = format!("http://{addr}/line");
        let req = ProxiedRequest {
            facts,
            uri: format!("http://{addr}/line").parse().unwrap(),
            body,
            body_done,
            interim: None,
            extensions: hyper::http::Extensions::new(),
        };
        let out = exchange(req, &shared, Instant::now()).await;
        let echoed = out.body.collect().await.unwrap().to_bytes();
        assert_eq!(String::from_utf8_lossy(&echoed), line);
    }

    /// An origin's gzip beneath chunked is relayed to an HTTP/1.1 client, which
    /// is told of it, and refused with a 502 for a client whose connection
    /// cannot carry the field. The record keeps the origin's whole message
    /// either way. A HEAD has no content to mislabel and is relayed.
    #[rstest::rstest]
    #[case::http_1_1("GET", "HTTP/1.1", 200)]
    #[case::http_1_0("GET", "HTTP/1.0", 502)]
    #[case::http_2("GET", "HTTP/2.0", 502)]
    #[case::http_3("GET", "HTTP/3.0", 502)]
    #[case::head_over_http_2("HEAD", "HTTP/2.0", 200)]
    #[tokio::test]
    async fn a_coding_the_client_cannot_be_told_of_is_refused(
        #[case] method: &str,
        #[case] version: &str,
        #[case] answered: u16,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let head_only = method == "HEAD";
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let mut answer = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ntransfer-encoding: gzip, chunked\r\n\r\n".to_vec();
                if !head_only {
                    answer.extend_from_slice(b"4\r\n\x1f\x8b\x08\x00\r\n0\r\n\r\n");
                }
                let _ = sock.write_all(&answer).await;
            }
        });
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, cw) = crate::proxy::test_support::make_shared_with_cfg(
            Arc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await
        .unwrap();
        let (body, body_done) = tee_body::tee(boxed_empty(), 1024);
        let mut facts = test_facts();
        facts.method = method.parse().unwrap();
        facts.version = version.to_string();
        facts.uri_str = format!("http://{addr}/coded");
        let req = ProxiedRequest {
            facts,
            uri: format!("http://{addr}/coded").parse().unwrap(),
            body,
            body_done,
            interim: None,
            extensions: hyper::http::Extensions::new(),
        };
        let out = exchange(req, &shared, Instant::now()).await;
        assert_eq!(out.status, answered);
        let _ = out.body.collect().await;

        let mut recorded = Vec::new();
        for _ in 0..50 {
            cw.flush().await.unwrap();
            recorded = crate::capture::load_capture_records(&tmp).await.unwrap();
            if !recorded.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let [crate::capture::CaptureRecord::HttpTransaction(tx)] = recorded.as_slice() else {
            panic!("one transaction, got {}", recorded.len());
        };
        let response = tx.response.as_ref().expect("the origin's answer");
        assert_eq!(response.status, 200);
        assert_eq!(
            response.headers.get("transfer-encoding").unwrap(),
            "gzip, chunked"
        );
        assert!(!response.body_interrupted);
        assert_eq!(response.body_length, Some(if head_only { 0 } else { 4 }));
        assert_eq!(tx.withheld_from_client.is_some(), answered == 502);
    }
}
