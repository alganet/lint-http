// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! The HTTP/3 (QUIC) *upstream* leg: forwarding a proxied request to an origin
//! over HTTP/3 instead of the hyper H1/H2 client.
//!
//! This is the outbound mirror of the client-facing H3 server in
//! [`super::http3`]. A single shared quinn client [`Endpoint`] (one UDP bind,
//! ALPN `h3`, the same native roots as the H1/H2 path) opens QUIC connections
//! and pools them per origin, sends the request with the hop-by-hop-stripped
//! header section [`super::exchange`] already built, and adapts the h3 response
//! stream back into a [`ResponseBody`] so the shared tee/commit machinery
//! downstream is reused unchanged.
//!
//! *Which* origins get here at all is not decided in this file:
//! [`super::h3_policy`] states that policy, and this file owns the pool — its
//! fourth stage — because that stage decides between live connections.
//!
//! # Field discipline (RFC 9114 §4.2)
//! An intermediary transforming a message to HTTP/3 MUST remove
//! connection-specific fields (Connection, Keep-Alive, Upgrade,
//! Transfer-Encoding, Proxy-*); a field section that carries one is *malformed*.
//! This path does not build its own header map — it forwards the request
//! [`super::exchange::build_upstream_request`] already stripped via the shared
//! hop-by-hop set (which covers exactly those fields), so the H3 request section
//! is well-formed by construction. Pseudo-headers (`:method`/`:scheme`/
//! `:path`/`:authority`) are derived by the h3 crate from the request's method
//! and absolute URI; the URI's scheme is forced to `https` here because there is
//! no plaintext HTTP/3.

use std::collections::HashMap;
use std::future::poll_fn;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use h3::quic::RecvStream;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame};
use hyper::http::uri::{PathAndQuery, Scheme};
use hyper::{Request, Response, Uri, Version};
use parking_lot::Mutex;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use tracing::warn;
use uuid::Uuid;

use crate::config::Config;
use crate::h3_instrument::InstrumentedConnection;
use crate::protocol_event::{MessageDirection, ProtocolEvent, ProtocolEventKind};

use super::h3_policy::{H3Failure, H3Policy, H3Route};
use super::{BoxError, ClientBody, ResponseBody, Shared};

/// Handle to the spawned request-body pump: it returns the bytes actually sent
/// and any (post-response-head-benign) send error, or a body-read error.
type PumpHandle = tokio::task::JoinHandle<Result<(u64, Option<anyhow::Error>), anyhow::Error>>;

/// The clonable request-sender handle for a pooled h3 connection. `SendRequest`
/// is `Clone` (an internal refcount keeps the connection open while any clone
/// lives), so one pooled connection multiplexes many concurrent request streams.
type H3Send = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

/// A live, pooled HTTP/3 connection to one origin, reused across requests
/// (RFC 9114 §3.3: SHOULD NOT open more than one connection to a given endpoint).
/// Held behind an `Arc`: the pool keeps one strong ref, and each in-flight
/// response body keeps another, so eviction never tears down a connection whose
/// response is still streaming — the driver is aborted only when the last ref
/// drops.
struct PooledConn {
    send: H3Send,
    driver: tokio::task::JoinHandle<()>,
    last_used: Mutex<Instant>,
    /// This upstream connection's own id, distinct from any client connection.
    /// Origin-sent control-frame events (SETTINGS/MAX_PUSH_ID/GOAWAY) are
    /// recorded under it so they never conflate with a client leg's history.
    /// The sink emits on a copy of this id; the field is read only by the
    /// test-only [`Self::pooled_connection_id`] accessor.
    #[cfg_attr(not(test), allow(dead_code))]
    connection_id: Uuid,
}

impl Drop for PooledConn {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// Shared HTTP/3 upstream client: one quinn client endpoint, the pool of live
/// connections it opened, and the [`H3Policy`] that decides which origins are
/// reached over H3 at all.
pub(super) struct H3UpstreamClient {
    endpoint: quinn::Endpoint,
    /// Stages 1–3 of the selection policy — allow/deny, discovery, negative
    /// cache — and the failure taxonomy this file raises. Owned here, decided
    /// in [`super::h3_policy`].
    policy: H3Policy,
    /// Bound on the connect + handshake.
    connect_timeout: Duration,
    /// Bound on the response head (first origin byte) once the request is sent —
    /// application think-time, kept separate from (and looser than) the connect
    /// budget so a slow-but-healthy origin isn't dropped.
    response_timeout: Duration,
    /// Connection pool: origin authority → live reusable connection. Stage 4 of
    /// the policy, kept here rather than in [`super::h3_policy`] because it
    /// decides between live quinn connections and their driver tasks.
    ///
    /// A `parking_lot::Mutex`, matching the stores in `lint-http-core` and the
    /// two caches in [`super::h3_policy`]. It was a `std::sync::Mutex` behind
    /// `.lock().unwrap()`, and the unwrap is the part that mattered: a panic
    /// anywhere under this lock poisons it, and every later acquisition panics
    /// too. A single bad request would have taken H3 upstream down for the life
    /// of the process, with each subsequent request re-panicking on a lock
    /// rather than on anything wrong with itself.
    ///
    /// parking_lot does not poison, so the failure mode after such a panic is a
    /// possibly-stale entry instead of a dead subsystem. For a connection pool
    /// that is the right trade: every entry is already evictable and
    /// revalidated on use.
    pool: Mutex<HashMap<String, Arc<PooledConn>>>,
    /// Idle window after which a pooled connection is evicted.
    pool_idle: Duration,
    /// Maximum pooled connections; LRU-evicted past this.
    pool_max: usize,
}

impl H3UpstreamClient {
    /// Build the client when `h3_upstream_enabled`, else return `None`. Uses the
    /// caller's native `roots` (so the trust store loads once) augmented with any
    /// `h3_upstream_extra_ca_certs` private CAs, and binds a single UDP endpoint.
    pub(super) fn build(
        cfg: &Config,
        roots: &rustls::RootCertStore,
    ) -> anyhow::Result<Option<Self>> {
        if !cfg.general.h3_upstream_enabled {
            return Ok(None);
        }

        // Clone the shared native roots and layer any configured private CAs on
        // top; rustls freezes the root set into the verifier at build time.
        let mut roots = roots.clone();
        for path in &cfg.general.h3_upstream_extra_ca_certs {
            let certs: Vec<CertificateDer> = CertificateDer::pem_file_iter(path)
                .map_err(|e| anyhow::anyhow!("h3_upstream_extra_ca_certs {path}: {e}"))?
                .collect::<Result<_, _>>()
                .map_err(|e| anyhow::anyhow!("h3_upstream_extra_ca_certs {path}: {e}"))?;
            for cert in certs {
                roots.add(cert).ok();
            }
        }

        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];

        let quic_client = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|e| anyhow::anyhow!("h3 upstream QUIC client config: {e}"))?;
        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_client));
        // Bound idle QUIC connections (P1 opens one per request; P4 pools them)
        // so a stranded connection winds down instead of lingering.
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(Duration::from_secs(30)).expect("30s idle timeout fits"),
        ));
        client_config.transport_config(Arc::new(transport));

        // The default binds the IPv6 wildcard, not the IPv4 one, because quinn
        // makes a v6 endpoint dual-stack on purpose: it clears `only_v6` on the
        // socket, and maps an IPv4 peer to a v4-mapped address before dialing.
        // A v4 endpoint has no such reverse path -- it *rejects* a v6 peer
        // outright -- so binding v4 silently loses every origin whose first
        // resolved address is AAAA, which on a dual-stack host is most of the
        // ones worth speaking H3 to.
        //
        // A host with IPv6 compiled out cannot bind `[::]` at all, so that case
        // falls back to the v4 wildcard and `lookup_endpoint` then filters the
        // resolved addresses to what this endpoint can actually reach.
        let mut endpoint = match cfg.general.h3_upstream_bind.as_deref() {
            Some(configured) => {
                let bind: SocketAddr = configured
                    .parse()
                    .map_err(|e| anyhow::anyhow!("h3_upstream_bind: {e}"))?;
                quinn::Endpoint::client(bind)?
            }
            None => match quinn::Endpoint::client(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))) {
                Ok(ep) => ep,
                Err(e) => {
                    warn!(error = %e, "h3 upstream: no IPv6 socket; binding IPv4 only, \
                          IPv6-only origins will not be reachable over H3");
                    quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))?
                }
            },
        };
        endpoint.set_default_client_config(client_config);

        Ok(Some(Self {
            endpoint,
            policy: H3Policy::from_config(cfg),
            connect_timeout: Duration::from_millis(cfg.general.h3_upstream_connect_timeout_ms),
            response_timeout: Duration::from_millis(cfg.general.h3_upstream_response_timeout_ms),
            pool: Mutex::new(HashMap::new()),
            pool_idle: Duration::from_millis(cfg.general.h3_upstream_pool_idle_ms),
            pool_max: cfg.general.h3_upstream_pool_max.max(1),
        }))
    }

    /// The selection policy this client routes by — allow/deny, Alt-Svc
    /// discovery and the negative cache. The exchange consults it before
    /// deciding to call [`Self::forward`], and feeds `Alt-Svc` back into it.
    pub(super) fn policy(&self) -> &H3Policy {
        &self.policy
    }

    /// Open a fresh QUIC connection to the route's endpoint (validated for the
    /// origin authority) and spawn its driver, bounded by the connect timeout.
    /// The connection is instrumented so the origin's control-stream frames are
    /// observed and emitted as `Server`-tagged events under a freshly-minted
    /// upstream `connection_id`, routed through `shared`'s protocol-event
    /// pipeline (via a weak ref, so the pool never keeps `Shared` alive).
    ///
    /// Observable set: the H3 control-stream frames (SETTINGS / MAX_PUSH_ID /
    /// GOAWAY). The origin's *QUIC transport parameters* are **not** emitted —
    /// quinn exposes no API to read a peer's transport parameters — so no
    /// `Server`-tagged `QuicTransportParams` event exists on this leg. A future
    /// `quic_transport_parameters_valid` activation would need a different
    /// source than this path.
    async fn connect(&self, route: &H3Route, shared: &Arc<Shared>) -> anyhow::Result<PooledConn> {
        let local_is_ipv6 = self
            .endpoint
            .local_addr()
            .map(|a| a.is_ipv6())
            .unwrap_or(false);
        let addr = lookup_endpoint(&route.dial_host, route.dial_port, local_is_ipv6).await?;
        let connection_id = crate::connection::ConnectionMetadata::new_quic(addr).id;

        let weak = Arc::downgrade(shared);
        let sink: crate::h3_instrument::EventSink = Arc::new(move |kind| {
            emit_upstream_h3_event(kind, connection_id, &weak);
        });

        let handshake = async {
            let conn = self.endpoint.connect(addr, &route.authority_host)?.await?;
            // Server leg: observed control-stream frames are origin-sent.
            let instrumented = InstrumentedConnection::new(
                h3_quinn::Connection::new(conn),
                sink,
                MessageDirection::Server,
            );
            let pair = h3::client::new(instrumented).await?;
            Ok::<_, anyhow::Error>(pair)
        };
        let (mut driver, send) = match tokio::time::timeout(self.connect_timeout, handshake).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(anyhow::anyhow!("h3 upstream connect timed out")),
        };
        let driver = tokio::spawn(async move {
            let _ = poll_fn(|cx| driver.poll_close(cx)).await;
        });
        Ok(PooledConn {
            send,
            driver,
            last_used: Mutex::new(Instant::now()),
            connection_id,
        })
    }

    /// Return a pooled connection for the route's authority — reusing a live,
    /// non-idle one when possible (`reused = true`), otherwise connecting a fresh
    /// one and inserting it (evicting the LRU past `pool_max`). `force_fresh`
    /// skips reuse (used to retry after a pooled connection refused a stream).
    async fn get_or_connect(
        &self,
        route: &H3Route,
        force_fresh: bool,
        shared: &Arc<Shared>,
    ) -> anyhow::Result<(Arc<PooledConn>, bool)> {
        if !force_fresh {
            let mut pool = self.pool.lock();
            if let Some(conn) = pool.get(&route.authority) {
                let fresh =
                    conn.last_used.lock().elapsed() < self.pool_idle && !conn.driver.is_finished();
                if fresh {
                    *conn.last_used.lock() = Instant::now();
                    tracing::debug!(authority = %route.authority, "h3 upstream reusing pooled connection");
                    return Ok((conn.clone(), true));
                }
                pool.remove(&route.authority);
            }
        }

        // Connect outside the lock (async); a rare concurrent race may open two
        // connections to the same origin — acceptable (§3.3 is SHOULD NOT).
        tracing::debug!(authority = %route.authority, dial = %format!("{}:{}", route.dial_host, route.dial_port), "h3 upstream opening fresh connection");
        let conn = Arc::new(self.connect(route, shared).await?);
        let mut pool = self.pool.lock();
        if pool.len() >= self.pool_max && !pool.contains_key(&route.authority) {
            if let Some(lru) = pool
                .iter()
                .min_by_key(|(_, c)| *c.last_used.lock())
                .map(|(k, _)| k.clone())
            {
                pool.remove(&lru);
            }
        }
        pool.insert(route.authority.clone(), conn.clone());
        Ok((conn, false))
    }

    /// Drop `conn` from the pool if it is still the mapped connection for
    /// `authority` (a newer replacement is left untouched). In-flight response
    /// bodies holding a clone keep it alive until they finish.
    fn invalidate(&self, authority: &str, conn: &Arc<PooledConn>) {
        let mut pool = self.pool.lock();
        if pool.get(authority).is_some_and(|c| Arc::ptr_eq(c, conn)) {
            pool.remove(authority);
        }
    }

    /// The upstream `connection_id` of the pooled connection for `authority`,
    /// under which its origin-sent protocol events are recorded — used by tests
    /// to assert where those events land.
    #[cfg(test)]
    pub(super) fn pooled_connection_id(&self, authority: &str) -> Option<Uuid> {
        Some(self.pool.lock().get(authority)?.connection_id)
    }

    /// Evict pooled connections that are idle past `pool_idle` or whose driver
    /// has ended. Meant to be called periodically from the maintenance loop.
    pub(super) fn sweep_idle(&self) {
        let mut pool = self.pool.lock();
        pool.retain(|_, c| {
            c.last_used.lock().elapsed() < self.pool_idle && !c.driver.is_finished()
        });
    }

    /// Forward `req` (already hop-by-hop stripped) to its origin over HTTP/3 and
    /// return a `hyper::Response` whose body streams the origin's response.
    /// Reuses a pooled connection when possible; on a refused stream (origin
    /// GOAWAY or a dead idle connection — RFC 9114 §5.2, retry-safe for any
    /// method) it invalidates that connection and retries once on a fresh one.
    /// On failure the [`H3Failure`] tells the caller whether the request is safe
    /// to fall back to H1/H2.
    pub(super) async fn forward(
        &self,
        req: Request<ClientBody>,
        route: &H3Route,
        shared: &Arc<Shared>,
    ) -> Result<Response<ResponseBody>, H3Failure> {
        // Build the https target from the request URI *without consuming* `req`,
        // so it can be handed back for fall-back. The head keeps the origin
        // authority (`:authority`); only the dialed socket comes from the route.
        let https_uri = match force_https(req.uri()) {
            Ok(u) => u,
            Err(error) => return Err(pre_request(error, req)),
        };

        // Acquire a stream, reusing a pooled connection when possible. A reused
        // connection may refuse the stream (origin GOAWAY, or a connection that
        // died while idle) — those refusals are pre-processing, so per RFC 9114
        // §5.2 the request is retried once on a fresh connection, safe for any
        // method. A fresh connection that still can't open a stream is a genuine
        // pre-request failure (safe to fall back to H1/H2).
        let mut force_fresh = false;
        let (stream, conn) = loop {
            // `send_request` consumes the head, so rebuild it per attempt.
            let head = match build_h3_head(&req, https_uri.clone()) {
                Ok(h) => h,
                Err(error) => return Err(pre_request(error, req)),
            };
            let (conn, reused) = match self.get_or_connect(route, force_fresh, shared).await {
                Ok(c) => c,
                Err(error) => return Err(pre_request(error, req)),
            };
            match conn.send.clone().send_request(head).await {
                Ok(stream) => break (stream, conn),
                Err(e) => {
                    self.invalidate(&route.authority, &conn);
                    if reused {
                        // The pooled connection refused the stream; retry fresh.
                        force_fresh = true;
                        continue;
                    }
                    return Err(H3Failure::Retryable {
                        error: anyhow::anyhow!("h3 upstream send_request: {e}"),
                        request: Box::new(req),
                        pre_request: true,
                    });
                }
            }
        };

        // From here the request body streams to the origin. Split the stream so
        // the body is sent *concurrently* with awaiting the response head: an
        // origin that answers early (e.g. 401/413 before draining a large upload)
        // is seen immediately instead of only after the whole body is sent.
        let (mut send, mut recv) = stream.split();
        let (parts, body) = req.into_parts();
        let idempotent = parts.method.is_idempotent();

        // Pump the request body on its own task. It always drains the body to the
        // end (the tee's `Drop` fires `body_done` regardless, so the capture
        // commit never hangs) and keeps the full-body capture faithful; once the
        // origin stops reading — `send_data` errors after an early response — it
        // stops sending but keeps draining. It returns the bytes actually sent
        // plus any send error, which is benign once a response head has arrived.
        // Data frames forward as QUIC DATA, a trailing trailers frame as an H3
        // trailers section (mirroring the client-facing handler).
        let pump = tokio::spawn(async move {
            let mut body = body;
            let mut sent: u64 = 0;
            let mut send_err: Option<anyhow::Error> = None;
            while let Some(frame) = body.frame().await {
                let frame = match frame {
                    Ok(f) => f,
                    // A client-side body read error ends the upload; the tee's
                    // `Drop` still fires `body_done`. Report it as the cause.
                    Err(e) => return Err(anyhow::anyhow!("h3 upstream request body: {e}")),
                };
                if send_err.is_some() {
                    // Origin stopped reading; keep draining so the capture is
                    // complete, but do not touch the (reset) send half.
                    continue;
                }
                match frame.into_data() {
                    Ok(data) => {
                        let n = data.len() as u64;
                        match send.send_data(data).await {
                            Ok(()) => sent += n,
                            Err(e) => send_err = Some(e.into()),
                        }
                    }
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            if let Err(e) = send.send_trailers(trailers).await {
                                send_err = Some(e.into());
                            }
                        }
                    }
                }
            }
            if send_err.is_none() {
                let _ = send.finish().await;
            }
            Ok::<(u64, Option<anyhow::Error>), anyhow::Error>((sent, send_err))
        });

        // An interim response is not the response. `h3`'s `recv_response`
        // returns the next HEADERS frame whatever its status, where hyper's
        // HTTP/1.x client and `h2`'s client both step over `100` and
        // `102..=199` and hand back the final response; this leg handed a `103`
        // to the proxy's client as its final response, and read the final
        // response's header section as the `103`'s trailers. The interim
        // responses are skipped here as they are on the other two legs, and
        // the timeout bounds the whole head, not each interim response, so an
        // origin cannot hold the request open by sending them forever. A `101`
        // is not skipped: HTTP/3 has no such status, and it is recorded so
        // that what the origin sent is what is judged.
        // cite(RFC 9110 § 15): "A single request can have multiple associated responses: zero or more "interim" (non-final) responses with status codes in the "informational" (1xx) range, followed by exactly one "final" response with a status code in one of the other ranges."
        let head_deadline = tokio::time::Instant::now() + self.response_timeout;
        let next_final_head = async {
            loop {
                let head = recv.recv_response().await?;
                let status = head.status();
                if !status.is_informational() || status == hyper::StatusCode::SWITCHING_PROTOCOLS {
                    return Ok::<_, h3::error::StreamError>(head);
                }
            }
        };
        let resp_head = match tokio::time::timeout_at(head_deadline, next_final_head).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                // No response head; the stream/connection failed. A bodyless
                // idempotent request is replayed on H1/H2 exactly as after a
                // timeout below; anything else is (partly) in flight and is
                // surfaced.
                let error = anyhow::anyhow!("h3 upstream recv_response: {e}");
                return Err(match bodyless_replay(idempotent, pump, parts).await {
                    Some(replay) => H3Failure::StreamFailed { error, replay },
                    None => H3Failure::Consumed { error },
                });
            }
            Err(_) => {
                // Response-head timeout. This is not proof the origin didn't
                // process the request, so retry on H1/H2 only when the request
                // was genuinely bodyless.
                return Err(H3Failure::ResponseTimeout {
                    error: anyhow::anyhow!("h3 upstream response timed out"),
                    replay: bodyless_replay(idempotent, pump, parts).await,
                });
            }
        };
        let recv_half = recv;

        // Record the origin leg's version as HTTP/3 (see the exchange core, which
        // reads `resp.version()` into `tx.response.version`).
        let mut builder = Response::builder()
            .status(resp_head.status())
            .version(Version::HTTP_3);
        for (name, value) in resp_head.headers() {
            builder = builder.header(name, value);
        }

        // The response body keeps the pooled connection alive while it streams
        // (the pool holds another ref); it does not abort the driver — the
        // connection stays pooled for reuse and is torn down only on eviction.
        // It also owns the body pump: for a normal request the pump has already
        // finished (the origin read the body before responding); when it hasn't
        // (an origin that responded early without draining the upload, so the
        // pump may be parked on QUIC flow control), the response body's `Drop`
        // aborts it, dropping the request body so `body_done` fires. This bounds
        // the pump to the response's lifetime — it can never leak or park forever.
        let resp_body = H3ResponseBody {
            recv: recv_half,
            state: RespState::Data,
            _conn: conn,
            pump: Some(pump),
        }
        .boxed_unsync();

        builder
            .body(resp_body)
            .map_err(|e| H3Failure::Consumed { error: e.into() })
    }
}

/// How long a failed request's body pump may take to finish before the request
/// is judged unreplayable; see [`bodyless_replay`].
const PUMP_SETTLE: std::time::Duration = std::time::Duration::from_millis(250);

/// The request rebuilt with an empty body, when re-sending it is harmless: an
/// idempotent method (RFC 9110 §9.2.2) whose body pump finished having
/// produced no data frames *and no send error* (`(0, None)`), the one case the
/// body can be replayed as `Empty`. A send error also leaves `sent == 0`, so it
/// must be excluded or a body-bearing request would be replayed empty (dropping
/// its payload while keeping its Content-Length). An empty body's pump has only
/// the stream's end left to send, so it is given [`PUMP_SETTLE`] to finish: an
/// origin that resets the stream at once can fail it before the pump has run.
/// A pump still running after that is cancelled, so a body still in flight is
/// dropped and `body_done` fires (else the 502 path would block awaiting a
/// capture that never completes).
async fn bodyless_replay(
    idempotent: bool,
    mut pump: tokio::task::JoinHandle<anyhow::Result<(u64, Option<anyhow::Error>)>>,
    parts: hyper::http::request::Parts,
) -> Option<Box<Request<ClientBody>>> {
    if !idempotent {
        pump.abort();
        return None;
    }
    let Ok(pumped) = tokio::time::timeout(PUMP_SETTLE, &mut pump).await else {
        pump.abort();
        return None;
    };
    match pumped {
        Ok(Ok((0, None))) => Some(Box::new(Request::from_parts(
            parts,
            http_body_util::Empty::<Bytes>::new()
                .map_err(|e| -> BoxError { match e {} })
                .boxed_unsync(),
        ))),
        _ => None,
    }
}

/// Lint + record an origin-sent HTTP/3 protocol event on the upstream
/// `connection_id`, routed through the proxy's protocol-event pipeline. Holds
/// only a weak ref to `Shared` (captured by the connection's frame-observer
/// sink), so a live pooled connection never keeps the whole proxy alive; if the
/// proxy has shut down the event is simply dropped.
fn emit_upstream_h3_event(kind: ProtocolEventKind, connection_id: Uuid, shared: &Weak<Shared>) {
    let Some(shared) = shared.upgrade() else {
        return;
    };
    let pe = ProtocolEvent {
        timestamp: chrono::Utc::now(),
        connection_id,
        kind,
    };
    for v in shared.protocol_event_pipeline().commit_observed(&pe) {
        warn!(
            rule = %v.rule,
            severity = ?v.severity,
            "H3 upstream protocol violation: {}",
            v.message
        );
    }
}

/// A pre-request failure: nothing reached the origin, so the request is
/// replayable for any method and the origin should be negative-cached.
fn pre_request(error: anyhow::Error, request: Request<ClientBody>) -> H3Failure {
    H3Failure::Retryable {
        error,
        request: Box::new(request),
        pre_request: true,
    }
}

/// Resolve `host:port` to a socket address this endpoint can actually dial.
///
/// `local_is_ipv6` is the family of the bound QUIC endpoint. A v6 endpoint is
/// dual-stack (quinn clears `only_v6` and v4-maps the peer), so it can reach
/// every resolved address and the first one wins. A v4 endpoint cannot reach a
/// v6 peer at all -- quinn rejects it with `InvalidRemoteAddress` -- so the v6
/// results are skipped rather than dialed and failed.
///
/// Taking the first address unconditionally is what made the whole H3 upstream
/// leg unusable on a dual-stack host: resolution routinely returns AAAA first,
/// and every such origin fell back to H1/H2 with only a warning to show for it.
fn select_endpoint_addr<I>(
    addrs: I,
    local_is_ipv6: bool,
    host: &str,
    port: u16,
) -> anyhow::Result<SocketAddr>
where
    I: IntoIterator<Item = SocketAddr>,
{
    let mut saw_unreachable = false;
    for addr in addrs {
        if local_is_ipv6 || addr.is_ipv4() {
            return Ok(addr);
        }
        saw_unreachable = true;
    }
    if saw_unreachable {
        anyhow::bail!(
            "h3 upstream: {host}:{port} resolves only to IPv6 addresses, \
             which the IPv4 h3_upstream_bind cannot reach"
        );
    }
    anyhow::bail!("h3 upstream: could not resolve {host}:{port}")
}

/// Resolve `host:port` to a socket address for dialing the QUIC endpoint,
/// filtered to what `local_is_ipv6` can reach (see [`select_endpoint_addr`]).
async fn lookup_endpoint(host: &str, port: u16, local_is_ipv6: bool) -> anyhow::Result<SocketAddr> {
    let addrs = tokio::net::lookup_host((host, port)).await?;
    select_endpoint_addr(addrs, local_is_ipv6, host, port)
}

/// Build the HTTP/3 request head (method, https target, headers) from the
/// original request without consuming it, so a fall-back can reuse `req`.
fn build_h3_head(req: &Request<ClientBody>, https_uri: Uri) -> anyhow::Result<Request<()>> {
    let mut builder = Request::builder()
        .method(req.method().clone())
        .uri(https_uri)
        .version(req.version());
    for (name, value) in req.headers() {
        builder = builder.header(name, value);
    }
    Ok(builder.body(())?)
}

/// Rebuild `uri` with an `https` scheme (and a `/` path if none), so the H3
/// request carries a valid `:scheme`/`:path` even when the client reached the
/// proxy with an `http://` origin-form target.
fn force_https(uri: &Uri) -> anyhow::Result<Uri> {
    let mut parts = uri.clone().into_parts();
    parts.scheme = Some(Scheme::HTTPS);
    if parts.path_and_query.is_none() {
        parts.path_and_query = Some(PathAndQuery::from_static("/"));
    }
    Ok(Uri::from_parts(parts)?)
}

/// Whether the next poll reads response data, then trailers, then ends — the
/// receive-side mirror of [`super::http3_body`]'s request-body adapter.
enum RespState {
    Data,
    Trailers,
    Done,
}

/// Streams the origin's HTTP/3 response body out of the recv half of the client
/// request stream, yielding a trailers frame after the data if the origin sent
/// any. Holds an `Arc` to the pooled connection so it outlives the stream even
/// if the pool evicts the connection mid-response.
struct H3ResponseBody<S> {
    recv: h3::client::RequestStream<S, Bytes>,
    state: RespState,
    _conn: Arc<PooledConn>,
    /// The request-body pump task. Held so it is aborted when this response body
    /// is dropped — see the construction site: this is what guarantees the
    /// request tee is dropped (firing `body_done`) even if the pump was parked
    /// on QUIC flow control after the origin responded without draining the body.
    pump: Option<PumpHandle>,
}

impl<S> Drop for H3ResponseBody<S> {
    fn drop(&mut self) {
        if let Some(pump) = self.pump.take() {
            // No-op if the pump already finished (normal request); otherwise
            // cancels a still-running/parked pump so the request body is dropped.
            pump.abort();
        }
    }
}

impl<S> Body for H3ResponseBody<S>
where
    S: RecvStream,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        // `RequestStream` is `Unpin`, so poll the recv half without structural
        // pinning (the same pattern the request-body adapter uses).
        let this = self.get_mut();
        loop {
            match this.state {
                RespState::Data => match this.recv.poll_recv_data(cx) {
                    Poll::Ready(Ok(Some(mut buf))) => {
                        let bytes = buf.copy_to_bytes(buf.remaining());
                        return Poll::Ready(Some(Ok(Frame::data(bytes))));
                    }
                    Poll::Ready(Ok(None)) => this.state = RespState::Trailers,
                    Poll::Ready(Err(e)) => {
                        this.state = RespState::Done;
                        return Poll::Ready(Some(Err(Box::new(e) as BoxError)));
                    }
                    Poll::Pending => return Poll::Pending,
                },
                RespState::Trailers => match this.recv.poll_recv_trailers(cx) {
                    Poll::Ready(Ok(Some(trailers))) => {
                        this.state = RespState::Done;
                        return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                    }
                    Poll::Ready(Ok(None)) => {
                        this.state = RespState::Done;
                        return Poll::Ready(None);
                    }
                    Poll::Ready(Err(e)) => {
                        this.state = RespState::Done;
                        return Poll::Ready(Some(Err(Box::new(e) as BoxError)));
                    }
                    Poll::Pending => return Poll::Pending,
                },
                RespState::Done => return Poll::Ready(None),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_client(negative_ttl_seconds: u64) -> H3UpstreamClient {
        let mut cfg = Config::default();
        cfg.general.h3_upstream_enabled = true;
        cfg.general.h3_upstream_negative_ttl_seconds = negative_ttl_seconds;
        // An empty root store is fine: these tests never open a connection, they
        // only exercise the in-memory negative cache.
        let roots = rustls::RootCertStore::empty();
        H3UpstreamClient::build(&cfg, &roots)
            .expect("build h3 client")
            .expect("h3 client is Some when enabled")
    }

    const V4: SocketAddr =
        SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
    const V6: SocketAddr = SocketAddr::new(
        std::net::IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0x6810, 0x7c60)),
        443,
    );

    /// The regression this whole family-awareness exists for: resolution puts an
    /// AAAA first for most H3-capable origins, and the dual-stack endpoint must
    /// dial it rather than skip past it.
    #[test]
    fn ipv6_endpoint_dials_an_ipv6_first_result() {
        let got = select_endpoint_addr([V6, V4], true, "origin.example", 443)
            .expect("dual-stack endpoint reaches a v6 origin");
        assert_eq!(got, V6);
    }

    #[test]
    fn ipv6_endpoint_also_dials_ipv4_only_origins() {
        let got = select_endpoint_addr([V4], true, "origin.example", 443)
            .expect("quinn v4-maps an IPv4 peer on a dual-stack endpoint");
        assert_eq!(got, V4);
    }

    /// A v4 endpoint cannot reach a v6 peer -- quinn rejects it outright -- so
    /// the v6 result is skipped instead of dialed and failed.
    #[test]
    fn ipv4_endpoint_skips_ipv6_results() {
        let got = select_endpoint_addr([V6, V4], false, "origin.example", 443)
            .expect("v4 endpoint falls through to the A record");
        assert_eq!(got, V4);
    }

    /// And when skipping leaves nothing, the error names the real cause rather
    /// than surfacing quinn's opaque "invalid remote address".
    #[test]
    fn ipv4_endpoint_reports_an_ipv6_only_origin_clearly() {
        let err = select_endpoint_addr([V6], false, "origin.example", 443)
            .expect_err("v4 endpoint cannot reach a v6-only origin");
        let msg = err.to_string();
        assert!(
            msg.contains("resolves only to IPv6"),
            "error should name the address-family mismatch, got: {msg}"
        );
        assert!(
            msg.contains("origin.example"),
            "error should name the origin"
        );
    }

    #[test]
    fn empty_resolution_is_distinct_from_a_family_mismatch() {
        let err =
            select_endpoint_addr([], false, "origin.example", 443).expect_err("nothing resolved");
        let msg = err.to_string();
        assert!(
            msg.contains("could not resolve"),
            "empty resolution keeps its own message, got: {msg}"
        );
    }

    /// The default bind must be the IPv6 wildcard: quinn makes a v6 endpoint
    /// dual-stack, while a v4 one rejects every v6 peer. Binding v4 by default
    /// is what made the upstream leg unusable on a dual-stack host.
    #[tokio::test]
    async fn default_bind_is_dual_stack() {
        let client = test_client(30);
        let local = client
            .endpoint
            .local_addr()
            .expect("client endpoint is bound");
        assert!(
            local.is_ipv6(),
            "default h3_upstream_bind should be the IPv6 wildcard, got {local}"
        );
    }

    /// An explicit bind is still honoured verbatim, so an operator can pin the
    /// leg to a v4 source address.
    #[tokio::test]
    async fn configured_bind_is_honoured() {
        let mut cfg = Config::default();
        cfg.general.h3_upstream_enabled = true;
        cfg.general.h3_upstream_bind = Some("127.0.0.1:0".to_string());
        let roots = rustls::RootCertStore::empty();
        let client = H3UpstreamClient::build(&cfg, &roots)
            .expect("build h3 client")
            .expect("h3 client is Some when enabled");
        let local = client.endpoint.local_addr().expect("bound");
        assert!(
            local.is_ipv4(),
            "configured v4 bind should win, got {local}"
        );
    }

    /// Mint a CA + a leaf cert valid for 127.0.0.1, returning (ca_pem, leaf DER,
    /// leaf key DER) for an in-process origin the proxy can trust.
    fn test_certs() -> (
        String,
        rustls::pki_types::CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        use rcgen::{
            BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SanType,
            PKCS_ECDSA_P256_SHA256,
        };
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_pem = ca_params.self_signed(&ca_key).unwrap().pem();

        let mut leaf = CertificateParams::new(Vec::new()).unwrap();
        leaf.subject_alt_names = vec![SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::new(127, 0, 0, 1),
        ))];
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
        (
            ca_pem,
            leaf_cert.der().clone(),
            rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
        )
    }

    /// A minimal in-process HTTP/3 origin that answers 200 for one request. Its
    /// h3 server sends SETTINGS on its control stream during the handshake — the
    /// server-sent frame this test observes on the upstream leg.
    fn spawn_h3_origin(
        leaf: rustls::pki_types::CertificateDer<'static>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> SocketAddr {
        spawn_h3_origin_with_interim(leaf, key, &[])
    }

    /// The same origin, sending each of `interim` as an interim response, with
    /// a `Link` field, before its `200` and a body of `ok`.
    fn spawn_h3_origin_with_interim(
        leaf: rustls::pki_types::CertificateDer<'static>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
        interim: &'static [u16],
    ) -> SocketAddr {
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![leaf], key)
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic =
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("quic server config");
        let endpoint = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(quic)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let addr = endpoint.local_addr().unwrap();
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    let Ok(mut h3) =
                        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn))
                            .await
                    else {
                        return;
                    };
                    while let Ok(Some(resolver)) = h3.accept().await {
                        tokio::spawn(async move {
                            if let Ok((_req, mut stream)) = resolver.resolve_request().await {
                                for &status in interim {
                                    let hint = http::Response::builder()
                                        .status(status)
                                        .header("link", "</style.css>; rel=preload; as=style")
                                        .body(())
                                        .unwrap();
                                    let _ = stream.send_response(hint).await;
                                }
                                let resp = http::Response::builder().status(200).body(()).unwrap();
                                let _ = stream.send_response(resp).await;
                                if !interim.is_empty() {
                                    let _ = stream.send_data(Bytes::from_static(b"ok")).await;
                                }
                                let _ = stream.finish().await;
                            }
                        });
                    }
                });
            }
        });
        addr
    }

    /// An origin that accepts every request stream and resets it with
    /// `H3_INTERNAL_ERROR` before any response head, as one CDN edge did to
    /// every request after the first.
    fn spawn_h3_origin_resetting(
        leaf: rustls::pki_types::CertificateDer<'static>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> SocketAddr {
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![leaf], key)
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic =
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).expect("quic server config");
        let endpoint = quinn::Endpoint::server(
            quinn::ServerConfig::with_crypto(Arc::new(quic)),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let addr = endpoint.local_addr().unwrap();
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    let Ok(mut h3) =
                        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn))
                            .await
                    else {
                        return;
                    };
                    while let Ok(Some(resolver)) = h3.accept().await {
                        tokio::spawn(async move {
                            if let Ok((_req, mut stream)) = resolver.resolve_request().await {
                                stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                                // Held open so the reset, not a dropped stream,
                                // is what reaches the client.
                                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                            }
                        });
                    }
                });
            }
        });
        addr
    }

    /// A stream reset before any response head leaves a bodyless idempotent
    /// request intact, so it comes back for replay over H1/H2; a request whose
    /// body went out does not. Every such request used to come back
    /// unreplayable, and the proxy answered a GET with a 502 the origin would
    /// have answered over HTTP/2.
    #[rstest::rstest]
    #[case::bodyless_get("GET", b"".as_slice(), true)]
    #[case::post_with_a_body("POST", b"x".as_slice(), false)]
    #[tokio::test]
    async fn a_stream_reset_before_the_head_replays_only_a_bodyless_idempotent_request(
        #[case] method: &str,
        #[case] content: &'static [u8],
        #[case] replayable: bool,
    ) {
        let (ca_pem, leaf, key) = test_certs();
        let mut temp = crate::temp_files::TempFiles::new();
        let ca_path = temp.path("lint_h3_reset_ca", "pem");
        tokio::fs::write(&ca_path, ca_pem.as_bytes()).await.unwrap();

        let origin = spawn_h3_origin_resetting(leaf, key);
        let authority = origin.to_string();

        let mut cfg = Config::default();
        cfg.general.h3_upstream_enabled = true;
        cfg.general.h3_upstream_authorities = vec![authority.clone()];
        cfg.general.h3_upstream_extra_ca_certs = vec![ca_path.to_string_lossy().to_string()];
        let (shared, _tmp, _cw) =
            crate::proxy::test_support::make_shared_with_cfg(Arc::new(cfg), None, &mut temp)
                .await
                .unwrap();

        let h3 = shared.upstream.h3.as_ref().expect("h3 client");
        let route = h3
            .policy()
            .route_for(&authority)
            .expect("allowlisted route");
        let body = http_body_util::Full::new(Bytes::from_static(content))
            .map_err(|e| -> BoxError { match e {} })
            .boxed_unsync();
        let req = Request::builder()
            .method(method)
            .uri(format!("http://{authority}/x"))
            .body(body)
            .unwrap();

        match h3.forward(req, &route, &shared).await {
            Err(H3Failure::StreamFailed { replay, .. }) => {
                assert!(replayable, "{method} with {content:?} must not be replayed");
                assert_eq!(replay.method().as_str(), method);
            }
            Err(H3Failure::Consumed { error }) => {
                assert!(!replayable, "{method} was not replayed: {error}");
            }
            Ok(resp) => panic!("a reset stream answered {}", resp.status()),
            Err(H3Failure::Retryable { error, .. } | H3Failure::ResponseTimeout { error, .. }) => {
                panic!("not the reset: {error}")
            }
        }
    }

    /// An interim response is not the response. hyper's HTTP/1.x client and
    /// `h2`'s client both step over `100` and `102..=199` and hand back the
    /// final response; `h3`'s `recv_response` returns the first HEADERS frame
    /// whatever its status, so this leg used to hand a `103` to the proxy's
    /// client as its final response (which hyper's HTTP/1.x server answers with
    /// a bare `500`) and record it, with the final response's header section
    /// read as the `103`'s trailers and its content lost.
    #[rstest::rstest]
    #[case(&[103])]
    #[case(&[100])]
    #[case(&[103, 103])]
    #[case(&[102, 103])]
    #[tokio::test]
    async fn an_interim_response_is_stepped_over_for_the_final_one(
        #[case] interim: &'static [u16],
    ) {
        let (ca_pem, leaf, key) = test_certs();
        let mut temp = crate::temp_files::TempFiles::new();
        let ca_path = temp.path("lint_h3_interim_ca", "pem");
        tokio::fs::write(&ca_path, ca_pem.as_bytes()).await.unwrap();

        let origin = spawn_h3_origin_with_interim(leaf, key, interim);
        let authority = origin.to_string();

        let mut cfg = Config::default();
        cfg.general.h3_upstream_enabled = true;
        cfg.general.h3_upstream_authorities = vec![authority.clone()];
        cfg.general.h3_upstream_extra_ca_certs = vec![ca_path.to_string_lossy().to_string()];
        let (shared, _tmp, _cw) =
            crate::proxy::test_support::make_shared_with_cfg(Arc::new(cfg), None, &mut temp)
                .await
                .unwrap();

        let h3 = shared.upstream.h3.as_ref().expect("h3 client");
        let route = h3
            .policy()
            .route_for(&authority)
            .expect("allowlisted route");
        let body = http_body_util::Empty::<Bytes>::new()
            .map_err(|e| -> BoxError { match e {} })
            .boxed_unsync();
        let req = Request::builder()
            .method("GET")
            .uri(format!("http://{authority}/x"))
            .body(body)
            .unwrap();

        let resp = match h3.forward(req, &route, &shared).await {
            Ok(r) => r,
            Err(
                H3Failure::Retryable { error, .. }
                | H3Failure::Consumed { error }
                | H3Failure::StreamFailed { error, .. }
                | H3Failure::ResponseTimeout { error, .. },
            ) => {
                panic!("forward failed: {error}")
            }
        };
        assert_eq!(resp.status(), 200, "{interim:?} is not the response");
        assert!(
            resp.headers().get("link").is_none(),
            "the interim response's fields are not the final one's"
        );
        let collected = resp.into_body().collect().await.expect("the body");
        assert!(
            collected.trailers().is_none(),
            "no header section read as trailers"
        );
        assert_eq!(collected.to_bytes(), Bytes::from_static(b"ok"));
    }

    #[tokio::test]
    async fn origin_settings_appear_as_server_events_on_the_upstream_connection() {
        let (ca_pem, leaf, key) = test_certs();
        let mut temp = crate::temp_files::TempFiles::new();
        let ca_path = temp.path("lint_p5_ca", "pem");
        tokio::fs::write(&ca_path, ca_pem.as_bytes()).await.unwrap();

        let origin = spawn_h3_origin(leaf, key);
        let authority = origin.to_string();

        let mut cfg = Config::default();
        cfg.general.h3_upstream_enabled = true;
        cfg.general.h3_upstream_authorities = vec![authority.clone()];
        cfg.general.h3_upstream_extra_ca_certs = vec![ca_path.to_string_lossy().to_string()];
        let (shared, _tmp, _cw) =
            crate::proxy::test_support::make_shared_with_cfg(Arc::new(cfg), None, &mut temp)
                .await
                .unwrap();

        let h3 = shared.upstream.h3.as_ref().expect("h3 client");
        let route = h3
            .policy()
            .route_for(&authority)
            .expect("allowlisted route");
        let body = http_body_util::Empty::<Bytes>::new()
            .map_err(|e| -> BoxError { match e {} })
            .boxed_unsync();
        let req = Request::builder()
            .method("GET")
            .uri(format!("http://{authority}/x"))
            .body(body)
            .unwrap();

        let resp = match h3.forward(req, &route, &shared).await {
            Ok(r) => r,
            Err(
                H3Failure::Retryable { error, .. }
                | H3Failure::Consumed { error }
                | H3Failure::StreamFailed { error, .. }
                | H3Failure::ResponseTimeout { error, .. },
            ) => {
                panic!("forward failed: {error}")
            }
        };
        assert_eq!(resp.status(), 200);
        let _ = resp.into_body().collect().await;

        let conn_id = h3
            .pooled_connection_id(&authority)
            .expect("origin connection pooled");

        // The origin's SETTINGS arrive on its control stream and are recorded as
        // a Server-tagged event under the upstream connection id.
        let mut found = false;
        for _ in 0..100 {
            let events = shared
                .protocol_event_store
                .get_history_for_connection(conn_id);
            if events.iter().any(|e| {
                matches!(
                    e.kind,
                    ProtocolEventKind::H3SettingsReceived {
                        direction: MessageDirection::Server,
                        ..
                    }
                )
            }) {
                found = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            found,
            "origin SETTINGS should be recorded as a Server event on the upstream connection_id"
        );
    }
}
