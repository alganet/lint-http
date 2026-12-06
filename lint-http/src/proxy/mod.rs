// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! HTTP proxy server implementation with request forwarding and capture.

mod body;
mod connect;
mod drain;
mod exchange;
mod h2_stream;
mod h3_policy;
mod hop_by_hop;
mod http;
mod http2;
mod http3;
mod http3_body;
mod interim;
mod orderly_close;
mod pipeline;
mod stream;
mod tee_body;
#[cfg(test)]
mod test_support;
mod upstream;
mod upstream_h2;
mod upstream_h3;
mod upstream_tap;
mod websocket;
mod written_head;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{service::service_fn, Request, Response};
use hyper_util::rt::TokioExecutor;
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::ca::CertificateAuthority;
use crate::capture::CaptureWriter;
use crate::config::Config;

use self::http::handle_request;
use self::http3::{init_h3_endpoint, run_h3_accept_loop, H3Bind};

/// Body type returned to the client. Streaming upstream responses can error
/// mid-body (the inner `Incoming` is fallible), so unlike the request side this
/// carries a real error rather than `Infallible`. Unsync because `Incoming` is
/// not `Sync`; `serve_connection` only requires `Send`.
pub(super) type ResponseBody = http_body_util::combinators::UnsyncBoxBody<Bytes, BoxError>;

/// Wrap fully-buffered bytes (proxy-generated responses: errors, the CA cert,
/// CONNECT acks) as a [`ResponseBody`]. `Full` is infallible, so the boxed
/// error never materializes.
pub(super) fn boxed_full(body: Bytes) -> ResponseBody {
    Full::new(body).map_err(|e| match e {}).boxed_unsync()
}

pub(super) type ServiceFuture =
    Pin<Box<dyn Future<Output = Result<Response<ResponseBody>, Infallible>> + Send>>;

/// Marks a response as the origin's, written to the client as received.
#[derive(Clone, Copy)]
pub(super) struct OriginAnswer;

/// A server connection builder for the client side: hyper's automatic `Date`
/// turned off, since a `Date` it adds to a forwarded response is one the
/// origin did not send. A user saw `date_missing` reported while the
/// response in front of them carried a `Date`: this proxy's.
pub(super) fn client_side_builder() -> AutoConnBuilder<TokioExecutor> {
    let mut builder = AutoConnBuilder::new(TokioExecutor::new());
    // hyper's server answers a request of more than 100 field lines with its
    // own 431, before any request exists to record, so the run reported
    // nothing; the origin, which never saw it, might well have accepted it.
    // A field name keeps the case its client wrote: hyper reads names into a
    // lowercase `HeaderMap`, and with this it also keeps each name's original
    // spelling in an extension the upstream request is given (`exchange`), so
    // an origin is sent `X-Api-Key` where it was sent `x-api-key`. Names are
    // case-insensitive (RFC 9110 § 5.1); a peer comparing them as written
    // answered the proxied client differently from the direct one.
    builder
        .http1()
        .auto_date_header(false)
        .preserve_header_case(true)
        .max_headers(upstream::MAX_FIELD_LINES);
    builder
        .http2()
        .auto_date_header(false)
        .max_header_list_size(upstream::MAX_FIELD_SECTION_OCTETS);
    builder
}

/// A `Date` on a response this proxy wrote itself (an error reply, its CA
/// certificate, a tunnel's 200), which it answers as an origin would; a
/// forwarded response is left exactly as the origin sent it.
// cite(RFC 9110 § 6.6.1): "An origin server with a clock (as defined in Section 5.6.7) MUST generate a Date header field in all 2xx (Successful), 3xx (Redirection), and 4xx (Client Error) responses, and MAY generate a Date header field in 1xx (Informational) and 5xx (Server Error) responses."
pub(super) fn dated_if_own(mut response: Response<ResponseBody>) -> Response<ResponseBody> {
    if response.extensions().get::<OriginAnswer>().is_none()
        && !response.headers().contains_key(hyper::header::DATE)
    {
        let now = jiff::Timestamp::now()
            .strftime("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();
        if let Ok(value) = hyper::header::HeaderValue::from_str(&now) {
            response.headers_mut().insert(hyper::header::DATE, value);
        }
    }
    response
}

/// Boxed error for the upstream request body — `Full<Bytes>` for buffered
/// bodies (WebSocket, H3) or a streaming `TeeBody` for H1/H2 requests.
pub(super) type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Request body type sent to the upstream client. Unsync (like [`ResponseBody`])
/// so it can carry a streaming/teeing request body; the client only requires
/// `Send`.
pub(super) type ClientBody = http_body_util::combinators::UnsyncBoxBody<Bytes, BoxError>;

pub(super) struct Shared {
    /// Outbound resources (forwarding client + shared TLS config), built once
    /// from a single trust-store load. See [`upstream::Upstream`].
    pub(super) upstream: upstream::Upstream,
    pub(super) captures: CaptureWriter,
    pub(super) cfg: Arc<Config>,
    pub(super) state: Arc<crate::state::StateStore>,
    pub(super) protocol_event_store: Arc<crate::protocol_event_store::ProtocolEventStore>,
    pub(super) ca: Option<Arc<CertificateAuthority>>,
    pub(super) quic_transport_params: Option<crate::protocol_event::QuicTransportParameters>,
    /// Enabled rule set precomputed once from `cfg` (immutable after startup),
    /// so per-transaction/-event dispatch skips disabled rules without a
    /// per-rule config lookup. Shared by both pipelines.
    pub(super) engine: Arc<crate::engine::PreparedEngine>,
    /// Connection bound, shared with the accept loops. The detached WebSocket
    /// relay holds a permit from this for its whole life — acquired before the
    /// upstream dial, refusing the upgrade with a 503 at capacity — so every
    /// live session is counted against `max_connections` and waited on by the
    /// shutdown drain barrier.
    pub(super) semaphore: Arc<Semaphore>,
    /// Graceful-shutdown signal. Handed to the detached WebSocket relay so it
    /// closes promptly on shutdown rather than only at the drain timeout.
    pub(super) shutdown: CancellationToken,
    /// The detached tasks that assemble and write a transaction once both body
    /// halves have finished streaming.
    ///
    /// They outlive the handler that spawned them and hold no connection
    /// permit, so the semaphore drain does not wait for them — which left the
    /// capture writer free to shut down while a commit was still linting, and
    /// the transaction was lost with a "capture writer task is gone" warning.
    /// That was survivable when shutdown meant a human pressing Ctrl-C long
    /// after the traffic; `run` and `browse` cancel the instant the child
    /// exits, which is exactly when the last response is still committing.
    pub(super) commits: tokio_util::task::TaskTracker,
}

/// Where the accept loop's socket comes from.
///
/// The binary names an address and the proxy binds it. A caller that has
/// already bound the socket hands the listener over instead: choosing an
/// ephemeral port with `127.0.0.1:0`, reading the address back and dropping the
/// listener leaves a window in which anything else can take that port, and the
/// proxy then either fails to bind or — worse — the caller's traffic reaches
/// whoever won it. Handing over the listener closes the window, because the
/// port is never unowned.
///
/// All three entry points take `impl Into<ListenOn>`, so an address still
/// passes unchanged; a caller that wants the guarantee passes its `TcpListener`,
/// or a `(TcpListener, UdpSocket)` pair when HTTP/3 is configured too.
pub enum ListenOn {
    /// Bind this address when the accept loop starts, and — if HTTP/3 is
    /// configured — the address `general.h3_listen` names.
    Addr(SocketAddr),
    /// Accept on sockets the caller has already bound. `h3` decides only which
    /// socket the QUIC endpoint runs on; whether it runs at all is still
    /// `general.h3_listen`, and leaving `h3` `None` there binds that address as
    /// usual.
    Bound {
        tcp: std::net::TcpListener,
        h3: Option<std::net::UdpSocket>,
    },
}

impl From<SocketAddr> for ListenOn {
    fn from(addr: SocketAddr) -> Self {
        Self::Addr(addr)
    }
}

impl From<std::net::TcpListener> for ListenOn {
    fn from(tcp: std::net::TcpListener) -> Self {
        Self::Bound { tcp, h3: None }
    }
}

impl From<(std::net::TcpListener, std::net::UdpSocket)> for ListenOn {
    fn from((tcp, h3): (std::net::TcpListener, std::net::UdpSocket)) -> Self {
        Self::Bound { tcp, h3: Some(h3) }
    }
}

/// The TCP half of a [`ListenOn`], once the QUIC half has been taken off it.
/// Its own type rather than a `ListenOn` with `h3: None`, which would be a field
/// that means nothing at the one place it is read.
enum TcpSource {
    Addr(SocketAddr),
    Bound(std::net::TcpListener),
}

impl ListenOn {
    /// Split into the TCP half and the QUIC socket, if one was handed over. The
    /// QUIC endpoint is built well before the TCP accept loop, so the two halves
    /// are wanted at different points.
    fn split(self) -> (TcpSource, Option<std::net::UdpSocket>) {
        match self {
            Self::Addr(addr) => (TcpSource::Addr(addr), None),
            Self::Bound { tcp, h3 } => (TcpSource::Bound(tcp), h3),
        }
    }
}

impl TcpSource {
    /// Bind the address, or adopt the listener already bound to it.
    async fn into_listener(self) -> anyhow::Result<tokio::net::TcpListener> {
        Ok(match self {
            Self::Addr(addr) => tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| anyhow::anyhow!("cannot listen on {addr}: {e}"))?,
            Self::Bound(tcp) => {
                tcp.set_nonblocking(true)?;
                tokio::net::TcpListener::from_std(tcp)?
            }
        })
    }
}

/// Resolves when the process is asked to stop, naming how: Ctrl-C, or on
/// Unix a SIGTERM or SIGHUP.
///
/// Ctrl-C alone was raced, and SIGTERM is what `docker stop`, systemd, CI
/// runners and `timeout` send: on it the process died where it stood, so
/// `proxy-start` skipped its drain and `run` left its session directory, the
/// CA key in it, behind. A signal that cannot be installed is one that never
/// arrives, as it would be without this.
pub(crate) async fn stop_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let wait = |kind| async move {
            match signal(kind) {
                Ok(mut s) => {
                    s.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => "ctrl-c",
            _ = wait(SignalKind::terminate()) => "SIGTERM",
            _ = wait(SignalKind::hangup()) => "SIGHUP",
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        "ctrl-c"
    }
}

pub async fn run_proxy(
    listen: impl Into<ListenOn>,
    captures: CaptureWriter,
    cfg: Arc<Config>,
) -> anyhow::Result<()> {
    // Translate a stop signal into a cancellation the accept loop and
    // handlers observe.
    let shutdown = CancellationToken::new();
    {
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            let how = stop_signal().await;
            info!("{how} received, shutting down");
            shutdown.cancel();
        });
    }
    run_proxy_inner(listen.into(), captures, cfg, None, shutdown).await
}

/// Testable variant of `run_proxy` that accepts an optional `accept_limit`.
/// When `accept_limit` is `Some(n)`, the accept loop will accept `n` connections
/// and then return. Used by tests to deterministically bound accepts; the
/// shutdown sequence still runs (stop accepting, drain handlers, flush
/// captures) before returning.
pub async fn run_proxy_with_limit(
    listen: impl Into<ListenOn>,
    captures: CaptureWriter,
    cfg: Arc<Config>,
    accept_limit: Option<usize>,
) -> anyhow::Result<()> {
    run_proxy_inner(
        listen.into(),
        captures,
        cfg,
        accept_limit,
        CancellationToken::new(),
    )
    .await
}

/// Variant that runs until `shutdown` is cancelled (or Ctrl-C is wired by the
/// caller). Lets shutdown integration tests drive graceful shutdown directly.
pub async fn run_proxy_with_shutdown(
    listen: impl Into<ListenOn>,
    captures: CaptureWriter,
    cfg: Arc<Config>,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    run_proxy_inner(listen.into(), captures, cfg, None, shutdown).await
}

async fn run_proxy_inner(
    listen: ListenOn,
    captures: CaptureWriter,
    cfg: Arc<Config>,
    accept_limit: Option<usize>,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let (listen_tcp, listen_h3) = listen.split();

    // Load the platform trust store once; the forwarding client and the
    // WebSocket-upgrade path share it.
    let upstream = upstream::Upstream::new(&cfg)?;
    let ca = load_ca(&cfg).await?;

    let ttl = cfg.general.ttl_seconds;
    let state = Arc::new(crate::state::StateStore::new(ttl, cfg.general.max_history));
    let protocol_event_store = Arc::new(crate::protocol_event_store::ProtocolEventStore::new(
        ttl,
        cfg.general.max_protocol_event_history,
    ));

    seed_state_from_captures(&cfg, &state).await;

    // Connection bound and drain budget. Read before `cfg` moves into `Shared`.
    let max_connections = cfg.general.max_connections;
    let shutdown_timeout = Duration::from_secs(cfg.general.shutdown_timeout_seconds);
    let semaphore = Arc::new(Semaphore::new(max_connections));

    let cleanup_handle = spawn_expiry_sweep(state.clone(), protocol_event_store.clone(), &shutdown);

    // QUIC parameters are computed before `Shared` because they are stored on
    // it, to be emitted as protocol events when connections are established.
    let (h3_endpoint, quic_transport_params) = prepare_h3(&cfg, listen_h3, ca.as_ref())?;

    // Enabled rule set precomputed once; cfg is immutable from here on.
    let engine = Arc::new(crate::engine::PreparedEngine::new(&cfg)?);

    let shared = Arc::new(Shared {
        upstream,
        captures,
        commits: tokio_util::task::TaskTracker::new(),
        cfg,
        state,
        protocol_event_store,
        ca,
        quic_transport_params,
        engine,
        semaphore: semaphore.clone(),
        shutdown: shutdown.clone(),
    });

    let pool_sweep_handle = spawn_h3_pool_sweep(&shared, &shutdown);

    // The H3 accept loop shares the connection semaphore with TCP, so
    // `max_connections` bounds both transports and the drain below waits for
    // live H3 connections too.
    let h3_handle = h3_endpoint.map(|endpoint| {
        let shared = shared.clone();
        let shutdown = shutdown.clone();
        let semaphore = semaphore.clone();
        tokio::spawn(async move { run_h3_accept_loop(endpoint, shared, shutdown, semaphore).await })
    });

    // A manual accept loop preserves the remote address, which hyper v1 gives
    // no other way to reach.
    let listener = listen_tcp.into_listener().await?;
    // Read the address back off the socket rather than echoing the request: with
    // `:0` the requested port is 0 and the bound one is what a client needs.
    //
    // Bound before it is logged: a tracing field expression is evaluated only
    // when the level is enabled, so inlining this call would skip both it and
    // its error propagation whenever INFO is off.
    let listen = listener.local_addr()?;
    info!(%listen, "listening");
    accept_until_shutdown(listener, &shared, &semaphore, &shutdown, accept_limit).await?;

    // Graceful shutdown: stop accepting (done), cancel handlers, then drain.
    shutdown.cancel();
    drain_connections(&semaphore, max_connections, shutdown_timeout).await;

    let _ = cleanup_handle.await;
    for handle in [h3_handle, pool_sweep_handle].into_iter().flatten() {
        let _ = handle.await;
    }

    // Then the commits. They are the last writers to the capture file and the
    // only ones the semaphore drain above cannot see, so joining them here is
    // what makes the writer shutdown below actually final.
    shared.commits.close();
    tokio::select! {
        () = shared.commits.wait() => {}
        () = tokio::time::sleep(shutdown_timeout) => {
            warn!("timed out waiting for in-flight transactions to commit");
        }
    }

    // Flush, fsync, and join the capture writer last, after all handlers that
    // could write to it have drained, so no capture line is lost or truncated.
    if let Err(e) = shared.captures.shutdown().await {
        warn!(error = %e, "failed to shut down capture writer");
    }

    Ok(())
}

/// Load or generate the CA the TLS interception path signs with, when TLS is
/// enabled at all.
async fn load_ca(cfg: &Config) -> anyhow::Result<Option<Arc<CertificateAuthority>>> {
    if !cfg.tls.enabled {
        return Ok(None);
    }
    let cert_path = cfg.tls.ca_cert_path.as_deref().unwrap_or("ca.crt");
    let key_path = cfg.tls.ca_key_path.as_deref().unwrap_or("ca.key");
    Ok(Some(
        CertificateAuthority::load_or_generate(
            std::path::Path::new(cert_path),
            std::path::Path::new(key_path),
        )
        .await?,
    ))
}

/// Build the QUIC endpoint and its transport parameters, when HTTP/3 is
/// configured. Both are `None` together, and `h3_listen` without TLS is a
/// configuration error rather than a silent downgrade: the endpoint has no
/// certificate to present.
fn prepare_h3(
    cfg: &Config,
    listen_h3: Option<std::net::UdpSocket>,
    ca: Option<&Arc<CertificateAuthority>>,
) -> anyhow::Result<(
    Option<quinn::Endpoint>,
    Option<crate::protocol_event::QuicTransportParameters>,
)> {
    let Some(h3_listen) = cfg.general.h3_listen.as_ref() else {
        return Ok((None, None));
    };
    let ca = ca
        .ok_or_else(|| anyhow::anyhow!("h3_listen requires TLS to be enabled"))?
        .clone();
    let server_name = cfg
        .general
        .h3_server_name
        .clone()
        .unwrap_or_else(|| "localhost".to_string());
    let bind = match listen_h3 {
        Some(socket) => H3Bind::Bound(socket),
        None => H3Bind::Addr(h3_listen.parse().map_err(|e| {
            anyhow::anyhow!("[general] h3_listen = '{h3_listen}' is not an address and port: {e}")
        })?),
    };
    let (endpoint, params) = init_h3_endpoint(bind, &server_name, &ca)?;
    Ok((Some(endpoint), Some(params)))
}

/// Spawn the periodic eviction of expired transactions and protocol events,
/// cancellable so shutdown can join it.
fn spawn_expiry_sweep(
    state: Arc<crate::state::StateStore>,
    protocol_events: Arc<crate::protocol_event_store::ProtocolEventStore>,
    shutdown: &CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let shutdown = shutdown.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    state.cleanup_expired();
                    protocol_events.cleanup_expired();
                }
                _ = shutdown.cancelled() => break,
            }
        }
    })
}

/// Spawn the periodic eviction of idle pooled H3 *upstream* connections. Only
/// spawned when the H3 upstream client exists.
fn spawn_h3_pool_sweep(
    shared: &Arc<Shared>,
    shutdown: &CancellationToken,
) -> Option<tokio::task::JoinHandle<()>> {
    shared.upstream.h3.as_ref()?;
    let shared = shared.clone();
    let shutdown = shutdown.clone();
    Some(tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if let Some(h3) = shared.upstream.h3.as_ref() {
                        h3.sweep_idle();
                    }
                }
                _ = shutdown.cancelled() => break,
            }
        }
    }))
}

/// Accept connections until shutdown is cancelled, or until `accept_limit`
/// connections have been accepted (which is how the tests bound a run).
///
/// The loop is bounded by the connection semaphore: a permit is reserved
/// *before* accepting, so the count can never exceed `max_connections`, and
/// each accepted connection holds an owned permit for its lifetime — which is
/// what makes the semaphore double as the drain barrier.
/// Where the accept loop takes its connections from: the bound listener, or,
/// in a test, one whose accept can be made to fail.
pub(super) trait Listener {
    fn next_connection(
        &mut self,
    ) -> impl Future<Output = std::io::Result<(tokio::net::TcpStream, SocketAddr)>> + Send;
}

impl Listener for tokio::net::TcpListener {
    fn next_connection(
        &mut self,
    ) -> impl Future<Output = std::io::Result<(tokio::net::TcpStream, SocketAddr)>> + Send {
        self.accept()
    }
}

/// How long the accept loop waits after an accept refused for want of a
/// resource -- a full descriptor table, memory -- before asking again: the
/// shortage is the process's, so asking at once is refused the same way, and
/// it passes only as connections already open close.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// A connection reset or aborted while it waited in the backlog: that one
/// connection is gone, and the next is there to be accepted at once.
fn is_connection_error(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
    )
}

/// The next connection, or `None` once shutdown is asked.
///
/// **A failed accept is not the listener failing.** It is one connection that
/// left before the kernel handed it over, or a moment the process had no
/// descriptor to hold one in -- a proxy holds two per client, its own and the
/// upstream's, so a client the origin alone could serve can run it out. Ending
/// the loop on either stopped every later connection being accepted for the
/// rest of the process, the open ones still served, the listener closed. The
/// connections a shortage leaves queued are accepted as soon as it passes.
async fn next_connection<L: Listener>(
    listener: &mut L,
    shutdown: &CancellationToken,
) -> Option<(tokio::net::TcpStream, SocketAddr)> {
    let mut refused: Option<(std::time::Instant, u64)> = None;
    loop {
        let accepted = tokio::select! {
            _ = shutdown.cancelled() => return None,
            accepted = listener.next_connection() => accepted,
        };
        match accepted {
            Ok(connection) => {
                if let Some((since, times)) = refused {
                    warn!(
                        refused = times,
                        waited_ms = u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX),
                        "accepting connections again"
                    );
                }
                return Some(connection);
            }
            Err(e) if is_connection_error(&e) => {
                info!(error = %e, "a connection ended before it was accepted");
            }
            Err(e) => {
                let (_, times) = refused.get_or_insert_with(|| {
                    warn!(error = %e, "cannot accept a connection; new connections wait until it can");
                    (std::time::Instant::now(), 0)
                });
                *times += 1;
                tokio::select! {
                    _ = shutdown.cancelled() => return None,
                    () = tokio::time::sleep(ACCEPT_PAUSE) => {}
                }
            }
        }
    }
}

async fn accept_until_shutdown<L: Listener>(
    mut listener: L,
    shared: &Arc<Shared>,
    semaphore: &Arc<Semaphore>,
    shutdown: &CancellationToken,
    accept_limit: Option<usize>,
) -> anyhow::Result<()> {
    let server_builder = client_side_builder();
    let mut remaining = accept_limit;

    while remaining != Some(0) {
        let permit = tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            permit = semaphore.clone().acquire_owned() => permit?,
        };

        let Some((stream, remote_addr)) = next_connection(&mut listener, shutdown).await else {
            drop(permit);
            break;
        };

        if let Some(n) = remaining.as_mut() {
            *n -= 1;
        }

        let shared = shared.clone();
        let builder = server_builder.clone();
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            // Released when this task ends; the drain waits on all permits.
            let _permit = permit;
            serve_connection(stream, remote_addr, shared, builder, shutdown).await;
        });
    }

    Ok(())
}

/// Wait until every connection task has released its permit — acquiring the
/// full set proves the count is back to zero — bounded by the timeout.
async fn drain_connections(
    semaphore: &Arc<Semaphore>,
    max_connections: usize,
    shutdown_timeout: Duration,
) {
    let drain = semaphore.acquire_many(max_connections.min(u32::MAX as usize) as u32);
    if timeout(shutdown_timeout, drain).await.is_err() {
        warn!(
            timeout_s = shutdown_timeout.as_secs(),
            "shutdown drain timed out; some connections did not finish"
        );
    }
}

/// Seed in-memory state from the captures file when `captures_seed` is enabled.
/// Load failures are logged but never fail startup. Extracted from
/// `run_proxy_inner` to keep it within the cognitive-complexity budget.
async fn seed_state_from_captures(cfg: &Config, state: &crate::state::StateStore) {
    if !cfg.general.captures_seed {
        return;
    }
    match crate::capture::load_captures(&cfg.general.captures).await {
        Ok(records) => {
            let count = records.len();
            for record in &records {
                state.seed_from_transaction(record);
            }
            info!(count, "seeded state from captures");
        }
        Err(e) => {
            // Log warning but don't fail startup
            tracing::warn!(error = %e, "failed to load captures for seeding");
        }
    }
}

/// Record a request head the client sent and hyper's server refused to parse,
/// which it has already answered with a 400: there is no request to make a
/// transaction of, so the refusal is a protocol event on the connection, and
/// the only trace of the client's defect.
///
/// A parse error that is a size refusal is left out, as on the upstream side:
/// no HTTP document bounds a field section, so that limit is this proxy's. An
/// error that is no parse error (a reset, an I/O failure) is no request at
/// all.
pub(super) fn record_unparseable_request(
    shared: &Shared,
    connection_id: uuid::Uuid,
    error: &(dyn std::error::Error + 'static),
) {
    let Some((reason, over_http2)) = unparseable_request(error) else {
        return;
    };
    let event = crate::protocol_event::ProtocolEvent {
        timestamp: jiff::Timestamp::now(),
        connection_id,
        kind: crate::protocol_event::ProtocolEventKind::RequestUnparseable { reason, over_http2 },
    };
    shared.protocol_event_pipeline().commit_observed(&event);
}

/// The reason a connection's error is a request the client sent and nothing
/// here parses, and whether it came over HTTP/2.
///
/// Over HTTP/2 h2 refuses an uppercase field name while decoding the block,
/// as a connection error with PROTOCOL_ERROR; hyper carries that h2 error as
/// the source of its own, so the whole chain is walked. h2's size limits raise
/// other reasons, so PROTOCOL_ERROR raised here is the client's frames. A
/// malformed request h2 refuses with a *stream* reset never reaches hyper and
/// cannot be recorded here.
// cite(RFC 9113 § 8.2.1): "A field name MUST NOT contain characters in the ranges 0x00-0x20, 0x41-0x5a, or 0x7f-0xff (all ranges inclusive)."
fn unparseable_request(error: &(dyn std::error::Error + 'static)) -> Option<(String, bool)> {
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(c) = cause {
        if let Some(h) = c
            .downcast_ref::<hyper::Error>()
            .filter(|h| (h.is_parse() || h.is_parse_status()) && !h.is_parse_too_large())
        {
            return Some((h.to_string(), false));
        }
        if let Some(h) = c.downcast_ref::<h2::Error>() {
            return (h.is_library() && h.reason() == Some(h2::Reason::PROTOCOL_ERROR)).then(|| {
                (
                    "HTTP/2 frames the server side rejects (connection error PROTOCOL_ERROR)"
                        .to_string(),
                    true,
                )
            });
        }
        cause = c.source();
    }
    None
}

/// Log a client connection's error, at the level its cause deserves.
///
/// **A client that hangs up is not an error of this proxy's**, and it is the
/// commonest way a connection ends early: a download cancelled, a `curl -m`
/// timing out, and above all a browser, which abandons requests whenever a page
/// is left or a prefetch is not wanted. Each one printed
/// `ERROR ... connection closed before message completed` into the terminal a
/// wrapped run writes its report to, where `run` and `use` show nothing below
/// `warn` precisely so the report is what a user reads. The record already
/// says what the exchange lost -- a `body_interrupted` response, or one the
/// client left before the origin answered -- so the line is kept for
/// `RUST_LOG=debug` and every other connection error stays an error.
pub(super) fn log_connection_error(what: &str, error: &(dyn std::error::Error + 'static)) {
    if client_went_away(error) {
        tracing::debug!(
            e = %error,
            "{what}: the client closed the connection before the exchange completed"
        );
    } else {
        error!(e = %error, "{what}");
    }
}

/// Whether a connection's error is its client going away: hyper's "connection
/// closed before message completed", or a reset or broken pipe anywhere in the
/// chain, the HTTP/2 server's own errors included.
fn client_went_away(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut cause: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(c) = cause {
        if c.downcast_ref::<hyper::Error>()
            .is_some_and(|h| h.is_incomplete_message() || h.is_canceled() || h.is_closed())
        {
            return true;
        }
        // `h2::Error` names no `source`: the I/O failure it carries is read
        // through `get_io`, or the walk would stop on it.
        let io = c
            .downcast_ref::<std::io::Error>()
            .or_else(|| c.downcast_ref::<h2::Error>().and_then(h2::Error::get_io));
        if io.is_some_and(|io| {
            matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            )
        }) {
            return true;
        }
        cause = c.source();
    }
    false
}

/// Serve a single accepted TCP connection until it closes or `shutdown` fires.
///
/// Extracted from the accept loop so `run_proxy_inner` stays within the
/// cognitive-complexity budget: this owns the per-connection service wiring and
/// the run-vs-graceful-shutdown select.
async fn serve_connection(
    stream: tokio::net::TcpStream,
    remote_addr: SocketAddr,
    shared: Arc<Shared>,
    builder: AutoConnBuilder<TokioExecutor>,
    shutdown: CancellationToken,
) {
    let mut conn_metadata = crate::connection::ConnectionMetadata::new(remote_addr);
    if let Ok(local) = stream.local_addr() {
        conn_metadata = conn_metadata.with_local_addr(local);
    }
    let conn_metadata = Arc::new(conn_metadata);
    let connection_id = conn_metadata.id;
    let events = shared.clone();
    // What the client wrote in each HTTP/1.x head, for the fields hyper's
    // parser removes before the service sees the request.
    let heads = written_head::WrittenHeads::default();
    let written = heads.clone();
    // Interim responses owed an HTTP/1.1 client, written beneath hyper.
    let interim = interim::InterimWriter::default();
    let owed = interim.clone();
    // When what hyper was handed has reached the client's socket, for a body
    // cut short upstream (see `drain`).
    let drain = drain::Drain::default();
    let drains = drain.clone();
    let service = service_fn(move |req: Request<Incoming>| {
        let shared = shared.clone();
        let conn_metadata = conn_metadata.clone();
        let mut req = written.credit(req);
        req.extensions_mut().insert(owed.clone());
        drain::offer(&mut req, &drains);
        let fut: ServiceFuture = Box::pin(async move {
            handle_request(
                req,
                shared.clone(),
                conn_metadata.clone(),
                hyper::http::uri::Scheme::HTTP,
            )
            .await
            .map(dated_if_own)
        });
        fut
    });

    let io = TokioIo::new(written_head::HeadTap::new(
        drain::DrainTap::new(stream, drain),
        heads,
        interim,
    ));
    let conn = builder.serve_connection_with_upgrades(io, service);
    tokio::pin!(conn);
    tokio::select! {
        res = conn.as_mut() => {
            if let Err(e) = res {
                log_connection_error("connection error", &*e);
                record_unparseable_request(&events, connection_id, &*e);
            }
        }
        _ = shutdown.cancelled() => {
            // Finish in-flight requests but stop reading new ones.
            conn.as_mut().graceful_shutdown();
            if let Err(e) = conn.await {
                log_connection_error("connection error after graceful shutdown", &*e);
            }
        }
    }
}

#[cfg(test)]
mod tests {

    /// This proxy's own reply gets a `Date`, as an origin's would; a
    /// forwarded response is sent exactly as the origin wrote it, with no
    /// `Date` it did not send.
    #[test]
    fn only_the_proxys_own_reply_is_dated() {
        let own = dated_if_own(Response::new(super::boxed_full(bytes::Bytes::new())));
        assert!(own.headers().contains_key(hyper::header::DATE));
        let mut forwarded = Response::new(super::boxed_full(bytes::Bytes::new()));
        forwarded.extensions_mut().insert(OriginAnswer);
        assert!(!dated_if_own(forwarded)
            .headers()
            .contains_key(hyper::header::DATE));
    }
    use super::test_support::make_shared_with_cfg;
    use super::*;
    use std::sync::Arc as StdArc;
    use tokio::fs;

    /// An HTTP/2 request whose field name has an uppercase letter is refused
    /// by h2 as a connection error, which left only a log line; it is now the
    /// same protocol event an unparseable HTTP/1.1 head is, marked HTTP/2.
    #[tokio::test]
    async fn an_http2_request_h2_refuses_is_recorded() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut temp = super::test_support::TempFiles::new();
        let (shared, tmp, cw) =
            make_shared_with_cfg(Arc::new(crate::config::Config::default()), None, &mut temp)
                .await
                .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let served = tokio::spawn(async move {
            let (stream, remote) = listener.accept().await.unwrap();
            serve_connection(
                stream,
                remote,
                shared,
                client_side_builder(),
                CancellationToken::new(),
            )
            .await;
        });
        let frame = |kind: u8, flags: u8, id: u32, payload: &[u8]| {
            let mut f = (payload.len() as u32).to_be_bytes()[1..].to_vec();
            f.extend([kind, flags]);
            f.extend(id.to_be_bytes());
            f.extend(payload);
            f
        };
        // GET, http, /, then `X-Up: 1` as a literal with a new name.
        let mut block = vec![0x82, 0x86, 0x84, 0x00, 4];
        block.extend(b"X-Up");
        block.extend([1, b'1']);
        let mut wire = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        wire.extend(frame(4, 0, 0, &[]));
        wire.extend(frame(1, 0x5, 1, &block));
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.write_all(&wire).await.unwrap();
        let mut sink = Vec::new();
        let _ = client.read_to_end(&mut sink).await;
        served.await.unwrap();

        cw.flush().await.unwrap();
        let records = crate::capture::load_capture_records(&tmp).await.unwrap();
        let refused: Vec<_> = records
            .iter()
            .filter_map(|r| match r {
                crate::capture::CaptureRecord::ProtocolEvent(e) => match &e.event.kind {
                    crate::protocol_event::ProtocolEventKind::RequestUnparseable {
                        over_http2,
                        ..
                    } => Some(*over_http2),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        assert_eq!(refused, vec![true]);
    }

    /// What a client connection's error was, as `serve_connection` gets it:
    /// the client leaving partway through a request, and a request no parser
    /// reads, which is not the client leaving and stays an error.
    async fn connection_error_after(
        sent: &'static [u8],
        hang_up: bool,
    ) -> Box<dyn std::error::Error + Send + Sync> {
        use tokio::io::AsyncWriteExt;
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let service = service_fn(|_req: Request<Incoming>| async {
            Ok::<_, Infallible>(Response::new(boxed_full(Bytes::new())))
        });
        let served = tokio::spawn(async move {
            client_side_builder()
                .serve_connection(hyper_util::rt::TokioIo::new(server), service)
                .await
        });
        client.write_all(sent).await.unwrap();
        // Hung up, or kept open until the server is done with it: a client
        // that has gone cannot be written the 400 a parse failure is answered
        // with, and that write failing is the client leaving too.
        let kept = (!hang_up).then_some(client);
        let error = served
            .await
            .unwrap()
            .expect_err("the connection ends in an error");
        drop(kept);
        error
    }

    /// A client that hangs up is logged below what `run` shows; a request
    /// nothing parses is still an error.
    #[tokio::test]
    async fn a_client_leaving_is_told_apart_from_a_connection_failing() {
        let left = connection_error_after(b"GET / HTTP/1.1\r\nHost: x\r\n", true).await;
        assert!(super::client_went_away(&*left), "{left}");
        let garbage = connection_error_after(b"\x01\x02 nonsense\r\n\r\n", false).await;
        assert!(!super::client_went_away(&*garbage), "{garbage}");
    }

    /// An HTTP/2 client hanging up mid-frame, as a browser closing its tunnel
    /// does, is the client leaving too. `h2::Error` names no `source`, so the
    /// I/O failure inside it is read through `get_io`; hyper's server used to
    /// unwrap it into its own error before this proxy served HTTP/2 itself.
    #[tokio::test]
    async fn an_http_2_client_hanging_up_is_the_client_leaving() {
        use tokio::io::AsyncWriteExt;
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let served = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server).await?;
            while conn.accept().await.transpose()?.is_some() {}
            Ok::<(), h2::Error>(())
        });
        // The preface, an empty SETTINGS frame, then half of a frame header.
        client
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x04")
            .await
            .unwrap();
        drop(client);
        let error = served
            .await
            .unwrap()
            .expect_err("the connection ends in an error");
        assert!(error.is_io(), "{error}");
        assert!(super::client_went_away(&error), "{error}");
    }

    /// A reset or broken pipe is the client leaving wherever it sits in the
    /// chain; another I/O failure is not.
    #[test]
    fn a_reset_anywhere_in_the_chain_is_the_client_leaving() {
        #[derive(Debug)]
        struct Wrapped(std::io::Error);
        impl std::fmt::Display for Wrapped {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("wrapped")
            }
        }
        impl std::error::Error for Wrapped {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let io = |kind| std::io::Error::new(kind, "x");
        assert!(super::client_went_away(&io(
            std::io::ErrorKind::ConnectionReset
        )));
        assert!(super::client_went_away(&Wrapped(io(
            std::io::ErrorKind::BrokenPipe
        ))));
        assert!(!super::client_went_away(&Wrapped(io(
            std::io::ErrorKind::PermissionDenied
        ))));
    }

    /// A request of 150 field lines reaches the service: hyper's default of
    /// 100 answered it with a 431 of its own and left no record.
    #[tokio::test]
    async fn a_request_with_many_field_lines_is_served() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let service = service_fn(|_req: Request<Incoming>| async {
            Ok::<_, Infallible>(Response::new(boxed_full(Bytes::new())))
        });
        tokio::spawn(async move {
            let _ = client_side_builder()
                .serve_connection(hyper_util::rt::TokioIo::new(server), service)
                .await;
        });
        let mut head = String::from("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n");
        for n in 0..150 {
            head.push_str(&format!("x-field-{n}: {n}\r\n"));
        }
        head.push_str("\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        let mut read = Vec::new();
        client.read_to_end(&mut read).await.unwrap();
        let status = String::from_utf8_lossy(&read);
        assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    }
    #[tokio::test]
    async fn run_proxy_bind_fails_when_port_taken() -> anyhow::Result<()> {
        // Bind a socket first to reserve the port
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = l.local_addr()?;

        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, cw) = make_shared_with_cfg(
            StdArc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await?;

        // run_proxy should return an error since the port is already in use
        let res = run_proxy(addr, cw, shared.cfg.clone()).await;
        assert!(res.is_err());

        let _ = fs::remove_file(&tmp).await;
        drop(l);
        Ok(())
    }

    /// The converse of the test above, and the reason [`ListenOn`] exists: a
    /// port that is already taken is exactly what a caller handing over its own
    /// listener cannot hit. The same port, bound by us, is fatal by address and
    /// fine by listener — so this pins the guarantee rather than the plumbing.
    #[tokio::test]
    async fn run_proxy_accepts_a_listener_on_a_port_it_could_not_have_bound() -> anyhow::Result<()>
    {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = l.local_addr()?;

        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, cw) = make_shared_with_cfg(
            StdArc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await?;
        let (_shared2, tmp2, cw2) = make_shared_with_cfg(
            StdArc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await?;

        // By address, while we hold the port: the bind fails.
        assert!(run_proxy(addr, cw, shared.cfg.clone()).await.is_err());

        // By listener — the same port, never released — the accept loop starts
        // and stops only because it is told to accept nothing.
        run_proxy_with_limit(l, cw2, shared.cfg.clone(), Some(0)).await?;

        let _ = fs::remove_file(&tmp).await;
        let _ = fs::remove_file(&tmp2).await;
        Ok(())
    }

    #[tokio::test]
    async fn run_proxy_capture_seed_load_error_logs_and_returns_error() -> anyhow::Result<()> {
        // Bind a socket first to reserve the port so run_proxy will fail after startup
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = l.local_addr()?;

        // Create a path that is a directory so load_captures will error when attempting to open it
        let mut temp = crate::temp_files::TempFiles::new();
        let dir = temp.dir("lint_proxy_seed_dir");
        tokio::fs::create_dir(&dir).await?;

        let mut cfg_inner = crate::config::Config::default();
        cfg_inner.general.captures_seed = true;
        cfg_inner.general.captures = dir.to_string_lossy().to_string();
        let cfg = StdArc::new(cfg_inner);
        let (shared, tmp, cw) = make_shared_with_cfg(cfg.clone(), None, &mut temp).await?;

        // run_proxy should still return an error due to port being taken, but during
        // startup it should attempt to seed captures and hit the Err branch.
        let res = run_proxy(addr, cw, shared.cfg.clone()).await;
        assert!(res.is_err());

        // Cleanup
        let _ = fs::remove_file(&tmp).await;
        tokio::fs::remove_dir(&dir).await?;
        drop(l);
        Ok(())
    }

    #[tokio::test]
    async fn run_proxy_starts_and_can_be_aborted() -> anyhow::Result<()> {
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, _tmp, cw) = make_shared_with_cfg(
            StdArc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await?;
        let addr: std::net::SocketAddr = "127.0.0.1:0".parse()?;

        let task = tokio::spawn(async move {
            let _ = run_proxy(addr, cw, shared.cfg.clone()).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        task.abort();
        let _ = task.await;

        Ok(())
    }

    /// A listener whose first accepts are refused as a full descriptor table
    /// refuses them, and then hands over what was queued.
    struct ShortOfDescriptors {
        inner: tokio::net::TcpListener,
        refusals: usize,
    }

    impl Listener for ShortOfDescriptors {
        fn next_connection(
            &mut self,
        ) -> impl Future<Output = std::io::Result<(tokio::net::TcpStream, SocketAddr)>> + Send
        {
            let refuse = self.refusals > 0;
            self.refusals = self.refusals.saturating_sub(1);
            let inner = &self.inner;
            async move {
                if refuse {
                    // EMFILE, as accept(2) reports it on Linux and the BSDs.
                    Err(std::io::Error::from_raw_os_error(24))
                } else {
                    inner.accept().await
                }
            }
        }
    }

    /// An accept refused for want of a descriptor ended the accept loop, and
    /// every later connection was refused while the open ones were still
    /// served. The connection waiting through the shortage is accepted once
    /// it passes, and answered.
    #[tokio::test]
    async fn a_connection_waiting_through_a_descriptor_shortage_is_served() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let origin_addr = origin.local_addr()?;
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = origin.accept().await {
                super::test_support::read_request_head(&mut sock).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });

        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, _tmp, _cw) = make_shared_with_cfg(
            StdArc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await?;
        let inner = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let proxy = inner.local_addr()?;
        let semaphore = StdArc::new(Semaphore::new(4));
        let shutdown = CancellationToken::new();
        let task = {
            let (shared, semaphore, shutdown) =
                (shared.clone(), semaphore.clone(), shutdown.clone());
            tokio::spawn(async move {
                let listener = ShortOfDescriptors { inner, refusals: 2 };
                accept_until_shutdown(listener, &shared, &semaphore, &shutdown, Some(1)).await
            })
        };

        let mut client = tokio::net::TcpStream::connect(proxy).await?;
        client
            .write_all(
                format!(
                    "GET http://{origin_addr}/ HTTP/1.1\r\nHost: {origin_addr}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        let mut answer = Vec::new();
        let read =
            tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut answer)).await;
        let answer = String::from_utf8_lossy(&answer);
        assert!(
            matches!(read, Ok(Ok(_))) && answer.starts_with("HTTP/1.1 200"),
            "the queued connection was not answered: {read:?} {answer:?}"
        );
        assert!(tokio::time::timeout(Duration::from_secs(5), task)
            .await??
            .is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn run_proxy_with_limit_accepts_one_connection_and_returns() -> anyhow::Result<()> {
        use tokio::net::TcpStream;

        // Pick a free port and keep the listener: dropping it here would leave
        // the port unowned until the spawned proxy rebinds it, and the tests in
        // this binary run concurrently.
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = l.local_addr()?;

        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, cw) = make_shared_with_cfg(
            StdArc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await?;

        // spawn the proxy with accept_limit = 1
        let cw_clone = cw.clone();
        let cfg_clone = shared.cfg.clone();
        let task =
            tokio::spawn(
                async move { run_proxy_with_limit(l, cw_clone, cfg_clone, Some(1)).await },
            );

        // Wait until we can connect (server startup may be slightly delayed)
        // Keep the stream open until the server task completes to avoid races where
        // the connection is reset before the server has a chance to accept it.
        let mut connected = false;
        let mut stream_opt: Option<TcpStream> = None;
        for _ in 0..100 {
            match TcpStream::connect(addr).await {
                Ok(s) => {
                    connected = true;
                    stream_opt = Some(s);
                    break;
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
            }
        }
        assert!(connected, "failed to connect to proxy");

        // task should finish shortly after the single accept
        let res = tokio::time::timeout(std::time::Duration::from_secs(5), task).await??;
        assert!(res.is_ok());
        // Drop the stream now that the proxy has accepted it
        drop(stream_opt);

        let _ = fs::remove_file(&tmp).await;
        Ok(())
    }

    #[tokio::test]
    async fn run_proxy_with_shutdown_drains_and_returns() -> anyhow::Result<()> {
        use tokio::net::TcpStream;

        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = l.local_addr()?;

        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, cw) = make_shared_with_cfg(
            StdArc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await?;

        let shutdown = CancellationToken::new();
        let cfg_clone = shared.cfg.clone();
        let cw_clone = cw.clone();
        let shutdown_for_task = shutdown.clone();
        let task = tokio::spawn(async move {
            run_proxy_with_shutdown(l, cw_clone, cfg_clone, shutdown_for_task).await
        });

        // Connect so a handler is live and holding a permit, then let the proxy
        // accept it before we ask it to shut down.
        let mut stream_opt: Option<TcpStream> = None;
        for _ in 0..100 {
            match TcpStream::connect(addr).await {
                Ok(s) => {
                    stream_opt = Some(s);
                    break;
                }
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
            }
        }
        assert!(stream_opt.is_some(), "failed to connect to proxy");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        // Cancellation should stop accepting, drain the live connection via
        // graceful shutdown, flush captures, and return Ok within the timeout.
        shutdown.cancel();
        let res = tokio::time::timeout(std::time::Duration::from_secs(5), task).await??;
        assert!(res.is_ok());
        drop(stream_opt);

        let _ = fs::remove_file(&tmp).await;
        Ok(())
    }

    #[tokio::test]
    async fn run_proxy_with_limit_accepts_zero_and_returns_immediately() -> anyhow::Result<()> {
        // pick a free port, and keep the listener rather than racing to rebind it
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;

        let mut temp = crate::temp_files::TempFiles::new();
        let (_shared, tmp, cw) = make_shared_with_cfg(
            StdArc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await?;

        // accept_limit = 0 should return quickly
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            run_proxy_with_limit(l, cw, _shared.cfg.clone(), Some(0)),
        )
        .await
        .expect("run_proxy_with_limit did not return within timeout")?;

        let _ = fs::remove_file(&tmp).await;
        Ok(())
    }

    #[tokio::test]
    async fn run_proxy_with_limit_accepts_two_connections_and_returns() -> anyhow::Result<()> {
        use tokio::net::TcpStream;

        // pick a free port, and keep the listener rather than racing to rebind it
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = l.local_addr()?;

        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, cw) = make_shared_with_cfg(
            StdArc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await?;

        let task =
            tokio::spawn(
                async move { run_proxy_with_limit(l, cw, shared.cfg.clone(), Some(2)).await },
            );

        // make two connections and keep them open until the server finishes
        let mut streams: Vec<TcpStream> = Vec::new();
        for _ in 0..2 {
            let mut connected = false;
            for _ in 0..100 {
                match TcpStream::connect(addr).await {
                    Ok(s) => {
                        connected = true;
                        streams.push(s);
                        break;
                    }
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
                }
            }
            assert!(connected, "failed to connect to proxy");
        }

        // task should finish after two accepts
        let res = tokio::time::timeout(std::time::Duration::from_secs(5), task).await??;
        assert!(res.is_ok());
        // Drop the streams now that the proxy has accepted them
        drop(streams);

        let _ = fs::remove_file(&tmp).await;
        Ok(())
    }

    #[tokio::test]
    async fn run_proxy_capture_seed_load_success() -> anyhow::Result<()> {
        // Bind a socket first to reserve the port so run_proxy will fail after startup
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = l.local_addr()?;

        // Create a temporary captures JSONL with a single valid transaction
        let mut temp = crate::temp_files::TempFiles::new();
        let tmp_capture = temp.path("lint_proxy_seed_ok", "jsonl");
        let pcap = tmp_capture
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("temp path not utf8"))?
            .to_string();

        // Write a minimal transaction record
        use crate::test_helpers::make_test_transaction;
        let mut tx = make_test_transaction();
        tx.request.uri = "http://example/seed".to_string();
        let line = serde_json::to_string(&tx)? + "\n";
        tokio::fs::write(&tmp_capture, line).await?;

        let mut cfg_inner = crate::config::Config::default();
        cfg_inner.general.captures_seed = true;
        cfg_inner.general.captures = pcap.clone();
        let cfg = StdArc::new(cfg_inner);
        let (shared, tmp, cw) = make_shared_with_cfg(cfg.clone(), None, &mut temp).await?;

        // run_proxy should attempt to load captures and then fail on bind
        let res = run_proxy(addr, cw, shared.cfg.clone()).await;
        assert!(res.is_err());

        // Cleanup
        let _ = fs::remove_file(&tmp).await;
        drop(l);
        Ok(())
    }

    #[tokio::test]
    async fn run_proxy_tls_enabled_starts_and_can_be_aborted() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        cfg.tls.enabled = true;
        // Use temp paths for CA files
        let mut temp = crate::temp_files::TempFiles::new();
        let cert_path = temp.path("test_ca_run", "crt");
        let key_path = temp.path("test_ca_run", "key");
        cfg.tls.ca_cert_path = Some(cert_path.to_string_lossy().to_string());
        cfg.tls.ca_key_path = Some(key_path.to_string_lossy().to_string());

        let cfg = StdArc::new(cfg);
        let (shared, _tmp, _cw) = make_shared_with_cfg(cfg.clone(), None, &mut temp).await?;
        let addr: std::net::SocketAddr = "127.0.0.1:0".parse()?;

        let task = tokio::spawn(async move {
            let _ = run_proxy(addr, _cw, shared.cfg.clone()).await;
        });

        // Wait up to 2s for the CA files to be created by startup
        let start = std::time::Instant::now();
        while !(cert_path.exists() && key_path.exists()) {
            if start.elapsed() > std::time::Duration::from_secs(2) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        task.abort();
        let _ = task.await;

        // Ensure CA files were created by startup
        assert!(cert_path.exists());
        assert!(key_path.exists());

        Ok(())
    }
}
