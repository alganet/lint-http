// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! HTTP/3 (QUIC) accept loop and per-stream request handling.

use http_body_util::BodyExt;
use hyper::{Response, Uri};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::ca::CertificateAuthority;

use super::connect::AlwaysResolves;
use super::exchange::{exchange, ProxiedRequest};
use super::hop_by_hop::format_http_version;
use super::Shared;
use super::{http3_body, tee_body};

/// QUIC transport parameter values for the HTTP/3 proxy. **These are this
/// proxy's policy, not anyone's defaults.**
///
/// This said the values were "chosen to be reasonable for HTTP/3 usage per RFC
/// 9114 / RFC 9000 §18.2", which reads as though § 18.2 endorses them. It does
/// not. § 18.2 defines what each parameter *means* and what its absence means --
/// that an absent or zero stream limit leaves the peer unable to open streams
/// until a MAX_STREAMS frame arrives, and that an omitted or zero idle timeout
/// disables the timeout entirely. That is why these must be set to something
/// non-zero. It is not why they are 256, 8 and 30s; nothing in either document
/// recommends a number. Those are ours, and they are uncited because there is
/// no sentence to cite -- which is the honest answer, not a gap to fill later.
///
/// The values are recorded in a [`QuicTransportParameters`] so they can be
/// emitted as protocol events and validated by lint rules.
const QUIC_MAX_CONCURRENT_BIDI_STREAMS: u64 = 256;
const QUIC_MAX_CONCURRENT_UNI_STREAMS: u64 = 8;
const QUIC_MAX_IDLE_TIMEOUT_MS: u64 = 30_000;
const QUIC_STREAM_RECEIVE_WINDOW: u64 = 1_048_576; // 1 MiB
const QUIC_RECEIVE_WINDOW: u64 = 4_194_304; // 4 MiB

/// Where the QUIC endpoint's socket comes from — the same question
/// [`super::ListenOn`] asks for TCP, and the same answer: a port chosen and
/// released is a port anything else can take before this binds it.
pub(super) enum H3Bind {
    Addr(SocketAddr),
    Bound(std::net::UdpSocket),
}

/// Create a QUIC endpoint on `bind` with a TLS certificate for `server_name`.
/// This performs all fallible initialization (cert generation, and the socket
/// bind when `bind` names an address) synchronously so errors propagate to the
/// caller.
pub(super) fn init_h3_endpoint(
    bind: H3Bind,
    server_name: &str,
    ca: &CertificateAuthority,
) -> anyhow::Result<(
    quinn::Endpoint,
    crate::protocol_event::QuicTransportParameters,
)> {
    let cert = ca.gen_cert_for_domain(server_name)?;
    let mut tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AlwaysResolves::new(cert)));
    tls_config.alpn_protocols = vec![b"h3".to_vec()];

    let quic_server_config = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
        .map_err(|e| anyhow::anyhow!("failed to build QUIC server config: {}", e))?;

    // Build an explicit TransportConfig so we know exactly what parameters
    // the server advertises to clients.
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(
            quinn::VarInt::from_u64(QUIC_MAX_CONCURRENT_BIDI_STREAMS)
                .expect("bidi streams fits VarInt"),
        )
        .max_concurrent_uni_streams(
            quinn::VarInt::from_u64(QUIC_MAX_CONCURRENT_UNI_STREAMS)
                .expect("uni streams fits VarInt"),
        )
        .max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(std::time::Duration::from_millis(
                QUIC_MAX_IDLE_TIMEOUT_MS,
            ))
            .expect("idle timeout fits"),
        ))
        .stream_receive_window(
            quinn::VarInt::from_u64(QUIC_STREAM_RECEIVE_WINDOW)
                .expect("stream receive window fits VarInt"),
        )
        .receive_window(
            quinn::VarInt::from_u64(QUIC_RECEIVE_WINDOW).expect("receive window fits VarInt"),
        );

    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_server_config));
    server_config.transport_config(Arc::new(transport));
    // `Endpoint::server` is the `Endpoint::new` below with
    // `EndpointConfig::default()` and a socket it binds itself.
    let endpoint = match bind {
        H3Bind::Addr(addr) => quinn::Endpoint::server(server_config, addr)?,
        H3Bind::Bound(socket) => {
            socket.set_nonblocking(true)?;
            quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(server_config),
                socket,
                Arc::new(quinn::TokioRuntime),
            )?
        }
    };

    let params = crate::protocol_event::QuicTransportParameters {
        initial_max_streams_bidi: Some(QUIC_MAX_CONCURRENT_BIDI_STREAMS),
        initial_max_data: Some(QUIC_RECEIVE_WINDOW),
        max_idle_timeout_ms: Some(QUIC_MAX_IDLE_TIMEOUT_MS),
        initial_max_stream_data_bidi_local: Some(QUIC_STREAM_RECEIVE_WINDOW),
        initial_max_stream_data_bidi_remote: Some(QUIC_STREAM_RECEIVE_WINDOW),
        initial_max_stream_data_uni: Some(QUIC_STREAM_RECEIVE_WINDOW),
    };

    // Read the address back off the endpoint rather than echoing what was asked
    // for: with `:0` the requested port is 0 and the bound one is what a client
    // needs, and a handed-over socket was never named by an address at all.
    let addr = endpoint.local_addr()?;
    info!(%addr, "HTTP/3 (QUIC) listening");
    Ok((endpoint, params))
}

/// Accept loop for an already-bound QUIC endpoint.  Each incoming connection
/// is handled in a spawned task through the same pipeline as TCP traffic.
/// Returns when `shutdown` is cancelled (or the endpoint stops yielding), after
/// asking the endpoint to close and waiting for in-flight connections to idle,
/// bounded by `shutdown_timeout_seconds`.
pub(super) async fn run_h3_accept_loop(
    endpoint: quinn::Endpoint,
    shared: Arc<Shared>,
    shutdown: CancellationToken,
    semaphore: Arc<tokio::sync::Semaphore>,
) {
    loop {
        // Reserve a connection slot first, so H3 never exceeds `max_connections`
        // (shared with TCP). The permit is held for the connection's lifetime by
        // the spawned task, so it doubles as the shutdown drain barrier.
        let permit = tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            permit = semaphore.clone().acquire_owned() => match permit {
                Ok(p) => p,
                Err(_) => break, // semaphore closed
            },
        };
        let incoming = tokio::select! {
            _ = shutdown.cancelled() => break,
            incoming = endpoint.accept() => match incoming {
                Some(incoming) => incoming,
                None => break,
            },
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            // Released when this task ends; the drain waits on all permits.
            let _permit = permit;
            match incoming.await {
                Ok(conn) => {
                    let remote_addr = conn.remote_address();
                    if let Err(e) = handle_h3_connection(conn, shared, remote_addr).await {
                        error!("HTTP/3 connection error: {}", e);
                    }
                }
                Err(e) => {
                    error!("HTTP/3 incoming connection error: {}", e);
                }
            }
        });
    }

    // Stop accepting, signal peers, and let in-flight connections drain.
    endpoint.close(0u32.into(), b"shutting down");
    let drain = std::time::Duration::from_secs(shared.cfg.general.shutdown_timeout_seconds);
    let _ = tokio::time::timeout(drain, endpoint.wait_idle()).await;
}

/// The URI to forward to, built from its parts: concatenated, a `:path` of
/// `*` joined the authority and read as `host*`, a host that is not the one
/// asked, where the part has to stay the asterisk-form the request was.
fn forward_uri(scheme: hyper::http::uri::Scheme, host: &str, path: &str) -> Uri {
    Uri::builder()
        .scheme(scheme)
        .authority(host)
        .path_and_query(path)
        .build()
        .unwrap_or_else(|_| Uri::from_static("https://localhost/"))
}

/// Handle a single HTTP/3 connection: accept request streams, forward upstream,
/// lint, capture, and return responses.
async fn handle_h3_connection(
    conn: quinn::Connection,
    shared: Arc<Shared>,
    remote_addr: SocketAddr,
) -> anyhow::Result<()> {
    let conn_metadata = Arc::new(crate::connection::ConnectionMetadata::new_quic(remote_addr));
    let connection_id = conn_metadata.id;

    // Build an event sink so the frame-level observer inside the
    // InstrumentedConnection can emit protocol events (SETTINGS,
    // MAX_PUSH_ID) that are otherwise consumed internally by h3.
    let sink: crate::h3_instrument::EventSink = {
        let shared = shared.clone();
        Arc::new(move |kind| {
            emit_h3_protocol_event(kind, connection_id, &shared);
        })
    };

    // This connection faces the downstream client, so its observed control-stream
    // frames are client-sent.
    let instrumented = crate::h3_instrument::InstrumentedConnection::new(
        h3_quinn::Connection::new(conn),
        sink,
        crate::protocol_event::MessageDirection::Client,
    );
    let mut h3_conn = h3::server::Connection::new(instrumented).await?;

    // Emit the QUIC transport parameters that this server advertised
    // during the handshake, so protocol-level rules can validate them. These are
    // the proxy's own client-facing parameters (Client leg).
    if let Some(ref params) = shared.quic_transport_params {
        emit_h3_protocol_event(
            crate::protocol_event::ProtocolEventKind::QuicTransportParams {
                params: params.clone(),
                direction: crate::protocol_event::MessageDirection::Client,
            },
            connection_id,
            &shared,
        );
    }

    loop {
        match h3_conn.accept().await {
            Ok(Some(resolver)) => {
                let stream_id = conn_metadata.next_sequence_number() as u64;

                // Emit H3StreamOpened protocol event
                emit_h3_protocol_event(
                    crate::protocol_event::ProtocolEventKind::H3StreamOpened { stream_id },
                    connection_id,
                    &shared,
                );

                let shared = shared.clone();
                let conn_metadata = conn_metadata.clone();
                tokio::spawn(async move {
                    match resolver.resolve_request().await {
                        Ok((req, stream)) => {
                            if let Err(e) = handle_h3_request(
                                req,
                                stream,
                                shared.clone(),
                                conn_metadata,
                                stream_id,
                            )
                            .await
                            {
                                error!("HTTP/3 request error: {}", e);
                            }
                        }
                        Err(e) => {
                            error!("HTTP/3 resolve request error: {}", e);
                        }
                    }
                    // Emit H3StreamClosed when the stream task completes
                    emit_h3_protocol_event(
                        crate::protocol_event::ProtocolEventKind::H3StreamClosed { stream_id },
                        connection_id,
                        &shared,
                    );
                });
            }
            Ok(None) => {
                // Connection closed gracefully. A real client GOAWAY (with its
                // id and `Client` direction) is emitted by the frame observer on
                // the control stream, so nothing is synthesized here — a plain
                // close is not a GOAWAY.
                break;
            }
            Err(e) => {
                error!("HTTP/3 accept error: {}", e);
                break;
            }
        }
    }
    Ok(())
}

/// Emit an HTTP/3 protocol event: lint it, record it to the store and to the
/// capture file, and log any violations.
///
/// The capture line is written for every event, not only for the ones that draw
/// a finding — a control frame the rules read and passed is the evidence that
/// they read it, and the log has never been able to carry that.
fn emit_h3_protocol_event(
    kind: crate::protocol_event::ProtocolEventKind,
    connection_id: uuid::Uuid,
    shared: &Shared,
) {
    let pe = crate::protocol_event::ProtocolEvent {
        timestamp: jiff::Timestamp::now(),
        connection_id,
        kind,
    };
    let violations = shared.protocol_event_pipeline().commit_observed(&pe);
    for v in &violations {
        if let Some(cite) = &v.cite {
            warn!(
                rule = %v.rule,
                severity = ?v.severity,
                cite = %cite,
                "H3 protocol violation: {}",
                v.message
            );
        } else {
            warn!(
                rule = %v.rule,
                severity = ?v.severity,
                "H3 protocol violation: {}",
                v.message
            );
        }
    }
}

/// Send one interim response to an HTTP/3 client, saying whether the stream
/// took it.
async fn send_interim(
    send: &mut h3::server::RequestStream<h3_quinn::SendStream<bytes::Bytes>, bytes::Bytes>,
    status: hyper::StatusCode,
    fields: hyper::HeaderMap,
) -> bool {
    let mut head = Response::new(());
    *head.status_mut() = status;
    *head.headers_mut() = fields;
    match send.send_response(head).await {
        Ok(()) => true,
        Err(e) => {
            warn!(error = %e, %status, "HTTP/3 interim response not sent");
            false
        }
    }
}

/// Process a single HTTP/3 request: collect body, forward upstream via the
/// shared hyper client, lint the transaction, write captures, and stream the
/// response back over h3.
///
/// HTTP/3 does not support 101 Switching Protocols (RFC 9114 §4.5), so
/// upgrade/WebSocket handling is intentionally omitted here.
async fn handle_h3_request(
    req: hyper::Request<()>,
    stream: h3::server::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>,
    shared: Arc<Shared>,
    conn_metadata: Arc<crate::connection::ConnectionMetadata>,
    stream_id: u64,
) -> anyhow::Result<()> {
    let started = Instant::now();

    let method = req.method().clone();
    // An asterisk-form OPTIONS keeps `:path *` on the `Uri`, which printed
    // whole is `https://host*`; it is recorded as HTTP/1.1 and HTTP/2 record
    // it, with the empty path.
    // cite(RFC 9114 § 4.3.1): "An OPTIONS request that does not include a path component includes the value * (ASCII 0x2a) for the :path pseudo-header field; see Section 7.1 of [HTTP]."
    let uri_str = super::http::recorded_absolute_target(req.uri());
    let req_headers = req.headers().clone();

    let client_ip = conn_metadata.remote_addr.ip();
    let user_agent = req_headers
        .get("user-agent")
        .and_then(|v: &hyper::header::HeaderValue| v.to_str().ok())
        .unwrap_or("unknown")
        .to_string();
    let client_id = crate::state::ClientIdentifier::new(client_ip, user_agent);

    // Build the upstream URI from the :authority pseudo-header (falling back to
    // Host), defaulting to HTTPS since HTTP/3 is always over TLS.
    let uri = {
        let scheme = req
            .uri()
            .scheme()
            .cloned()
            .unwrap_or(hyper::http::uri::Scheme::HTTPS);
        let host = req
            .uri()
            .authority()
            .map(|a: &hyper::http::uri::Authority| a.as_str())
            .or_else(|| {
                req.headers()
                    .get(hyper::header::HOST)
                    .and_then(|h: &hyper::header::HeaderValue| h.to_str().ok())
            })
            .unwrap_or("localhost");
        let path = req
            .uri()
            .path_and_query()
            .map(|pq: &hyper::http::uri::PathAndQuery| pq.as_str())
            .unwrap_or("/");
        forward_uri(scheme, host, path)
    };

    // Split the bidirectional stream so the request body streams to the upstream
    // (teed for capture) while the send half stays here to deliver the response.
    // This mirrors the H1/H2 path: the body forwards in full and only the
    // captured prefix is bounded by `captures_max_body_bytes` — no 413, no
    // whole-body buffering.
    let (mut send, recv) = stream.split();
    let (interim, mut interim_rx) = super::interim::InterimSink::channel();
    let prefix_cap = shared.cfg.general.captures_max_body_bytes;
    let (body, body_done_rx) = tee_body::tee(http3_body::boxed(recv), prefix_cap);

    // Run the shared exchange core (forward, collect, lint, capture).
    let pr = ProxiedRequest {
        facts: super::exchange::RequestFacts {
            method,
            uri_str,
            headers: req_headers,
            // The version number RFC 9114 § 4.3.1 states for a request that has
            // nowhere to carry one. Rendered through the shared function rather
            // than written here: every other capture site funnels through it, and
            // this one holding its own literal is how the workspace came to need
            // the spelling corrected in two files instead of one.
            // cite(RFC 9114 § 4.3.1): "HTTP/3 requests implicitly have a protocol version of "3.0"."
            version: format_http_version(hyper::Version::HTTP_3),
            unforwarded: hyper::HeaderMap::new(),
            client_id,
            connection_id: conn_metadata.id,
            sequence_number: stream_id as u32,
        },
        uri,
        body,
        body_done: body_done_rx,
        interim: Some(interim),
        extensions: hyper::http::Extensions::new(),
    };

    // An interim response the upstream leg reads is sent as it arrives, ahead
    // of the final one: `h3` writes a HEADERS frame with any status. One that
    // cannot be sent ends the forwarding of interim responses, not the
    // exchange, whose record is written when it completes.
    let exchanged = exchange(pr, &shared, started);
    tokio::pin!(exchanged);
    let mut forwarding = true;
    let proxied = loop {
        tokio::select! {
            biased;
            proxied = &mut exchanged => break proxied,
            Some((status, fields)) = interim_rx.recv() => {
                if forwarding {
                    forwarding = send_interim(&mut send, status, fields).await;
                }
            }
        }
    };
    // Any that arrived beside the final response still precede it.
    while let Ok((status, fields)) = interim_rx.try_recv() {
        if forwarding {
            forwarding = send_interim(&mut send, status, fields).await;
        }
    }

    // Send the response back over HTTP/3. Headers are already hop-by-hop
    // filtered by the exchange core.
    let mut resp_builder = Response::builder().status(proxied.status);
    for (name, value) in proxied.headers.iter() {
        resp_builder = resp_builder.header(name, value);
    }
    let h3_resp = resp_builder.body(()).unwrap();
    send.send_response(h3_resp).await?;

    // Drive the streaming response body frame-by-frame onto the QUIC stream.
    let mut body = proxied.body;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| anyhow::anyhow!("HTTP/3 response body error: {}", e))?;
        match frame.into_data() {
            Ok(data) => send.send_data(data).await?,
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    send.send_trailers(trailers).await?;
                }
            }
        }
    }
    send.finish().await?;

    Ok(())
}

#[cfg(test)]
mod tests {

    /// `:path *` stays the asterisk-form it is, under the host asked.
    #[test]
    fn an_asterisk_path_is_forwarded_to_the_host_asked() {
        let uri = super::forward_uri(hyper::http::uri::Scheme::HTTPS, "h.example", "*");
        assert_eq!(uri.authority().map(|a| a.as_str()), Some("h.example"));
        assert_eq!(uri.path(), "*");
        assert_eq!(
            super::super::http::recorded_absolute_target(&uri),
            "https://h.example"
        );
        let rooted = super::forward_uri(hyper::http::uri::Scheme::HTTPS, "h.example", "/a?b");
        assert_eq!(rooted.to_string(), "https://h.example/a?b");
    }
    use crate::capture::CaptureWriter;
    use crate::proxy::http::handle_request;
    use crate::proxy::run_proxy_with_limit;
    use crate::proxy::test_support::{
        drain_and_read_captures, make_request_with_headers, make_shared_with_cfg,
    };
    use std::net::SocketAddr;
    use std::sync::Arc as StdArc;
    use tokio::fs;

    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn h3_listen_without_tls_returns_error() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        cfg.general.h3_listen = Some("127.0.0.1:3443".to_string());
        // TLS is disabled by default

        let mut temp = crate::temp_files::TempFiles::new();
        let tmp = temp.path("lint_h3_test", "jsonl");
        let p = tmp
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("temp path not utf8"))?
            .to_string();
        let cw = CaptureWriter::new(p.clone(), false).await?;

        // Bind to an ephemeral port
        let listen: SocketAddr = "127.0.0.1:0".parse()?;
        let result = run_proxy_with_limit(listen, cw, StdArc::new(cfg), Some(0)).await;

        // Should fail because h3_listen requires TLS
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("h3_listen requires TLS"));

        let _ = fs::remove_file(&tmp).await;
        Ok(())
    }

    #[tokio::test]
    async fn handle_request_with_quic_connection_metadata() -> anyhow::Result<()> {
        let mock = MockServer::start().await;

        Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/quic-test"))
            .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
            .mount(&mock)
            .await;

        let cfg = StdArc::new(crate::config::Config::default());
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, _cw) = make_shared_with_cfg(cfg, None, &mut temp).await?;

        let req = make_request_with_headers("GET", format!("{}/quic-test", mock.uri()), None)?;

        // Use QUIC connection metadata to verify it flows through handle_request
        let conn_metadata = StdArc::new(crate::connection::ConnectionMetadata::new_quic(
            "127.0.0.1:12345".parse()?,
        ));
        assert_eq!(
            conn_metadata.transport,
            crate::connection::TransportProtocol::Quic,
        );

        let resp = handle_request(
            req,
            shared.clone(),
            conn_metadata,
            hyper::http::uri::Scheme::HTTP,
        )
        .await?;
        assert_eq!(resp.status().as_u16(), 200);

        let entries = drain_and_read_captures(resp, &_cw, &tmp).await?;
        assert!(!entries.is_empty());

        let _ = fs::remove_file(&tmp).await;
        Ok(())
    }
}
