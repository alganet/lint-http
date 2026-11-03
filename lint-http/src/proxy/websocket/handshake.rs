// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! The WebSocket upgrade handshake: dial the origin, send the client's
//! handshake, record the transaction, and hand a completed upgrade to the
//! relay.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Response, Uri};
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::sync::Arc;
use tokio::time::Instant;
use tracing::{debug, error, warn};

use crate::proxy::exchange::{
    assemble_transaction, error_response, into_response, record_error_transaction,
    upstream_request_builder, ErrorFacts, RequestFacts, ResponseFacts,
};
use crate::proxy::hop_by_hop::format_http_version;
use crate::proxy::tee_body::CapturedBody;
use crate::proxy::{boxed_full, BoxError, ResponseBody, Shared};

use super::accepted_extensions;
use super::relay::relay_websocket;

/// Everything the transport front half hands the WebSocket upgrade path.
pub(in crate::proxy) struct WsUpgradeRequest {
    pub facts: RequestFacts,
    /// The target URI: dialled as it stands, and sent to the origin as the
    /// origin-form request-target [`origin_form`] builds from it.
    pub uri: Uri,
    /// Scheme used only when the URI itself carries none (origin-form
    /// requests).
    pub fallback_scheme: hyper::http::uri::Scheme,
    /// The buffered handshake body (DoS-guarded by `max_body_bytes`).
    pub body: Bytes,
    pub trailers: Option<hyper::HeaderMap>,
    /// The client half of the upgrade, extracted before the body was consumed.
    pub client_on_upgrade: hyper::upgrade::OnUpgrade,
}

/// Handle a WebSocket upgrade request: connect directly to upstream, hand
/// both completed upgrades to the transparent relay, and capture the session.
pub(in crate::proxy) async fn handle_websocket_upgrade(
    req: WsUpgradeRequest,
    shared: Arc<Shared>,
    started: Instant,
) -> Result<Response<ResponseBody>, Infallible> {
    let WsUpgradeRequest {
        facts,
        uri,
        fallback_scheme,
        body: body_bytes,
        trailers: req_trailers,
        client_on_upgrade,
    } = req;

    // Refuse new upgrades at capacity, before dialing the origin. The relay
    // session that would follow outlives this request handler, so it must hold
    // its own permit to stay inside `max_connections` and the shutdown drain
    // barrier — and a permit that must be held has to be acquired while the
    // upgrade can still be refused. An explicit 503 here is the honest answer
    // a best-effort, uncounted session was not.
    let relay_permit = match shared.semaphore.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            warn!("websocket upgrade refused: proxy at max_connections capacity");
            record_error_transaction(
                &shared,
                &facts,
                ErrorFacts {
                    status: 503,
                    duration_ms: started.elapsed().as_millis() as u64,
                    req_body: Some(CapturedBody::whole(body_bytes.clone())),
                    ..Default::default()
                },
            )
            .await;
            return Ok(into_response(error_response(
                503,
                "websocket upgrade refused: proxy at connection capacity".to_string(),
            )));
        }
    };

    // Build the upstream handshake request. Hop-by-hop fields are stripped
    // here as on every other forwarded request -- they were once all relayed so
    // that `Connection` and `Upgrade` would reach the origin, and a client's
    // `Proxy-Authorization`, meant for this proxy, reached it with them -- and
    // the upgrade's own two fields go back on. The extension negotiation is not
    // hop-by-hop and travels as it is: the relay forwards bytes without decoding
    // frames, so the frames of an accepted extension pass through it as readily
    // as any others, and an intermediary that can carry an extension's frames
    // has no business silencing its negotiation.
    let upstream_req = match origin_form(&uri).and_then(|target| {
        let mut builder =
            upstream_request_builder(&facts.method, &uri, &facts.headers, &facts.version, &shared)
                .uri(target);
        for (name, value) in crate::proxy::exchange::upgrade_fields(&facts.headers) {
            builder = builder.header(name, value);
        }
        builder.body(Full::new(body_bytes.clone()))
    }) {
        Ok(r) => r,
        Err(e) => {
            error!("failed to build upstream request: {}", e);
            record_error_transaction(
                &shared,
                &facts,
                ErrorFacts {
                    status: 500,
                    duration_ms: started.elapsed().as_millis() as u64,
                    req_body: Some(CapturedBody::whole(body_bytes.clone())),
                    ..Default::default()
                },
            )
            .await;
            return Ok(into_response(error_response(
                500,
                format!("request build error: {}", e),
            )));
        }
    };

    // Connect directly to upstream with upgrade support, reusing the shared
    // outbound TLS config (loaded once at startup).
    let mut sender =
        match connect_upstream_for_upgrade(&uri, &fallback_scheme, &shared.upstream.tls_config)
            .await
        {
            Ok(s) => s,
            Err(e) => {
                error!("websocket upstream connect error: {}", e);
                record_handshake_failure(&shared, &facts, &body_bytes, started, None).await;
                return Ok(upstream_error_response(&e));
            }
        };

    // Send the upgrade request to the upstream server
    let mut upstream_resp = match sender.send_request(upstream_req).await {
        Ok(r) => r,
        Err(e) => {
            error!("websocket upstream request error: {}", e);
            let unparseable = crate::proxy::exchange::unparseable_answer(&e);
            record_handshake_failure(&shared, &facts, &body_bytes, started, unparseable).await;
            return Ok(upstream_error_response(&e));
        }
    };

    let status = upstream_resp.status().as_u16();
    let headers = upstream_resp.headers().clone();
    let resp_ver = format_http_version(upstream_resp.version());
    let duration = started.elapsed().as_millis() as u64;

    // Record the HTTP transaction (the 101 handshake) through the shared
    // assembly, adding the buffered request body this path alone captures.
    let mut tx = assemble_transaction(
        &facts,
        ResponseFacts {
            status,
            version: resp_ver,
            headers: headers.clone(),
            // A 101 has no body; a non-101 response body streams through to the
            // client but is not captured here, so record it as unknown rather than
            // falsely claiming zero length.
            //
            // The `Some(0)` is knowledge, not a guess -- the sentence below is what
            // makes zero the only possible answer for a 101, and it is why the two
            // arms are asymmetric. `None` here means "we did not look"; `Some(0)`
            // means "there is nothing to look at". Only one of those can be said
            // without reading the body, and only for 1xx.
            //
            // cite(RFC 9110 § 15.2): "A 1xx response is terminated by the end of the header section; it cannot contain content or trailers."
            body_length: if status == 101 { Some(0) } else { None },
            // Neither arm is a reading that stopped early. The 101's zero is the
            // whole of its body, and the other arm never began a reading to
            // interrupt.
            body_interrupted: false,
            trailers: None,
        },
        duration,
    );
    tx.request.body_length = Some(body_bytes.len() as u64);
    tx.request.trailers = req_trailers;
    tx.request_body = Some(body_bytes);

    let tx_id = tx.id;

    if status == 101 {
        shared.pipeline().commit(tx).await;

        // Extract the server-side upgraded IO
        let server_upgraded = hyper::upgrade::on(&mut upstream_resp);

        // Build the 101 response to send back to the client: the origin's
        // fields less its hop-by-hop ones, with `Upgrade` and `Connection` put
        // back, and the accepted extension negotiation through with them -- the
        // transparent relay carries an extension's frames, so the client must
        // see what the origin accepted.
        let mut resp_builder = Response::builder().status(101);
        for (name, value) in crate::proxy::exchange::filter_response_headers(&headers, 101).iter() {
            resp_builder = resp_builder.header(name, value);
        }
        let resp = resp_builder
            .body(boxed_full(Bytes::new()))
            .unwrap_or_else(|_| Response::new(boxed_full(Bytes::new())));

        // Spawn the background relay, holding the connection permit acquired
        // before the dial and a shutdown token for its lifetime: the permit
        // counts the live session against `max_connections` (and makes the
        // drain barrier wait for it), the token lets it close promptly on
        // shutdown.
        let connection_id = facts.connection_id;
        let pe_pipeline = shared.protocol_event_pipeline();
        let relay_shutdown = shared.shutdown.clone();
        let negotiated = accepted_extensions(&headers);
        tokio::spawn(async move {
            let _relay_permit = relay_permit;
            // Wait for both sides to complete the upgrade
            let (client_io, server_io) = match tokio::try_join!(client_on_upgrade, server_upgraded)
            {
                Ok((c, s)) => (c, s),
                Err(e) => {
                    error!("websocket upgrade failed: {}", e);
                    return;
                }
            };

            relay_websocket(
                TokioIo::new(client_io),
                TokioIo::new(server_io),
                tx_id,
                connection_id,
                negotiated,
                pe_pipeline,
                relay_shutdown,
            )
            .await;
        });

        Ok(resp)
    } else {
        // Upstream did not accept the upgrade: it is a normal HTTP response.
        // Stream it back to the client (no buffering, no over-limit 502) and
        // commit the handshake transaction. The non-101 response body is not
        // separately captured here (as before — only the handshake metadata is
        // recorded), so a plain streaming forward suffices.
        shared.pipeline().commit(tx).await;

        let inner = upstream_resp
            .into_body()
            .map_err(|e| -> BoxError { e.into() })
            .boxed_unsync();
        let mut resp_builder = Response::builder().status(status);
        for (name, value) in
            crate::proxy::exchange::filter_response_headers(&headers, status).iter()
        {
            resp_builder = resp_builder.header(name, value);
        }
        let resp = resp_builder
            .body(inner)
            .unwrap_or_else(|_| Response::new(boxed_full(Bytes::new())));

        Ok(resp)
    }
}

/// Build the 502 returned to the client when a WebSocket upstream handshake
/// fails (connect or request-send error), through the one shared error-response
/// builder.
fn upstream_error_response(e: impl std::fmt::Display) -> Response<ResponseBody> {
    crate::proxy::exchange::into_response(crate::proxy::exchange::error_response(
        502,
        format!("websocket upstream error: {}", e),
    ))
}

/// Record a transaction for a WebSocket handshake that failed before the
/// upstream produced any response, so the request is not silently lost. Routes
/// through the pipeline (lint → state → capture) with the request's one
/// sequence number, matching the success path.
async fn record_handshake_failure(
    shared: &Arc<Shared>,
    facts: &RequestFacts,
    body_bytes: &Bytes,
    started: Instant,
    upstream_unparseable: Option<String>,
) {
    record_error_transaction(
        shared,
        facts,
        ErrorFacts {
            status: 502,
            upstream_unparseable,
            duration_ms: started.elapsed().as_millis() as u64,
            req_body: Some(CapturedBody::whole(body_bytes.clone())),
            ..Default::default()
        },
    )
    .await;
}

/// The request-target the origin is sent: the target URI's path and query, in
/// origin-form.
///
/// The pooled client on the ordinary path makes this conversion itself. This
/// path drives a bare HTTP/1.1 connection, which writes whatever URI it is
/// handed onto the request line, and it was handed the absolute target URI --
/// so every handshake reached the origin in absolute-form, the form a client
/// uses with a proxy, and the origin answered a request-line the client never
/// wrote.
// cite(RFC 9112 § 3.2.1): "When making a request directly to an origin server, other than a CONNECT or server-wide OPTIONS request (as detailed below), a client MUST send only the absolute path and query components of the target URI as the request-target."
// cite(RFC 9112 § 3.2.1): "If the target URI's path component is empty, the client MUST send "/" as the path within the origin-form of request-target."
fn origin_form(uri: &Uri) -> Result<Uri, hyper::http::Error> {
    let path = match uri.path() {
        "" => "/",
        path => path,
    };
    let target = match uri.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_string(),
    };
    Uri::builder().path_and_query(target).build()
}

/// Open a direct TCP (or TLS) connection to the upstream host and perform
/// an HTTP/1.1 handshake with upgrade support.
///
/// `fallback_scheme` is used only when the URI itself has no scheme set
/// (origin-form requests).  An absolute-form URI's own scheme always wins,
/// so the scheme used for TLS and the default port can never disagree with
/// what's in the URI.
async fn connect_upstream_for_upgrade(
    uri: &Uri,
    fallback_scheme: &hyper::http::uri::Scheme,
    tls_config: &Arc<rustls::ClientConfig>,
) -> anyhow::Result<hyper::client::conn::http1::SendRequest<Full<Bytes>>> {
    let host = uri
        .host()
        .ok_or_else(|| anyhow::anyhow!("missing host in URI"))?;
    let scheme = uri.scheme().unwrap_or(fallback_scheme);
    let is_https = *scheme == hyper::http::uri::Scheme::HTTPS;
    let port = uri.port_u16().unwrap_or(if is_https { 443 } else { 80 });

    let tcp = tokio::net::TcpStream::connect((host, port)).await?;

    if is_https {
        // The trust store was loaded once at startup; reuse the shared config
        // (an `Arc` bump) instead of re-reading native certs per upgrade.
        let connector = tokio_rustls::TlsConnector::from(tls_config.clone());
        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())?;
        let tls_stream = connector.connect(server_name, tcp).await?;
        Ok(handshake_and_drive(tls_stream).await?)
    } else {
        Ok(handshake_and_drive(tcp).await?)
    }
}

/// hyper HTTP/1.1 handshake over `io`, driving the connection (with upgrade
/// support) in a background task whose end is observed: a driver error is
/// logged with its cause rather than vanishing with a dropped JoinHandle.
async fn handshake_and_drive<T>(
    io: T,
) -> hyper::Result<hyper::client::conn::http1::SendRequest<Full<Bytes>>>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // The same field-line bound as the pooled client: hyper's default of 100
    // refused an origin's longer answer to the upgrade as malformed.
    let (sender, conn) = hyper::client::conn::http1::Builder::new()
        .max_headers(crate::proxy::upstream::MAX_FIELD_LINES)
        .handshake(TokioIo::new(io))
        .await?;
    tokio::spawn(async move {
        if let Err(e) = conn.with_upgrades().await {
            debug!(error = %e, "websocket upstream connection driver ended with error");
        }
    });
    Ok(sender)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::test_support::make_shared_with_cfg;
    use hyper::Request;
    use std::sync::Arc as StdArc;

    /// A trust-store-free client config for the `ws://` (non-TLS) tests below —
    /// they never reach the HTTPS branch, so an empty root store is fine.
    fn test_tls_config() -> StdArc<rustls::ClientConfig> {
        StdArc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        )
    }

    /// The request facts the handshake tests share: a GET from one test
    /// client, carrying the headers under test.
    fn test_facts(uri: &Uri, headers: hyper::HeaderMap) -> RequestFacts {
        RequestFacts {
            method: hyper::Method::GET,
            uri_str: uri.to_string(),
            headers,
            version: "HTTP/1.1".to_string(),
            unforwarded: hyper::HeaderMap::new(),
            client_id: crate::state::ClientIdentifier::new(
                "127.0.0.1".parse().unwrap(),
                "test".to_string(),
            ),
            connection_id: uuid::Uuid::new_v4(),
            sequence_number: 0,
        }
    }

    /// Whether a captured transaction's request headers (serialized as ordered
    /// `[name, value]` pairs) contain `name`.
    fn captured_request_has_header(v: &serde_json::Value, name: &str) -> bool {
        v["request"]["headers"]
            .as_array()
            .map(|pairs| pairs.iter().any(|p| p[0] == name))
            .unwrap_or(false)
    }

    #[tokio::test]
    async fn connect_upstream_for_upgrade_fails_without_host() {
        let uri: Uri = "/no-host".parse().unwrap();
        let result =
            connect_upstream_for_upgrade(&uri, &hyper::http::uri::Scheme::HTTP, &test_tls_config())
                .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn connect_upstream_for_upgrade_fails_with_closed_port() {
        // A port that refuses, held for the whole test.
        let (_held, port) = crate::test_helpers::refusing_port().unwrap();
        let uri: Uri = format!("http://127.0.0.1:{}/ws", port).parse().unwrap();
        let result =
            connect_upstream_for_upgrade(&uri, &hyper::http::uri::Scheme::HTTP, &test_tls_config())
                .await;
        assert!(result.is_err());
    }

    /// An origin answering the upgrade with a message no parser reads drew a
    /// 502 with no reason, as A587's case did on the pooled path: the record
    /// now carries the parser's reason, so `response_malformed` can read it.
    #[tokio::test]
    async fn an_unparseable_answer_to_an_upgrade_carries_its_reason() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
                    )
                    .await;
            }
        });
        let cfg = StdArc::new(crate::config::Config::default());
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, cw) = make_shared_with_cfg(cfg, None, &mut temp).await?;
        let uri: Uri = format!("http://127.0.0.1:{}/ws", port).parse()?;
        let fake_on_upgrade = hyper::upgrade::on(
            Request::builder()
                .method("GET")
                .uri("http://fake/")
                .body(Full::new(Bytes::new()).boxed())
                .unwrap(),
        );
        let resp = handle_websocket_upgrade(
            WsUpgradeRequest {
                facts: test_facts(&uri, hyper::HeaderMap::new()),
                uri: uri.clone(),
                fallback_scheme: hyper::http::uri::Scheme::HTTP,
                body: Bytes::new(),
                trailers: None,
                client_on_upgrade: fake_on_upgrade,
            },
            shared,
            Instant::now(),
        )
        .await?;
        assert_eq!(resp.status().as_u16(), 502);

        cw.flush().await?;
        let content = tokio::fs::read_to_string(&tmp).await?;
        let v: serde_json::Value = serde_json::from_str(content.lines().next().unwrap())?;
        assert!(v["upstream_unparseable"].is_string(), "{v}");
        Ok(())
    }

    #[tokio::test]
    async fn handle_websocket_upgrade_upstream_connect_error() -> anyhow::Result<()> {
        // Test that handle_websocket_upgrade returns 502 when upstream is unreachable
        let cfg = StdArc::new(crate::config::Config::default());
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, cw) = make_shared_with_cfg(cfg, None, &mut temp).await?;

        // Build a request targeting a port that refuses, held for the whole test
        let (_held, port) = crate::test_helpers::refusing_port()?;

        let uri: Uri = format!("http://127.0.0.1:{}/ws", port).parse()?;
        // Create a fake OnUpgrade that will never complete
        let fake_on_upgrade = hyper::upgrade::on(
            Request::builder()
                .method("GET")
                .uri("http://fake/")
                .body(Full::new(Bytes::new()).boxed())
                .unwrap(),
        );

        let started = Instant::now();
        let mut req_headers = hyper::HeaderMap::new();
        req_headers.insert("x-test", "1".parse()?);

        let resp = handle_websocket_upgrade(
            WsUpgradeRequest {
                facts: test_facts(&uri, req_headers),
                uri: uri.clone(),
                fallback_scheme: hyper::http::uri::Scheme::HTTP,
                body: Bytes::new(),
                trailers: None,
                client_on_upgrade: fake_on_upgrade,
            },
            shared,
            started,
        )
        .await?;

        assert_eq!(resp.status().as_u16(), 502);

        // The failed handshake is now captured rather than silently dropped,
        // preserving the request headers.
        cw.flush().await?;
        let content = tokio::fs::read_to_string(&tmp).await?;
        let v: serde_json::Value = serde_json::from_str(content.trim())?;
        assert_eq!(v["response"]["status"].as_u64(), Some(502));
        assert!(
            captured_request_has_header(&v, "x-test"),
            "captured request should preserve request headers"
        );

        let _ = tokio::fs::remove_file(&tmp).await;
        Ok(())
    }

    #[tokio::test]
    async fn handle_websocket_upgrade_non_101_response() -> anyhow::Result<()> {
        // Start a plain HTTP server that returns 400 for upgrade requests
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();

        let server_task = tokio::spawn(async move {
            if let Ok((socket, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = socket.readable().await;
                let _ = socket.try_read(&mut buf);
                let resp = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\n\r\nBad Request";
                let _ = socket.try_write(resp);
            }
        });

        let cfg = StdArc::new(crate::config::Config::default());
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, _cw) = make_shared_with_cfg(cfg, None, &mut temp).await?;

        let uri: Uri = format!("http://127.0.0.1:{}/ws", port).parse()?;
        let fake_on_upgrade = hyper::upgrade::on(
            Request::builder()
                .method("GET")
                .uri("http://fake/")
                .body(Full::new(Bytes::new()).boxed())
                .unwrap(),
        );

        let started = Instant::now();

        let resp = handle_websocket_upgrade(
            WsUpgradeRequest {
                facts: test_facts(&uri, hyper::HeaderMap::new()),
                uri: uri.clone(),
                fallback_scheme: hyper::http::uri::Scheme::HTTP,
                body: Bytes::new(),
                trailers: None,
                client_on_upgrade: fake_on_upgrade,
            },
            shared,
            started,
        )
        .await?;

        // Server returned 400, so proxy should forward it
        assert_eq!(resp.status().as_u16(), 400);

        let _ = server_task.await;
        let _ = tokio::fs::remove_file(&tmp).await;
        Ok(())
    }

    /// What reaches the origin is an origin-form request-line, whatever form
    /// the target URI the proxy holds is in, and the handshake without the
    /// fields the client meant for this hop: its `Proxy-Authorization`, and
    /// what its `Connection` named. `Upgrade` goes on, with a `Connection` of
    /// this proxy's own. The origin here reads the head, hands it back, and
    /// refuses the upgrade.
    #[tokio::test]
    async fn handle_websocket_upgrade_sends_the_origin_an_origin_form_target() -> anyhow::Result<()>
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let (line_tx, line_rx) = tokio::sync::oneshot::channel::<String>();

        let server_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = line_tx.send(String::from_utf8_lossy(&head).into_owned());
                let _ = socket
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });

        let cfg = StdArc::new(crate::config::Config::default());
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, _cw) = make_shared_with_cfg(cfg, None, &mut temp).await?;

        let uri: Uri = format!("http://127.0.0.1:{}/ws?room=1", port).parse()?;
        let fake_on_upgrade = hyper::upgrade::on(
            Request::builder()
                .method("GET")
                .uri("http://fake/")
                .body(Full::new(Bytes::new()).boxed())
                .unwrap(),
        );
        let mut client_headers = hyper::HeaderMap::new();
        for (name, value) in [
            ("connection", "Upgrade, X-Private"),
            ("upgrade", "websocket"),
            ("x-private", "for this hop"),
            ("proxy-authorization", "Basic dXNlcjpwYXNz"),
            ("keep-alive", "timeout=5"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ("sec-websocket-version", "13"),
        ] {
            client_headers.append(name, value.parse()?);
        }
        let resp = handle_websocket_upgrade(
            WsUpgradeRequest {
                facts: test_facts(&uri, client_headers),
                uri: uri.clone(),
                fallback_scheme: hyper::http::uri::Scheme::HTTP,
                body: Bytes::new(),
                trailers: None,
                client_on_upgrade: fake_on_upgrade,
            },
            shared,
            Instant::now(),
        )
        .await?;

        assert_eq!(resp.status().as_u16(), 400);
        let head = line_rx.await?.to_ascii_lowercase();
        let mut lines = head.lines();
        assert_eq!(lines.next(), Some("get /ws?room=1 http/1.1"));
        let fields: Vec<&str> = lines.take_while(|l| !l.is_empty()).collect();
        for sent in [
            "upgrade: websocket",
            "connection: upgrade",
            "sec-websocket-key: dghlihnhbxbszsbub25jzq==",
            "sec-websocket-version: 13",
        ] {
            assert!(fields.contains(&sent), "{sent} missing from {fields:?}");
        }
        for name in ["proxy-authorization", "x-private", "keep-alive"] {
            assert!(
                !fields.iter().any(|f| f.starts_with(&format!("{name}:"))),
                "{name} reached the origin: {fields:?}"
            );
        }
        let _ = server_task.await;
        let _ = tokio::fs::remove_file(&tmp).await;
        Ok(())
    }

    #[rstest::rstest]
    #[case("http://example.com/ws", "/ws")]
    #[case("https://example.com/ws?a=1&b=2", "/ws?a=1&b=2")]
    #[case("http://example.com", "/")]
    #[case("http://example.com?a=1", "/?a=1")]
    fn origin_form_keeps_path_and_query_and_nothing_else(
        #[case] target: &str,
        #[case] expected: &str,
    ) {
        let uri: Uri = target.parse().unwrap();
        assert_eq!(origin_form(&uri).unwrap().to_string(), expected);
    }

    #[tokio::test]
    async fn handle_websocket_upgrade_non_101_streams_response() -> anyhow::Result<()> {
        // Plain HTTP server rejecting the upgrade with a body larger than the
        // old `max_body_bytes` guard — it must now stream through (no 502).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();

        let server_task = tokio::spawn(async move {
            if let Ok((socket, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = socket.readable().await;
                let _ = socket.try_read(&mut buf);
                let resp = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\n\r\nBad Request";
                let _ = socket.try_write(resp);
            }
        });

        let mut cfg = crate::config::Config::default();
        cfg.general.max_body_bytes = 4;
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, _cw) = make_shared_with_cfg(StdArc::new(cfg), None, &mut temp).await?;

        let uri: Uri = format!("http://127.0.0.1:{}/ws", port).parse()?;
        let fake_on_upgrade = hyper::upgrade::on(
            Request::builder()
                .method("GET")
                .uri("http://fake/")
                .body(Full::new(Bytes::new()).boxed())
                .unwrap(),
        );

        let started = Instant::now();

        let resp = handle_websocket_upgrade(
            WsUpgradeRequest {
                facts: test_facts(&uri, hyper::HeaderMap::new()),
                uri: uri.clone(),
                fallback_scheme: hyper::http::uri::Scheme::HTTP,
                body: Bytes::new(),
                trailers: None,
                client_on_upgrade: fake_on_upgrade,
            },
            shared,
            started,
        )
        .await?;

        // The upstream's non-101 status and body stream through unchanged — no 502.
        assert_eq!(resp.status().as_u16(), 400);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"Bad Request");

        // The handshake transaction is captured with the upstream's real status.
        _cw.flush().await?;
        let content = tokio::fs::read_to_string(&tmp).await?;
        let v: serde_json::Value = serde_json::from_str(content.trim())?;
        assert_eq!(v["response"]["status"].as_u64(), Some(400));
        assert_eq!(v["response_body_over_limit"].as_bool(), Some(false));

        let _ = server_task.await;
        let _ = tokio::fs::remove_file(&tmp).await;
        Ok(())
    }

    #[tokio::test]
    async fn connect_upstream_for_upgrade_plain_tcp_success() -> anyhow::Result<()> {
        // Start a simple HTTP server that accepts connections
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();

        let server_task = tokio::spawn(async move {
            if let Ok((socket, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = socket.readable().await;
                let _ = socket.try_read(&mut buf);
                let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                let _ = socket.try_write(resp);
            }
        });

        let uri: Uri = format!("http://127.0.0.1:{}/ws", port).parse()?;
        let mut sender =
            connect_upstream_for_upgrade(&uri, &hyper::http::uri::Scheme::HTTP, &test_tls_config())
                .await?;

        // Verify we can send a request
        let req = Request::builder()
            .method("GET")
            .uri(format!("http://127.0.0.1:{}/ws", port))
            .body(Full::new(Bytes::new()))?;
        let resp = sender.send_request(req).await?;
        assert_eq!(resp.status().as_u16(), 200);

        let _ = server_task.await;
        Ok(())
    }

    #[tokio::test]
    async fn handle_websocket_upgrade_send_request_error() -> anyhow::Result<()> {
        // Start a server that accepts TCP connections then immediately closes them
        // This will cause the hyper handshake to succeed but send_request to fail
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();

        let server_task = tokio::spawn(async move {
            // Accept connection then drop it immediately
            if let Ok((socket, _)) = listener.accept().await {
                drop(socket);
            }
        });

        let cfg = StdArc::new(crate::config::Config::default());
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, cw) = make_shared_with_cfg(cfg, None, &mut temp).await?;

        let uri: Uri = format!("http://127.0.0.1:{}/ws", port).parse()?;
        let fake_on_upgrade = hyper::upgrade::on(
            Request::builder()
                .method("GET")
                .uri("http://fake/")
                .body(Full::new(Bytes::new()).boxed())
                .unwrap(),
        );

        let started = Instant::now();
        let mut req_headers = hyper::HeaderMap::new();
        req_headers.insert("x-test", "1".parse()?);

        let resp = handle_websocket_upgrade(
            WsUpgradeRequest {
                facts: test_facts(&uri, req_headers),
                uri: uri.clone(),
                fallback_scheme: hyper::http::uri::Scheme::HTTP,
                body: Bytes::new(),
                trailers: None,
                client_on_upgrade: fake_on_upgrade,
            },
            shared,
            started,
        )
        .await?;

        // Server dropped connection, send_request should fail -> 502
        assert_eq!(resp.status().as_u16(), 502);

        // The failed handshake is captured rather than silently dropped.
        cw.flush().await?;
        let content = tokio::fs::read_to_string(&tmp).await?;
        let v: serde_json::Value = serde_json::from_str(content.trim())?;
        assert_eq!(v["response"]["status"].as_u64(), Some(502));
        assert!(
            captured_request_has_header(&v, "x-test"),
            "captured request should preserve request headers"
        );

        let _ = server_task.await;
        let _ = tokio::fs::remove_file(&tmp).await;
        Ok(())
    }

    /// At max_connections, the upgrade is refused before the origin is
    /// dialed: an explicit 503, recorded through the pipeline, instead of an
    /// uncounted relay session.
    #[tokio::test]
    async fn handle_websocket_upgrade_refuses_at_capacity() -> anyhow::Result<()> {
        let cfg = StdArc::new(crate::config::Config::default());
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, cw) = make_shared_with_cfg(cfg, None, &mut temp).await?;

        // Hold every permit: the proxy is at capacity.
        let total = shared.semaphore.available_permits();
        let _hold = shared
            .semaphore
            .clone()
            .acquire_many_owned(total as u32)
            .await?;

        let fake_on_upgrade = hyper::upgrade::on(
            Request::builder()
                .method("GET")
                .uri("http://fake/")
                .body(Full::new(Bytes::new()).boxed())
                .unwrap(),
        );
        // Port 1 would refuse the dial, but capacity is checked first, so the
        // origin is never contacted at all.
        let uri: Uri = "http://127.0.0.1:1/ws".parse()?;
        let started = Instant::now();
        let resp = handle_websocket_upgrade(
            WsUpgradeRequest {
                facts: test_facts(&uri, hyper::HeaderMap::new()),
                uri: uri.clone(),
                fallback_scheme: hyper::http::uri::Scheme::HTTP,
                body: Bytes::new(),
                trailers: None,
                client_on_upgrade: fake_on_upgrade,
            },
            shared,
            started,
        )
        .await?;
        assert_eq!(resp.status().as_u16(), 503);

        cw.flush().await?;
        let content = tokio::fs::read_to_string(&tmp).await?;
        let v: serde_json::Value = serde_json::from_str(content.trim())?;
        assert_eq!(v["response"]["status"].as_u64(), Some(503));

        let _ = tokio::fs::remove_file(&tmp).await;
        Ok(())
    }

    /// A 101 whose client-side upgrade never completes: the relay task ends
    /// without a session record and releases its permit, so a failed upgrade
    /// cannot leak capacity.
    #[tokio::test]
    async fn handle_websocket_upgrade_failed_upgrade_releases_the_permit() -> anyhow::Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server_task = tokio::spawn(async move {
            if let Ok((socket, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = socket.readable().await;
                let _ = socket.try_read(&mut buf);
                let resp = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
                let _ = socket.try_write(resp);
                // Hold the socket open long enough for the upgrade attempt.
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        });

        let cfg = StdArc::new(crate::config::Config::default());
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, cw) = make_shared_with_cfg(cfg, None, &mut temp).await?;
        let total = shared.semaphore.available_permits();

        // An OnUpgrade whose request is dropped immediately: the client half
        // of the upgrade fails after the upstream half succeeded.
        let fake_on_upgrade = hyper::upgrade::on(
            Request::builder()
                .method("GET")
                .uri("http://fake/")
                .body(Full::new(Bytes::new()).boxed())
                .unwrap(),
        );

        let uri: Uri = format!("http://127.0.0.1:{}/ws", port).parse()?;
        let started = Instant::now();
        let resp = handle_websocket_upgrade(
            WsUpgradeRequest {
                facts: test_facts(&uri, hyper::HeaderMap::new()),
                uri: uri.clone(),
                fallback_scheme: hyper::http::uri::Scheme::HTTP,
                body: Bytes::new(),
                trailers: None,
                client_on_upgrade: fake_on_upgrade,
            },
            shared.clone(),
            started,
        )
        .await?;
        assert_eq!(resp.status().as_u16(), 101);

        // The relay task fails its try_join and returns; the permit comes back.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while shared.semaphore.available_permits() != total {
            assert!(
                std::time::Instant::now() < deadline,
                "the failed upgrade's permit was not released"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        // The capture holds the 101 transaction and nothing else — there is
        // no session record for a session that never started.
        cw.flush().await?;
        let content = tokio::fs::read_to_string(&tmp).await?;
        let lines: Vec<_> = content.lines().filter(|l| !l.trim().is_empty()).collect();
        assert_eq!(
            lines.len(),
            1,
            "expected only the 101 transaction: {content}"
        );
        let v: serde_json::Value = serde_json::from_str(lines[0])?;
        assert_eq!(v["type"].as_str(), Some("http_transaction"));
        assert_eq!(v["response"]["status"].as_u64(), Some(101));

        let _ = server_task.await;
        let _ = tokio::fs::remove_file(&tmp).await;
        Ok(())
    }
}
