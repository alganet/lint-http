// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;
use wiremock::{Mock, MockServer, ResponseTemplate};

mod common;
use common::{start_run_proxy_and_wait, tls_config, TempFiles};

// Unified helper: perform CONNECT, do TLS handshake trusting `ca_cert_path`, optionally advertise ALPNs, optionally send an inner request.
// Returns (negotiated_alpn, optional_response_bytes).
async fn perform_connect_and_tls_with_alpn_opt(
    proxy_addr: SocketAddr,
    connect_host: &str,
    connect_port: u16,
    ca_cert_path: &std::path::Path,
    alpn_protocols: Option<&[&str]>,
    inner_request: Option<&str>,
) -> anyhow::Result<(Option<String>, Option<Vec<u8>>)> {
    use rustls::client::ClientConfig;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::RootCertStore;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Connect TCP
    let mut stream = tokio::net::TcpStream::connect(proxy_addr).await?;

    // Send CONNECT
    let connect = format!(
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n",
        host = connect_host,
        port = connect_port
    );
    stream.write_all(connect.as_bytes()).await?;

    // Read response headers until \r\n\r\n
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if Instant::now() > deadline {
            return Err(anyhow::anyhow!("timeout reading CONNECT response"));
        }
        let n = match timeout(Duration::from_millis(500), stream.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                } else {
                    return Err(anyhow::anyhow!("unexpected EOF reading CONNECT response"));
                }
            }
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => continue,
        };
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let hdrs = String::from_utf8_lossy(&buf);
    if !hdrs.starts_with("HTTP/1.1 200") && !hdrs.starts_with("HTTP/1.1 2") {
        return Err(anyhow::anyhow!("CONNECT not successful: {}", hdrs));
    }

    // Setup TLS client config trusting ca_cert_path
    let mut root_store = RootCertStore::empty();
    let certs: Vec<_> =
        CertificateDer::pem_file_iter(ca_cert_path)?.collect::<Result<Vec<_>, _>>()?;
    // Pass the parsed certificate DER buffers directly to RootCertStore
    root_store.add_parsable_certificates(certs);
    let mut client_cfg = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    // Set ALPN if requested
    if let Some(alpns) = alpn_protocols {
        client_cfg.alpn_protocols = alpns.iter().map(|s| s.as_bytes().to_vec()).collect();
    }

    let connector = TlsConnector::from(std::sync::Arc::new(client_cfg));
    let server_name = ServerName::try_from(connect_host.to_string())
        .map_err(|_| anyhow::anyhow!("invalid server name"))?;

    let mut tls = connector.connect(server_name, stream).await?;

    // Read negotiated ALPN from client-side connection
    let negotiated = tls
        .get_ref()
        .1
        .alpn_protocol()
        .map(|v| String::from_utf8_lossy(v).into_owned());

    // If requested, send inner request and read response
    let resp_opt = if let Some(req) = inner_request {
        tls.write_all(req.as_bytes()).await?;

        // Read until we have some body or timeout
        let mut resp = Vec::new();
        let deadline2 = Instant::now() + Duration::from_secs(3);
        loop {
            if Instant::now() > deadline2 {
                break;
            }
            let mut tmp2 = [0u8; 1024];
            match timeout(Duration::from_millis(500), tls.read(&mut tmp2)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    resp.extend_from_slice(&tmp2[..n]);
                    // quick heuristic: stop if we see mock body 'ok'
                    if resp.windows(2).any(|w| w == b"ok") {
                        break;
                    }
                }
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => continue,
            }
        }
        Some(resp)
    } else {
        None
    };

    Ok((negotiated, resp_opt))
}

// Backwards-compatible wrapper kept for tests: forwards to unified helper.
async fn perform_connect_and_tls_with_alpn(
    proxy_addr: SocketAddr,
    connect_host: &str,
    connect_port: u16,
    ca_cert_path: &std::path::Path,
    alpn_protocols: &[&str],
    inner_request: Option<&str>,
) -> anyhow::Result<Option<String>> {
    let (neg, _resp) = perform_connect_and_tls_with_alpn_opt(
        proxy_addr,
        connect_host,
        connect_port,
        ca_cert_path,
        Some(alpn_protocols),
        inner_request,
    )
    .await?;
    Ok(neg)
}

/// A TLS origin for `localhost` ([`common::localhost_tls`]), answering every
/// request `200 ok` and counting them.
async fn spawn_tls_origin(
    temp: &mut TempFiles,
) -> anyhow::Result<(u16, String, std::sync::Arc<std::sync::atomic::AtomicUsize>)> {
    let (mut tls, ca_path) = common::localhost_tls(temp).await?;
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = hits.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let counted = counted.clone();
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(sock).await else {
                    return;
                };
                let service = hyper::service::service_fn(move |_req| {
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    async {
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(
                            http_body_util::Full::new(bytes::Bytes::from_static(b"ok")),
                        ))
                    }
                });
                let _ = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                .await;
            });
        }
    });
    Ok((port, ca_path, hits))
}

/// Wait for the origin to have seen a request, up to half a second.
async fn hits_after(hits: &std::sync::atomic::AtomicUsize) -> usize {
    for _ in 0..10 {
        let n = hits.load(std::sync::atomic::Ordering::SeqCst);
        if n > 0 {
            return n;
        }
        sleep(Duration::from_millis(50)).await;
    }
    hits.load(std::sync::atomic::Ordering::SeqCst)
}

#[tokio::test]
async fn connect_tls_full_forwarding() -> anyhow::Result<()> {
    // 2) Build config with TLS enabled and temp CA paths
    let mut temp = TempFiles::new();
    let (port, origin_ca, hits) = spawn_tls_origin(&mut temp).await?;
    let mut cfg = tls_config(&mut temp);
    cfg.general.upstream_extra_ca_certs = vec![origin_ca];
    let cert_path = common::ca_cert_path(&cfg);

    // 3) Start proxy and wait
    let (handle, addr, _cap_path) = start_run_proxy_and_wait(cfg.clone(), &mut temp).await?;

    // 4) Perform CONNECT + TLS + inner request
    let host = "localhost";
    let inner = format!("GET / HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");

    let (_neg, resp_opt) =
        perform_connect_and_tls_with_alpn_opt(addr, host, port, &cert_path, None, Some(&inner))
            .await?;
    let resp_bytes = resp_opt.ok_or_else(|| anyhow::anyhow!("no response bytes"))?;
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(resp_str.contains("200"));

    // 5) Verify the origin the tunnel was opened to saw the request
    assert!(hits_after(&hits).await > 0);

    // 6) Cleanup
    handle.abort();
    let _ = handle.await;

    // remove temp files

    Ok(())
}

#[tokio::test]
async fn connect_tls_alpn_client_selects_http1() -> anyhow::Result<()> {
    // 2) Build config with TLS enabled and temp CA paths
    let mut temp = TempFiles::new();
    let (port, origin_ca, hits) = spawn_tls_origin(&mut temp).await?;
    let mut cfg = tls_config(&mut temp);
    cfg.general.upstream_extra_ca_certs = vec![origin_ca];
    let cert_path = common::ca_cert_path(&cfg);

    // 3) Start proxy and wait
    let (handle, addr, _cap_path) = start_run_proxy_and_wait(cfg.clone(), &mut temp).await?;

    // 4) Perform CONNECT + TLS + inner request, advertising http/1.1
    let host = "localhost";
    let inner = format!("GET / HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n");

    let negotiated = perform_connect_and_tls_with_alpn(
        addr,
        host,
        port,
        &cert_path,
        &["http/1.1"],
        Some(&inner),
    )
    .await?;

    assert_eq!(negotiated.as_deref(), Some("http/1.1"));

    // 5) Verify the origin the tunnel was opened to saw the request
    assert!(hits_after(&hits).await > 0);

    // 6) Cleanup
    handle.abort();
    let _ = handle.await;

    // remove temp files

    Ok(())
}

#[tokio::test]
async fn connect_tls_alpn_mismatch_fails_handshake() -> anyhow::Result<()> {
    // 1) Start upstream mock
    let mock = MockServer::start().await;
    Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&mock)
        .await;

    // 2) Build config with TLS enabled and temp CA paths
    let mut temp = TempFiles::new();
    let cfg = tls_config(&mut temp);
    let cert_path = common::ca_cert_path(&cfg);

    // 3) Start proxy and wait
    let (handle, addr, _cap_path) = start_run_proxy_and_wait(cfg.clone(), &mut temp).await?;

    // 4) Perform CONNECT + TLS + inner request, advertising only 'h3' which does not match server
    let host = "example.com";
    let inner = format!(
        "GET http://127.0.0.1:{}/ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        mock.address().port(),
        mock.address().port()
    );

    // Expect the TLS handshake to fail because the client advertises an ALPN with
    // no overlap with the server's offered protocols (server offers h2/http/1.1).
    let err = perform_connect_and_tls_with_alpn(
        addr,
        host,
        mock.address().port(),
        &cert_path,
        &["h3"],
        Some(&inner),
    )
    .await
    .expect_err("handshake should fail with NoApplicationProtocol");
    let msg = format!("{}", err);
    assert!(
        msg.contains("NoApplicationProtocol") || msg.contains("no application protocol"),
        "{msg}"
    );

    // 5) Because the TLS handshake failed due to ALPN mismatch, the upstream
    // mock should not have received any requests.
    let reqs = mock.received_requests().await.expect("received requests");
    assert!(reqs.is_empty());

    // 6) Cleanup
    handle.abort();
    let _ = handle.await;

    // remove temp files

    Ok(())
}

/// The tunnel request is judged, and its defects are reachable.
///
/// A CONNECT used to be consumed by the upgrade without ever becoming a
/// transaction, so the first message every HTTPS client sends through this
/// proxy was never linted — and the defects about a tunnel's target could not
/// fire at all, whatever a client sent. These targets are malformed, which is
/// why they go to a proxy under test and nowhere else.
#[tokio::test]
async fn a_malformed_tunnel_target_is_reported_against_the_client() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut temp = TempFiles::new();
    let mut cfg = tls_config(&mut temp);
    // The default configuration enables nothing, so the rule that reads a
    // request target has to be asked for by name.
    let mut table = toml::map::Map::new();
    table.insert("enabled".to_string(), toml::Value::Boolean(true));
    cfg.rules.insert(
        "request_target_form_valid".to_string(),
        toml::Value::Table(table),
    );
    let (handle, addr, cap_path) = start_run_proxy_and_wait(cfg, &mut temp).await?;

    // `<host>` with no port is a different defect from `:<port>` with no host,
    // and the third has neither — the authority-form target's three ways of
    // being incomplete.
    for target in [":443", "example.com:", "example.com"] {
        let mut stream = tokio::net::TcpStream::connect(addr).await?;
        let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        stream.write_all(req.as_bytes()).await?;
        let mut buf = [0u8; 64];
        let _ = timeout(Duration::from_secs(3), stream.read(&mut buf)).await;
        drop(stream);
    }

    // Captures are written after the response, so wait for all three.
    let deadline = Instant::now() + Duration::from_secs(10);
    let found = loop {
        let content = tokio::fs::read_to_string(&cap_path)
            .await
            .unwrap_or_default();
        let connects: Vec<serde_json::Value> = content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter(|v| v["request"]["method"] == "CONNECT")
            .collect();
        if connects.len() >= 3 || Instant::now() > deadline {
            break connects;
        }
        sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(found.len(), 3, "not every CONNECT was recorded: {found:?}");

    let mut seen: Vec<String> = Vec::new();
    for c in &found {
        // The 200 on this record is the proxy's own, so nothing may read it as
        // an origin's response.
        assert_eq!(c["upstream_never_answered"], true);
        for v in c["violations"].as_array().into_iter().flatten() {
            // Every finding here is about the request, so it is the client's.
            assert_eq!(v["party"], "client", "not the client's defect: {v}");
            if let Some(id) = v["violation"].as_str() {
                seen.push(id.to_string());
            }
        }
    }
    for want in [
        "authority_tunnel_host_empty",
        "authority_tunnel_port_empty",
        "request_target_malformed",
    ] {
        assert!(seen.contains(&want.to_string()), "no {want} among {seen:?}");
    }

    handle.abort();
    Ok(())
}

/// Inside an intercepted tunnel the client's connection is TLS, and an
/// interim response written beneath hyper has to be flushed through it to be
/// early: the origin's `103` reaches the client before the origin has sent
/// its final response.
#[tokio::test]
async fn an_interim_response_crosses_an_intercepted_tunnel_early() -> anyhow::Result<()> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const HOLD: Duration = Duration::from_millis(500);
    let mut temp = TempFiles::new();
    let (origin_tls, origin_ca) = common::localhost_tls(&mut temp).await?;
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(origin_tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = tls
                    .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload\r\n\r\n")
                    .await;
                let _ = tls.flush().await;
                sleep(HOLD).await;
                let _ = tls
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
                let _ = tls.flush().await;
            });
        }
    });

    let mut cfg = tls_config(&mut temp);
    cfg.general.upstream_extra_ca_certs = vec![origin_ca];
    let cert_path = common::ca_cert_path(&cfg);
    let (handle, proxy, _cap) = start_run_proxy_and_wait(cfg, &mut temp).await?;

    let mut stream = tokio::net::TcpStream::connect(proxy).await?;
    stream
        .write_all(
            format!("CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    let mut reply = Vec::new();
    let mut tmp = [0u8; 1024];
    while !reply.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = timeout(Duration::from_secs(3), stream.read(&mut tmp)).await??;
        anyhow::ensure!(n > 0, "EOF before the CONNECT reply");
        reply.extend_from_slice(&tmp[..n]);
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(
        CertificateDer::pem_file_iter(&cert_path)?.collect::<Result<Vec<_>, _>>()?,
    );
    let client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut tls = TlsConnector::from(std::sync::Arc::new(client_cfg))
        .connect(ServerName::try_from("localhost")?, stream)
        .await?;
    tls.write_all(format!("GET /p HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n").as_bytes())
        .await?;

    let mut got = Vec::new();
    let early = timeout(HOLD / 2, async {
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tls.read(&mut tmp).await?;
            anyhow::ensure!(n > 0, "EOF");
            got.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    })
    .await;
    let text = String::from_utf8_lossy(&got).to_string();
    assert!(
        matches!(early, Ok(Ok(()))),
        "no head within {:?}: {text}",
        HOLD / 2
    );
    assert!(text.starts_with("HTTP/1.1 103 Early Hints\r\n"), "{text}");
    assert!(
        !text.contains(" 200 "),
        "the final response is not yet sent: {text}"
    );

    handle.abort();
    let _ = handle.await;
    Ok(())
}

/// How long the early-hints origin holds a final response after its `103`.
const HOLD: Duration = Duration::from_millis(500);

/// A TLS origin speaking only HTTP/2 that answers a `POST` with its body,
/// and any other request with a `103 Early Hints`, then, [`HOLD`] later,
/// `200` and `ok`. Returns its port, the
/// CA path a client trusts it by, and how many connections it has accepted.
async fn early_hints_h2_origin(
    temp: &mut TempFiles,
) -> anyhow::Result<(u16, String, std::sync::Arc<std::sync::atomic::AtomicUsize>)> {
    use bytes::Bytes;

    let (mut origin_tls, origin_ca) = common::localhost_tls(temp).await?;
    origin_tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(origin_tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = accepted.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(sock).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    tokio::spawn(async move {
                        if req.method() == hyper::Method::POST {
                            // Echoed whole, flow control and all.
                            let mut body = req.into_body();
                            let mut echo = Vec::new();
                            while let Some(Ok(chunk)) = body.data().await {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                echo.extend_from_slice(&chunk);
                            }
                            let head = hyper::Response::builder()
                                .header("content-length", echo.len())
                                .body(())
                                .expect("a 200");
                            if let Ok(mut send) = respond.send_response(head, false) {
                                let _ = send.send_data(Bytes::from(echo), true);
                            }
                            return;
                        }
                        let early = hyper::Response::builder()
                            .status(103)
                            .header("link", "</s.css>; rel=preload")
                            .body(())
                            .expect("a 103");
                        let _ = respond.send_informational(early);
                        sleep(HOLD).await;
                        let head = hyper::Response::builder()
                            .header("content-length", "2")
                            .body(())
                            .expect("a 200");
                        if let Ok(mut send) = respond.send_response(head, false) {
                            let _ = send.send_data(Bytes::from_static(b"ok"), true);
                        }
                    });
                }
            });
        }
    });
    Ok((port, origin_ca, accepted))
}

/// A tunnel to `localhost:port` through the proxy, intercepted, its TLS
/// offering `alpn`.
async fn intercepted_tunnel(
    proxy: SocketAddr,
    port: u16,
    cert_path: &std::path::Path,
    alpn: &[&[u8]],
) -> anyhow::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, ServerName};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::TcpStream::connect(proxy).await?;
    stream
        .write_all(
            format!("CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    let mut reply = Vec::new();
    let mut tmp = [0u8; 1024];
    while !reply.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = timeout(Duration::from_secs(3), stream.read(&mut tmp)).await??;
        anyhow::ensure!(n > 0, "EOF before the CONNECT reply");
        reply.extend_from_slice(&tmp[..n]);
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(
        CertificateDer::pem_file_iter(cert_path)?.collect::<Result<Vec<_>, _>>()?,
    );
    let mut client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(TlsConnector::from(std::sync::Arc::new(client_cfg))
        .connect(ServerName::try_from("localhost")?, stream)
        .await?)
}

/// An origin speaking HTTP/2 hands its interim response to an HTTP/1.1 client,
/// early, from the first request: hyper's HTTP/2 client reads a `1xx` and
/// drops it, so every `https` request starts on a path of the proxy's own,
/// which also holds the origin one connection.
#[tokio::test]
async fn an_http_2_origins_interim_response_reaches_the_client_from_the_first_request(
) -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut temp = TempFiles::new();
    let (port, origin_ca, accepted) = early_hints_h2_origin(&mut temp).await?;
    let mut cfg = tls_config(&mut temp);
    cfg.general.upstream_extra_ca_certs = vec![origin_ca];
    let cert_path = common::ca_cert_path(&cfg);
    let (handle, proxy, _cap) = start_run_proxy_and_wait(cfg, &mut temp).await?;
    let mut tls = intercepted_tunnel(proxy, port, &cert_path, &[]).await?;
    let mut tmp = [0u8; 1024];

    for path in ["/first", "/second"] {
        tls.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n").as_bytes())
            .await?;
        let mut got = Vec::new();
        let early = timeout(HOLD / 2, async {
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = tls.read(&mut tmp).await?;
                anyhow::ensure!(n > 0, "EOF");
                got.extend_from_slice(&tmp[..n]);
            }
            Ok(())
        })
        .await;
        let text = String::from_utf8_lossy(&got).to_string();
        assert!(
            matches!(early, Ok(Ok(()))),
            "{path}: no head within {:?}: {text}",
            HOLD / 2
        );
        assert!(
            text.starts_with("HTTP/1.1 103 Early Hints\r\n"),
            "{path}: {text}"
        );
        assert!(
            text.to_ascii_lowercase()
                .contains("link: </s.css>; rel=preload\r\n"),
            "{path}: {text}"
        );
        assert!(
            !text.contains(" 200 "),
            "{path}: the final response is not yet sent: {text}"
        );

        timeout(HOLD * 4, async {
            while !got.windows(6).any(|w| w == b"\r\n\r\nok") {
                let n = tls.read(&mut tmp).await?;
                anyhow::ensure!(n > 0, "EOF");
                got.extend_from_slice(&tmp[..n]);
            }
            Ok(())
        })
        .await??;
        let text = String::from_utf8_lossy(&got).to_string();
        assert!(text.contains("HTTP/1.1 200"), "{path}: {text}");
    }
    assert_eq!(
        accepted.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the origin is held one connection"
    );

    handle.abort();
    let _ = handle.await;
    Ok(())
}

/// An HTTP/2 client is handed the origin's interim response too, as a HEADERS
/// frame of its own ahead of the final response. hyper's HTTP/2 server sends
/// no `1xx`, so a client that chose `h2` in the tunnel is served on the `h2`
/// crate instead. A body larger than a stream's window crosses it both ways,
/// and a `CONNECT` sent inside is refused as over HTTP/1.1.
#[tokio::test]
async fn an_http_2_client_is_handed_the_origins_interim_response() -> anyhow::Result<()> {
    use bytes::Bytes;
    use std::future::poll_fn;

    let mut temp = TempFiles::new();
    let (port, origin_ca, accepted) = early_hints_h2_origin(&mut temp).await?;
    let mut cfg = tls_config(&mut temp);
    cfg.general.upstream_extra_ca_certs = vec![origin_ca];
    let cert_path = common::ca_cert_path(&cfg);
    let (handle, proxy, _cap) = start_run_proxy_and_wait(cfg, &mut temp).await?;
    let tls = intercepted_tunnel(proxy, port, &cert_path, &[b"h2"]).await?;
    anyhow::ensure!(
        tls.get_ref().1.alpn_protocol() == Some(b"h2"),
        "the tunnel did not negotiate h2"
    );
    let (send, conn) = h2::client::handshake(tls).await?;
    tokio::spawn(conn);
    let mut send = send.ready().await?;

    for path in ["/first", "/second"] {
        let req = hyper::Request::get(format!("https://localhost:{port}{path}")).body(())?;
        let (mut response, _) = send.send_request(req, true)?;
        let early = timeout(HOLD / 2, poll_fn(|cx| response.poll_informational(cx))).await;
        let early = match early {
            Ok(Some(early)) => early?,
            Ok(None) => anyhow::bail!("{path}: the final response came with no 103 before it"),
            Err(_) => anyhow::bail!("{path}: no 103 within {:?}", HOLD / 2),
        };
        assert_eq!(early.status(), 103, "{path}");
        assert_eq!(
            early.headers().get("link").map(|v| v.as_bytes()),
            Some(&b"</s.css>; rel=preload"[..]),
            "{path}"
        );
        let response = timeout(HOLD * 4, response).await??;
        assert_eq!(response.status(), 200, "{path}");
        let mut body = response.into_body();
        let mut got = Vec::new();
        while let Some(chunk) = timeout(HOLD * 4, body.data()).await? {
            let chunk = chunk?;
            let _ = body.flow_control().release_capacity(chunk.len());
            got.extend_from_slice(&chunk);
        }
        assert_eq!(got, b"ok", "{path}");
    }
    assert_eq!(
        accepted.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the origin is held one connection"
    );

    // Larger than either side's stream window, both ways.
    let sent: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let req = hyper::Request::post(format!("https://localhost:{port}/echo"))
        .header("content-length", sent.len())
        .body(())?;
    let (response, mut upload) = send.send_request(req, false)?;
    let mut rest = Bytes::from(sent.clone());
    while !rest.is_empty() {
        upload.reserve_capacity(rest.len());
        let granted = timeout(
            Duration::from_secs(5),
            poll_fn(|cx| upload.poll_capacity(cx)),
        )
        .await?
        .ok_or_else(|| anyhow::anyhow!("the upload stream closed"))??;
        let chunk = rest.split_to(granted.min(rest.len()));
        upload.send_data(chunk, rest.is_empty())?;
    }
    let response = timeout(Duration::from_secs(5), response).await??;
    assert_eq!(response.status(), 200, "the echo");
    let mut body = response.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = timeout(Duration::from_secs(5), body.data()).await? {
        let chunk = chunk?;
        let _ = body.flow_control().release_capacity(chunk.len());
        got.extend_from_slice(&chunk);
    }
    assert!(got == sent, "echoed {} of {} octets", got.len(), sent.len());

    let req = hyper::Request::connect(format!("localhost:{port}")).body(())?;
    let (response, _) = send.send_request(req, true)?;
    let response = timeout(Duration::from_secs(3), response).await??;
    assert_eq!(response.status(), 405, "a CONNECT inside the tunnel");

    handle.abort();
    let _ = handle.await;
    Ok(())
}

/// A tunnel opened for plaintext HTTP, as Node's `fetch` opens one for an
/// `http://` target, carries a request the proxy reads and forwards, and an
/// opaque protocol is relayed untouched. Every tunnel used to start a TLS
/// handshake, so the request was refused as a corrupt record.
#[tokio::test]
async fn a_tunnel_carrying_plain_http_or_another_protocol_is_not_read_as_tls() -> anyhow::Result<()>
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mock = MockServer::start().await;
    Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/plain"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&mock)
        .await;
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let echo_port = echo.local_addr()?.port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let mut temp = TempFiles::new();
    let cfg = tls_config(&mut temp);
    let (handle, proxy, _cap) = start_run_proxy_and_wait(cfg, &mut temp).await?;

    async fn open(proxy: SocketAddr, port: u16) -> anyhow::Result<tokio::net::TcpStream> {
        let mut s = tokio::net::TcpStream::connect(proxy).await?;
        s.write_all(
            format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .as_bytes(),
        )
        .await?;
        let mut reply = Vec::new();
        let mut b = [0u8; 512];
        while !reply.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = timeout(Duration::from_secs(3), s.read(&mut b)).await??;
            anyhow::ensure!(n > 0, "EOF before the CONNECT reply");
            reply.extend_from_slice(&b[..n]);
        }
        anyhow::ensure!(
            reply.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&reply)
        );
        Ok(s)
    }

    let port = mock.address().port();
    let mut s = open(proxy, port).await?;
    s.write_all(
        format!("GET /plain HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await?;
    let mut got = Vec::new();
    timeout(Duration::from_secs(3), s.read_to_end(&mut got)).await??;
    let text = String::from_utf8_lossy(&got);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.ends_with("ok"), "{text}");

    let mut s = open(proxy, echo_port).await?;
    s.write_all(b"\x00\x01opaque").await?;
    let mut back = [0u8; 8];
    timeout(Duration::from_secs(3), s.read_exact(&mut back)).await??;
    assert_eq!(&back, b"\x00\x01opaque");

    handle.abort();
    let _ = handle.await;
    Ok(())
}

/// With TLS interception off, an HTTPS tunnel is relayed opaque: the client's
/// own handshake reaches the origin, and its request is answered. It used to be
/// refused `405`, though the configuration documents an opaque tunnel.
#[tokio::test]
async fn with_interception_off_an_https_tunnel_is_relayed_opaque() -> anyhow::Result<()> {
    let mut temp = TempFiles::new();
    let (port, origin_ca, hits) = spawn_tls_origin(&mut temp).await?;
    let mut cfg = tls_config(&mut temp);
    cfg.tls.enabled = false;
    let (handle, addr, _cap) = start_run_proxy_and_wait(cfg, &mut temp).await?;

    let inner = format!("GET / HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n");
    let (_neg, resp) = perform_connect_and_tls_with_alpn_opt(
        addr,
        "localhost",
        port,
        std::path::Path::new(&origin_ca),
        None,
        Some(&inner),
    )
    .await?;
    let text = String::from_utf8_lossy(&resp.unwrap_or_default()).to_string();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(hits_after(&hits).await > 0);

    handle.abort();
    let _ = handle.await;
    Ok(())
}

/// An origin that ends a TLS connection in order part-way through a body --
/// `close_notify`, then the close -- has the intercepted client's connection
/// end in order too, after every octet it sent.
///
/// The client reads the declared length against what arrived to know the body
/// is short; how the connection ended says whether what arrived can be
/// trusted. A TLS client meeting a close with no `close_notify` is told the
/// stream may have been truncated by somebody else, and apt, told so, drops
/// what it had not yet written to its partial file and fetches the package
/// whole. The intercepted leg used to end that way whenever its upstream body
/// failed: the connection was dropped with the alert unsent.
// cite(RFC 9846 § 6.1): "Each party MUST send a "close_notify" alert before closing its write side of the connection, unless it has already sent some error alert."
// cite(RFC 9846 § 6.1): "If a transport-level close is received prior to a "close_notify", the receiver cannot know that all the data that was sent has been received."
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_orderly_close_mid_body_reaches_the_intercepted_client_in_order() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut temp = TempFiles::new();
    let (mut tls, origin_ca) = common::localhost_tls(&mut temp).await?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(sock).await else {
                    return;
                };
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let mut cut = b"HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n".to_vec();
                cut.extend(std::iter::repeat_n(b'x', 1000));
                let _ = stream.write_all(&cut).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let mut cfg = tls_config(&mut temp);
    cfg.general.upstream_extra_ca_certs = vec![origin_ca];
    let cert_path = common::ca_cert_path(&cfg);
    let (handle, proxy, _cap) = start_run_proxy_and_wait(cfg, &mut temp).await?;

    let mut tls = intercepted_tunnel(proxy, port, &cert_path, &[b"http/1.1"]).await?;
    tls.write_all(format!("GET /cut HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n").as_bytes())
        .await?;
    let mut got = Vec::new();
    let mut tmp = [0u8; 4096];
    let ended = timeout(Duration::from_secs(5), async {
        loop {
            match tls.read(&mut tmp).await {
                Ok(0) => return Ok(()),
                Ok(n) => got.extend_from_slice(&tmp[..n]),
                Err(e) => return Err(e),
            }
        }
    })
    .await?;
    let body = got
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| got.len() - i - 4);
    assert_eq!(body, Some(1000), "{}", String::from_utf8_lossy(&got));
    assert!(
        ended.is_ok(),
        "the origin closed in order, and the client was told {ended:?}"
    );

    handle.abort();
    let _ = handle.await;
    Ok(())
}
