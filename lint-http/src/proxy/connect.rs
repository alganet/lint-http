// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! CONNECT tunneling and TLS MITM upgrade.

use hyper::body::Incoming;
use hyper::upgrade::Upgraded;
use hyper::{service::service_fn, Request, Uri};
use hyper_util::rt::TokioIo;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::sync::Arc;
use tracing::{error, info, trace};

use super::http::handle_inner_request;
use super::{ServiceFuture, Shared};

#[derive(Debug)]
pub(super) struct AlwaysResolves(Arc<CertifiedKey>);

impl AlwaysResolves {
    pub(super) fn new(key: Arc<CertifiedKey>) -> Self {
        Self(key)
    }
}

impl ResolvesServerCert for AlwaysResolves {
    fn resolve(&self, _client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Whether `host` is the passthrough entry `entry` or a name under it.
///
/// Compared label by label and without regard to case, as a URI's host is:
/// a plain `ends_with` tunnelled `notexample.com` for an entry of
/// `example.com`, uninspected and unasked, and missed `Example.COM`. A
/// leading `.` or `*.` on the entry, and a trailing root `.` on either, are
/// read past.
// cite(RFC 9110 § 4.2.3): "The scheme and host are case-insensitive and normally provided in lowercase; all other components are compared in a case-sensitive manner."
fn passthrough_matches(host: &str, entry: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let entry = entry.to_ascii_lowercase();
    let entry = entry
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.');
    !entry.is_empty()
        && (host == entry
            || host
                .strip_suffix(entry)
                .is_some_and(|head| head.ends_with('.')))
}

/// Record a TLS handshake the client ended on an intercepted tunnel.
///
/// The `CONNECT` was answered `200` before the handshake began, so without
/// this a client that does not trust this proxy's CA left one clean `CONNECT`
/// record and a report of nothing, with the reason in the log alone. Only an
/// error the TLS layer raised is recorded: a reset or a close before the
/// handshake finished is no answer from the client's TLS, and stays in the log.
fn record_refused_handshake(shared: &Shared, connection_id: uuid::Uuid, error: &std::io::Error) {
    let Some(tls) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    else {
        return;
    };
    let event = crate::protocol_event::ProtocolEvent {
        timestamp: chrono::Utc::now(),
        connection_id,
        kind: crate::protocol_event::ProtocolEventKind::TlsHandshakeRefused {
            reason: tls.to_string(),
        },
    };
    shared.protocol_event_pipeline().commit_observed(&event);
}

pub(super) async fn handle_connect(
    client_conn: Upgraded,
    uri: Uri,
    shared: Arc<Shared>,
    conn_metadata: Arc<crate::connection::ConnectionMetadata>,
) -> anyhow::Result<()> {
    let host = uri.host().unwrap_or("unknown");

    // Check for passthrough domains
    if shared
        .cfg
        .tls
        .passthrough_domains
        .iter()
        .any(|d| passthrough_matches(host, d))
    {
        info!(%host, "tunneling connection (passthrough)");
        if let Err(e) = tunnel(client_conn, host, uri.port_u16().unwrap_or(443)).await {
            error!("tunnel error: {}", e);
        }
        return Ok(());
    }

    let ca = match shared.ca.as_ref() {
        Some(c) => c,
        None => {
            error!("handle_connect called when TLS CA is not configured");
            return Ok(());
        }
    };
    let cert = ca.gen_cert_for_domain(host)?;

    let mut server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AlwaysResolves::new(cert)));

    // Configure ALPN to support HTTP/2 and HTTP/1.1
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    // Wrap the hyper `Upgraded` (which implements hyper's `Read`/`Write`) with
    // `TokioIo` so it implements tokio's `AsyncRead`/`AsyncWrite` required by
    // `tokio_rustls::TlsAcceptor::accept`.
    let stream = match acceptor.accept(TokioIo::new(client_conn)).await {
        Ok(stream) => stream,
        Err(e) => {
            record_refused_handshake(&shared, conn_metadata.id, &e);
            return Err(e.into());
        }
    };

    let shutdown = shared.shutdown.clone();
    let connection_id = conn_metadata.id;
    let events = shared.clone();
    // What the client asked to reach: an inner request naming another server
    // is not forwarded there.
    let tunnel = uri.authority().cloned();
    // What the client wrote in each HTTP/1.x head inside the tunnel, as the
    // plain accept path keeps it.
    let heads = super::written_head::WrittenHeads::default();
    let written = heads.clone();
    let interim = super::interim::InterimWriter::default();
    let owed = interim.clone();
    let service = service_fn(move |req: Request<Incoming>| {
        let shared = shared.clone();
        let conn_metadata = conn_metadata.clone();
        let tunnel = tunnel.clone();
        let mut req = written.credit(req);
        req.extensions_mut().insert(owed.clone());
        let fut: ServiceFuture = Box::pin(async move {
            handle_inner_request(
                req,
                shared,
                conn_metadata,
                hyper::http::uri::Scheme::HTTPS,
                tunnel,
            )
            .await
            .map(super::dated_if_own)
        });
        fut
    });

    // Build an auto-detect HTTP connection for the TLS stream, and drive it
    // against the shutdown token exactly as the plain accept loop does — the
    // MITM leg was the one connection driver that outlived a graceful shutdown
    // until its client went away on its own.
    let builder = super::client_side_builder();
    let stream = super::written_head::HeadTap::new(stream, heads, interim);
    let conn = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
    tokio::pin!(conn);
    tokio::select! {
        res = conn.as_mut() => {
            if let Err(e) = res {
                error!("TLS connection error: {}", e);
                super::record_unparseable_request(&events, connection_id, &*e);
            }
        }
        _ = shutdown.cancelled() => {
            // Finish in-flight requests but stop reading new ones.
            conn.as_mut().graceful_shutdown();
            if let Err(e) = conn.await {
                error!("TLS connection error after graceful shutdown: {}", e);
            }
        }
    }

    Ok(())
}

async fn tunnel(upgraded: Upgraded, host: &str, port: u16) -> std::io::Result<()> {
    trace!("tunnel: connecting to {}:{}", host, port);
    let mut server = tokio::net::TcpStream::connect((host, port)).await?;
    trace!("tunnel: connected to {}:{}", host, port);
    // Wrap both sides in TokioIo so they implement tokio::AsyncRead/Write
    let mut upgraded_io = TokioIo::new(upgraded);
    let (n1, n2) = tokio::io::copy_bidirectional(&mut upgraded_io, &mut server).await?;
    trace!("tunnel: copy finished: {} bytes -> {} bytes", n1, n2);
    Ok(())
}

#[cfg(test)]
async fn tunnel_with_io<S>(mut upgraded_io: S, host: &str, port: u16) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    trace!("tunnel (test helper): connecting to {}:{}", host, port);
    let mut server = tokio::net::TcpStream::connect((host, port)).await?;
    // Perform bidirectional copy between the upgraded side and the remote server
    let (n1, n2) = tokio::io::copy_bidirectional(&mut upgraded_io, &mut server).await?;
    trace!("tunnel: copy finished: {} bytes -> {} bytes", n1, n2);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::CertificateAuthority;
    use crate::proxy::http::{handle_inner_request, handle_request};
    use crate::proxy::test_support::make_shared_with_cfg;
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::Request;
    use rstest::rstest;
    use std::sync::Arc as StdArc;
    use tokio::fs;

    /// An entry matches its own host and every name under it, label by label
    /// and without regard to case, and nothing that merely ends in its text.
    #[rstest]
    #[case("example.com", "example.com", true)]
    #[case("www.example.com", "example.com", true)]
    #[case("WWW.Example.COM", "example.com", true)]
    #[case("www.example.com", "Example.COM", true)]
    #[case("www.example.com.", "example.com", true)]
    #[case("www.example.com", "*.example.com", true)]
    #[case("www.example.com", ".example.com", true)]
    #[case("notexample.com", "example.com", false)]
    #[case("example.com.evil", "example.com", false)]
    #[case("110.0.0.1", "10.0.0.1", false)]
    #[case("127.0.0.1", "127.0.0.1", true)]
    #[case("example.com", "", false)]
    fn a_passthrough_entry_matches_its_host_and_the_names_under_it(
        #[case] host: &str,
        #[case] entry: &str,
        #[case] matches: bool,
    ) {
        assert_eq!(
            passthrough_matches(host, entry),
            matches,
            "{host} / {entry}"
        );
    }

    #[rstest]
    #[case(false, false, 405u16)]
    #[case(false, true, 200u16)]
    #[case(true, false, 405u16)]
    #[case(true, true, 405u16)]
    #[tokio::test]
    async fn connect_cases(
        #[case] use_inner: bool,
        #[case] ca_present: bool,
        #[case] expected_status: u16,
    ) -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        if ca_present {
            cfg.tls.enabled = true;
        }
        let cfg = StdArc::new(cfg);

        let mut temp = crate::proxy::test_support::TempFiles::new();
        let ca_arc = if ca_present {
            // Generated, and never removed until this guard drops: the pair was
            // written to the temp directory by every run of this test and left
            // there, since there was no teardown at all.
            let mut temp = crate::temp_files::TempFiles::new();
            let cert_path = temp.path("test_ca", "crt");
            let key_path = temp.path("test_ca", "key");
            let ca = CertificateAuthority::load_or_generate(&cert_path, &key_path).await?;
            Some(ca)
        } else {
            None
        };

        let (shared, tmp_path, _cw) = make_shared_with_cfg(cfg, ca_arc.clone(), &mut temp).await?;

        let req = Request::builder()
            .method("CONNECT")
            .uri("example.com:443")
            .body(Full::new(Bytes::new()).boxed())?;

        let conn_metadata = StdArc::new(crate::connection::ConnectionMetadata::new(
            "127.0.0.1:12345".parse()?,
        ));

        let resp = if use_inner {
            handle_inner_request(
                req,
                shared.clone(),
                conn_metadata,
                hyper::http::uri::Scheme::HTTP,
                None,
            )
            .await?
        } else {
            handle_request(
                req,
                shared.clone(),
                conn_metadata,
                hyper::http::uri::Scheme::HTTP,
            )
            .await?
        };

        assert_eq!(resp.status().as_u16(), expected_status);

        let _ = fs::remove_file(&tmp_path).await;
        Ok(())
    }

    /// A handshake the client's TLS refused is recorded on the tunnel's
    /// connection; one that merely stopped (an early close) is not, since
    /// nothing said no.
    #[tokio::test]
    async fn only_a_tls_refusal_is_recorded() -> anyhow::Result<()> {
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, cw) = make_shared_with_cfg(
            StdArc::new(crate::config::Config::default()),
            None,
            &mut temp,
        )
        .await?;
        let connection_id = uuid::Uuid::new_v4();
        let refused = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(rustls::AlertDescription::UnknownCA),
        );
        let closed = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
        record_refused_handshake(&shared, connection_id, &refused);
        record_refused_handshake(&shared, connection_id, &closed);

        cw.flush().await?;
        let reasons: Vec<String> = crate::capture::load_capture_records(&tmp)
            .await?
            .into_iter()
            .filter_map(|r| match r {
                crate::capture::CaptureRecord::ProtocolEvent(e) => match e.event.kind {
                    crate::protocol_event::ProtocolEventKind::TlsHandshakeRefused { reason } => {
                        Some(reason)
                    }
                    _ => None,
                },
                _ => None,
            })
            .collect();
        assert_eq!(reasons, vec!["received fatal alert: UnknownCA".to_string()]);

        let _ = fs::remove_file(&tmp).await;
        Ok(())
    }

    #[tokio::test]
    async fn tunnel_copies_data_between_sides() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Start a simple TCP server that reads 'ping' and replies 'pong'
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4];
                if sock.read_exact(&mut buf).await.is_ok() {
                    assert_eq!(&buf, b"ping");
                    let _ = sock.write_all(b"pong").await;
                }
            }
        });

        // Create a duplex pair to simulate the upgraded client side
        let (mut client_side, server_side) = tokio::io::duplex(64);

        // Run the tunnel helper which will connect to the mock server and copy data
        let t = tokio::spawn(async move { tunnel_with_io(server_side, "127.0.0.1", port).await });

        // Write 'ping' from the client side and read 'pong' in response
        tokio::io::AsyncWriteExt::write_all(&mut client_side, b"ping").await?;
        let mut resp = [0u8; 4];
        tokio::io::AsyncReadExt::read_exact(&mut client_side, &mut resp).await?;
        assert_eq!(&resp, b"pong");

        // Close the client side to let tunnel finish
        drop(client_side);
        let res = t.await?;
        assert!(res.is_ok());

        let _ = server_task.await;
        Ok(())
    }

    #[tokio::test]
    async fn tunnel_fails_when_remote_not_listening() -> anyhow::Result<()> {
        use tokio::io::AsyncWriteExt;

        // A port that refuses, held for the whole test
        let (_held, port) = crate::test_helpers::refusing_port()?;

        // Create a duplex pair to simulate the upgraded client side
        let (mut client_side, server_side) = tokio::io::duplex(64);

        // Run the tunnel helper which should fail to connect
        let t = tokio::spawn(async move { tunnel_with_io(server_side, "127.0.0.1", port).await });

        // Write some data; the tunnel should error when trying to connect
        let _ = client_side.write_all(b"ping").await;

        let res = t.await?;
        assert!(res.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn tunnel_completes_when_remote_closes_early() -> anyhow::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::time::timeout;

        // Start a simple TCP server that reads a couple bytes then closes
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                // read two bytes then close
                let mut buf = [0u8; 2];
                let _ = sock.read_exact(&mut buf).await;
                // drop socket to close prematurely
                drop(sock);
            }
        });

        let (mut client_side, server_side) = tokio::io::duplex(64);
        let t = tokio::spawn(async move { tunnel_with_io(server_side, "127.0.0.1", port).await });

        // send 4 bytes even though server only reads 2 and then closes
        client_side.write_all(b"ping").await?;

        // closing client side to let tunnel finish
        drop(client_side);
        // Ensure the tunnel finishes quickly instead of hanging indefinitely.
        let res = timeout(std::time::Duration::from_secs(2), t)
            .await
            .map_err(|_| anyhow::anyhow!("tunnel did not complete within timeout"))??;
        // The tunnel may succeed or return an IO error depending on timing; that's acceptable
        // as long as it didn't hang or panic (timeout/JoinError would have been returned above).
        let _ = res;
        let _ = server_task.await;
        Ok(())
    }
}
