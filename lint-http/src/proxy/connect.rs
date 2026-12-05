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
        timestamp: jiff::Timestamp::now(),
        connection_id,
        kind: crate::protocol_event::ProtocolEventKind::TlsHandshakeRefused {
            reason: tls.to_string(),
        },
    };
    shared.protocol_event_pipeline().commit_observed(&event);
}

/// What a tunnel carries, judged from the first octets its client sent.
///
/// `CONNECT` asks for a tunnel and says nothing of what goes through it: RFC
/// 9110 § 9.3.6 has the proxy relay octets both ways. Most clients open one to
/// speak TLS, but not all: Node's `fetch` (undici's proxy agent) tunnels a
/// plain `http://` request too, and this proxy used to start a TLS handshake
/// on every tunnel, so a request it could have read was refused as a corrupt
/// TLS record and never reached its origin.
#[derive(Debug, PartialEq, Eq)]
enum TunnelContent {
    /// A TLS record (a handshake opens with content type 22).
    Tls,
    /// The start of an HTTP/1.x request line, or the HTTP/2 preface.
    Http,
    /// Neither: relayed untouched.
    Other,
}

// cite(RFC 9110 § 9.3.6): "The CONNECT method requests that the recipient establish a tunnel to the destination origin server identified by the request target and, if successful, thereafter restrict its behavior to blind forwarding of data, in both directions, until the tunnel is closed."
fn tunnel_content(first: &[u8]) -> TunnelContent {
    if first.first() == Some(&0x16) {
        return TunnelContent::Tls;
    }
    // A method is a token; every registered one, and every one a client
    // writes, is uppercase letters. The segment may end before the space.
    let method = first.split(|b| *b == b' ').next().unwrap_or(first);
    let opens_a_request = !method.is_empty()
        && method.len() <= 32
        && method.iter().all(u8::is_ascii_uppercase)
        && (method.len() < first.len() || first.len() <= 32);
    if opens_a_request {
        TunnelContent::Http
    } else {
        TunnelContent::Other
    }
}

/// An IO that hands back octets already read from it before reading more.
struct Rewind<T> {
    prefix: bytes::Bytes,
    inner: T,
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Rewind<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            let head = self.prefix.split_to(n);
            buf.put_slice(&head);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Rewind<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    // Delegated, not left to the default, which writes the first buffer alone:
    // rustls writes a refused handshake's alert as a vectored last gasp, once,
    // and the default dropped every buffer after the first, so a client
    // offering no protocol this proxy speaks saw an EOF and not the alert.
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

pub(super) async fn handle_connect(
    client_conn: Upgraded,
    uri: Uri,
    shared: Arc<Shared>,
    conn_metadata: Arc<crate::connection::ConnectionMetadata>,
) -> anyhow::Result<()> {
    use tokio::io::AsyncReadExt;
    let host = uri.host().unwrap_or("unknown");
    let port = uri.port_u16().unwrap_or(443);

    // Check for passthrough domains
    if shared
        .cfg
        .tls
        .passthrough_domains
        .iter()
        .any(|d| passthrough_matches(host, d))
    {
        info!(%host, "tunneling connection (passthrough)");
        if let Err(e) = tunnel(TokioIo::new(client_conn), host, port).await {
            error!("tunnel error: {}", e);
        }
        return Ok(());
    }

    // The client speaks first in TLS and in HTTP, and what it says first
    // decides how the tunnel is read; the octets are handed back to whichever
    // reader takes it.
    let mut client = TokioIo::new(client_conn);
    let mut first = vec![0u8; 4096];
    let n = client.read(&mut first).await?;
    if n == 0 {
        return Ok(());
    }
    first.truncate(n);
    let content = tunnel_content(&first);
    let client = Rewind {
        prefix: bytes::Bytes::from(first),
        inner: client,
    };

    match content {
        TunnelContent::Other => {
            info!(%host, "tunneling connection (neither TLS nor HTTP)");
            if let Err(e) = tunnel(client, host, port).await {
                error!("tunnel error: {}", e);
            }
            Ok(())
        }
        TunnelContent::Http => {
            serve_tunnel(
                client,
                uri,
                shared,
                conn_metadata,
                hyper::http::uri::Scheme::HTTP,
            )
            .await;
            Ok(())
        }
        TunnelContent::Tls => {
            // With TLS interception off there is no CA to mint under, and the
            // tunnel is relayed opaque, as a passthrough domain's is.
            let Some(ca) = shared.ca.as_ref() else {
                info!(%host, "tunneling connection (TLS interception off)");
                if let Err(e) = tunnel(client, host, port).await {
                    error!("tunnel error: {}", e);
                }
                return Ok(());
            };
            let cert = ca.gen_cert_for_domain(host)?;

            let mut server_config = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(AlwaysResolves::new(cert)));

            // Configure ALPN to support HTTP/2 and HTTP/1.1
            server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
            let stream = match acceptor.accept(client).await {
                Ok(stream) => stream,
                Err(e) => {
                    record_refused_handshake(&shared, conn_metadata.id, &e);
                    return Err(e.into());
                }
            };
            // A client that chose HTTP/2 is served on the `h2` crate, which
            // can send it the interim responses hyper's server cannot.
            if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
                super::http2::serve_tunnel(stream, uri.authority().cloned(), shared, conn_metadata)
                    .await;
                return Ok(());
            }
            serve_tunnel(
                stream,
                uri,
                shared,
                conn_metadata,
                hyper::http::uri::Scheme::HTTPS,
            )
            .await;
            Ok(())
        }
    }
}

/// Serve the HTTP inside a tunnel, decrypted or plain, with `scheme` as the
/// scheme of every request the tunnel carries.
async fn serve_tunnel<S>(
    stream: S,
    uri: Uri,
    shared: Arc<Shared>,
    conn_metadata: Arc<crate::connection::ConnectionMetadata>,
    scheme: hyper::http::uri::Scheme,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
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
    let drain = super::drain::Drain::default();
    let drains = drain.clone();
    let service = service_fn(move |req: Request<Incoming>| {
        let shared = shared.clone();
        let conn_metadata = conn_metadata.clone();
        let tunnel = tunnel.clone();
        let scheme = scheme.clone();
        let mut req = written.credit(req);
        req.extensions_mut().insert(owed.clone());
        super::drain::offer(&mut req, &drains);
        let fut: ServiceFuture = Box::pin(async move {
            handle_inner_request(req, shared, conn_metadata, scheme, tunnel)
                .await
                .map(super::dated_if_own)
        });
        fut
    });

    // Build an auto-detect HTTP connection for the tunnel, and drive it
    // against the shutdown token exactly as the plain accept loop does — the
    // MITM leg was the one connection driver that outlived a graceful shutdown
    // until its client went away on its own.
    let builder = super::client_side_builder();
    // hyper drops the stream unshut when the connection ends in an error, a
    // body cut short upstream among them; the wrapper finishes the shutdown,
    // so an intercepted client is sent its `close_notify` whatever the end.
    let stream = super::orderly_close::OrderlyClose::new(stream);
    let stream = super::drain::DrainTap::new(stream, drain);
    let stream = super::written_head::HeadTap::new(stream, heads, interim);
    let conn = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
    tokio::pin!(conn);
    tokio::select! {
        res = conn.as_mut() => {
            if let Err(e) = res {
                super::log_connection_error("tunnel connection error", &*e);
                super::record_unparseable_request(&events, connection_id, &*e);
            }
        }
        _ = shutdown.cancelled() => {
            // Finish in-flight requests but stop reading new ones.
            conn.as_mut().graceful_shutdown();
            if let Err(e) = conn.await {
                super::log_connection_error("tunnel connection error after graceful shutdown", &*e);
            }
        }
    }
}

/// Relay a tunnel's octets to `host:port` and back, untouched.
async fn tunnel<S>(mut client: S, host: &str, port: u16) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    trace!("tunnel: connecting to {}:{}", host, port);
    let mut server = tokio::net::TcpStream::connect((host, port)).await?;
    let (n1, n2) = tokio::io::copy_bidirectional(&mut client, &mut server).await?;
    trace!("tunnel: copy finished: {} bytes -> {} bytes", n1, n2);
    Ok(())
}

#[cfg(test)]
mod tests {
    /// A tunnel is read by what its client sends first: a TLS record, the start
    /// of an HTTP request (whole or cut before its space), or anything else.
    #[rstest::rstest]
    #[case(b"\x16\x03\x01\x02\x00", super::TunnelContent::Tls)]
    #[case(b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n", super::TunnelContent::Http)]
    #[case(b"PUT /up HTTP/1.1\r\n", super::TunnelContent::Http)]
    #[case(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", super::TunnelContent::Http)]
    #[case(b"GE", super::TunnelContent::Http)]
    #[case(b"SSH-2.0-OpenSSH_9.6\r\n", super::TunnelContent::Other)]
    #[case(b"\x00\x01binary", super::TunnelContent::Other)]
    #[case(b"get / HTTP/1.1\r\n", super::TunnelContent::Other)]
    fn a_tunnel_is_read_by_what_its_client_sends_first(
        #[case] first: &[u8],
        #[case] content: super::TunnelContent,
    ) {
        assert_eq!(super::tunnel_content(first), content);
    }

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

    /// A tunnel is opened with or without a CA (without one it is relayed
    /// opaque); a `CONNECT` inside a tunnel is refused either way.
    #[rstest]
    #[case(false, false, 200u16)]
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
        let t = tokio::spawn(async move { tunnel(server_side, "127.0.0.1", port).await });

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
        let t = tokio::spawn(async move { tunnel(server_side, "127.0.0.1", port).await });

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
        let t = tokio::spawn(async move { tunnel(server_side, "127.0.0.1", port).await });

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
