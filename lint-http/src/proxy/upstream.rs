// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! The proxy's outbound shapes, built once and shared.
//!
//! Both the forwarding client (H1/H2, and H3-forwarded requests) and the
//! WebSocket-upgrade connection need the system trust store. Building it here
//! once — a single native-roots `ClientConfig` that the main client adds ALPN
//! to and the WS path uses bare — means the trust store loads exactly once at
//! startup instead of per WebSocket upgrade. Future outbound features (an H3
//! upstream, connection pooling, mTLS) get a single seam to extend.

use std::sync::Arc;

use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client as LegacyClient;
use hyper_util::rt::TokioExecutor;
use tracing::warn;

use crate::config::Config;

use super::upstream_h3::H3UpstreamClient;
use super::ClientBody;

/// The most field lines an HTTP/1.1 message may carry before the parser
/// refuses it: an origin's response here, and a client's request on the
/// listening side, so the proxy refuses neither peer what it accepts from the
/// other.
pub(super) const MAX_FIELD_LINES: usize = 1000;

/// The largest HTTP/2 field section either side reads, in RFC 9113's octets
/// (each field's name and value plus 32). hyper's default is 16 KiB, and h2
/// answers a larger section with a PROTOCOL_ERROR reset of its own, the same
/// error a malformed one draws: an origin's legal but large section was
/// reported as `response_malformed`, and a client's was refused unrecorded.
/// One MiB is above the most an HTTP/1.1 head can fill in hyper's read buffer,
/// so a section either version reads, the other reads too.
// cite(RFC 9113 § 6.5.2): "The value is based on the uncompressed size of field lines, including the length of the name and value in units of octets plus an overhead of 32 octets for each field line."
pub(super) const MAX_FIELD_SECTION_OCTETS: u32 = 1 << 20;

/// Outbound connection resources, constructed once from a single trust-store
/// load and shared across every outbound path.
///
/// `pub(crate)` to match the visibility of the `Shared::upstream` field that
/// holds it; the fields below stay `pub(super)` (used only within the proxy).
pub(crate) struct Upstream {
    /// Forwarding client for H1/H2 (and H3-forwarded) requests.
    pub(super) client: LegacyClient<
        super::upstream_tap::TapConnector<hyper_rustls::HttpsConnector<HttpConnector>>,
        ClientBody,
    >,
    /// Base TLS config: native roots, no client auth, **no ALPN**. The forwarding
    /// client adds ALPN on top; the WebSocket upgrade path uses it bare. Shared
    /// so the trust store is loaded a single time.
    pub(super) tls_config: Arc<rustls::ClientConfig>,
    /// The same forwarding client offering HTTP/1.1 alone, for a request that
    /// carries a transfer coding other than `chunked`: no other version can
    /// carry one. HTTP/2 removes `Transfer-Encoding` as connection-specific and
    /// HTTP/3 has no such field, so over either the origin read the coded
    /// octets as the content, labelled as whatever `Content-Type` named.
    // cite(RFC 9113 § 8.2.2): "An endpoint MUST NOT generate an HTTP/2 message containing connection-specific header fields."
    pub(super) client_h1: LegacyClient<
        super::upstream_tap::TapConnector<hyper_rustls::HttpsConnector<HttpConnector>>,
        ClientBody,
    >,
    /// Where an `https` request starts, which carries an HTTP/2 origin's
    /// interim responses and leaves an HTTP/1.1 origin to `client`: see
    /// [`super::upstream_h2`].
    pub(super) h2: super::upstream_h2::H2Upstream,
    /// HTTP/3 (QUIC) upstream client, present only when `h3_upstream_enabled`.
    /// Built from the *same* native roots as the H1/H2 path (plus any configured
    /// private CAs) so the trust store loads once. `None` when H3 forwarding is
    /// off, in which case every request takes the hyper client above.
    pub(super) h3: Option<H3UpstreamClient>,
}

/// Add the CA certificates in the PEM file at `path` to `roots`, naming the
/// configuration key in any error so a bad path is traced to the line that
/// gave it.
pub(super) fn add_pem_roots(
    roots: &mut rustls::RootCertStore,
    key: &str,
    path: &str,
) -> anyhow::Result<()> {
    use rustls::pki_types::pem::PemObject;
    let certs: Vec<rustls::pki_types::CertificateDer> =
        rustls::pki_types::CertificateDer::pem_file_iter(path)
            .map_err(|e| anyhow::anyhow!("{key} {path}: {e}"))?
            .collect::<Result<_, _>>()
            .map_err(|e| anyhow::anyhow!("{key} {path}: {e}"))?;
    for cert in certs {
        roots.add(cert).ok();
    }
    Ok(())
}

impl Upstream {
    /// Load the platform trust store once and build every outbound shape from it:
    /// the H1/H2 forwarding client, the bare WebSocket-upgrade config, and — when
    /// `h3_upstream_enabled` — the QUIC H3 upstream client.
    pub(super) fn new(cfg: &Config) -> anyhow::Result<Self> {
        let loaded = rustls_native_certs::load_native_certs();
        if !loaded.errors.is_empty() {
            warn!(errors = ?loaded.errors, "errors loading platform certificates");
        }
        let mut roots = rustls::RootCertStore::empty();
        for cert in loaded.certs {
            roots.add(cert).ok();
        }
        // Private CAs join the platform store here, before anything is built
        // from it, so every outbound path trusts the same origins: they were
        // the HTTP/3 client's alone, and an origin behind one validated over
        // HTTP/3 and failed on the HTTP/1.1 or HTTP/2 fallback.
        for path in &cfg.general.upstream_extra_ca_certs {
            add_pem_roots(&mut roots, "upstream_extra_ca_certs", path)?;
        }
        if roots.is_empty() {
            anyhow::bail!("no native root certificates could be loaded");
        }

        // Build the H3 upstream client before the base config consumes `roots`:
        // it needs the same native roots plus any configured private CAs, and
        // rustls bakes the roots into an immutable verifier at build time.
        let h3 = H3UpstreamClient::build(cfg, &roots)?;

        // Base config carries no ALPN: `with_tls_config` asserts that, and the
        // WebSocket path needs it bare. The forwarding client adds h1/h2 below.
        let base = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let tls_config = Arc::new(base.clone());

        let https = HttpsConnectorBuilder::new()
            .with_tls_config(base.clone())
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build();
        let https_h1 = HttpsConnectorBuilder::new()
            .with_tls_config(base)
            .https_or_http()
            .enable_http1()
            .build();
        // hyper's parser refuses a response with more than 100 field lines,
        // and an origin setting many cookies writes more than that in a legal
        // message: the client got this proxy's 502 in place of the origin's
        // answer. No HTTP document bounds the count, browsers set none, and
        // the field section stays bounded in size by the parser's buffer.
        // The client half of the listener's `preserve_header_case`: a request
        // carrying its client's spelling of each name is written with it, and
        // a response's spelling is kept for the forwarded response.
        let mut builder = LegacyClient::builder(TokioExecutor::new());
        builder
            .http1_preserve_header_case(true)
            .http1_max_headers(MAX_FIELD_LINES)
            .http2_max_header_list_size(MAX_FIELD_SECTION_OCTETS);
        let tapped = super::upstream_tap::TapConnector(https);
        let h2 = super::upstream_h2::H2Upstream::new(
            tapped.clone(),
            MAX_FIELD_SECTION_OCTETS,
            MAX_FIELD_LINES,
        );
        let client = builder.build(tapped);
        let client_h1 = builder.build(super::upstream_tap::TapConnector(https_h1));

        Ok(Self {
            client,
            tls_config,
            client_h1,
            h2,
            h3,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::test_support::{test_certs, TempFiles};
    use http_body_util::BodyExt;

    /// A TLS origin speaking HTTP/2 and HTTP/1.1, answering every request 200.
    async fn spawn_tls_origin(
        leaf: rustls::pki_types::CertificateDer<'static>,
        key: rustls::pki_types::PrivateKeyDer<'static>,
    ) -> std::net::SocketAddr {
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![leaf], key)
            .unwrap();
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(sock).await else {
                        return;
                    };
                    let service = hyper::service::service_fn(|_req| async {
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(
                            http_body_util::Full::new(bytes::Bytes::from_static(b"ok")),
                        ))
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        addr
    }

    fn get(addr: std::net::SocketAddr) -> hyper::Request<ClientBody> {
        hyper::Request::get(format!("https://{addr}/"))
            .body(
                http_body_util::Empty::new()
                    .map_err(|e| match e {})
                    .boxed_unsync(),
            )
            .unwrap()
    }

    /// An origin behind a private CA is reached over HTTP/2 once the CA is
    /// configured, and refused without it: the CA was the HTTP/3 client's
    /// alone, so this path failed where that one validated.
    #[tokio::test]
    async fn a_configured_private_ca_is_trusted_off_http3() {
        let (ca_pem, leaf, key) = test_certs();
        let mut temp = TempFiles::new();
        let ca_path = temp.path("lint_upstream_private_ca", "pem");
        tokio::fs::write(&ca_path, ca_pem.as_bytes()).await.unwrap();
        let addr = spawn_tls_origin(leaf, key).await;

        let untrusting = Upstream::new(&Config::default()).unwrap();
        assert!(untrusting.client.request(get(addr)).await.is_err());

        let mut cfg = Config::default();
        cfg.general.upstream_extra_ca_certs = vec![ca_path.to_string_lossy().to_string()];
        let trusting = Upstream::new(&cfg).unwrap();
        let resp = trusting.client.request(get(addr)).await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.version(), hyper::Version::HTTP_2);
    }

    /// A path that holds no certificate is refused at startup, naming the
    /// key that gave it.
    #[test]
    fn an_unreadable_ca_file_names_its_key() {
        let mut cfg = Config::default();
        cfg.general.upstream_extra_ca_certs = vec!["/nonexistent/ca.pem".to_string()];
        let err = Upstream::new(&cfg).err().expect("refused");
        assert!(
            err.to_string()
                .starts_with("upstream_extra_ca_certs /nonexistent/ca.pem:"),
            "{err}"
        );
    }
}
