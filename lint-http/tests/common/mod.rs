// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

// Shared integration-test helpers; each test binary uses a different subset.
#![allow(dead_code)]

// `TempFiles` is its own file because the crate's *unit* tests need it too, and
// Rust gives a unit test and an integration test no module in common: one is
// compiled into the library, the other into its own binary. A `#[path]` include
// from `src/proxy/test_support.rs` is what bridges that, and it is why this
// file depends on nothing else here.
mod temp_files;
pub use temp_files::TempFiles;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::time::sleep;

use lint_http::capture::CaptureWriter;
use lint_http::config::Config;
use lint_http::proxy::run_proxy;

/// A `Config` with TLS enabled and a CA the proxy will generate into the temp
/// directory, both files owned by `temp`.
///
/// The five lines this replaces were written out at every TLS test, and the
/// two paths in them were exactly the two the teardown had to remember.
pub fn tls_config(temp: &mut TempFiles) -> Config {
    let mut cfg = Config::default();
    cfg.tls.enabled = true;
    cfg.tls.ca_cert_path = Some(temp.path("test_ca", "crt").to_string_lossy().to_string());
    cfg.tls.ca_key_path = Some(temp.path("test_ca", "key").to_string_lossy().to_string());
    cfg
}

/// Where `cfg` says the proxy's CA certificate is.
///
/// The config is the one place that knows, which is why the tests that need to
/// trust that CA read it back from there rather than keeping a second binding
/// alongside — a second binding is how the path and the config drift apart.
pub fn ca_cert_path(cfg: &Config) -> PathBuf {
    PathBuf::from(
        cfg.tls
            .ca_cert_path
            .clone()
            .expect("tls_config always names a CA certificate path"),
    )
}

/// Deadline budget for the integration-test startup polls. Generous by default
/// because startup races a saturated CI/dev CPU (the spawned proxy task may not
/// be scheduled for a while); override with `LINT_HTTP_TEST_STARTUP_TIMEOUT_SECS`
/// on slower machines.
pub fn startup_timeout() -> Duration {
    let secs = std::env::var("LINT_HTTP_TEST_STARTUP_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(30);
    Duration::from_secs(secs)
}

// Minimal helper: start run_proxy and wait until it is accepting and CA files exist
/// The captures file is created here, so `temp` owns it: whoever makes a
/// temporary file is who knows to remove it, and the split — helper creates,
/// test body removes — is how the removals came to be missed.
pub async fn start_run_proxy_and_wait(
    cfg: Config,
    temp: &mut TempFiles,
) -> anyhow::Result<(tokio::task::JoinHandle<()>, SocketAddr, String)> {
    // prepare capture file
    let tmp = temp.path("lint_integ", "jsonl");
    let p = tmp
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("tmp path not utf8"))?
        .to_string();
    let cw = CaptureWriter::new(p.clone(), false).await?;

    // Choose a free port, and hand the listener itself to the proxy. Reading the
    // address back and dropping the listener would leave the port unowned until
    // `run_proxy` rebinds it, and the tests in a binary run concurrently: another
    // one can take it in that gap. Then this proxy fails to bind and this test's
    // traffic reaches *that* proxy, which is configured for something else — a
    // 502 for a request that should have been relayed, or captures that never
    // arrive because they were written to the other test's file.
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;

    let cfg = Arc::new(cfg);
    let cfg_for_spawn = cfg.clone();
    let handle = tokio::spawn(async move {
        // Say why the proxy stopped. Swallowing this turns any startup failure
        // into the wait loop's generic timeout below, which names the symptom
        // and not the cause.
        if let Err(e) = run_proxy(listener, cw, cfg_for_spawn).await {
            eprintln!("run_proxy on {addr} exited: {e:#}");
        }
    });

    // Wait for server to accept connections
    let deadline = Instant::now() + startup_timeout();
    loop {
        if Instant::now() > deadline {
            return Err(anyhow::anyhow!("timeout waiting for proxy to start"));
        }
        if let Ok(mut s) = tokio::net::TcpStream::connect(addr).await {
            let _ = s.shutdown().await;
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }

    // If TLS enabled, wait for CA files
    if cfg.tls.enabled {
        let cert_path = cfg
            .tls
            .ca_cert_path
            .clone()
            .unwrap_or_else(|| "ca.crt".into());
        let key_path = cfg
            .tls
            .ca_key_path
            .clone()
            .unwrap_or_else(|| "ca.key".into());
        let cert_path = std::path::PathBuf::from(cert_path);
        let key_path = std::path::PathBuf::from(key_path);
        let deadline2 = Instant::now() + startup_timeout();
        loop {
            if cert_path.exists() && key_path.exists() {
                break;
            }
            if Instant::now() > deadline2 {
                return Err(anyhow::anyhow!("timeout waiting for CA files"));
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    Ok((handle, addr, p))
}

/// A TLS server config for `localhost`, signed by a CA of its own, whose
/// certificate is written to `temp`: the path is what a proxy config's
/// `upstream_extra_ca_certs` takes. No ALPN is set; the caller sets the one
/// its origin speaks.
///
/// A request inside an intercepted tunnel goes to the server the tunnel was
/// opened to, so an origin a test reaches through one has to be that server,
/// over TLS.
#[allow(dead_code)]
pub async fn localhost_tls(temp: &mut TempFiles) -> anyhow::Result<(rustls::ServerConfig, String)> {
    use rcgen::{
        BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PKCS_ECDSA_P256_SHA256,
    };
    let mut ca_params = CertificateParams::new(Vec::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let ca_pem = ca_params.self_signed(&ca_key)?.pem();
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let leaf = CertificateParams::new(vec!["localhost".to_string()])?
        .signed_by(&leaf_key, &Issuer::new(ca_params, ca_key))?;
    let ca_path = temp.path("origin_ca", "pem");
    tokio::fs::write(&ca_path, ca_pem.as_bytes()).await?;
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
        )?;
    Ok((tls, ca_path.to_string_lossy().to_string()))
}
