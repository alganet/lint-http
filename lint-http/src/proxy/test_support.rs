// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

#![cfg(test)]

//! Test support helpers shared across proxy submodule test blocks.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use std::sync::Arc as StdArc;

use crate::ca::CertificateAuthority;
use crate::capture::CaptureWriter;

use super::Shared;

/// The temp-file guard, included once at the crate root — see the note there.
pub(super) use crate::temp_files::TempFiles;

/// Construct a `Shared` wired to a fresh temp capture file. Returns the Shared,
/// the temp path (so tests can read it), and a clone of the writer.
///
/// The capture file is created here, so `temp` owns it. The doc on this
/// function used to say the path came back "so tests can read/cleanup", and
/// that second word was the whole defect: the file was made in one place and
/// removed in forty-eight others, each of which had to remember.
pub(super) async fn make_shared_with_cfg(
    cfg: StdArc<crate::config::Config>,
    ca: Option<std::sync::Arc<CertificateAuthority>>,
    temp: &mut TempFiles,
) -> anyhow::Result<(StdArc<Shared>, String, CaptureWriter)> {
    let tmp = temp.path("lint_proxy_connect_test", "jsonl");
    let p = tmp
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("temp path not utf8"))?
        .to_string();
    let cw = CaptureWriter::new(p.clone(), false).await?;

    let upstream = super::upstream::Upstream::new(&cfg)?;
    let state = StdArc::new(crate::state::StateStore::new(300, 10));
    let protocol_event_store = StdArc::new(crate::protocol_event_store::ProtocolEventStore::new(
        300, 100,
    ));
    let engine = StdArc::new(crate::engine::PreparedEngine::new(&cfg)?);
    let shared = StdArc::new(Shared {
        commits: tokio_util::task::TaskTracker::new(),
        upstream,
        captures: cw.clone(),
        cfg,
        state,
        protocol_event_store,
        ca,
        quic_transport_params: None,
        engine,
        semaphore: StdArc::new(tokio::sync::Semaphore::new(1024)),
        shutdown: tokio_util::sync::CancellationToken::new(),
    });
    Ok((shared, p, cw))
}

/// Read a fake origin's request up to the end of its header section, or
/// until the client closes, before the fake answers.
///
/// **An answer sent before the request is not an answer to it.** A fake that
/// waited only for the socket to report readable and read once could write
/// its response before the proxy's request had arrived, and hyper's client
/// refuses octets that come before it has sent anything ("received
/// unexpected message from connection"), which the proxy turns into a 502.
/// tokio 1.54 reports a fresh connection readable early enough to lose that
/// race; a real origin reads the request first.
pub(super) async fn read_request_head(socket: &mut tokio::net::TcpStream) {
    use tokio::io::AsyncReadExt;
    let mut head = Vec::new();
    let mut chunk = [0u8; 4096];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match socket.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => head.extend_from_slice(&chunk[..n]),
        }
    }
}

pub(super) fn boxed_empty(
) -> http_body_util::combinators::BoxBody<bytes::Bytes, std::convert::Infallible> {
    Full::new(Bytes::new()).boxed()
}

pub(super) fn make_request_with_headers(
    method: &str,
    uri: impl AsRef<str>,
    headers: Option<&[(&str, &str)]>,
) -> anyhow::Result<
    hyper::Request<http_body_util::combinators::BoxBody<bytes::Bytes, std::convert::Infallible>>,
> {
    let mut builder = Request::builder().method(method).uri(uri.as_ref());
    if let Some(hs) = headers {
        for (k, v) in hs {
            builder = builder.header(*k, *v);
        }
    }
    Ok(builder.body(boxed_empty())?)
}

pub(super) async fn read_capture(path: &str) -> anyhow::Result<Vec<serde_json::Value>> {
    let s = tokio::fs::read_to_string(path).await?;
    let mut entries = Vec::new();
    for line in s.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        entries.push(serde_json::from_str(line)?);
    }
    Ok(entries)
}

/// Drive a streaming response body to completion (firing the capture-prefix tee
/// and its detached commit task), then poll the capture file until the
/// transaction lands. With streaming, the transaction is committed only after
/// the response body has been fully read, so a test must consume the body and
/// wait for the asynchronous commit before reading the capture.
pub(super) async fn drain_and_read_captures(
    resp: hyper::Response<super::ResponseBody>,
    cw: &CaptureWriter,
    path: &str,
) -> anyhow::Result<Vec<serde_json::Value>> {
    use http_body_util::BodyExt;
    let _ = resp.into_body().collect().await;
    read_captures_after_stream(cw, path).await
}

/// Flush, then poll the capture file until a detached commit has landed.
///
/// Two shapes need this and both are detached: a streamed body commits after
/// the body finishes, and an upgrade commits from the relay task. `flush()`
/// alone answers neither — it writes what is already queued, and the question
/// is whether the commit has queued anything yet. A fixed sleep answers it only
/// on a machine fast enough not to have needed one.
pub(super) async fn read_captures_after_stream(
    cw: &CaptureWriter,
    path: &str,
) -> anyhow::Result<Vec<serde_json::Value>> {
    for _ in 0..200 {
        cw.flush().await?;
        let entries = read_capture(path).await?;
        if !entries.is_empty() {
            return Ok(entries);
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    anyhow::bail!("capture not written within timeout")
}

/// Mint a CA + a leaf cert valid for 127.0.0.1, returning (ca_pem, leaf DER,
/// leaf key DER) for an in-process origin the proxy can trust.
pub(super) fn test_certs() -> (
    String,
    rustls::pki_types::CertificateDer<'static>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    use rcgen::{
        BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SanType, PKCS_ECDSA_P256_SHA256,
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
