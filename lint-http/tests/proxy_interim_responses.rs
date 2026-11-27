// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! An origin's interim response reaches an HTTP/1.1 client through the proxy
//! while the final response is still on its way, and an HTTP/1.0 client is
//! sent none. RFC 9110 § 15.2 has a proxy forward a 1xx, and forbids sending
//! one to an HTTP/1.0 client.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use lint_http::config::Config;

mod common;
use common::{start_run_proxy_and_wait, TempFiles};

/// How long the origin holds the final response after its `103`.
const HOLD: Duration = Duration::from_millis(500);

/// An origin answering `103 Early Hints`, then, after [`HOLD`], a `200`.
async fn hinting_origin() -> anyhow::Result<std::net::SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </s.css>; rel=preload; as=style\r\n\r\n")
                    .await;
                tokio::time::sleep(HOLD).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = sock.shutdown().await;
            });
        }
    });
    Ok(addr)
}

/// Read from `client` until `needle` has arrived or `within` has passed.
async fn read_until(
    client: &mut TcpStream,
    got: &mut Vec<u8>,
    needle: &[u8],
    within: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    let mut buf = [0u8; 4096];
    while !got.windows(needle.len()).any(|w| w == needle) {
        match tokio::time::timeout_at(deadline, client.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return false,
            Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
        }
    }
    true
}

#[tokio::test]
async fn an_http_1_1_client_is_handed_the_interim_response_before_the_final_one(
) -> anyhow::Result<()> {
    let origin = hinting_origin().await?;
    let mut cfg = Config::default();
    cfg.tls.enabled = false;
    let mut temp = TempFiles::new();
    let (handle, proxy, _cap) = start_run_proxy_and_wait(cfg, &mut temp).await?;

    let mut client = TcpStream::connect(proxy).await?;
    client
        .write_all(format!("GET http://{origin}/p HTTP/1.1\r\nHost: {origin}\r\n\r\n").as_bytes())
        .await?;
    let mut got = Vec::new();
    // Before the origin has sent its final response: early, not merely first.
    assert!(
        read_until(&mut client, &mut got, b"\r\n\r\n", HOLD / 2).await,
        "nothing within {:?}: {}",
        HOLD / 2,
        String::from_utf8_lossy(&got)
    );
    let text = String::from_utf8_lossy(&got).to_string();
    assert!(text.starts_with("HTTP/1.1 103 Early Hints\r\n"), "{text}");
    assert!(
        text.to_ascii_lowercase()
            .contains("link: </s.css>; rel=preload; as=style\r\n"),
        "{text}"
    );
    assert!(
        !text.contains("200"),
        "the final response is not yet sent: {text}"
    );

    assert!(read_until(&mut client, &mut got, b"\r\n\r\nok", HOLD * 4).await);
    let text = String::from_utf8_lossy(&got).to_string();
    let interim = text.find("HTTP/1.1 103").expect("the 103");
    let last = text.find("HTTP/1.1 200").expect("the 200");
    assert!(interim < last, "{text}");
    handle.abort();
    Ok(())
}

#[tokio::test]
async fn an_http_1_0_client_is_sent_no_interim_response() -> anyhow::Result<()> {
    let origin = hinting_origin().await?;
    let mut cfg = Config::default();
    cfg.tls.enabled = false;
    let mut temp = TempFiles::new();
    let (handle, proxy, _cap) = start_run_proxy_and_wait(cfg, &mut temp).await?;

    let mut client = TcpStream::connect(proxy).await?;
    client
        .write_all(format!("GET http://{origin}/p HTTP/1.0\r\nHost: {origin}\r\n\r\n").as_bytes())
        .await?;
    let mut got = Vec::new();
    assert!(read_until(&mut client, &mut got, b"\r\n\r\nok", HOLD * 4).await);
    let text = String::from_utf8_lossy(&got).to_string();
    assert!(!text.contains(" 103 "), "{text}");
    assert!(
        text.starts_with("HTTP/1.0 200") || text.starts_with("HTTP/1.1 200"),
        "{text}"
    );
    handle.abort();
    Ok(())
}
