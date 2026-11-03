// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! What an origin writes past the end of a response that ends at its header
//! section reaches the record.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;

use lint_http::config::Config;

mod common;
use common::{start_run_proxy_and_wait, TempFiles};

/// An origin answering every request with `head`, in one write, then closing.
async fn origin(head: &'static [u8]) -> anyhow::Result<std::net::SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(head).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    Ok(addr)
}

/// The record of the one request sent to `path` through the proxy, once
/// written.
async fn record(cap_path: &str, path: &str) -> Option<serde_json::Value> {
    for _ in 0..80 {
        let text = std::fs::read_to_string(cap_path).unwrap_or_default();
        let found = text
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|r| {
                r["request"]["uri"]
                    .as_str()
                    .is_some_and(|u| u.ends_with(path))
            });
        if found.is_some() {
            return found;
        }
        sleep(Duration::from_millis(50)).await;
    }
    None
}

/// A HEAD answered with `Content-Length: 5` and five octets of content is
/// recorded with those five octets, which RFC 9112 § 6.3 says the response
/// cannot carry, and which hyper's client discards with the connection. A
/// GET answered the same way is recorded with its body, as before.
#[tokio::test]
async fn content_on_a_head_response_is_recorded() -> anyhow::Result<()> {
    let addr =
        origin(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello")
            .await?;
    let mut cfg = Config::default();
    cfg.tls.enabled = false;
    let mut temp = TempFiles::new();
    let (handle, proxy, cap_path) = start_run_proxy_and_wait(cfg, &mut temp).await?;

    for (method, path) in [("HEAD", "/head"), ("GET", "/get")] {
        let mut client = TcpStream::connect(proxy).await?;
        client
            .write_all(
                format!(
                    "{method} http://{addr}{path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        let mut answer = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut answer)).await;
    }

    let head = record(&cap_path, "/head")
        .await
        .expect("the HEAD is recorded");
    assert_eq!(head["response"]["body_length"], 5, "{head}");
    let get = record(&cap_path, "/get")
        .await
        .expect("the GET is recorded");
    assert_eq!(get["response"]["body_length"], 5, "{get}");

    handle.abort();
    Ok(())
}
