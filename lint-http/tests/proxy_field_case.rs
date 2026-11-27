// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! A field name reaches its recipient in the case its sender wrote, both ways.
//! The proxy used to rewrite every HTTP/1.x name in lowercase: names are
//! case-insensitive (RFC 9110 § 5.1), but a peer comparing them as written
//! answered the proxied client differently from the direct one.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;

use lint_http::config::Config;

mod common;
use common::{start_run_proxy_and_wait, TempFiles};

#[tokio::test]
async fn a_field_name_keeps_its_senders_case_both_ways() -> anyhow::Result<()> {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let port = origin.local_addr()?.port();
    let (seen_tx, seen_rx) = oneshot::channel::<String>();
    tokio::spawn(async move {
        let Ok((mut sock, _)) = origin.accept().await else {
            return;
        };
        let mut head = Vec::new();
        let mut buf = [0u8; 4096];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => head.extend_from_slice(&buf[..n]),
            }
        }
        let _ = seen_tx.send(String::from_utf8_lossy(&head).into_owned());
        let _ = sock
            .write_all(b"HTTP/1.1 200 OK\r\nX-Custom-Thing: v\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await;
    });

    let mut cfg = Config::default();
    cfg.tls.enabled = false;
    let mut temp = TempFiles::new();
    let (handle, proxy, _cap) = start_run_proxy_and_wait(cfg, &mut temp).await?;

    let mut client = TcpStream::connect(proxy).await?;
    client
        .write_all(
            format!("GET http://127.0.0.1:{port}/c HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Api-Key: 1\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    let seen = timeout(Duration::from_secs(3), seen_rx).await??;
    assert!(
        seen.contains("\r\nX-Api-Key: 1\r\n"),
        "the origin was sent: {seen}"
    );

    let mut got = Vec::new();
    timeout(Duration::from_secs(3), client.read_to_end(&mut got)).await??;
    let got = String::from_utf8_lossy(&got);
    assert!(
        got.contains("\r\nX-Custom-Thing: v\r\n"),
        "the client was handed: {got}"
    );

    handle.abort();
    Ok(())
}
