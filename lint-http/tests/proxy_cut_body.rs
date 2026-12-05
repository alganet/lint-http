// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! An origin that stops part-way through a body: the client is handed every
//! octet the origin sent before it stopped, and then the cut.
//!
//! A client resuming a download asks for the octets after the last one it
//! holds, so octets the proxy received and never handed on are octets it is
//! sent again, or, where the client throws a short partial away, the whole
//! body. hyper's HTTP/1.1 connection drops what it has queued and not yet
//! written when a body it is sending fails, and the proxy used to hand it the
//! failure in the same pass as the last octets that arrived.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use lint_http::config::Config;

mod common;
use common::{start_run_proxy_and_wait, TempFiles};

const WHOLE: usize = 40_592;
const DECLARED: usize = 80_604;
const SENT: usize = 40_302;

/// Read one request head off `sock`, keeping what follows it in `pending`.
async fn read_head(sock: &mut TcpStream, pending: &mut Vec<u8>) -> bool {
    let mut buf = [0u8; 4096];
    loop {
        if let Some(i) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
            pending.drain(..i + 4);
            return true;
        }
        match sock.read(&mut buf).await {
            Ok(0) | Err(_) => return false,
            Ok(n) => pending.extend_from_slice(&buf[..n]),
        }
    }
}

/// Each origin connection answers its first request whole and its second with
/// a declared length it never finishes: half the body in one write, then the
/// close, as a server whose process died mid-write does.
async fn cut_origin(origin: TcpListener) {
    while let Ok((mut sock, _)) = origin.accept().await {
        tokio::spawn(async move {
            let mut pending = Vec::new();
            if !read_head(&mut sock, &mut pending).await {
                return;
            }
            let mut whole =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {WHOLE}\r\n\r\n").into_bytes();
            whole.extend(std::iter::repeat_n(b'w', WHOLE));
            let _ = sock.write_all(&whole).await;
            if !read_head(&mut sock, &mut pending).await {
                return;
            }
            let mut cut =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {DECLARED}\r\n\r\n").into_bytes();
            cut.extend(std::iter::repeat_n(b'x', SENT));
            let _ = sock.write_all(&cut).await;
            let _ = sock.shutdown().await;
        });
    }
}

/// The octets of one response's body as `client` is handed them, the header
/// section read past; `limit` stops at a known length, `None` reads to the close.
async fn body(client: &mut TcpStream, limit: Option<usize>) -> anyhow::Result<usize> {
    let mut got = Vec::new();
    let mut buf = [0u8; 16384];
    let mut at = None;
    loop {
        if let (Some(a), Some(l)) = (at, limit) {
            if got.len() - a >= l {
                return Ok(got.len() - a);
            }
        }
        let n = timeout(Duration::from_secs(5), client.read(&mut buf)).await??;
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
        if at.is_none() {
            at = got.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4);
        }
    }
    Ok(got.len() - at.ok_or_else(|| anyhow::anyhow!("no header section"))?)
}

// Several workers, as the proxy runs: on one thread the upstream connection
// hands over a frame and waits to be polled again, and the race never happens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_body_reaches_the_client_up_to_the_cut() -> anyhow::Result<()> {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let port = origin.local_addr()?.port();
    tokio::spawn(cut_origin(origin));

    let mut cfg = Config::default();
    cfg.tls.enabled = false;
    let mut temp = TempFiles::new();
    let (handle, proxy, _cap) = start_run_proxy_and_wait(cfg, &mut temp).await?;

    // The loss is a race between the last octets and the failure behind them,
    // so one attempt can pass by luck; every attempt must be whole.
    let mut short = Vec::new();
    for _ in 0..30 {
        let mut client = TcpStream::connect(proxy).await?;
        for (path, limit) in [("p1.deb", Some(WHOLE)), ("p2.deb", None)] {
            client
                .write_all(
                    format!(
                        "GET http://127.0.0.1:{port}/{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
            let n = body(&mut client, limit).await?;
            if limit.is_none() && n != SENT {
                short.push(n);
            }
        }
    }
    assert!(
        short.is_empty(),
        "the origin sent {SENT} octets before it stopped; the client was handed {short:?}"
    );

    handle.abort();
    Ok(())
}

/// The same cut under a client slower than the origin: the body is larger than
/// the sockets between them hold, and the client starts reading only after the
/// origin has sent its last octet and closed. Directly, the origin's kernel
/// still delivers every octet before the close; through the proxy, whatever
/// the proxy holds when it is handed the failure must reach the client too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_body_reaches_a_slow_client_up_to_the_cut() -> anyhow::Result<()> {
    const BIG: usize = 4 << 20;
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let port = origin.local_addr()?.port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin.accept().await {
            tokio::spawn(async move {
                let mut pending = Vec::new();
                if !read_head(&mut sock, &mut pending).await {
                    return;
                }
                let mut cut =
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", BIG * 2).into_bytes();
                cut.extend(std::iter::repeat_n(b'x', BIG));
                let _ = sock.write_all(&cut).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let mut cfg = Config::default();
    cfg.tls.enabled = false;
    let mut temp = TempFiles::new();
    let (handle, proxy, _cap) = start_run_proxy_and_wait(cfg, &mut temp).await?;

    let mut short = Vec::new();
    for _ in 0..3 {
        let mut client = TcpStream::connect(proxy).await?;
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{port}/big HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let n = body(&mut client, None).await?;
        if n != BIG {
            short.push(n);
        }
    }
    assert!(
        short.is_empty(),
        "the origin sent {BIG} octets before it stopped; the slow client was handed {short:?}"
    );

    handle.abort();
    Ok(())
}
