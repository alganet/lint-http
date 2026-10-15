// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! An answer whose header section has reached the client and whose body has
//! not ended, read by a request that completes first.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::time::{sleep, timeout, Instant};

use lint_http::config::Config;

mod common;
use common::{start_run_proxy_and_wait, TempFiles};

/// An origin that answers `/doc` with its header section at once and holds
/// the body until `release` is notified, and every other path whole.
async fn origin(release: Arc<Notify>) -> anyhow::Result<std::net::SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let release = release.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&buf);
                let path = head.split(' ').nth(1).unwrap_or("").to_string();
                let cookie = match path.as_str() {
                    "/set" => "Set-Cookie: a=1; Path=/\r\n",
                    "/doc" => "Set-Cookie: a=2; Path=/\r\n",
                    _ => "",
                };
                let header = format!(
                    "HTTP/1.1 200 OK\r\n{cookie}Content-Length: 2\r\nConnection: close\r\n\r\n"
                );
                let _ = conn.write_all(header.as_bytes()).await;
                if path == "/doc" {
                    release.notified().await;
                }
                let _ = conn.write_all(b"ok").await;
            });
        }
    });
    Ok(addr)
}

fn request(origin: std::net::SocketAddr, path: &str, cookie: Option<&str>) -> String {
    let cookie = cookie
        .map(|c| format!("Cookie: {c}\r\n"))
        .unwrap_or_default();
    format!(
        "GET http://{origin}{path} HTTP/1.1\r\nHost: {origin}\r\nUser-Agent: t\r\n{cookie}Connection: close\r\n\r\n"
    )
}

async fn exchange(proxy: std::net::SocketAddr, req: &str) -> anyhow::Result<()> {
    let mut client = TcpStream::connect(proxy).await?;
    client.write_all(req.as_bytes()).await?;
    let mut resp = Vec::new();
    timeout(Duration::from_secs(5), client.read_to_end(&mut resp)).await??;
    Ok(())
}

/// The findings the capture file records for `path`, once it records it.
async fn findings_for(cap_path: &str, path: &str) -> anyhow::Result<Vec<String>> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let content = tokio::fs::read_to_string(cap_path)
            .await
            .unwrap_or_default();
        let record = content
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|v| {
                v["request"]["uri"]
                    .as_str()
                    .is_some_and(|u| u.ends_with(path))
            });
        if let Some(record) = record {
            return Ok(record["violations"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v["violation"].as_str().map(str::to_string))
                .collect());
        }
        anyhow::ensure!(Instant::now() < deadline, "{path} was never recorded");
        sleep(Duration::from_millis(50)).await;
    }
}

/// **A cookie a document still streaming handed the client is one it may
/// hold.** The user agent stores the `Set-Cookie` when the header section
/// arrives, and sends it on the subresource requests the document names, which
/// complete while the document's body is still arriving. The document's
/// record is written when its body ends, after theirs; the proxy holds it in
/// flight from its header section, so the subresource sending the document's
/// value is not reported, and one sending a value nobody handed still is.
#[tokio::test]
async fn a_cookie_a_streaming_answer_handed_is_one_the_client_may_hold() -> anyhow::Result<()> {
    let release = Arc::new(Notify::new());
    let upstream = origin(release.clone()).await?;

    let mut cfg = Config::default();
    cfg.tls.enabled = false;
    // The default configuration enables nothing.
    let mut table = toml::map::Map::new();
    table.insert("enabled".to_string(), toml::Value::Boolean(true));
    cfg.rules
        .insert("cookie_lifecycle".to_string(), toml::Value::Table(table));
    let mut temp = TempFiles::new();
    let (handle, proxy, cap_path) = start_run_proxy_and_wait(cfg, &mut temp).await?;

    exchange(proxy, &request(upstream, "/set", None)).await?;
    findings_for(&cap_path, "/set").await?;

    // The document's header section reaches the client; its body does not.
    let mut doc = TcpStream::connect(proxy).await?;
    doc.write_all(request(upstream, "/doc", None).as_bytes())
        .await?;
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = timeout(Duration::from_secs(5), doc.read(&mut chunk)).await??;
        anyhow::ensure!(
            n > 0,
            "the document's connection closed before its header section"
        );
        head.extend_from_slice(&chunk[..n]);
    }

    exchange(proxy, &request(upstream, "/style.css", Some("a=2"))).await?;
    exchange(proxy, &request(upstream, "/other.css", Some("a=3"))).await?;
    let handed = findings_for(&cap_path, "/style.css").await?;
    let unhanded = findings_for(&cap_path, "/other.css").await?;

    release.notify_one();
    let mut rest = Vec::new();
    timeout(Duration::from_secs(5), doc.read_to_end(&mut rest)).await??;
    findings_for(&cap_path, "/doc").await?;

    assert!(
        !handed.iter().any(|id| id == "cookie_value_conflicting"),
        "the value the streaming document handed was reported: {handed:?}"
    );
    assert!(
        unhanded.iter().any(|id| id == "cookie_value_conflicting"),
        "a value nobody handed was not reported: {unhanded:?}"
    );

    handle.abort();
    Ok(())
}
