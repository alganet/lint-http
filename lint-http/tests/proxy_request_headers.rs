// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Integration test for request-side hop-by-hop header filtering: a forward
//! proxy must not relay RFC 7230 §6.1 hop-by-hop request headers (nor headers
//! the client names in `Connection:`) to the origin.

use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::sleep;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use lint_http::config::Config;

mod common;
use common::{start_run_proxy_and_wait, TempFiles};

#[tokio::test]
async fn request_side_hop_by_hop_headers_are_stripped() -> anyhow::Result<()> {
    let mock = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/x"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&mock)
        .await;

    let mut cfg = Config::default();
    cfg.tls.enabled = false;
    let mut temp = TempFiles::new();
    let (handle, addr, _cap_path) = start_run_proxy_and_wait(cfg, &mut temp).await?;

    // Drive a plaintext forward-proxy request carrying a static hop-by-hop
    // header (`Proxy-Authorization`), a dynamically-marked one (`X-Custom`, named
    // in `Connection:`), and a normal header (`X-Keep`) that must pass through.
    let mut client = TcpStream::connect(addr).await?;
    let req = format!(
        "GET http://127.0.0.1:{port}/x HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Proxy-Authorization: secret\r\n\
         Connection: x-custom\r\n\
         X-Custom: drop-me\r\n\
         X-Keep: keep-me\r\n\
         \r\n",
        port = mock.address().port()
    );
    client.write_all(req.as_bytes()).await?;

    // The upstream records the forwarded request as soon as the proxy relays it;
    // poll until it arrives rather than parsing the proxy's response.
    let mut attempts = 0u32;
    let reqs = loop {
        attempts += 1;
        let r = mock.received_requests().await.unwrap_or_default();
        if !r.is_empty() || attempts > 40 {
            break r;
        }
        sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(reqs.len(), 1, "upstream should have received the request");
    let got = &reqs[0];

    // The normal header is forwarded.
    assert!(
        got.headers.contains_key("x-keep"),
        "a non-hop-by-hop header should reach the origin"
    );
    // A static hop-by-hop request header is stripped.
    assert!(
        !got.headers.contains_key("proxy-authorization"),
        "Proxy-Authorization must not be relayed to the origin"
    );
    // A header named in the client's `Connection:` is stripped (dynamic case).
    assert!(
        !got.headers.contains_key("x-custom"),
        "a header listed in Connection: must be stripped"
    );

    handle.abort();
    Ok(())
}

/// A request framed by both `Transfer-Encoding: chunked` and `Content-Length`
/// is forwarded chunked, with the length removed, and recorded with both, as
/// its client wrote it: hyper's parser removes the length before the request
/// is handed over, and a record without it could not show RFC 9112 § 6.2's
/// "A sender MUST NOT send a Content-Length header field in any message that
/// contains a Transfer-Encoding header field." A request before it on the same
/// connection, with a body of its own, is recorded with its own fields alone;
/// none can follow it, since § 6.3 has the server close the connection.
#[tokio::test]
async fn a_length_beside_chunked_is_recorded_and_not_forwarded() -> anyhow::Result<()> {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/clte"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&mock)
        .await;
    Mock::given(method("POST"))
        .and(path("/before"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&mock)
        .await;

    let mut cfg = Config::default();
    cfg.tls.enabled = false;
    let mut temp = TempFiles::new();
    let (handle, addr, cap_path) = start_run_proxy_and_wait(cfg, &mut temp).await?;

    let mut client = TcpStream::connect(addr).await?;
    let req = format!(
        "POST http://127.0.0.1:{port}/before HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Content-Length: 2\r\n\
         \r\n\
         xyPOST http://127.0.0.1:{port}/clte HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Transfer-Encoding: chunked\r\n\
         Content-Length: 3\r\n\
         \r\n\
         3\r\nabc\r\n0\r\n\r\n",
        port = mock.address().port()
    );
    client.write_all(req.as_bytes()).await?;

    let mut attempts = 0u32;
    let records = loop {
        attempts += 1;
        let text = std::fs::read_to_string(&cap_path).unwrap_or_default();
        let records: Vec<serde_json::Value> = text
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .filter(|v: &serde_json::Value| v.get("request").is_some())
            .collect();
        if records.len() >= 2 || attempts > 80 {
            break records;
        }
        sleep(Duration::from_millis(50)).await;
    };
    let names = |uri_end: &str| -> Vec<String> {
        records
            .iter()
            .find(|r| {
                r["request"]["uri"]
                    .as_str()
                    .is_some_and(|u| u.ends_with(uri_end))
            })
            .map(|r| {
                r["request"]["headers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|f| f[0].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let clte = names("/clte");
    assert!(clte.contains(&"transfer-encoding".to_string()), "{clte:?}");
    assert!(clte.contains(&"content-length".to_string()), "{clte:?}");
    let before = names("/before");
    assert_eq!(before, ["host", "content-length"], "{records:?}");

    let forwarded = mock.received_requests().await.unwrap_or_default();
    let post = forwarded
        .iter()
        .find(|r| r.url.path() == "/clte")
        .expect("the POST reached the origin");
    assert!(
        !post.headers.contains_key("content-length"),
        "the length must not be forwarded beside chunked"
    );
    assert_eq!(post.body, b"abc");

    handle.abort();
    Ok(())
}

/// Two `Content-Length` lines that agree reach the record as two, as their
/// client wrote them: hyper's parser keeps the first and drops the second,
/// and a record of one line could not show RFC 9110 § 5.3's sender writing a
/// singleton field twice. The origin is sent the request as it was framed,
/// with the length once.
#[tokio::test]
async fn a_repeated_length_is_recorded_twice() -> anyhow::Result<()> {
    let mock = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/twice"))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .mount(&mock)
        .await;

    let mut cfg = Config::default();
    cfg.tls.enabled = false;
    let mut temp = TempFiles::new();
    let (handle, addr, cap_path) = start_run_proxy_and_wait(cfg, &mut temp).await?;

    let mut client = TcpStream::connect(addr).await?;
    let req = format!(
        "POST http://127.0.0.1:{port}/twice HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Content-Length: 2\r\n\
         Content-Length: 2\r\n\
         \r\n\
         xy",
        port = mock.address().port()
    );
    client.write_all(req.as_bytes()).await?;

    let mut attempts = 0u32;
    let lengths = loop {
        attempts += 1;
        let text = std::fs::read_to_string(&cap_path).unwrap_or_default();
        let lengths: Option<Vec<String>> = text
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .find(|r| {
                r["request"]["uri"]
                    .as_str()
                    .is_some_and(|u| u.ends_with("/twice"))
            })
            .map(|r| {
                r["request"]["headers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|f| f[0] == "content-length")
                    .filter_map(|f| f[1].as_str().map(str::to_string))
                    .collect()
            });
        if lengths.is_some() || attempts > 80 {
            break lengths.unwrap_or_default();
        }
        sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(lengths, ["2", "2"]);

    let forwarded = mock.received_requests().await.unwrap_or_default();
    let post = forwarded
        .iter()
        .find(|r| r.url.path() == "/twice")
        .expect("the POST reached the origin");
    assert_eq!(post.headers.get_all("content-length").iter().count(), 1);
    assert_eq!(post.body, b"xy");

    handle.abort();
    Ok(())
}
