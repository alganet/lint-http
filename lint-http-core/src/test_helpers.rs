// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Test utilities.
//!
//! Helper functions for constructing test fixtures (HTTP transactions,
//! configurations) that depend only on core types. Used across this crate's
//! tests and — via the `test-utils` feature — by downstream crates. Fixtures
//! that need rule-layer types (e.g. `run_rule`) live in the rules
//! crate's own `test_helpers`.

use crate::state::ClientIdentifier;
use hyper::header::{HeaderName, HeaderValue};
use hyper::HeaderMap;
use std::net::{IpAddr, Ipv4Addr};

/// Create a test client identifier with a standard localhost IP and test user agent.
pub fn make_test_client() -> ClientIdentifier {
    ClientIdentifier::new(
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        "test-agent".to_string(),
    )
}

/// Construct a `HeaderMap` from an array of key-value pairs.
///
/// A value is held as the octets its UTF-8 spells, so a fixture written with a
/// non-ASCII character is a field value carrying `obs-text`, as a sender
/// writing that character puts it on the wire. `HeaderValue`'s string
/// conversions refuse a non-ASCII character since `http` 1.6, so the value is
/// built from its octets.
///
/// Panics if any header name or value is invalid.
pub fn make_headers_from_pairs(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut hm = HeaderMap::new();
    for (k, v) in pairs {
        let name = k.parse::<HeaderName>().expect("invalid header name");
        let value = HeaderValue::from_bytes(v.as_bytes()).expect("invalid header value");
        hm.append(name, value);
    }
    hm
}

/// [`make_headers_from_pairs`] for field values that are not valid UTF-8.
///
/// A `&str` cannot hold an octet that is not UTF-8, and several field
/// grammars admit one — `qdtext` takes `obs-text`, and a rule measuring what a
/// sender wrote has to be given what it wrote. Kept beside the `&str` form
/// rather than replacing it: most fixtures read better with string literals,
/// and only a test about the octets needs this.
///
/// Panics if any field name or value is one `hyper` will not hold.
pub fn make_headers_from_octet_pairs(pairs: &[(&str, &[u8])]) -> HeaderMap {
    let mut hm = HeaderMap::new();
    for (name, value) in pairs {
        hm.append(
            name.parse::<HeaderName>().expect("a field name"),
            HeaderValue::from_bytes(value).expect("a field value"),
        );
    }
    hm
}

fn insert_rule_config(
    cfg: &mut crate::config::Config,
    rule: &str,
    enabled: bool,
    paths: Option<&[&str]>,
) {
    let mut table = toml::map::Map::new();
    table.insert("enabled".to_string(), toml::Value::Boolean(enabled));
    if let Some(path_list) = paths {
        let arr = path_list
            .iter()
            .map(|p| toml::Value::String(p.to_string()))
            .collect::<Vec<_>>();
        table.insert("paths".to_string(), toml::Value::Array(arr));
    }
    cfg.rules
        .insert(rule.to_string(), toml::Value::Table(table));
}

/// Enable a rule in the given configuration.
///
/// No severity: a rule table has not carried one since the flag day, and every
/// finding reports at the severity its violation's catalogue entry names, or at
/// whatever a `[violations.<id>]` section says instead.
pub fn enable_rule(cfg: &mut crate::config::Config, rule: &str) {
    insert_rule_config(cfg, rule, true, None);
}

/// Enable a rule with a list of URI paths to restrict its scope.
pub fn enable_rule_with_paths(cfg: &mut crate::config::Config, rule: &str, paths: &[&str]) {
    insert_rule_config(cfg, rule, true, Some(paths));
}

/// Disable a rule in the given configuration.
pub fn disable_rule(cfg: &mut crate::config::Config, rule: &str) {
    insert_rule_config(cfg, rule, false, None);
}

/// Create a configuration with the specified rules enabled.
pub fn make_test_config_with_enabled_rules(rules: &[&str]) -> crate::config::Config {
    let mut cfg = crate::config::Config::default();
    for r in rules {
        enable_rule(&mut cfg, r);
    }
    cfg
}

/// Override one violation's severity, the way a `[violations.<id>]` table
/// does. `severity` must be one of `"info"`, `"warn"`, `"error"` — an
/// unreadable one is what a validation test writes, so this does not check it.
pub fn override_violation_severity(
    cfg: &mut crate::config::Config,
    violation_id: &str,
    severity: &str,
) {
    let mut table = toml::map::Map::new();
    table.insert(
        "severity".to_string(),
        toml::Value::String(severity.to_string()),
    );
    cfg.violations
        .insert(violation_id.to_string(), toml::Value::Table(table));
}

/// Switch one violation off, the way a `[violations.<id>] enabled = false`
/// table does. A sibling of `override_violation_severity` rather than a
/// parameter on it, because the two keys are independent: a section may carry
/// either, and a test asking about one has no opinion about the other.
pub fn disable_violation(cfg: &mut crate::config::Config, violation_id: &str) {
    let table = cfg
        .violations
        .entry(violation_id.to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    if let Some(table) = table.as_table_mut() {
        table.insert("enabled".to_string(), toml::Value::Boolean(false));
    }
}

/// Create a minimal HTTP transaction for testing.
/// Contains a GET request to `http://example/` with a standard test user agent.
pub fn make_test_transaction() -> crate::http_transaction::HttpTransaction {
    use crate::http_transaction::{HttpTransaction, TimingInfo};

    let mut tx = HttpTransaction::new(
        make_test_client(),
        "GET".to_string(),
        "http://example/".to_string(),
    );
    let mut hm = HeaderMap::new();
    hm.insert("user-agent", HeaderValue::from_static("test-agent"));
    tx.request.headers = hm;
    tx.timing = TimingInfo { duration_ms: 5 };
    tx.timestamp = next_stamp();
    tx
}

/// The clock [`make_test_transaction`] stamps by: the present, and never
/// sooner than ten milliseconds after the last transaction this thread made.
///
/// **A test writes its exchanges in the order they completed**, earliest
/// first, and reads each one it made before the judged request as one that
/// had ended before that request left. Stamped by the wall clock, two made
/// back to back fell inside one microsecond, and a request whose five
/// milliseconds on the wire reached back past its predecessor's stamp was one
/// that left while that answer was still arriving. Ten milliseconds is past a
/// request's whole duration and the millisecond a departure is read to.
fn next_stamp() -> jiff::Timestamp {
    thread_local! {
        static LAST: std::cell::Cell<Option<jiff::Timestamp>> =
            const { std::cell::Cell::new(None) };
    }
    LAST.with(|last| {
        let now = jiff::Timestamp::now();
        let stamp = last.get().map_or(now, |prev| {
            now.max(prev + jiff::SignedDuration::from_millis(10))
        });
        last.set(Some(stamp));
        stamp
    })
}

/// Create a test transaction with the specified request headers.
pub fn make_test_transaction_with_headers(
    headers: &[(&str, &str)],
) -> crate::http_transaction::HttpTransaction {
    let mut tx = make_test_transaction();
    tx.request.headers = make_headers_from_pairs(headers);
    tx
}

/// Create a test transaction with a response.
/// Accepts a status code and an array of response header pairs.
pub fn make_test_transaction_with_response(
    status: u16,
    resp_headers: &[(&str, &str)],
) -> crate::http_transaction::HttpTransaction {
    use crate::http_transaction::ResponseInfo;

    let mut tx = make_test_transaction();
    let headers = make_headers_from_pairs(resp_headers);
    tx.response = Some(ResponseInfo {
        status,
        version: "HTTP/1.1".into(),
        headers,
        body_length: None,
        body_interrupted: false,
        trailers: None,
    });
    tx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_make_test_transaction_basic() {
        let tx = make_test_transaction();
        assert_eq!(tx.request.method, "GET");
        assert_eq!(tx.request.uri, "http://example/");
        assert_eq!(
            tx.request
                .headers
                .get("user-agent")
                .and_then(|v| v.to_str().ok()),
            Some("test-agent")
        );
    }

    #[test]
    fn test_make_test_transaction_with_response_basic() {
        let tx = make_test_transaction_with_response(200, &[("etag", "\"abc\"")]);
        assert!(tx.response.is_some());
        assert_eq!(tx.response.unwrap().status, 200);
    }
}
