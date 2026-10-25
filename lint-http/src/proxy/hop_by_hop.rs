// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Hop-by-hop header utilities and HTTP version formatting.
//!
//! These helpers are shared by the HTTP/1.1+H2, WebSocket relay, and HTTP/3
//! handlers when building responses to forward to the client.

use lint_http_core::http_version::HttpVersion;

// Fields an intermediary removes before forwarding, whether or not the sender
// nominated them in Connection. The first five are the list RFC 9110 § 7.6.1
// gives; `connection` is removed by the same section's separate instruction to
// drop the Connection field itself after acting on it. Proxy-Authenticate and
// Proxy-Authorization are not § 7.6.1's, and are justified one entry down.
//
// `Trailer` is deliberately absent: § 7.6.1 does not list it, and § 6.6.2 has it
// surviving the hop -- it is the hint telling a recipient what metadata was lost
// when an intermediary dropped the trailer section. We forward trailers, so
// stripping the field that announces them was self-defeating.
// cite(RFC 9110 § 7.6.1): "Furthermore, intermediaries SHOULD remove or replace fields that are known to require removal before forwarding, whether or not they appear as a connection-option, after applying those fields' semantics."
pub(super) static HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "transfer-encoding",
    "upgrade",
    // Not § 7.6.1's list, and the reason these two belong is not the reason the
    // five above do. § 7.6.1 nowhere mentions them; each is single-hop by its own
    // definition, in its own section, and needs its own sentence. No single quote
    // can cover this table -- three entries, three provenances.
    //
    // Note what the sentences do *not* say. Neither forbids forwarding -- § 11.7.2
    // even allows a proxy to relay credentials onward where proxies cooperatively
    // authenticate. Removing them is therefore a decision, not compliance, and the
    // decision is easy: this proxy never demands proxy authentication, so it is the
    // "next inbound proxy" for any Proxy-Authorization a client sends it, and there
    // is no cooperating hierarchy for it to pass anything to.
    //
    // cite(RFC 9110 § 11.7.1): "Unlike WWW-Authenticate, the Proxy-Authenticate header field applies only to the next outbound client on the response chain."
    "proxy-authenticate",
    // cite(RFC 9110 § 11.7.2): "Unlike Authorization, the Proxy-Authorization header field applies only to the next inbound proxy that demanded authentication using the Proxy-Authenticate header field."
    "proxy-authorization",
];

/// Render the version a message arrived under as the `HTTP-version` token a
/// capture records.
///
/// Each arm names a pair of digits and nothing else; the nine characters are
/// written by [`HttpVersion`]'s `Display`, which owns the production. Writing
/// them as string literals here is how this function came to record `HTTP/3`
/// for a year — a value no version production generates, matched as a literal
/// by six rules. A pair of digits cannot be spelled wrong.
///
/// Only the HTTP/1.x arms transcribe something the message carried: that is the
/// one wire format with a start-line to put a version field in. The other two
/// are writing down a number their own specifications state in words, precisely
/// because those wire formats have nowhere to carry one — and both are stated
/// with the minor digit present, which is the general rule for a major version
/// that defines no minor versions.
// cite(RFC 9112 § 2.3): "The version of an HTTP/1.x message is indicated by an HTTP-version field in the start-line."
// cite(RFC 9110 § 2.5): "When a major version of HTTP does not define any minor versions, the minor version "0" is implied."
// cite(RFC 9110 § 2.5): "The "0" is used when referring to that protocol within elements that require a minor version identifier."
pub(super) fn format_http_version(v: hyper::Version) -> String {
    let version = match v {
        hyper::Version::HTTP_09 => HttpVersion { major: 0, minor: 9 },
        hyper::Version::HTTP_10 => HttpVersion { major: 1, minor: 0 },
        hyper::Version::HTTP_11 => HttpVersion { major: 1, minor: 1 },
        // cite(RFC 9113 § 8.3.1): "Individual HTTP/2 requests do not carry an explicit indicator of protocol version."
        // cite(RFC 9113 § 8.3.1): "All HTTP/2 requests implicitly have a protocol version of "2.0""
        // cite(RFC 9113 § 8.3.2): "HTTP/2 responses implicitly have a protocol version of "2.0"."
        hyper::Version::HTTP_2 => HttpVersion { major: 2, minor: 0 },
        // The same two sentences for HTTP/3, and they name the same digits.
        // cite(RFC 9114 § 4.3.1): "HTTP/3 does not define a way to carry the version identifier that is included in the HTTP/1.1 request line."
        // cite(RFC 9114 § 4.3.1): "HTTP/3 requests implicitly have a protocol version of "3.0"."
        // cite(RFC 9114 § 4.3.2): "HTTP/3 does not define a way to carry the version or reason phrase that is included in an HTTP/1.1 status line."
        // cite(RFC 9114 § 4.3.2): "HTTP/3 responses implicitly have a protocol version of "3.0"."
        hyper::Version::HTTP_3 => HttpVersion { major: 3, minor: 0 },
        // `hyper::Version` is non-exhaustive, so this arm exists for a version
        // this build does not name, and it is unreachable for every version
        // hyper currently defines. What it records is a *choice*, not a forced
        // move: `1.1` is a guess, and eleven version-gated rules would read it
        // as one — a `Host` field demanded, a `TE` connection option demanded,
        // a 204's `Transfer-Encoding` reported. The alternative is to record a
        // value that derives from no production, which
        // `http_version_syntax` would then report; that trades a
        // silent wrong answer for a visible one and costs the invariant that
        // nothing this proxy writes can fail that rule. The guess is kept
        // because the arm is unreachable, and this comment is where the choice
        // is written down.
        _ => HttpVersion { major: 1, minor: 1 },
    };
    version.to_string()
}

/// Every connection option a message's `Connection` field lines name, as a
/// lowercased set. Every line, and not the first: the field is a list, so
/// `Connection: close` and `Connection: X-Internal` on two lines are one
/// field naming both, and reading the first alone forwarded `X-Internal`.
// cite(RFC 9110 § 7.6.1): "Intermediaries MUST parse a received Connection header field before a message is forwarded and, for each connection-option in this field, remove any header or trailer field(s) from the message with the same name as the connection-option, and then remove the Connection header field itself (or replace it with the intermediary's own control options for the forwarded message)."
pub(super) fn parse_connection_tokens(
    headers: &hyper::HeaderMap,
) -> std::collections::HashSet<String> {
    let mut set = std::collections::HashSet::new();
    for conn_val in headers.get_all(hyper::header::CONNECTION) {
        if let Ok(conn_str) = conn_val.to_str() {
            // cite(RFC 9110 § 7.6.1): "Connection = #connection-option connection-option = token"
            for token in conn_str.split(',') {
                // The lowercasing is the sentence below; the set is matched case-insensitively.
                // cite(RFC 9110 § 7.6.1): "Connection options are case-insensitive."
                let trimmed = token.trim().to_ascii_lowercase();
                if !trimmed.is_empty() {
                    set.insert(trimmed);
                }
            }
        }
    }
    set
}

pub(super) fn is_hop_by_hop_header(
    name: &str,
    connection_hop_headers: &std::collections::HashSet<String>,
) -> bool {
    // The `connection_hop_headers` half is the nomination clause: whatever Connection
    // named is hop-by-hop for this message, on top of the table's fixed set.
    // cite(RFC 9110 § 7.6.1): "Intermediaries MUST parse a received Connection header field before a message is forwarded and, for each connection-option in this field, remove any header or trailer field(s) from the message with the same name as the connection-option, and then remove the Connection header field itself (or replace it with the intermediary's own control options for the forwarded message)."
    connection_hop_headers.contains(name) || HOP_BY_HOP_HEADERS.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::Version;
    use rstest::rstest;

    #[rstest]
    #[case(Version::HTTP_09, "HTTP/0.9")]
    #[case(Version::HTTP_10, "HTTP/1.0")]
    #[case(Version::HTTP_11, "HTTP/1.1")]
    #[case(Version::HTTP_2, "HTTP/2.0")]
    #[case(Version::HTTP_3, "HTTP/3.0")]
    fn format_http_version_cases(#[case] ver: Version, #[case] expected: &str) {
        assert_eq!(format_http_version(ver), expected.to_string());
    }

    #[test]
    fn hop_by_hop_headers_are_recognized() {
        use std::collections::HashSet;
        // Empty set of connection tokens means we rely solely on the static list
        let set: HashSet<String> = HashSet::new();
        for &h in HOP_BY_HOP_HEADERS.iter() {
            assert!(is_hop_by_hop_header(h, &set));
        }
        // A non-standard header should not be recognized
        assert!(!is_hop_by_hop_header("x-not-hop", &set));

        // If the connection header explicitly names a token, it should be recognized
        let mut conn_set: HashSet<String> = HashSet::new();
        conn_set.insert("x-not-hop".to_string());
        assert!(is_hop_by_hop_header("x-not-hop", &conn_set));
    }

    #[test]
    fn hop_by_hop_header_constants_have_expected_entries() {
        // Ensure the static list contains known hop-by-hop headers
        assert!(HOP_BY_HOP_HEADERS.contains(&"connection"));
        assert!(HOP_BY_HOP_HEADERS.contains(&"transfer-encoding"));
        assert!(HOP_BY_HOP_HEADERS.contains(&"upgrade"));
    }

    #[test]
    fn parse_connection_tokens_handles_non_utf8() {
        use hyper::header::HeaderValue;
        // Construct a header value that is not valid UTF-8
        let hv = HeaderValue::from_bytes(&[0xffu8]).expect("create header val");
        let mut headers = hyper::HeaderMap::new();
        headers.insert(hyper::header::CONNECTION, hv);
        let parsed = parse_connection_tokens(&headers);
        // to_str() will fail and we should just return empty set
        assert!(parsed.is_empty());
    }

    /// A government portal wrote `Connection: keep-alive` and then
    /// `Connection: Transfer-Encoding`; the options of every line are read.
    #[rstest::rstest]
    #[case::one_line(&["close, X-Internal"][..], &["close", "x-internal"][..])]
    #[case::two_lines(&["close", "X-Internal"][..], &["close", "x-internal"][..])]
    #[case::one_option(&["keep-alive"][..], &["keep-alive"][..])]
    fn every_connection_line_names_options(#[case] lines: &[&str], #[case] options: &[&str]) {
        let mut headers = hyper::HeaderMap::new();
        for line in lines {
            headers.append(
                hyper::header::CONNECTION,
                hyper::header::HeaderValue::from_str(line).unwrap(),
            );
        }
        let parsed = parse_connection_tokens(&headers);
        let mut got: Vec<&str> = parsed.iter().map(String::as_str).collect();
        got.sort_unstable();
        assert_eq!(got, options);
    }
}
