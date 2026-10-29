// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::request_target::{REQUEST_TARGET_ACCESS_TOKEN_FORBIDDEN, RFC_9700_4_3_2};
use crate::violations::ViolationDef;

/// One entry: an OAuth access token carried in the request target's query.
static DECLARED: &[&ViolationDef] = &[
    &REQUEST_TARGET_ACCESS_TOKEN_FORBIDDEN,
    &crate::violations::request_target::ACCESS_TOKEN_RESPONSE_PRIVATE_MISSING,
    &crate::violations::request_target::ACCESS_TOKEN_METHODS_CONFLICTING,
];

// The method RFC 6750 § 2.3 described and RFC 9700 § 4.3.2 forbids: the query
// parameter the first document defined, and the countermeasure the second
// wrote against it. The SpecRef lives on the subject, beside the entry that
// cites it.
use crate::violations::request_target::RFC_6750_2_3;

/// Report a request whose target's query carries an `access_token` parameter.
///
/// **Read from the target, on every version.** The recorded target is the
/// request-line's over HTTP/1.x and the reassembled `:path` over HTTP/2 and
/// HTTP/3, and the query is the same component in each.
pub struct RequestTargetNoAccessToken;

impl RuleMeta for RequestTargetNoAccessToken {
    fn id(&self) -> &'static str {
        "request_target_no_access_token"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Reports a request whose target carries an `access_token` parameter in its query: an OAuth access token sent the way RFC 6750 §2.3 described. RFC 9700 §4.3.2, which updates RFC 6750, takes the method away: \"Clients MUST NOT pass access tokens in a URI query parameter in the way described in Section 2.3 of [RFC6750].\" The reason is where a URI goes — browser history, every proxy's and server's access log, a `Referer` sent onward — and none of those records `Authorization`.\n\n**A WebSocket handshake or an `EventSource` request is reported too.** A browser cannot set `Authorization` on either, which is why client libraries put the token in the query, and RFC 6750 §2.3 had excused the method where the header was impossible; RFC 9700 does not, and the handshake's URI is logged like any other. A short-lived single-use ticket in the query, or a cookie, is the repair there.\n\nThe parameter is found by its name in the query component (after the first `?`, before any `#`, members separated by `&`). A token in the fragment, as an implicit-grant redirect carries one, is not in the request target and is not read; the finding shows the parameter's length, not the token.\n\n**And the server's half of §2.3.** \"Server success (2XX status) responses to these requests SHOULD contain a Cache-Control header with the \"private\" option\": a shared cache keys the response by a URI holding the token. A `2xx` answering such a request whose `Cache-Control` holds neither `private` nor `no-store` is reported at `warn`, about the server.\n\n**And one method per request.** RFC 6750 §2: \"Clients MUST NOT use more than one method to transmit the token in each request\", so a request carrying `Authorization: Bearer` beside the query parameter is reported at `error` as well."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9700_4_3_2,
            RFC_6750_2_3,
            crate::violations::request_target::RFC_6750_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The sentence binds the client that put the token there, and the token
    /// was on the wire whether or not anything answered.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the token in the header)"),
                snippet: "GET /resource HTTP/1.1\nHost: server.example.com\nAuthorization: Bearer mF_9.B5f-4.1JqM",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the token in the query, among other parameters)"),
                snippet: "GET /resource?access_token=mF_9.B5f-4.1JqM&p=q HTTP/1.1\nHost: server.example.com",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a WebSocket handshake is not excepted)"),
                snippet: "GET /hub?id=1&access_token=mF_9.B5f-4.1JqM HTTP/1.1\nHost: server.example.com\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\nSec-WebSocket-Version: 13",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the server's half: a success to a query token, cacheable by anyone)"),
                snippet: "GET /resource?access_token=mF_9.B5f-4.1JqM HTTP/1.1\nHost: server.example.com\n\nHTTP/1.1 200 OK\nCache-Control: public, max-age=3600",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a token in Authorization and another in the query: one method per request)"),
                snippet: "GET /resource?access_token=mF_9.B5f-4.1JqM HTTP/1.1\nHost: server.example.com\nAuthorization: Bearer mF_9.B5f-4.1JqM",
            },
        ]
    }
}

impl Rule for RequestTargetNoAccessToken {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // cite(RFC 6750 § 2.3): "When sending the access token in the HTTP request URI, the client adds the access token to the request URI query component as defined by "Uniform Resource Identifier (URI): Generic Syntax" [RFC3986], using the "access_token" parameter."
        let Some(token) = crate::helpers::access_token::in_query(&tx.request.uri) else {
            return Vec::new();
        };
        // **The length and not the value.** The token is a live credential,
        // and a report is one more place a URI's contents would be copied to,
        // which is the harm the sentence is about.
        // cite(RFC 9700 § 4.3.2): "Clients MUST NOT pass access tokens in a URI query parameter in the way described in Section 2.3 of [RFC6750]."
        let mut out = vec![ctx.report_with(
            &REQUEST_TARGET_ACCESS_TOKEN_FORBIDDEN,
            format!(
                "The request target's query carries access_token ({} characters, not shown here): a URI is kept by browser history and by every access log on the path, which keep no Authorization field, so the token is handed to each of them. Send it as Authorization: Bearer; where the header cannot be set, as on a browser WebSocket or EventSource, send a short-lived single-use ticket or use a cookie",
                token.chars().count()
            ),
        )];
        // § 2's one method per request: the query and an `Authorization:
        // Bearer` together are two.
        // cite(RFC 6750 § 2): "Clients MUST NOT use more than one method to transmit the token in each request."
        let bearer = tx
            .request
            .headers
            .get_all("authorization")
            .iter()
            .any(|hv| {
                crate::helpers::headers::field_line_as_written(hv)
                    .trim_start_matches([' ', '\t'])
                    .get(..6)
                    .is_some_and(|scheme| scheme.eq_ignore_ascii_case("bearer"))
            });
        if bearer {
            out.push(ctx.report_with(
                &crate::violations::request_target::ACCESS_TOKEN_METHODS_CONFLICTING,
                "The request sends a bearer token in Authorization and another in its target's access_token query parameter, and RFC 6750 \u{a7}2 has a client use one method per request: a resource server reading one may not read the other".to_string(),
            ));
        }

        // The server's half of § 2.3: a success to such a request keyed by a
        // URI holding the token, unless it keeps every cache out with
        // `private` or `no-store`.
        // cite(RFC 6750 § 2.3): "Server success (2XX status) responses to these requests SHOULD contain a Cache-Control header with the "private" option."
        if let Some(resp) = tx
            .response
            .as_ref()
            .filter(|r| (200..300).contains(&r.status))
        {
            // `no-store` keeps every cache out only without `must-understand`
            // beside it, which a cache implementing it obeys in its place.
            // cite(RFC 9111 § 5.2.2.3): "When a cache that implements the must-understand directive receives a response that includes it, the cache SHOULD ignore the no-store directive if it understands and implements the status code's caching requirements."
            let stores_nothing = crate::helpers::cache_control::has(&resp.headers, "no-store")
                && !crate::helpers::cache_control::has(&resp.headers, "must-understand");
            if !crate::helpers::cache_control::has(&resp.headers, "private") && !stores_nothing {
                // The SHOULD holds on every success, and the shared cache it
                // guards against holds only a response its method lets it
                // keep: a PUT's, or a POST's without a Content-Location, is in
                // none, so the sentence says the leak waits on that. The
                // request can keep it out of a shared cache too: its own
                // `no-store` forbids every cache to store the answer, and an
                // `Authorization` beside it forbids a shared one to reuse it
                // unless the response says otherwise.
                // cite(RFC 9111 § 5.2.1.5): "The no-store request directive indicates that a cache MUST NOT store any part of either this request or any response to it."
                // cite(RFC 9111 § 3.5): "A shared cache MUST NOT use a cached response to a request with an Authorization header field (Section 11.6.2 of [HTTP]) to satisfy any subsequent request unless the response contains a Cache-Control field with a response directive (Section 5.2.2) that allows it to be stored by a shared cache, and the cache conforms to the requirements of that directive for that response."
                // cite(RFC 9111 § 3.5): "In this specification, the following response directives have such an effect: must-revalidate (Section 5.2.2.2), public (Section 5.2.2.9), and s-maxage (Section 5.2.2.10)."
                let request_keeps_it_out = if crate::helpers::cache_control::has_unqualified(
                    &tx.request.headers,
                    "no-store",
                ) {
                    Some("its no-store")
                } else if tx.request.headers.contains_key("authorization")
                    && !["must-revalidate", "public", "s-maxage"]
                        .iter()
                        .any(|d| crate::helpers::cache_control::has(&resp.headers, d))
                {
                    Some("its Authorization beside no public, s-maxage or must-revalidate")
                } else {
                    None
                };
                let consequence =
                    if crate::helpers::stored_response::method_keeps_it_from_every_cache(
                        &tx.request.method,
                        &resp.headers,
                    ) {
                        format!(
                        "no cache keeps a response to {} as sent, so nothing is exposed yet, and the field is what keeps a shared cache from keying it by a URI holding the token once one may",
                        tx.request.method
                    )
                    } else if let Some(field) = request_keeps_it_out {
                        format!(
                        "the request kept this answer from every shared cache with {field}, so nothing is exposed by it, and the field is what keeps a shared cache from keying the answer by a URI holding the token when a request for that URI comes without one"
                    )
                    } else {
                        "a shared cache keys the response by a URI holding the token and can hand it to anyone asking for that URI".to_string()
                    };
                out.push(ctx.by_server().report_with(
                    &crate::violations::request_target::ACCESS_TOKEN_RESPONSE_PRIVATE_MISSING,
                    format!(
                        "This {} answers a request whose target carries access_token in its query, and its Cache-Control holds neither private nor no-store: {consequence} (RFC 6750 \u{a7}2.3: \"SHOULD contain a Cache-Control header with the \"private\" option\")",
                        resp.status
                    ),
                ));
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &RequestTargetNoAccessToken;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn judge(uri: &str) -> Vec<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.uri = uri.to_string();
        crate::test_helpers::run_rule_all(
            &RequestTargetNoAccessToken,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "request_target_no_access_token",
            ]),
        )
    }

    #[rstest]
    #[case("/resource?access_token=mF_9.B5f-4.1JqM", true)]
    #[case("/resource?p=q&access_token=abc", true)]
    #[case("http://example.com/hub?id=1&access_token=abc", true)]
    // A parameter written with no value is still the parameter.
    #[case("/resource?access_token", true)]
    #[case("/resource", false)]
    #[case("/resource?p=q", false)]
    // Another parameter whose name contains the word is another parameter.
    #[case("/resource?my_access_token=abc", false)]
    #[case("/resource?access_token_hint=abc", false)]
    // The fragment is no part of the query, and the path no part either.
    #[case("/resource?p=q#access_token=abc", false)]
    #[case("/access_token=abc", false)]
    fn the_parameter_is_read_in_the_query(#[case] uri: &str, #[case] reported: bool) {
        let v = judge(uri);
        assert_eq!(v.len(), usize::from(reported), "{uri}: {v:?}");
    }

    /// The finding never copies the credential it is about.
    /// § 2's one method per request.
    #[rstest::rstest]
    #[case::both(Some("Bearer abc"), 1)]
    #[case::other_scheme(Some("Basic dXNlcjpwYXNz"), 0)]
    #[case::query_only(None, 0)]
    fn a_token_sent_two_ways_is_reported(
        #[case] authorization: Option<&str>,
        #[case] expected: usize,
    ) {
        let pairs: Vec<(&str, &str)> = authorization
            .map(|a| vec![("authorization", a)])
            .unwrap_or_default();
        let mut tx = crate::test_helpers::make_test_transaction_with_headers(&pairs);
        tx.request.uri = "/r?access_token=abc".into();
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &RequestTargetNoAccessToken,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "request_target_no_access_token",
            ]),
        )
        .into_iter()
        .filter(|v| v.violation == "access_token_methods_conflicting")
        .collect();
        assert_eq!(found.len(), expected, "{authorization:?}: {found:?}");
    }

    /// § 2.3's server half: a 2xx answering a query token keeps every shared
    /// cache out with `private` or `no-store`.
    #[rstest::rstest]
    #[case::public(200, "public, max-age=3600", 1)]
    #[case::no_field(200, "", 1)]
    #[case::private(200, "private, max-age=60", 0)]
    #[case::no_store(200, "no-store", 0)]
    #[case::no_store_beside_must_understand(200, "no-store, must-understand, public", 1)]
    #[case::not_a_success(401, "public", 0)]
    fn a_success_to_a_query_token_is_private(
        #[case] status: u16,
        #[case] cc: &str,
        #[case] expected: usize,
    ) {
        let pairs: Vec<(&str, &str)> = if cc.is_empty() {
            vec![]
        } else {
            vec![("cache-control", cc)]
        };
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &pairs);
        tx.request.uri = "/r?access_token=abc".into();
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &RequestTargetNoAccessToken,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "request_target_no_access_token",
            ]),
        )
        .into_iter()
        .filter(|v| v.violation == "access_token_response_private_missing")
        .collect();
        assert_eq!(found.len(), expected, "{status} {cc}: {found:?}");
        assert!(found
            .iter()
            .all(|v| v.party == Some(crate::lint::Party::Server)));
    }

    /// The consequence is a shared cache's, which holds a response only where
    /// its method lets it: a POST without a Content-Location, or a PUT, is
    /// still reported and says nothing is exposed yet. So does a request that
    /// kept the answer out itself, with `no-store` or with `Authorization`
    /// where the response names none of § 3.5's three directives.
    #[rstest::rstest]
    #[case::get("GET", &[], &[], "can hand it to anyone")]
    #[case::post("POST", &[], &[], "no cache keeps a response to POST as sent")]
    #[case::post_with_location("POST", &[], &[("content-location", "/r?access_token=abc")], "can hand it to anyone")]
    #[case::put("PUT", &[], &[], "no cache keeps a response to PUT as sent")]
    #[case::request_no_store("GET", &[("cache-control", "no-store")], &[], "with its no-store, so nothing is exposed")]
    #[case::request_authorization("GET", &[("authorization", "Basic YTpi")], &[], "with its Authorization beside no public")]
    #[case::authorization_beside_public("GET", &[("authorization", "Basic YTpi")], &[("cache-control", "public")], "can hand it to anyone")]
    #[case::authorization_beside_s_maxage("GET", &[("authorization", "Basic YTpi")], &[("cache-control", "s-maxage=60")], "can hand it to anyone")]
    #[case::authorization_beside_must_revalidate("GET", &[("authorization", "Basic YTpi")], &[("cache-control", "must-revalidate")], "can hand it to anyone")]
    fn the_consequence_follows_the_method(
        #[case] method: &str,
        #[case] request: &[(&str, &str)],
        #[case] extra: &[(&str, &str)],
        #[case] says: &str,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, extra);
        tx.request.method = method.to_string();
        tx.request.uri = "/r?access_token=abc".into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(request);
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &RequestTargetNoAccessToken,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "request_target_no_access_token",
            ]),
        )
        .into_iter()
        .filter(|v| v.violation == "access_token_response_private_missing")
        .collect();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].message.contains(says), "{}", found[0].message);
    }

    #[test]
    fn the_token_is_not_repeated() {
        let v = judge("/resource?access_token=secret-value-123");
        assert_eq!(v.len(), 1);
        assert!(
            !v[0].message.contains("secret-value-123"),
            "{}",
            v[0].message
        );
        assert!(v[0].message.contains("16 characters"), "{}", v[0].message);
    }
}
