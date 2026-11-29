// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::request_target::{target_uri_host, target_uri_security, ConnectionSecurity};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::strict_transport_security::{
    RFC_6797_7_2, STRICT_TRANSPORT_SECURITY_REDIRECT_MISSING,
};
use crate::violations::ViolationDef;

/// One entry: what an HSTS host answers a request that arrived in the clear.
static DECLARED: &[&ViolationDef] = &[&STRICT_TRANSPORT_SECURITY_REDIRECT_MISSING];

/// A request over `http` to a host known for a policy, read for the
/// permanent redirect to `https` RFC 6797 § 7.2 asks it to answer with.
pub struct StrictTransportSecurityRedirectPresent;

impl RuleMeta for StrictTransportSecurityRedirectPresent {
    fn id(&self) -> &'static str {
        "strict_transport_security_redirect_present"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("HSTS Host Redirects Plain HTTP to HTTPS")
    }

    fn description(&self) -> &'static str {
        "Reads the answer to a request made over `http` to a host that has already sent this client an HSTS policy over `https`. RFC 6797 §7.2 has such a host answer with a permanent redirect, such as `301`, whose `Location` is an `https` URI. A user agent holding the policy never sends the request, since it rewrites the URI itself; the client that does is one with no policy yet, or one whose policy expired, and the redirect is how it reaches `https` and reads the policy.\n\n**Anything else is reported at `warn`**, from the SHOULD: content served over `http`, an error status, a `302` or `307`, and a permanent redirect whose `Location` is not `https`. The finding names what was sent. §7.2's note gives the reasons the sentence is not a MUST, the risk of server-side redirects and sites whose third-party parts break when redirected, and the finding does not weigh them for the deployment.\n\n**The host is known from the same client's history**: an earlier `https` response from the same host carrying a `Strict-Transport-Security` whose first line states a `max-age` above zero. A host never seen over `https`, one whose last policy was `max-age=0`, a host written as an IP address, which §8.1.1 has a user agent never note as an HSTS host, and a request whose transport the capture does not state are not asked."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_6797_7_2]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The server**, which chooses what to answer a request in the clear.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the request in the clear is sent to https permanently)"),
                snippet: "GET https://example.com/ HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nStrict-Transport-Security: max-age=31536000\n\nGET http://example.com/ HTTP/1.1\nHost: example.com\n\nHTTP/1.1 301 Moved Permanently\nLocation: https://example.com/",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the page is served over http to a client with no policy)"),
                snippet: "GET https://example.com/ HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nStrict-Transport-Security: max-age=31536000\n\nGET http://example.com/ HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: text/html",
            },
        ]
    }
}

/// The `max-age` the first `Strict-Transport-Security` line of `resp` states,
/// as a number, or `None` where it states none that reads as one.
///
/// The first line only: a user agent processes no other. § 6.1 takes
/// `quoted-string` from RFC 2616, where a backslash may be `qdtext` as well as
/// an escape, and the readings, every backslash one way or some each way, can
/// end a directive in different places; a line whose readings disagree about
/// `max-age` is not taken as a policy.
// cite(RFC 6797 § 8.1): "If a UA receives more than one STS header field in an HTTP response message over secure transport, then the UA MUST process only the first such header field."
fn stated_max_age(resp: &crate::http_transaction::ResponseInfo) -> Option<u64> {
    let line =
        crate::helpers::headers::field_lines_as_written(&resp.headers, "strict-transport-security")
            .into_iter()
            .next()?;
    let stated = max_age_in(&line);
    let agreed = crate::helpers::quoted_string::other_backslash_readings(&line)
        .iter()
        .all(|other| max_age_in(other) == stated);
    stated.filter(|_| agreed)
}

/// The `max-age` one reading of a policy line states.
fn max_age_in(line: &str) -> Option<u64> {
    crate::helpers::list::split_semicolons_respecting_quotes(line)
        .into_iter()
        .find_map(|directive| {
            let (name, value) = directive.split_once('=')?;
            crate::helpers::headers::trim_ows(name)
                .eq_ignore_ascii_case("max-age")
                .then(|| {
                    let value = crate::helpers::headers::trim_ows(value);
                    let value = value
                        .strip_prefix('"')
                        .and_then(|v| v.strip_suffix('"'))
                        .unwrap_or(value);
                    // `delta-seconds` is `1*DIGIT`, so a sign or a space is no
                    // value a user agent keeps; one too long for a `u64` is still
                    // above zero, which is all that is asked of it.
                    // cite(RFC 6797 § 6.1.1): "The delta-seconds production is specified in [RFC2616]."
                    (!value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| value.parse::<u64>().unwrap_or(u64::MAX))
                })
                .flatten()
        })
}

impl Rule for StrictTransportSecurityRedirectPresent {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            let resp = tx.response.as_ref()?;
            if target_uri_security(&tx.request.uri) != ConnectionSecurity::Insecure {
                return None;
            }
            let host = target_uri_host(&tx.request.uri, &tx.request.headers)?;
            // An address is never a host a user agent keeps a policy for, so
            // no redirect sends a client anywhere it would read one.
            // cite(RFC 6797 § 8.1.1): "If the substring matching the host production from the Request-URI (of the message to which the host responded) syntactically matches the IP-literal or IPv4address productions from Section 3.2.2 of [RFC3986], then the UA MUST NOT note this host as a Known HSTS Host."
            if host.starts_with('[') || host.parse::<std::net::Ipv4Addr>().is_ok() {
                return None;
            }
            // The latest policy this client was sent by the host over a
            // secure transport; one retired by `max-age=0` makes it no longer
            // a host with a policy to send the client to.
            let max_age = history.responses().find_map(|(past, past_resp)| {
                (target_uri_security(&past.request.uri) == ConnectionSecurity::Secure
                    && target_uri_host(&past.request.uri, &past.request.headers).as_deref()
                        == Some(host.as_str()))
                .then(|| stated_max_age(past_resp))
                .flatten()
            })?;
            if max_age == 0 {
                return None;
            }

            let location =
                crate::helpers::headers::field_lines_as_written(&resp.headers, "location")
                    .into_iter()
                    .next();
            let location = location.as_deref();
            let to_https = location.is_some_and(|l| {
                l.get(..8)
                    .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
            });
            let sent = match (resp.status, location) {
                (301 | 308, Some(_)) if to_https => return None,
                (301 | 308, Some(l)) => format!(
                    "a {} redirect to '{}', which is not an https URI",
                    resp.status,
                    crate::helpers::shown::shown_in_finding(l)
                ),
                // The redirects RFC 9110 does not call permanent; 301 and 308 are
                // the permanent pair, and a 300, a 304 or a 305 redirects nowhere.
                (302 | 303 | 307, Some(l)) if to_https => format!(
                    "a {} to '{}', a redirect that is not permanent, so the http URI stays the one \
                     to use",
                    resp.status,
                    crate::helpers::shown::shown_in_finding(l)
                ),
                (302 | 303 | 307, Some(l)) => format!(
                    "a {} to '{}', a redirect that is not permanent, to a URI that is not https",
                    resp.status,
                    crate::helpers::shown::shown_in_finding(l)
                ),
                (301 | 302 | 303 | 307 | 308, None) => {
                    format!("a {} with no Location", resp.status)
                }
                (200..=299, _) => format!(
                    "a {}, the content itself over the plain-http connection, which sends the \
                     client nowhere",
                    resp.status
                ),
                (status, _) => format!("a {status}, which sends the client nowhere"),
            };
            // cite(RFC 6797 § 7.2): "If an HSTS Host receives an HTTP request message over a non-secure transport, it SHOULD send an HTTP response message containing a status code indicating a permanent redirect, such as status code 301 (Section 10.3.2 of [RFC2616]), and a Location header field value containing either the HTTP request's original Effective Request URI (see Section 9 ("Constructing an Effective Request URI")) altered as necessary to have a URI scheme of "https", or a URI generated according to local policy with a URI scheme of "https"."
            Some(ctx.report_with(
                &STRICT_TRANSPORT_SECURITY_REDIRECT_MISSING,
                format!(
                    "A request over http to {host}, which sent this client a Strict-Transport-\
                     Security policy over https (max-age={max_age}), is answered with {sent}: \
                     RFC 6797 \u{a7}7.2 has an HSTS host answer it with a permanent redirect to \
                     an https URI, the one way a client without the policy yet is sent to https \
                     to read it; redirect with 301 or 308 to the https URI"
                ),
            ))
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &StrictTransportSecurityRedirectPresent;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn exchange(
        target: &str,
        status: u16,
        headers: &[(&str, &str)],
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, headers);
        tx.request.uri = target.to_string();
        tx
    }

    /// `earlier` is newest first, each a second before the one listed
    /// ahead of it.
    fn found(
        mut earlier: Vec<crate::http_transaction::HttpTransaction>,
        tx: &crate::http_transaction::HttpTransaction,
    ) -> Vec<Violation> {
        for (i, past) in earlier.iter_mut().enumerate() {
            past.timestamp = tx.timestamp - jiff::SignedDuration::from_secs(i as i64 + 1);
        }
        crate::test_helpers::run_rule_all(
            &StrictTransportSecurityRedirectPresent,
            tx,
            &crate::transaction_history::TransactionHistory::from_transactions(earlier),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "strict_transport_security_redirect_present",
            ]),
        )
    }

    fn secure(policy: &str) -> crate::http_transaction::HttpTransaction {
        exchange(
            "https://example.com/",
            200,
            &[("strict-transport-security", policy)],
        )
    }

    /// The answer in the clear is read against the permanent redirect to
    /// https; the finding names what was sent instead.
    #[rstest]
    #[case::permanent_to_https(301, Some("https://example.com/"), None)]
    #[case::permanent_308(308, Some("HTTPS://example.com/"), None)]
    #[case::content(200, None, Some("answered with a 200, the content itself over the plain-http connection, which sends the client nowhere"))]
    #[case::refused(403, None, Some("answered with a 403, which sends the client nowhere"))]
    #[case::temporary(302, Some("https://example.com/"), Some("a 302 to 'https://example.com/', a redirect that is not permanent, so the http URI stays the one to use"))]
    #[case::temporary_307(307, Some("https://example.com/"), Some("a 307 to"))]
    #[case::temporary_to_http(
        302,
        Some("http://example.com/r"),
        Some("a redirect that is not permanent, to a URI that is not https")
    )]
    #[case::permanent_to_http(
        301,
        Some("http://www.example.com/"),
        Some("a 301 redirect to 'http://www.example.com/', which is not an https URI")
    )]
    #[case::relative(301, Some("/r"), Some("which is not an https URI"))]
    #[case::no_location(301, None, Some("a 301 with no Location"))]
    #[case::not_modified(304, None, Some("answered with a 304, which sends the client nowhere"))]
    fn the_answer_in_the_clear_is_a_permanent_redirect_to_https(
        #[case] status: u16,
        #[case] location: Option<&str>,
        #[case] says: Option<&str>,
    ) {
        let headers: Vec<(&str, &str)> = location.map(|l| ("location", l)).into_iter().collect();
        let got = found(
            vec![secure("max-age=31536000")],
            &exchange("http://example.com/", status, &headers),
        );
        match says {
            None => assert!(got.is_empty(), "{got:?}"),
            Some(text) => {
                assert_eq!(got.len(), 1, "{got:?}");
                assert_eq!(
                    got[0].violation,
                    "strict_transport_security_redirect_missing"
                );
                assert!(got[0].message.contains(text), "{}", got[0].message);
            }
        }
    }

    /// Only a host this client was sent a live policy by, over https, is
    /// asked, and only a request the capture shows in the clear.
    #[rstest]
    #[case::no_history(vec![], "http://example.com/", false)]
    #[case::another_host(vec![exchange("https://other.example/", 200, &[("strict-transport-security", "max-age=600")])], "http://example.com/", false)]
    #[case::policy_retired(vec![secure("max-age=0")], "http://example.com/", false)]
    #[case::retired_after_set(vec![secure("max-age=0"), secure("max-age=600")], "http://example.com/", false)]
    #[case::set_after_retired(vec![secure("max-age=600"), secure("max-age=0")], "http://example.com/", true)]
    #[case::quoted_max_age(vec![secure("max-age=\"600\"; includeSubDomains")], "http://example.com/", true)]
    #[case::signed_max_age(vec![secure("max-age=+600")], "http://example.com/", false)]
    #[case::overlong_max_age(vec![secure("max-age=99999999999999999999999")], "http://example.com/", true)]
    #[case::readings_disagree(vec![secure("foo=\"a\\\"; max-age=600")], "http://example.com/", false)]
    #[case::readings_agree(vec![secure("max-age=600; foo=\"a\\\"")], "http://example.com/", true)]
    #[case::unreadable_policy(vec![secure("max-age=abc")], "http://example.com/", false)]
    #[case::policy_sent_in_the_clear(vec![exchange("http://example.com/", 200, &[("strict-transport-security", "max-age=600")])], "http://example.com/", false)]
    #[case::host_any_case(vec![secure("max-age=600")], "http://EXAMPLE.com/", true)]
    #[case::secure_request(vec![secure("max-age=600")], "https://example.com/", false)]
    #[case::transport_unstated(vec![secure("max-age=600")], "/", false)]
    #[case::ipv4_host(vec![exchange("https://192.0.2.1/", 200, &[("strict-transport-security", "max-age=600")])], "http://192.0.2.1/", false)]
    #[case::ipv6_host(vec![exchange("https://[2001:db8::1]/", 200, &[("strict-transport-security", "max-age=600")])], "http://[2001:db8::1]/", false)]
    #[case::numeric_label_name(vec![exchange("https://1.2.3.example/", 200, &[("strict-transport-security", "max-age=600")])], "http://1.2.3.example/", true)]
    fn only_a_host_known_for_a_policy_is_asked(
        #[case] earlier: Vec<crate::http_transaction::HttpTransaction>,
        #[case] target: &str,
        #[case] reported: bool,
    ) {
        let got = found(earlier, &exchange(target, 200, &[]));
        assert_eq!(got.len(), usize::from(reported), "{got:?}");
    }
}
