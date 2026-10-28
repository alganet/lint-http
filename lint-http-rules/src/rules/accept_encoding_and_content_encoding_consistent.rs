// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::content_coding::{CONTENT_CODING_CONFLICTING, RFC_9110_12_5_3};
use crate::violations::qvalue::RFC_9110_12_4_2;
use crate::violations::ViolationDef;

/// One entry: a coding the request did not accept.
static DECLARED: &[&ViolationDef] = &[&CONTENT_CODING_CONFLICTING];

/// A response's content codings, read against the `Accept-Encoding` its
/// request sent.
pub struct AcceptEncodingAndContentEncodingConsistent;

impl RuleMeta for AcceptEncodingAndContentEncodingConsistent {
    fn id(&self) -> &'static str {
        "accept_encoding_and_content_encoding_consistent"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Content-Encoding Is One the Request Accepted")
    }

    fn description(&self) -> &'static str {
        "Reads each content coding a response applied against the `Accept-Encoding` its request sent, by RFC 9110 §12.5.3's test: a listed coding is acceptable unless its weight is 0, which §12.4.2 makes \"not acceptable\"; a coding not listed is acceptable only under a `*` whose weight is not 0; and an empty field wants no coding at all. A coding the request did not accept is reported at `warn` where the request accepted the uncoded representation, since §12.5.3 has the origin send that when no acceptable coding is available.\n\n`x-gzip` and `x-compress` are read as `gzip` and `compress`, as §8.4.1 has a recipient read them. **Not read:** a request with no `Accept-Encoding`, which accepts any coding; and one that refused the uncoded representation too (`identity;q=0`, or `*;q=0` with no entry for `identity`), the case the sentence leaves open. A `Content-Encoding` member that names no coding (`*`, or a name no `token` admits) is `content_encoding_registered`'s finding and is read past. A weight that is no `qvalue` is ignored, leaving its member at the default weight of 1, as `accept_and_content_type_negotiation` reads one. A `204`, `205` or `304`, which carries no content to code, is not read either; a `HEAD` is, since its fields say what its `GET`'s would be."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9110_12_5_3, RFC_9110_12_4_2]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The server**, which chose the coding.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "GET / HTTP/1.1\nHost: example.com\nAccept-Encoding: gzip;q=0, identity\n\nHTTP/1.1 200 OK\nContent-Type: text/html",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(gzip was refused with a weight of 0)"),
                snippet: "GET / HTTP/1.1\nHost: example.com\nAccept-Encoding: gzip;q=0, identity\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nContent-Encoding: gzip",
            },
        ]
    }
}

/// What a request's `Accept-Encoding` accepts: its members as (denoted
/// coding, weight).
///
/// A weight that is no `qvalue` is ignored and leaves its member at the
/// default, as `accept_and_content_type_negotiation` reads one: it neither
/// refuses the coding nor accepts it more strongly than the sender wrote.
// cite(RFC 9110 § 12.5.3): "Accept-Encoding = #( codings [ weight ] ) codings = content-coding / "identity" / "*""
// cite(RFC 9110 § 12.4.2): "If no "q" parameter is present, the default weight is 1."
fn preferences(value: &str) -> Vec<(String, f64)> {
    crate::helpers::list::list_members(value)
        .map(|member| {
            let mut parts = member.split(';');
            let name = crate::helpers::headers::trim_ows(parts.next().unwrap_or_default());
            let weight = parts
                .filter_map(|param| crate::helpers::headers::trim_ows(param).split_once('='))
                .filter(|(key, _)| crate::helpers::headers::trim_ows(key).eq_ignore_ascii_case("q"))
                .map(|(_, q)| crate::helpers::headers::trim_ows(q))
                .filter(|q| crate::helpers::qvalue::valid_qvalue(q))
                .find_map(|q| q.parse::<f64>().ok())
                .unwrap_or(1.0);
            (crate::helpers::content_coding::coding_denoted(name), weight)
        })
        .collect()
}

/// The weight `prefs` gives `coding`: its own entry, else `*`'s, else none.
// cite(RFC 9110 § 12.5.3): "The asterisk "*" symbol in an Accept-Encoding field matches any available content coding not explicitly listed in the field."
fn weight_of(prefs: &[(String, f64)], coding: &str) -> Option<f64> {
    prefs
        .iter()
        .find(|(name, _)| name == coding)
        .or_else(|| prefs.iter().find(|(name, _)| name == "*"))
        .map(|(_, w)| *w)
}

impl Rule for AcceptEncodingAndContentEncodingConsistent {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            let resp = tx.response.as_ref()?;
            // A response with no content codes nothing the client receives;
            // the coding beside it is `status_metadata_redundant`'s finding.
            // cite(RFC 9110 § 6.4.1): "All 1xx (Informational), 204 (No Content), and 304 (Not Modified) responses do not include content."
            // cite(RFC 9110 § 15.3.6): "Since the 205 status code implies that no additional content will be provided, a server MUST NOT generate content in a 205 response."
            if matches!(resp.status, 204 | 205 | 304) {
                return None;
            }
            let applied = crate::helpers::content_coding::applied_codings(&resp.headers);
            if applied.is_empty() {
                return None;
            }
            // cite(RFC 9110 § 12.5.3): "If no Accept-Encoding header field is in the request, any content coding is considered acceptable by the user agent."
            let written = crate::helpers::headers::combined_field_value_as_written(
                &tx.request.headers,
                "accept-encoding",
            )?;
            let prefs = preferences(&written);
            // cite(RFC 9110 § 12.5.3): "If the representation has no content coding, then it is acceptable by default unless specifically excluded by the Accept-Encoding header field stating either "identity;q=0" or "*;q=0" without a more specific entry for "identity"."
            if weight_of(&prefs, "identity").is_some_and(|w| w == 0.0) {
                return None;
            }
            // cite(RFC 9110 § 12.5.3): "If the representation's content coding is one of the content codings listed in the Accept-Encoding field value, then it is acceptable unless it is accompanied by a qvalue of 0."
            // cite(RFC 9110 § 12.5.3): "An Accept-Encoding header field with a field value that is empty implies that the user agent does not want any content coding in response."
            // A member that names no coding -- `*`, a name no `token` admits --
            // is `content_encoding_registered`'s finding, and no coding for the
            // request to have refused.
            let refused: Vec<&String> = applied
                .iter()
                .filter(|coding| {
                    let name = crate::helpers::headers::trim_ows(coding);
                    !name.is_empty()
                        && name != "*"
                        && crate::helpers::token::find_invalid_token_char(name).is_none()
                })
                .filter(|coding| {
                    let denoted = crate::helpers::content_coding::coding_denoted(coding);
                    !weight_of(&prefs, &denoted).is_some_and(|w| w > 0.0)
                })
                .collect();
            let first = refused.first()?;
            let denoted = crate::helpers::content_coding::coding_denoted(first);
            let named = crate::helpers::shown::shown_in_finding(first);
            let how = match prefs.iter().find(|(name, _)| *name == denoted) {
                Some(_) => format!("gives {named} a weight of 0 (\"not acceptable\")"),
                None if prefs.iter().any(|(name, _)| name == "*") => {
                    format!("lists no {named} and gives `*` a weight of 0")
                }
                None if prefs.is_empty() => "is empty, which wants no content coding".to_string(),
                None => format!("lists no {named} and names no `*`"),
            };
            // A HEAD's fields say what its GET's would be, so the client is
            // not handed the octets here, and would be by the GET.
            // cite(RFC 9110 § 9.3.2): "The server SHOULD send the same header fields in response to a HEAD request as it would have sent if the request method had been GET."
            let handed = if tx.request.method == "HEAD" {
                "would be handed, by the GET this HEAD stands for,"
            } else {
                "is handed"
            };
            Some(ctx.report_with(
                &CONTENT_CODING_CONFLICTING,
                format!(
                    "Content-Encoding {} answers Accept-Encoding: '{}', which {how} and \
                     accepts the uncoded representation: RFC 9110 \u{a7}12.5.3 has the origin send \
                     no content coding then, and a client that refused the coding {handed} octets \
                     it said it cannot use; send the representation uncoded",
                    applied.join(", "),
                    crate::helpers::shown::shown_in_finding(&written),
                ),
            ))
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &AcceptEncodingAndContentEncodingConsistent;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn found(accept: Option<&str>, coding: Option<&str>, status: u16) -> Vec<Violation> {
        let headers: Vec<(&str, &str)> = coding
            .map(|c| ("content-encoding", c))
            .into_iter()
            .collect();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &headers);
        let pairs: Vec<(&str, &str)> = accept.map(|a| ("accept-encoding", a)).into_iter().collect();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&pairs);
        crate::test_helpers::run_rule_all(
            &AcceptEncodingAndContentEncodingConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "accept_encoding_and_content_encoding_consistent",
            ]),
        )
    }

    /// A HEAD's fields speak for its GET's, so the octets are the GET's.
    #[test]
    fn a_head_says_the_get_would_hand_them() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-encoding", "gzip")],
        );
        tx.request.method = "HEAD".to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "accept-encoding",
            "gzip;q=0, identity",
        )]);
        let got = crate::test_helpers::run_rule_all(
            &AcceptEncodingAndContentEncodingConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "accept_encoding_and_content_encoding_consistent",
            ]),
        );
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(
            got[0]
                .message
                .contains("would be handed, by the GET this HEAD stands for,"),
            "{}",
            got[0].message
        );
    }

    /// § 12.5.3's test, member by member.
    #[rstest]
    #[case::refused_by_weight(
        Some("gzip;q=0, identity"),
        Some("gzip"),
        200,
        Some("gives gzip a weight of 0")
    )]
    #[case::refused_q_spelled(
        Some("gzip; Q=0.000, identity"),
        Some("gzip"),
        200,
        Some("gives gzip a weight of 0")
    )]
    #[case::not_listed(Some("br"), Some("gzip"), 200, Some("lists no gzip and names no `*`"))]
    #[case::star_zero(
        Some("br, *;q=0, identity"),
        Some("gzip"),
        200,
        Some("lists no gzip and gives `*` a weight of 0")
    )]
    #[case::empty_field(
        Some(""),
        Some("gzip"),
        200,
        Some("is empty, which wants no content coding")
    )]
    #[case::alias(
        Some("gzip;q=0"),
        Some("x-gzip"),
        200,
        Some("gives x-gzip a weight of 0")
    )]
    #[case::second_coding_refused(
        Some("gzip, br;q=0"),
        Some("gzip, br"),
        200,
        Some("gives br a weight of 0")
    )]
    #[case::listed(Some("gzip, br"), Some("br"), 200, None)]
    #[case::star(Some("*"), Some("zstd"), 200, None)]
    #[case::alias_listed(Some("gzip"), Some("x-gzip"), 200, None)]
    #[case::no_field(None, Some("gzip"), 200, None)]
    #[case::identity_refused_too(Some("gzip;q=0, identity;q=0"), Some("gzip"), 200, None)]
    #[case::star_refuses_identity(Some("br, *;q=0"), Some("gzip"), 200, None)]
    #[case::unreadable_weight_is_ignored(Some("gzip;q=2, identity"), Some("gzip"), 200, None)]
    #[case::unreadable_weight_on_another(
        Some("br;q=x, gzip;q=0"),
        Some("gzip"),
        200,
        Some("gives gzip a weight of 0")
    )]
    #[case::uncoded(Some("gzip;q=0, identity"), None, 200, None)]
    #[case::wildcard_coding(Some("gzip"), Some("*"), 200, None)]
    #[case::no_token(Some("gzip"), Some("g@z"), 200, None)]
    #[case::past_a_wildcard(Some("gzip"), Some("*, br"), 200, Some("lists no br and names no `*`"))]
    #[case::not_modified(Some("gzip;q=0, identity"), Some("gzip"), 304, None)]
    #[case::no_content(Some("gzip;q=0, identity"), Some("gzip"), 204, None)]
    #[case::reset_content(Some("gzip;q=0, identity"), Some("gzip"), 205, None)]
    fn a_coding_the_request_did_not_accept_is_reported(
        #[case] accept: Option<&str>,
        #[case] coding: Option<&str>,
        #[case] status: u16,
        #[case] says: Option<&str>,
    ) {
        let got = found(accept, coding, status);
        match says {
            None => assert!(got.is_empty(), "{got:?}"),
            Some(text) => {
                assert_eq!(got.len(), 1, "{got:?}");
                assert!(got[0].message.contains(text), "{}", got[0].message);
            }
        }
    }
}
