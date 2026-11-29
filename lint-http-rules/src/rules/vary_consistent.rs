// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::vary::{RFC_9111_4_1, VARY_CONFLICTING};
use crate::violations::ViolationDef;

/// One entry: a default response whose `Vary` leaves out a field a sibling
/// names.
static DECLARED: &[&ViolationDef] = &[&VARY_CONFLICTING];

/// Compares each cacheable response's `Vary` with the earlier ones for the same
/// resource, and reports the default response — the one to a request that did
/// not carry a field — that does not name the field its siblings name.
pub struct VaryConsistent;

impl RuleMeta for VaryConsistent {
    fn id(&self) -> &'static str {
        "vary_consistent"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("A resource's default response names the fields its siblings vary on")
    }

    fn description(&self) -> &'static str {
        "Reports a resource whose responses disagree about what selects them: one names a request field in `Vary`, and another — sent to a request that did not carry the field — does not.\n\n**RFC 9111 §4.1 names this as a mistake.** *\"Some resources mistakenly omit the Vary header field from their default response (i.e., the one sent when the request does not express any preferences), with the effect of choosing it for subsequent requests to that resource even when more preferable responses are available.\"* The common shape is a server that adds `Vary: Accept-Encoding` only when it compresses: its answer to a request without `Accept-Encoding` goes out with no `Vary`, a cache stores it, and every later client gets the uncompressed body. The same shape with `Cookie` hands the anonymous page to a signed-in user.\n\n**Which responses are compared.** Two responses to `GET`s from the same client for the same target URI, both with the same status code and neither a `206` nor a `304`, both of which a cache could have stored (RFC 9111 §3), with no non-error response to an unsafe method between them from any client: that one replaced the representation, and the one in its place may negotiate differently or not at all. A `Vary: *` on either side is no list to compare. A field counts as absent from a request only where the request carried no line of it at all.\n\n**One finding for each response that omits the field.** When the omitting response arrives after one that named the field, the finding is on it. When it arrived first, the finding is on the first response that names the field, naming the earlier one — and not again on every response after that, so a resource that was wrong once is reported once.\n\n**Not this rule's.** A `206` or a `304` that leaves out the `Vary` its `200` carried is `status_206_required_fields`' and `status_304_required_fields`'; and a `304` without `Vary` is no default response at all, since a cache only updates its stored response with the fields a `304` carries (RFC 9111 §4.3.4). A coded response without `Accept-Encoding` in `Vary` is `vary_and_content_encoding_consistent`'s, whatever its siblings say."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9111_4_1]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("— the default response names the field too"),
                snippet: "GET /a HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nVary: Accept-Encoding\nCache-Control: max-age=600\n\nGET /a HTTP/1.1\nHost: example.com\nAccept-Encoding: gzip\n\nHTTP/1.1 200 OK\nContent-Encoding: gzip\nVary: Accept-Encoding\nCache-Control: max-age=600\n",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a PUT replaced the representation in between"),
                snippet: "GET /a HTTP/1.1\nHost: example.com\nAccept-Encoding: gzip\n\nHTTP/1.1 200 OK\nContent-Encoding: gzip\nVary: Accept-Encoding\nCache-Control: max-age=600\n\nPUT /a HTTP/1.1\nHost: example.com\nContent-Type: image/png\nContent-Length: 0\n\nHTTP/1.1 204 No Content\n\nGET /a HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: image/png\nCache-Control: max-age=600    # nothing to negotiate now\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— Vary only when the response was compressed"),
                snippet: "GET /a HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nCache-Control: max-age=600\n\nGET /a HTTP/1.1\nHost: example.com\nAccept-Encoding: gzip\n\nHTTP/1.1 200 OK\nContent-Encoding: gzip\nVary: Accept-Encoding\nCache-Control: max-age=600\n",
            },
        ]
    }
}

/// The fields a response nominates, if it is one this rule compares: a `GET`
/// answer a cache could have stored, whose `Vary` is a list rather than `*`.
///
/// `*` is no list: it says the selection turned on something no request field
/// names, so there is no field for a sibling to have left out.
///
/// A `304` and a `206` are not compared: a `304` is never the default response
/// a cache holds, since it only updates the stored one with the fields it
/// carries, so one without `Vary` leaves the stored `Vary` in place; and each
/// owes the `Vary` its `200` would have carried, which
/// `status_304_required_fields` and `status_206_required_fields` read.
// cite(RFC 9111 § 4.1): "A stored response with a Vary header field value containing a member "*" always fails to match."
// cite(RFC 9111 § 4.3.4): "For each stored response identified, the cache MUST update its header fields with the header fields provided in the 304 (Not Modified) response, as per Section 3.2."
// cite(RFC 9110 § 15.3.7): "A server that generates a 206 response MUST generate the following header fields, in addition to those required in the subsections below, if the field would have been sent in a 200 (OK) response to the same request: Date, Cache-Control, ETag, Expires, Content-Location, and Vary."
fn nominated(tx: &crate::http_transaction::HttpTransaction) -> Option<Vec<String>> {
    let resp = tx.response.as_ref()?;
    if tx.request.method != "GET"
        || matches!(resp.status, 206 | 304)
        || !crate::helpers::stored_response::response_is_storable(
            &tx.request.method,
            &tx.request.headers,
            resp.status,
            &resp.headers,
        )
    {
        return None;
    }
    match crate::helpers::vary::vary_nomination(&resp.headers) {
        crate::helpers::vary::VaryNomination::Wildcard => None,
        crate::helpers::vary::VaryNomination::Fields(fields) => Some(fields),
    }
}

/// Whether the request carried no line of `field` — the request § 4.1 calls
/// one that "does not express any preferences" in it.
// cite(RFC 9111 § 4.1): "Some resources mistakenly omit the Vary header field from their default response (i.e., the one sent when the request does not express any preferences)"
fn lacks(tx: &crate::http_transaction::HttpTransaction, field: &str) -> bool {
    !tx.request.headers.contains_key(field)
}

impl Rule for VaryConsistent {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let Some(here) = nominated(tx) else {
            return Vec::new();
        };
        let Some(status) = tx.response.as_ref().map(|r| r.status) else {
            return Vec::new();
        };
        // The siblings: earlier answers of the same status, each with the
        // fields it named. A `404` and a `200` for one URI are two states of the
        // resource, not two selections from one.
        //
        // And only this client's since the last non-error response to an
        // unsafe method, from any client: that response replaced the
        // representation, so a sibling before it negotiated one that no longer
        // exists, and the one in its place may select on nothing at all.
        let siblings: Vec<_> =
            crate::helpers::stored_response::own_responses_since_replacement(history, &tx.client)
                .map(|(e, _)| e)
                .filter(|e| e.response.as_ref().is_some_and(|r| r.status == status))
                .filter_map(|e| nominated(e).map(|fields| (e, fields)))
                .collect();

        let mut out = Vec::new();

        // This response is the default one: its request lacked a field an
        // earlier sibling named, and it names no such field itself.
        let mut omitted: Vec<&String> = Vec::new();
        for (_, fields) in &siblings {
            for field in fields {
                if !here.contains(field) && lacks(tx, field) && !omitted.contains(&field) {
                    omitted.push(field);
                }
            }
        }
        for field in omitted {
            out.push(ctx.report_with(
                &VARY_CONFLICTING,
                format!(
                    "Vary here does not name {name}, which an earlier {status} for the same URI \
                     named, and this request carried no {name} \u{2014} a cache holding this \
                     default response answers every later request with it whatever {name} they \
                     carry; name {name} in this response's Vary too (RFC 9111 \u{a7} 4.1)",
                    name = crate::helpers::shown::shown_in_finding(field),
                ),
            ));
        }

        // An earlier sibling was the default one. Reported here only where this
        // response is the first to name the field, so the earlier omission is
        // one finding and not one per response after it.
        for field in &here {
            let named_before = siblings.iter().any(|(_, fields)| fields.contains(field));
            let omitted_before = siblings
                .iter()
                .any(|(e, fields)| !fields.contains(field) && lacks(e, field));
            if !named_before && omitted_before {
                out.push(ctx.report_with(
                    &VARY_CONFLICTING,
                    format!(
                        "Vary here names {name}, and an earlier {status} for the same URI, \
                         answering a request without {name}, named no {name} \u{2014} a cache \
                         holding that default response answers every later request with it \
                         whatever {name} they carry; name {name} in its Vary too \
                         (RFC 9111 \u{a7} 4.1)",
                        name = crate::helpers::shown::shown_in_finding(field),
                    ),
                ));
            }
        }

        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &VaryConsistent;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    type Exchange<'a> = (&'a [(&'a str, &'a str)], u16, &'a [(&'a str, &'a str)]);

    /// A sequence of `GET`s for one resource, oldest first; the last is judged.
    fn judge(exchanges: &[Exchange<'_>]) -> Vec<Violation> {
        let base = jiff::Timestamp::now();
        let n = exchanges.len() as i64;
        let mut txs: Vec<_> = exchanges
            .iter()
            .enumerate()
            .map(|(i, (request, status, response))| {
                let mut t =
                    crate::test_helpers::make_test_transaction_with_response(*status, response);
                t.request.uri = "http://example/a".to_string();
                t.request.headers = crate::test_helpers::make_headers_from_pairs(request);
                t.timestamp = base - jiff::SignedDuration::from_secs(n - i as i64);
                t
            })
            .collect();
        let tx = txs.pop().expect("an exchange to judge");
        txs.reverse();
        crate::test_helpers::run_rule_all(
            &VaryConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(txs),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["vary_consistent"]),
        )
    }

    /// A negotiated `GET`, one exchange between, and a default `GET` with no
    /// `Vary`. A write answered 2xx replaced the representation, whoever sent
    /// it, so the sibling before it negotiated one that is gone; an error
    /// replaced nothing. Another client's `GET` is no sibling, so this
    /// client's own still is.
    #[rstest]
    #[case::this_clients_put("PUT", 204, false, false)]
    #[case::another_clients_put("PUT", 204, true, false)]
    #[case::another_clients_post("POST", 200, true, false)]
    #[case::a_put_answered_409("PUT", 409, false, true)]
    #[case::another_clients_put_answered_409("PUT", 409, true, true)]
    #[case::another_clients_get("GET", 200, true, true)]
    fn a_replacement_between_ends_the_siblings(
        #[case] method: &str,
        #[case] status: u16,
        #[case] theirs: bool,
        #[case] reported: bool,
    ) {
        let base = jiff::Timestamp::now();
        let at = |t: &mut crate::http_transaction::HttpTransaction, ago: i64| {
            t.request.uri = "http://example/a".to_string();
            t.timestamp = base - jiff::SignedDuration::from_secs(ago);
        };
        let mut negotiated = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[
                ("cache-control", "max-age=600"),
                ("vary", "accept-encoding"),
            ],
        );
        negotiated.request.headers = crate::test_helpers::make_headers_from_pairs(GZIP);
        at(&mut negotiated, 2);
        let mut between = crate::test_helpers::make_test_transaction_with_response(status, PLAIN);
        between.request.method = method.to_string();
        if theirs {
            between.client = crate::state::ClientIdentifier::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7)),
                "another-agent".to_string(),
            );
        }
        at(&mut between, 1);
        let mut default = crate::test_helpers::make_test_transaction_with_response(200, PLAIN);
        at(&mut default, 0);
        let ids: Vec<String> = crate::test_helpers::run_rule_all(
            &VaryConsistent,
            &default,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![
                between, negotiated,
            ]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["vary_consistent"]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(
            ids,
            Vec::from_iter(reported.then(|| "vary_conflicting".to_string())),
            "{method} answered {status} between, another client's: {theirs}"
        );
    }

    const NONE: &[(&str, &str)] = &[];
    const GZIP: &[(&str, &str)] = &[("accept-encoding", "gzip")];
    const PLAIN: &[(&str, &str)] = &[("cache-control", "max-age=600")];
    const NAMED_PLAIN: &[(&str, &str)] = &[
        ("cache-control", "max-age=600"),
        ("vary", "accept-encoding"),
    ];
    const WILDCARD: &[(&str, &str)] = &[("cache-control", "max-age=600"), ("vary", "*")];
    const NO_STORE: &[(&str, &str)] = &[("cache-control", "no-store")];
    const BR: &[(&str, &str)] = &[("accept-encoding", "br")];
    const VARIED: &[(&str, &str)] = &[
        ("cache-control", "max-age=600"),
        ("vary", "Accept-Encoding"),
        ("content-encoding", "gzip"),
    ];

    /// The default response second: it is the finding.
    #[test]
    fn a_default_response_after_a_varied_one_is_reported() {
        let found = judge(&[(GZIP, 200, VARIED), (NONE, 200, PLAIN)]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].violation, "vary_conflicting");
        assert_eq!(found[0].severity, crate::lint::Severity::Warn);
        assert!(
            found[0]
                .message
                .contains("Vary here does not name accept-encoding"),
            "{}",
            found[0].message
        );
    }

    /// The default response first: the first response to name the field says so,
    /// and the ones after it do not say it again.
    #[test]
    fn a_default_response_before_a_varied_one_is_reported_once() {
        let first = judge(&[(NONE, 200, PLAIN), (NONE, 200, PLAIN), (GZIP, 200, VARIED)]);
        assert_eq!(first.len(), 1, "{first:?}");
        assert!(
            first[0].message.contains("an earlier 200"),
            "{}",
            first[0].message
        );

        let later = judge(&[(NONE, 200, PLAIN), (GZIP, 200, VARIED), (GZIP, 200, VARIED)]);
        assert!(later.is_empty(), "{later:?}");
    }

    /// Silence wherever the two responses agree, or are not two selections
    /// from one resource.
    #[rstest]
    #[case::both_name_it(&[(NONE, 200, NAMED_PLAIN), (GZIP, 200, VARIED)])]
    #[case::neither_names_it(&[(NONE, 200, PLAIN), (GZIP, 200, PLAIN)])]
    #[case::the_request_carried_it(&[(GZIP, 200, VARIED), (BR, 200, PLAIN)])]
    #[case::other_status(&[(GZIP, 200, VARIED), (NONE, 404, PLAIN)])]
    #[case::not_storable(&[(GZIP, 200, VARIED), (NONE, 200, NO_STORE)])]
    #[case::not_modified_first(&[(NONE, 304, PLAIN), (NONE, 304, VARIED)])]
    #[case::not_modified_after(&[(NONE, 304, VARIED), (NONE, 304, PLAIN)])]
    #[case::partial(&[(NONE, 206, PLAIN), (NONE, 206, VARIED)])]
    #[case::wildcard_default(&[(GZIP, 200, VARIED), (NONE, 200, WILDCARD)])]
    #[case::wildcard_sibling(&[(GZIP, 200, WILDCARD), (NONE, 200, PLAIN)])]
    #[case::alone(&[(NONE, 200, PLAIN)])]
    fn agreement_is_silence(#[case] exchanges: &[Exchange<'_>]) {
        let found = judge(exchanges);
        assert!(found.is_empty(), "{found:?}");
    }

    /// A field named on a second `Vary` line is named; one named in another
    /// case is the same field.
    #[test]
    fn the_whole_vary_field_is_read() {
        let two_lines: &[(&str, &str)] = &[
            ("cache-control", "max-age=600"),
            ("vary", "Origin"),
            ("vary", "ACCEPT-ENCODING"),
        ];
        let one_line: &[(&str, &str)] = &[
            ("cache-control", "max-age=600"),
            ("vary", "origin, accept-encoding"),
        ];
        let found = judge(&[(GZIP, 200, two_lines), (NONE, 200, one_line)]);
        assert!(found.is_empty(), "{found:?}");
    }

    /// Two fields omitted are two findings, each naming its field.
    #[test]
    fn each_omitted_field_is_its_own_finding() {
        let asked: &[(&str, &str)] = &[("accept-encoding", "gzip"), ("cookie", "s=1")];
        let varied: &[(&str, &str)] = &[
            ("cache-control", "max-age=600"),
            ("vary", "Accept-Encoding, Cookie"),
        ];
        let found = judge(&[(asked, 200, varied), (NONE, 200, PLAIN)]);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.iter().any(|v| v.message.contains("name cookie")));
        assert!(found
            .iter()
            .any(|v| v.message.contains("name accept-encoding")));
    }
}
