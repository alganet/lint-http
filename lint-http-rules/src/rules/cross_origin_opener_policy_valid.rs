// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cross_origin::{
    CROSS_ORIGIN_OPENER_POLICY_INVALID, CROSS_ORIGIN_OPENER_POLICY_REPORT_TO_MALFORMED,
    HTML_7_1_3_1,
};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::ViolationDef;

/// The one entry a field with no list form always has available: its own
/// repetition. The value on each line here is measured by the checks below;
/// what § 5.3 forbids is there being two lines at all.
static DECLARED: &[&ViolationDef] = &[
    &FIELD_LINE_DUPLICATED,
    &CROSS_ORIGIN_OPENER_POLICY_INVALID,
    &CROSS_ORIGIN_OPENER_POLICY_REPORT_TO_MALFORMED,
    &crate::violations::structured_fields::STRUCTURED_FIELD_PARAMETER_DUPLICATED,
];

pub struct CrossOriginOpenerPolicyValid;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const MDN_CROSS_ORIGIN_OPENER_POLICY: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "MDN Cross-Origin-Opener-Policy",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy",
    note: "Cross-Origin-Opener-Policy",
};
const HTML: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "HTML",
    section: None,
    url: "https://html.spec.whatwg.org/multipage/browsers.html#cross-origin-opener-policies",
    note: "“Cross-origin opener policies” — the possible opener policy values and their meanings",
};

impl RuleMeta for CrossOriginOpenerPolicyValid {
    fn id(&self) -> &'static str {
        "cross_origin_opener_policy_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Cross-Origin-Opener-Policy Value")
    }

    fn description(&self) -> &'static str {
        "This rule checks the `Cross-Origin-Opener-Policy` response header value and ensures it is one of the allowed tokens: **`same-origin`**, **`same-origin-allow-popups`**, **`noopener-allow-popups`**, or **`unsafe-none`**. `Cross-Origin-Opener-Policy-Report-Only` is read the same way under the same entries, each finding naming its field; its branch of the processing model acts on `same-origin` and `same-origin-allow-popups` only, so `noopener-allow-popups` there watches for nothing. The value is a structured-field token, compared as written — a browser reading `Same-Origin` ignores the header — and it may carry parameters, of which HTML names `report-to` for a reporting endpoint. A parameter given twice on the Item (`report-to=\"nowhere\"; report-to=\"default\"`) is reported too, since RFC 9651 §4.2.3.2 keeps the last and the first is dead text. A browser takes that endpoint only from a String, so `report-to=coop` loses the reports: on the enforcing header the policy still holds and its violations go unreported, and on the report-only header, whose reports are all it does, the header does nothing at all. On a subresource's answer, and over a plain `http` target on a host other than this machine, where no opener policy is obtained, the endpoint costs nothing and the finding says no browser reads the header there. The header must be a single value and must not contain comma-separated lists or multiple header fields. Note: `same-origin-plus-COEP` is an opener policy value, but the HTML Standard states it cannot be set directly through this header — it results from combining `same-origin` with a compatible `Cross-Origin-Embedder-Policy` — so a response carrying it is flagged. This header is response-only; the rule applies to server responses. The policy is a Document's, so on a response to a subresource request — one whose `Sec-Fetch-Dest` names a script, an image, a manifest or a `fetch()` call (`empty`) — no browser reads the header at all; a value it could not read is still reported there, and the message says the header has no reader instead of naming what the document gets. The same holds for a frame's or a worker's answer (`Sec-Fetch-Dest: iframe`, `frame`, `embed`, `object`, `worker`): HTML §7.4.5 obtains the policy only when the navigable is a top-level traversable, so the document a frame loads keeps `unsafe-none` whatever the header says, and the message says no browser reads it there."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            MDN_CROSS_ORIGIN_OPENER_POLICY,
            HTML_7_1_3_1,
            HTML,
            RFC_9110_5_3,
            crate::violations::structured_fields::RFC_9651_4_2_3_2,
        ]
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
                label: Some("(response)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Opener-Policy: same-origin",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(with a reporting endpoint, and surrounding whitespace tolerated)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Opener-Policy:  same-origin-allow-popups; report-to=\"coop\"  ",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the report-only header, watching a policy before it is enforced)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Opener-Policy-Report-Only: same-origin; report-to=\"coop\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the endpoint is a Token, and a browser takes it only from a String: the report-only header then does nothing at all)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Opener-Policy-Report-Only: same-origin; report-to=coop",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a token is compared as written, and a browser ignores this one)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Opener-Policy: SAME-ORIGIN-ALLOW-POPUPS",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(unsupported value)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Opener-Policy: other",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(on a fetch() call's answer, which becomes no Document, so no browser reads it there)"),
                snippet: "GET /api/user HTTP/1.1\nHost: example.com\nSec-Fetch-Dest: empty\n\nHTTP/1.1 200 OK\nContent-Type: application/json\nCross-Origin-Opener-Policy: restrict-properties",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(comma-separated list)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Opener-Policy: same-origin, unsafe-none",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(multiple header fields)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Opener-Policy: same-origin\nCross-Origin-Opener-Policy: unsafe-none",
            },
        ]
    }
}

impl Rule for CrossOriginOpenerPolicyValid {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // COOP is a response-only header per spec; ignore requests
        let Some(resp) = &tx.response else {
            return Vec::new();
        };
        // What a browser does with the value is said only of a response it
        // reads the header on. The policy is a Document's, so a response to a
        // subresource request, which becomes no Document, has no reader for it
        // at all, and the finding says so instead.
        // cite(HTML § 7.1.3.1): "A Document's cross-origin opener policy is derived from the `Cross-Origin-Opener-Policy` and `Cross-Origin-Opener-Policy-Report-Only` HTTP response headers."
        // And a browser obtains the policy only for a top-level navigation,
        // so the answer to a frame's or a worker's request, which does become
        // a Document or a worker, has no reader for it either.
        // cite(HTML Browsing the Web § 7.4.5): "If navigable is a top-level traversable:"
        // cite(HTML Browsing the Web § 7.4.5): "Set responseCOOP to the result of obtaining an opener policy given response and request's reserved client."
        let subresource = crate::helpers::fetch_destination::subresource(&tx.request.headers);
        let unread =
            crate::helpers::fetch_destination::beneath_top_level(&tx.request.headers).map(|dest| {
                match subresource {
                    Some(_) => format!(
                    "it answers a subresource request (Sec-Fetch-Dest: {dest}), which becomes no \
                     Document, so no browser reads the header here"
                ),
                    None => crate::helpers::fetch_destination::no_top_level_reader(&dest),
                }
            });
        let insecure = crate::helpers::request_target::target_is_known_insecure(
            &tx.request.uri,
            &tx.request.headers,
        );
        let mut out: Vec<Violation> = [ENFORCED, REPORT_ONLY]
            .iter()
            .filter_map(|field| field.finding(&resp.headers, unread.as_deref(), insecure, ctx))
            .collect();
        out.extend(
            [ENFORCED, REPORT_ONLY]
                .iter()
                .flat_map(|field| field.repeated_parameters(&resp.headers, unread.as_deref(), ctx)),
        );
        out
    }
}

/// One of the two fields the opener policy is obtained from. Each is read the
/// same way and under the same entries, and each finding names its field; what
/// differs is which tokens the processing model acts on and what is lost when
/// it acts on none.
struct Field {
    name: &'static str,
    shown: &'static str,
    /// The tokens this field's branch of the processing model acts on.
    accepted: &'static [&'static str],
    /// What the document is left with when this field is ignored.
    ignored: &'static str,
    /// What a `report-to` that is not a String costs on this field.
    unreported: &'static str,
}

// cite(HTML § 7.1.3.1): "Let parsedItem be the result of getting a structured field value given `Cross-Origin-Opener-Policy` and "item" from response's header list."
const ENFORCED: Field = Field {
    name: "cross-origin-opener-policy",
    shown: "Cross-Origin-Opener-Policy",
    accepted: &[
        "same-origin",
        "same-origin-allow-popups",
        "noopener-allow-popups",
        "unsafe-none",
    ],
    ignored: "the document gets 'unsafe-none'",
    unreported: "the policy is enforced and none of its violations is reported",
};

/// The report-only branch sets a value for `same-origin` and
/// `same-origin-allow-popups` and for nothing else, so
/// `noopener-allow-popups` there leaves the report-only value at its default,
/// `unsafe-none`, which is still a value the field may carry.
// cite(HTML § 7.1.3.1): "Set parsedItem to the result of getting a structured field value given `Cross-Origin-Opener-Policy-Report-Only` and "item" from response's header list."
// cite(HTML § 7.1.3.1): "If parsedItem[0] is "same-origin-allow-popups", then set policy's report-only value to "same-origin-allow-popups"."
const REPORT_ONLY: Field = Field {
    name: "cross-origin-opener-policy-report-only",
    shown: "Cross-Origin-Opener-Policy-Report-Only",
    accepted: &["same-origin", "same-origin-allow-popups", "unsafe-none"],
    ignored: "the document's report-only policy stays 'unsafe-none', which watches for nothing",
    unreported:
        "the header enforces nothing by design and now reports nothing, so it does nothing at all",
};

impl Field {
    /// A parameter key given twice on the one Item: RFC 9651 § 4.2.3.2 keeps
    /// the last, so `report-to="nowhere"; report-to="default"` sends reports to
    /// `default` and the first endpoint is dead text. Read beside the value's
    /// own finding, on a single line that parses.
    // cite(RFC 9651 § 4.2.3.2): "If parameters already contains a key param_key (comparing character for character), overwrite its value with param_value."
    fn repeated_parameters(
        &self,
        headers: &hyper::HeaderMap,
        unread: Option<&str>,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        crate::helpers::structured_fields::item_line_repeated_parameter_keys(headers, self.name)
            .into_iter()
            .map(|key| {
                ctx.report_with(
                    &crate::violations::structured_fields::STRUCTURED_FIELD_PARAMETER_DUPLICATED,
                    format!(
                        "{} gives the parameter '{key}' more than once; {}",
                        self.shown,
                        unread.map_or_else(
                            || "a browser keeps the last and ignores the others, so the earlier ones have no effect".to_string(),
                            |clause| format!("a parser keeps the last, and {clause}"),
                        ),
                    ),
                )
            })
            .collect()
    }

    fn finding(
        &self,
        headers: &hyper::HeaderMap,
        unread: Option<&str>,
        insecure: bool,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        let shown = self.shown;
        let count = headers.get_all(self.name).iter().count();
        if count == 0 {
            return None;
        }

        if count > 1 {
            // The sentence every Item-valued field gives two lines: what they
            // join to, and that the join fails as an Item.
            return Some(ctx.report_with(
                &FIELD_LINE_DUPLICATED,
                crate::helpers::structured_fields::repeated_item_field_sentence(
                    headers, shown, count,
                ),
            ));
        }

        // Read as the octets the sender wrote. The value is a structured-field
        // item whose accepted tokens are all inside visible US-ASCII, so a
        // value the string reader refuses is a value none of them spell —
        // which is what the finding below says, with the value in hand.
        let hv = headers
            .get_all(self.name)
            .iter()
            .next()
            .expect("a field line, since the count above is one");
        let line = crate::helpers::headers::field_line_as_written(hv);
        let val = crate::helpers::headers::trim_ows(&line);

        let consequence = |otherwise: &str| match unread {
            Some(clause) => format!("; {clause}"),
            None => otherwise.to_string(),
        };

        // Must not be a comma-separated list. The split respects quotes
        // because a parameter's String may hold a comma: `report-to="a,b"`
        // is one Item.
        if crate::helpers::structured_fields::split_commas_outside_quotes(val).len() != 1 {
            // Not a list defect: the field has no list form, so a comma
            // produces a value the item parse does not yield — which is the
            // same place a typo leaves the browsing context group.
            return Some(ctx.report_with(
                &CROSS_ORIGIN_OPENER_POLICY_INVALID,
                format!(
                    "{shown} '{}' is a comma-separated list, where the field is one structured-field \
                     item, so it does not parse as one{}",
                    crate::helpers::shown::shown_in_finding(val),
                    consequence(&format!(", and a browser ignores it and {}", self.ignored))
                ),
            ));
        }

        // The value is an Item: a token, and parameters after it. HTML
        // names one of them — `report-to`, the endpoint violations are sent
        // to — and the algorithm reads it, so a parameterized value is the
        // header as deployed rather than a longer spelling of a wrong one.
        // An Item that does not parse is ignored outright, and the context
        // gets `unsafe-none`, the policy the sender was writing the header
        // to leave.
        // cite(HTML § 7.1.3.1): "The token may also have attached parameters; of these, the "report-to" parameter can have a string value that is the name of an appropriate endpoint."
        // cite(HTML § 7.1.3.1): "Likewise, user agents will ignore this header if the value cannot be parsed as a token."
        if let Some(defect) = crate::helpers::structured_fields::parse_item(val) {
            return Some(ctx.report_with(
                &CROSS_ORIGIN_OPENER_POLICY_INVALID,
                format!(
                    "{shown} '{}' does not parse as a structured-field item ({}){}",
                    crate::helpers::shown::shown_in_finding(val),
                    defect.message,
                    consequence(&format!(", so a browser ignores it and {}", self.ignored))
                ),
            ));
        }
        let token = crate::helpers::headers::trim_ows(
            crate::helpers::structured_fields::split_semicolons_outside_quotes(val)[0],
        );

        // Compared byte for byte: the processing model asks whether the
        // token *is* "same-origin", and a Structured Field token keeps the
        // case it was written in, so `Same-Origin` parses and matches none
        // of the branches — the same place a typo leaves the context.
        // `same-origin-plus-COEP` is deliberately absent: the algorithm
        // produces it only from the `same-origin` token combined with a
        // compatible COEP, never from a token of its own, so a response
        // literally carrying it *is* wrong.
        // cite(HTML § 7.1.3.1): "Per the processing model described below, user agents will ignore this header if it contains an invalid value."
        if !self.accepted.contains(&token) {
            // A String holding an accepted word is one pair of quotes from
            // the policy the sender meant.
            let unquote = crate::helpers::structured_fields::string_item_content(token)
                .filter(|inner| self.accepted.contains(inner))
                .map(|inner| format!(": write '{inner}' unquoted, as a Token"))
                .unwrap_or_default();
            return Some(ctx.report_with(
                &CROSS_ORIGIN_OPENER_POLICY_INVALID,
                format!(
                    "{shown} {} is none of the {} a browser acts on ({}, compared as written){}{unquote}",
                    crate::helpers::structured_fields::policy_item_named(token),
                    ["", "one", "two", "three", "four"][self.accepted.len()],
                    self.accepted
                        .iter()
                        .map(|t| format!("'{t}'"))
                        .collect::<Vec<_>>()
                        .join(", "),
                    consequence(&format!(", so the header is ignored and {}", self.ignored))
                ),
            ));
        }

        // The endpoint is read only from a String, on either field. What
        // that costs is said only of a response a browser obtains the policy
        // from: on a subresource's answer, or over a target that is not
        // potentially trustworthy, no browser reads the header at all, and the
        // finding says that instead, as the value's other findings do.
        // cite(HTML § 7.1.3.1): "If parsedItem[1]["report-to"] exists and it is a string, then set policy's reporting endpoint to parsedItem[1]["report-to"]."
        // cite(HTML § 7.1.3.1): "If parsedItem[1]["report-to"] exists and it is a string, then set policy's report-only reporting endpoint to parsedItem[1]["report-to"]."
        // cite(HTML § 7.1.3.1): "If reservedEnvironment is a non-secure context, then return policy."
        let endpoint = crate::helpers::structured_fields::item_parameter(val, "report-to")?;
        let written = crate::helpers::structured_fields::bare_item_type(endpoint)?;
        if written == "String" {
            return None;
        }
        let cost = if insecure && unread.is_none() {
            "; the target is not potentially trustworthy, so no browser obtains the policy here at all"
                .to_string()
        } else {
            consequence(&format!(
                ", so {}{}",
                self.unreported,
                crate::helpers::structured_fields::string_repair("report-to", written, endpoint)
            ))
        };
        Some(ctx.report_with(
            &CROSS_ORIGIN_OPENER_POLICY_REPORT_TO_MALFORMED,
            format!(
                "{shown}'s report-to is the {written} {}, and a browser takes the reporting endpoint only from a String{cost}",
                crate::helpers::shown::shown_in_finding(endpoint),
            ),
        ))
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CrossOriginOpenerPolicyValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    use crate::test_helpers::make_test_transaction;

    /// What a browser does with the value is said of a response it reads the
    /// header on. A response to a subresource request becomes no Document,
    /// so the finding says the header has no reader there; a navigation, and a
    /// request that does not say what it is, keep the sentence about the
    /// document. The finding itself is the same on every one.
    /// RFC 9651 § 4.2.3.2 keeps the last of a repeated parameter key, so the
    /// first `report-to` is dead text; each field is read for it.
    #[rstest]
    #[case::enforced(
        "cross-origin-opener-policy",
        r#"same-origin; report-to="nowhere"; report-to="default""#,
        1
    )]
    #[case::report_only(
        "cross-origin-opener-policy-report-only",
        r#"same-origin; report-to="a"; report-to="b""#,
        1
    )]
    #[case::once("cross-origin-opener-policy", r#"same-origin; report-to="default""#, 0)]
    fn a_parameter_given_twice_is_reported(
        #[case] name: &str,
        #[case] value: &str,
        #[case] expected: usize,
    ) {
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &[(name, value)]);
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &CrossOriginOpenerPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cross_origin_opener_policy_valid",
            ]),
        )
        .into_iter()
        .filter(|v| v.violation == "structured_field_parameter_duplicated")
        .collect();
        assert_eq!(found.len(), expected, "{value}: {found:?}");
    }

    #[rstest]
    #[case::fetch_call(
        Some("empty"),
        "restrict-properties",
        "(Sec-Fetch-Dest: empty), which becomes no Document"
    )]
    #[case::manifest(
        Some("manifest"),
        "restrict-properties",
        "(Sec-Fetch-Dest: manifest), which becomes no Document"
    )]
    #[case::script_with_a_parameter(
        Some("script;x=1"),
        "restrict-properties",
        "(Sec-Fetch-Dest: script), which becomes no Document"
    )]
    #[case::unparsable_image(
        Some("image"),
        "same-origin;",
        "(Sec-Fetch-Dest: image), which becomes no Document"
    )]
    #[case::navigation(
        Some("document"),
        "restrict-properties",
        "the document gets 'unsafe-none'"
    )]
    #[case::iframe(
        Some("iframe"),
        "restrict-properties",
        "(Sec-Fetch-Dest: iframe), and a browser reads the header only from the answer to one"
    )]
    #[case::worker(
        Some("worker"),
        "same-origin;",
        "(Sec-Fetch-Dest: worker), and a browser reads the header only from the answer to one"
    )]
    #[case::unstated(None, "restrict-properties", "the document gets 'unsafe-none'")]
    fn the_sentence_names_a_document_only_where_one_is_made(
        #[case] dest: Option<&str>,
        #[case] value: &str,
        #[case] expected: &str,
    ) {
        let rule = CrossOriginOpenerPolicyValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-opener-policy", value)],
        );
        if let Some(dest) = dest {
            tx.request
                .headers
                .insert("sec-fetch-dest", dest.parse().unwrap());
        }
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(v.violation, "cross_origin_opener_policy_invalid");
        assert!(v.message.contains(expected), "{dest:?}: {}", v.message);
        assert_eq!(
            v.message.contains("no browser reads the header here"),
            !expected.contains("the document gets"),
            "{dest:?}: {}",
            v.message
        );
    }

    #[rstest]
    #[case(Some("same-origin"), false)]
    #[case(Some("same-origin-allow-popups"), false)]
    #[case(Some("noopener-allow-popups"), false)]
    #[case(Some("unsafe-none"), false)]
    #[case(Some(" same-origin "), false)]
    // invalid
    #[case(Some(" SAME-ORIGIN "), true)]
    #[case(Some(""), true)]
    #[case(Some("other"), true)]
    // A real opener policy value, but not one this header can carry: it results from
    // combining `same-origin` with a COEP header, and cannot be set directly.
    #[case(Some("same-origin-plus-COEP"), true)]
    #[case(Some("same-origin, unsafe-none"), true)]
    fn check_values(#[case] val: Option<&str>, #[case] expect_violation: bool) {
        let rule = CrossOriginOpenerPolicyValid;
        let mut tx = make_test_transaction();
        if let Some(v) = val {
            tx = crate::test_helpers::make_test_transaction_with_response(
                200,
                &[("cross-origin-opener-policy", v)],
            );
        }

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        if expect_violation {
            assert!(v.is_some(), "expected violation for '{:?}', got none", val);
        } else {
            assert!(
                v.is_none(),
                "did not expect violation for '{:?}': got {:?}",
                val,
                v
            );
        }
    }

    /// HTML reads the header as a structured-field Item and asks whether its
    /// token *is* one of the four, so a parameter beside a known token is the
    /// deployed form — `report-to` is the one the algorithm reads — and a
    /// token in any other case is ignored. Every finding, with its id.
    #[rstest]
    #[case::report_to(r#"same-origin; report-to="coop""#, &[])]
    #[case::report_to_unspaced(r#"same-origin-allow-popups;report-to="gws""#, &[])]
    #[case::a_comma_inside_the_string(r#"unsafe-none; report-to="a,b""#, &[])]
    #[case::a_parameter_html_does_not_name("noopener-allow-popups; foo", &[])]
    #[case::miscased("Same-Origin", &["cross_origin_opener_policy_invalid"])]
    #[case::miscased_with_report_to(
        r#"SAME-ORIGIN; report-to="coop""#,
        &["cross_origin_opener_policy_invalid"]
    )]
    #[case::a_string_is_no_token(r#""same-origin""#, &["cross_origin_opener_policy_invalid"])]
    #[case::an_empty_parameter("same-origin;", &["cross_origin_opener_policy_invalid"])]
    #[case::a_parameter_with_no_value(
        "same-origin; report-to=",
        &["cross_origin_opener_policy_invalid"]
    )]
    fn the_value_is_the_item_html_parses(#[case] value: &str, #[case] expected: &[&str]) {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-opener-policy", value)],
        );
        let found: Vec<String> = crate::test_helpers::run_rule_all(
            &CrossOriginOpenerPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cross_origin_opener_policy_valid",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, expected, "{value}");
    }

    #[test]
    fn no_response_no_violation() {
        let rule = CrossOriginOpenerPolicyValid;
        let tx = make_test_transaction();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn multiple_headers_violation() {
        use crate::test_helpers::make_headers_from_pairs;
        use hyper::header::HeaderValue;

        let rule = CrossOriginOpenerPolicyValid;
        let mut tx = make_test_transaction();
        let mut hdrs = make_headers_from_pairs(&[("cross-origin-opener-policy", "same-origin")]);
        hdrs.append(
            "cross-origin-opener-policy",
            HeaderValue::from_static("unsafe-none"),
        );
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hdrs,
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let message = v.expect("a finding").message;
        assert!(
            message.contains("Cross-Origin-Opener-Policy is written on 2 header lines"),
            "{message}"
        );
        assert!(
            message.contains("a recipient discards the whole field: write the one line"),
            "{message}"
        );
    }

    #[test]
    fn an_obs_text_octet_is_a_value_none_of_them_spell() {
        use crate::test_helpers::make_headers_from_pairs;
        use hyper::header::HeaderValue;

        let rule = CrossOriginOpenerPolicyValid;
        let mut tx = make_test_transaction();
        let mut hdrs = make_headers_from_pairs(&[("cross-origin-opener-policy", "same-origin")]);
        hdrs.insert(
            "cross-origin-opener-policy",
            HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hdrs,

            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(
            v.expect("a finding").message,
            "Cross-Origin-Opener-Policy 'ÿ' does not parse as a structured-field item (invalid item 'ÿ'), so a browser ignores it and the document gets 'unsafe-none'"
        );
    }

    #[test]
    fn needs_a_response() {
        let rule = CrossOriginOpenerPolicyValid;
        assert!(rule.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let rule = CrossOriginOpenerPolicyValid;
        let mut cfg = crate::config::Config::default();
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(true));
        cfg.rules.insert(
            "cross_origin_opener_policy_valid".into(),
            toml::Value::Table(table),
        );

        rule.prepare(&cfg)?;
        Ok(())
    }

    #[test]
    fn trailing_whitespace_is_accepted() {
        let rule = CrossOriginOpenerPolicyValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-opener-policy", "same-origin ")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn unsupported_value_reports_value() {
        let rule = CrossOriginOpenerPolicyValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-opener-policy", "other")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .unwrap();
        assert!(v.message.contains("none of the four a browser acts on"));
        assert!(v.message.contains("'other'"));
    }

    /// A value that parses as another type is named as that type, since being
    /// it and not a Token is why a browser ignores it (WPT's COOP parsing
    /// tests refuse each), and a String holding an accepted word is told to
    /// lose its quotes.
    #[rstest::rstest]
    #[case::token("Same-origin", "token 'Same-origin'", false)]
    #[case::string("\"same-origin\"", "a String and not a Token", true)]
    #[case::string_other("\"other\"", "a String and not a Token", false)]
    #[case::byte_sequence(":c2FtZS1vcmlnaW4=:", "a Byte Sequence and not a Token", false)]
    #[case::boolean("?1", "a Boolean and not a Token", false)]
    #[case::integer("1", "an Integer", false)]
    fn an_item_of_another_type_is_named_as_that_type(
        #[case] value: &str,
        #[case] expected: &str,
        #[case] unquote: bool,
    ) {
        let rule = CrossOriginOpenerPolicyValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-opener-policy", value)],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert!(v.message.contains(expected), "{}", v.message);
        assert_eq!(
            v.message.contains("unquoted, as a Token"),
            unquote,
            "{}",
            v.message
        );
    }

    #[test]
    fn comma_list_reports_single_value_message() {
        let rule = CrossOriginOpenerPolicyValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-opener-policy", "same-origin, unsafe-none")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .unwrap();
        // The value, why it is not one, and what a browser does with it.
        assert!(
            v.message
                .contains("'same-origin, unsafe-none' is a comma-separated list"),
            "{}",
            v.message
        );
        assert!(
            v.message
                .ends_with("a browser ignores it and the document gets 'unsafe-none'"),
            "{}",
            v.message
        );
    }

    #[test]
    fn allow_popups_trailing_whitespace_accepted() {
        let rule = CrossOriginOpenerPolicyValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-opener-policy", " same-origin-allow-popups ")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    /// Both fields are read under the same entries, each finding naming its
    /// field. The report-only branch acts on `same-origin` and
    /// `same-origin-allow-popups` and on nothing else, and a `report-to` that
    /// is not a String is read on either field, with what it costs there.
    #[rstest]
    #[case::report_only_token_endpoint(
        "https://example.com/",
        &[("cross-origin-opener-policy-report-only", "same-origin; report-to=coop:1:0")],
        &[("cross_origin_opener_policy_report_to_malformed", "Cross-Origin-Opener-Policy-Report-Only's report-to is the Token coop:1:0, and a browser takes the reporting endpoint only from a String, so the header enforces nothing by design and now reports nothing, so it does nothing at all; write report-to=\"coop:1:0\"")]
    )]
    #[case::enforced_token_endpoint(
        "https://example.com/",
        &[("cross-origin-opener-policy", "same-origin-allow-popups;report-to=coop")],
        &[("cross_origin_opener_policy_report_to_malformed", "the policy is enforced and none of its violations is reported; write report-to=\"coop\"")]
    )]
    #[case::integer_endpoint(
        "https://example.com/",
        &[("cross-origin-opener-policy", "same-origin; report-to=5")],
        &[("cross_origin_opener_policy_report_to_malformed", "is the Integer 5, and a browser takes the reporting endpoint only from a String, so the policy is enforced and none of its violations is reported; write report-to as a String")]
    )]
    // The last endpoint wins, so the Token before it draws nothing of its
    // own; that it is written at all is the repetition's finding.
    #[case::last_endpoint_wins(
        "https://example.com/",
        &[("cross-origin-opener-policy", "same-origin; report-to=a; report-to=\"b\"")],
        &[("structured_field_parameter_duplicated", "gives the parameter 'report-to' more than once")]
    )]
    #[case::string_endpoint(
        "https://example.com/",
        &[("cross-origin-opener-policy-report-only", "same-origin; report-to=\"coop\"")],
        &[]
    )]
    #[case::non_secure_target(
        "http://example.com/",
        &[("cross-origin-opener-policy-report-only", "same-origin; report-to=coop")],
        &[("cross_origin_opener_policy_report_to_malformed", "Cross-Origin-Opener-Policy-Report-Only's report-to is the Token coop, and a browser takes the reporting endpoint only from a String; the target is not potentially trustworthy, so no browser obtains the policy here at all")]
    )]
    #[case::report_only_noopener(
        "https://example.com/",
        &[("cross-origin-opener-policy-report-only", "noopener-allow-popups")],
        &[("cross_origin_opener_policy_invalid", "Cross-Origin-Opener-Policy-Report-Only token 'noopener-allow-popups' is none of the three a browser acts on ('same-origin', 'same-origin-allow-popups', 'unsafe-none', compared as written), so the header is ignored and the document's report-only policy stays 'unsafe-none', which watches for nothing")]
    )]
    #[case::report_only_unparsable(
        "https://example.com/",
        &[("cross-origin-opener-policy-report-only", "same-origin;")],
        &[("cross_origin_opener_policy_invalid", "Cross-Origin-Opener-Policy-Report-Only 'same-origin;' does not parse")]
    )]
    #[case::invalid_token_with_a_token_endpoint(
        "https://example.com/",
        &[("cross-origin-opener-policy", "restrict-properties;report-to=coop")],
        &[("cross_origin_opener_policy_invalid", "is none of the four")]
    )]
    #[case::both_fields(
        "https://example.com/",
        &[("cross-origin-opener-policy", "Same-Origin"), ("cross-origin-opener-policy-report-only", "same-origin; report-to=coop")],
        &[("cross_origin_opener_policy_invalid", "Cross-Origin-Opener-Policy token 'Same-Origin'"), ("cross_origin_opener_policy_report_to_malformed", "Cross-Origin-Opener-Policy-Report-Only's report-to")]
    )]
    #[case::report_only_list(
        "https://example.com/",
        &[("cross-origin-opener-policy-report-only", "same-origin, unsafe-none")],
        &[("cross_origin_opener_policy_invalid", "Cross-Origin-Opener-Policy-Report-Only 'same-origin, unsafe-none' is a comma-separated list, where the field is one structured-field item, so it does not parse as one, and a browser ignores it and the document's report-only policy stays 'unsafe-none', which watches for nothing")]
    )]
    #[case::report_only_twice(
        "https://example.com/",
        &[("cross-origin-opener-policy-report-only", "same-origin"), ("cross-origin-opener-policy-report-only", "unsafe-none")],
        &[("field_line_duplicated", "Cross-Origin-Opener-Policy-Report-Only is written on 2 header lines, which recombine into the one value 'same-origin, unsafe-none'")]
    )]
    fn both_fields_are_read_and_name_themselves(
        #[case] uri: &str,
        #[case] lines: &[(&str, &str)],
        #[case] expected: &[(&str, &str)],
    ) {
        let rule = CrossOriginOpenerPolicyValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.uri = uri.into();
        let headers = &mut tx.response.as_mut().unwrap().headers;
        for (name, value) in lines {
            headers.append(
                hyper::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(found.len(), expected.len(), "{found:?}");
        for (v, (id, text)) in found.iter().zip(expected) {
            assert_eq!(v.violation, *id, "{v:?}");
            assert!(v.message.contains(text), "{:?} lacks {text:?}", v.message);
        }
    }

    /// On a subresource's answer no browser reads the header, so the endpoint
    /// it cannot read costs nothing there, and the finding says that instead of
    /// what is lost or how to repair it.
    #[test]
    fn an_endpoint_on_a_subresource_names_no_loss() {
        let rule = CrossOriginOpenerPolicyValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[(
                "cross-origin-opener-policy-report-only",
                "same-origin; report-to=coop",
            )],
        );
        tx.request.uri = "https://example.com/gtag.js".into();
        tx.request
            .headers
            .insert("sec-fetch-dest", "script".parse().unwrap());
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(
            v.violation,
            "cross_origin_opener_policy_report_to_malformed"
        );
        assert_eq!(
            v.message,
            "Cross-Origin-Opener-Policy-Report-Only's report-to is the Token coop, and a browser takes the reporting endpoint only from a String; it answers a subresource request (Sec-Fetch-Dest: script), which becomes no Document, so no browser reads the header here"
        );
    }

    /// A parameter given twice is a parser's to settle, and where no browser
    /// reads the header the finding says so in place of what one keeps.
    #[rstest]
    #[case(
        Some("script"),
        "a parser keeps the last, and it answers a subresource request (Sec-Fetch-Dest: script)"
    )]
    #[case(Some("iframe"), "a parser keeps the last, and it answers a request that is no top-level navigation (Sec-Fetch-Dest: iframe)")]
    #[case(None, "a browser keeps the last and ignores the others")]
    fn a_repeated_parameter_says_who_reads_it(#[case] dest: Option<&str>, #[case] said: &str) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[(
                "cross-origin-opener-policy",
                "same-origin; report-to=\"a\"; report-to=\"b\"",
            )],
        );
        tx.request.uri = "https://example.com/".into();
        if let Some(dest) = dest {
            tx.request
                .headers
                .insert("sec-fetch-dest", dest.parse().unwrap());
        }
        let found = crate::test_helpers::run_rule_all(
            &CrossOriginOpenerPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cross_origin_opener_policy_valid",
            ]),
        );
        let v = found
            .iter()
            .find(|v| v.violation == "structured_field_parameter_duplicated")
            .expect("the repetition");
        assert!(v.message.contains(said), "{}", v.message);
    }
}
