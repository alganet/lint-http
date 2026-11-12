// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cross_origin::{
    CROSS_ORIGIN_EMBEDDER_POLICY_INVALID, CROSS_ORIGIN_EMBEDDER_POLICY_ISOLATION_MISSING,
    CROSS_ORIGIN_EMBEDDER_POLICY_REPORT_TO_MALFORMED, HTML_7_1_4,
};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::ViolationDef;

/// The one entry a field with no list form always has available: its own
/// repetition. The value on each line here is measured by the checks below;
/// what § 5.3 forbids is there being two lines at all.
static DECLARED: &[&ViolationDef] = &[
    &FIELD_LINE_DUPLICATED,
    &crate::violations::structured_fields::STRUCTURED_FIELD_PARAMETER_DUPLICATED,
    &CROSS_ORIGIN_EMBEDDER_POLICY_INVALID,
    &CROSS_ORIGIN_EMBEDDER_POLICY_ISOLATION_MISSING,
    &CROSS_ORIGIN_EMBEDDER_POLICY_REPORT_TO_MALFORMED,
];

pub struct CrossOriginEmbedderPolicyValid;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const MDN_CROSS_ORIGIN_EMBEDDER_POLICY: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "MDN Cross-Origin-Embedder-Policy",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy",
    note: "Cross-Origin-Embedder-Policy",
};

impl RuleMeta for CrossOriginEmbedderPolicyValid {
    fn id(&self) -> &'static str {
        "cross_origin_embedder_policy_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Cross-Origin-Embedder-Policy Value")
    }

    fn description(&self) -> &'static str {
        "This rule checks the `Cross-Origin-Embedder-Policy` response header value and ensures it uses one of the secure tokens that enable cross-origin isolation: **`require-corp`** or **`credentialless`**. `Cross-Origin-Embedder-Policy-Report-Only` is read the same way under the same entries, each finding naming its field. The value is a structured-field token, compared as written — a browser reading `Require-Corp` isolates nothing — and it may carry parameters, of which HTML names `report-to` for a reporting endpoint. A parameter given twice on the Item is reported too, since RFC 9651 §4.2.3.2 keeps the last and the first is dead text. A browser takes that endpoint only from a String, so `report-to=coep` beside a value that isolates loses the reports: on the enforcing header the policy still holds and its violations go unreported, and on the report-only header, whose reports are all it does, the header does nothing at all. On a subresource's answer, and over a plain `http` target on a host other than this machine, the endpoint costs nothing and the finding says no browser reads the header there. The header must be a single value and must not contain comma-separated lists or multiple header fields. Note: `unsafe-none` is a valid COEP token per the specification, but it does not enable cross-origin isolation; this rule rejects it intentionally to encourage more secure configurations. That preference is not asked of a response to a plain `http` target on a host other than this machine: a user agent obtains no embedder policy for a non-secure context, so `require-corp` there isolates nothing either. Nor is it asked of a response to a subresource request — one whose `Sec-Fetch-Dest` names a script, an image, a stylesheet or a `fetch()` call (`empty`) — which becomes no Document and no worker, so no browser reads the header on it; a value no browser could read is still reported there, and the message says the header has no reader instead of naming what the document gets. Nor is it asked of a response a navigation passes through, a redirect carrying `Location` or a 204 or 205, since the document's policy is made from the response the navigation ends on. The rule applies to server responses."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            MDN_CROSS_ORIGIN_EMBEDDER_POLICY,
            HTML_7_1_4,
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
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Embedder-Policy: require-corp",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(with a reporting endpoint, and surrounding whitespace tolerated)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Embedder-Policy:  credentialless; report-to=\"coep\"  ",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the report-only header, watching a policy before it is enforced)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Embedder-Policy-Report-Only: require-corp; report-to=\"coep\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the endpoint is a Token, and a browser takes it only from a String: the report-only header then does nothing at all)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Embedder-Policy-Report-Only: require-corp; report-to=coep",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a token is compared as written, and a browser ignores this one)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Embedder-Policy: Require-Corp",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(valid but insecure value)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Embedder-Policy: unsafe-none",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the same value over plain http: no value of the header isolates a non-secure context)"),
                snippet: "> GET http://example.com/ HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cross-Origin-Embedder-Policy: unsafe-none",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the same value on an image's answer: no Document or worker is made from it, so no browser reads the header)"),
                snippet: "> GET https://example.com/logo.png HTTP/1.1\n> Host: example.com\n> Sec-Fetch-Dest: image\n\n< HTTP/1.1 200 OK\n< Content-Type: image/png\n< Cross-Origin-Embedder-Policy: unsafe-none",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(comma-separated list)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Embedder-Policy: require-corp, credentialless",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(multiple header fields)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Embedder-Policy: require-corp\nCross-Origin-Embedder-Policy: unsafe-none",
            },
        ]
    }
}

impl Rule for CrossOriginEmbedderPolicyValid {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // COEP is a response-only header per spec; ignore requests
        let Some(resp) = &tx.response else {
            return Vec::new();
        };
        // What a browser does with the value is said only of a response it
        // reads the header on. The policy is an environment's, a Document's
        // or a worker's, so a response to a subresource request, which
        // becomes neither, has no reader for it at all, and the finding
        // says so instead.
        // cite(HTML § 7.1.4.1): "The `Cross-Origin-Embedder-Policy` and `Cross-Origin-Embedder-Policy-Report-Only` HTTP response headers allow a server to declare an embedder policy for an environment settings object."
        let subresource = crate::helpers::fetch_destination::subresource(&tx.request.headers);
        // A user agent obtaining the policy for a non-secure context returns
        // `unsafe-none` before it reads either header, so over a target that
        // is not potentially trustworthy no value of them does anything. An
        // origin-form target states no scheme and is still asked.
        // cite(HTML § 7.1.4.1): "If environment is a non-secure context, then return policy."
        let insecure = crate::helpers::request_target::target_is_known_insecure(
            &tx.request.uri,
            &tx.request.headers,
        );
        // A response the navigation passes through becomes no Document
        // either: a redirect hands the navigation on, and the policy container
        // a document is made with is created from the response it ends on; a
        // 204 or 205 aborts it. So the preference for a value that isolates is
        // not asked of them -- on twitter.com's 301 it told the redirect to
        // write `require-corp`, which no document would have obtained.
        // cite(HTML Browsing the Web § 7.4.5): "Set responsePolicyContainer to the result of creating a policy container from a fetch response given response"
        // cite(HTML Browsing the Web § 7.4): "During navigation, servers can respond with 204 or 205 status codes"
        let passed_through = matches!(resp.status, 204 | 205)
            || ((300..400).contains(&resp.status) && resp.headers.contains_key("location"));
        let mut out: Vec<Violation> = [ENFORCED, REPORT_ONLY]
            .iter()
            .filter_map(|field| {
                field.finding(
                    &resp.headers,
                    subresource.as_deref(),
                    insecure,
                    passed_through,
                    ctx,
                )
            })
            .collect();
        out.extend(
            [ENFORCED, REPORT_ONLY]
                .iter()
                .flat_map(|field| field.repeated_parameters(&resp.headers, ctx)),
        );
        out
    }
}

/// One of the two fields the embedder policy is obtained from. Each is read
/// the same way and under the same entries, and each finding names its field;
/// what differs is what a value the processing model does not take leaves the
/// document with, and what a `report-to` that is not a String costs.
struct Field {
    name: &'static str,
    shown: &'static str,
    /// What the document is left with when this field does not parse.
    dropped: &'static str,
    /// What the document is left with when this field names no policy.
    ignored: &'static str,
    /// What `unsafe-none` on this field is.
    unsafe_none: &'static str,
    /// What a `report-to` that is not a String costs on this field.
    unreported: &'static str,
}

// cite(HTML § 7.1.4.1): "Let parsedItem be the result of getting a structured field value with `Cross-Origin-Embedder-Policy` and "item" from response's header list."
const ENFORCED: Field = Field {
    name: "cross-origin-embedder-policy",
    shown: "Cross-Origin-Embedder-Policy",
    dropped: "the document gets 'unsafe-none'",
    ignored: "it enables no cross-origin isolation",
    unsafe_none: "does not enable cross-origin isolation",
    unreported: "the policy is enforced and none of its violations is reported",
};

// cite(HTML § 7.1.4.1): "Set parsedItem to the result of getting a structured field value with `Cross-Origin-Embedder-Policy-Report-Only` and "item" from response's header list."
const REPORT_ONLY: Field = Field {
    name: "cross-origin-embedder-policy-report-only",
    shown: "Cross-Origin-Embedder-Policy-Report-Only",
    dropped: "the report-only policy watches for nothing",
    ignored: "the report-only policy watches for nothing",
    unsafe_none: "watches for nothing, since the report-only policy is set only from a value that would isolate",
    unreported: "the header enforces nothing by design and now reports nothing, so it does nothing at all",
};

impl Field {
    /// A parameter key given twice on the one Item: RFC 9651 § 4.2.3.2 keeps
    /// the last, so the first `report-to` is dead text. Read beside the
    /// value's own finding, on a single line that parses.
    // cite(RFC 9651 § 4.2.3.2): "If parameters already contains a key param_key (comparing character for character), overwrite its value with param_value."
    fn repeated_parameters(
        &self,
        headers: &hyper::HeaderMap,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        crate::helpers::structured_fields::item_line_repeated_parameter_keys(headers, self.name)
            .into_iter()
            .map(|key| {
                ctx.report_with(
                    &crate::violations::structured_fields::STRUCTURED_FIELD_PARAMETER_DUPLICATED,
                    format!(
                        "{} gives the parameter '{key}' more than once; a browser keeps the last and ignores the others, so the earlier ones have no effect",
                        self.shown
                    ),
                )
            })
            .collect()
    }

    fn finding(
        &self,
        headers: &hyper::HeaderMap,
        subresource: Option<&str>,
        insecure: bool,
        passed_through: bool,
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
        // item whose three policy tokens are all inside visible US-ASCII, so
        // a value the string reader refuses is a value none of them spell —
        // which is what the finding below says, with the value in hand.
        let hv = headers
            .get_all(self.name)
            .iter()
            .next()
            .expect("a field line, since the count above is one");
        let line = crate::helpers::headers::field_line_as_written(hv);
        let val = crate::helpers::headers::trim_ows(&line);

        // Must not be a comma-separated list. The split respects quotes
        // because a parameter's String may hold a comma: `report-to="a,b"`
        // is one Item.
        if crate::helpers::structured_fields::split_commas_outside_quotes(val).len() != 1 {
            // A comma yields none of the three embedder policy strings, so
            // it is the same finding a typo makes rather than a list defect
            // in a field that has no list.
            return Some(ctx.report_with(
                &CROSS_ORIGIN_EMBEDDER_POLICY_INVALID,
                format!("{shown} must be a single value"),
            ));
        }

        let consequence = |otherwise: &str| {
            match subresource {
            Some(dest) => format!(
                "; it answers a subresource request (Sec-Fetch-Dest: {dest}), which becomes no Document or worker, so no browser reads the header here"
            ),
            None => otherwise.to_string(),
        }
        };

        // The value is an Item: a token, and parameters after it. HTML
        // names one of them — `report-to`, the endpoint violations are sent
        // to — and the algorithm reads it, so `require-corp;
        // report-to="coep"` is the header as deployed. An Item that does not
        // parse fails open: the document gets `unsafe-none`.
        // cite(HTML § 7.1.4.1): "The token may also have attached parameters; of these, the "report-to" parameter can have a string value that is the name of an appropriate endpoint."
        // cite(HTML § 7.1.4.1): "The processing model fails open (by defaulting to "unsafe-none") in the presence of a header that cannot be parsed as a token."
        if let Some(defect) = crate::helpers::structured_fields::parse_item(val) {
            return Some(ctx.report_with(
                &CROSS_ORIGIN_EMBEDDER_POLICY_INVALID,
                format!(
                    "{shown} '{}' does not parse as a structured-field item ({}){}",
                    crate::helpers::shown::shown_in_finding(val),
                    defect.message,
                    consequence(&format!(
                        ", so a browser ignores it and {} (use 'require-corp' or 'credentialless')",
                        self.dropped
                    ))
                ),
            ));
        }
        let token = crate::helpers::headers::trim_ows(
            crate::helpers::structured_fields::split_semicolons_outside_quotes(val)[0],
        );

        // Acceptable values for our correctness check: require-corp or
        // credentialless, compared as written. The processing model asks
        // whether the token *is* one of the policy strings, and a Structured
        // Field token keeps the case it was written in, so `Require-Corp`
        // parses and isolates nothing. `unsafe-none` is rejected on purpose,
        // and the quote below is why: it is a *valid* value, and it is the
        // one that turns the protection off. This rule is stricter than the
        // grammar by choice, which is a thing a linter may be — as long as
        // it says so, which is what this cite makes it do.
        // cite(HTML § 7.1.4): "An embedder policy value is one of three strings that controls the fetching of cross-origin resources without explicit permission from resource owners."
        if matches!(token, "require-corp" | "credentialless") {
            // The endpoint is read only from a String, on either field, and
            // only beside a value that isolates. What that costs is said only
            // of a response a browser obtains the policy from: on a
            // subresource's answer, or over a target that is not potentially
            // trustworthy, no browser reads the header at all, and the finding
            // says that instead, as the value's other findings do.
            // cite(HTML § 7.1.4.1): "If parsedItem[1]["report-to"] exists and it is a string, then set policy's reporting endpoint to parsedItem[1]["report-to"]."
            // cite(HTML § 7.1.4.1): "If parsedItem[1]["report-to"] exists and it is a string, then set policy's report-only reporting endpoint to parsedItem[1]["report-to"]."
            let endpoint = crate::helpers::structured_fields::item_parameter(val, "report-to")?;
            let written = crate::helpers::structured_fields::bare_item_type(endpoint)?;
            if written == "String" {
                return None;
            }
            let cost = if insecure && subresource.is_none() {
                "; the target is not potentially trustworthy, so no browser obtains the policy here at all"
                    .to_string()
            } else {
                consequence(&format!(
                    ", so {}{}",
                    self.unreported,
                    crate::helpers::structured_fields::string_repair(
                        "report-to",
                        written,
                        endpoint
                    )
                ))
            };
            return Some(ctx.report_with(
                &CROSS_ORIGIN_EMBEDDER_POLICY_REPORT_TO_MALFORMED,
                format!(
                    "{shown}'s report-to is the {written} {}, and a browser takes the reporting endpoint only from a String{cost}",
                    crate::helpers::shown::shown_in_finding(endpoint),
                ),
            ));
        }

        // The one value the document defines and this rule would rather not
        // see is reported apart from the values the document does not define
        // at all. They are two things to silence: a deployment that chose
        // `unsafe-none` made a decision, and a deployment that wrote
        // `require_corp` made a typo.
        //
        // The preference is for what the other two values would buy, and
        // over a target that is not potentially trustworthy they buy
        // nothing, nor on a response to a subresource request, which no
        // environment is made from.
        if token == "unsafe-none" {
            if subresource.is_some() || insecure || passed_through {
                return None;
            }
            return Some(ctx.report_with(
                &CROSS_ORIGIN_EMBEDDER_POLICY_ISOLATION_MISSING,
                format!(
                    "{shown} is 'unsafe-none', which is valid and {} (use 'require-corp' or 'credentialless')",
                    self.unsafe_none
                ),
            ));
        }

        Some(ctx.report_with(
            &CROSS_ORIGIN_EMBEDDER_POLICY_INVALID,
            format!(
                "{shown} {} is none of the three embedder policy strings (compared as written){}",
                crate::helpers::structured_fields::policy_item_named(token),
                consequence(&format!(
                    ", so {} (use 'require-corp' or 'credentialless')",
                    self.ignored
                ))
            ),
        ))
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CrossOriginEmbedderPolicyValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// A response to a subresource request becomes no Document and no worker,
    /// so the finding on a value no browser could read says the header has no
    /// reader there, and the preference for an isolating value is not asked
    /// at all: as over a non-secure target, the repair it names changes
    /// nothing. A navigation, a worker script and a request that does not say
    /// what it is keep the sentences about the document.
    /// RFC 9651 § 4.2.3.2 keeps the last of a repeated parameter key.
    #[rstest]
    #[case::enforced(
        "cross-origin-embedder-policy",
        r#"require-corp; report-to="a"; report-to="b""#,
        1
    )]
    #[case::report_only(
        "cross-origin-embedder-policy-report-only",
        r#"require-corp; report-to="a"; report-to="b""#,
        1
    )]
    #[case::once("cross-origin-embedder-policy", r#"require-corp; report-to="a""#, 0)]
    fn a_parameter_given_twice_is_reported(
        #[case] name: &str,
        #[case] value: &str,
        #[case] expected: usize,
    ) {
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &[(name, value)]);
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &CrossOriginEmbedderPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cross_origin_embedder_policy_valid",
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
        "require_corp",
        Some("(Sec-Fetch-Dest: empty), which becomes no Document or worker")
    )]
    #[case::unparsable_script(
        Some("script"),
        "require-corp;",
        Some("(Sec-Fetch-Dest: script), which becomes no Document or worker")
    )]
    #[case::token_endpoint_on_an_image(
        Some("image"),
        "require-corp; report-to=coep",
        Some("Cross-Origin-Embedder-Policy's report-to is the Token coep, and a browser takes the reporting endpoint only from a String; it answers a subresource request (Sec-Fetch-Dest: image), which becomes no Document or worker, so no browser reads the header here")
    )]
    #[case::unsafe_none_on_an_image(Some("image"), "unsafe-none", None)]
    #[case::unsafe_none_on_an_image_with_a_parameter(Some("image;x=1"), "unsafe-none", None)]
    #[case::navigation(
        Some("document"),
        "require_corp",
        Some("enables no cross-origin isolation")
    )]
    #[case::worker(
        Some("worker"),
        "require_corp",
        Some("enables no cross-origin isolation")
    )]
    #[case::unstated(None, "require-corp;", Some("the document gets 'unsafe-none'"))]
    #[case::unsafe_none_on_a_navigation(
        Some("document"),
        "unsafe-none",
        Some("valid and does not enable cross-origin isolation")
    )]
    fn the_sentence_names_an_environment_only_where_one_is_made(
        #[case] dest: Option<&str>,
        #[case] value: &str,
        #[case] expected: Option<&str>,
    ) {
        let rule = CrossOriginEmbedderPolicyValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-embedder-policy", value)],
        );
        // A trustworthy target, so the non-secure decline is not the one asked.
        tx.request.uri = "https://example.com/".into();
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
        );
        match expected {
            None => assert!(v.is_none(), "{dest:?} {value:?}: {v:?}"),
            Some(expected) => {
                let v = v.expect("a finding");
                assert!(v.message.contains(expected), "{dest:?}: {}", v.message);
                assert_eq!(
                    v.message.contains("no browser reads the header here"),
                    expected.contains("becomes no Document"),
                    "{dest:?}: {}",
                    v.message
                );
            }
        }
    }

    use crate::test_helpers::make_test_transaction;

    /// A response the navigation passes through makes no Document, so the
    /// preference for a value that isolates is not asked of it: a redirect
    /// (the counted case is twitter.com's 301) or a 204/205. A 3xx with no
    /// Location is the content itself, and a value no browser reads is still
    /// reported on a redirect.
    #[rstest]
    #[case(301, true, "unsafe-none", &[])]
    #[case(302, true, "unsafe-none", &[])]
    #[case(204, false, "unsafe-none", &[])]
    #[case(205, false, "unsafe-none", &[])]
    #[case(300, false, "unsafe-none", &["cross_origin_embedder_policy_isolation_missing"])]
    #[case(200, false, "unsafe-none", &["cross_origin_embedder_policy_isolation_missing"])]
    #[case(301, true, "require_corp", &["cross_origin_embedder_policy_invalid"])]
    fn a_response_the_navigation_passes_through_is_asked_no_preference(
        #[case] status: u16,
        #[case] location: bool,
        #[case] value: &str,
        #[case] expected: &[&str],
    ) {
        let mut headers = vec![("cross-origin-embedder-policy", value)];
        if location {
            headers.push(("location", "https://example/next"));
        }
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &headers);
        tx.request.uri = "https://example/".into();
        let found: Vec<String> = crate::test_helpers::run_rule_all(
            &CrossOriginEmbedderPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cross_origin_embedder_policy_valid",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, expected, "{status} {value}");
    }

    /// HTML reads the header as a structured-field Item and asks whether its
    /// token *is* one of the three strings, so a parameter beside a known
    /// token is the deployed form — `report-to` is the one the algorithm
    /// reads — and a token in any other case isolates nothing. Every finding,
    /// with its id: a parameterized `unsafe-none` is still the preference
    /// entry's, not a value none of the strings spell.
    #[rstest]
    #[case::report_to(r#"require-corp; report-to="coep""#, &[])]
    #[case::report_to_unspaced(r#"credentialless;report-to="a,b""#, &[])]
    #[case::unsafe_none_with_report_to(
        r#"unsafe-none; report-to="coep""#,
        &["cross_origin_embedder_policy_isolation_missing"]
    )]
    #[case::miscased("Require-Corp", &["cross_origin_embedder_policy_invalid"])]
    #[case::miscased_unsafe_none("UNSAFE-NONE", &["cross_origin_embedder_policy_invalid"])]
    #[case::a_string_is_no_token(r#""require-corp""#, &["cross_origin_embedder_policy_invalid"])]
    #[case::an_empty_parameter("require-corp;", &["cross_origin_embedder_policy_invalid"])]
    fn the_value_is_the_item_html_parses(#[case] value: &str, #[case] expected: &[&str]) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-embedder-policy", value)],
        );
        tx.request.uri = "https://example/".into();
        let found: Vec<String> = crate::test_helpers::run_rule_all(
            &CrossOriginEmbedderPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cross_origin_embedder_policy_valid",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, expected, "{value}");
    }

    /// The preference is asked only where the other two values would isolate
    /// the document, which a user agent does for a potentially trustworthy URL
    /// alone: `https`, or any scheme to a loopback host or a `localhost` name.
    /// A plain `http` target to another host is not asked, and an origin-form
    /// target, which states no scheme, is. A value no policy spells is a
    /// finding over every target.
    #[rstest]
    #[case::https("https://example.com/", None, "unsafe-none", &["cross_origin_embedder_policy_isolation_missing"])]
    #[case::plain_http("http://example.com/", None, "unsafe-none", &[])]
    #[case::plain_http_upper_case_scheme("HTTP://example.com/", None, "unsafe-none", &[])]
    #[case::localhost("http://localhost:3000/", None, "unsafe-none", &["cross_origin_embedder_policy_isolation_missing"])]
    #[case::a_localhost_name("http://app.localhost/", None, "unsafe-none", &["cross_origin_embedder_policy_isolation_missing"])]
    #[case::ipv4_loopback("http://127.8.9.10/", None, "unsafe-none", &["cross_origin_embedder_policy_isolation_missing"])]
    #[case::ipv6_loopback("http://[::1]:3000/", None, "unsafe-none", &["cross_origin_embedder_policy_isolation_missing"])]
    #[case::a_name_that_ends_in_localhost("http://notlocalhost/", None, "unsafe-none", &[])]
    #[case::origin_form("/", Some("example.com"), "unsafe-none", &["cross_origin_embedder_policy_isolation_missing"])]
    #[case::origin_form_to_localhost("/", Some("localhost:3000"), "unsafe-none", &["cross_origin_embedder_policy_isolation_missing"])]
    #[case::plain_http_misspelt("http://example.com/", None, "require_corp", &["cross_origin_embedder_policy_invalid"])]
    fn the_preference_is_asked_of_a_trustworthy_target(
        #[case] target: &str,
        #[case] host: Option<&str>,
        #[case] value: &str,
        #[case] expected: &[&str],
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-embedder-policy", value)],
        );
        tx.request.uri = target.into();
        if let Some(host) = host {
            tx.request.headers.insert(
                "host",
                hyper::header::HeaderValue::from_str(host).expect("a host"),
            );
        }
        let found: Vec<String> = crate::test_helpers::run_rule_all(
            &CrossOriginEmbedderPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cross_origin_embedder_policy_valid",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, expected, "{target}");
    }

    #[rstest]
    #[case(Some("require-corp"), false)]
    #[case(Some("credentialless"), false)]
    #[case(Some(" require-corp "), false)]
    // invalid
    #[case(Some(" REQUIRE-CORP "), true)]
    #[case(Some(""), true)]
    #[case(Some("unsafe-none"), true)]
    #[case(Some("other"), true)]
    #[case(Some("require-corp, credentialless"), true)]
    fn check_values(#[case] val: Option<&str>, #[case] expect_violation: bool) {
        let rule = CrossOriginEmbedderPolicyValid;
        let mut tx = make_test_transaction();
        if let Some(v) = val {
            tx = crate::test_helpers::make_test_transaction_with_response(
                200,
                &[("cross-origin-embedder-policy", v)],
            );
        }
        tx.request.uri = "https://example/".into();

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

    #[test]
    fn no_response_no_violation() {
        let rule = CrossOriginEmbedderPolicyValid;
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

        let rule = CrossOriginEmbedderPolicyValid;
        let mut tx = make_test_transaction();
        let mut hdrs = make_headers_from_pairs(&[("cross-origin-embedder-policy", "require-corp")]);
        hdrs.append(
            "cross-origin-embedder-policy",
            HeaderValue::from_static("credentialless"),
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
        assert!(v.is_some());
        let message = v.unwrap().message;
        assert!(
            message.contains("written on 2 header lines") && message.contains("fails at its comma"),
            "{message}"
        );
    }

    #[test]
    fn an_obs_text_octet_is_a_value_none_of_them_spell() {
        use crate::test_helpers::make_headers_from_pairs;
        use hyper::header::HeaderValue;

        let rule = CrossOriginEmbedderPolicyValid;
        let mut tx = make_test_transaction();
        let mut hdrs = make_headers_from_pairs(&[("cross-origin-embedder-policy", "require-corp")]);
        hdrs.insert(
            "cross-origin-embedder-policy",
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
            "Cross-Origin-Embedder-Policy 'ÿ' does not parse as a structured-field item (invalid item 'ÿ'), so a browser ignores it and the document gets 'unsafe-none' (use 'require-corp' or 'credentialless')"
        );
    }

    #[test]
    fn needs_a_response() {
        let rule = CrossOriginEmbedderPolicyValid;
        assert!(rule.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let rule = CrossOriginEmbedderPolicyValid;
        let mut cfg = crate::config::Config::default();
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(true));
        cfg.rules.insert(
            "cross_origin_embedder_policy_valid".into(),
            toml::Value::Table(table),
        );

        rule.prepare(&cfg)?;
        Ok(())
    }

    #[test]
    fn trailing_whitespace_is_accepted() {
        let rule = CrossOriginEmbedderPolicyValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-embedder-policy", "require-corp ")],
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
        let rule = CrossOriginEmbedderPolicyValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-embedder-policy", "unsafe-none")],
        );
        tx.request.uri = "https://example/".into();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .unwrap();
        assert!(v.message.contains("does not enable cross-origin isolation"));
        assert!(v.message.contains("unsafe-none"));
    }

    #[test]
    fn comma_list_reports_single_value_message() {
        let rule = CrossOriginEmbedderPolicyValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[(
                "cross-origin-embedder-policy",
                "require-corp, credentialless",
            )],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .unwrap();
        assert!(v.message.contains("single value"));
    }

    #[test]
    fn validate_rules_with_valid_config_and_refuse_a_miscased_value() -> anyhow::Result<()> {
        // Ensure rule validates configuration, and that a token is compared as
        // written: this test asserted the opposite, which is the reading that
        // told a deployment writing `CrEdEntIalLess` it was isolated while a
        // browser gave the document `unsafe-none`.
        let rule = CrossOriginEmbedderPolicyValid;
        let mut cfg = crate::config::Config::default();
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(true));
        cfg.rules.insert(
            "cross_origin_embedder_policy_valid".into(),
            toml::Value::Table(table),
        );

        // validate configuration parsing still succeeds
        rule.prepare(&cfg)?;

        // A mixed-case token parses and matches none of the three strings.
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-embedder-policy", "CrEdEntIalLess")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(
            v.map(|v| v.violation),
            Some("cross_origin_embedder_policy_invalid".into()),
            "a mixed-case token is none of the embedder policy strings"
        );

        Ok(())
    }

    /// Both fields are read under the same entries, each finding naming its
    /// field, and a `report-to` that is not a String is read beside a value
    /// that isolates, with what it costs on each field.
    #[rstest]
    #[case::report_only_token_endpoint(
        "https://example.com/",
        &[("cross-origin-embedder-policy-report-only", "require-corp;report-to=coep")],
        &[("cross_origin_embedder_policy_report_to_malformed", "Cross-Origin-Embedder-Policy-Report-Only's report-to is the Token coep, and a browser takes the reporting endpoint only from a String, so the header enforces nothing by design and now reports nothing, so it does nothing at all; write report-to=\"coep\"")]
    )]
    #[case::enforced_boolean_endpoint(
        "https://example.com/",
        &[("cross-origin-embedder-policy", "credentialless; report-to")],
        &[("cross_origin_embedder_policy_report_to_malformed", "is the Boolean ?1, and a browser takes the reporting endpoint only from a String, so the policy is enforced and none of its violations is reported; write report-to as a String")]
    )]
    #[case::string_endpoint(
        "https://example.com/",
        &[("cross-origin-embedder-policy-report-only", "require-corp; report-to=\"coep\"")],
        &[]
    )]
    #[case::non_secure_target(
        "http://example.com/",
        &[("cross-origin-embedder-policy", "require-corp; report-to=coep")],
        &[("cross_origin_embedder_policy_report_to_malformed", "Cross-Origin-Embedder-Policy's report-to is the Token coep, and a browser takes the reporting endpoint only from a String; the target is not potentially trustworthy, so no browser obtains the policy here at all")]
    )]
    #[case::report_only_unsafe_none(
        "https://example.com/",
        &[("cross-origin-embedder-policy-report-only", "unsafe-none")],
        &[("cross_origin_embedder_policy_isolation_missing", "Cross-Origin-Embedder-Policy-Report-Only is 'unsafe-none', which is valid and watches for nothing")]
    )]
    #[case::enforced_unsafe_none(
        "https://example.com/",
        &[("cross-origin-embedder-policy", "unsafe-none")],
        &[("cross_origin_embedder_policy_isolation_missing", "Cross-Origin-Embedder-Policy is 'unsafe-none', which is valid and does not enable cross-origin isolation (use 'require-corp' or 'credentialless')")]
    )]
    #[case::report_only_typo(
        "https://example.com/",
        &[("cross-origin-embedder-policy-report-only", "require_corp")],
        &[("cross_origin_embedder_policy_invalid", "Cross-Origin-Embedder-Policy-Report-Only token 'require_corp' is none of the three embedder policy strings (compared as written), so the report-only policy watches for nothing")]
    )]
    #[case::both_fields(
        "https://example.com/",
        &[("cross-origin-embedder-policy", "require-corp; report-to=a"), ("cross-origin-embedder-policy-report-only", "Require-Corp")],
        &[("cross_origin_embedder_policy_report_to_malformed", "Cross-Origin-Embedder-Policy's report-to"), ("cross_origin_embedder_policy_invalid", "Cross-Origin-Embedder-Policy-Report-Only token 'Require-Corp'")]
    )]
    fn both_fields_are_read_and_name_themselves(
        #[case] uri: &str,
        #[case] lines: &[(&str, &str)],
        #[case] expected: &[(&str, &str)],
    ) {
        let rule = CrossOriginEmbedderPolicyValid;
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
}
