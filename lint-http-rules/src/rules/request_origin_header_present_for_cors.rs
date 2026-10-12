// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::origin::{FETCH_3_2, ORIGIN_MISSING, RFC_6454_7_1};
use crate::violations::ViolationDef;

/// One: the request that had to say where it came from and did not.
///
/// **The value's grammar is not read here.** This rule used to read a
/// preflight's `Origin` with the shared origin reader and report its seven
/// verdicts, and `origin_matching_for_cors` reads the same value with the same
/// reader on every request that carries one, so each defect on a preflight was
/// stated twice. That rule keeps the grammar, with a response or without; this
/// one asks only whether the field is there.
static DECLARED: &[&ViolationDef] = &[&ORIGIN_MISSING];

pub struct RequestOriginHeaderPresentForCors;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const MDN_ORIGIN: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "MDN Origin",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Origin",
    note: "Origin",
};

impl RuleMeta for RequestOriginHeaderPresentForCors {
    fn id(&self) -> &'static str {
        "request_origin_header_present_for_cors"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Origin Header Presence for CORS Preflight Requests")
    }

    fn description(&self) -> &'static str {
        "This rule enforces that a CORS preflight request includes an `Origin` header: an `OPTIONS` request with `Access-Control-Request-Method` or `Access-Control-Request-Headers` MUST include one. This rule applies to client requests. Whether the value is a serialized origin such as `https://example.com` or the literal `null` is `origin_matching_for_cors`'s finding, which reads every request's `Origin`.\n\n**A `Host` that disagrees with the request-target is not a cross-origin request.** `Origin` names where a fetch was initiated — the origin of the document or worker that made it — and nothing about the request's own target and `Host` can say what that was. This rule used to treat an absolute-form target whose authority differs from `Host` as cross-origin and ask for an `Origin` header, which is a requirement no specification states and a repair that fixes nothing: the two fields naming different authorities is its own defect, RFC 9112 §3.2's over HTTP/1.1 and RFC 9113 §8.3.1's and RFC 9114 §4.3.1's over the later versions, and `host_and_authority_consistent` reports it for all three."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_6454_7_1, FETCH_3_2, MDN_ORIGIN]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("(preflight)"),
                snippet: "OPTIONS /resource HTTP/1.1\nHost: example.com\nOrigin: https://example.org\nAccess-Control-Request-Method: POST",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(absolute-form same origin)"),
                snippet: "GET http://example.com/resource HTTP/1.1\nHost: example.com",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(preflight missing Origin)"),
                snippet: "OPTIONS /resource HTTP/1.1\nHost: example.com\nAccess-Control-Request-Method: POST",
            },
        ]
    }
}

impl Rule for RequestOriginHeaderPresentForCors {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            let req = &tx.request;
            let headers = &req.headers;

            // If this looks like a CORS preflight (OPTIONS with Access-Control-Request-Method)
            // then Origin header MUST be present. A preflight is an
            // `OPTIONS` — neither GET nor HEAD — so it falls in the sentence below twice over.
            // cite(Fetch § 3.2): "It is used for all HTTP fetches whose request’s response tainting is "cors", as well as those where request’s method is neither `GET` nor `HEAD`."
            if req.method == "OPTIONS"
                && (headers.get("access-control-request-method").is_some()
                    || headers.get("access-control-request-headers").is_some())
            {
                // Origin must be present. Presence is a field line written, not a
                // successful decode: a line carrying an octet outside visible
                // US-ASCII is a header the sender wrote, and calling it *missing*
                // named the one defect this rule can be certain is not there.
                // What the value is, is `origin_matching_for_cors`'s to read.
                if crate::helpers::headers::field_lines_as_written(headers, "origin").is_empty() {
                    return Some(ctx.report_with(
                        &ORIGIN_MISSING,
                        "CORS preflight request missing Origin header".into(),
                    ));
                }
            }

            // Nothing else here asks for the field. It names where a fetch was
            // initiated, which a request's own target and `Host` cannot tell --
            // an absolute-form target naming another authority than `Host` was
            // read as cross-origin until it was measured, and that disagreement
            // is `host_and_authority_consistent`'s finding.
            // cite(Fetch § 3.2): "The `Origin` request header indicates where a fetch originates from."
            None
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &RequestOriginHeaderPresentForCors;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    use crate::test_helpers::{make_headers_from_pairs, make_test_transaction};

    /// **A preflight's malformed `Origin` is one finding, and it is
    /// `origin_matching_for_cors`'s.** This rule read the value with the shared
    /// origin reader and reported its verdicts, and that rule reads the same
    /// value with the same reader on every request carrying it, so each defect
    /// drew one entry twice. Asserted both ways, with and without a response:
    /// the silence here is only right while that rule reads a preflight its
    /// upstream never answered.
    #[rstest]
    #[case::octet(b"https://exa\xffmple.com" as &[u8], "uri_character_forbidden")]
    #[case::two_origins(b"https://a.example https://b.example", "uri_character_forbidden")]
    #[case::empty_authority(b"http:///bad", "origin_path_forbidden")]
    #[case::path(b"https://a.example/p", "origin_path_forbidden")]
    #[case::port(b"https://a.example:99999", "origin_port_invalid")]
    #[case::no_scheme(b"a.example", "origin_malformed")]
    #[case::digit_scheme(b"1https://a.example", "uri_scheme_leading_letter_missing")]
    fn a_preflights_malformed_origin_is_the_matching_rules_finding(
        #[case] origin: &[u8],
        #[case] id: &str,
    ) {
        use hyper::header::HeaderValue;
        for answered in [false, true] {
            let mut tx = make_test_transaction();
            if answered {
                tx = crate::test_helpers::make_test_transaction_with_response(204, &[]);
            }
            tx.request.method = "OPTIONS".into();
            let mut hdrs = make_headers_from_pairs(&[("access-control-request-method", "POST")]);
            hdrs.insert(
                "origin",
                HeaderValue::from_bytes(origin).expect("a field line"),
            );
            tx.request.headers = hdrs;

            let found_by = |rule: &dyn crate::rules::Rule| -> Vec<String> {
                crate::test_helpers::run_rule_all(
                    rule,
                    &tx,
                    &crate::transaction_history::TransactionHistory::empty(),
                    &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
                )
                .into_iter()
                .map(|v| v.violation)
                .collect()
            };
            assert_eq!(
                found_by(&RequestOriginHeaderPresentForCors),
                Vec::<String>::new(),
                "{origin:?}, answered: {answered}"
            );
            assert_eq!(
                found_by(&crate::rules::origin_matching_for_cors::OriginMatchingForCors),
                [id],
                "{origin:?}, answered: {answered}"
            );
        }
    }

    #[rstest]
    fn preflight_without_origin_is_violation() {
        let rule = RequestOriginHeaderPresentForCors;
        let mut tx = make_test_transaction();
        tx.request.method = "OPTIONS".into();
        tx.request.headers = make_headers_from_pairs(&[("access-control-request-method", "POST")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("missing Origin"));
    }

    #[rstest]
    fn preflight_with_origin_ok() {
        let rule = RequestOriginHeaderPresentForCors;
        let mut tx = make_test_transaction();
        tx.request.method = "OPTIONS".into();
        tx.request.headers = make_headers_from_pairs(&[
            ("access-control-request-method", "POST"),
            ("origin", "https://example.com"),
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    /// No request-target and `Host` makes a request cross-origin, so none of
    /// these asks for an `Origin` -- including the one whose two authorities
    /// disagree, which is `host_and_authority_consistent`'s finding. The OAuth
    /// row carries an absolute URL in its query as data, and the empty-path row
    /// has its query directly after the authority: both were read as a second
    /// authority while this rule compared the two.
    #[rstest]
    #[case("http://other.example/resource", "example.com")]
    #[case("http://example.com/resource", "example.com")]
    #[case(
        "/oauth/authorize?redirect_uri=https://client.example/cb",
        "auth.example"
    )]
    #[case("http://example.com?x=1", "example.com")]
    fn a_target_and_host_ask_for_no_origin(#[case] uri: &str, #[case] host: &str) {
        let rule = RequestOriginHeaderPresentForCors;
        let mut tx = make_test_transaction();
        tx.request.uri = uri.into();
        tx.request.headers = make_headers_from_pairs(&[("host", host)]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none(), "unexpected violation: {v:?}");
    }

    #[test]
    fn needs_no_response() {
        let rule = RequestOriginHeaderPresentForCors;
        assert!(!rule.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let rule = RequestOriginHeaderPresentForCors;
        let mut cfg = crate::config::Config::default();
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(true));
        cfg.rules.insert(
            "request_origin_header_present_for_cors".into(),
            toml::Value::Table(table),
        );

        rule.prepare(&cfg)?;
        Ok(())
    }
}
