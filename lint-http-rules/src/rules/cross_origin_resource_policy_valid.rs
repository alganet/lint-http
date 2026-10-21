// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cross_origin::{CROSS_ORIGIN_RESOURCE_POLICY_INVALID, FETCH_3_7};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::ViolationDef;

/// The one entry a field with no list form always has available: its own
/// repetition. The value on each line here is measured by the checks below;
/// what § 5.3 forbids is there being two lines at all.
static DECLARED: &[&ViolationDef] = &[
    &FIELD_LINE_DUPLICATED,
    &CROSS_ORIGIN_RESOURCE_POLICY_INVALID,
];

pub struct CrossOriginResourcePolicyValid;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const MDN_CROSS_ORIGIN_RESOURCE_POLICY: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "MDN Cross-Origin-Resource-Policy",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Resource-Policy",
    note: "Cross-Origin-Resource-Policy",
};

impl RuleMeta for CrossOriginResourcePolicyValid {
    fn id(&self) -> &'static str {
        "cross_origin_resource_policy_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Cross-Origin Resource Policy Value")
    }

    fn description(&self) -> &'static str {
        "This rule checks the `Cross-Origin-Resource-Policy` response header value and ensures it is one of the allowed tokens: **`same-site`**, **`same-origin`**, or **`cross-origin`**. The comparison is **case-sensitive**, as the Fetch Standard's ABNF requires: a user agent that does not recognize the value sets the policy to null and serves the resource as though the header were never sent, so a miscased `SAME-ORIGIN` is not a weaker protection but no protection at all. Surrounding whitespace is still tolerated. The header must be a single value and must not contain comma-separated lists or multiple header fields. This header is response-only; the rule applies to server responses."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[FETCH_3_7, MDN_CROSS_ORIGIN_RESOURCE_POLICY, RFC_9110_5_3]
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
                label: None,
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Resource-Policy: same-site",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(trailing whitespace tolerated)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Resource-Policy: same-origin ",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(unsupported value)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Resource-Policy: private",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(comma-separated list)"),
                snippet: "HTTP/1.1 200 OK\nCross-Origin-Resource-Policy: same-origin, cross-origin",
            },
        ]
    }
}

impl Rule for CrossOriginResourcePolicyValid {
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
            // CORP is a response-only header per spec; ignore requests
            let resp = if let Some(resp) = &tx.response {
                resp
            } else {
                return None;
            };
            let headers = &resp.headers;

            let count = headers
                .get_all("cross-origin-resource-policy")
                .iter()
                .count();
            if count == 0 {
                return None;
            }

            // Two lines are worse than redundant here. Fetch gets the field as
            // one value, the lines joined by a comma, and no comma-joined value
            // is one of the three policies, so the check sets the policy to
            // null and allows the response to any origin while the embedder
            // asks for no isolation. The sender wrote a policy twice and has
            // none.
            // cite(Fetch § 3.7): "Two or more `Cross-Origin-Resource-Policy` headers will have the same effect."
            if count > 1 {
                return Some(ctx.report_with(
                    &FIELD_LINE_DUPLICATED,
                    format!(
                        "{}. Fetch reads the joined value as no policy, so the response is \
                         allowed to load from any origin unless the embedding document requires \
                         isolation: write the one line",
                        crate::helpers::headers::singleton_field_preamble(
                            "Cross-Origin-Resource-Policy",
                            count,
                            &crate::helpers::headers::joined_field_lines_shown(
                                headers,
                                "cross-origin-resource-policy",
                            ),
                            "`Cross-Origin-Resource-Policy` is one of three literals and not a list",
                        )
                    ),
                ));
            }

            // Read as the octets the sender wrote. § 3.7's alternation is three
            // case-sensitive literals, all of them inside visible US-ASCII, so a
            // value the string reader refuses is a value none of the three spell —
            // which is what the finding below says, with the value in hand.
            let hv = headers
                .get_all("cross-origin-resource-policy")
                .iter()
                .next()
                .expect("a field line, since the count above is one");
            let line = crate::helpers::headers::field_line_as_written(hv);
            let val = crate::helpers::headers::trim_ows(&line);

            // Empty, or a comma-separated list. The field carries one value and
            // has no list form, so neither spells any of the three literals —
            // the same finding a typo makes, and the same null policy a user
            // agent is left with. The sentence says which of the two it was:
            // "must be a single value" was untrue of an empty one, and named
            // neither member of a list.
            const UNPROTECTED: &str = "a user agent sets the policy to null and serves the resource as though the field were absent";
            if val.is_empty() {
                return Some(ctx.report_with(
                    &CROSS_ORIGIN_RESOURCE_POLICY_INVALID,
                    format!(
                        "Cross-Origin-Resource-Policy is empty, which is none of same-origin, same-site and cross-origin: {UNPROTECTED}"
                    ),
                ));
            }
            if crate::helpers::list::list_members(val).count() != 1 {
                return Some(ctx.report_with(
                    &CROSS_ORIGIN_RESOURCE_POLICY_INVALID,
                    format!(
                        "Cross-Origin-Resource-Policy is '{}', a list, where the field is one of same-origin, same-site and cross-origin: the whole value matches none of them, so {UNPROTECTED}",
                        crate::helpers::shown::shown_in_finding(val)
                    ),
                ));
            }

            // Acceptable values: same-site, same-origin, cross-origin — and the ABNF says
            // case-sensitive, so this comparison is too. It used to be case-insensitive, which
            // called `SAME-ORIGIN` valid; a user agent does not. It sets an unrecognized policy
            // to null and fetches the resource as if the header were never sent, so accepting
            // the miscased form told the operator a protection was on while it was off.
            // cite(Fetch § 3.7): "Cross-Origin-Resource-Policy = %s"same-origin" / %s"same-site" / %s"cross-origin" ; case-sensitive"
            // cite(Fetch § 3.7): "If policy is neither `same-origin`, `same-site`, nor `cross-origin`, then set policy to null."
            if val == "same-site" || val == "same-origin" || val == "cross-origin" {
                return None;
            }

            Some(ctx.report_with(
                &CROSS_ORIGIN_RESOURCE_POLICY_INVALID,
                format!(
                    "Cross-Origin-Resource-Policy contains unsupported value: '{}', which is none of same-origin, same-site and cross-origin compared as written: {UNPROTECTED}",
                    crate::helpers::shown::shown_in_finding(val)
                ),
            ))
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CrossOriginResourcePolicyValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    use crate::test_helpers::make_test_transaction;

    #[rstest]
    #[case(Some("same-site"), false)]
    #[case(Some("same-origin"), false)]
    #[case(Some("cross-origin"), false)]
    // Surrounding whitespace is still stripped, but the token itself is case-sensitive:
    // a user agent sets `SAME-ORIGIN` to null and serves the resource unprotected, so
    // calling it valid would report a protection that is not there.
    #[case(Some(" same-origin "), false)]
    // invalid
    #[case(Some(" SAME-ORIGIN "), true)]
    #[case(Some("Same-Origin"), true)]
    #[case(Some(""), true)]
    #[case(Some("other"), true)]
    #[case(Some("same-origin, cross-origin"), true)]
    fn check_values(#[case] val: Option<&str>, #[case] expect_violation: bool) {
        let rule = CrossOriginResourcePolicyValid;
        let mut tx = make_test_transaction();
        if let Some(v) = val {
            tx = crate::test_helpers::make_test_transaction_with_response(
                200,
                &[("cross-origin-resource-policy", v)],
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

    #[test]
    fn no_response_no_violation() {
        let rule = CrossOriginResourcePolicyValid;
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

        let rule = CrossOriginResourcePolicyValid;
        let mut tx = make_test_transaction();
        let mut hdrs = make_headers_from_pairs(&[("cross-origin-resource-policy", "same-site")]);
        hdrs.append(
            "cross-origin-resource-policy",
            HeaderValue::from_static("cross-origin"),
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
        // The joined value is no policy, so the finding says what that costs.
        let message = v.unwrap().message;
        assert!(
            message.contains("'same-site, cross-origin'")
                && message.contains("allowed to load from any origin"),
            "{message}"
        );
    }

    #[test]
    fn an_obs_text_octet_is_a_value_none_of_them_spell() {
        use crate::test_helpers::make_headers_from_pairs;
        use hyper::header::HeaderValue;

        let rule = CrossOriginResourcePolicyValid;
        let mut tx = make_test_transaction();
        let mut hdrs = make_headers_from_pairs(&[("cross-origin-resource-policy", "same-site")]);
        hdrs.insert(
            "cross-origin-resource-policy",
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
        assert!(v
            .expect("a finding")
            .message
            .starts_with("Cross-Origin-Resource-Policy contains unsupported value: 'ÿ',"));
    }

    #[test]
    fn needs_a_response() {
        let rule = CrossOriginResourcePolicyValid;
        assert!(rule.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let rule = CrossOriginResourcePolicyValid;
        let mut cfg = crate::config::Config::default();
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(true));
        cfg.rules.insert(
            "cross_origin_resource_policy_valid".into(),
            toml::Value::Table(table),
        );

        rule.prepare(&cfg)?;
        Ok(())
    }

    #[test]
    fn trailing_whitespace_is_accepted() {
        let rule = CrossOriginResourcePolicyValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-resource-policy", "same-origin ")],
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
        let rule = CrossOriginResourcePolicyValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-resource-policy", "other")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .unwrap();
        assert!(v.message.contains("unsupported value"));
        assert!(v.message.contains("other"));
    }

    #[test]
    fn comma_list_reports_single_value_message() {
        let rule = CrossOriginResourcePolicyValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-resource-policy", "same-origin, cross-origin")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .unwrap();
        assert!(
            v.message.contains("'same-origin, cross-origin', a list"),
            "{}",
            v.message
        );
    }

    /// Each of the three shapes that set the policy to null says which it was.
    #[rstest::rstest]
    #[case::empty("", "is empty")]
    #[case::list("same-origin, same-site", "'same-origin, same-site', a list")]
    #[case::miscased("SAME-ORIGIN", "unsupported value: 'SAME-ORIGIN'")]
    fn the_null_policy_names_its_value(#[case] value: &str, #[case] said: &str) {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cross-origin-resource-policy", value)],
        );
        let v = crate::test_helpers::run_rule(
            &CrossOriginResourcePolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cross_origin_resource_policy_valid",
            ]),
        )
        .expect("a finding");
        assert_eq!(v.violation, "cross_origin_resource_policy_invalid");
        assert!(v.message.contains(said), "{}", v.message);
        assert!(v.message.contains("policy to null"), "{}", v.message);
    }
}
