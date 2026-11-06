// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::sec_fetch::{
    FETCH_METADATA_2_3, SEC_FETCH_SITE_VALUE_INVALID, SEC_FETCH_VALUE_EMPTY,
    SEC_FETCH_VALUE_MALFORMED,
};
use crate::violations::structured_fields::RFC_9651_4_2_1_2;
use crate::violations::structured_fields::{
    structured_field_defect, RFC_9651_4_2_2, RFC_9651_4_2_3_1, RFC_9651_4_2_3_3,
    STRUCTURED_FIELD_KEY_MALFORMED, STRUCTURED_FIELD_MEMBER_EMPTY,
    STRUCTURED_FIELD_VALUE_MALFORMED,
};
use crate::violations::structured_fields::{
    STRUCTURED_FIELD_INNER_LIST_MALFORMED, STRUCTURED_FIELD_VALUE_EMPTY,
};
use crate::violations::ViolationDef;

/// The one entry a field with no list form always has available: its own
/// repetition. The value on each line here is measured by the checks below;
/// what § 5.3 forbids is there being two lines at all.
static DECLARED: &[&ViolationDef] = &[
    &FIELD_LINE_DUPLICATED,
    &SEC_FETCH_VALUE_EMPTY,
    &SEC_FETCH_VALUE_MALFORMED,
    &SEC_FETCH_SITE_VALUE_INVALID,
    &STRUCTURED_FIELD_MEMBER_EMPTY,
    &STRUCTURED_FIELD_KEY_MALFORMED,
    &STRUCTURED_FIELD_VALUE_MALFORMED,
    // Closure, not reach: a shared reader this rule calls can return the ids
    // below, and no value it reads arrives at them. Declared so an operator's
    // `[violations.<id>]` resolves against this rule rather than being dropped,
    // and so this list is not read as a claim about inputs. The narrowing:
    // STRUCTURED_FIELD_INNER_LIST_MALFORMED: The mapper is called only on
    //   split_item's parameter defect, which is parse_parameters' answer, and
    //   parse_parameters reads a parameter value with is_bare_item alone: an Inner
    //   List is a value no bare item derives (ValueMalformed), never an unterminated
    //   list.
    // STRUCTURED_FIELD_VALUE_EMPTY: Same caller: parse_parameters has no
    //   ValueEmpty site, and ';x=' reaches is_bare_item('') and answers
    //   ValueMalformed.
    &STRUCTURED_FIELD_INNER_LIST_MALFORMED,
    &STRUCTURED_FIELD_VALUE_EMPTY,
];

/// `Sec-Fetch-Site` header must be one of the canonical values listed in
/// the Fetch Metadata spec: `cross-site`, `same-origin`, `same-site`, or `none`.
/// The match is exact: the values are lowercase tokens and the
/// structured-field token carries no case folding; token syntax is validated.
pub struct SecFetchSiteValueValid;

// Every reference this rule names lives on the subject it reports through and
// is imported back for `specifications()`, so a def's citation and the rule's
// documented reading are the same value rather than two copies of it.

impl RuleMeta for SecFetchSiteValueValid {
    fn id(&self) -> &'static str {
        "sec_fetch_site_value_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Requests that include the `Sec-Fetch-Site` request header must use one of the canonical values defined by the Fetch Metadata specification: `cross-site`, `same-origin`, `same-site`, or `none`. This rule validates the header token syntax and that the value is exactly one of the accepted identifiers — the values are lowercase tokens and structured-field tokens carry no case folding, so `Same-Origin` is not a valid value. Multiple header fields (repeated `Sec-Fetch-Site`) are treated as a violation (possible header injection) and will be flagged."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            FETCH_METADATA_2_3,
            RFC_9110_5_3,
            RFC_9651_4_2_2,
            RFC_9651_4_2_3_3,
            RFC_9651_4_2_3_1,
            RFC_9651_4_2_1_2,
        ]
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
                label: None,
                snippet: "Sec-Fetch-Site: same-origin",
            },
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "Sec-Fetch-Site: cross-site",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "Sec-Fetch-Site: invalid",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "Sec-Fetch-Site:",
            },
        ]
    }
}

impl Rule for SecFetchSiteValueValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            // Sec-Fetch-* are request-sent headers; check only requests
            // cite(Fetch Metadata § 2.3): "HTTP request header exposes the relationship between a request initiator’s origin and its target’s origin"
            let headers = &tx.request.headers;
            let count = headers.get_all("sec-fetch-site").iter().count();
            if count == 0 {
                return None;
            }

            // A single structured-field item, never a list, so a sender may not repeat
            // the field.
            // cite(RFC 9110 § 5.3): "a sender MUST NOT generate multiple field lines with the same name in a message (whether in the headers or trailers) or append a field line when a field line of the same name already exists in the message, unless that field's definition allows multiple field line values to be recombined as a comma-separated list"
            if count > 1 {
                return Some(ctx.report_with(
                    &FIELD_LINE_DUPLICATED,
                    crate::helpers::structured_fields::repeated_item_field_sentence(
                        headers,
                        "Sec-Fetch-Site",
                        count,
                    ),
                ));
            }

            // Read as the octets the sender wrote. Every character an `sf-token`
            // generates is inside visible US-ASCII, so a value the string reader
            // refuses is a value the token check below refuses — and that check
            // can say which octet, where a verdict about the whole value could
            // only say that one was in there somewhere.
            let hv = headers
                .get_all("sec-fetch-site")
                .iter()
                .next()
                .expect("a field line, since the count above is one");
            let line = crate::helpers::headers::field_line_as_written(hv);
            let val = crate::helpers::headers::trim_ows(&line);

            // An empty value cannot be a token (§2.3 words it without the MUST its
            // sibling sections carry, but the constraint is the same).
            // cite(Fetch Metadata § 2.3): "It is a Structured Field whose value is a token."
            if val.is_empty() {
                return Some(ctx.report_with(
                    &SEC_FETCH_VALUE_EMPTY,
                    format!(
                        "Sec-Fetch-Site header is empty{}",
                        crate::violations::sec_fetch::SEC_FETCH_VALUE_IGNORED_WORDING
                    ),
                ));
            }

            // The field is an Item, so what follows the token at its first `;`
            // outside a String is the Item's parameters: none is defined for
            // this field, and RFC 9651 § 2.3 admits them anyway. The token is
            // what is left, and the parameters are judged after it, in the
            // order § 4.2.3 parses them. A value that opens on its `;` has no
            // token for them to follow, and the character check names that `;`.
            // cite(RFC 9651 § 2.3): "Fields that erroneously defined as another type (e.g., Integer) are assumed to be Items (i.e., they allow Parameters)."
            let written = val;
            let (val, parameters) =
                match crate::helpers::structured_fields::split_item_as_parsed(val) {
                    ("", _) => (val, None),
                    item => item,
                };

            // The bare item is RFC 9651's `sf-token`, not RFC 9110's `token`: it
            // begins with ALPHA or `*` and admits `:` and `/` past that. Read with
            // `tchar`, a Token holding `/` was called malformed and a value no
            // Token begins with reached the closed set below as an unknown one.
            // cite(Fetch Metadata § 2.3): "It is a Structured Field whose value is a token."
            if let Some(reason) = crate::helpers::structured_fields::sf_token_refusal(val) {
                return Some(ctx.report_with(
                    &SEC_FETCH_VALUE_MALFORMED,
                    format!(
                        "Sec-Fetch-Site value '{}' is no Structured Field token: {reason}{}{}",
                        crate::helpers::shown::shown_in_finding(written),
                        crate::violations::sec_fetch::written_otherwise(written, VALUES),
                        crate::violations::sec_fetch::SEC_FETCH_VALUE_IGNORED_WORDING
                    ),
                ));
            }

            if let Some(defect) = parameters {
                return Some(ctx.report_with(
                    structured_field_defect(defect.kind),
                    format!(
                        "Sec-Fetch-Site header carries a parameter that does not parse: {}{}",
                        defect.message,
                        crate::violations::sec_fetch::SEC_FETCH_VALUE_IGNORED_WORDING
                    ),
                ));
            }

            // The spec tells servers to ignore unknown values for forward compatibility;
            // this rule lints the sender, where an unknown value means a non-conforming
            // (or non-browser) origin of the header, so it flags instead.
            // cite(Fetch Metadata § 2.1): "In order to support forward-compatibility with as-yet-unknown request types, servers SHOULD ignore this header if it contains an invalid value."
            // cite(Fetch Metadata § 2.3): "Valid Sec-Fetch-Site values include "cross-site", "same-origin", "same-site", and "none"."
            match val {
                v if VALUES.contains(&v) => None,
                _ => Some(ctx.report_with(
                    &SEC_FETCH_SITE_VALUE_INVALID,
                    format!(
                        "Unrecognized Sec-Fetch-Site value: '{}'{}{}",
                        crate::helpers::shown::shown_in_finding(val),
                        crate::violations::sec_fetch::written_otherwise(val, VALUES),
                        crate::violations::sec_fetch::SEC_FETCH_VALUE_IGNORED_WORDING
                    ),
                )),
            }
        };
        Vec::from_iter(finding())
    }
}

/// The values the match below admits, kept as a list so a value spelling one
/// of them otherwise can be told which.
const VALUES: &[&str] = &["cross-site", "same-origin", "same-site", "none"];

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &SecFetchSiteValueValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case(Some("same-origin"), false)]
    // An Item carries parameters its field never names (RFC 9651 § 2.3), so the
    // token is what precedes the first `;` outside a String and a comma or a
    // semicolon inside the String is data; only a parameter that is not one is
    // reported, and a value that opens on its `;` has no token at all.
    #[case(Some("cross-site;x=\"a, b;c\""), false)]
    #[case(Some("cross-site;x=@"), true)]
    #[case(Some(";x=1"), true)]
    #[case(Some("same-site"), false)]
    #[case(Some("cross-site"), false)]
    #[case(Some("none"), false)]
    #[case(Some("Same-Origin"), true)] // the values are lowercase; the match is exact
    #[case(Some(""), true)]
    #[case(Some("invalid"), true)]
    #[case(None, false)]
    fn sec_fetch_site_cases(#[case] header: Option<&str>, #[case] expect_violation: bool) {
        let rule = SecFetchSiteValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_site_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        if let Some(v) = header {
            tx.request.headers =
                crate::test_helpers::make_headers_from_pairs(&[("sec-fetch-site", v)]);
        }

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(v.is_some(), "expected violation for header={:?}", header);
        } else {
            assert!(
                v.is_none(),
                "unexpected violation for header={:?}: {:?}",
                header,
                v
            );
        }
    }

    #[test]
    fn an_obs_text_octet_is_named_by_the_token_check() {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;

        let rule = SecFetchSiteValueValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = HeaderMap::new();
        let bad = HeaderValue::from_bytes(&[0xff]).expect("should construct non-utf8 header");
        hm.insert("sec-fetch-site", bad);
        tx.request.headers = hm;

        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_site_value_valid",
        ]);
        // get_header_str will return None for non-utf8 and this rule treats non-UTF8 as violation
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            v.expect("a finding").message,
            format!(
                "Sec-Fetch-Site value 'ÿ' is no Structured Field token: an sf-token begins with a letter or '*', and this one begins with 0xFF{}",
                crate::violations::sec_fetch::SEC_FETCH_VALUE_IGNORED_WORDING
            )
        );
    }

    #[test]
    fn invalid_token_char_reports_violation() {
        let rule = SecFetchSiteValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_site_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("sec-fetch-site", "b@d")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        let msg = v.unwrap().message;
        assert!(msg.contains("is no character an sf-token holds"));
    }

    #[test]
    fn whitespace_around_value_is_accepted() {
        let rule = SecFetchSiteValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_site_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("sec-fetch-site", " same-origin ")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(
            v.is_none(),
            "whitespace around token should be trimmed and accepted"
        );
    }

    #[test]
    fn multiple_header_fields_first_valid_second_invalid() {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;

        let rule = SecFetchSiteValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_site_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = HeaderMap::new();
        hm.append("sec-fetch-site", HeaderValue::from_static("same-origin"));
        hm.append("sec-fetch-site", HeaderValue::from_static("invalid"));
        tx.request.headers = hm;

        // Multiple header fields are always a violation (potential header injection)
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some(), "expected violation for multiple header fields");
        let msg = v.unwrap().message;
        assert!(
            msg.contains("Sec-Fetch-Site is written on"),
            "expected message to mention multiple headers, got: {}",
            msg
        );
    }

    #[test]
    fn multiple_header_fields_both_invalid_reports_violation() {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;

        let rule = SecFetchSiteValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_site_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = HeaderMap::new();
        hm.append("sec-fetch-site", HeaderValue::from_static("bad1"));
        hm.append("sec-fetch-site", HeaderValue::from_static("bad2"));
        tx.request.headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(
            v.is_some(),
            "expected violation when all header field values are invalid"
        );
    }

    #[test]
    fn multiple_header_fields_both_valid_reports_violation() {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;

        let rule = SecFetchSiteValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_site_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = HeaderMap::new();
        hm.append("sec-fetch-site", HeaderValue::from_static("same-origin"));
        hm.append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        tx.request.headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(
            v.is_some(),
            "expected violation when multiple valid header field values are present"
        );
    }

    #[test]
    fn message_and_id() {
        let rule = SecFetchSiteValueValid;
        assert_eq!(rule.id(), "sec_fetch_site_value_valid");
        assert!(!rule.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "sec_fetch_site_value_valid");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// The value is RFC 9651's `sf-token`, so the alphabet depends on the
    /// position: a Token holding `/` or `:` past its first character is one,
    /// and names no value the closed set has; a value whose first character
    /// is not ALPHA or `*` is no Token, though RFC 9110's `tchar` admits it.
    #[rstest]
    #[case("same-origin:x", "sec_fetch_site_value_invalid")]
    #[case("none/x", "sec_fetch_site_value_invalid")]
    #[case("-none", "sec_fetch_value_malformed")]
    #[case("9site", "sec_fetch_value_malformed")]
    fn the_value_is_read_as_an_sf_token(#[case] value: &str, #[case] id: &str) {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("sec-fetch-site", value)]);
        let v = crate::test_helpers::run_rule(
            &SecFetchSiteValueValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "sec_fetch_site_value_valid",
            ]),
        )
        .expect("a finding");
        assert_eq!(v.violation, id, "{value}");
    }
}
