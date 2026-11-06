// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::sec_fetch::{
    FETCH_METADATA_2_2, SEC_FETCH_MODE_VALUE_INVALID, SEC_FETCH_VALUE_EMPTY,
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
    &SEC_FETCH_MODE_VALUE_INVALID,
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

/// `Sec-Fetch-Mode` header must be one of the canonical values listed in
/// the Fetch Metadata spec: `cors`, `no-cors`, `same-origin`, `navigate`, or `websocket`.
/// The match is exact: modes are lowercase tokens and the structured-field
/// token carries no case folding; token syntax is validated.
pub struct SecFetchModeValueValid;

// Every reference this rule names lives on the subject it reports through and
// is imported back for `specifications()`, so a def's citation and the rule's
// documented reading are the same value rather than two copies of it.

impl RuleMeta for SecFetchModeValueValid {
    fn id(&self) -> &'static str {
        "sec_fetch_mode_value_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Requests that include the `Sec-Fetch-Mode` request header must carry a request mode: Fetch Metadata sets the field to the request's mode, and Fetch defines six — `cors`, `no-cors`, `same-origin`, `navigate`, `websocket` and `webtransport` (Fetch Metadata's own list, which it says the valid values \"include\", stops at the fifth). This rule validates the header token syntax and that the value is exactly one of the accepted identifiers — modes are lowercase tokens and structured-field tokens carry no case folding, so `CORS` is not a valid value. Multiple header fields (repeated `Sec-Fetch-Mode`) are treated as a violation (possible header injection) and will be flagged."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            FETCH_METADATA_2_2,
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
                snippet: "Sec-Fetch-Mode: cors",
            },
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "Sec-Fetch-Mode: navigate",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "Sec-Fetch-Mode: invalid",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "Sec-Fetch-Mode:",
            },
        ]
    }
}

impl Rule for SecFetchModeValueValid {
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
            // cite(Fetch Metadata § 2.2): "HTTP request header exposes a request’s mode to a server"
            let headers = &tx.request.headers;
            let count = headers.get_all("sec-fetch-mode").iter().count();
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
                        "Sec-Fetch-Mode",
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
                .get_all("sec-fetch-mode")
                .iter()
                .next()
                .expect("a field line, since the count above is one");
            let line = crate::helpers::headers::field_line_as_written(hv);
            let val = crate::helpers::headers::trim_ows(&line);

            // An empty value cannot be a token.
            // cite(Fetch Metadata § 2.1): "It is a Structured Field whose value MUST be a token."
            if val.is_empty() {
                return Some(ctx.report_with(
                    &SEC_FETCH_VALUE_EMPTY,
                    format!(
                        "Sec-Fetch-Mode header is empty{}",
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
            // cite(Fetch Metadata § 2.1): "It is a Structured Field whose value MUST be a token."
            if let Some(reason) = crate::helpers::structured_fields::sf_token_refusal(val) {
                return Some(ctx.report_with(
                    &SEC_FETCH_VALUE_MALFORMED,
                    format!(
                        "Sec-Fetch-Mode value '{}' is no Structured Field token: {reason}{}{}",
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
                        "Sec-Fetch-Mode header carries a parameter that does not parse: {}{}",
                        defect.message,
                        crate::violations::sec_fetch::SEC_FETCH_VALUE_IGNORED_WORDING
                    ),
                ));
            }

            // The spec tells servers to ignore unknown values for forward compatibility;
            // this rule lints the sender, where an unknown value means a non-conforming
            // (or non-browser) origin of the header, so it flags instead.
            // cite(Fetch Metadata § 2.1): "In order to support forward-compatibility with as-yet-unknown request types, servers SHOULD ignore this header if it contains an invalid value."
            // cite(Fetch Metadata § 2.2): "Valid Sec-Fetch-Mode values include "cors", "navigate", "no-cors", "same-origin", and "websocket"."
            //
            // "Include" is not "are": the field is set to the request's mode, and Fetch,
            // which defines the modes, has one more than that list. A browser opening a
            // WebTransport session sends it.
            // cite(Fetch Metadata § 2.2): "Set header’s value to r’s mode."
            // cite(Fetch § 2.2.5): "A request has an associated mode, which is "same-origin", "cors", "no-cors", "navigate", "websocket", or "webtransport"."
            match val {
                v if VALUES.contains(&v) => None,
                _ => Some(ctx.report_with(
                    &SEC_FETCH_MODE_VALUE_INVALID,
                    format!(
                        "Unrecognized Sec-Fetch-Mode value: '{}'{}{}",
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
const VALUES: &[&str] = &[
    "cors",
    "no-cors",
    "same-origin",
    "navigate",
    "websocket",
    "webtransport",
];

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &SecFetchModeValueValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case(Some("cors"), false)]
    // An Item carries parameters its field never names (RFC 9651 § 2.3), so the
    // token is what precedes the first `;` outside a String and a comma or a
    // semicolon inside the String is data; only a parameter that is not one is
    // reported, and a value that opens on its `;` has no token at all.
    #[case(Some("cors;x=\"a, b;c\""), false)]
    #[case(Some("cors;X=1"), true)]
    #[case(Some(";x=1"), true)]
    #[case(Some("no-cors"), false)]
    #[case(Some("same-origin"), false)]
    #[case(Some("navigate"), false)]
    #[case(Some("websocket"), false)]
    #[case(Some("webtransport"), false)]
    #[case(Some("CORS"), true)] // modes are lowercase; the match is exact
    #[case(Some(""), true)]
    #[case(Some("invalid"), true)]
    #[case(None, false)]
    fn sec_fetch_mode_cases(#[case] header: Option<&str>, #[case] expect_violation: bool) {
        let rule = SecFetchModeValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_mode_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        if let Some(v) = header {
            tx.request.headers =
                crate::test_helpers::make_headers_from_pairs(&[("sec-fetch-mode", v)]);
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

        let rule = SecFetchModeValueValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = HeaderMap::new();
        let bad = HeaderValue::from_bytes(&[0xff]).expect("should construct non-utf8 header");
        hm.insert("sec-fetch-mode", bad);
        tx.request.headers = hm;

        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_mode_value_valid",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            v.expect("a finding").message,
            format!(
                "Sec-Fetch-Mode value 'ÿ' is no Structured Field token: an sf-token begins with a letter or '*', and this one begins with 0xFF{}",
                crate::violations::sec_fetch::SEC_FETCH_VALUE_IGNORED_WORDING
            )
        );
    }

    #[test]
    fn invalid_token_char_reports_violation() {
        let rule = SecFetchModeValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_mode_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("sec-fetch-mode", "b@d")]);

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
    fn multiple_header_fields_reports_violation() {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;

        let rule = SecFetchModeValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_mode_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = HeaderMap::new();
        hm.append("sec-fetch-mode", HeaderValue::from_static("cors"));
        hm.append("sec-fetch-mode", HeaderValue::from_static("invalid"));
        tx.request.headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("Sec-Fetch-Mode is written on"));
    }

    #[test]
    fn multiple_header_fields_both_valid_reports_violation() {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;

        let rule = SecFetchModeValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_mode_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = HeaderMap::new();
        hm.append("sec-fetch-mode", HeaderValue::from_static("cors"));
        hm.append("sec-fetch-mode", HeaderValue::from_static("navigate"));
        tx.request.headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("Sec-Fetch-Mode is written on"));
    }

    #[test]
    fn multiple_header_fields_both_invalid_reports_violation() {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;

        let rule = SecFetchModeValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_mode_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = HeaderMap::new();
        hm.append("sec-fetch-mode", HeaderValue::from_static("bad1"));
        hm.append("sec-fetch-mode", HeaderValue::from_static("bad2"));
        tx.request.headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("Sec-Fetch-Mode is written on"));
    }

    #[test]
    fn whitespace_around_value_is_accepted() {
        let rule = SecFetchModeValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_mode_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("sec-fetch-mode", " same-origin ")]);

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
    fn message_and_id() {
        let rule = SecFetchModeValueValid;
        assert_eq!(rule.id(), "sec_fetch_mode_value_valid");
        assert!(!rule.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "sec_fetch_mode_value_valid");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// The value is RFC 9651's `sf-token`, so the alphabet depends on the
    /// position: a Token holding `/` or `:` past its first character is one,
    /// and names no value the closed set has; a value whose first character
    /// is not ALPHA or `*` is no Token, though RFC 9110's `tchar` admits it.
    #[rstest]
    #[case("cors/x", "sec_fetch_mode_value_invalid")]
    #[case("navigate:x", "sec_fetch_mode_value_invalid")]
    #[case(".cors", "sec_fetch_value_malformed")]
    #[case("1cors", "sec_fetch_value_malformed")]
    fn the_value_is_read_as_an_sf_token(#[case] value: &str, #[case] id: &str) {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("sec-fetch-mode", value)]);
        let v = crate::test_helpers::run_rule(
            &SecFetchModeValueValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "sec_fetch_mode_value_valid",
            ]),
        )
        .expect("a finding");
        assert_eq!(v.violation, id, "{value}");
    }
}
