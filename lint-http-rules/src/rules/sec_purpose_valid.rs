// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::shown::shown_in_finding;
use crate::helpers::structured_fields::{bare_item_type, item_bare};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::sec_purpose::{FETCH_3_8, SEC_PURPOSE_VALUE_INVALID};
use crate::violations::ViolationDef;

/// One entry: the type of the Item. Whether the field parses as an Item is
/// `structured_headers_valid`'s.
static DECLARED: &[&ViolationDef] = &[&SEC_PURPOSE_VALUE_INVALID];

/// A `Sec-Purpose` request header read for the type Fetch § 3.8 gives it.
pub struct SecPurposeValid;

impl RuleMeta for SecPurposeValid {
    fn id(&self) -> &'static str {
        "sec_purpose_valid"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("Sec-Purpose Is a Token")
    }

    fn description(&self) -> &'static str {
        "Reads a `Sec-Purpose` request header for the type Fetch §3.8 gives it: \"a structured header whose value must be a token\". Fetch writes its keywords in lower case, as the Infra Standard it depends on has every WHATWG document do, so the sentence binds the user agent sending the request. A value that parses as an Item of another type — `\"prefetch\"` written as a String, a number, a Boolean — is reported, with the Token to write.\n\n**What this rule does not decide.** Whether the field parses as an Item is `structured_headers_valid`'s finding, and a field that does not parse is not read here; neither is a field written on two lines, which is that rule's too. Which Token is written is not judged: §3.8 says the sole token defined is `prefetch` and attaches no keyword to it. Parameters on the Item are not read, since §3.8 defines none."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[FETCH_3_8]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// A request header, set by the user agent that makes the prefetch.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "GET /next HTTP/1.1\nSec-Purpose: prefetch",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("the defined token written as a String"),
                snippet: "GET /next HTTP/1.1\nSec-Purpose: \"prefetch\"",
            },
        ]
    }
}

impl Rule for SecPurposeValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // One line: a second is `structured_headers_valid`'s, which reads an
        // Item written twice as the field it is not.
        let mut lines = tx.request.headers.get_all("sec-purpose").iter();
        let (Some(hv), None) = (lines.next(), lines.next()) else {
            return Vec::new();
        };
        let line = crate::helpers::headers::field_line_as_written(hv);
        if crate::helpers::structured_fields::parse_item(crate::helpers::headers::trim_ows(&line))
            .is_some()
        {
            return Vec::new();
        }
        let Some(bare) = item_bare(&line) else {
            return Vec::new();
        };
        // cite(Fetch § 3.8): "The `Sec-Purpose` header field is a structured header whose value must be a token."
        let kind = bare_item_type(bare);
        if kind == Some("Token") {
            return Vec::new();
        }
        let shown = shown_in_finding(bare);
        let repair = bare
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .filter(|v| crate::helpers::structured_fields::is_valid_token_like(v))
            .map(|v| format!(": write Sec-Purpose: {}", shown_in_finding(v)))
            .unwrap_or_else(|| ": write a Token, as Sec-Purpose: prefetch".to_string());
        vec![ctx.report_with(
            &SEC_PURPOSE_VALUE_INVALID,
            format!(
                "Sec-Purpose is the {} {shown}, where Fetch \u{a7}3.8 has the field be a structured header whose value must be a token{repair}",
                kind.unwrap_or("item"),
            ),
        )]
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &SecPurposeValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn run(lines: &[&str]) -> Vec<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(
            &lines
                .iter()
                .map(|l| ("sec-purpose", *l))
                .collect::<Vec<_>>(),
        );
        crate::test_helpers::run_rule_all(
            &SecPurposeValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&SecPurposeValid),
        )
    }

    #[rstest]
    #[case::prefetch("prefetch", None)]
    #[case::prefetch_prerender("prefetch;prerender", None)]
    #[case::another_token("prerender", None)]
    #[case::string("\"prefetch\"", Some("write Sec-Purpose: prefetch"))]
    #[case::integer("1", Some("the Integer 1"))]
    #[case::boolean("?1", Some("the Boolean ?1"))]
    #[case::string_with_parameter("\"prefetch\";x", Some("the String"))]
    fn the_item_is_a_token(#[case] value: &str, #[case] said: Option<&str>) {
        let found = run(&[value]);
        match said {
            None => assert!(found.is_empty(), "{value}: {found:?}"),
            Some(words) => {
                assert_eq!(found.len(), 1, "{value}: {found:?}");
                assert_eq!(found[0].violation, "sec_purpose_value_invalid");
                assert!(found[0].message.contains(words), "{}", found[0].message);
            }
        }
    }

    /// A field that does not parse as an Item, or is written twice, is the
    /// Structured Fields reader's.
    #[rstest]
    #[case(&["prefetch, prerender"])]
    #[case(&["\"unterminated"])]
    #[case(&["prefetch", "prefetch"])]
    fn what_the_structured_fields_reader_owns_is_not_read(#[case] lines: &[&str]) {
        assert!(run(lines).is_empty(), "{lines:?}");
    }

    /// The published examples, under the configuration that ships beside them.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::Compliance;
        for ex in SecPurposeValid.examples() {
            let value = ex
                .snippet
                .lines()
                .find_map(|l| l.strip_prefix("Sec-Purpose: "))
                .expect("each example writes the field");
            let found = run(&[value]);
            match ex.compliance {
                Compliance::Compliant => assert!(found.is_empty(), "{value}: {found:?}"),
                Compliance::NonCompliant => assert!(!found.is_empty(), "{value}"),
            }
        }
    }
}
