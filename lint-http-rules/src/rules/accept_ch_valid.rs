// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::shown::shown_in_finding;
use crate::helpers::structured_fields::{bare_item_type, split_commas_outside_quotes, split_item};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::accept_ch::{ACCEPT_CH_MEMBER_INVALID, RFC_8942_3_1};
use crate::violations::ViolationDef;

/// One entry: the type of a member. Whether the field parses as a List is
/// `structured_headers_valid`'s.
static DECLARED: &[&ViolationDef] = &[&ACCEPT_CH_MEMBER_INVALID];

/// An `Accept-CH` response header read for the members RFC 8942 § 3.1 gives
/// it.
pub struct AcceptChValid;

impl RuleMeta for AcceptChValid {
    fn id(&self) -> &'static str {
        "accept_ch_valid"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("Accept-CH Members Are Tokens")
    }

    fn description(&self) -> &'static str {
        "Reads each member of an `Accept-CH` response header for the type RFC 8942 §3.1 gives it: \"Its value MUST be an sf-list (Section 3.1 of [RFC8941]) whose members are Tokens\". A member of another type — a hint written as a String, an Inner List of hints, a number — is reported, with the Token to write, since a user agent matching the members against the hints it knows finds none there.\n\n**What this rule does not decide.** Whether the field parses as a List is `structured_headers_valid`'s finding, and a field that does not parse is not read here. Whether a Token names a hint any document defines is not read, and neither is §3.1's sentence that a user agent ignores the opt-in over a transport that is not secure."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_8942_3_1]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// A response header: the server opts in to the hints it names.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nAccept-CH: Sec-CH-UA-Model, Sec-CH-UA-Platform-Version",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a hint written as a String"),
                snippet: "HTTP/1.1 200 OK\nAccept-CH: Sec-CH-UA-Platform, \"Sec-CH-UA-Model\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("hints grouped in an Inner List"),
                snippet: "HTTP/1.1 200 OK\nAccept-CH: (Sec-CH-UA-Platform Sec-CH-UA-Model)",
            },
        ]
    }
}

impl Rule for AcceptChValid {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let Some(resp) = tx.response.as_ref() else {
            return Vec::new();
        };
        // A List is a structure over the whole field, so the lines are joined
        // before it is parsed, as RFC 9651 § 4.2 has a parser do.
        // cite(RFC 9651 § 4.2): "When generating input_bytes, parsers MUST combine all field lines in the same section (header or trailer) that case-insensitively match the field name into one comma-separated field-value, as per Section 5.2 of [HTTP]; this assures that the entire field value is processed correctly."
        let Some(value) =
            crate::helpers::headers::combined_field_value_as_written(&resp.headers, "accept-ch")
        else {
            return Vec::new();
        };
        if crate::helpers::structured_fields::parse_list(&value).is_some() {
            return Vec::new();
        }
        let mut out = Vec::new();
        // cite(RFC 8942 § 3.1): "Its value MUST be an sf-list (Section 3.1 of [RFC8941]) whose members are Tokens (Section 3.3.4 of [RFC8941])."
        for member in split_commas_outside_quotes(&value) {
            let member = crate::helpers::headers::trim_ows(member);
            if member.is_empty() {
                continue;
            }
            let (bare, kind) = if member.starts_with('(') {
                (
                    member.find(')').map_or(member, |at| &member[..=at]),
                    Some("Inner List"),
                )
            } else {
                let bare = split_item(member).0;
                (bare, bare_item_type(bare))
            };
            if kind == Some("Token") {
                continue;
            }
            let shown = shown_in_finding(bare);
            let repair = match bare.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
                Some(inner) if crate::helpers::structured_fields::is_valid_token_like(inner) => {
                    format!(": write it as the Token {}", shown_in_finding(inner))
                }
                _ if kind == Some("Inner List") => {
                    ": write each hint as a member of its own, separated by commas".to_string()
                }
                _ => String::new(),
            };
            out.push(ctx.report_with(
                &ACCEPT_CH_MEMBER_INVALID,
                format!(
                    "Accept-CH writes the {} {shown} as a member, where RFC 8942 \u{a7}3.1 has every member be a Token naming a hint{repair}",
                    kind.unwrap_or("item"),
                ),
            ));
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &AcceptChValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn run(value: &str) -> Vec<Violation> {
        let tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("accept-ch", value)]);
        crate::test_helpers::run_rule_all(
            &AcceptChValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&AcceptChValid),
        )
    }

    #[rstest]
    #[case::rfc_example("Sec-CH-Example, Sec-CH-Example-2", 0)]
    #[case::one("Sec-CH-UA-Model", 0)]
    #[case::with_parameter("Sec-CH-UA-Model;x=1", 0)]
    #[case::empty_field("", 0)]
    #[case::string("Sec-CH-UA-Platform, \"Sec-CH-UA-Model\"", 1)]
    #[case::inner_list("Sec-CH-UA-Platform, (Sec-CH-UA)", 1)]
    #[case::only_inner_list("(Sec-CH-UA-Platform)", 1)]
    #[case::integer("1", 1)]
    #[case::two("\"a\", \"b\"", 2)]
    fn every_member_is_a_token(#[case] value: &str, #[case] n: usize) {
        let found = run(value);
        assert_eq!(found.len(), n, "{value}: {found:?}");
        assert!(found
            .iter()
            .all(|v| v.violation == "accept_ch_member_invalid"));
    }

    /// The finding names the member and what to write.
    #[rstest]
    #[case("\"Sec-CH-UA-Model\"", &["String \"Sec-CH-UA-Model\"", "write it as the Token Sec-CH-UA-Model"])]
    #[case("(Sec-CH-UA)", &["Inner List (Sec-CH-UA)", "a member of its own"])]
    fn the_finding_names_what_to_write(#[case] value: &str, #[case] said: &[&str]) {
        let found = run(value);
        let message = &found.first().expect("a finding").message;
        for s in said {
            assert!(message.contains(s), "{s:?} not in {message}");
        }
    }

    /// A field that does not parse as a List is `structured_headers_valid`'s.
    #[rstest]
    #[case("Sec-CH-UA,")]
    #[case("\"unterminated")]
    fn a_field_that_does_not_parse_is_not_read(#[case] value: &str) {
        assert!(run(value).is_empty(), "{value}");
    }

    /// The published examples, under the configuration that ships beside them.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::Compliance;
        for ex in AcceptChValid.examples() {
            let value = ex
                .snippet
                .lines()
                .find_map(|l| l.strip_prefix("Accept-CH: "))
                .expect("each example writes the field");
            let found = run(value);
            match ex.compliance {
                Compliance::Compliant => assert!(found.is_empty(), "{value}: {found:?}"),
                Compliance::NonCompliant => assert!(!found.is_empty(), "{value}"),
            }
        }
    }
}
