// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::clear_site_data::{CLEAR_SITE_DATA_3_1, CLEAR_SITE_DATA_MEMBER_MALFORMED};
use crate::violations::list::{
    LIST_MEMBER_EMPTY, LIST_MEMBER_MISSING, RFC_9110_5_6_1_1, RFC_9110_5_6_1_2,
};
use crate::violations::ViolationDef;

static DECLARED: &[&ViolationDef] = &[
    &CLEAR_SITE_DATA_MEMBER_MALFORMED,
    &crate::violations::clear_site_data::CLEAR_SITE_DATA_TYPE_CASE_INVALID,
    &LIST_MEMBER_EMPTY,
    &LIST_MEMBER_MISSING,
];

/// The types § 4.1 switches on, as written.
// cite(Clear-Site-Data § 4.1): "For each type in header, execute the first matching statement, if any, switching on type:"
const TYPES: [&str; 5] = [
    "\"cache\"",
    "\"cookies\"",
    "\"storage\"",
    "\"executionContexts\"",
    "\"*\"",
];

/// A `Clear-Site-Data` response header read for the grammar its § 3.1 writes.
pub struct ClearSiteDataValid;

impl RuleMeta for ClearSiteDataValid {
    fn id(&self) -> &'static str {
        "clear_site_data_valid"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("Clear-Site-Data Members Are Quoted")
    }

    fn description(&self) -> &'static str {
        "Reads each member of a `Clear-Site-Data` response header against the grammar Clear Site Data §3.1 writes: `Clear-Site-Data = 1#( quoted-string )`. §4.1's parser compares every member with its quotes — `\"cache\"`, `\"cookies\"`, `\"storage\"`, `\"executionContexts\"`, `\"*\"` — so a type written bare (`cache`) or inside parentheses matches nothing, and the user agent clears nothing for it while the field reads as though it asked. Each such member is reported, with the quoted form to write.\n\n**What this rule does not decide.** A comma with nothing beside it is `list_member_empty`, once for the field. Which types a `quoted-string` names is not judged, except one §4.1 knows written in another case (`\"Cache\"`), which matches nothing as a bare type does and is reported at `warn`: §3.1 has a user agent ignore an unknown type, and future versions may define more. Whether the field should be sent at all is `clear_site_data_present`'s heuristic.\n\n**Renamed after v0.1.0.** This rule was `clear_site_data_syntax_valid`; the catalogue keeps no alias, so a configuration still naming that id is refused at startup and takes `[rules.clear_site_data_valid]` instead."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            CLEAR_SITE_DATA_3_1,
            crate::violations::clear_site_data::CLEAR_SITE_DATA_4_1,
            RFC_9110_5_6_1_1,
            RFC_9110_5_6_1_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// A response header, written by the server asking the user agent to clear.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nClear-Site-Data: \"cache\", \"cookies\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a type written bare, which no user agent matches)"),
                snippet: "HTTP/1.1 200 OK\nClear-Site-Data: cache, cookies",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a known type in another case, which a user agent matches as written and so clears nothing for"),
                snippet: "HTTP/1.1 200 OK\nClear-Site-Data: \"Cache\"",
            },
        ]
    }
}

impl Rule for ClearSiteDataValid {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let Some(value) = tx.response.as_ref().and_then(|r| {
            crate::helpers::headers::combined_field_value_as_written(&r.headers, "clear-site-data")
        }) else {
            return Vec::new();
        };
        let members = crate::helpers::list::split_commas_respecting_quotes(&value);
        // A value naming no type at all -- empty, or commas alone -- is the
        // list's floor and not a gap in it: there is no comma beside a member
        // to blame, and what an operator repairs is the type that is missing.
        // § 4.1 walks the types the field names, so a user agent clears nothing.
        // cite(RFC 9110 § 5.6.1.2): "Empty elements do not contribute to the count of elements present."
        if members
            .iter()
            .all(|m| crate::helpers::headers::trim_ows(m).is_empty())
        {
            return vec![ctx.report_with(
                &LIST_MEMBER_MISSING,
                format!(
                    "Clear-Site-Data is `1#( quoted-string )` and names no type, so a user agent \
                     clears nothing for it; the response's field lines combine to '{}'",
                    crate::helpers::shown::shown_in_finding(&value)
                ),
            )];
        }
        // A comma with nothing beside it, once for the field however many gaps
        // it holds: the list is `1#`, and § 5.6.1.1's MUST NOT is the shared
        // entry's sentence.
        let mut out: Vec<Violation> = members
            .iter()
            .any(|m| crate::helpers::headers::trim_ows(m).is_empty())
            .then(|| {
                ctx.report_with(
                    &LIST_MEMBER_EMPTY,
                    format!(
                        "Clear-Site-Data '{}' holds an empty list element: every position in `1#( quoted-string )` names a type, and a comma with nothing beside it names none",
                        crate::helpers::shown::shown_in_finding(&value)
                    ),
                )
            })
            .into_iter()
            .collect();
        // cite(Clear-Site-Data § 3.1): "Clear-Site-Data = 1#( quoted-string )"
        // cite(Clear-Site-Data § 4.1): "For each type in header, execute the first matching statement, if any, switching on type:"
        out.extend(members
            .into_iter()
            .map(crate::helpers::headers::trim_ows)
            .filter(|m| !m.is_empty())
            .filter(|m| crate::helpers::quoted_string::check_quoted_string(m).is_err())
            .map(|m| {
                let shown = crate::helpers::shown::shown_in_finding(m);
                let repair = if crate::helpers::token::find_invalid_token_char(m).is_none() {
                    format!(": write \"{shown}\"")
                } else {
                    String::new()
                };
                ctx.report_with(
                    &CLEAR_SITE_DATA_MEMBER_MALFORMED,
                    format!(
                        "Clear-Site-Data member '{shown}' is no quoted-string, where Clear Site Data \u{a7}3.1 writes every member as one and \u{a7}4.1 matches each with its quotes, so a user agent clears nothing for it{repair}"
                    ),
                )
            }));
        // A known type in another case matches nothing, as a bare one does;
        // a type no case of a known one spells is left alone, since future
        // versions may define it.
        out.extend(
            crate::helpers::list::split_commas_respecting_quotes(&value)
                .into_iter()
                .map(crate::helpers::headers::trim_ows)
                .filter_map(|m| {
                    let known = TYPES
                        .iter()
                        .find(|t| t.eq_ignore_ascii_case(m) && **t != m)?;
                    Some(ctx.report_with(
                        &crate::violations::clear_site_data::CLEAR_SITE_DATA_TYPE_CASE_INVALID,
                        format!(
                            "Clear-Site-Data member {} is the type {known} in another case, and Clear Site Data \u{a7}4.1 matches each type as written, so a user agent clears nothing for it: write {known}",
                            crate::helpers::shown::shown_in_finding(m)
                        ),
                    ))
                }),
        );
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ClearSiteDataValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn run(value: &str) -> Vec<Violation> {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("clear-site-data", value)],
        );
        crate::test_helpers::run_rule_all(
            &ClearSiteDataValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&ClearSiteDataValid),
        )
    }

    /// § 4.1 matches each type as written, so a known type in another case
    /// is reported and an unknown type, which a later version may define, is
    /// not.
    #[rstest::rstest]
    #[case::cache(r#""Cache""#, 1)]
    #[case::contexts(r#""executioncontexts", "cookies""#, 1)]
    #[case::exact(r#""cache", "executionContexts", "*""#, 0)]
    #[case::unknown(r#""prefetchCache""#, 0)]
    fn a_known_type_in_another_case_is_reported(#[case] value: &str, #[case] expected: usize) {
        let v: Vec<_> = run(value)
            .into_iter()
            .filter(|v| v.violation == "clear_site_data_type_case_invalid")
            .collect();
        assert_eq!(v.len(), expected, "{value}: {v:?}");
    }

    #[rstest]
    #[case::quoted("\"cache\", \"cookies\"", 0)]
    #[case::wildcard("\"*\"", 0)]
    #[case::unknown_type_unread("\"future-type\"", 0)]
    #[case::bare("cache", 1)]
    #[case::two_bare("cache, cookies", 2)]
    #[case::one_of_two("\"cache\", cookies", 1)]
    #[case::parenthesised("(\"cache\")", 1)]
    #[case::unterminated("\"cache", 1)]
    #[case::doubled_comma("\"cache\",, \"cookies\"", 1)]
    #[case::trailing_comma("\"cache\", \"cookies\",", 1)]
    fn every_member_is_a_quoted_string(#[case] value: &str, #[case] n: usize) {
        let found = run(value);
        assert_eq!(found.len(), n, "{value}: {found:?}");
        assert!(found
            .iter()
            .all(|v| v.violation == "clear_site_data_member_malformed"
                || v.violation == "list_member_empty"));
    }

    /// A value naming no type is the list's floor, not a comma beside a member:
    /// one `list_member_missing`, and no `list_member_empty` beside it.
    #[rstest]
    #[case::empty("")]
    #[case::commas(" , ,")]
    fn a_value_naming_no_type_is_a_missing_member(#[case] value: &str) {
        let found = run(value);
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, ["list_member_missing"], "{value:?}");
        assert!(
            found[0].message.contains("clears nothing"),
            "{}",
            found[0].message
        );
    }

    #[test]
    fn a_bare_type_is_told_its_quoted_form() {
        let found = run("cache");
        assert!(
            found[0].message.contains("write \"cache\""),
            "{}",
            found[0].message
        );
    }
}
