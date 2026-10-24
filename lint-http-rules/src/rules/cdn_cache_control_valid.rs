// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cache_control::{
    RFC_9111_5_2_2_1, RFC_9111_5_2_2_4, RFC_9111_5_2_2_5, RFC_9111_5_2_2_7,
};
use crate::violations::cdn_cache_control::{CDN_CACHE_CONTROL_DIRECTIVE_INVALID, RFC_9213_2_1};
use crate::violations::ViolationDef;

/// One entry: the type a directive's value is written as, against the one its
/// definition infers. Whether the field parses is `structured_headers_valid`'s.
static DECLARED: &[&ViolationDef] = &[&CDN_CACHE_CONTROL_DIRECTIVE_INVALID];

/// The directives of a targeted field, read against the Structured Fields type
/// RFC 9213 § 2.1 infers for each from its `Cache-Control` definition.
pub struct CdnCacheControlValid;

/// What a directive's value may be, inferred from the section defining it.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Inferred {
    /// `delta-seconds = 1*DIGIT`: a non-negative Integer.
    DeltaSeconds,
    /// A directive defined with no argument: the Boolean true, which a member
    /// with no `=` already is.
    BooleanTrue,
    /// `no-cache` and `private`: the Boolean true, or a String listing the
    /// field names the directive is qualified by.
    BooleanTrueOrString,
}

/// The response directives whose definitions this crate cites, and what each
/// infers. RFC 9111 § 5.2.2's eleven less the two that take a field-name
/// argument are split by their argument syntax; RFC 5861's two take
/// `delta-seconds`, and RFC 8246's `immutable` takes none. A directive missing
/// from this table infers nothing the rule can read, and is not judged.
// cite(RFC 9111 § 5.2): "For the cache directives defined below, no argument is defined (nor allowed) unless stated otherwise."
const DIRECTIVES: &[(&str, Inferred)] = &[
    ("max-age", Inferred::DeltaSeconds),
    ("s-maxage", Inferred::DeltaSeconds),
    ("stale-while-revalidate", Inferred::DeltaSeconds),
    ("stale-if-error", Inferred::DeltaSeconds),
    ("must-revalidate", Inferred::BooleanTrue),
    ("must-understand", Inferred::BooleanTrue),
    ("no-store", Inferred::BooleanTrue),
    ("no-transform", Inferred::BooleanTrue),
    ("proxy-revalidate", Inferred::BooleanTrue),
    ("public", Inferred::BooleanTrue),
    ("immutable", Inferred::BooleanTrue),
    ("no-cache", Inferred::BooleanTrueOrString),
    ("private", Inferred::BooleanTrueOrString),
];

/// Whether a member's value text satisfies what its directive infers. A member
/// with no `=` is the Boolean true (RFC 9651 § 4.2.2).
fn satisfies(inferred: Inferred, value: Option<&str>) -> bool {
    use crate::helpers::structured_fields::{is_integer, is_quoted_string};
    let boolean_true = value.is_none_or(|v| v == "?1");
    match inferred {
        Inferred::DeltaSeconds => value.is_some_and(|v| is_integer(v) && !v.starts_with('-')),
        Inferred::BooleanTrue => boolean_true,
        Inferred::BooleanTrueOrString => boolean_true || value.is_some_and(is_quoted_string),
    }
}

/// What the sender wrote, named by its type, and what to write instead.
fn wording(key: &str, inferred: Inferred, value: Option<&str>) -> (String, String) {
    let shown = |v: &str| crate::helpers::shown::shown_in_finding(v);
    let written = match value {
        None => "with no value, the Boolean true".to_string(),
        Some(v) if v.starts_with('-') && crate::helpers::structured_fields::is_integer(v) => {
            format!("as the Integer {}, which is below zero", shown(v))
        }
        Some(v) => match crate::helpers::structured_fields::bare_item_type(v) {
            Some(kind) => format!("as the {kind} {}", shown(v)),
            None => format!("as {}", shown(v)),
        },
    };
    let repair = match inferred {
        Inferred::DeltaSeconds => {
            let digits = value
                .map(|v| v.trim_matches('"'))
                .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()));
            match digits {
                Some(d) => format!(
                    "a non-negative Integer: write {key}={}",
                    shown(d)
                ),
                None => format!("a non-negative Integer, a number of seconds: {key}=60"),
            }
        }
        Inferred::BooleanTrue => {
            format!("the Boolean true: write '{key}' alone")
        }
        Inferred::BooleanTrueOrString => match value {
            Some(v) if crate::helpers::structured_fields::is_valid_token_like(v) => format!(
                "the Boolean true or a String naming fields: write '{key}' alone, or {key}=\"{}\"",
                shown(v)
            ),
            _ => format!(
                "the Boolean true or a String naming fields: write '{key}' alone, or {key}=\"set-cookie\""
            ),
        },
    };
    (written, repair)
}

impl RuleMeta for CdnCacheControlValid {
    fn id(&self) -> &'static str {
        "cdn_cache_control_valid"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("CDN-Cache-Control Directive Values Typed")
    }

    fn description(&self) -> &'static str {
        "Reads each directive of a `CDN-Cache-Control` field against the Structured Fields type its `Cache-Control` definition infers.\n\n**RFC 9213 §2.1 maps every directive's value onto a type and binds the sender to it**: \"Implementations MUST NOT generate values that violate these inferred constraints on the cache directive's value.\" `max-age`, `s-maxage`, `stale-while-revalidate` and `stale-if-error` are `delta-seconds`, a non-negative Integer; a directive defined with no argument — `no-store`, `must-revalidate`, `public`, `immutable` and the rest — is the Boolean true, which a member written with no `=` already is; `no-cache` and `private` are the Boolean true or a String listing field names. So `max-age=\"3600\"`, `max-age=3600.0`, `no-store=1`, `no-store=?0` and `private=set-cookie` are each reported, with what was written and what to write.\n\n**Why it matters though the field parses.** Each of those values is a legal Dictionary member, so the field is read; §2.1's next sentence has a CDN not consume a value that violates its directive's type, so the directive is lost while the field still stands in for `Cache-Control` on the caches that read it.\n\n**What this rule does not decide.** Whether the field parses as a Dictionary is `structured_headers_valid`'s finding, and a field that does not parse is not read here. A directive no document this crate cites defines infers no type here, and is not judged. Parameters on a directive are ignored, as §2.1 has a cache ignore them. Only the registered `CDN-Cache-Control` is read: §2.4 forbids treating the `-Cache-Control` suffix as what makes a field a targeted one."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9213_2_1,
            RFC_9111_5_2_2_1,
            RFC_9111_5_2_2_4,
            RFC_9111_5_2_2_5,
            RFC_9111_5_2_2_7,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// RFC 9213 defines the field on a response: the origin tells the CDN in
    /// front of it how to cache what it sent.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nCDN-Cache-Control: max-age=3600, stale-while-revalidate=60, no-cache=\"set-cookie\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a lifetime written as a String is one a CDN does not consume"),
                snippet: "HTTP/1.1 200 OK\nCDN-Cache-Control: max-age=\"3600\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("no-store is the Boolean true, and `=1` makes it an Integer"),
                snippet: "HTTP/1.1 200 OK\nCDN-Cache-Control: no-store=1",
            },
        ]
    }
}

impl Rule for CdnCacheControlValid {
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
        // A Dictionary is a structure over the whole field, so the lines are
        // joined before it is parsed, as RFC 9651 § 4.2 has a parser do.
        // cite(RFC 9651 § 4.2): "When generating input_bytes, parsers MUST combine all field lines in the same section (header or trailer) that case-insensitively match the field name into one comma-separated field-value, as per Section 5.2 of [HTTP]; this assures that the entire field value is processed correctly."
        let Some(value) = crate::helpers::structured_fields::joined_input_string(
            &resp.headers,
            "cdn-cache-control",
        ) else {
            return Vec::new();
        };
        // cite(RFC 9213 § 2.1): "Targeted fields are Dictionary Structured Fields (Section 3.2 of [STRUCTURED-FIELDS])."
        //
        // The sentence about strings needs no reading of its own. A value
        // whose first character is not alphabetic or "*", written as anything
        // but a String, either fails the parse below, which is the Structured
        // Fields entry's, or reads as a number, which `satisfies` refuses for
        // every directive that takes a String.
        // cite(RFC 9213 § 2.1): "In particular, string values whose first character is not alphabetic or "*" MUST be generated as Strings so that they are not mistaken for other types."
        let Ok(members) = crate::helpers::structured_fields::parse_dictionary(&value) else {
            return Vec::new();
        };

        // Every member written, a repeated key's earlier one included: the
        // sentence binds what a sender generates, and the parser's last-wins
        // reading is about what a recipient keeps.
        // cite(RFC 9213 § 2.1): "Implementations MUST NOT generate values that violate these inferred constraints on the cache directive's value."
        members
            .iter()
            .filter_map(|member| {
                let key = member.key;
                let (_, inferred) = DIRECTIVES.iter().find(|(name, _)| *name == key)?;
                if satisfies(*inferred, member.value) {
                    return None;
                }
                let (written, repair) = wording(key, *inferred, member.value);
                Some(ctx.report_with(
                    &CDN_CACHE_CONTROL_DIRECTIVE_INVALID,
                    format!(
                        "CDN-Cache-Control writes '{key}' {written}, where RFC 9213 \u{a7}2.1 infers {repair}; a CDN following \u{a7}2.1 does not consume the value, so the directive reaches no cache that does"
                    ),
                ))
            })
            .collect()
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CdnCacheControlValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn run(value: &str) -> Vec<Violation> {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cdn-cache-control", value)],
        );
        crate::test_helpers::run_rule_all(
            &CdnCacheControlValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&CdnCacheControlValid),
        )
    }

    /// An empty line joins like any other (RFC 9651 § 4.2), so a defective
    /// member beside one is in a field that fails parsing and is not read.
    #[rstest]
    #[case(&["max-age=abc", ""])]
    fn an_empty_line_fails_the_field(#[case] lines: &[&str]) {
        let pairs: Vec<(&str, &str)> = lines.iter().map(|l| ("cdn-cache-control", *l)).collect();
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &pairs);
        let found = crate::test_helpers::run_rule_all(
            &CdnCacheControlValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&CdnCacheControlValid),
        );
        assert!(found.is_empty(), "{lines:?}: {found:?}");
    }

    /// Each directive against the type it infers, both directions.
    #[rstest]
    #[case::integer_lifetime("max-age=3600", 0)]
    #[case::zero_lifetime("s-maxage=0", 0)]
    #[case::rfc_5861_lifetimes("stale-while-revalidate=60, stale-if-error=600", 0)]
    #[case::bare_booleans("no-store, must-revalidate, public, immutable, must-understand", 0)]
    #[case::explicit_true("no-store=?1", 0)]
    #[case::bare_no_cache("no-cache", 0)]
    #[case::qualified_private("private=\"set-cookie\"", 0)]
    #[case::extension_unread("community=\"UCI\", foo=1.5", 0)]
    #[case::parameter_ignored("max-age=60;x=\"y\"", 0)]
    #[case::lifetime_as_string("max-age=\"3600\"", 1)]
    #[case::lifetime_as_decimal("max-age=3600.0", 1)]
    #[case::lifetime_below_zero("s-maxage=-1", 1)]
    #[case::lifetime_as_token("stale-if-error=never", 1)]
    #[case::lifetime_bare("max-age", 1)]
    #[case::boolean_as_integer("no-store=1", 1)]
    #[case::boolean_false("no-store=?0", 1)]
    #[case::boolean_as_string("public=\"yes\"", 1)]
    #[case::field_list_as_token("private=set-cookie", 1)]
    #[case::field_list_false("no-cache=?0", 1)]
    #[case::digits_not_written_as_a_string("no-cache=123", 1)]
    #[case::two_wrong("max-age=\"60\", no-store=1", 2)]
    #[case::earlier_duplicate_still_written("max-age=\"60\", max-age=60", 1)]
    fn each_directive_is_read_against_its_inferred_type(
        #[case] value: &str,
        #[case] expected: usize,
    ) {
        let found = run(value);
        assert_eq!(found.len(), expected, "{value}: {found:?}");
        for v in &found {
            assert_eq!(v.violation, "cdn_cache_control_directive_invalid");
            assert_eq!(v.severity, crate::lint::Severity::Error);
        }
    }

    /// A field that does not parse is `structured_headers_valid`'s, and is not
    /// read here.
    #[rstest]
    #[case("max-age=\"3600")]
    #[case("max-age=60,")]
    #[case("")]
    fn a_field_that_does_not_parse_is_not_read(#[case] value: &str) {
        assert!(run(value).is_empty(), "{value}");
    }

    /// The finding names the directive, the type written and the value to
    /// write, so the operator has the line and the change.
    #[rstest]
    #[case("max-age=\"3600\"", &["'max-age'", "String \"3600\"", "write max-age=3600"])]
    #[case("max-age=3600.0", &["Decimal 3600.0", "non-negative Integer"])]
    #[case("no-store=1", &["Integer 1", "write 'no-store' alone"])]
    #[case("private=set-cookie", &["Token set-cookie", "private=\"set-cookie\""])]
    fn the_finding_names_what_was_written_and_what_to_write(
        #[case] value: &str,
        #[case] said: &[&str],
    ) {
        let found = run(value);
        let message = &found.first().expect("a finding").message;
        for s in said {
            assert!(message.contains(s), "{s:?} not in {message}");
        }
    }

    /// The published examples, under the configuration that ships beside them.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::Compliance;
        for ex in CdnCacheControlValid.examples() {
            let value = ex
                .snippet
                .lines()
                .find_map(|l| l.strip_prefix("CDN-Cache-Control: "))
                .expect("each example writes the field");
            let found = run(value);
            match ex.compliance {
                Compliance::Compliant => assert!(found.is_empty(), "{value}: {found:?}"),
                Compliance::NonCompliant => assert!(!found.is_empty(), "{value}"),
            }
        }
    }
}
