// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::headers::trim_ows;
use crate::helpers::shown::shown_in_finding;
use crate::helpers::structured_fields::{
    bare_item_type, item_bare, joined_input_string, parse_item, parse_list,
    split_commas_outside_quotes, split_item,
};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::sec_ch_ua::{
    SEC_CH_UA_FORM_FACTORS_ORDER_INVALID, SEC_CH_UA_VALUE_INVALID, UA_CLIENT_HINTS_3,
};
use crate::violations::structured_fields::{
    structured_field_defect, RFC_9651_4_2_1_2, RFC_9651_4_2_2, RFC_9651_4_2_3_1, RFC_9651_4_2_3_3,
    STRUCTURED_FIELD_INNER_LIST_MALFORMED, STRUCTURED_FIELD_KEY_MALFORMED,
    STRUCTURED_FIELD_MEMBER_EMPTY, STRUCTURED_FIELD_VALUE_EMPTY, STRUCTURED_FIELD_VALUE_MALFORMED,
};
use crate::violations::ViolationDef;

/// The field's own entry, the type of each value, and the five a Structured
/// Field parse failure maps to: no registry lists these fields, so the rule
/// that parses every registered Structured Field does not read them, and
/// this one does.
static DECLARED: &[&ViolationDef] = &[
    &SEC_CH_UA_VALUE_INVALID,
    &SEC_CH_UA_FORM_FACTORS_ORDER_INVALID,
    &STRUCTURED_FIELD_MEMBER_EMPTY,
    &STRUCTURED_FIELD_KEY_MALFORMED,
    &STRUCTURED_FIELD_VALUE_EMPTY,
    &STRUCTURED_FIELD_VALUE_MALFORMED,
    &STRUCTURED_FIELD_INNER_LIST_MALFORMED,
];

/// The Item fields and the type the draft gives each.
const ITEM_FIELDS: &[(&str, &str)] = &[
    ("Sec-CH-UA-Arch", "String"),
    ("Sec-CH-UA-Bitness", "String"),
    ("Sec-CH-UA-Full-Version", "String"),
    ("Sec-CH-UA-Mobile", "Boolean"),
    ("Sec-CH-UA-Model", "String"),
    ("Sec-CH-UA-Platform", "String"),
    ("Sec-CH-UA-Platform-Version", "String"),
    ("Sec-CH-UA-WoW64", "Boolean"),
];

/// The List fields, with the type the draft gives their items, where a
/// sentence gives one.
const LIST_FIELDS: &[(&str, Option<&str>)] = &[
    ("Sec-CH-UA", Some("String")),
    ("Sec-CH-UA-Form-Factors", None),
    ("Sec-CH-UA-Full-Version-List", None),
];

/// The `Sec-CH-UA` request fields read for the types the WICG draft gives them.
pub struct SecChUaValid;

impl RuleMeta for SecChUaValid {
    fn id(&self) -> &'static str {
        "sec_ch_ua_valid"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("Sec-CH-UA Fields Are Their Types")
    }

    fn description(&self) -> &'static str {
        "Reads the User-Agent Client Hints request fields for the structures and types the WICG draft gives them, each \"a Structured Header whose value MUST be\" one. `Sec-CH-UA-Mobile` and `Sec-CH-UA-WoW64` are Booleans (`?0`, `?1`); `Sec-CH-UA-Arch`, `-Bitness`, `-Full-Version`, `-Model`, `-Platform` and `-Platform-Version` are Strings; and `Sec-CH-UA` is a List whose items MUST be Strings, each a brand with its `v` parameter. A value of another type — `Sec-CH-UA-Mobile: 1`, `Sec-CH-UA-Platform: Linux`, a brand written as a Token — is reported once per field or member, naming the type it is and the one it should be.\n\n**Each field is parsed first.** No registry lists these fields, so `structured_headers_valid` does not read them, and a field that does not parse as its structure — `Sec-CH-UA: (`, `Sec-CH-UA: \"Chromium\";v=` — is reported here, through the Structured Fields entries, joined across its lines as RFC 9651 §4.2 has a parser join it. The draft's lists are `Sec-CH-UA`, `-Full-Version-List` and `-Form-Factors`; the rest are Items.\n\n**What this rule does not decide.** `Sec-CH-UA-Full-Version-List` and `Sec-CH-UA-Form-Factors` are Lists whose items no sentence types, so their members' types are not read; `Sec-CH-UA-Form-Factors`' values are read for the lexical order §3.4 requires of them, compared case-sensitively; nor is the `v` parameter, which the draft asks for with a SHOULD, nor which platform or brand is named."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            UA_CLIENT_HINTS_3,
            RFC_9651_4_2_1_2,
            RFC_9651_4_2_2,
            RFC_9651_4_2_3_1,
            RFC_9651_4_2_3_3,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// Request fields, set by the user agent.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "GET / HTTP/1.1\nSec-CH-UA: \"Chromium\";v=\"130\", \"Not?A_Brand\";v=\"99\"\nSec-CH-UA-Mobile: ?0\nSec-CH-UA-Platform: \"Linux\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("the platform written as a Token, where the draft has a String"),
                snippet: "GET / HTTP/1.1\nSec-CH-UA-Platform: Linux",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("form-factors out of lexical order, which the draft fixes against fingerprinting"),
                snippet: "GET / HTTP/1.1\nSec-CH-UA-Form-Factors: \"XR\", \"Desktop\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a brand written as a Token, where each Sec-CH-UA item is a String"),
                snippet: "GET / HTTP/1.1\nSec-CH-UA: Chromium;v=\"130\"",
            },
        ]
    }
}

/// The finding for a value of type `kind` where `wanted` was due.
fn wrong_type(
    ctx: &crate::rules::RuleContext<'_>,
    what: String,
    bare: &str,
    wanted: &str,
) -> Violation {
    let shown = shown_in_finding(bare);
    let kind = if bare.starts_with('(') {
        Some("Inner List")
    } else {
        bare_item_type(bare)
    };
    ctx.report_with(
        &SEC_CH_UA_VALUE_INVALID,
        format!(
            "{what} is the {} {shown}, where the UA Client Hints draft has it be a {wanted}",
            kind.unwrap_or("item"),
        ),
    )
}

/// The finding for a field that does not parse as its structure.
fn unparsed(
    ctx: &crate::rules::RuleContext<'_>,
    name: &str,
    structure: &str,
    defect: crate::helpers::structured_fields::SfDefect,
) -> Violation {
    // What the failure costs is the parse's own: the whole field is gone, so
    // a server reads the hint as one the user agent did not send.
    // cite(RFC 9651 § 4.2): "If parsing fails, either the entire field value MUST be ignored (i.e., treated as if the field were not present in the section), or alternatively the complete HTTP message MUST be treated as malformed."
    ctx.report_with(
        structured_field_defect(defect.kind),
        format!(
            "{name} does not parse as the {structure} the UA Client Hints draft makes it, so a \
             server discards the whole field, as if the hint were not sent, or treats the \
             request as malformed: {}",
            defect.message
        ),
    )
}

/// Each member of a List that parsed and is not of the item type due.
fn list_members_of_another_type(
    ctx: &crate::rules::RuleContext<'_>,
    name: &str,
    value: &str,
    wanted: &str,
) -> Vec<Violation> {
    split_commas_outside_quotes(value)
        .into_iter()
        .map(trim_ows)
        .filter_map(|member| {
            let inner = member.starts_with('(');
            let bare = if inner {
                member.find(')').map_or(member, |at| &member[..=at])
            } else {
                split_item(member).0
            };
            (inner || bare_item_type(bare) != Some(wanted)).then(|| {
                wrong_type(
                    ctx,
                    format!("{name} member '{}'", shown_in_finding(member)),
                    bare,
                    wanted,
                )
            })
        })
        .collect()
}

/// The finding for a `Sec-CH-UA-Form-Factors` that parsed and whose values
/// are not in lexical order, compared case-sensitively.
// cite(UA Client Hints § 3.4): "In order to avoid providing additional fingerprinting entropy, the header’s values MUST be given in lexical order, and values are case-sensitive."
fn form_factors_out_of_order(
    ctx: &crate::rules::RuleContext<'_>,
    value: &str,
) -> Option<Violation> {
    let values: Vec<String> = split_commas_outside_quotes(value)
        .into_iter()
        .map(|member| {
            let bare = split_item(trim_ows(member)).0;
            crate::helpers::word::token_or_quoted_string(bare)
                .map_or_else(|_| bare.to_string(), std::borrow::Cow::into_owned)
        })
        .collect();
    let mut sorted = values.clone();
    sorted.sort();
    (values != sorted).then(|| {
        ctx.report_with(
            &SEC_CH_UA_FORM_FACTORS_ORDER_INVALID,
            format!(
                "Sec-CH-UA-Form-Factors gives its values as {}, where the draft has them in lexical order, compared case-sensitively: {}",
                values.iter().map(|v| format!("\"{v}\"")).collect::<Vec<_>>().join(", "),
                sorted.iter().map(|v| format!("\"{v}\"")).collect::<Vec<_>>().join(", ")
            ),
        )
    })
}

impl Rule for SecChUaValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each field joined across its lines, as RFC 9651 § 4.2 has a parser
        // join it, then parsed as its structure, then read for its type.
        // cite(RFC 9651 § 4.2): "When generating input_bytes, parsers MUST combine all field lines in the same section (header or trailer) that case-insensitively match the field name into one comma-separated field-value, as per Section 5.2 of [HTTP]; this assures that the entire field value is processed correctly."
        let headers = &tx.request.headers;
        let mut out = Vec::new();
        for &(name, wanted) in ITEM_FIELDS {
            let Some(value) = joined_input_string(headers, name) else {
                continue;
            };
            if let Some(defect) = parse_item(trim_ows(&value)) {
                out.push(unparsed(ctx, name, "Item", defect));
                continue;
            }
            if let Some(bare) = item_bare(&value).filter(|b| bare_item_type(b) != Some(wanted)) {
                out.push(wrong_type(ctx, name.to_string(), bare, wanted));
            }
        }
        for &(name, wanted) in LIST_FIELDS {
            let Some(value) = joined_input_string(headers, name) else {
                continue;
            };
            if let Some(defect) = parse_list(&value) {
                out.push(unparsed(ctx, name, "List", defect));
                continue;
            }
            // An empty value parses, as a List with no member to read: no
            // brand is a value of the wrong type.
            // cite(RFC 9651 § 4.2.1): "No structured data has been found; return members (which is empty)."
            if crate::helpers::headers::trim_ows(&value).is_empty() {
                continue;
            }
            if let Some(wanted) = wanted {
                out.extend(list_members_of_another_type(ctx, name, &value, wanted));
            }
            if name == "Sec-CH-UA-Form-Factors" {
                out.extend(form_factors_out_of_order(ctx, &value));
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &SecChUaValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn run(pairs: &[(&str, &str)]) -> Vec<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(pairs);
        crate::test_helpers::run_rule_all(
            &SecChUaValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["sec_ch_ua_valid"]),
        )
    }

    /// Chromium's three default hints, written as Chromium writes them.
    #[test]
    fn chromiums_defaults_conform() {
        assert!(run(&[
            (
                "sec-ch-ua",
                r#""Chromium";v="130", "Google Chrome";v="130", "Not?A_Brand";v="99""#
            ),
            ("sec-ch-ua-mobile", "?0"),
            ("sec-ch-ua-platform", r#""Linux""#),
            ("sec-ch-ua-wow64", "?0"),
            ("sec-ch-ua-platform-version", r#""""#),
        ])
        .is_empty());
    }

    /// One finding per field or member of the wrong type.
    #[rstest]
    #[case::mobile_integer("sec-ch-ua-mobile", "1", 1)]
    #[case::wow64_string("sec-ch-ua-wow64", r#""?0""#, 1)]
    #[case::platform_token("sec-ch-ua-platform", "Linux", 1)]
    #[case::model_integer("sec-ch-ua-model", "7", 1)]
    #[case::brand_token("sec-ch-ua", r#"Chromium;v="130", "Not?A_Brand";v="99""#, 1)]
    #[case::two_tokens("sec-ch-ua", "Chromium, Chrome", 2)]
    #[case::inner_list("sec-ch-ua", r#"("Chromium")"#, 1)]
    #[case::untyped_list("sec-ch-ua-full-version-list", "Chromium;v=1", 0)]
    #[case::empty_list("sec-ch-ua", "", 0)]
    fn a_value_of_another_type_is_reported(
        #[case] name: &str,
        #[case] value: &str,
        #[case] expected: usize,
    ) {
        let v = run(&[(name, value)]);
        assert_eq!(v.len(), expected, "{name}: {value}: {v:?}");
        assert!(v.iter().all(|f| f.violation == "sec_ch_ua_value_invalid"));
    }

    /// A field that does not parse as its structure is reported through the
    /// Structured Fields entries, since no other rule reads these fields.
    #[rstest]
    #[case::open_paren("sec-ch-ua", "(", "structured_field_inner_list_malformed")]
    #[case::empty_v("sec-ch-ua", r#""Chromium";v="#, "structured_field_value_malformed")]
    #[case::trailing_comma(
        "sec-ch-ua-full-version-list",
        r#""Chromium";v="130","#,
        "structured_field_member_empty"
    )]
    #[case::open_string("sec-ch-ua-platform", r#""Linux"#, "structured_field_value_malformed")]
    #[case::two_items("sec-ch-ua-mobile", "?0, ?1", "structured_field_value_malformed")]
    fn a_field_that_does_not_parse_is_reported(
        #[case] name: &str,
        #[case] value: &str,
        #[case] id: &str,
    ) {
        let all = run(&[(name, value)]);
        let found: Vec<_> = all.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(found, [id], "{name}: {value}");
        assert!(
            all[0].message.contains("discards the whole field"),
            "the finding says what the failure costs: {}",
            all[0].message
        );
    }

    /// The field is the value § 4.2 parses, every line joined, so an empty line
    /// between two brands is two commas with nothing between them, and an empty
    /// line beside the one Item is a trailing comma. A lone empty line is the
    /// List with no member.
    #[rstest]
    #[case::between_brands(
        &[("sec-ch-ua", r#""A";v="1""#), ("sec-ch-ua", ""), ("sec-ch-ua", r#""B";v="2""#)],
        &["structured_field_member_empty"]
    )]
    #[case::beside_an_item(
        &[("sec-ch-ua-mobile", "?0"), ("sec-ch-ua-mobile", "")],
        &["structured_field_value_malformed"]
    )]
    #[case::two_brand_lines(
        &[("sec-ch-ua", r#""A";v="1""#), ("sec-ch-ua", r#""B";v="2""#)],
        &[]
    )]
    #[case::alone(&[("sec-ch-ua", "")], &[])]
    fn an_empty_line_is_joined_like_any_other(
        #[case] pairs: &[(&str, &str)],
        #[case] ids: &[&str],
    ) {
        let all = run(pairs);
        let found: Vec<_> = all.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(found, ids, "{pairs:?}: {all:?}");
    }

    /// § 3.4's order, case-sensitive: the uppercase letters sort first.
    #[rstest]
    #[case::sorted(r#""Desktop", "XR""#, 0)]
    #[case::reversed(r#""XR", "Desktop""#, 1)]
    #[case::case_sensitive(r#""XR", "desktop""#, 0)]
    #[case::lowercase_first(r#""desktop", "XR""#, 1)]
    #[case::one(r#""Mobile""#, 0)]
    fn form_factors_are_in_lexical_order(#[case] value: &str, #[case] expected: usize) {
        let v: Vec<_> = run(&[("sec-ch-ua-form-factors", value)])
            .into_iter()
            .filter(|v| v.violation == "sec_ch_ua_form_factors_order_invalid")
            .collect();
        assert_eq!(v.len(), expected, "{value}: {v:?}");
    }

    /// The finding says what was written and what is due.
    #[test]
    fn the_finding_names_both_types() {
        let v = run(&[("sec-ch-ua-mobile", "1")]);
        assert!(
            v[0].message.contains("Integer 1") && v[0].message.contains("Boolean"),
            "{}",
            v[0].message
        );
    }
}
