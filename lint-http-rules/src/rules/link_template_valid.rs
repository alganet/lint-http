// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::shown::shown_in_finding;
use crate::helpers::structured_fields::{
    bare_item_type, find_char_outside_quotes, is_display_string, is_quoted_string,
    split_commas_outside_quotes, split_item, split_semicolons_outside_quotes,
};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::link_template::{
    LINK_TEMPLATE_MEMBER_INVALID, LINK_TEMPLATE_PARAMETER_INVALID, LINK_TEMPLATE_REL_MISSING,
    LINK_TEMPLATE_URI_TEMPLATE_MALFORMED, RFC_9652_2,
};
use crate::violations::ViolationDef;

/// Four entries: the type of a member, which § 2 states with no keyword, the
/// type of a parameter, which it binds with two MUSTs, the template a String
/// holds, and the `rel` a link carries. Whether the field parses as a List is
/// `structured_headers_valid`'s.
static DECLARED: &[&ViolationDef] = &[
    &LINK_TEMPLATE_MEMBER_INVALID,
    &LINK_TEMPLATE_PARAMETER_INVALID,
    &LINK_TEMPLATE_URI_TEMPLATE_MALFORMED,
    &LINK_TEMPLATE_REL_MISSING,
];

/// The grammar each String's template is read against.
const RFC_6570_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6570",
    section: Some("2"),
    url: "https://www.rfc-editor.org/rfc/rfc6570.html#section-2",
    note: "URI Template syntax — literals, and expressions of an optional operator and a list of variables, each with an optional prefix or explode modifier",
};

/// Where the relation type a link conveys has to be present.
const RFC_8288_3_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 8288",
    section: Some("3.3"),
    url: "https://www.rfc-editor.org/rfc/rfc8288.html#section-3.3",
    note: "The rel parameter — present, once, in every link-value",
};

/// The members of a `Link-Template` field, each read against the types RFC 9652
/// § 2 gives it and its parameters.
pub struct LinkTemplateValid;

/// Each parameter an item writes, in order, as `(key, value, bare)`; a bare
/// key's value is the Boolean true's text, `?1`.
fn parameters(item: &str) -> Vec<(&str, &str, bool)> {
    let Some(at) = find_char_outside_quotes(item, ';') else {
        return Vec::new();
    };
    split_semicolons_outside_quotes(&item[at..])
        .into_iter()
        .skip(1)
        .map(|p| match find_char_outside_quotes(p, '=') {
            Some(eq) => (
                crate::helpers::headers::trim_ows(&p[..eq]),
                crate::helpers::headers::trim_ows(&p[eq + 1..]),
                false,
            ),
            None => (crate::helpers::headers::trim_ows(p), "?1", true),
        })
        .collect()
}

/// Whether a Display String holds a character outside ASCII: an escape of an
/// octet at or above %x80, which is all RFC 9651 § 4.1.11 percent-encodes
/// besides `%` and DQUOTE.
fn display_string_holds_non_ascii(value: &str) -> bool {
    value.as_bytes().windows(3).any(|w| {
        w[0] == b'%' && matches!(w[1], b'8'..=b'9' | b'a'..=b'f') && w[2].is_ascii_hexdigit()
    })
}

/// What a parameter's value is, for a message.
fn written(bare: bool, value: &str) -> String {
    if bare {
        return "with no value, the Boolean true".to_string();
    }
    match bare_item_type(value) {
        Some(kind) => format!("as the {kind} {}", shown_in_finding(value)),
        None => format!("as {}", shown_in_finding(value)),
    }
}

impl RuleMeta for LinkTemplateValid {
    fn id(&self) -> &'static str {
        "link_template_valid"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("Link-Template Members and Parameters Typed")
    }

    fn description(&self) -> &'static str {
        "Reads each member of a `Link-Template` field against the types RFC 9652 §2 gives it.\n\n**The member.** The field's value \"is a List of Strings\", each String a URI Template. A member of another type — a template written unquoted, which parses as a Token only while it starts with a letter and holds no `{`, an Integer, an Inner List — is reported.\n\n**The parameters.** §2 binds two lists: the `anchor` and `rel` Parameters \"MUST be Strings\", and the link's other Parameters, its target attributes, \"MUST be Strings, unless they contain non-ASCII characters, in which case they MUST be Display Strings\". So `rel=item`, `title=1`, a bare `rel`, and `title=%\"plain\"` — a Display String holding nothing outside ASCII — are each reported, with what was written and what to write.\n\n**Why it matters though the field parses.** Each of those values is a legal List member, so the field is read; RFC 9651 §2.2 then has a recipient ignore the entire field when a constraint its definition sets is violated, and RFC 9652 defines no other handling.\n\n**What this rule does not decide.** Whether the field parses as a List is `structured_headers_valid`'s finding, and a field that does not parse is not read here. Whether `rel` names a registered relation type is not read.\n\n**The template and the relation type.** Each String \"contains a URI Template\", so one RFC 6570 §2 does not derive — an expression no brace closes, an operator §2.2 reserves (`=`, `,`, `!`, `@`, `|`), a variable name holding a character no `varchar` is, a prefix length outside 1 to 9999, a literal space, quote, angle bracket or brace — is `link_template_uri_template_malformed`. And §2 conveys the link's relation type in `rel` \"as they are for the Link header field\", where RFC 8288 §3.3 has it be present, so a member with no `rel` is `link_template_rel_missing`. Both are `warn`: RFC 9652 states neither with a keyword of its own."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9652_2, RFC_6570_2, RFC_8288_3_3]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// RFC 9652 writes the field as message metadata, the `Link` field's
    /// counterpart, which a server sends about the resource it answers for.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nLink-Template: \"/books/{book_id}/author\"; rel=\"author\"; anchor=\"#{book_id}\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a relation type written as a Token, where § 2 has 'rel' be a String"),
                snippet: "HTTP/1.1 200 OK\nLink-Template: \"/{username}\"; rel=item",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a template written unquoted, a Token where the field is a List of Strings"),
                snippet: "HTTP/1.1 200 OK\nLink-Template: books/author; rel=\"author\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an expression no brace closes, so the String is no URI Template"),
                snippet: "HTTP/1.1 200 OK\nLink-Template: \"/books/{book_id\"; rel=\"author\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a templated link with no relation type"),
                snippet: "HTTP/1.1 200 OK\nLink-Template: \"/{username}\"",
            },
        ]
    }
}

impl Rule for LinkTemplateValid {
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
            crate::helpers::structured_fields::joined_input_string(&resp.headers, "link-template")
        else {
            return Vec::new();
        };
        // An empty value parses, as a List with no member to read.
        // cite(RFC 9651 § 4.2.1): "No structured data has been found; return members (which is empty)."
        if crate::helpers::structured_fields::parse_list(&value).is_some()
            || crate::helpers::headers::trim_ows(&value).is_empty()
        {
            return Vec::new();
        }
        let mut out = Vec::new();
        for member in split_commas_outside_quotes(&value) {
            let member = crate::helpers::headers::trim_ows(member);
            let (bare, inner_list) = if member.starts_with('(') {
                (member.find(')').map_or(member, |at| &member[..=at]), true)
            } else {
                (split_item(member).0, false)
            };
            let kind = if inner_list {
                Some("Inner List")
            } else {
                bare_item_type(bare)
            };
            // cite(RFC 9652 § 2): "The Link-template header field's value is a List of Strings (see [STRUCTURED-FIELDS])."
            if kind != Some("String") {
                let shown = shown_in_finding(bare);
                let repair = if kind == Some("Token") {
                    format!(" \u{2014} write it as the String \"{shown}\"")
                } else {
                    String::new()
                };
                out.push(ctx.report_with(
                    &LINK_TEMPLATE_MEMBER_INVALID,
                    format!(
                        "Link-Template member '{shown}' is the {}, where RFC 9652 \u{a7}2 makes the field a List of Strings, each a URI Template{repair}; RFC 9651 \u{a7}2.2 has a recipient ignore the entire field when a constraint its definition sets is violated",
                        kind.map_or("an item no type derives".to_string(), |k| format!("{k} {shown}")),
                    ),
                ));
            }
            if inner_list {
                continue;
            }
            // The String's content is a URI Template, which a recipient
            // expands into the link's target; read once its escapes are undone.
            // cite(RFC 9652 § 2): "Each String contains a URI Template and can have Parameters that carry metadata associated with that template."
            if kind == Some("String") {
                let content = bare
                    .strip_prefix('"')
                    .and_then(|b| b.strip_suffix('"'))
                    .unwrap_or(bare)
                    .replace("\\\"", "\"")
                    .replace("\\\\", "\\");
                if let Some(why) = crate::helpers::uri_template::uri_template_defect(&content) {
                    out.push(ctx.report_with(
                        &LINK_TEMPLATE_URI_TEMPLATE_MALFORMED,
                        format!(
                            "Link-Template member '{}' is no URI Template: {why}; RFC 9652 \u{a7}2 has each String contain one (RFC 6570), and a recipient that cannot expand it has no link",
                            shown_in_finding(bare),
                        ),
                    ));
                }
            }
            // The relation type is the link's, conveyed as Link conveys it.
            // cite(RFC 8288 § 3.3): "The rel parameter MUST be present but MUST NOT appear more than once in a given link-value; occurrences after the first MUST be ignored by parsers."
            if !parameters(member).iter().any(|(key, _, _)| *key == "rel") {
                out.push(ctx.report_with(
                    &LINK_TEMPLATE_REL_MISSING,
                    format!(
                        "Link-Template member '{}' carries no 'rel', so the link it describes names no relation type: RFC 9652 \u{a7}2 conveys the relation type in 'rel' as the Link field does, where RFC 8288 \u{a7}3.3 has the parameter be present",
                        shown_in_finding(bare),
                    ),
                ));
            }
            for (key, value, bare_key) in parameters(member) {
                let quoted = !bare_key && is_quoted_string(value);
                let defect = if matches!(key, "anchor" | "rel") {
                    // cite(RFC 9652 § 2): "The link context and link relation type for the link (as defined in Section 2 of [WEB-LINKING]) are conveyed using the 'anchor' and 'rel' Parameters, as they are for the Link header field in Section 3 of [WEB-LINKING]. Their values MUST be Strings."
                    (!quoted).then(|| {
                        let inner = if !bare_key && bare_item_type(value) == Some("Token") {
                            format!(": write {key}=\"{}\"", shown_in_finding(value))
                        } else {
                            ": write it as a String".to_string()
                        };
                        format!("where \u{a7}2 has '{key}' be a String{inner}")
                    })
                } else {
                    // cite(RFC 9652 § 2): "These Parameter values MUST be Strings, unless they contain non-ASCII characters, in which case they MUST be Display Strings."
                    let display = !bare_key && is_display_string(value);
                    if quoted || (display && display_string_holds_non_ascii(value)) {
                        None
                    } else if display {
                        Some(format!(
                            "a Display String holding nothing outside ASCII, where \u{a7}2 has a target attribute be a String unless its value is not ASCII: write {key}=\"{}\"",
                            shown_in_finding(value.trim_start_matches('%').trim_matches('"'))
                        ))
                    } else {
                        Some(
                            "where \u{a7}2 has a target attribute be a String, or a Display String when its value is not ASCII"
                                .to_string(),
                        )
                    }
                };
                if let Some(why) = defect {
                    let how = if why.starts_with("a Display String") {
                        String::new()
                    } else {
                        format!("{} ", written(bare_key, value))
                    };
                    out.push(ctx.report_with(
                        &LINK_TEMPLATE_PARAMETER_INVALID,
                        format!(
                            "Link-Template member '{}' writes '{key}' {how}{why}",
                            shown_in_finding(bare),
                        ),
                    ));
                }
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &LinkTemplateValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn run(value: &str) -> Vec<Violation> {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("link-template", value)],
        );
        crate::test_helpers::run_rule_all(
            &LinkTemplateValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&LinkTemplateValid),
        )
    }

    /// An empty line joins like any other (RFC 9651 § 4.2), so a defective
    /// member beside one is in a field that fails parsing and is not read.
    #[rstest]
    #[case(&[r#""/{x}"; rel=item"#, ""])]
    fn an_empty_line_fails_the_field(#[case] lines: &[&str]) {
        let pairs: Vec<(&str, &str)> = lines.iter().map(|l| ("link-template", *l)).collect();
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &pairs);
        let found = crate::test_helpers::run_rule_all(
            &LinkTemplateValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&LinkTemplateValid),
        );
        assert!(found.is_empty(), "{lines:?}: {found:?}");
    }

    const M: &str = "link_template_member_invalid";
    const P: &str = "link_template_parameter_invalid";
    const T: &str = "link_template_uri_template_malformed";
    const R: &str = "link_template_rel_missing";

    /// RFC 9652's own examples, and each way § 2's types can be missed.
    #[rstest]
    #[case::rfc_item(r#""/{username}"; rel="item""#, &[])]
    #[case::rfc_anchor(r##""/books/{book_id}/author"; rel="author"; anchor="#{book_id}""##, &[])]
    #[case::rfc_display(r#""/author"; rel="author"; title=%"Bj%c3%b6rn J%c3%a4rnsida""#, &[])]
    #[case::rfc_var_base(r#""/widgets/{widget_id}"; rel="https://example.org/rel/widget"; var-base="https://example.org/vars/""#, &[])]
    #[case::two_members(r#""/a"; rel="x", "/b"; rel="y""#, &[])]
    #[case::member_token(r#"a; rel="x", b; rel="y""#, &[M, M])]
    #[case::member_integer(r#"1; rel="x""#, &[M])]
    #[case::member_inner_list(r#"("/a" "/b"); rel="x""#, &[M])]
    #[case::rel_token(r#""/{x}"; rel=item"#, &[P])]
    #[case::rel_bare(r#""/{x}"; rel"#, &[P])]
    #[case::anchor_display(r##""/{x}"; rel="a"; anchor=%"#x""##, &[P])]
    #[case::title_integer(r#""/{x}"; rel="a"; title=1"#, &[P])]
    #[case::title_ascii_display(r#""/{x}"; rel="a"; title=%"plain""#, &[P])]
    #[case::title_escaped_percent(r#""/{x}"; rel="a"; title=%"100%25""#, &[P])]
    #[case::both(r#"x; rel=item"#, &[M, P])]
    // The template a String holds, and the relation type a member carries.
    #[case::template_unclosed(r#""/{x"; rel="a""#, &[T])]
    #[case::template_reserved_operator(r#""/{!x}"; rel="a""#, &[T])]
    #[case::template_escaped_quote(r#""/a\"b"; rel="a""#, &[T])]
    #[case::rel_missing(r#""/{x}""#, &[R])]
    #[case::rel_missing_with_anchor(r##""/{x}"; anchor="#a""##, &[R])]
    fn each_member_is_read_against_its_types(#[case] value: &str, #[case] ids: &[&str]) {
        let found: Vec<_> = run(value).into_iter().map(|v| v.violation).collect();
        assert_eq!(found, ids, "{value}");
    }

    /// A field that does not parse as a List is `structured_headers_valid`'s,
    /// and an empty one is a List with no member to read.
    #[rstest]
    #[case(r#""/{x}"; rel="unterminated"#)]
    #[case(r#""/{x}";"#)]
    #[case("")]
    fn a_field_that_does_not_parse_is_not_read(#[case] value: &str) {
        assert!(run(value).is_empty(), "{value}");
    }

    /// The finding names the member, the parameter, what was written and what
    /// to write.
    #[rstest]
    #[case(r#""/{x}"; rel=item"#, &["'\"/{x}\"'", "'rel' as the Token item", "write rel=\"item\""])]
    #[case(r#""/{x}"; rel="a"; title=%"plain""#, &["Display String holding nothing outside ASCII", "write title=\"plain\""])]
    #[case("a", &["the Token a", "write it as the String \"a\""])]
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
        for ex in LinkTemplateValid.examples() {
            let value = ex
                .snippet
                .lines()
                .find_map(|l| l.strip_prefix("Link-Template: "))
                .expect("each example writes the field");
            let found = run(value);
            match ex.compliance {
                Compliance::Compliant => assert!(found.is_empty(), "{value}: {found:?}"),
                Compliance::NonCompliant => assert!(!found.is_empty(), "{value}"),
            }
        }
    }
}
