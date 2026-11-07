// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::language::{
    tag_defect, LANGUAGE_TAG_CHARACTER_FORBIDDEN, LANGUAGE_TAG_EDGE_HYPHEN_FORBIDDEN,
    LANGUAGE_TAG_EMPTY, LANGUAGE_TAG_LEADING_LETTER_MISSING, LANGUAGE_TAG_MALFORMED,
    LANGUAGE_TAG_SUBTAG_DUPLICATED, LANGUAGE_TAG_SUBTAG_EMPTY, LANGUAGE_TAG_SUBTAG_LENGTH_INVALID,
    LANGUAGE_TAG_WHITESPACE_OR_CONTROL_FORBIDDEN, RFC_5646_2_1, RFC_5646_2_2_5, RFC_5646_2_2_6,
};
use crate::violations::list::{LIST_MEMBER_EMPTY, RFC_9110_5_6_1_1};
use crate::violations::ViolationDef;

pub struct LanguageTagSyntax;

/// The defects this rule reports — the seven the two productions agree on,
/// and the eighth, the order only a tag is held to. They are the tag's, not
/// this rule's: `link_header_valid` reads a tag out of an `hreflang` parameter
/// through the same validators and will report the same eight.
static DECLARED: &[&ViolationDef] = &[
    &LIST_MEMBER_EMPTY,
    &LANGUAGE_TAG_EMPTY,
    &LANGUAGE_TAG_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &LANGUAGE_TAG_CHARACTER_FORBIDDEN,
    &LANGUAGE_TAG_EDGE_HYPHEN_FORBIDDEN,
    &LANGUAGE_TAG_SUBTAG_EMPTY,
    &LANGUAGE_TAG_LEADING_LETTER_MISSING,
    &LANGUAGE_TAG_SUBTAG_LENGTH_INVALID,
    &LANGUAGE_TAG_MALFORMED,
    &LANGUAGE_TAG_SUBTAG_DUPLICATED,
];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_8_5_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.5.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.5.1",
    note: "Language Tags: the sentence that assigns a different production to each of the two fields — `language-range` for Accept-Language, `language-tag` for Content-Language",
};
const RFC_4647_2_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 4647",
    section: Some("2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc4647.html#section-2.1",
    note: "Basic Language Range: the production Accept-Language carries, including the `*` alternative and the statement that a range needs no well-formedness at all",
};
const RFC_9110_8_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.5",
    note:
        "Content-Language: `#language-tag` — a list of tags, with no wildcard and no weight in it",
};
const RFC_9110_12_5_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("12.5.4"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.4",
    note: "Accept-Language: where the `language-range` production is pulled in by reference. The weight beside it is `accept_language_weight_valid`'s subject",
};

impl RuleMeta for LanguageTagSyntax {
    fn id(&self) -> &'static str {
        "language_tag_syntax"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Message Language Tag Format Valid")
    }

    fn description(&self) -> &'static str {
        "Check the language tags in `Content-Language` and the language ranges in `Accept-Language` for the syntax problems that are unambiguous: a non-alphanumeric character, whitespace, an empty subtag, a leading or trailing hyphen, a subtag longer than eight characters, and a first subtag holding anything but letters. Common forms pass — `en`, `en-US`, `zh-Hant`, `sr-Latn-RS`, `es-419`, and private-use tags like `x-custom`.\n\n**The two fields do not use the same production, and RFC 9110 §8.5.1 says so outright:** \"Accept-Language uses the broader `language-range` production defined in Section 12.5.4, whereas Content-Language uses the `language-tag` production defined below.\" A range is RFC 4647 §2.1; a tag is RFC 5646 §2.1. This rule's specifications used to claim that Accept-Language uses RFC 5646 tags, which is the opposite of what §8.5.1 says.\n\n**One validator serves both, and it checks only what the two productions agree on.** That is deliberate. RFC 4647 is explicit that a basic language range carries no well-formedness requirement at all — an ill-formed one \"will probably not match anything\", which is a statement about matching rather than a licence to reject it. So that floor is all `Accept-Language` is held to. **A `Content-Language` is read a second time, against RFC 5646 §2.1's positional grammar**: a language of two to eight letters (a two- or three-letter one may carry up to three extlangs), then at most one script, at most one region, any variants, extensions each opened by a singleton with a subtag after it, and private use, in that order; or a private-use tag, or a grandfathered one. So `en-US-Latn` (script after region), `e` (a one-letter language), `en-US-GB` (two regions) and `en-a` (a singleton with nothing after it) are reported there as `language_tag_malformed`, and are conforming ranges in `Accept-Language`.\n\n**`*` is skipped in Accept-Language and reported in Content-Language.** It is one of the two alternatives of `language-range` and is not a `language-tag`; `Content-Language = #language-tag` has no wildcard. The asymmetry belongs to the two grammars, not to this rule.\n\n**Weights are not read here.** In `Accept-Language` everything from the first `;` onward is stripped and left to `accept_language_weight_valid`; in `Content-Language` there is no `;` in the grammar, so one reaches the validator and is reported as the invalid character it is.\n\n**An octet outside visible US-ASCII is reported, not skipped.** Neither production has a quoted-string in it, so no such octet is ever legal here — and refusing to decode the value used to make the whole field line vanish, hiding any other defect on it.\n\n**Every field line of both fields is read**, since each is a list whose members may be spread across lines.\n\n**An empty list element is reported, and a field line holding no element at all is not.** §5.6.1.2 expands `#element` with every position bracketed and tells a recipient to ignore what that admits; §5.6.1.1 expands the same construct for a sender with nothing bracketed, and forbids generating an empty element. So `Accept-Language: en,,de` and `Content-Language: en,` are commas the sender may not write, while a bare `Content-Language:` is the zero-element list `#language-tag` does generate. The empty *tag* is a different finding and stays one: `;q=0.5` is a member the sender wrote with a weight and no range in front of it."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_8_5_1,
            RFC_5646_2_1,
            RFC_5646_2_2_5,
            RFC_5646_2_2_6,
            RFC_4647_2_1,
            RFC_9110_8_5,
            RFC_9110_12_5_4,
            RFC_9110_5_6_1_1,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The tag is the writer's, and both peers write these fields.**
    /// `Content-Language` states the language of the representation each half
    /// carries and `Accept-Language` states what its sender will take, so the
    /// four readings below split two and two by the field section they run over.
    ///
    /// Content-Language describes a representation and travels in either
    /// direction; Accept-Language is a request field this rule also reads in a
    /// response, where §12.5.4 gives it no meaning (see
    /// `accept_language_weight_valid`, which records the same
    /// asymmetry). Either way both halves of a transaction are read.
    /// cite(RFC 9110 § 8.5): "The "Content-Language" header field describes the natural language(s) of the intended audience for the representation."
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "Accept-Language: en, fr-CA;q=0.8\nContent-Language: en-US",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the wildcard is a language-range, and digits are fine after the first subtag)"),
                snippet: "Accept-Language: *, es-419\nContent-Language: mi, en",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(an underscore is not a subtag separator)"),
                snippet: "Accept-Language: en_US",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a subtag is at most eight characters)"),
                snippet: "Content-Language: en-TooLongSubtag123",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(neither a tag nor a range may begin with a digit)"),
                snippet: "Accept-Language: 123-US",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(Content-Language has no wildcard alternative)"),
                snippet: "Content-Language: *",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a second region, which RFC 5646's langtag has no place for)"),
                snippet: "Content-Language: en-US-GB",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a variant used twice: RFC 5646's own example of a tag that is not valid)"),
                snippet: "Content-Language: de-DE-1901-1901",
            },
        ]
    }
}

impl Rule for LanguageTagSyntax {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each field of each section is read on its own and the finding it
        // yields is kept. A malformed tag in `Content-Language` says nothing
        // about the tags in `Accept-Language`, and a request's says nothing
        // about a response's: each is a defect in the value that carries it,
        // and each finding names its own field and value. Within one field of
        // one section the first malformed tag is still the one reported.
        let mut out = Vec::new();
        {
            // The two fields this rule reads do not use the same production, and
            // RFC 9110 says so in one sentence. `Content-Language` carries
            // `language-tag` (RFC 5646 §2.1); `Accept-Language` carries the broader
            // `language-range` (RFC 4647 §2.1, by way of §12.5.4). A range needs no
            // well-formedness at all — RFC 4647 says an ill-formed one "will
            // probably not match anything", which is a statement about matching, not
            // a licence to reject it.
            //
            // One validator serves both as a floor: it checks the properties the
            // two productions agree on. Where they differ, a Content-Language
            // is read a second time against RFC 5646's positional grammar, so
            // `en-US-Latn` and `e` are reported there and not in
            // Accept-Language, where they are conforming ranges.
            // cite(RFC 9110 § 8.5.1): "HTTP uses language tags within the Accept-Language and Content-Language header fields.  Accept-Language uses the broader language-range production defined in Section 12.5.4, whereas Content-Language uses the language-tag production defined below."
            // cite(RFC 4647 § 2.1): "A basic language range differs from the language tags defined in [RFC4646] only in that there is no requirement that it be "well-formed" or be validated against the IANA Language Subtag Registry."
            // A tag field is held to the tag's positional grammar besides the
            // floor; a range field to the floor alone.
            let check_tag =
                |hdr: &str, tag: &str, party: crate::lint::Party| -> Option<Violation> {
                    let read = if hdr == "Content-Language" {
                        crate::helpers::language::validate_language_tag_grammar
                    } else {
                        crate::helpers::language::validate_language_tag
                    };
                    // cite(RFC 9110 § 8.5.1): "A language tag, as defined in [RFC5646], identifies a natural language spoken, written, or otherwise conveyed by human beings for communication of information to other human beings."
                    if let Err(e) = read(tag) {
                        return Some(ctx.by(party).report_with(
                            tag_defect(e),
                            format!(
                                "Invalid language tag '{}' in {}: {}",
                                crate::helpers::shown::shown_in_finding(tag),
                                hdr,
                                e.message()
                            ),
                        ));
                    }
                    None
                };

            // Both fields are lists, so a sender may spread their members over
            // several field lines and a recipient recombines them. Reading only the
            // first — `get_header_str` returns one value — left every later line
            // unchecked, and `accept_language_weight_valid` defers the
            // range's syntax to this rule, so for those lines the deferral pointed
            // at nobody.
            //
            // Each line is walked on its own rather than joined first, which for a
            // per-member syntax check is the same answer either way and keeps a
            // malformed line from being described in terms of its neighbour.
            // Decoded from the raw octets rather than through `to_str`, which
            // refuses everything outside visible US-ASCII and used to make the whole
            // field line vanish. Both productions here are ASCII throughout — no
            // quoted-string, so no `obs-text` anywhere — which means such an octet
            // is never a legal part of either, and skipping the line reported
            // nothing while hiding whatever else was on it:
            //
            //     Content-Language: en_US, <0xE4>
            //
            // has an underscore where a hyphen belongs, and said nothing at all.
            // The replacement character the decode leaves behind is not
            // alphanumeric, so the character check below reports it like any other
            // octet the grammar does not admit.
            // One `char` per octet, and not `String::from_utf8_lossy`: that decoder
            // reads the octets as UTF-8, so a sender's two `obs-text` octets arrive
            // as the one `char` they spell and an octet beginning no valid sequence
            // arrives as U+FFFD — a character no sender can write, and the one a
            // finding naming the character would then name.
            use crate::helpers::headers::field_line_as_written as decode;

            // `#language-tag`: a list of tags and nothing else. There is no
            // wildcard and no weight here, so a `*` or a `;q=` reaches the tag
            // validator and is reported as the invalid characters they are in this
            // field — which is the right verdict for the right reason.
            // cite(RFC 9110 § 8.5): "Content-Language = #language-tag"
            // The empty member is the sender's defect and not the tag's, and the
            // walk is the whole difference: `list_members` is a *recipient's*
            // reader — §5.6.1.2 has a recipient ignore an empty element, so by the
            // time that walk answers the comma is gone. Both fields here are `#`
            // lists, so the sentence the sender is held to is §5.6.1.1's MUST NOT,
            // and it can only be reported from a walk that kept the member.
            //
            // A field line holding no element at all is a different value and not
            // this finding: `#language-tag` and `#( language-range [ weight ] )`
            // both generate the zero-element list, so an absent list is skipped
            // rather than read as one member the sender left blank.
            // cite(RFC 9110 § 5.6.1.1): "In any production that uses the list construct, a sender MUST NOT generate empty list elements."
            // cite(RFC 9110 § 5.6.1.1): "1#element => element *( OWS "," OWS element )"
            // cite(RFC 9110 § 5.6.3, label: OWS grammar): "OWS            = *( SP / HTAB )"
            let empty_member = |hdr: &str,
                                val: &str,
                                party: crate::lint::Party|
             -> Option<Violation> {
                Some(ctx.by(party).report_with(
                    &LIST_MEMBER_EMPTY,
                    format!(
                        "{hdr} holds an empty list element; the field line reads '{val}'. Every position in the list holds a language tag, and a comma with nothing beside it holds none"
                    ),
                ))
            };

            // One finding per member, in both fields. `#language-tag` names one
            // language per position -- what the content is in, or what the
            // sender will take -- so a value naming three tags that derive from
            // no `Language-Tag` is three names to correct, and a walk that
            // returned at the first named one.
            //
            // The gap stays one finding per line: § 5.6.1.1 forbids generating
            // an empty *element*, and a line written with three of them is one
            // list with gaps in it. That is why `empty_member`'s sentence quotes
            // the field line and not the member.
            let content_language =
                |headers: &hyper::HeaderMap, party: crate::lint::Party| -> Vec<Violation> {
                    let mut found = Vec::new();
                    for hv in headers.get_all("content-language").iter() {
                        let val = decode(hv);
                        if crate::helpers::headers::trim_ows(&val).is_empty() {
                            continue;
                        }
                        let mut saw_an_empty_member = false;
                        for token in crate::helpers::list::sender_list_members(&val) {
                            if token.is_empty() {
                                saw_an_empty_member = true;
                                continue;
                            }
                            found.extend(check_tag("Content-Language", token, party));
                        }
                        if saw_an_empty_member {
                            found.extend(empty_member("Content-Language", &val, party));
                        }
                    }
                    found
                };

            let accept_language = |headers: &hyper::HeaderMap,
                                   party: crate::lint::Party|
             -> Vec<Violation> {
                let mut found = Vec::new();
                for hv in headers.get_all("accept-language").iter() {
                    let val = decode(hv);
                    if crate::helpers::headers::trim_ows(&val).is_empty() {
                        continue;
                    }
                    let mut saw_an_empty_member = false;
                    for member in crate::helpers::list::sender_list_members(&val) {
                        // Before the weight is stripped, because `;q=0.5` is a
                        // member the sender wrote with no range in it — an empty
                        // *tag*, which is a different id — and an empty member is
                        // a comma the sender wrote with nothing at all beside it.
                        if member.is_empty() {
                            saw_an_empty_member = true;
                            continue;
                        }
                        // The weight is stripped rather than checked; whether it is
                        // a weight at all is `accept_language_weight_valid`'s
                        // subject, and this rule reads only the range in front of it.
                        // `OWS` and not `str::trim`, which is what the walk above
                        // settled: the value is read one `char` per octet, so %xA0
                        // arrives as U+00A0, which `char::is_whitespace` admits —
                        // and this rule's own description says an octet outside
                        // visible US-ASCII is reported rather than skipped.
                        // cite(RFC 9110 § 12.4.2): "weight = OWS ";" OWS "q=" qvalue"
                        // cite(RFC 9110 § 5.6.3, label: OWS grammar): "OWS            = *( SP / HTAB )"
                        let lang =
                            crate::helpers::headers::trim_ows(member.split(';').next().unwrap());
                        // `*` is one of the two alternatives of `language-range`,
                        // not a tag — so it is skipped here and reported in
                        // Content-Language, where the production has no such
                        // alternative. The asymmetry is the two grammars', not this
                        // rule's.
                        // cite(RFC 4647 § 2.1): "language-range   = (1*8ALPHA *("-" 1*8alphanum)) / "*""
                        if lang == "*" {
                            continue;
                        }
                        found.extend(check_tag("Accept-Language", lang, party));
                    }
                    if saw_an_empty_member {
                        found.extend(empty_member("Accept-Language", &val, party));
                    }
                }
                found
            };

            if let Some(resp) = &tx.response {
                out.extend(content_language(&resp.headers, crate::lint::Party::Server));
            }
            out.extend(content_language(
                &tx.request.headers,
                crate::lint::Party::Client,
            ));
            out.extend(accept_language(
                &tx.request.headers,
                crate::lint::Party::Client,
            ));
            if let Some(resp) = &tx.response {
                out.extend(accept_language(&resp.headers, crate::lint::Party::Server));
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &LanguageTagSyntax;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// **Every tag the sender named is answered.** `#language-tag` names one
    /// language per position, so a value naming two that derive from no
    /// `Language-Tag` is two names to correct — and a walk that returned at the
    /// first named one. Asked of both fields, because the rule walks them in two
    /// separate loops and one row cannot speak for both.
    #[rstest]
    #[case("content-language", false)]
    #[case("accept-language", true)]
    fn every_defective_tag_is_reported(#[case] field: &str, #[case] in_request: bool) {
        let rule = LanguageTagSyntax;
        let cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["language_tag_syntax"]);
        let value = "toolongtag1-, 1nvalid, en";
        let tx = if in_request {
            let mut tx = crate::test_helpers::make_test_transaction();
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(field, value)]);
            tx
        } else {
            crate::test_helpers::make_test_transaction_with_response(200, &[(field, value)])
        };
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert!(
            ids.contains(&"language_tag_edge_hyphen_forbidden"),
            "{ids:?}"
        );
        assert!(
            ids.contains(&"language_tag_leading_letter_missing"),
            "{ids:?}"
        );
    }

    /// `e1-US` begins with a letter and was told it did not. The first subtag
    /// is letters alone in both productions, so the value is defective, and the
    /// sentence names the digit where the subtag reaches it.
    #[rstest]
    #[case(
        "e1-US",
        "first subtag 'e1' holds '1', and the first subtag is letters alone"
    )]
    #[case("123-US", "does not begin with a letter: its first subtag is '123'")]
    fn a_first_subtag_is_named_by_what_it_holds(#[case] tag: &str, #[case] said: &str) {
        let rule = LanguageTagSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-language", tag)],
        );
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let finding = found
            .iter()
            .find(|v| v.violation == "language_tag_leading_letter_missing")
            .unwrap_or_else(|| panic!("{tag}: {found:?}"));
        assert!(finding.message.contains(said), "{tag}: {}", finding.message);
    }

    #[rstest]
    #[case(Some("en"), false)]
    #[case(Some("en-US"), false)]
    #[case(Some("zh-Hant, en;q=0.8"), false)]
    #[case(Some("*"), false)]
    #[case(Some("en_US"), true)]
    #[case(Some("en-TooLongSubtag123"), true)]
    #[case(None, false)]
    fn check_accept_language_request(
        #[case] cl: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = LanguageTagSyntax;
        let cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["language_tag_syntax"]);

        let mut tx = crate::test_helpers::make_test_transaction();
        if let Some(v) = cl {
            tx.request.headers =
                crate::test_helpers::make_headers_from_pairs(&[("accept-language", v)]);
        }

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(v.is_some());
        } else {
            assert!(v.is_none());
        }
        Ok(())
    }

    #[rstest]
    #[case(Some("en, fr-CA"), false)]
    #[case(Some("en, en_US"), true)]
    fn check_content_language_response(
        #[case] cl: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = LanguageTagSyntax;
        let cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["language_tag_syntax"]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        if let Some(v) = cl {
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&[("content-language", v)]);
        }

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(v.is_some());
        } else {
            assert!(v.is_none());
        }
        Ok(())
    }

    #[test]
    fn message_and_id() {
        let rule = LanguageTagSyntax;
        assert_eq!(rule.id(), "language_tag_syntax");
        assert!(!rule.needs_response());
    }

    /// One message shape, seven names — and the one an operator cannot have
    /// typed reports a level above the ones a sender chose. A `%01` in a
    /// language tag is something that happened to the value; `en_US` is a
    /// sender writing the locale spelling of another ecosystem.
    #[rstest]
    #[case(
        "en_US",
        "language_tag_character_forbidden",
        crate::lint::Severity::Error
    )]
    // HTAB rather than a stricter control octet: `HeaderValue` refuses to hold
    // one at all, and a tab is `is_whitespace` on the same branch.
    #[case(
        "en\tUS",
        "language_tag_whitespace_or_control_forbidden",
        crate::lint::Severity::Error
    )]
    #[case("en--US", "language_tag_subtag_empty", crate::lint::Severity::Error)]
    #[case(
        "-en",
        "language_tag_edge_hyphen_forbidden",
        crate::lint::Severity::Error
    )]
    #[case(
        "1en",
        "language_tag_leading_letter_missing",
        crate::lint::Severity::Error
    )]
    #[case(
        "en-toolongsubtag",
        "language_tag_subtag_length_invalid",
        crate::lint::Severity::Error
    )]
    fn each_defect_reports_under_its_own_name(
        #[case] tag: &str,
        #[case] violation: &str,
        #[case] severity: crate::lint::Severity,
    ) {
        let rule = LanguageTagSyntax;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-language", tag)]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["language_tag_syntax"]),
        )
        .unwrap_or_else(|| panic!("{tag} reports"));
        assert_eq!(v.violation, violation);
        assert_eq!(v.severity, severity);
        // The sentence comes from the def now, and it is the grammar rather
        // than the definition of what a tag is for.
        assert_eq!(v.cite.expect("cited from the def").spec, "RFC 5646");
    }

    /// `to_str` refuses every octet outside visible US-ASCII, and the whole
    /// field line used to vanish with it — so a value with an obvious defect
    /// somewhere else on the line was reported by nothing. Neither production
    /// here has a quoted-string in it, so such an octet is never legal; it is
    /// reported like any other character the grammar does not admit.
    #[rstest]
    #[case("content-language", b"en_US, \xe4")]
    #[case("content-language", b"\xe4")]
    #[case("accept-language", b"en\xc2\xadus")]
    #[case("accept-language", b"\xe4, en_US")]
    fn a_non_ascii_octet_does_not_hide_the_line(#[case] header: &str, #[case] raw: &[u8]) {
        use hyper::header::HeaderValue;
        let rule = LanguageTagSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let mut tx = crate::test_helpers::make_test_transaction();
        let name: hyper::header::HeaderName = header.parse().expect("valid header name");
        tx.request
            .headers
            .insert(name, HeaderValue::from_bytes(raw).unwrap());
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(
            v.is_some(),
            "{header}: {:?} carries nothing this grammar admits",
            String::from_utf8_lossy(raw)
        );
    }

    /// Every published snippet is run through the rule, each NonCompliant one
    /// pinned to the finding it illustrates. These snippets carry two header
    /// lines apiece, so the parser has to feed both — an example that
    /// contrasts the two fields is only an example if both reach the rule.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = LanguageTagSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let reasons: [(&str, &str); 6] = [
            (
                "Content-Language: en-US-GB",
                "has no place where it is written",
            ),
            (
                "Content-Language: de-DE-1901-1901",
                "variant subtag '1901' is written twice",
            ),
            ("Accept-Language: en_US", "invalid character '_'"),
            ("Content-Language: en-TooLongSubtag123", "too long"),
            ("Accept-Language: 123-US", "does not begin with a letter"),
            ("Content-Language: *", "invalid character '*'"),
        ];

        for ex in rule.examples() {
            let pairs: Vec<(&str, &str)> = ex
                .snippet
                .lines()
                .map(|l| {
                    l.split_once(": ")
                        .unwrap_or_else(|| panic!("not a header line: {l:?}"))
                })
                .collect();
            let mut tx = crate::test_helpers::make_test_transaction();
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&pairs);
            let found = crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            );
            match ex.compliance {
                Compliance::Compliant => assert!(
                    found.is_none(),
                    "rule rejects its Compliant example {:?}: {found:?}",
                    ex.snippet
                ),
                Compliance::NonCompliant => {
                    let found = found.unwrap_or_else(|| {
                        panic!("rule accepts its NonCompliant example {:?}", ex.snippet)
                    });
                    let expected = *reasons
                        .iter()
                        .find(|(s, _)| *s == ex.snippet)
                        .map(|(_, reason)| reason)
                        .unwrap_or_else(|| {
                            panic!(
                                "NonCompliant example {:?} has no expected finding here",
                                ex.snippet
                            )
                        });
                    assert!(
                        found.message.contains(expected),
                        "NonCompliant example {:?} should fail with {expected:?}: {found:?}",
                        ex.snippet
                    );
                }
            }
        }
    }

    /// Both fields are lists whose members may be spread over several field
    /// lines. Only the first was read, so a malformed tag on a later line was
    /// reported by nobody — and `accept_language_weight_valid`
    /// defers the range's syntax to this rule, so that deferral was false for
    /// exactly those lines.
    #[rstest]
    #[case("accept-language", &["en", "e n"], true)]
    #[case("accept-language", &["e n", "en"], true)]
    #[case("accept-language", &["en", "fr;q=0.5"], false)]
    #[case("content-language", &["en", "e n"], true)]
    #[case("content-language", &["en", "fr"], false)]
    fn every_field_line_is_read(
        #[case] header: &str,
        #[case] values: &[&str],
        #[case] expect_violation: bool,
    ) {
        let rule = LanguageTagSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let mut tx = crate::test_helpers::make_test_transaction();
        let pairs: Vec<(&str, &str)> = values.iter().map(|v| (header, *v)).collect();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&pairs);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            v.is_some(),
            expect_violation,
            "{header} {values:?} -> {v:?}"
        );
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["language_tag_syntax"]);
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    #[rstest]
    #[case(Some("en, *;q=0.5"), false)]
    #[case(Some("en, en_US"), true)]
    fn check_accept_language_in_response(
        #[case] al: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = LanguageTagSyntax;
        let cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["language_tag_syntax"]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        if let Some(v) = al {
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&[("accept-language", v)]);
        }

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(v.is_some());
        } else {
            assert!(v.is_none());
        }
        Ok(())
    }

    #[test]
    fn check_content_language_in_request() -> anyhow::Result<()> {
        let rule = LanguageTagSyntax;
        let cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["language_tag_syntax"]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-language", "en, fr")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
        Ok(())
    }

    /// What `description()`'s *"An octet outside visible US-ASCII is reported,
    /// not skipped"* claims, on the two spellings that used to escape it. The
    /// value is read with `from_utf8_lossy` precisely so such an octet reaches
    /// `check_tag` — and %xA0 arrives as U+00A0, which `str::trim` calls
    /// whitespace, so the list walk took it off `Content-Language` and the
    /// weight split took it off `Accept-Language`. Both trims are `OWS` now, and
    /// no `language-tag` or `language-range` admits either octet.
    #[rstest]
    #[case("content-language", b"en-US\xA0")]
    #[case("accept-language", b"en-US\xA0")]
    fn an_obs_text_octet_shaped_like_a_space_is_still_reported(
        #[case] field: &str,
        #[case] value: &[u8],
    ) {
        let rule = LanguageTagSyntax;
        let cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["language_tag_syntax"]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_octet_pairs(&[(field, value)]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some(), "{field} carrying %xA0 drew nothing");
    }

    /// The octet is named in hex and the tag carrying it is escaped. Printed as
    /// itself, %xA0 reads as a space, so `en\xA0US` was shown as the tag
    /// `en US` holding the character ' ', a finding about an octet the value
    /// does not carry.
    #[test]
    fn an_obs_text_octet_is_named_by_its_octet() {
        let rule = LanguageTagSyntax;
        let cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["language_tag_syntax"]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_octet_pairs(&[("accept-language", b"en\xA0US")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("a finding");
        assert_eq!(
            v.message,
            "Invalid language tag 'en\\u{a0}US' in Accept-Language: invalid character 0xA0 in language tag"
        );
    }

    /// The empty member and the empty tag are two findings, and which one a
    /// value draws is what this pins. `en,,de` is a comma the sender wrote with
    /// nothing beside it — §5.6.1.1's MUST NOT, and one id shared with every
    /// other list-valued field. `;q=0.5` is a member the sender *did* write,
    /// holding a weight and no range, which is the tag's own emptiness. Both
    /// used to be silent on the first spelling, because the walk was the
    /// recipient's and had already dropped the member.
    ///
    /// The zero-element list is the third answer and it is silence: both fields
    /// are `#` and not `1#`, so a field line with no element in it is a value
    /// the construct generates.
    #[rstest]
    #[case("accept-language", "en,,de", Some("list_member_empty"))]
    #[case("accept-language", "en, , de", Some("list_member_empty"))]
    #[case("accept-language", ",", Some("list_member_empty"))]
    #[case("accept-language", "en,", Some("list_member_empty"))]
    #[case("content-language", "en,,de", Some("list_member_empty"))]
    #[case("content-language", "en,", Some("list_member_empty"))]
    #[case("content-language", ",", Some("list_member_empty"))]
    #[case("accept-language", ";q=0.5", Some("language_tag_empty"))]
    #[case("accept-language", "en,;q=0.5", Some("language_tag_empty"))]
    #[case("accept-language", "", None)]
    #[case("accept-language", "  ", None)]
    #[case("content-language", "", None)]
    #[case("accept-language", "en, de", None)]
    fn an_empty_member_and_an_empty_tag_are_two_findings(
        #[case] field: &str,
        #[case] value: &str,
        #[case] expected: Option<&str>,
    ) {
        let rule = LanguageTagSyntax;
        let cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["language_tag_syntax"]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(field, value)]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        match expected {
            Some(id) => assert_eq!(
                v.map(|v| v.violation),
                Some(id.to_string()),
                "{field}: {value:?}"
            ),
            None => assert!(v.is_none(), "{field}: {value:?} drew {v:?}"),
        }
    }

    /// A tag field is read by position past the floor; a range field is not.
    #[rstest]
    #[case("content-language", "en-US-GB", true)]
    #[case("content-language", "e", true)]
    #[case("content-language", "en-US-Latn", true)]
    #[case("content-language", "sr-Latn-RS", false)]
    #[case("accept-language", "en-US-GB", false)]
    #[case("accept-language", "e", false)]
    fn a_tag_field_is_read_by_position(
        #[case] field: &str,
        #[case] value: &str,
        #[case] reported: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        if field == "content-language" {
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&[(field, value)]);
        } else {
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(field, value)]);
        }
        let found = crate::test_helpers::run_rule_all(
            &LanguageTagSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["language_tag_syntax"]),
        );
        assert_eq!(
            found
                .iter()
                .any(|v| v.violation == "language_tag_malformed"),
            reported,
            "{field} {value}: {found:?}"
        );
    }
}
