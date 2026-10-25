// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::etag::{
    entity_tag_defect, ETAG_CHARACTER_FORBIDDEN, ETAG_DELIMITER_MISSING,
    ETAG_LEADING_CHARACTER_FORBIDDEN, ETAG_TRAILING_CHARACTER_FORBIDDEN,
    ETAG_WEAK_INDICATOR_INVALID, ETAG_WILDCARD_FORBIDDEN, RFC_9110_8_8_3,
};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::ViolationDef;

/// The production's five defects, which is everything this rule says about a
/// value that is not an entity-tag.
///
/// `ETag = entity-tag` and § 8.8.3 adds nothing to the production, so the ids
/// are the production's and the two conditional-field rules answer with the
/// same five. What stays this rule's own is what an `ETag` *field* may be: a
/// `*` is not a tag but is the shape a server copies from the conditional
/// fields, and more than one field line is a statement about the message.
/// What a malformed tag costs, stated as far as it is true. A cache or an
/// intermediary comparing validators does so between entity-tags, and finds
/// none here; a browser sends the value back as written, and in the browser
/// legs the origins that wrote one answered that revalidation `304` each time
/// (five of five), so the loss is the comparison, not every revalidation.
// cite(RFC 9110 § 8.8.3.2): "There are two entity tag comparison functions, depending on whether or not the comparison context allows the use of weak validators:"
const UNCOMPARABLE: &str = "a cache comparing entity-tags as RFC 9110 § 8.8.3.2 defines them finds none to compare, though a browser sends the value back as written and the origin that wrote it may still match it";

static DECLARED: &[&ViolationDef] = &[
    &FIELD_LINE_DUPLICATED,
    &ETAG_WEAK_INDICATOR_INVALID,
    &ETAG_DELIMITER_MISSING,
    &ETAG_CHARACTER_FORBIDDEN,
    &ETAG_TRAILING_CHARACTER_FORBIDDEN,
    &ETAG_LEADING_CHARACTER_FORBIDDEN,
    &ETAG_WILDCARD_FORBIDDEN,
];

/// Validate `ETag` header values: must be a single entity-tag (strong or weak
/// quoted-string) per RFC 9110 §8.8.3. Also flags a repeated field line.
///
/// Both specification references this rule declares now live beside the defs
/// they answer for — the entity-tag grammar in `violations/etag.rs` and § 5.3's
/// field order in `violations/field.rs` — which is why no `SpecRef` is written
/// here.
pub struct EtagSyntax;

impl RuleMeta for EtagSyntax {
    fn id(&self) -> &'static str {
        "etag_syntax"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Message ETag Syntax")
    }

    fn description(&self) -> &'static str {
        "Validate that the `ETag` response field contains a single, syntactically valid entity-tag (strong or weak) as defined by RFC 9110. This rule flags a value that is not an `entity-tag`, the special `*` value (which is only meaningful in conditional request headers), and more than one `ETag` field line. The value is read as the octets the sender wrote, so an `obs-text` octet inside the quotes is part of an `opaque-tag` and is not reported.\n\nBoth field sections are read. RFC 9110 §8.8.3 lets a sender put `ETag` in the trailer section, for a tag computed while the content streams, so a value written there is measured against the same production, and a tag in each section is two field lines of a singleton, which §5.3 forbids \"whether in the headers or trailers\"."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9110_8_8_3, RFC_9110_5_3]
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
                label: Some("(strong ETag)"),
                snippet: "HTTP/1.1 200 OK\nETag: \"33a64df551425fcc55e4d42a148795d9f25f89d4\"",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(weak ETag)"),
                snippet: "HTTP/1.1 200 OK\nETag: W/\"67ab43\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(`*` used in response)"),
                snippet: "HTTP/1.1 200 OK\nETag: *",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(missing quotes)"),
                snippet: "HTTP/1.1 200 OK\nETag: abc",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(text after the closing quote)"),
                snippet: "HTTP/1.1 200 OK\nETag: \"6acbdd08-5ebe6\"/640",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a space between W/ and the opening quote)"),
                snippet: "HTTP/1.1 200 OK\nETag: W/ \"67ab43\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(multiple header fields)"),
                snippet: "HTTP/1.1 200 OK\nETag: \"a\"\nETag: \"b\"",
            },
        ]
    }
}

impl Rule for EtagSyntax {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // One finding per distinct line that is no `entity-tag`, and the
        // repetition beside them: a bad first line used to end the reading
        // before the second line was counted.
        let finding = || -> Vec<Violation> {
            // ETag is a response field, which is why this rule is Server-scoped and only
            // inspects the response.
            // cite(RFC 9110 § 8.8.3): "The "ETag" field in a response provides the current entity tag for the selected representation, as determined at the conclusion of handling the request."
            let Some(resp) = &tx.response else {
                return Vec::new();
            };

            // Both field sections. § 8.8.3 lets a sender put the field after the
            // content, for a tag computed while the content streams, so a value
            // written there was sent and is read against the same production.
            // cite(RFC 9110 § 8.8.3): "A sender MAY send the ETag field in a trailer section"
            let mut count = 0usize;
            let mut out = Vec::new();
            let mut read: Vec<String> = Vec::new();
            let lines = crate::helpers::headers::response_field_sections(resp).flat_map(
                |(section, fields)| fields.get_all("etag").iter().map(move |hv| (section, hv)),
            );
            for (section, hv) in lines {
                count += 1;
                // Read as octets. `ETag = entity-tag` is one value rather than
                // a list, so the field line is the value; and `etagc` stops at
                // %x7E except for `obs-text`, so an octet outside visible
                // US-ASCII is measured against the production like any other
                // rather than folded into a verdict about the field's
                // encoding. The two conditional fields that quote this value
                // back have read it this way since their own conversion.
                let s = crate::helpers::headers::field_line_as_written(hv);
                if read.contains(&s) {
                    continue;
                }
                read.push(s.clone());

                // `trim_ows` and not `str::trim`. § 5.5's `OWS` around a field
                // value is `*( SP / HTAB )`; `str::trim` removes every character
                // `char::is_whitespace` admits, which on the one-`char`-per-octet
                // string above is wider by %xA0 and %x85. Both are `obs-text`,
                // and `obs-text` is what the comment above says is measured
                // against the production like any other octet -- so trimming
                // them meant an `ETag` whose closing DQUOTE was followed by one
                // was read as though it ended there.
                let t = crate::helpers::headers::trim_ows(&s);
                // The `*` kept its own branch, and the reason changed. It stood here
                // because `check_entity_tag` admitted a `*` -- which no
                // `entity-tag` generates, and the helper refuses now -- so the branch
                // is no longer a correction of the helper. It stays because this
                // finding is worth more than the helper's: `*` is the one non-tag an
                // `ETag` plausibly holds, written by a server copying the shape of
                // the conditional fields that do take it.
                // cite(RFC 9110 § 8.8.3): "An entity tag consists of an opaque quoted string, possibly prefixed by a weakness indicator."
                if t == "*" {
                    out.push(ctx.report(&ETAG_WILDCARD_FORBIDDEN));
                    continue;
                }

                // The entity-tag grammar itself (§8.8.3) is owned by `check_entity_tag`.
                if let Err(defect) = crate::helpers::validator::check_entity_tag(t) {
                    out.push(ctx.report_with(
                        entity_tag_defect(defect),
                        // The value is quoted back, as the two conditional
                        // fields carrying the same ids have always quoted
                        // theirs. `check_entity_tag` reports several defects
                        // under one id apiece, and the id plus the reason name
                        // the shape of the mistake without naming the value it
                        // was made on -- so a report of it against a field that
                        // holds one value per response said which header was
                        // wrong and never which tag, and an operator reading it
                        // had to go back to the wire to learn what its own
                        // origin had sent.
                        match section {
                            "trailer section" => format!(
                                "ETag value '{}' in the trailer section is invalid: {}; {UNCOMPARABLE}",
                                crate::helpers::shown::shown_in_finding(t),
                                defect.message(t)
                            ),
                            _ => format!(
                                "ETag header value '{}' is invalid: {}; {UNCOMPARABLE}",
                                crate::helpers::shown::shown_in_finding(t),
                                defect.message(t)
                            ),
                        },
                    ));
                }
            }

            // `ETag = entity-tag` is a single value, not a list (`#entity-tag`), so ETag is
            // not a field whose lines may be recombined as a comma-separated list — the §5.3
            // exception does not apply, and a sender must emit at most one ETag field line.
            // cite(RFC 9110 § 5.3): "a sender MUST NOT generate multiple field lines with the same name in a message (whether in the headers or trailers) or append a field line when a field line of the same name already exists in the message, unless that field's definition allows multiple field line values to be recombined as a comma-separated list"
            //
            // The two sections are never joined to each other, so a tag in each is
            // two values a recipient holds side by side rather than one it
            // recombines, and the sentence says which section held which.
            let trailer_lines = resp
                .trailers
                .as_ref()
                .map_or(0, |t| t.get_all("etag").iter().count());
            if count > 1 && trailer_lines > 0 {
                let written = crate::helpers::headers::response_field_sections(resp)
                    .filter(|(_, fields)| fields.contains_key("etag"))
                    .map(|(section, fields)| {
                        format!(
                            "'{}' in the {section}",
                            crate::helpers::headers::joined_field_lines_shown(fields, "etag")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" and ");
                out.push(ctx.report_with(
                    &FIELD_LINE_DUPLICATED,
                    format!(
                        "ETag is written on {count} field lines, {written}; `ETag = entity-tag` has \
                         no comma-separated-list alternative, so a sender must not generate more \
                         than one field line for it, whether in the headers or trailers (RFC 9110 \
                         §5.3), and a recipient reading both holds two tags for one representation"
                    ),
                ));
            } else if count > 1 {
                out.push(ctx.report_with(&FIELD_LINE_DUPLICATED, format!(
                        "{}. The comma a recipient joins them with is no part of `entity-tag`, so the combined value is a tag for no representation at all",
                        crate::helpers::headers::singleton_field_preamble(
                            "ETag",
                            count,
                            &crate::helpers::headers::joined_field_lines_shown(&resp.headers, "etag"),
                            "`ETag = entity-tag` has no comma-separated-list alternative",
                        )
                    )));
            }

            out
        };
        finding()
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &EtagSyntax;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// One production, three fields: an `ETag` a server sends and the two
    /// conditional lists a client sends back draw the same id for the same
    /// value, out of two rules that share no code and read opposite directions
    /// of the exchange.
    ///
    /// **And all three quote the value back.** The id and the reason name the
    /// shape of the mistake, not the tag it was made on, so a message that
    /// omits the value leaves an operator with a defect and no way to tell
    /// which of a response's tags carries it. The conditional lists quoted
    /// their member from the start and `ETag` did not, which made the same
    /// finding answerable on one field and not on another.
    /// The octet after the closing DQUOTE. `etagc` admits `obs-text` *inside*
    /// an `opaque-tag`, so the value below is a well-formed tag followed by an
    /// octet — which is no `entity-tag` at all. `str::trim` removed it and left
    /// a tag that read as perfectly good, because on a value carrying one
    /// `char` per octet `char::is_whitespace` is true of %xA0 and `OWS` is not.
    /// Each distinct line is read and the repetition is reported beside it: a
    /// bad first line used to end the reading before the second was counted.
    #[rstest::rstest]
    #[case::bad_first(&["\"a", "\"b\""], &["etag_delimiter_missing", "field_line_duplicated"])]
    #[case::same_bad_twice(&["\"a", "\"a"], &["etag_delimiter_missing", "field_line_duplicated"])]
    #[case::two_good(&["\"a\"", "\"b\""], &["field_line_duplicated"])]
    fn a_repeated_etag_answers_for_its_lines_and_the_repetition(
        #[case] lines: &[&str],
        #[case] ids: &[&str],
    ) {
        let pairs: Vec<(&str, &str)> = lines.iter().map(|l| ("etag", *l)).collect();
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &pairs);
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &EtagSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["etag_syntax"]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, ids, "{lines:?}");
    }

    #[test]
    fn an_obs_text_octet_after_the_tag_is_not_whitespace_around_the_value() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_octet_pairs(&[("etag", b"\"abc\"\xa0")]);
        let found = crate::test_helpers::run_rule(
            &EtagSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["etag_syntax"]),
        )
        .expect("an opaque-tag followed by an octet is no entity-tag");
        assert_eq!(found.violation, "etag_trailing_character_forbidden");
        assert!(
            found.message.contains("follows the double quote"),
            "{}",
            found.message
        );

        // The `OWS` a field value may carry is still outside it.
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_octet_pairs(&[("etag", b" \"abc\"\t")]);
        assert!(crate::test_helpers::run_rule(
            &EtagSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["etag_syntax"]),
        )
        .is_none());
    }

    #[rstest]
    #[case("abc", "etag_delimiter_missing")]
    #[case("w/\"abc\"", "etag_weak_indicator_invalid")]
    #[case("\"a\"b\"", "etag_character_forbidden")]
    // Quoted, and closed before the value ends: the quotes are not what is
    // missing, so the delimiter entry's sentence would be untrue of it.
    #[case("\"6acbdd08-5ebe6\"/640", "etag_trailing_character_forbidden")]
    // Quoted, and opened late: the same, from the other end.
    #[case("W/ \"67ab43\"", "etag_leading_character_forbidden")]
    #[case("x\"abc\"", "etag_leading_character_forbidden")]
    fn a_validator_is_the_same_defect_in_both_directions(#[case] value: &str, #[case] id: &str) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("etag", value)]);
        let found = crate::test_helpers::run_rule(
            &EtagSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["etag_syntax"]),
        )
        .expect("a finding");
        assert_eq!(found.violation, id, "{value}");
        let shown = crate::helpers::shown::shown_in_finding(value);
        assert!(
            found.message.contains(&shown),
            "ETag finding names no value: {}",
            found.message
        );

        let rule = &super::super::conditional_etag_syntax::ConditionalEtagSyntax;
        for field in ["if-match", "if-none-match"] {
            let tx = crate::test_helpers::make_test_transaction_with_headers(&[(field, value)]);
            let found = crate::test_helpers::run_rule(
                rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    crate::rules::RuleMeta::id(rule),
                ]),
            )
            .expect("a finding");
            assert_eq!(found.violation, id, "{field}: {value}");
            assert!(
                found.message.contains(&shown),
                "{field} finding names no value: {}",
                found.message
            );
        }
    }

    #[rstest]
    #[case(Some("\"abc\""), false)]
    #[case(Some("W/\"abc\""), false)]
    #[case(Some("*"), true)]
    #[case(Some("abc"), true)]
    #[case(None, false)]
    fn etag_cases(#[case] value: Option<&str>, #[case] expect_violation: bool) {
        let rule = EtagSyntax;
        let mut tx = crate::test_helpers::make_test_transaction();
        if let Some(v) = value {
            tx.response = Some(crate::http_transaction::ResponseInfo {
                status: 200,
                version: "HTTP/1.1".into(),
                headers: crate::test_helpers::make_headers_from_pairs(&[("etag", v)]),

                body_length: None,
                body_interrupted: false,
                trailers: None,
            });
        }

        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(v.is_some(), "expected violation for value={:?}", value);
        } else {
            assert!(
                v.is_none(),
                "unexpected violation for value={:?}: {:?}",
                value,
                v
            );
        }
    }

    #[test]
    /// An octet outside visible US-ASCII is measured against `etagc`, which
    /// admits `obs-text` and refuses the rest — not folded into a verdict
    /// about the field's encoding, which is what the reader this replaces
    /// reported.
    fn an_obs_text_octet_is_measured_against_the_production() -> anyhow::Result<()> {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;
        let rule = EtagSyntax;

        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = HeaderMap::new();
        let bad = HeaderValue::from_bytes(&[0xff])?;
        hm.insert("etag", bad);
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hm,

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
        let v = v.expect("a finding");
        assert_eq!(v.violation, "etag_delimiter_missing");
        Ok(())
    }

    #[test]
    fn multiple_etag_headers_reported() {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;
        let rule = EtagSyntax;

        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = HeaderMap::new();
        hm.append("etag", HeaderValue::from_static("\"a\""));
        hm.append("etag", HeaderValue::from_static("\"b\""));
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hm,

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
    }

    /// § 8.8.3 lets a sender put `ETag` in the trailer section, so a value
    /// written there is read like one in the header section, and a tag in each
    /// section is two field lines of a singleton. The sections are never joined,
    /// so that sentence names both rather than a recombined value.
    #[rstest]
    #[case(&[], &["v1"], Some(("etag_delimiter_missing", "'v1' in the trailer section is invalid")))]
    #[case(&[], &["\"v1\""], None)]
    #[case(&["\"a\""], &["\"b\""], Some(("field_line_duplicated", "'\"a\"' in the header section and '\"b\"' in the trailer section")))]
    #[case(&[], &["\"a\"", "\"b\""], Some(("field_line_duplicated", "'\"a\", \"b\"' in the trailer section")))]
    fn a_tag_in_the_trailer_section_is_read(
        #[case] header: &[&str],
        #[case] trailer: &[&str],
        #[case] expected: Option<(&str, &str)>,
    ) {
        let pairs = |lines: &[&str]| -> Vec<(&'static str, String)> {
            lines.iter().map(|l| ("etag", l.to_string())).collect()
        };
        let section = |lines: &[&str]| {
            let owned = pairs(lines);
            let borrowed: Vec<(&str, &str)> = owned.iter().map(|(n, v)| (*n, v.as_str())).collect();
            crate::test_helpers::make_headers_from_pairs(&borrowed)
        };
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let resp = tx.response.as_mut().expect("a response");
        resp.headers = section(header);
        resp.trailers = Some(section(trailer));

        let v = crate::test_helpers::run_rule(
            &EtagSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[EtagSyntax.id()]),
        );
        match expected {
            None => assert!(v.is_none(), "{v:?}"),
            Some((id, fragment)) => {
                let v = v.expect("a finding");
                assert_eq!(v.violation, id);
                assert!(v.message.contains(fragment), "{}", v.message);
            }
        }
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "etag_syntax");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    #[test]
    fn id_and_scope_are_expected() {
        let r = EtagSyntax;
        assert_eq!(r.id(), "etag_syntax");
        assert!(r.needs_response());
    }
}
