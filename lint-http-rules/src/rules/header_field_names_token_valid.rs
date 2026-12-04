// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::token::{
    token_character, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::ViolationDef;

pub struct HeaderFieldNamesTokenValid;

/// A field name is a `token` and nothing else, so this rule declares two defs
/// and writes neither.
///
/// `field-name = token` is the whole of the grammar here — RFC 9110 § 5.1
/// states it and adds no character of its own — and what this rule contributes
/// is *where* to look: four field sections in wire order, trailers included,
/// over three versions of the protocol. The defect an operator tunes is the
/// same one `Vary`, `Allow`, a media type's subtype and every parameter name
/// report.
///
/// The empty name is not among them: a `HeaderMap` cannot hold one, so
/// `token_empty` is unreachable from here and is left to the readers that can
/// see a name a sender wrote blank.
static DECLARED: &[&ViolationDef] = &[
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &TOKEN_CHARACTER_FORBIDDEN,
];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_5_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("5.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-5.1",
    note: "Field Names (field-name = token)",
};
const RFC_9110_6_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("6.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-6.5",
    note: "Trailer Fields",
};
const RFC_9113_8_2_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9113",
    section: Some("8.2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.1",
    note: "Field Validity (HTTP/2 recipients validate names against §5.1)",
};
const RFC_9114_4_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9114",
    section: Some("4.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2",
    note: "HTTP Fields (HTTP/3 defers field-name properties to §5.1)",
};

impl RuleMeta for HeaderFieldNamesTokenValid {
    fn id(&self) -> &'static str {
        "header_field_names_token_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "This rule validates that **field names** conform to the `token` grammar. Field names containing control characters, spaces, or other separator characters are invalid and can indicate protocol violations or injection attempts.\n\nThe rule flags field names that contain characters outside the allowed `tchar` set (letters, digits, and the following characters: ``! # $ % & ' * + - . ^ _ ` | ~``). One grammar governs every field section, so the request and response header sections are checked and so are their trailer sections when the message framing carried one.\n\nNo message the proxy reads delivers such a name today. An HTTP/1.1 field name that is not a `token` is rejected by the message parser, and the HTTP/2 and HTTP/3 decoders the proxy is built on refuse one too, as RFC 9113 §8.2.1 asks a recipient to: the HTTP/2 decoder treats the refusal as an error of the whole connection, so the client or origin that sent the name sees the connection close, every stream on it with it. The rule reads every name a field section holds, so it would report one a capture or a later decoder carried."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_5_1,
            RFC_9110_5_6_2,
            RFC_9110_6_5,
            RFC_9113_8_2_1,
            RFC_9114_4_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The walk over a transaction's four field sections hands each one its
    /// author.** A field name that is not a `token`, or one no deployment
    /// listed, is written by whoever wrote the section it sits in — the request's
    /// two sections by the client, the response's two by the origin.
    ///
    /// The grammar is stated for fields, with no clause naming a direction or a
    /// section, so every field the transaction carries is read.
    /// cite(RFC 9110 § 5): "Fields are sent and received within the header and trailer sections of messages"
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[Example {
            compliance: Compliance::Compliant,
            label: None,
            snippet: "Host: example.com\nContent-Type: text/plain\nX-Custom-Header: v",
        }]
    }
}

impl Rule for HeaderFieldNamesTokenValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each section is read on its own and the finding it yields is kept. A
        // field name the request wrote is not one the response wrote, and a
        // trailer section's names are not its header section's: each is a
        // different list of names written at a different point by a peer that
        // could have got the others right. Stopping at the first meant one
        // section's defect stood in for every section after it, and the ones
        // never read were silent rather than clean. Within a section the first
        // offending name is still the one reported.
        //
        // All four, in wire order, from the shared walk. A trailer field name is
        // a field name, so the same grammar reaches it; a transaction the
        // upstream never answered has no response half; and which sections exist
        // at all is the framing's answer, not this rule's.
        // cite(RFC 9110 § 6.5): "Fields (Section 5) that are located within a "trailer section" are referred to as "trailer fields""
        crate::helpers::headers::transaction_field_sections(tx)
            .filter_map(|(section, party, headers)| check_section(section, party, headers, ctx))
            .collect()
    }
}

/// Walk one field section, reporting the first field name that is not a `token`.
fn check_section(
    section: &str,
    party: crate::lint::Party,
    fields: &hyper::HeaderMap,
    ctx: &crate::rules::RuleContext<'_>,
) -> Option<Violation> {
    for (k, _v) in fields.iter() {
        // The one check a § 5.1 validator still owes -- that the name is not
        // uppercase -- is not observable from this representation, and so is enforced
        // nowhere in this rule: the HTTP/1 parser folds case on the way in, and the
        // HTTP/2 and HTTP/3 decoders reject an uppercase name outright, so `as_str()`
        // has already been made lowercase by the time any rule reads it.
        // cite(RFC 9114 § 4.2): "A request or response containing uppercase characters in field names MUST be treated as malformed"
        if let Some(v) = check_header_name(section, party, k.as_str(), ctx) {
            return Some(v);
        }
    }
    None
}

// Extracted helper to make the message/violation formatting testable without needing
// to construct a `HeaderName`, which no longer admits a name this would report.
//
// HTTP/2 and HTTP/3's own field-name validation prohibits control characters, SP,
// uppercase and COLON, and leaves the rest of the RFC 9110 § 5.1 check to the
// recipient; the decoders the proxy is built on perform it, DQUOTE included, so a
// name reaches this check only from a source that skipped them.
// cite(RFC 9113 § 8.2.1): "HTTP/2 implementations SHOULD validate field names and values according to their definitions in Sections 5.1 and 5.5 of [HTTP], respectively, and treat messages that contain prohibited characters as malformed"
// cite(RFC 9114 § 4.2): "Properties of HTTP field names and values are discussed in more detail in Section 5.1 of [HTTP]"
fn check_header_name(
    section: &str,
    party: crate::lint::Party,
    name: &str,
    ctx: &crate::rules::RuleContext<'_>,
) -> Option<Violation> {
    // The production is defined in § 5.1; the quote is the collected grammar's copy,
    // where it sits beside a neighbour rather than alone between two paragraphs, so
    // there is enough of it to stand as evidence. The `tchar` set it expands to is
    // transcribed once, in the shared helper, and read from there.
    // cite(RFC 9110 § A): "field-name = token field-value = *field-content"
    if let Some(c) = crate::helpers::token::find_invalid_token_char(name) {
        // Which of the two the octet is is `token`'s question and not this
        // rule's: an octet nobody typed and one a sender chose are the same
        // failure of `1*tchar` and two different things to go and fix.
        return Some(ctx.by(party).report_with(
            token_character(c),
            format!(
                "Field name '{}' in the {} contains invalid character: {}",
                name,
                section,
                crate::helpers::shown::describe_char(c)
            ),
        ));
    }
    None
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &HeaderFieldNamesTokenValid;

#[cfg(test)]
mod tests {
    use super::*;

    use hyper::header::{HeaderName, HeaderValue};
    use rstest::rstest;

    #[rstest]
    #[case(vec![("host", "example")], false)]
    #[case(vec![("content-type", "text/plain")], false)]
    #[case(vec![("x-custom-header", "v")], false)]
    fn check_request_cases(
        #[case] header_pairs: Vec<(&str, &str)>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = HeaderFieldNamesTokenValid;

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(header_pairs.as_slice());

        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );

        if expect_violation {
            assert!(violation.is_some());
        } else {
            assert!(violation.is_none());
        }
        Ok(())
    }

    #[rstest]
    #[case(vec![("etag", "\"abc\"")], false)]
    fn check_response_cases(
        #[case] header_pairs: Vec<(&str, &str)>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = HeaderFieldNamesTokenValid;

        let tx =
            crate::test_helpers::make_test_transaction_with_response(200, header_pairs.as_slice());

        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );

        if expect_violation {
            assert!(violation.is_some());
        } else {
            assert!(violation.is_none());
        }
        Ok(())
    }

    /// The domain the rule actually polices. The HTTP/1 field-name parser is the
    /// `token` grammar exactly, so a name it accepts can never violate this rule.
    #[rstest]
    #[case("x@bad")]
    #[case("bad header")]
    #[case("header:with:colon")]
    fn names_the_http1_parser_rejects_never_reach_the_rule(#[case] name: &str) {
        assert!(
            HeaderName::from_bytes(name.as_bytes()).is_err(),
            "'{}' would reach a HeaderMap, so the rule must be tested on it",
            name
        );
    }

    /// **No decoder hands this rule a name it would report.** `from_bytes` is
    /// the HTTP/1 parser's constructor and the capture reader's, and
    /// `from_lowercase` the HTTP/2 and HTTP/3 decoders'; neither admits an octet
    /// outside `tchar` after a valid one. Until `http` 1.6 `from_lowercase`
    /// admitted DQUOTE, the one such octet, and the rule reported it in each of
    /// the four field sections. Should a later release admit one again, this
    /// fails, and the rule has a reach to be tested on once more.
    #[test]
    fn no_decoder_delivers_a_name_outside_the_token_grammar() {
        for octet in 0u8..=255 {
            let tchar = octet.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&octet);
            if tchar {
                continue;
            }
            let name = [b'x', octet];
            assert!(
                HeaderName::from_bytes(&name).is_err(),
                "from_bytes holds a name with {octet:#04x}"
            );
            assert!(
                HeaderName::from_lowercase(&name).is_err(),
                "from_lowercase holds a name with {octet:#04x}"
            );
        }
    }

    #[rstest]
    #[case("host", false, None)]
    #[case("x\"bad", true, Some('"'))]
    fn check_header_name_helper_cases(
        #[case] name: &str,
        #[case] expect_violation: bool,
        #[case] expected_char: Option<char>,
    ) -> anyhow::Result<()> {
        // The context is assembled the way dispatch assembles one, so a
        // declared defect resolves its configured severity here too — the same
        // reason `content_type_valid` builds one for its direct reading.
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "header_field_names_token_valid",
        ]);
        let resolved = HeaderFieldNamesTokenValid
            .prepare(&cfg)
            .expect("a preparable config");
        let severities = crate::rules::violations_for(&HeaderFieldNamesTokenValid, &cfg);
        let ctx = crate::rules::RuleContext::new(&resolved)
            .with_violations(&HeaderFieldNamesTokenValid, &severities);
        let res = super::check_header_name(
            "request header section",
            crate::lint::Party::Client,
            name,
            &ctx,
        );

        if expect_violation {
            assert!(res.is_some(), "expected violation for '{}'", name);
            let v = res.unwrap();
            assert!(v.message.contains(name));
            assert!(v.message.contains("request header section"));
            if let Some(c) = expected_char {
                assert!(v.message.contains(&c.to_string()));
            }
        } else {
            assert!(res.is_none(), "expected no violation for '{}'", name);
        }
        Ok(())
    }

    /// A NonCompliant snippet the rule cannot flag documents a detection that
    /// does not exist, and a field name neither constructor accepts is a snippet
    /// no message can carry, so the rule publishes none: no decoder delivers a
    /// name it would report. `from_bytes` folds case the way an HTTP/1 parser
    /// does; `from_lowercase` is the HTTP/2 and HTTP/3 path.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = HeaderFieldNamesTokenValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);

        for ex in rule.examples() {
            let mut section = hyper::HeaderMap::new();
            for line in ex.snippet.lines().filter(|l| !l.trim().is_empty()) {
                let (raw, value) = line
                    .split_once(": ")
                    .unwrap_or_else(|| panic!("not a field line: {line:?}"));
                let name = HeaderName::from_bytes(raw.as_bytes())
                    .or_else(|_| HeaderName::from_lowercase(raw.to_ascii_lowercase().as_bytes()))
                    .unwrap_or_else(|_| {
                        panic!(
                            "no HTTP version can carry the field name {raw:?}, \
                             so no message can carry this example"
                        )
                    });
                section.append(
                    name,
                    HeaderValue::from_str(value).expect("valid field value"),
                );
            }

            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
            if ex.label.is_some_and(|l| l.starts_with("Trailer section")) {
                tx.response.as_mut().unwrap().trailers = Some(section);
            } else {
                tx.response.as_mut().unwrap().headers = section;
            }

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
                    found.unwrap_or_else(|| {
                        panic!("rule accepts its NonCompliant example {:?}", ex.snippet)
                    });
                }
            }
        }
    }

    #[test]
    fn valid_trailer_field_names_are_not_flagged() {
        let rule = HeaderFieldNamesTokenValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("trailer", "x-checksum")],
        );
        tx.request.trailers = Some(crate::test_helpers::make_headers_from_pairs(&[(
            "x-request-checksum",
            "abc",
        )]));
        tx.response.as_mut().unwrap().trailers = Some(
            crate::test_helpers::make_headers_from_pairs(&[("x-checksum", "abc123")]),
        );

        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .is_none());
    }

    #[test]
    fn needs_no_response() {
        let rule = HeaderFieldNamesTokenValid;
        assert!(!rule.needs_response());
    }
}
