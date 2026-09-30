// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::problem_details::{PROBLEM_DETAILS_MISSING, RFC_9457_1};
use crate::violations::ViolationDef;

/// One entry, and it is advice: an error response with no error format on it.
static DECLARED: &[&ViolationDef] = &[&PROBLEM_DETAILS_MISSING];

pub struct ProblemDetailsContentType;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9457_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9457",
    section: Some("3"),
    url: "https://www.rfc-editor.org/rfc/rfc9457.html#section-3",
    note: "The problem details JSON object, and the media type that identifies it: `application/problem+json`",
};
const RFC_9457_B: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9457",
    section: Some("B"),
    url: "https://www.rfc-editor.org/rfc/rfc9457.html#appendix-B",
    note: "The equivalent XML format and its media type, `application/problem+xml` — the second value this rule accepts is defined in an appendix, not in the body of the document",
};
const RFC_9110_8_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3",
    note: "The field this rule reads: that it is a singleton and what recipients do when it is sent twice (the reason a duplicated field line is declined), and, in §8.3.1, that its type and subtype tokens are case-insensitive",
};

impl RuleMeta for ProblemDetailsContentType {
    fn id(&self) -> &'static str {
        "problem_details_content_type"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Reports an error response (4xx or 5xx) whose `Content-Type` is one of the three **generic** JSON or XML media types — `application/json`, `application/xml`, `text/xml` — as a candidate for problem details, the format RFC 9457 defines to carry machine-readable details of an error as `application/problem+json` or `application/problem+xml`. RFC 9457 obsoletes RFC 7807.\n\n**The finding is advisory: no RFC requires problem details.** RFC 9457 says they \"can be used with any HTTP status code, but they most naturally fit the semantics of 4xx and 5xx responses\", which is where this rule looks, and it twice says that a sender with a format of its own should keep it: §1 notes that where the response is still a representation of a resource \"it's often preferable to describe the relevant details in that application's format\", and §4 that problem details are \"intended to avoid the necessity of establishing new 'fault' or 'error' document formats, not to replace existing domain-specific formats\". A finding means this error response carries no error format at all, not that its sender did anything wrong.\n\nThat is why the reported set stops at the three generic media types. A subtype ending in `+json` or `+xml` (`application/hal+json`, `application/vnd.api+json`) names a specific format, so the sender has the one RFC 9457 prefers and the rule says nothing. It also says nothing about a `Content-Type` it cannot parse, which is `content_type_valid`'s finding, nor about a response carrying no `Content-Type` at all, which is `content_type_present`'s. A response carrying **two** `Content-Type` field lines is declined for a third reason: RFC 9110 §8.3 says recipients often act on the last syntactically valid member, so which media type the peer reads is not knowable, and `content_type_valid` reports the duplication itself."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9457_1, RFC_9457_3, RFC_9457_B, RFC_9110_8_3]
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
                label: Some("problem details, in the media type that names them"),
                snippet: "HTTP/1.1 400 Bad Request\nContent-Type: application/problem+json\n\n{\"type\":\"https://example.com/probs/out-of-credit\",\"title\":\"You do not have enough credit\",\"status\":400}",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("an application's own error format — RFC 9457 §4 says to keep it"),
                snippet: "HTTP/1.1 422 Unprocessable Content\nContent-Type: application/vnd.api+json\n\n{\"errors\":[{\"status\":\"422\",\"title\":\"must be a positive integer\"}]}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("the content is problem details; the media type does not say so"),
                snippet: "HTTP/1.1 500 Internal Server Error\nContent-Type: application/json\n\n{\"type\":\"https://example.com/probs/internal\",\"title\":\"Internal error\",\"status\":500}",
            },
        ]
    }
}

impl Rule for ProblemDetailsContentType {
    // No sentence scopes this rule to responses on its own. What does is the
    // status gate below: the question the rule asks is about a status code, and
    // only a response has one. The cite lives there, at its narrowest site,
    // rather than being repeated here.
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            let resp = tx.response.as_ref()?;

            // The permission is unconditional and the fit is not, so the gate is the
            // second half of the sentence: nothing is wrong with problem details on
            // a 200, and there is nothing to advise about one either.
            // cite(RFC 9457 § 1): "Problem details can be used with any HTTP status code, but they most naturally fit the semantics of 4xx and 5xx responses."
            if resp.status < 400 {
                return None;
            }

            // A response with no `Content-Type` is `content_type_present`'s
            // finding, and a value that is not a media type is
            // `content_type_valid`'s. Neither is answered here.
            //
            // Neither is a second field line: that rule reports it, and this one
            // cannot advise past it, because `get` reads the first value while the
            // recipient is likely to act on the last. Advising against a media type
            // the peer never reads would be advice about a message that does not
            // exist -- and the last line here may well be `application/problem+json`.
            // cite(RFC 9110 § 8.3): "Recipients often attempt to handle this error by using the last syntactically valid member of the list, leading to potential interoperability and security issues if different implementations have different error handling behaviors."
            if resp.headers.get_all("content-type").iter().count() > 1 {
                return None;
            }

            // As written: a parameter may carry `obs-text` in a quoted-string.
            let ct_str = crate::helpers::headers::first_field_line_as_written(
                &resp.headers,
                "content-type",
            )?;
            let parsed = crate::helpers::media_type::parse_media_type(&ct_str).ok()?;

            // Folded once, here, rather than at each comparison below.
            // cite(RFC 9110 § 8.3.1): "The type and subtype tokens are case-insensitive."
            let t = parsed.type_.to_ascii_lowercase();
            let sub = parsed.subtype.to_ascii_lowercase();

            // The response already carries problem details. The JSON serialization
            // is named in the body of the document and the XML one only in an
            // appendix, so the two halves of this test come from two places.
            // cite(RFC 9457 § 3): "When serialized in a JSON document, that format is identified with the "application/problem+json" media type."
            // cite(RFC 9457 § B): "The media type for this format is "application/problem+xml"."
            if t == "application" && (sub == "problem+json" || sub == "problem+xml") {
                return None;
            }

            // Only the three media types that name a syntax and no format on top of
            // it: `application/json` is the media type for JSON text, and RFC 7303
            // names its two XML counterparts in the same breath as "a more specific
            // media type", which is the distinction this table draws. What the
            // §4.1 SHOULD requires is not borrowed here -- it is the *document
            // entities* bullet of a four-way list, and it is quoted for the contrast
            // it draws, not for its modal. `text/xml` is in the table because its
            // registration is `application/xml`'s with one field changed.
            // cite(RFC 8259 § 11): "The media type for JSON text is application/json."
            // cite(RFC 7303 § 4.1): "The media types application/xml or text/xml, or a more specific media type (see Section 9.6), SHOULD be used."
            // cite(RFC 7303 § 9.2): "The registration information for text/xml is in all respects the same as that given for application/xml above (Section 9.1), except that the "Type name" is "text"."
            //
            // A `+json` or `+xml` subtype is a sender naming a format it already
            // has, which is the case the document twice says to leave alone.
            // cite(RFC 9457 § 1): "If the response is still a representation of a resource, for example, it's often preferable to describe the relevant details in that application's format."
            // cite(RFC 9457 § 4): "Problem details are intended to avoid the necessity of establishing new "fault" or "error" document formats, not to replace existing domain-specific formats."
            if !matches!(
                (t.as_str(), sub.as_str()),
                ("application", "json") | ("application", "xml") | ("text", "xml")
            ) {
                return None;
            }

            // No sentence in RFC 9457 is violated by any of this: what is left once
            // the document's own exemptions are honoured is the case it was written
            // for, an application with no error format of its own. So the finding is
            // advice and the message says so.
            Some(ctx.report_with(&PROBLEM_DETAILS_MISSING, format!(
                    "Error response carries the generic media type '{}'; problem details (RFC 9457) would describe the error in a machine-readable form, as 'application/problem+json' or 'application/problem+xml'. Advisory: no RFC requires them, and an application that already has an error format of its own should keep using it",
                    ct_str
                )))
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ProblemDetailsContentType;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// The one entry, and its severity: `info`, because no sentence is broken
    /// and the message contradicts nothing. A `[violations.*]` key is what
    /// raises it for an operator who wants problem details everywhere.
    #[test]
    fn the_advisory_finding_names_its_entry_and_carries_its_severity() {
        let rule = ProblemDetailsContentType;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            500,
            &[("content-type", "application/json")],
        );
        let found = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(found.violation, "problem_details_missing");
        assert_eq!(found.severity, crate::lint::Severity::Info);
    }

    #[rstest]
    #[case(400, Some("application/problem+json"), false)]
    #[case(400, Some("application/PROBLEM+JSON"), false)]
    #[case(400, Some("application/problem+JSON"), false)]
    #[case(500, Some("application/problem+xml"), false)]
    #[case(500, Some("application/json"), true)]
    #[case(500, Some("APPLICATION/JSON"), true)]
    #[case(404, Some("application/json; charset=utf-8"), true)]
    #[case(500, Some("application/xml"), true)]
    #[case(500, Some("text/xml"), true)]
    // A `+json` / `+xml` subtype names a format the sender already has, which is
    // the case RFC 9457 §1 and §4 say is often the better answer. Each of these
    // was reported before the premise was audited.
    #[case(500, Some("application/hal+json"), false)]
    #[case(500, Some("application/vnd.api+json"), false)]
    #[case(500, Some("application/soap+xml"), false)]
    // Not a registered media type at all, so the rule has nothing to say.
    #[case(500, Some("text/problem+json"), false)]
    #[case(500, Some("text/json"), false)]
    #[case(500, Some("application/problem+xml; charset=utf-8"), false)]
    #[case(500, Some("text/html"), false)]
    #[case(500, Some("not-a-media"), false)]
    #[case(200, Some("application/json"), false)]
    #[case(399, Some("application/json"), false)]
    #[case(404, None, false)]
    fn check_cases(
        #[case] status: u16,
        #[case] content_type: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = ProblemDetailsContentType;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(
                &content_type
                    .map(|v| ("content-type", v))
                    .into_iter()
                    .collect::<Vec<_>>(),
            ),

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
        if expect_violation {
            assert!(v.is_some(), "expected a finding for {content_type:?}");
            let msg = v.unwrap().message;
            // Keyed on the clause that distinguishes this finding, not on the
            // wording of the advice around it.
            assert!(msg.contains("generic media type"), "{msg}");
            assert!(msg.contains(content_type.unwrap()), "{msg}");
        } else {
            assert!(
                v.is_none(),
                "unexpected finding for {content_type:?}: {v:?}"
            );
        }
        Ok(())
    }

    /// Two `Content-Type` field lines: `content_type_valid`
    /// reports the duplication, and this rule declines rather than advise
    /// against a value the recipient is unlikely to be the one acting on. Both
    /// orders, because reading the first value is what makes the order matter.
    #[rstest]
    #[case(&["application/json", "application/problem+json"])]
    #[case(&["application/problem+json", "application/json"])]
    fn duplicate_content_type_lines_are_declined(#[case] values: &[&str]) {
        let rule = ProblemDetailsContentType;
        let pairs: Vec<(&str, &str)> = values.iter().map(|v| ("content-type", *v)).collect();
        let tx = crate::test_helpers::make_test_transaction_with_response(500, &pairs);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none(), "{values:?}: {v:?}");
    }

    /// The neighbour named above reports the message this rule declines, so the
    /// decline costs no coverage. Executed rather than assumed.
    #[test]
    fn the_owning_rule_reports_the_duplication_this_rule_declines() {
        use crate::rules::RuleMeta as _;
        let owner = crate::rules::content_type_valid::ContentTypeValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            500,
            &[
                ("content-type", "application/json"),
                ("content-type", "application/problem+json"),
            ],
        );
        let v = crate::test_helpers::run_rule(
            &owner,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[owner.id()]),
        );
        assert!(v.is_some(), "the owning rule said nothing");
    }

    #[test]
    fn needs_a_response() {
        let rule = ProblemDetailsContentType;
        assert!(rule.needs_response());
    }

    /// Each published snippet, judged by this rule, must reach the verdict its
    /// label carries -- and at least one of them must actually produce the
    /// finding, so the guard cannot pass by never firing.
    #[test]
    fn published_examples_are_judged_by_this_rule() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = ProblemDetailsContentType;
        let mut saw_a_finding = false;

        for ex in rule.examples() {
            let mut lines = ex.snippet.lines();
            let status = lines
                .next()
                .and_then(|line| line.strip_prefix("HTTP/1.1 "))
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|code| code.parse::<u16>().ok())
                .unwrap_or_else(|| {
                    panic!(
                        "the first line of an example is its status line: {:?}",
                        ex.snippet
                    )
                });
            let headers: Vec<(&str, &str)> = lines
                .take_while(|l| !l.trim().is_empty())
                .map(|l| {
                    l.split_once(": ")
                        .unwrap_or_else(|| panic!("not a field line: {l:?}"))
                })
                .collect();

            let tx = crate::test_helpers::make_test_transaction_with_response(status, &headers);
            let v = crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
            );
            match ex.compliance {
                Compliance::Compliant => assert!(v.is_none(), "{}: {v:?}", ex.snippet),
                Compliance::NonCompliant => {
                    assert!(v.is_some(), "{}", ex.snippet);
                    saw_a_finding = true;
                }
            }
        }
        assert!(saw_a_finding, "no published example reaches the finding");
    }

    /// A `Content-Type` parameter may carry `obs-text` in a quoted-string, and the
    /// type beside it is still the type: a line `to_str` refused used to be skipped.
    /// `octet` is `e` for the ASCII control, which draws the same entry.
    #[rstest::rstest]
    #[case::latin1(0xE9)]
    #[case::ascii(b'e')]
    fn a_quoted_latin1_octet_leaves_the_type_read(#[case] octet: u8) {
        let value = |before: &str, after: &str| {
            let mut v = before.as_bytes().to_vec();
            v.push(octet);
            v.extend_from_slice(after.as_bytes());
            hyper::header::HeaderValue::from_bytes(&v).expect("obs-text is a field value")
        };
        let mut tx = crate::test_helpers::make_test_transaction_with_response(404, &[]);
        tx.response
            .as_mut()
            .unwrap()
            .headers
            .insert("content-type", value("application/json; x=\"caf", "\""));
        let history = crate::transaction_history::TransactionHistory::empty();
        let found = crate::test_helpers::run_rule_all(
            &ProblemDetailsContentType,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "problem_details_content_type",
            ]),
        );
        assert!(
            found
                .iter()
                .any(|v| v.violation == "problem_details_missing"),
            "{found:?}"
        );
    }
}
