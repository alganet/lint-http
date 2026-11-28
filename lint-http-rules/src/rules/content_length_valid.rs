// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::content_length::{
    content_length_defect, CONTENT_LENGTH_CHARACTER_FORBIDDEN, CONTENT_LENGTH_EMPTY,
    CONTENT_LENGTH_MEMBERS_CONFLICTING, CONTENT_LENGTH_NUMERAL_INVALID, RFC_9110_8_6, RFC_9112_6_3,
};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::ViolationDef;

pub struct ContentLengthValid;

/// Everything this rule reports, and all of it belongs to the field rather than
/// to this reading of it.
///
/// The messages come from `validate_content_length`, which four other rules
/// call as a gate — so the defects are the *helper's* and the subject is the
/// field's, not this rule's. What is left here is the claim that a malformed or
/// self-contradictory `Content-Length` is worth reporting wherever it appears,
/// which is why the rule reads both directions and cites the sentence saying
/// the field describes a representation rather than a direction.
///
/// [`FIELD_LINE_DUPLICATED`] is the one that is not the helper's: lines that
/// agree frame the message as one line does, so the helper answers `Ok`, and
/// what is left is RFC 9110 § 5.3's question of whether the sender may write
/// the second line of a field that is no list.
static DECLARED: &[&ViolationDef] = &[
    &CONTENT_LENGTH_EMPTY,
    &CONTENT_LENGTH_CHARACTER_FORBIDDEN,
    &CONTENT_LENGTH_NUMERAL_INVALID,
    &CONTENT_LENGTH_MEMBERS_CONFLICTING,
    &FIELD_LINE_DUPLICATED,
];

impl RuleMeta for ContentLengthValid {
    fn id(&self) -> &'static str {
        "content_length_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Message Content-Length")
    }

    fn description(&self) -> &'static str {
        "This rule validates `Content-Length` header values for syntax and consistency:\n\n- Each `Content-Length` header value must be a non-negative decimal integer (no signs, no decimals).\n- A `Content-Length` header with an empty value or containing non-digit characters is invalid.\n- When multiple `Content-Length` header fields are present, their trimmed numeric values MUST be identical.\n- When they are identical, the second line is still one RFC 9110 §5.3 forbids the sender: `1*DIGIT` is no list. The message frames as one line would, which is why the length is not in question, and lines that disagree are reported as the disagreement instead. Lines that agree as numbers but not as strings (`010` beside `10`) are said to be a length Fetch's extraction, which browsers follow, finds nothing in.\n- One line written as a list (`42, 42`, `42,`, `042, 42`) is reported as the comma `DIGIT` does not admit: RFC 9112 §6.3 has a recipient frame it by its one value, and RFC 9110 §8.6 lets a recipient reject it, so neither is the sender's licence; the finding says which of the two costs the spelling carries. A list on a second line is that line's finding alone.\n\nThe field lines are read as the octets the sender wrote, so an octet outside US-ASCII is reported as the character `DIGIT` does not admit rather than as a verdict about the value's encoding — the whole production is ten visible US-ASCII characters, so there was never anything for the encoding to say first.\n\nImproper `Content-Length` values can lead to message framing errors or truncated bodies; the rule flags invalid or inconsistent values."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9110_8_6, RFC_9112_6_3, RFC_9110_5_3]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **A `Content-Length` states the length of the content its own sender
    /// framed**, so a value that is empty, over-large, or two field lines
    /// disagreeing is the framing peer's defect — the request's and then the
    /// response's, read by the same four-verdict helper.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "Content-Length: 0\nContent-Length: 10\nContent-Length:  20  ",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("Repeated field lines carrying one length: the field is no list, so the second line is one a sender must not generate"),
                snippet: "HTTP/1.1 200 OK\nContent-Length: 10\nContent-Length:  10 ",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "Content-Length: -1\nContent-Length: +1\nContent-Length: 1.5\nContent-Length: abc\nContent-Length:",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("Repeated field lines naming two lengths"),
                snippet: "HTTP/1.1 200 OK\nContent-Length: 10\nContent-Length: 20",
            },
        ]
    }
}

impl Rule for ContentLengthValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each section is read on its own and the finding it yields is kept. A
        // request whose `Content-Length` does not derive says nothing about
        // whether the response's does, and the two are different peers' framing
        // of two different bodies. Within a section the precedence between the
        // defects a value can carry is unchanged.
        let mut out = Vec::new();
        {
            // The field is defined by what it describes, not by direction, so it is checked
            // on both sides below. The `1*DIGIT` grammar and the §6.3 comma-list rule are
            // deliberately *not* re-quoted here: `validate_content_length` owns both, and a
            // second copy of a helper's production is the duplicate-transcription trap.
            // What this rule keeps is its own claim — that a malformed or self-contradictory
            // Content-Length is worth reporting wherever it appears.
            // cite(RFC 9110 § 8.6): "The "Content-Length" header field indicates the associated representation's data length as a decimal non-negative integer number of octets."
            let check = |headers: &hyper::HeaderMap,
                         version: &str,
                         party: crate::lint::Party|
             -> Option<Violation> {
                match crate::helpers::content_length::validate_content_length(headers) {
                    // Lines that agree frame the message as one does, which is
                    // the helper's answer; whether the sender could write the
                    // second is § 5.3's, and `1*DIGIT` admits no list.
                    // cite(RFC 9110 § 5.3): "a sender MUST NOT generate multiple field lines with the same name in a message (whether in the headers or trailers) or append a field line when a field line of the same name already exists in the message, unless that field's definition allows multiple field line values to be recombined as a comma-separated list"
                    Ok(_) => {
                        let lines = crate::helpers::headers::field_lines_as_written(
                            headers,
                            "content-length",
                        );
                        let repeated = (lines.len() > 1).then(|| {
                            let written: Vec<String> = lines
                                .iter()
                                .map(|l| {
                                    format!(
                                        "'{}'",
                                        crate::helpers::shown::shown_in_finding(
                                            crate::helpers::headers::trim_ows(l)
                                        )
                                    )
                                })
                                .collect();
                            // Agreeing as numbers is RFC 9112 § 6.3's test; Fetch's
                            // is the string, so `030` beside `30` frames by 30 for
                            // one reader and by nothing for a browser.
                            let agree = if one_string_repeated(&lines) {
                                "they agree, so the length is not in question"
                            } else {
                                "they agree as numbers but not as strings, so RFC 9112 \u{a7}6.3 frames the message by them and Fetch \u{a7}3.4's extraction, which browsers follow, finds no length in them"
                            };
                            ctx.by(party).report_with(
                                &FIELD_LINE_DUPLICATED,
                                format!(
                                    "Content-Length is written on {} field lines ({}); {agree}, \
                                     but the field is one `1*DIGIT` and no list, and a sender must \
                                     not generate it twice",
                                    lines.len(),
                                    written.join(", ")
                                ),
                            )
                        });
                        // One line written as a list frames the message as the
                        // lines would, which is the helper's answer, and is no
                        // more the sender's to write: `1*DIGIT` admits no comma,
                        // and § 8.6's leave to read `42, 42` as one value is the
                        // recipient's. Two lines are the finding above.
                        repeated.or_else(|| {
                            lines
                                .first()
                                .and_then(|line| written_as_a_list(line))
                                .map(|message| {
                                    ctx.by(party)
                                        .report_with(&CONTENT_LENGTH_CHARACTER_FORBIDDEN, message)
                                })
                        })
                    }
                    Err(e) => {
                        // What a value that is no length costs. Over HTTP/1.x
                        // with no Transfer-Encoding to frame the message
                        // instead, § 6.3 makes it the end of the connection.
                        // The version is the section's own: a proxy may have
                        // received the request over HTTP/2 and the response
                        // over HTTP/1.1.
                        // cite(RFC 9112 § 6.3): "If a message is received without Transfer-Encoding and with an invalid Content-Length header field, then the message framing is invalid and the recipient MUST treat it as an unrecoverable error, unless the field value can be successfully parsed as a comma-separated list (Section 5.6.1 of [HTTP]), all values in the list are valid, and all values in the list are the same (in which case, the message is processed with that single value used as the Content-Length field value)."
                        let unframed = if crate::http_version::major(version) == Some(1)
                            && !headers.contains_key("transfer-encoding")
                        {
                            "; with no Transfer-Encoding beside it, RFC 9112 \u{a7}6.3 has the recipient treat the framing as an unrecoverable error and close the connection"
                        } else {
                            ""
                        };
                        // The format strings stay where their arguments are; the
                        // id comes from the helper's subject, because the helper
                        // is what four other rules read this field through.
                        let message = match &e {
                            crate::helpers::content_length::ContentLengthError::Empty => {
                                format!("{}, so it states no length a recipient can frame the message by{unframed}", without_digits(headers))
                            }
                            crate::helpers::content_length::ContentLengthError::InvalidCharacter(c, s) => {
                                format!(
                                    "Invalid Content-Length value '{}': contains {}, so it states no length a recipient can frame the message by{unframed}",
                                    crate::helpers::shown::shown_in_finding(s),
                                    crate::helpers::shown::describe_char(*c),
                                )
                            }
                            crate::helpers::content_length::ContentLengthError::TooLarge(s) => {
                                // The value, and not this tool's integer: § 8.6 has a
                                // recipient anticipate large numerals, and one past
                                // 2^128 frames no message any recipient can hold.
                                format!(
                                    "Content-Length '{}' is a numeral of {} digits, past any length a recipient can hold, so no message can be framed by it",
                                    crate::helpers::shown::shown_in_finding(s),
                                    crate::helpers::headers::trim_ows(s).len()
                                )
                            }
                            crate::helpers::content_length::ContentLengthError::MultipleValuesDiffer(
                                a,
                                b,
                            ) => {
                                format!(
                                    "Content-Length states two different lengths, '{}' and '{}', so the message has no length a recipient can frame it by",
                                    crate::helpers::shown::shown_in_finding(a),
                                    crate::helpers::shown::shown_in_finding(b)
                                )
                            }
                        };

                        Some(
                            ctx.by(party)
                                .report_with(content_length_defect(&e), message),
                        )
                    }
                }
            };

            // Request
            out.extend(check(
                &tx.request.headers,
                &tx.request.version,
                crate::lint::Party::Client,
            ));

            // Response
            if let Some(resp) = &tx.response {
                out.extend(check(
                    &resp.headers,
                    &resp.version,
                    crate::lint::Party::Server,
                ));
            }
        }
        out
    }
}

/// Which of a `Content-Length` field's lines carries no digits, said for the
/// finding.
///
/// "Content-Length carries no digits" was said of the field whatever its lines
/// held, and `30` / `,` / `30` carries 30 twice: the line that frames nothing
/// is the comma. An empty value is still said to be empty, and the field lines
/// are named when there are several, so the reader finds the one to remove.
fn without_digits(headers: &hyper::HeaderMap) -> String {
    let lines = crate::helpers::headers::field_lines_as_written(headers, "content-length");
    let quoted = |l: &str| {
        format!(
            "'{}'",
            crate::helpers::shown::shown_in_finding(crate::helpers::headers::trim_ows(l))
        )
    };
    let digitless: Vec<String> = lines
        .iter()
        .filter(|l| !l.chars().any(|c| c.is_ascii_digit()))
        .map(|l| quoted(l))
        .collect();
    match (lines.len(), digitless.as_slice()) {
        (n, [one]) if n > 1 => format!(
            "Content-Length is written on {n} field lines ({}), and {one} carries no digits",
            lines
                .iter()
                .map(|l| quoted(l))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        (n, _) if n > 1 => format!(
            "Content-Length is written on {n} field lines ({}), and {} carry no digits",
            lines
                .iter()
                .map(|l| quoted(l))
                .collect::<Vec<_>>()
                .join(", "),
            digitless.join(" and ")
        ),
        (_, [one]) if one != "''" => format!("Content-Length {one} carries no digits"),
        _ => "Content-Length carries no digits".to_string(),
    }
}

/// What a single `Content-Length` line written as a list costs, said for the
/// finding, or `None` for a line that is not one.
///
/// The cost turns on whether the members are one string repeated. RFC 9110
/// § 8.6 lets a recipient reject even `42, 42` or read it as the one value, and
/// Fetch's extraction, which browsers follow, takes `42, 42` and finds no
/// length in `30,`, `,30` or `030, 30`, whose members differ as strings though
/// RFC 9112 § 6.3's list reading frames each by 30.
// cite(RFC 9110 § 8.6): "a recipient of a Content-Length header field value consisting of the same decimal value repeated as a comma-separated list (e.g, "Content-Length: 42, 42") MAY either reject the message as invalid or replace that invalid field value with a single instance of the decimal value"
// cite(Fetch § 3.4): "Otherwise, if value is not candidateValue, return failure."
fn written_as_a_list(line: &str) -> Option<String> {
    let value = crate::helpers::headers::trim_ows(line);
    if !value.contains(',') {
        return None;
    }
    let cost = if one_string_repeated(std::slice::from_ref(&line)) {
        "RFC 9110 \u{a7}8.6 lets a recipient reject the message as invalid or read it as the one value"
    } else {
        "its members are not one string repeated, so Fetch \u{a7}3.4's extraction, which browsers follow, finds no length in it, where RFC 9112 \u{a7}6.3's list reading frames it"
    };
    Some(format!(
        "Content-Length '{}' is written as a list, and the field is one `1*DIGIT`: ',' is no DIGIT, and {cost}; write the length once",
        crate::helpers::shown::shown_in_finding(value)
    ))
}

/// Whether every member of every line is one non-empty string, as Fetch § 3.4
/// compares them: split on the commas outside a quoted string, each piece
/// trimmed, an empty one kept.
fn one_string_repeated<S: AsRef<str>>(lines: &[S]) -> bool {
    let mut members = lines
        .iter()
        .flat_map(|l| crate::helpers::list::split_top_level(l.as_ref(), b","));
    let first = members.next().unwrap_or_default();
    !first.is_empty() && members.all(|m| m == first)
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ContentLengthValid;

#[cfg(test)]
mod tests {
    use super::*;

    use hyper::header::HeaderValue;
    use rstest::rstest;

    #[rstest]
    #[case("0", false)]
    #[case("  20  ", false)]
    #[case("", true)]
    #[case("abc", true)]
    #[case("-1", true)]
    #[case("+1", true)]
    #[case("1.5", true)]
    #[case("340282366920938463463374607431768211456", true)]
    fn check_single_request_values(
        #[case] value: &str,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = ContentLengthValid;

        let tx =
            crate::test_helpers::make_test_transaction_with_headers(&[("content-length", value)]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        if expect_violation {
            assert!(v.is_some(), "value '{}' expected violation", value);
        } else {
            assert!(v.is_none(), "value '{}' expected no violation", value);
        }

        Ok(())
    }

    #[rstest]
    #[case("0", false)]
    #[case("  20  ", false)]
    #[case("", true)]
    #[case("abc", true)]
    #[case("-1", true)]
    #[case("+1", true)]
    #[case("1.5", true)]
    fn check_single_response_values(
        #[case] value: &str,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = ContentLengthValid;

        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-length", value)],
        );

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        if expect_violation {
            assert!(v.is_some(), "response value '{}' expected violation", value);
        } else {
            assert!(
                v.is_none(),
                "response value '{}' expected no violation",
                value
            );
        }

        Ok(())
    }

    /// The cost a sentence states follows the spelling: members that are one
    /// string repeated are § 8.6's to reject or accept, and members that differ
    /// as strings (an empty one, a leading zero) are a length Fetch § 3.4's
    /// extraction finds nothing in, on one line or on two.
    #[rstest]
    #[case::list_same(vec!["10, 10"], "RFC 9110 \u{a7}8.6 lets a recipient reject")]
    #[case::list_empty_member(vec!["10,"], "finds no length in it")]
    #[case::list_spellings(vec!["010, 10"], "finds no length in it")]
    #[case::lines_same(vec!["10", "10"], "they agree, so the length is not in question")]
    #[case::lines_spellings(vec!["010", "10"], "not as strings")]
    fn the_cost_follows_the_spelling(#[case] values: Vec<&str>, #[case] says: &str) {
        let pairs: Vec<(&str, &str)> = values.iter().map(|v| ("content-length", *v)).collect();
        let tx = crate::test_helpers::make_test_transaction_with_headers(&pairs);
        let got = crate::test_helpers::run_rule_all(
            &ContentLengthValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["content_length_valid"]),
        );
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].message.contains(says), "{}", got[0].message);
    }

    /// Lines that disagree are the disagreement; lines that agree frame the
    /// message as one does and are still a second line of a field that is no
    /// list, which § 5.3 forbids the sender. One line holding `10, 10` is not
    /// a repeated line, and is still a list `1*DIGIT` does not derive: § 6.3
    /// has the recipient process it, which is no licence for the sender. A
    /// list beside a second line is the second line's finding alone.
    #[rstest]
    #[case::agree(vec!["10", " 10 "], &["field_line_duplicated"])]
    #[case::three_agree(vec!["10", "10", "10"], &["field_line_duplicated"])]
    #[case::disagree(vec!["10", "20"], &["content_length_members_conflicting"])]
    #[case::one_line_list(vec!["10, 10"], &["content_length_character_forbidden"])]
    #[case::one_line_list_empty_member(vec!["10,"], &["content_length_character_forbidden"])]
    #[case::list_beside_a_line(vec!["10", "10, 10"], &["field_line_duplicated"])]
    #[case::agree_as_numbers_only(vec!["010", "10"], &["field_line_duplicated"])]
    #[case::one_line(vec!["10"], &[])]
    fn check_multiple_values(
        #[case] values: Vec<&str>,
        #[case] expected: &[&str],
    ) -> anyhow::Result<()> {
        let rule = ContentLengthValid;
        let ids = |tx: &crate::http_transaction::HttpTransaction| -> Vec<String> {
            crate::test_helpers::run_rule_all(
                &rule,
                tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
            )
            .into_iter()
            .map(|v| v.violation)
            .collect()
        };

        // request
        let pairs: Vec<(&str, &str)> = values.iter().map(|v| ("content-length", *v)).collect();
        let tx = crate::test_helpers::make_test_transaction_with_headers(&pairs);
        assert_eq!(ids(&tx), expected, "request values {values:?}");

        // response
        let mut tx2 = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm2 = hyper::HeaderMap::new();
        for v in &values {
            hm2.append(hyper::header::CONTENT_LENGTH, HeaderValue::from_str(v)?);
        }
        tx2.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hm2,
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        assert_eq!(ids(&tx2), expected, "response values {values:?}");

        Ok(())
    }

    /// The octet is the alphabet's defect and the finding names it. It used to
    /// be reported as a verdict about the value's encoding, which said nothing
    /// about which octet arrived — and `DIGIT` had already refused it, because
    /// the whole production is visible US-ASCII.
    #[test]
    fn an_octet_outside_us_ascii_is_named_rather_than_called_an_encoding() -> anyhow::Result<()> {
        let rule = ContentLengthValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = hyper::HeaderMap::new();
        let bad_value = HeaderValue::from_bytes(&[0xFF])?;
        hm.insert(hyper::header::CONTENT_LENGTH, bad_value);
        tx.request.headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(v.violation, "content_length_character_forbidden");
        assert!(
            v.message.starts_with(
                "Invalid Content-Length value 'ÿ': contains 0xFF, so it states no length a recipient can frame the message by"
            ),
            "the octet is named, and the value is shown as it was written: {}",
            v.message
        );
        // Over HTTP/1.1 with nothing else to frame the message, § 6.3's
        // consequence is the connection; beside a Transfer-Encoding it is not.
        assert!(v.message.ends_with("close the connection"), "{}", v.message);
        tx.request.headers.insert(
            hyper::header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        let framed = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(
            framed
                .iter()
                .any(|v| v.violation == "content_length_character_forbidden"
                    && !v.message.contains("unrecoverable")),
            "{framed:?}"
        );
        Ok(())
    }

    /// The § 6.3 consequence follows the version the response itself arrived
    /// on, not the request's: a proxy may take the request over HTTP/2 and the
    /// response over HTTP/1.1, or the other way round.
    #[rstest]
    #[case::response_over_http_1_1("HTTP/2.0", "HTTP/1.1", true)]
    #[case::response_over_http_2("HTTP/1.1", "HTTP/2.0", false)]
    fn the_response_is_framed_by_its_own_version(
        #[case] request_version: &str,
        #[case] response_version: &str,
        #[case] unrecoverable: bool,
    ) {
        let rule = ContentLengthValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-length", "abc")],
        );
        tx.request.version = request_version.into();
        tx.response.as_mut().expect("a response").version = response_version.into();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(
            v.message.contains("unrecoverable"),
            unrecoverable,
            "{}",
            v.message
        );
    }

    /// Four ways to get the framing wrong, four ids, and three of them outrank
    /// the fourth: the overlong numeral is the one no sentence refuses, so it
    /// stays `warn` while the rest are `error`. One rule severity said all four
    /// at once.
    #[test]
    fn each_defect_is_the_fields_and_carries_its_own_rank() {
        for (value, id, severity) in [
            ("", "content_length_empty", crate::lint::Severity::Error),
            (
                "1.5",
                "content_length_character_forbidden",
                crate::lint::Severity::Error,
            ),
            (
                "340282366920938463463374607431768211456",
                "content_length_numeral_invalid",
                crate::lint::Severity::Warn,
            ),
            (
                "10, 20",
                "content_length_members_conflicting",
                crate::lint::Severity::Error,
            ),
        ] {
            let tx = crate::test_helpers::make_test_transaction_with_headers(&[(
                "content-length",
                value,
            )]);
            let found = crate::test_helpers::run_rule(
                &ContentLengthValid,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "content_length_valid",
                ]),
            )
            .unwrap_or_else(|| panic!("{value:?}"));
            assert_eq!(found.violation, id, "{value:?}");
            assert_eq!(found.severity, severity, "{value:?}");
        }
    }

    /// A field with no length is told which line carries no digits: the empty
    /// value as before, a bare comma by its spelling, and among several lines
    /// the one to remove.
    #[rstest::rstest]
    #[case(&[""], "Content-Length carries no digits, so")]
    #[case(&[","], "Content-Length ',' carries no digits, so")]
    #[case(&["30", ",", "30"], "Content-Length is written on 3 field lines ('30', ',', '30'), and ',' carries no digits, so")]
    #[case(&["30", ""], "Content-Length is written on 2 field lines ('30', ''), and '' carries no digits, so")]
    fn a_field_with_no_length_names_the_line_with_no_digits(
        #[case] values: &[&str],
        #[case] opens: &str,
    ) {
        let pairs: Vec<(&str, &str)> = values.iter().map(|v| ("content-length", *v)).collect();
        let tx = crate::test_helpers::make_test_transaction_with_headers(&pairs);
        let found = crate::test_helpers::run_rule(
            &ContentLengthValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["content_length_valid"]),
        )
        .expect("a finding");
        assert_eq!(found.violation, "content_length_empty");
        assert!(found.message.starts_with(opens), "{}", found.message);
    }

    #[test]
    fn needs_no_response() {
        let rule = ContentLengthValid;
        assert!(!rule.needs_response());
    }
}
