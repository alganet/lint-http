// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::http_date::{
    http_date_defect, HTTP_DATE_DAY_NAME_CONFLICTING, HTTP_DATE_OBSOLETE, RFC_5322_3_3,
    RFC_9110_5_6_7,
};
use crate::violations::http_date::{
    outside_the_calendar, the_day_it_falls_on, DAY_NAME_READ_TWO_WAYS, HTTP_DATE_CALENDAR_INVALID,
};
use crate::violations::http_date::{
    HTTP_DATE_EMPTY, HTTP_DATE_MALFORMED, HTTP_DATE_WHITESPACE_FORBIDDEN,
};
use crate::violations::retry_after::{RETRY_AFTER_MALFORMED, RFC_9110_10_2_3};
use crate::violations::ViolationDef;

/// § 5.3's repeated field line, which this rule reports for its own field.
/// The sentence is the catalogue's; what stays here is the reading that says
/// this field's definition has no comma-separated-list alternative.
///
/// **The two shared timestamp entries are here because the field's grammar
/// offers a date, and a date carries § 5.6.7 with it.** They are the two
/// defects that leave the value a readable timestamp — an obsolete spelling and
/// a weekday its own date does not fall on — and every other dated field
/// already reports them. What is not declared is the rest of that list:
/// `http_date_empty` and `http_date_malformed` would be claims about a
/// timestamp where the sender may equally have been writing a `delay-seconds`,
/// and `RETRY_AFTER_MALFORMED` is the disjunction's own defect and says the
/// true thing about both. `http_date_whitespace_forbidden` is unreachable for
/// § 5.5's reason, the value being `OWS`-trimmed before it is measured.
static DECLARED: &[&ViolationDef] = &[
    &FIELD_LINE_DUPLICATED,
    &RETRY_AFTER_MALFORMED,
    &HTTP_DATE_OBSOLETE,
    &HTTP_DATE_DAY_NAME_CONFLICTING,
    &HTTP_DATE_CALENDAR_INVALID,
    // Closure, not reach: a shared reader this rule calls can return the ids
    // below, and no value it reads arrives at them. Declared so an operator's
    // `[violations.<id>]` resolves against this rule rather than being dropped,
    // and so this list is not read as a claim about inputs. The narrowing:
    // HTTP_DATE_EMPTY: the call site matches only ObsoleteFormat and
    //   DayNameConflicting;
    // HTTP_DATE_MALFORMED: narrowed by the same match arm
    // HTTP_DATE_WHITESPACE_FORBIDDEN: narrowed by the same match arm, and
    //   unreachable by the padding argument besides
    &HTTP_DATE_EMPTY,
    &HTTP_DATE_MALFORMED,
    &HTTP_DATE_WHITESPACE_FORBIDDEN,
];

pub struct RetryAfterDateOrDelay;

// Both references this rule names live on the subjects it reports through and
// are imported back for `specifications()`, so a def's citation and the rule's
// documented reading are the same value rather than two copies of it.

impl RuleMeta for RetryAfterDateOrDelay {
    fn id(&self) -> &'static str {
        "retry_after_date_or_delay"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Message Retry-After Date or Delay")
    }

    fn description(&self) -> &'static str {
        "The `Retry-After` header, when present in responses, MUST be either a non-negative integer (delay-seconds) or an HTTP-date. This rule flags `Retry-After` values that do not match either form, and flags a repeated `Retry-After` field: the grammar takes a single value, and because the HTTP-date form contains a comma the values cannot be combined into a list. Where the value is a timestamp, the sender's obligation applies: RFC 9110 Section 5.6.7 requires an IMF-fixdate, so one of the two obsolete formats is reported as such, and a weekday its own date does not fall on is reported as such — both under the entries every other dated field reports them under. A value deriving from neither alternative remains this field's own defect."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9110_10_2_3, RFC_9110_5_3, RFC_9110_5_6_7, RFC_5322_3_3]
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
                label: None,
                snippet: "HTTP/1.1 503 Service Unavailable\nRetry-After: 120\n\nHTTP/1.1 503 Service Unavailable\nRetry-After: Wed, 21 Oct 2015 07:28:00 GMT",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 503 Service Unavailable\nRetry-After: tomorrow\n\nHTTP/1.1 503 Service Unavailable\nRetry-After: -1",
            },
            // The timestamp half, which the two above cannot show: each of
            // these IS an `HTTP-date` a recipient must accept, and each breaks
            // a rule § 5.6.7 writes for the sender. The first is RFC 850, the
            // second `asctime()`, and the third derives from `IMF-fixdate`
            // exactly as written while naming a weekday — 06 November 1994 was
            // a Sunday — that its own date does not fall on.
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a timestamp in a spelling a sender may not generate"),
                snippet: "HTTP/1.1 503 Service Unavailable\nRetry-After: Sunday, 06-Nov-94 08:49:37 GMT\n\nHTTP/1.1 503 Service Unavailable\nRetry-After: Sun Nov  6 08:49:37 1994\n\nHTTP/1.1 503 Service Unavailable\nRetry-After: Mon, 06 Nov 1994 08:49:37 GMT",
            },
        ]
    }
}

impl Rule for RetryAfterDateOrDelay {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // The repetition and each distinct line's defect, collected: a
        // repeated field used to answer for the repetition alone.
        let finding = || -> Vec<Violation> {
            // Retry-After is a server-sent response field, which is why this rule is Server-scoped.
            // cite(RFC 9110 § 10.2.3): "Servers send the "Retry-After" header field to indicate how long the user agent ought to wait before making a follow-up request."
            let Some(resp) = tx.response.as_ref() else {
                return Vec::new();
            };

            // The grammar is a bare disjunction, not a `#list`, so Retry-After is a singleton
            // and a second field line is a sender violation. It cannot even be repaired by
            // line-combining the way a list field can: the HTTP-date alternative contains a
            // comma of its own, so a comma-joined value is ambiguous rather than merely long.
            // cite(RFC 9110 § 5.3): "a sender MUST NOT generate multiple field lines with the same name in a message (whether in the headers or trailers) or append a field line when a field line of the same name already exists in the message, unless that field's definition allows multiple field line values to be recombined as a comma-separated list"
            let lines = resp.headers.get_all("retry-after").iter().count();
            let mut out = Vec::new();
            if lines > 1 {
                out.push(ctx.report_with(&FIELD_LINE_DUPLICATED, format!(
                        "{}. The HTTP-date alternative carries a comma of its own, so the joined value is ambiguous rather than merely long",
                        crate::helpers::headers::singleton_field_preamble(
                            "Retry-After",
                            lines,
                            &crate::helpers::headers::joined_field_lines_shown(
                                &resp.headers,
                                "retry-after",
                            ),
                            "`Retry-After = HTTP-date / delay-seconds`, and neither alternative is a comma-separated list",
                        )
                    )));
            }

            // Each value is either a delay-seconds count or an HTTP-date.
            // cite(RFC 9110 § 10.2.3): "Retry-After = HTTP-date / delay-seconds"
            let mut read: Vec<String> = Vec::new();
            for val in resp.headers.get_all("retry-after").iter() {
                // Read as octets. Both alternatives are visible US-ASCII —
                // `1*DIGIT` and an `HTTP-date` — so a line the string reader
                // refuses is a line deriving from neither, which is the
                // finding this rule already makes about such a value.
                let s = crate::helpers::headers::field_line_as_written(val);
                if read.contains(&s) {
                    continue;
                }
                read.push(s.clone());
                // `trim_ows` and not `str::trim`. § 5.5 puts a field value's
                // leading and trailing `OWS` outside the value, and `OWS` is
                // `*( SP / HTAB )`; `str::trim` removes every character
                // `char::is_whitespace` admits. On a value carrying one `char`
                // per octet the two disagree by exactly %xA0 and %x85 — the
                // `obs-text` octets that most look like a space, and the very
                // class neither alternative admits. Trimming them handed the
                // grammar a value the sender did not write and printed a
                // finding naming octets short of what arrived.
                let s = crate::helpers::headers::trim_ows(&s);

                // The delay-seconds alternative is `1*DIGIT` — a non-negative decimal integer.
                // Check digits-only directly rather than via `u64::parse`, which diverges from the
                // grammar in both directions: it accepts a leading `+` (not in `1*DIGIT`) and
                // rejects an in-grammar value above u64::MAX. `s` is already trimmed.
                // cite(RFC 9110 § 10.2.3): "A delay-seconds value is a non-negative decimal integer, representing time in seconds."
                if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }

                // The HTTP-date alternative, read by the sender's reader.
                //
                // **`is_valid_http_date` was the wrong question and it is a
                // recipient's.** § 5.6.7 defines three formats and has a
                // recipient accept all of them; that reader answers yes to all
                // three, so an `obs-date` `Retry-After` passed here while the
                // same spelling on a `Last-Modified` drew `http_date_obsolete`
                // at `error`. `check_imf_fixdate` is the sender's, and it sorts
                // the ways a timestamp fails instead of collapsing them into
                // one bit.
                //
                // **Which of its answers belong to the field and which to the
                // production is what an alternation has to decide.** A value
                // deriving from no alternative at all breaks § 10.2.3's
                // disjunction, and this rule's own entry is the true claim
                // about it — a date entry there would name a production the
                // value never claimed to derive from. A value that derives from
                // `HTTP-date` and then breaks `HTTP-date`'s own rules for a
                // *sender* is the production's defect wherever it is written,
                // and the shared entries are what every other dated field
                // reports it as.
                //
                // The two that cross are the two that leave the value a
                // readable timestamp: an obsolete spelling is an `obs-date`, so
                // `HTTP-date` admits it and only § 5.6.7's MUST forbids
                // generating it; a weekday contradicting its own date derives
                // from `IMF-fixdate` exactly as written and names one instant.
                // `Empty` and `Unparsable` stay with the field, because neither
                // is a timestamp the field could have meant — and
                // `SurroundingWhitespace` cannot arrive, the value having been
                // `OWS`-trimmed above before it was measured.
                // cite(RFC 9110 § 5.6.7): "When a sender generates a field that contains one or more timestamps defined as HTTP-date, the sender MUST generate those timestamps in the IMF-fixdate format."
                match crate::http_date::check_imf_fixdate(s) {
                    Ok(()) => continue,
                    Err(
                        defect @ (crate::http_date::HttpDateDefect::ObsoleteFormat
                        | crate::http_date::HttpDateDefect::DayNameConflicting
                        | crate::http_date::HttpDateDefect::CalendarInvalid),
                    ) => {
                        out.push(ctx.report_with(
                            http_date_defect(defect),
                            format!(
                                "Retry-After carries a timestamp {}: '{}'{}",
                                match defect {
                                    crate::http_date::HttpDateDefect::ObsoleteFormat =>
                                        "in one of the two obsolete formats, where a sender must \
                                         generate IMF-fixdate"
                                            .to_string(),
                                    crate::http_date::HttpDateDefect::CalendarInvalid =>
                                        format!("that {}", outside_the_calendar(s)),
                                    _ => "naming a weekday its own date does not fall on".to_string(),
                                },
                                crate::helpers::shown::shown_in_finding(s),
                                match defect {
                                    crate::http_date::HttpDateDefect::DayNameConflicting => format!(
                                        "; {}; {DAY_NAME_READ_TWO_WAYS}",
                                        the_day_it_falls_on(s)
                                    ),
                                    _ => String::new(),
                                }
                            ),
                        ));
                    }
                    Err(_) => {
                        // Which alternative the value was reaching for decides
                        // where it is measured: a value opening with a digit or
                        // a sign against `delay-seconds`, anything else against
                        // the date a sender owes.
                        let why = match s.chars().next() {
                            Some(c) if c.is_ascii_digit() || c == '-' || c == '+' => s
                                .chars()
                                .find(|c| !c.is_ascii_digit())
                                .map(|c| {
                                    format!(
                                        ": it holds {}, and delay-seconds is `1*DIGIT`",
                                        crate::helpers::shown::describe_char(c)
                                    )
                                })
                                .unwrap_or_default(),
                            _ => crate::http_date::imf_fixdate_departure(s)
                                .map(|w| format!(": {w}"))
                                .unwrap_or_default(),
                        };
                        out.push(ctx.report_with(&RETRY_AFTER_MALFORMED, format!(
                                "Retry-After value '{}' is neither a delay-seconds nor an HTTP-date{why}",
                                crate::helpers::shown::shown_in_finding(s)
                            )));
                    }
                }
            }

            out
        };
        finding()
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &RetryAfterDateOrDelay;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case(200, &[("retry-after", "120")], false)]
    #[case(503, &[("retry-after", "0")], false)]
    #[case(503, &[("retry-after", "Wed, 21 Oct 2015 07:28:00 GMT")], false)]
    #[case(503, &[("retry-after", "tomorrow")], true)]
    #[case(503, &[("retry-after", "-1")], true)]
    // `+120` is not valid `1*DIGIT` (no sign), though `u64::parse` would accept it.
    #[case(503, &[("retry-after", "+120")], true)]
    // A digit run above u64::MAX is still valid `1*DIGIT`, so it must not be flagged.
    #[case(503, &[("retry-after", "99999999999999999999999999")], false)]
    fn check_cases(
        #[case] status: u16,
        #[case] hdrs: &[(&str, &str)],
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = RetryAfterDateOrDelay;
        let tx = crate::test_helpers::make_test_transaction_with_response(status, hdrs);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );

        if expect_violation {
            assert!(v.is_some(), "expected violation for headers: {:?}", hdrs);
        } else {
            assert!(
                v.is_none(),
                "did not expect violation for headers: {:?}",
                hdrs
            );
        }
        Ok(())
    }

    /// Which entry each value reaches, which is what the `bool` above cannot
    /// say. The rule answered every one of these with "not a valid
    /// `Retry-After`" and three of them are not that: two are `HTTP-date`s in a
    /// spelling § 5.6.7 forbids a *sender* to generate, and one derives from
    /// `IMF-fixdate` exactly as written.
    ///
    /// The last two rows are the boundary the alternation draws. `tomorrow`
    /// derives from neither alternative, so the defect is § 10.2.3's own and a
    /// date entry said there would name a production the value never claimed;
    /// an empty line is a sender that wrote nothing, which is equally not a
    /// timestamp this field could have meant.
    /// The sentence says where the value left the alternative it was
    /// reaching for: `delay-seconds` for one opening with a digit or a sign,
    /// the date a sender owes for anything else.
    #[rstest]
    #[case("-1", "it holds '-', and delay-seconds is `1*DIGIT`")]
    #[case("1.5", "it holds '.', and delay-seconds is `1*DIGIT`")]
    #[case("Thu, 1 Jan 2015 12:34:56 GMT", "the day '1' is one digit")]
    #[case(
        "Thu, 01 Jan 2015 12:34:56 UTC",
        "its zone is 'UTC', where IMF-fixdate writes 'GMT'"
    )]
    fn the_sentence_names_where_the_value_left_its_alternative(
        #[case] value: &str,
        #[case] expected: &str,
    ) {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            503,
            &[("retry-after", value)],
        );
        let v = crate::test_helpers::run_rule(
            &RetryAfterDateOrDelay,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "retry_after_date_or_delay",
            ]),
        )
        .expect("a finding");
        assert_eq!(v.violation, "retry_after_malformed");
        assert!(v.message.contains(expected), "{}", v.message);
    }

    #[rstest]
    #[case("Sunday, 06-Nov-94 08:49:37 GMT", Some("http_date_obsolete"))]
    #[case("Sun Nov  6 08:49:37 1994", Some("http_date_obsolete"))]
    // 06 November 1994 was a Sunday.
    #[case(
        "Mon, 06 Nov 1994 08:49:37 GMT",
        Some("http_date_day_name_conflicting")
    )]
    // The same fault in either obsolete spelling, which derives from its
    // production as surely and was called neither a date nor a delay.
    #[case(
        "Monday, 06-Nov-94 08:49:37 GMT",
        Some("http_date_day_name_conflicting")
    )]
    #[case("Mon Nov  6 08:49:37 1994", Some("http_date_day_name_conflicting"))]
    // A day September does not have: an HTTP-date by its layout, naming no
    // instant, and so no delay the field could have meant either.
    #[case("Thu, 31 Sep 2026 07:38:00 GMT", Some("http_date_calendar_invalid"))]
    #[case("tomorrow", Some("retry_after_malformed"))]
    #[case("", Some("retry_after_malformed"))]
    #[case("Wed, 21 Oct 2015 07:28:00 GMT", None)]
    #[case("120", None)]
    fn the_timestamp_defects_the_field_does_not_own(
        #[case] value: &str,
        #[case] expected: Option<&str>,
    ) {
        let rule = RetryAfterDateOrDelay;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            503,
            &[("retry-after", value)],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(
            v.map(|v| v.violation),
            expected.map(str::to_owned),
            "{value:?}"
        );
    }

    /// The repetition is one finding and each distinct line is still read: a
    /// malformed first line beside a good one draws its own finding.
    #[test]
    fn a_repeated_field_is_still_read_line_by_line() {
        let ids = |lines: &[&str]| -> Vec<String> {
            let pairs: Vec<(&str, &str)> = lines.iter().map(|l| ("retry-after", *l)).collect();
            let tx = crate::test_helpers::make_test_transaction_with_response(503, &pairs);
            crate::test_helpers::run_rule_all(
                &RetryAfterDateOrDelay,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "retry_after_date_or_delay",
                ]),
            )
            .into_iter()
            .map(|v| v.violation)
            .collect()
        };
        let bad = ids(&["soon", "120"]);
        assert!(bad.iter().any(|v| v == "field_line_duplicated"), "{bad:?}");
        assert!(bad.iter().any(|v| v == "retry_after_malformed"), "{bad:?}");
        let good = ids(&["120", "120"]);
        assert_eq!(good, ["field_line_duplicated"], "{good:?}");
    }

    /// The `OWS` a field value may carry is `*( SP / HTAB )` and nothing else.
    /// `str::trim` was removing %xA0 as well — an `obs-text` octet no `token`
    /// and no `HTTP-date` admits — so a value ending in one was judged, and
    /// then *named*, as a value one octet shorter than the sender wrote.
    #[test]
    fn the_trim_is_ows_and_the_finding_names_every_octet() {
        let rule = RetryAfterDateOrDelay;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            503,
            &[("retry-after", "120\u{a0}")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("neither alternative admits an obs-text octet");
        assert_eq!(v.violation, "retry_after_malformed");
        // The two octets U+00A0 is written as, both still in the sentence,
        // shown as the one character they spell and escaped because it cannot
        // be seen; before the trim was `OWS` the second of them was gone from
        // the value and from the message with it.
        assert!(v.message.contains("'120\\u{a0}'"), "{}", v.message);
    }

    /// `Retry-After` on both sides of the same padding, since the value's ends
    /// are where `OWS` is legal and the octets there are the ones that decide
    /// which reading applies.
    #[test]
    fn ows_around_the_value_is_still_outside_it() {
        let rule = RetryAfterDateOrDelay;
        for value in [" 120", "120\t", " Wed, 21 Oct 2015 07:28:00 GMT "] {
            let tx = crate::test_helpers::make_test_transaction_with_response(
                503,
                &[("retry-after", value)],
            );
            let v = crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
            );
            assert!(v.is_none(), "{value:?} -> {v:?}");
        }
    }

    #[test]
    fn multiple_field_lines_are_violation() -> anyhow::Result<()> {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;
        let rule = RetryAfterDateOrDelay;
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = HeaderMap::new();
        hm.append("retry-after", HeaderValue::from_static("120"));
        hm.append(
            "retry-after",
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 503,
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
        // Both lines are individually well-formed, which is exactly why this needs
        // its own check: the per-value loop finds nothing to complain about.
        let v = v.expect("expected violation for two Retry-After field lines");
        // The joined value is the point: the HTTP-date's own comma is in it, so
        // what a recipient reads is neither of the two answers the server gave.
        assert!(
            v.message
                .contains("Retry-After is written on 2 header lines")
                && v.message.contains("'120, Wed, 21 Oct 2015 07:28:00 GMT'"),
            "{}",
            v.message
        );
        Ok(())
    }

    #[test]
    fn no_response_no_violation() -> anyhow::Result<()> {
        let rule = RetryAfterDateOrDelay;
        let tx = crate::test_helpers::make_test_transaction();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
        Ok(())
    }

    #[test]
    fn needs_a_response() {
        let rule = RetryAfterDateOrDelay;
        assert!(rule.needs_response());
    }

    #[test]
    fn violation_message_meaningful() -> anyhow::Result<()> {
        let rule = RetryAfterDateOrDelay;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            503,
            &[("retry-after", "bad")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        let msg = v.unwrap().message;
        assert!(
            msg.contains(
                "is neither a delay-seconds nor an HTTP-date: it opens with 'bad', where \
                 IMF-fixdate opens with a day name"
            ),
            "{msg}"
        );
        Ok(())
    }

    /// `Retry-After = HTTP-date / delay-seconds`, and both alternatives are
    /// visible US-ASCII, so an octet outside it is a value deriving from
    /// neither — which is the finding this rule already makes.
    #[test]
    /// `Retry-After = HTTP-date / delay-seconds`, and both alternatives are
    /// visible US-ASCII, so an octet outside it is a value deriving from
    /// neither — the finding this rule already makes.
    fn an_obs_text_octet_derives_from_neither_alternative() -> anyhow::Result<()> {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;
        let rule = RetryAfterDateOrDelay;
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = HeaderMap::new();
        // create non-utf8 header value
        let bad = HeaderValue::from_bytes(&[0xff]).expect("should construct non-utf8 header");
        hm.insert("retry-after", bad);
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 503,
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
        assert_eq!(
            v.message,
            "Retry-After value '\u{ff}' is neither a delay-seconds nor an HTTP-date"
        );
        Ok(())
    }

    #[test]
    fn comma_separated_values_are_invalid() -> anyhow::Result<()> {
        let rule = RetryAfterDateOrDelay;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            503,
            &[("retry-after", "120, 240")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        Ok(())
    }
}
