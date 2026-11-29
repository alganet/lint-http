// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::conditional::CONDITIONAL_DATE_CONFLICTING;
use crate::violations::date::{DATE_MISSING, RFC_9110_6_6_1};
use crate::violations::deprecation::{RFC_8594_3, SUNSET_INVALID};
use crate::violations::http_date::HTTP_DATE_WHITESPACE_FORBIDDEN;
use crate::violations::http_date::{
    http_date_defect, HTTP_DATE_DAY_NAME_CONFLICTING, HTTP_DATE_EMPTY, HTTP_DATE_MALFORMED,
    HTTP_DATE_OBSOLETE, RFC_5322_3_3, RFC_9110_5_6_7,
};
use crate::violations::http_date::{
    outside_the_calendar, the_day_it_falls_on, DAY_NAME_READ_TWO_WAYS, HTTP_DATE_CALENDAR_INVALID,
};
use crate::violations::last_modified::{LAST_MODIFIED_CONFLICTING, RFC_9110_8_8_2_1};
use crate::violations::ViolationDef;

/// Validate Date, Last-Modified, If-Modified-Since and Sunset header consistency and formats.
pub struct DateAndTimeHeadersConsistent;

/// The one defect this rule reports about a timestamp itself; everything else
/// it says is about two of them disagreeing.
///
/// This is the *recipient's* half of § 5.6.7 — `parse_http_date_to_datetime`
/// accepts all three formats, so a failure here means no recipient could read
/// the value at all, which is exactly what `http_date_malformed` names. The
/// sender's half (an obsolete spelling, a padded one) belongs to the per-field
/// format rules and is deliberately not asked here, so the two obsolete ids are
/// not declared: this rule cannot reach them.
///
/// The non-UTF-8 lines stay on the older API: the verdict names an encoding
/// where the defect is an octet the field's grammar does not admit, and the
/// right conversion for such a site is an octet-wise reader before a def.
/// Five. Three of them are one shape read three ways: two timestamps in one
/// message that cannot both be right. The fourth is the `HTTP-date` a `Sunset`
/// failed to be, which is the production's rather than any field's. The fifth
/// is the `Date` that was never written, which is the only one here that is
/// about a field's absence rather than about a value.
static DECLARED: &[&ViolationDef] = &[
    &HTTP_DATE_MALFORMED,
    &HTTP_DATE_OBSOLETE,
    &HTTP_DATE_DAY_NAME_CONFLICTING,
    &HTTP_DATE_CALENDAR_INVALID,
    &HTTP_DATE_EMPTY,
    &LAST_MODIFIED_CONFLICTING,
    &SUNSET_INVALID,
    &CONDITIONAL_DATE_CONFLICTING,
    &DATE_MISSING,
    // Closure, not reach: a shared reader this rule calls can return the ids
    // below, and no value it reads arrives at them. Declared so an operator's
    // `[violations.<id>]` resolves against this rule rather than being dropped,
    // and so this list is not read as a claim about inputs. The narrowing:
    // HTTP_DATE_WHITESPACE_FORBIDDEN: same padding argument.
    &HTTP_DATE_WHITESPACE_FORBIDDEN,
];

const RFC_9110_8_8_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.8.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.2",
    note: "`Last-Modified` header",
};
const RFC_9110_13_1_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("13.1.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.3",
    note: "`If-Modified-Since` (conditional requests)",
};

/// What a field defined as an `HTTP-date` carries.
///
/// The three ways a field can fail to state a time are distinct findings here —
/// nothing was written, what was written is not text, what was written is not a
/// date — and reading them off a chain of `if let`s is what made one rule spell
/// the same three readings four times, twice with different wording for the
/// same defect.
enum Timestamp {
    /// No field line by that name.
    Absent,
    /// Not a timestamp a recipient can parse. The text itself is not carried:
    /// every reader of this variant either reports the field by name or leaves
    /// the value to the rule that owns its format.
    ///
    /// **There is no `Unreadable` beside this one, and that is a reading.**
    /// Every octet an `HTTP-date` prints is visible US-ASCII in all three of
    /// its formats, so a field line the string reader refuses is a field line
    /// the *format* refuses — one defect, and the format's reader is the one
    /// that can name it. The variant that stood here reported four fields for
    /// an encoding instead.
    ///
    /// **It carries which defect, because "this parser refused it" was two
    /// verdicts wearing one word.** A timestamp naming a weekday its own date
    /// does not fall on is refused here exactly as `not-a-date` is, and it is
    /// not the same thing: it derives from the production and names its instant
    /// unambiguously. The reporting sites below choose the id from this
    /// payload, so the field they name is theirs and the verdict is the
    /// production's.
    Unparseable(crate::http_date::HttpDateDefect),
    /// A timestamp, and the text it was written as.
    At(jiff::Timestamp, String),
}

/// Read the first `name` field line as a timestamp.
///
/// This is a *recipient* parse: `parse_http_date_to_datetime` owns the § 5.6.7
/// HTTP-date grammar and the accept-all-three-formats obligation, so
/// [`Timestamp::Unparseable`] means "no recipient could read this", not "the
/// sender used the wrong one of the three formats" — that obligation belongs to
/// the per-field format rules.
///
/// Only the first line is read: every field asked here but `Sunset` is a
/// singleton whose repetition another rule reports. `Sunset` is read line by
/// line below, through [`Timestamp::of`] in both of the walks that own it,
/// because each line is a value to fix; its repetition is
/// `singleton_fields_not_repeated`'s, as every other field's is.
fn timestamp(headers: &hyper::HeaderMap, name: &str) -> Timestamp {
    headers.get(name).map_or(Timestamp::Absent, Timestamp::of)
}

/// The instant a field's first line names as its *sender* wrote it, and the
/// text it was written as.
///
/// **[`timestamp`] above is the other question, and the comparisons below ask
/// this one.** That reader answers what a conforming recipient gets from the
/// field, so a value it refuses is a value nothing downstream can act on. The
/// sentences these functions enforce are not about a recipient: § 8.8.2.1 says
/// what an origin server MUST NOT *generate*, RFC 8594 § 3 asks what a `Sunset`
/// names, and a conditional carrying tomorrow's date is a client that wrote
/// tomorrow's date. A value refused for its spelling still says what the sender
/// put there.
///
/// Reading these through the recipient's parser let a `MUST NOT` out through a
/// misspelling: `Last-Modified: Wed, 21 Oct 2015 09:38:00 UTC` beside `Date:
/// Wed, 21 Oct 2015 07:28:00 GMT` stamps the representation two hours after the
/// message carrying it, and reported nothing but the spelling — while the same
/// two hours written `GMT` reported both. Which finding a response draws is not
/// the zone token's to decide.
fn stated_instant(headers: &hyper::HeaderMap, name: &str) -> Option<(jiff::Timestamp, String)> {
    let text = crate::helpers::headers::field_line_as_written(headers.get(name)?);
    Some((crate::http_date::intended_timestamp(&text)?, text))
}

/// The instant a `Sunset` is measured against.
///
/// **Two anchors and not one, because the field's sentence is about the future
/// and not about the message.** RFC 8594 § 3 asks a `Sunset` to name a time
/// still to come; `Date` is the best statement of when "now" was for the
/// message that carries it, and a response that states no readable `Date` has
/// not thereby stopped having a shutdown time in the past. What is left is the
/// instant the exchange was observed, which is a fact about the capture rather
/// than about the message — so it is a separate variant and the finding says
/// which one it measured against.
enum Now {
    /// The response's own `Date`, and the text it was written as.
    Stated(jiff::Timestamp, String),
    /// When the transaction was seen, for a response that states no `Date` —
    /// or states one no recipient can read, which anchors just as little.
    Observed(jiff::Timestamp),
}

impl Now {
    fn at(&self) -> jiff::Timestamp {
        match self {
            Self::Stated(at, _) => *at,
            Self::Observed(at) => *at,
        }
    }

    /// How a finding names the yardstick, so a reader can tell a comparison
    /// against the message from a comparison against the capture.
    fn describe(&self) -> String {
        match self {
            Self::Stated(_, text) => format!("Date '{}'", text),
            Self::Observed(at) => {
                format!(
                    "the time this exchange was observed ({})",
                    lint_http_core::time::rfc3339(*at)
                )
            }
        }
    }
}

impl Timestamp {
    /// Read one field line, as octets. Never [`Timestamp::Absent`] — the line
    /// exists.
    fn of(value: &hyper::header::HeaderValue) -> Self {
        // The field value, without the `OWS` around it, which is no part of
        // the date: the weekday check reads the layout exactly, so padding
        // left on sent a wrong weekday to "no format parses it".
        // cite(RFC 9110 § 5.5): "A field value does not include leading or trailing whitespace"
        let text = crate::helpers::headers::trim_ows(
            &crate::helpers::headers::field_line_as_written(value),
        )
        .to_string();
        match crate::http_date::parse_http_date_to_datetime(&text) {
            Ok(at) => Timestamp::At(at, text),
            // The recipient's reader says only that it could not read the
            // value; the sender-side reader says why, and the two agree about
            // which values reach here. A value the recipient's reader accepted
            // never arrives, so the answer is one of the two this arm can see:
            // no format parses it, or the weekday contradicts its own date.
            Err(_) => Timestamp::Unparseable(
                crate::http_date::check_imf_fixdate(&text)
                    .err()
                    .unwrap_or(crate::http_date::HttpDateDefect::Unparsable),
            ),
        }
    }
}

impl DateAndTimeHeadersConsistent {
    /// `Date` states a time, or states nothing at all.
    // cite(RFC 9110 § 6.6.1): "The "Date" header field represents the date and time at which the message was originated"
    fn date_is_readable(
        &self,
        headers: &hyper::HeaderMap,
        party: crate::lint::Party,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        match timestamp(headers, "date") {
            Timestamp::Absent | Timestamp::At(..) => None,
            Timestamp::Unparseable(defect) => Some(
                ctx.by(party).report_with(
                    http_date_defect(defect),
                    match defect {
                        crate::http_date::HttpDateDefect::DayNameConflicting => {
                            let lines =
                                crate::helpers::headers::field_lines_as_written(headers, "date");
                            let written = crate::helpers::headers::trim_ows(
                                lines.first().map_or("", |l| l.as_str()),
                            );
                            format!(
                                "Date '{}' names a weekday its own date does not fall on: {}; \
                                 {DAY_NAME_READ_TWO_WAYS}",
                                crate::helpers::shown::shown_in_finding(written),
                                the_day_it_falls_on(written)
                            )
                        }
                        crate::http_date::HttpDateDefect::Empty => {
                            "Date header is empty or contains only whitespace, so the field names no instant".to_string()
                        }
                        crate::http_date::HttpDateDefect::CalendarInvalid => {
                            let lines =
                                crate::helpers::headers::field_lines_as_written(headers, "date");
                            let written = crate::helpers::headers::trim_ows(
                                lines.first().map_or("", |l| l.as_str()),
                            );
                            format!(
                                "Date '{}' {}",
                                crate::helpers::shown::shown_in_finding(written),
                                outside_the_calendar(written)
                            )
                        }
                        // The value, where the sentence said only that some
                        // Date was no HTTP-date.
                        _ => {
                            let lines =
                                crate::helpers::headers::field_lines_as_written(headers, "date");
                            let written = crate::helpers::headers::trim_ows(
                                lines.first().map_or("", |l| l.as_str()),
                            );
                            format!(
                                "Date '{}' is not an HTTP-date{}: IMF-fixdate is written like 'Sun, 06 Nov 1994 08:49:37 GMT'",
                                crate::helpers::shown::shown_in_finding(written),
                                crate::http_date::departure_note(written)
                            )
                        }
                    },
                ),
            ),
        }
    }

    /// The spelling § 5.6.7 asks a sender for, at the two fields this rule owns
    /// the reading of.
    ///
    /// **[`Timestamp::of`] cannot ask this, and the reason is what it is for.**
    /// It parses as a recipient does, and a recipient reads all three formats —
    /// so `Sunday, 06-Nov-94 08:49:37 GMT` becomes the instant it names and
    /// [`Timestamp::Unparseable`] is never reached. Asking the sender's reader
    /// only after that parse has failed asks the sender's question about the one
    /// population it cannot apply to: the values no recipient could read. The
    /// two obsolete spellings passed through both halves untouched, and `Date`
    /// is on nearly every response there is.
    ///
    /// Only [`HttpDateDefect::ObsoleteFormat`] leaves here. Every other answer
    /// the sender's reader gives is one the recipient's reader has already
    /// refused, and the checks above report it against the field it arrived on.
    ///
    /// Every field line, because `Sunset` is read line by line above for the
    /// same reason: no other rule owns its repetition. This walk collected from
    /// the day it was written; the two above it did not, and a claim made in
    /// three comments held in one place.
    ///
    // cite(RFC 9110 § 5.6.7): "HTTP-date = IMF-fixdate / obs-date"
    // cite(RFC 9110 § 5.6.7): "When a sender generates a field that contains one or more timestamps defined as HTTP-date, the sender MUST generate those timestamps in the IMF-fixdate format."
    fn spelled_as_a_sender_may_generate(
        headers: &hyper::HeaderMap,
        name: &str,
        shown: &str,
        party: crate::lint::Party,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        headers
            .get_all(name)
            .iter()
            .filter_map(|line| {
                let text = crate::helpers::headers::field_line_as_written(line);
                match crate::http_date::check_imf_fixdate(&text) {
                    Err(crate::http_date::HttpDateDefect::ObsoleteFormat) => {
                        Some(ctx.by(party).report_with(
                            &HTTP_DATE_OBSOLETE,
                            format!(
                                "{shown} '{}' is written in an obsolete date format; a recipient \
                                 must read it, and a sender must generate IMF-fixdate \
                                 (RFC 9110 §5.6.7)",
                                crate::helpers::shown::shown_in_finding(&text)
                            ),
                        ))
                    }
                    Ok(()) | Err(_) => None,
                }
            })
            .collect()
    }

    /// A representation cannot have last changed after the message that carries
    /// it was written.
    ///
    /// The *format* of `Last-Modified` is left to the rule that owns it, so this
    /// one does not report it twice; what the value names is read here whether
    /// or not a recipient could have read it, because § 8.8.2.1 constrains what
    /// the server generated. See [`stated_instant`].
    // cite(RFC 9110 § 8.8.2.1): "An origin server with a clock (as defined in Section 5.6.7) MUST NOT generate a Last-Modified date that is later than the server's time of message origination (Date, Section 6.6.1)."
    // cite(RFC 9110 § 8.8.2.1, label: the repair the finding names): "If the last modification time is derived from implementation-specific metadata that evaluates to some time in the future, according to the origin server's clock, then the origin server MUST replace that value with the message origination date."
    fn last_modified_not_after_date(
        headers: &hyper::HeaderMap,
        date: jiff::Timestamp,
        date_text: &str,
        skew: jiff::SignedDuration,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        let (last_modified, text) = stated_instant(headers, "last-modified")?;
        if last_modified.duration_since(date) > skew {
            return Some(ctx.by_server().report_with(&LAST_MODIFIED_CONFLICTING, format!(
                "Last-Modified '{}' is later than Date '{}', so the representation claims to have changed after the message carrying it was written; an origin whose modification time is in the future sends the Date instead, '{}'",
                crate::helpers::shown::shown_in_finding(&text),
                crate::helpers::shown::shown_in_finding(date_text),
                crate::helpers::shown::shown_in_finding(date_text)
            )));
        }
        None
    }
    /// `Sunset` states an instant, or states nothing a recipient can read.
    ///
    /// **Split from the comparison below, and the split is the point.** RFC 8594
    /// § 3 licenses both halves in one sentence, but they are not the same kind
    /// of claim: this one is about the octets on the line and nothing else,
    /// while the comparison is measured against an instant the message has to
    /// supply. Only the second has anything to sit behind.
    ///
    /// Every field line is judged, not just the first: the repeated-singleton
    /// rule reports that there are two, and says nothing of either value, so a
    /// second line judged nowhere here would be a second line judged not at
    /// all. Two unreadable lines
    /// are two values to fix, so each finding names the one it is about —
    /// without that a response states the same sentence twice and an operator
    /// cannot tell which line either of them is for.
    // cite(RFC 8594 § 3): "The Sunset value is an HTTP-date timestamp, as defined in Section 7.1.1.1 of [RFC7231], and SHOULD be a timestamp in the future."
    fn sunset_is_readable(
        headers: &hyper::HeaderMap,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        headers
            .get_all("sunset")
            .iter()
            .filter_map(|line| match Timestamp::of(line) {
                Timestamp::Unparseable(defect) => {
                    let shown = crate::helpers::shown::shown_in_finding(
                        &crate::helpers::headers::field_line_as_written(line),
                    );
                    Some(ctx.by_server().report_with(
                        http_date_defect(defect),
                        match defect {
                            crate::http_date::HttpDateDefect::DayNameConflicting => format!(
                                "Sunset header '{shown}' names a weekday its own date does not \
                                 fall on: {}; {DAY_NAME_READ_TWO_WAYS} (RFC 8594 §3)",
                                the_day_it_falls_on(
                                    &crate::helpers::headers::field_line_as_written(line)
                                )
                            ),
                            crate::http_date::HttpDateDefect::Empty => format!(
                                "Sunset header '{shown}' is empty or contains only whitespace \
                                 (RFC 8594 §3)"
                            ),
                            crate::http_date::HttpDateDefect::CalendarInvalid => format!(
                                "Sunset header '{shown}' {}",
                                outside_the_calendar(
                                    &crate::helpers::headers::field_line_as_written(line)
                                )
                            ),
                            _ => format!(
                                "Sunset header '{shown}' is not a valid HTTP-date{} (RFC 8594 §3)",
                                crate::http_date::departure_note(
                                    &crate::helpers::headers::field_line_as_written(line)
                                )
                            ),
                        },
                    ))
                }
                Timestamp::At(..) | Timestamp::Absent => None,
            })
            .collect()
    }

    /// `Sunset` announces a shutdown, so it names a time still to come.
    ///
    /// The skew only makes the past-check lenient. A line no recipient can read
    /// names no instant, and is [`Self::sunset_is_readable`]'s finding rather
    /// than this one's; every field line is judged here too, for the reason
    /// given there.
    // cite(RFC 8594 § 3): "The Sunset value is an HTTP-date timestamp, as defined in Section 7.1.1.1 of [RFC7231], and SHOULD be a timestamp in the future."
    fn sunset_is_still_to_come(
        headers: &hyper::HeaderMap,
        now: &Now,
        skew: jiff::SignedDuration,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        headers
            .get_all("sunset")
            .iter()
            .filter_map(|line| match Timestamp::of(line) {
                Timestamp::At(sunset, text) if now.at().duration_since(sunset) >= skew => {
                    // What a client makes of the value is § 3's own reading
                    // of a past timestamp, which is the consequence to name.
                    // cite(RFC 8594 § 3): "It is safest to consider timestamps in the past mean the present time, meaning that the resource is expected to become unavailable at any time."
                    Some(ctx.by_server().report_with(
                        &SUNSET_INVALID,
                        format!(
                            "Sunset header '{}' is not after {}, and RFC 8594 \u{a7}3 has a \
                         timestamp in the past read as the present: a client is told the \
                         resource may become unavailable at any time; name the shutdown still \
                         to come, or drop the field if the resource stays",
                            text,
                            now.describe()
                        ),
                    ))
                }
                Timestamp::At(..) | Timestamp::Absent | Timestamp::Unparseable(_) => None,
            })
            .collect()
    }
    /// A 2xx, 3xx or 4xx response that never says when it was written.
    ///
    /// Asked last of the response, and the ordering is the reading: every other
    /// finding here is about a value, and a value the sender wrote wrong
    /// outranks a field it did not write at all. The `MAY` for 1xx and 5xx is
    /// why the status decides whether the question is asked at all.
    // cite(RFC 9110 § 6.6.1): "An origin server with a clock (as defined in Section 5.6.7) MUST generate a Date header field in all 2xx (Successful), 3xx (Redirection), and 4xx (Client Error) responses, and MAY generate a Date header field in 1xx (Informational) and 5xx (Server Error) responses."
    fn date_states_when_the_response_was_written(
        &self,
        response: &crate::http_transaction::ResponseInfo,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        if !(200..500).contains(&response.status) {
            return None;
        }
        matches!(timestamp(&response.headers, "date"), Timestamp::Absent).then(|| {
            ctx.by_server().report_with(
                &DATE_MISSING,
                format!(
                    "Response {} carries no Date header field, so nothing downstream can say when it was written from the message itself",
                    response.status
                ),
            )
        })
    }

    /// A conditional request asking for changes since a time later than the
    /// request itself is nonsense.
    ///
    /// No sentence mandates this ordering, so it is a reasonableness heuristic,
    /// recorded in the ledger rather than cited. The format of
    /// `If-Modified-Since` is owned by its dedicated rule and not reported
    /// again here; the date the client wrote is read through
    /// [`stated_instant`], since writing tomorrow's date is what this reports
    /// and a misspelling does not make it today's.
    fn if_modified_since_not_after_date(
        headers: &hyper::HeaderMap,
        skew: jiff::SignedDuration,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        let (since, since_text) = stated_instant(headers, "if-modified-since")?;
        let (date, date_text) = stated_instant(headers, "date")?;
        if since.duration_since(date) > skew {
            return Some(ctx.by_client().report_with(&CONDITIONAL_DATE_CONFLICTING, format!(
                "If-Modified-Since '{}' is later than Date '{}'; conditional requests should not use a future date",
                since_text, date_text
            )));
        }
        None
    }
}

impl RuleMeta for DateAndTimeHeadersConsistent {
    fn id(&self) -> &'static str {
        "date_and_time_headers_consistent"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Message Date and Time Headers Consistency")
    }

    fn description(&self) -> &'static str {
        "Validate that date/time related headers are well-formed and mutually consistent. Each header is parsed as an HTTP-date (a recipient accepts all three formats), and at the two fields this rule owns the reading of — `Date` and `Sunset` — the sender-only IMF-fixdate obligation is read here too, because neither field has a per-header format rule to leave it to; everywhere else it belongs to that rule, then compared: `Last-Modified` MUST NOT be later than `Date` (RFC 9110 §8.8.2.1), `Sunset` SHOULD indicate a future time relative to `Date` (RFC 8594 §3), and — as a reasonableness check with no direct spec basis — a conditional-request `If-Modified-Since` should not be later than the request's own `Date`. A small clock-skew tolerance is allowed. A value that is not a parseable HTTP-date is flagged for the field this rule owns the reading of — `Date` and `Sunset` — and left to the per-field format rule otherwise. The value is read as octets: every octet an HTTP-date prints is visible US-ASCII in all three formats, so a field line no string reader accepts is one no format accepts, and it is reported as the timestamp defect it is."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_6_6_1,
            RFC_9110_8_8_2,
            RFC_9110_13_1_3,
            RFC_8594_3,
            RFC_9110_5_6_7,
            RFC_9110_8_8_2_1,
            RFC_5322_3_3,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **`Date` is read out of both halves and the three comparisons that
    /// follow it are not.** An unreadable `Date` belongs to the message that
    /// carried it; `Last-Modified` and `Sunset` are measured against the
    /// *response's* own `Date`, and `If-Modified-Since` against the request's —
    /// the other half is never the yardstick here, so every finding stays inside
    /// one message.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nDate: Wed, 21 Oct 2015 07:28:00 GMT\nLast-Modified: Wed, 21 Oct 2015 07:20:00 GMT\nSunset: Tue, 01 Jan 2030 00:00:00 GMT",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nDate: Wed, 21 Oct 2015 07:28:00 GMT\nLast-Modified: Wed, 21 Oct 2015 07:30:00 GMT  # Last-Modified after Date\nSunset: Wed, 21 Oct 2015 07:27:00 GMT        # Sunset is in the past relative to Date",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— the weekday and the date name different days; 21 Oct 2015 was a Wednesday"),
                snippet: "HTTP/1.1 200 OK\nDate: Mon, 21 Oct 2015 07:28:00 GMT",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a 200 that never says when it was written"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/html;charset=utf-8",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— an RFC 850 timestamp: every recipient must read it, and no sender may write it",
                ),
                snippet: "HTTP/1.1 200 OK\nDate: Sunday, 06-Nov-94 08:49:37 GMT",
            },
        ]
    }
}

impl Rule for DateAndTimeHeadersConsistent {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each check below is one sentence about one pair of fields, and each
        // states its own reading of a field that is absent, unreadable or not a
        // date — which is why they are named functions rather than a ladder:
        // the ladder made those three readings look like one. A check that
        // states its own reading needs no finding in front of it, which is the
        // argument for reporting all of them.
        // Tolerate some small clock skew when comparing dates. 60s is a linter
        // heuristic — no spec licenses it; §8.8.2.1's "MUST NOT ... later than ...
        // Date" is strict, so this only makes the rule *more* lenient (recorded in
        // the audit ledger, not cited).
        const ALLOWED_SKEW_SECS: i64 = 60;
        let skew = jiff::SignedDuration::from_secs(ALLOWED_SKEW_SECS);

        // The request's own two questions, asked on their own. Neither is
        // measured against anything the response says, so a response finding is
        // no reason to stop asking them — and the client's unreadable `Date` is
        // not the origin's, so it may not stand in for it either.
        let request_side = || -> Vec<Violation> {
            let mut out = Vec::new();
            out.extend(self.date_is_readable(&tx.request.headers, crate::lint::Party::Client, ctx));
            out.extend(Self::if_modified_since_not_after_date(
                &tx.request.headers,
                skew,
                ctx,
            ));
            out
        };

        // The response's chain, which stays a chain: every check in it is
        // measured against the instant `Date` states, so the first one to answer
        // ends it because the ones behind it have nothing left to measure.
        // Not a chain. Each check below states its own reading of a `Date` that
        // is absent, unreadable or a timestamp, and every one of those readings
        // is written into the check itself: `Last-Modified` is asked only under
        // `Timestamp::At`, `Sunset` chooses its own anchor, and the missing-Date
        // question is about the field's absence and not about any instant. So
        // there is nothing here for a finding to stand in for, and ending at the
        // first one only withheld the rest.
        //
        // **The order is still the reading**, and it is all the order does now:
        // a value the sender wrote wrong is stated before a field it did not
        // write at all.
        let response_side = || -> Vec<Violation> {
            let mut out = Vec::new();
            let Some(resp) = &tx.response else {
                return out;
            };
            out.extend(self.date_is_readable(&resp.headers, crate::lint::Party::Server, ctx));
            // `Last-Modified` is measured against `Date` and against nothing
            // else: § 8.8.2.1 constrains it relative to the server's time of
            // message origination, which is what `Date` states and what no
            // observer can supply in its place. A `Date` that is not a timestamp
            // supplies none, which is what this arm says and why the comparison
            // needs no finding above it to protect it.
            if let Timestamp::At(date, date_text) = timestamp(&resp.headers, "date") {
                out.extend(Self::last_modified_not_after_date(
                    &resp.headers,
                    date,
                    &date_text,
                    skew,
                    ctx,
                ));
            }
            // The two readings of `Sunset`, and only the second of them is
            // measured against anything.
            out.extend(Self::sunset_is_readable(&resp.headers, ctx));
            // A `Date` no recipient can read anchors nothing, exactly as an
            // absent one does not, so both fall to the observed instant — and
            // the finding says which anchor it used either way.
            let now = match timestamp(&resp.headers, "date") {
                Timestamp::At(date, date_text) => Now::Stated(date, date_text),
                Timestamp::Absent | Timestamp::Unparseable(_) => Now::Observed(tx.timestamp),
            };
            out.extend(Self::sunset_is_still_to_come(
                &resp.headers,
                &now,
                skew,
                ctx,
            ));
            out.extend(self.date_states_when_the_response_was_written(resp, ctx));
            out
        };
        // The spelling is a third question about the same octets, and it was
        // kept out of the block above while that block was a chain. It stays a
        // separate call because it stays a separate question: an obsolete
        // `Sunset` still names an instant, so `sunset_invalid` is still true of
        // it, and neither finding stands in for the other.
        let mut out = request_side();
        out.extend(response_side());
        out.extend(Self::spelled_as_a_sender_may_generate(
            &tx.request.headers,
            "date",
            "Date",
            crate::lint::Party::Client,
            ctx,
        ));
        if let Some(resp) = &tx.response {
            out.extend(Self::spelled_as_a_sender_may_generate(
                &resp.headers,
                "date",
                "Date",
                crate::lint::Party::Server,
                ctx,
            ));
            out.extend(Self::spelled_as_a_sender_may_generate(
                &resp.headers,
                "sunset",
                "Sunset",
                crate::lint::Party::Server,
                ctx,
            ));
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &DateAndTimeHeadersConsistent;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// Three fields, three sites, one id. `Date` and `Sunset` are read here,
    /// and `Expires` by `cookie_attribute_consistent` through a cookie
    /// attribute walk. All three ask the *recipient's* question — can this
    /// value be read as a timestamp at all — so all three answer
    /// `http_date_malformed`, each naming its own field.
    ///
    /// **There was a fourth site and it was a duplicate.**
    /// `sunset_and_deprecation_consistent` parsed `Sunset` for its own
    /// comparison and said this rule's sentence, word for word, so one
    /// unreadable value drew two findings differing in nothing but the rule
    /// name. It stopped; this rule keeps the reading because it judges every
    /// field line where the other read only the first.
    /// The comparisons read what the sender wrote, and a spelling no recipient
    /// parses does not decide which finding a response draws.
    ///
    /// § 8.8.2.1 is a `MUST NOT` about what the origin *generated*, so a
    /// representation stamped two hours after the message carrying it is one
    /// whether the zone token reads `GMT` or `UTC`. Reading the field through
    /// the recipient's parser let the second spelling report nothing but its
    /// own malformity, and the malformity is the lesser of the two things wrong
    /// with it.
    /// A `Date` in the last minute a timestamp holds is compared, not added to:
    /// the skew past it is no instant, and the sum panicked once the date type
    /// ended in 9999. Twenty-nine seconds later is inside the skew, as it is
    /// at any other date.
    #[test]
    fn a_date_at_the_end_of_the_calendar_is_compared_without_a_sum() {
        let last = "Fri, 31 Dec 9999 23:59:30 GMT";
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("date", last),
            ("if-modified-since", "Fri, 31 Dec 9999 23:59:59 GMT"),
        ]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[
                ("date", last),
                ("last-modified", "Fri, 31 Dec 9999 23:59:59 GMT"),
                ("sunset", last),
            ]);
        let found = crate::test_helpers::run_rule_all(
            &DateAndTimeHeadersConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "date_and_time_headers_consistent",
            ]),
        );
        assert!(
            found
                .iter()
                .all(|v| v.violation != "last_modified_conflicting"),
            "{found:?}"
        );
    }

    /// The `OWS` around a `Date` is no part of the value, so a padded date is
    /// read as the date it pads: a wrong weekday stays a wrong weekday.
    #[rstest]
    #[case(" Fri, 01 Jan 1980 00:00:00 GMT ")]
    #[case("\tFri, 01 Jan 1980 00:00:00 GMT")]
    #[case("Fri, 01 Jan 1980 00:00:00 GMT")]
    fn a_padded_date_is_the_date_it_pads(#[case] date: &str) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("date", date)]);
        let found = crate::test_helpers::run_rule_all(
            &DateAndTimeHeadersConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "date_and_time_headers_consistent",
            ]),
        );
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            ["http_date_day_name_conflicting"],
            "{date:?}"
        );
    }

    #[test]
    fn a_spelling_no_recipient_reads_does_not_excuse_the_time_it_names() {
        let response = |pairs: &[(&str, &str)]| {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
            tx.response.as_mut().expect("a response").headers =
                crate::test_helpers::make_headers_from_pairs(pairs);
            crate::test_helpers::run_rule(
                &DateAndTimeHeadersConsistent,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "date_and_time_headers_consistent",
                ]),
            )
        };

        let date = ("date", "Wed, 21 Oct 2015 07:28:00 GMT");
        for later in [
            // The spelling § 5.6.7 asks for, and the three it refuses that name
            // their instant anyway.
            "Wed, 21 Oct 2015 09:38:00 GMT",
            "Wed, 21 Oct 2015 09:38:00 UTC",
            "Wed, 21 Oct 2015 11:38:00 +0200",
            "Tue, 21 Oct 2015 09:38:00 GMT",
        ] {
            let v = response(&[date, ("last-modified", later)]).expect("a finding");
            assert_eq!(v.violation, "last_modified_conflicting", "{later}");
            // The octets, so a reader can find the field in the response.
            assert!(v.message.contains(later), "{}", v.message);
            // And § 8.8.2.1's repair, which is the Date already on the message.
            assert!(
                v.message
                    .ends_with("sends the Date instead, 'Wed, 21 Oct 2015 07:28:00 GMT'"),
                "{}",
                v.message
            );
        }

        // A value that names no instant is not a time this rule can compare,
        // and it keeps the reading its own format rule gives it.
        for names_none in ["-1", "not-a-date"] {
            let v = response(&[date, ("last-modified", names_none)]);
            assert!(
                v.is_none_or(|v| v.violation != "last_modified_conflicting"),
                "{names_none}",
            );
        }

        // An hour on the right side of Date is not a finding in any spelling.
        assert!(response(&[date, ("last-modified", "Wed, 21 Oct 2015 06:28:00 UTC")]).is_none());
    }

    /// The two obsolete spellings, at the two fields whose format this rule
    /// owns.
    ///
    /// **These are exactly the values the recipient's parser reads.** That is
    /// why the reading had to move out from behind it: `Timestamp::of` turns
    /// `Sunday, 06-Nov-94 08:49:37 GMT` into the instant it names, so
    /// `Timestamp::Unparseable` never carried `ObsoleteFormat` and § 5.6.7's
    /// sentence to the sender was asked only of values no recipient could read
    /// — the one population it cannot apply to. `Date` is on nearly every
    /// response there is, and drew nothing at all.
    #[rstest]
    #[case::date_rfc850("date", "Sunday, 06-Nov-94 08:49:37 GMT")]
    #[case::date_asctime("date", "Sun Nov  6 08:49:37 1994")]
    #[case::sunset_rfc850("sunset", "Sunday, 06-Nov-94 08:49:37 GMT")]
    #[case::sunset_asctime("sunset", "Sun Nov  6 08:49:37 1994")]
    fn a_spelling_a_recipient_must_read_is_still_one_no_sender_may_write(
        #[case] field: &str,
        #[case] value: &str,
    ) {
        let found = response_findings(&[("date", "Wed, 21 Oct 2015 07:28:00 GMT"), (field, value)]);
        let v = found
            .iter()
            .find(|v| v.violation == "http_date_obsolete")
            .unwrap_or_else(|| panic!("{field}: {value} draws no finding about its spelling"));
        assert_eq!(v.severity, crate::lint::Severity::Error);
        // The value, so a response carrying two dated fields says which one.
        assert!(v.message.contains(value), "{}", v.message);
        assert!(v.message.contains("IMF-fixdate"), "{}", v.message);
    }

    /// The spelling is one question and the instant is another, so neither
    /// finding stands in for the other. `Sunset` is the pair that shows it: an
    /// RFC 850 timestamp in 1994 is both a spelling no sender may write and a
    /// shutdown already past, and the case that found this drew only the
    /// second.
    #[test]
    fn an_obsolete_sunset_reports_its_spelling_beside_the_time_it_names() {
        let found = response_findings(&[
            ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("sunset", "Sunday, 06-Nov-94 08:49:37 GMT"),
        ]);
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert!(ids.contains(&"http_date_obsolete"), "{ids:?}");
        assert!(ids.contains(&"sunset_invalid"), "{ids:?}");
    }

    /// The spelling § 5.6.7 asks for draws nothing, and neither does a value
    /// the recipient's parser refuses: that one is `http_date_malformed`'s, and
    /// reporting it here as well would be one value under two ids.
    #[rstest]
    #[case::imf("Wed, 21 Oct 2015 07:28:00 GMT", None)]
    #[case::unreadable("not-a-date", Some("http_date_malformed"))]
    #[case::empty("", Some("http_date_empty"))]
    #[case::weekday(
        "Mon, 21 Oct 2015 07:28:00 GMT",
        Some("http_date_day_name_conflicting")
    )]
    fn only_the_obsolete_spelling_leaves_the_sender_side_reader(
        #[case] value: &str,
        #[case] expected: Option<&str>,
    ) {
        let found = response_findings(&[("date", value)]);
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert!(!ids.contains(&"http_date_obsolete"), "{value}: {ids:?}");
        match expected {
            Some(id) => assert!(ids.contains(&id), "{value}: {ids:?}"),
            None => assert!(found.is_empty(), "{value}: {ids:?}"),
        }
    }

    /// Every finding this rule makes about one response's fields.
    fn response_findings(pairs: &[(&str, &str)]) -> Vec<crate::lint::Violation> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(pairs);
        crate::test_helpers::run_rule_all(
            &DateAndTimeHeadersConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "date_and_time_headers_consistent",
            ]),
        )
    }

    /// The client's half of the same reading: a conditional carrying tomorrow's
    /// date carries it however the zone is spelled.
    #[test]
    fn a_conditional_dated_after_its_own_request_is_read_as_written() {
        let request = |pairs: &[(&str, &str)]| {
            // The response carries a `Date` of its own: a 2xx without one is a
            // finding this rule reports before it reads the request at all.
            let mut tx = crate::test_helpers::make_test_transaction_with_response(
                200,
                &[("date", "Wed, 21 Oct 2015 07:28:00 GMT")],
            );
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(pairs);
            crate::test_helpers::run_rule(
                &DateAndTimeHeadersConsistent,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "date_and_time_headers_consistent",
                ]),
            )
        };

        let v = request(&[
            ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("if-modified-since", "Wed, 21 Oct 2015 09:38:00 UTC"),
        ])
        .expect("a finding");
        assert_eq!(v.violation, "conditional_date_conflicting");
    }

    /// The weekday that is not the day its date falls on, in the two fields
    /// this rule reads. `Fri, 01 Jan 1980 00:00:00 GMT` came off a real
    /// response — the first of January 1980 was a Tuesday — and it used to be
    /// reported as the value no format parses, which said the field named no
    /// instant. It names one exactly; what it does not name is the day.
    #[test]
    fn a_weekday_the_date_does_not_imply_is_not_a_value_that_outside_the_calendar() {
        let response = |pairs: &[(&str, &str)]| {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
            tx.response.as_mut().expect("a response").headers =
                crate::test_helpers::make_headers_from_pairs(pairs);
            crate::test_helpers::run_rule(
                &DateAndTimeHeadersConsistent,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "date_and_time_headers_consistent",
                ]),
            )
            .expect("a finding")
        };

        let date = response(&[("date", "Fri, 01 Jan 1980 00:00:00 GMT")]);
        assert_eq!(date.violation, "http_date_day_name_conflicting");
        assert_eq!(date.severity, crate::lint::Severity::Error);
        assert!(date.message.contains("weekday"), "{}", date.message);

        let sunset = response(&[
            ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("sunset", "Mon, 26 Jul 1997 05:00:00 GMT"),
        ]);
        assert_eq!(sunset.violation, "http_date_day_name_conflicting");

        // The value that really does name no instant keeps the id that says so.
        assert_eq!(
            response(&[("date", "not-a-date")]).violation,
            "http_date_malformed",
        );
    }

    #[test]
    fn a_timestamp_no_recipient_can_read_is_one_defect_in_two_fields() {
        let response = |pairs: &[(&str, &str)]| {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
            tx.response.as_mut().expect("a response").headers =
                crate::test_helpers::make_headers_from_pairs(pairs);
            tx
        };
        let here = |pairs: &[(&str, &str)]| {
            crate::test_helpers::run_rule(
                &DateAndTimeHeadersConsistent,
                &response(pairs),
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "date_and_time_headers_consistent",
                ]),
            )
            .expect("a finding")
        };
        let readable_date = ("date", "Wed, 21 Oct 2015 07:28:00 GMT");

        assert_eq!(
            here(&[("date", "not-a-date")]).violation,
            "http_date_malformed"
        );
        let sunset_here = here(&[readable_date, ("sunset", "not-a-date")]);
        assert_eq!(sunset_here.violation, "http_date_malformed");

        // The rule named for `Sunset` no longer answers for its format: it
        // parsed the field to compare it with `Deprecation` and said the same
        // sentence this rule says, which was the last live duplicate in the
        // tree. Two rules, one reading.
        assert!(crate::test_helpers::run_rule(
            &crate::rules::sunset_and_deprecation_consistent::SunsetAndDeprecationConsistent,
            &response(&[("sunset", "not-a-date")]),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "sunset_and_deprecation_consistent",
            ]),
        )
        .is_none());

        let expires = crate::test_helpers::run_rule(
            &crate::rules::cookie_attribute_consistent::CookieAttributeConsistent,
            &response(&[("set-cookie", "id=1; Expires=not-a-date")]),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_attribute_consistent",
            ]),
        )
        .expect("a finding");

        // A cookie's `Expires` reaches the same reader and reports the cookie
        // subject's entry: RFC 6265 § 4.1.1 writes `sane-cookie-date` under a
        // SHOULD NOT, and `http_date_malformed` states the MUST a sender of an
        // `HTTP-date` breaks.
        assert_eq!(expires.violation, "cookie_expires_date_malformed");
        assert_eq!(expires.severity, crate::lint::Severity::Warn);

        // And a rule that reads another field still names it: one id, two
        // fields, two sentences.
        assert_ne!(sunset_here.message, here(&[("date", "not-a-date")]).message);
    }

    #[rstest]
    #[case(Some(vec![("date", "not-a-date")] ), true)]
    #[case(Some(vec![("date", "Wed, 21 Oct 2015 07:28:00 GMT")] ), false)]
    #[case(None, false)]
    fn date_format_cases(
        #[case] headers: Option<Vec<(&str, &str)>>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = DateAndTimeHeadersConsistent;
        let mut tx = crate::test_helpers::make_test_transaction();

        if let Some(h) = headers {
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&h);
        }

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        if expect_violation {
            assert!(v.is_some());
            let m = v.unwrap().message;
            assert!(m.contains("is not an HTTP-date ("), "{m}");
            assert!(m.contains("): IMF-fixdate is written like"), "{m}");
        } else {
            assert!(v.is_none());
        }
        Ok(())
    }

    #[test]
    fn last_modified_after_date_is_violation() -> anyhow::Result<()> {
        let rule = DateAndTimeHeadersConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[
            ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("last-modified", "Wed, 21 Oct 2015 07:30:00 GMT"),
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        let m = v.unwrap().message;
        assert!(m.contains("Last-Modified"));
        Ok(())
    }

    #[test]
    fn sunset_before_date_is_violation() -> anyhow::Result<()> {
        let rule = DateAndTimeHeadersConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[
            ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("sunset", "Wed, 21 Oct 2015 07:27:00 GMT"),
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        let m = v.unwrap().message;
        assert!(m.contains("Sunset"));
        Ok(())
    }

    #[test]
    fn if_modified_since_after_date_is_violation() -> anyhow::Result<()> {
        let rule = DateAndTimeHeadersConsistent;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("if-modified-since", "Wed, 21 Oct 2015 07:30:00 GMT"),
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        let m = v.unwrap().message;
        assert!(m.contains("If-Modified-Since"));
        Ok(())
    }

    #[test]
    fn non_utf8_date_header_is_violation() -> anyhow::Result<()> {
        let rule = DateAndTimeHeadersConsistent;
        let mut tx = crate::test_helpers::make_test_transaction();

        use hyper::header::HeaderValue;
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        let bad = HeaderValue::from_bytes(&[0xff])?;
        hm.insert("date", bad);
        tx.request.headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        Ok(())
    }

    #[test]
    fn sunset_invalid_format_is_violation() -> anyhow::Result<()> {
        let rule = DateAndTimeHeadersConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[
            ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("sunset", "not-a-date"),
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        let m = v.unwrap().message;
        assert!(m.contains("Sunset header 'not-a-date' is not a valid HTTP-date"));
        Ok(())
    }

    /// A `Sunset` written on two lines is two values to fix.
    ///
    /// The rule reads every field line because no other rule counts this
    /// field's repetition — three of this file's comments said so while the
    /// walk was a `find_map` and stopped at the first line with anything wrong.
    /// The two lines are given different defects so the count is visible in the
    /// ids as well as in the length; the length is the assertion, because a walk
    /// that regresses passes every one-line case it already had.
    #[test]
    fn two_unreadable_sunset_lines_are_two_findings() {
        let found = response_findings(&[
            ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("sunset", " "),
            ("sunset", "not-a-date"),
        ]);
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(found.len(), 2, "{ids:?}");
        assert!(ids.contains(&"http_date_empty"), "{ids:?}");
        assert!(ids.contains(&"http_date_malformed"), "{ids:?}");
        // Each names the line it is about: two findings of one entry on one
        // message are one sentence written twice unless they do.
        assert!(
            found.iter().any(|v| v.message.contains("'not-a-date'")),
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
    }

    /// The same, for the comparison half rather than the format half.
    #[test]
    fn two_past_sunset_lines_are_two_findings() {
        let found = response_findings(&[
            ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("sunset", "Mon, 01 Jan 2001 00:00:00 GMT"),
            ("sunset", "Tue, 02 Jan 2001 00:00:00 GMT"),
        ]);
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(found.len(), 2, "{ids:?}");
        assert!(ids.iter().all(|id| *id == "sunset_invalid"), "{ids:?}");
        assert!(
            found[0].message != found[1].message,
            "one sentence written twice: {}",
            found[0].message
        );
    }

    /// A response's checks are not a chain, and these are the three seams where
    /// it was one.
    ///
    /// Each row writes two independent defects and asks for both. The argument
    /// for ending at the first finding was that everything behind it is measured
    /// against the instant `Date` states, so it has nothing left to measure —
    /// true of the comparisons, and of nothing else the block carries. A
    /// `Sunset` whose octets no recipient can read is a fact about `Sunset`; a
    /// `Date` that is not there is a fact about `Date`.
    #[rstest]
    // An unreadable `Date` said nothing about an unreadable `Sunset`.
    #[case(
        &[("date", "not-a-date"), ("sunset", " ")],
        &["http_date_malformed", "http_date_empty"]
    )]
    // A `Last-Modified` later than its `Date` said nothing about a past `Sunset`.
    #[case(
        &[
            ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("last-modified", "Thu, 22 Oct 2015 07:28:00 GMT"),
            ("sunset", "Sun, 06 Nov 1994 08:49:37 GMT"),
        ],
        &["last_modified_conflicting", "sunset_invalid"]
    )]
    // A `Sunset` finding said nothing about the `Date` that was never written —
    // and this seam is why the case is here rather than in the forged set: the
    // template record already draws `date_missing`, so a required row for it is
    // subtracted away before the scorer reads it.
    #[case(
        &[("sunset", "Sun, 06 Nov 1994 08:49:37 GMT")],
        &["sunset_invalid", "date_missing"]
    )]
    fn a_finding_about_one_field_does_not_end_the_reading_of_another(
        #[case] pairs: &[(&str, &str)],
        #[case] expected: &[&str],
    ) {
        let found = response_findings(pairs);
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        for want in expected {
            assert!(ids.contains(want), "{want} missing from {ids:?}");
        }
    }

    #[test]
    fn an_unreadable_last_modified_is_its_own_rules_finding() -> anyhow::Result<()> {
        let rule = DateAndTimeHeadersConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);

        use hyper::header::HeaderValue;
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[(
            "date",
            "Wed, 21 Oct 2015 07:28:00 GMT",
        )]);
        let bad = HeaderValue::from_bytes(&[0xff])?;
        hm.insert("last-modified", bad);
        tx.response.as_mut().unwrap().headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        // Left to the rule that owns this field's format, exactly as an
        // unparseable value is: the octet is a defect of the timestamp, not of
        // the pair being compared.
        assert!(v.is_none());
        Ok(())
    }

    #[test]
    fn an_unreadable_if_modified_since_is_its_own_rules_finding() -> anyhow::Result<()> {
        let rule = DateAndTimeHeadersConsistent;
        let mut tx = crate::test_helpers::make_test_transaction();

        use hyper::header::HeaderValue;
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        let bad = HeaderValue::from_bytes(&[0xff])?;
        hm.insert("if-modified-since", bad);
        tx.request.headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        // Left to the rule that owns this field's format, as an unparseable
        // value is.
        assert!(v.is_none());
        Ok(())
    }

    #[test]
    fn response_date_invalid_is_violation() -> anyhow::Result<()> {
        let rule = DateAndTimeHeadersConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("date", "not-a-date")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        let m = v.unwrap().message;
        assert!(m.contains("is not an HTTP-date ("), "{m}");
        assert!(m.contains("): IMF-fixdate is written like"), "{m}");
        Ok(())
    }

    /// **A response that states no `Date` is not a response with no clock to be
    /// measured against.** RFC 8594 § 3 asks a `Sunset` to name a time still to
    /// come, and "to come" is about the future rather than about the message —
    /// so where the message states no instant, the instant the exchange was
    /// observed is what is left, and the finding says which one it used.
    ///
    /// This used to assert silence, and the silence was the rule declining to
    /// ask: two of the three `Sunset`-bearing responses on the open web carry
    /// no `Date`, so the check reached one response in three.
    #[rstest]
    #[case("Tue, 01 Jan 2030 00:00:00 GMT", "date_missing")]
    #[case("Sun, 06 Nov 1994 08:49:37 GMT", "sunset_invalid")]
    fn a_sunset_without_a_date_is_measured_against_the_observation(
        #[case] sunset: &str,
        #[case] expected: &str,
    ) {
        let rule = DateAndTimeHeadersConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.timestamp = "2026-08-30T00:00:00Z"
            .parse::<jiff::Timestamp>()
            .expect("a fixed observation time");
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("sunset", sunset)]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(v.violation, expected);
        if expected == "sunset_invalid" {
            assert!(
                v.message.contains("observed"),
                "a comparison against the capture's clock says so: {}",
                v.message
            );
            assert!(
                v.message.contains("may become unavailable at any time"),
                "the sentence says what a client reads a past Sunset as: {}",
                v.message
            );
        }
    }

    /// **`Date` is a `MUST` for 2xx, 3xx and 4xx and a `MAY` for the rest**, so
    /// the status decides whether the question is asked at all. A `Sunset` still
    /// gets its answer either way — the field's own sentence has no status in
    /// it.
    #[rstest]
    #[case(200, Some("date_missing"))]
    #[case(304, Some("date_missing"))]
    #[case(404, Some("date_missing"))]
    #[case(503, None)]
    #[case(101, None)]
    fn only_the_statuses_the_must_names_are_asked_for_a_date(
        #[case] status: u16,
        #[case] expected: Option<&str>,
    ) {
        let rule = DateAndTimeHeadersConsistent;
        let tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(v.map(|v| v.violation), expected.map(str::to_string));
    }

    /// A response that states a `Date` says when it was written, and the entry
    /// about the absence has nothing to report.
    #[test]
    fn a_response_that_states_its_date_draws_nothing() {
        let rule = DateAndTimeHeadersConsistent;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("date", "Wed, 21 Oct 2015 07:28:00 GMT")],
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
    fn an_unreadable_date_is_a_timestamp_defect() -> anyhow::Result<()> {
        let rule = DateAndTimeHeadersConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);

        use hyper::header::HeaderValue;
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        let bad = HeaderValue::from_bytes(&[0xff])?;
        hm.insert("date", bad);
        tx.response.as_mut().unwrap().headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let v = v.expect("a finding");
        assert_eq!(v.violation, "http_date_malformed");
        Ok(())
    }

    #[test]
    fn last_modified_invalid_format_is_ignored() -> anyhow::Result<()> {
        let rule = DateAndTimeHeadersConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[
            ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("last-modified", "not-a-date"),
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        // Parse error for Last-Modified should be ignored by this rule (other rule will report)
        assert!(v.is_none());
        Ok(())
    }

    #[test]
    fn if_modified_since_invalid_format_is_ignored() -> anyhow::Result<()> {
        let rule = DateAndTimeHeadersConsistent;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("if-modified-since", "not-a-date"),
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        // Parse error for If-Modified-Since should be ignored by this rule (other rule will report)
        assert!(v.is_none());
        Ok(())
    }

    #[test]
    fn if_modified_since_without_date_is_ignored() -> anyhow::Result<()> {
        let rule = DateAndTimeHeadersConsistent;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "if-modified-since",
            "Wed, 21 Oct 2015 07:30:00 GMT",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        // Without a Date header to compare against, the rule should not produce a violation
        assert!(v.is_none());
        Ok(())
    }

    #[test]
    fn an_unreadable_sunset_is_a_timestamp_defect() -> anyhow::Result<()> {
        let rule = DateAndTimeHeadersConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);

        use hyper::header::HeaderValue;
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[(
            "date",
            "Wed, 21 Oct 2015 07:28:00 GMT",
        )]);
        let bad = HeaderValue::from_bytes(&[0xff])?;
        hm.insert("sunset", bad);
        tx.response.as_mut().unwrap().headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let v = v.expect("a finding");
        assert_eq!(v.violation, "http_date_malformed");
        Ok(())
    }

    #[test]
    fn needs_no_response() {
        let rule = DateAndTimeHeadersConsistent;
        assert!(!rule.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "date_and_time_headers_consistent");
        // Should validate and produce an engine without error
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
