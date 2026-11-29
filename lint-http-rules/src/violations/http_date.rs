// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `HTTP-date` defects — the timestamp production every dated field carries.
//!
//! `Last-Modified`, `If-Modified-Since`, `If-Unmodified-Since`, `Date`,
//! `Expires`, `Retry-After`, `Sunset`, `Deprecation`, a `Warning`'s
//! `warn-date`, a cookie's `Expires` attribute: eighteen rules in this tree
//! reach [`crate::http_date`], and each of them used to word the same two
//! verdicts about its own field. One production, one pair of ids.
//!
//! **A cookie's `Expires` reaches the reader and not, mostly, these ids.**
//! RFC 6265 § 4.1.1 writes `sane-cookie-date` under a SHOULD NOT over its
//! whole grammar, and every entry here states the MUST a sender of an
//! `HTTP-date` breaks; so an unreadable or empty `Expires` reports the cookie
//! subject's `cookie_expires_date_malformed` and `cookie_expires_empty`, at
//! that sentence's level. The weekday entry is the one it shares, since
//! RFC 5322 § 3.3's MUST is about what the date means and not a grammar.
//!
//! **The two entries are what a `bool` could not separate.** § 5.6.7 states two
//! obligations that run in opposite directions — a recipient MUST accept all
//! three formats, a sender MUST generate only IMF-fixdate — so a value can fail
//! the sender's requirement while satisfying the recipient's completely.
//! `is_valid_imf_fixdate` answered both with one `false`, which is why the
//! reader was typed before this subject could be written: sort at the mapping
//! fn, never widen the reader, and where the reader is a `bool` there is
//! nothing to sort.
//!
//! **Every entry here defaults to `error`, and the sender's sentence is why.**
//! All three sentences are MUSTs, and the sender broke one of them either way.
//! What differs is what a conformant recipient does. `Sunday, 06-Nov-94
//! 08:49:37 GMT` names an instant every recipient is *required* to read, so
//! the field works and the spelling is retired. `not-a-date` names no instant
//! at all, and a padded IMF-fixdate derives from a production that prints no
//! whitespace. A strict recipient refuses both. That difference is what each
//! message tells a reader, and not what ranks it.
//!
//! **This paragraph used to rank the obsolete format below the other two**, on
//! the rule that *a value the specification obliges the other party to accept
//! sits below one it does not*. That argument survives where nothing binds the
//! sender. It does not reach § 5.6.7, which binds one, and
//! [`HTTP_DATE_OBSOLETE`] says so on its own entry. `Expires` held the same
//! argument longest, because RFC 9111 § 5.3 obliges a cache to read its
//! unreadable values as already expired, and the same sentence ranks it.

use crate::http_date::HttpDateDefect;
use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::{defects, ViolationDef};

/// The production, both obligations, and the two obsolete formats — § 5.6.7 is
/// where the whole of `HTTP-date` is written.
pub const RFC_9110_5_6_7: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("5.6.7"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.7",
    note: "Date/Time Formats — `HTTP-date = IMF-fixdate / obs-date`, the recipient's MUST to accept all three, and the sender's MUST to generate only the first",
};

/// Where § 5.6.7 sends a reader for what `day-name` and the rest of the
/// elements *mean*, as opposed to what they may be spelled as.
pub const RFC_5322_3_3: SpecRef = SpecRef {
    spec: "RFC 5322",
    section: Some("3.3"),
    url: "https://www.rfc-editor.org/rfc/rfc5322.html#section-3.3",
    note: "Date and Time Specification — the semantics § 5.6.7 borrows, including the requirement that a date-time be semantically valid",
};

defects! {
    /// A timestamp none of the three formats parses. The field names no
    /// instant, so everything downstream of it — a cache's freshness
    /// arithmetic, a conditional request's comparison — has nothing to work
    /// from.
    ///
    // cite(RFC 9110 § 5.6.7): "HTTP-date = IMF-fixdate / obs-date"
    HTTP_DATE_MALFORMED = {
        id: "http_date_malformed",
        title: "Timestamp derives from no HTTP-date format",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_5_6_7],
        strength: Strength::Grammar,
    }

    /// A date-valued field written with nothing on it, or with nothing but
    /// `OWS`.
    ///
    /// **Distinct from [`HTTP_DATE_MALFORMED`] beside it, and the sender is
    /// why.** A value that does not derive from any of the three date formats
    /// is a sender that wrote a timestamp and got it wrong; an empty one is a
    /// sender that meant to write one and emitted nothing — a template that
    /// expanded to nothing, a proxy that dropped a value and kept the line. The
    /// closed vocabulary separates the two everywhere and the evidence supports
    /// it here: both are in the capture.
    ///
    /// **"Everywhere" was a claim about the vocabulary and not about the
    /// readers, and for a while only one reader made it.** `If-Modified-Since`
    /// asked whether the line was empty before handing the value on;
    /// `Date`, `Last-Modified` and `Sunset` did not, so a field line with
    /// nothing on it reported as a timestamp someone had got wrong. The split
    /// is made in [`check_imf_fixdate`](crate::http_date::check_imf_fixdate)
    /// now, where every field asks the same question once. `Expires` is the one
    /// documented exception and says so on its own entry: RFC 9111 § 5.3 has a
    /// cache read anything it cannot parse as already expired, which is not
    /// what this entry says a recipient does.
    ///
    /// **`OWS` and not `str::trim`** is what "nothing but whitespace" means: an
    /// `obs-text` octet is not whitespace of any kind, and trimming it would
    /// call a value that holds one empty.
    ///
    /// `error`, with the rest of the subject: `HTTP-date` generates neither
    /// alternative from nothing. The field states no time and a recipient's
    /// answer is to act as though it were not there, which is the cost.
    ///
    // cite(RFC 9110 § 5.6.7): "HTTP-date = IMF-fixdate / obs-date"
    HTTP_DATE_EMPTY = {
        id: "http_date_empty",
        title: "A date field is written with no timestamp on it",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_5_6_7],
        strength: Strength::Grammar,
    }

    /// A timestamp written in RFC 850's or asctime's format. Both parse, both
    /// name the instant they mean, and a recipient is required to read them.
    ///
    /// **So this is the sender's requirement alone, and `error` is what that
    /// means** — § 5.6.7 tells a sender which format to generate, in as many
    /// words. It used to be `info`, on the argument that the message works and
    /// only the spelling is retired; the message working is what a reader
    /// deserves to know and not what ranks the finding.
    ///
    /// The `_obsolete` ending's second use, and the first under a MUST NOT
    /// rather than under a superseded recommendation: `cookie_domain_leading_
    /// dot_obsolete` is a form a later document stopped defining, this is one a
    /// later document still defines *for recipients* and refuses to senders.
    ///
    // cite(RFC 9110 § 5.6.7): "When a sender generates a field that contains one or more timestamps defined as HTTP-date, the sender MUST generate those timestamps in the IMF-fixdate format."
    HTTP_DATE_OBSOLETE = {
        id: "http_date_obsolete",
        title: "Timestamp is written in an obsolete date format",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_5_6_7],
        strength: Strength::Must,
    }

    /// An IMF-fixdate with whitespace around it, inside the value. The
    /// production prints `SP` at three fixed offsets and § 5.6.7 refuses a
    /// sender any more, so the padding derives from nothing — and unlike the
    /// obsolete spellings, no sentence requires a recipient to read past it.
    /// That is why it defaults *above* the obsolete format and beside the
    /// unreadable one: a strict recipient refuses it, where every recipient is
    /// obliged to accept an RFC 850 date.
    ///
    /// Not the `_whitespace_or_control_forbidden` half of the pair
    /// `docs/development.md` mandates: the octet is not inside a value whose
    /// alphabet excludes it but around a construct that is otherwise exactly
    /// what was asked for, which is the same distinction
    /// `parameter_equals_whitespace_forbidden` draws.
    ///
    /// Where the timestamp came off a field line, the `OWS` beside it is
    /// outside the value by § 5.5 and the reading rule excludes it before
    /// measuring — so this reports the padding a *quoted* timestamp carries,
    /// like a `Warning`'s `warn-date`.
    ///
    // cite(RFC 9110 § 5.6.7): "A sender MUST NOT generate additional whitespace in an HTTP-date beyond that specifically included as SP in the grammar"
    HTTP_DATE_WHITESPACE_FORBIDDEN = {
        id: "http_date_whitespace_forbidden",
        title: "Timestamp is padded with whitespace the grammar does not print",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_5_6_7],
        strength: Strength::Must,
    }

    /// A timestamp naming a weekday its own date does not fall on:
    /// `Fri, 01 Jan 1980 00:00:00 GMT`, where the first of January 1980 was a
    /// Tuesday. Both halves are written in the spelling § 5.6.7 fixes and they
    /// disagree with each other.
    ///
    /// **Distinct from [`HTTP_DATE_MALFORMED`] above, and the production is
    /// why.** `IMF-fixdate` puts `day-name` and `date1` side by side and ties
    /// them to nothing, so this value derives from the grammar exactly as
    /// written and names one instant, unambiguously, without the weekday. The
    /// entry above says the field names no instant and everything downstream
    /// of it has nothing to work from; said here that would be false, and it
    /// was said here — every dated field reported this as the value no format
    /// parses, because the reading came from whether a strict parser would
    /// accept the string rather than from what was wrong with it.
    ///
    /// **What the value does break is § 5.6.7's other sentence about
    /// `day-name`.** The grammar is not the whole of the section: it hands the
    /// *semantics* of `day-name`, `day`, `month`, `year` and `time-of-day` to
    /// RFC 5322 § 3.3, where a date-time MUST be semantically valid and the
    /// day-of-week MUST be the day the date implies. So the sender broke a
    /// `MUST` and `error` is what that means — the same level the unreadable
    /// value carries, which is the point: what changes is the claim, not the
    /// rank.
    ///
    /// The cost is real and small. § 5.6.7 encourages a recipient to be robust
    /// in parsing timestamps, so most read the date and drop the weekday; a
    /// strict one refuses the value outright, and the two populations disagree
    /// about a response nobody meant to write ambiguously.
    ///
    // cite(RFC 9110 § 5.6.7): "The semantics of day-name, day, month, year, and time-of-day are the same as those defined for the Internet Message Format constructs with the corresponding name ([RFC5322], Section 3.3)."
    // cite(RFC 5322 § 3.3): "A date-time specification MUST be semantically valid.  That is, the day-of-week (if included) MUST be the day implied by the date"
    HTTP_DATE_DAY_NAME_CONFLICTING = {
        id: "http_date_day_name_conflicting",
        title: "Timestamp names a weekday its own date does not fall on",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_5_6_7, RFC_5322_3_3],
        strength: Strength::Must,
    }

    /// A timestamp laid out as one of the three formats whose parts name no
    /// instant: a day its month does not have (`Thu, 31 Sep 2026 11:00:00
    /// GMT`, `29 Feb 2027`), a time of day past `23:59:60` (`24:00:00`,
    /// `11:60:00`), or a year before 1900.
    ///
    /// **Not [`HTTP_DATE_MALFORMED`], whose claim is false of these.**
    /// `day`, `hour`, `minute` and `second` are `2DIGIT` and `year` is
    /// `4DIGIT`, so every one of them derives from its production, and the
    /// sentence they used to draw said that it derived from none. What they
    /// break is the meaning § 5.6.7 hands to RFC 5322 § 3.3, the sentence
    /// [`HTTP_DATE_DAY_NAME_CONFLICTING`] reads one clause of: a date-time MUST
    /// be semantically valid, its day-of-month within its month and its
    /// time-of-day from 00:00:00 through 23:59:60.
    ///
    /// **The year is the one bound no keyword states.** § 3.3 says what a
    /// `year` is, "any numeric year 1900 or later", in the paragraph that says
    /// what a `day` is, and a value outside it is outside the element in the
    /// same way a thirty-second day is. It is read here rather than given an
    /// entry of its own, at this entry's strength, because the repair is the
    /// same and so is the reader: the instant the sender meant is not one the
    /// value names. RFC 2616's `rfc1123-date`, which a cookie's `Expires` is
    /// written in, imports none of § 3.3, and its readers ask about the year
    /// before they ask this.
    ///
    /// `error`: a MUST on the sender, and a recipient holding § 3.3's calendar
    /// reads no instant from the value, so a cache's freshness arithmetic and a
    /// conditional request's comparison have nothing to work from, as they have
    /// nothing from a malformed one. What changes from that entry is the claim,
    /// not the rank.
    ///
    // cite(RFC 9110 § 5.6.7): "The semantics of day-name, day, month, year, and time-of-day are the same as those defined for the Internet Message Format constructs with the corresponding name ([RFC5322], Section 3.3)."
    // cite(RFC 5322 § 3.3): "the numeric day-of-month MUST be between 1 and the number of days allowed for the specified month (in the specified year), the time-of-day MUST be in the range 00:00:00 through 23:59:60"
    // cite(RFC 5322 § 3.3): "The year is any numeric year 1900 or later."
    HTTP_DATE_CALENDAR_INVALID = {
        id: "http_date_calendar_invalid",
        title: "Timestamp names a day, time or year outside the bounds RFC 5322 gives it",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_5_6_7, RFC_5322_3_3],
        strength: Strength::Must,
    }
}

/// What a [`HttpDateDefect::CalendarInvalid`] value is told after its field
/// and the value: that it is no date-time RFC 5322 § 3.3 admits, and which of
/// that section's bounds it crosses, in the value's own numbers. `value` is
/// the string the verdict was asked of.
///
/// Not "names no instant": a year before 1900 names one to any reader that
/// does not hold § 3.3's calendar, and the claim is about that calendar.
pub fn outside_the_calendar(value: &str) -> String {
    match crate::http_date::calendar_fault(value) {
        Some(fault) => format!(
            "is no date-time RFC 5322 § 3.3 admits: {fault} (RFC 9110 §5.6.7, RFC 5322 §3.3)"
        ),
        None => {
            "is no date-time RFC 5322 § 3.3 admits (RFC 9110 §5.6.7, RFC 5322 §3.3)".to_string()
        }
    }
}

/// What a [`HttpDateDefect::DayNameConflicting`] value is told after its field
/// and the value: the weekday its date falls on, and the value written with
/// it, which is the repair. `value` is the string the verdict was asked of.
/// A value with this verdict always names its instant, so the fallback, which
/// says the repair without the numbers, is for a caller that asked otherwise.
///
/// The value is written back as an IMF-fixdate whatever spelling it arrived
/// in, since that is the one format a sender may generate.
///
/// cite(RFC 9110 § 5.6.7): "When a sender generates a field that contains one or more timestamps defined as HTTP-date, the sender MUST generate those timestamps in the IMF-fixdate format."
pub fn the_day_it_falls_on(value: &str) -> String {
    crate::http_date::intended_timestamp(value).map_or_else(
        || "write the weekday its date falls on".to_string(),
        |at| {
            format!(
                "{} falls on a {}, so write '{}'",
                at.strftime("%d %b %Y"),
                at.strftime("%A"),
                at.strftime("%a, %d %b %Y %H:%M:%S GMT")
            )
        },
    )
}

/// What a wrong weekday costs in a field HTTP reads, the entry's own cost
/// said at the report site: the two populations § 5.6.7 leaves room for read
/// one value two ways.
///
/// cite(RFC 9110 § 5.6.7): "Recipients of timestamp values are encouraged to be robust in parsing timestamps unless otherwise restricted by the field definition."
pub const DAY_NAME_READ_TWO_WAYS: &str =
    "most recipients read the date and drop the name, and one \
     that holds the value to RFC 5322 § 3.3 reads no instant from it";

/// The defect a [`HttpDateDefect`] reports as.
pub fn http_date_defect(defect: HttpDateDefect) -> &'static ViolationDef {
    match defect {
        HttpDateDefect::Unparsable => &HTTP_DATE_MALFORMED,
        HttpDateDefect::ObsoleteFormat => &HTTP_DATE_OBSOLETE,
        HttpDateDefect::SurroundingWhitespace => &HTTP_DATE_WHITESPACE_FORBIDDEN,
        HttpDateDefect::DayNameConflicting => &HTTP_DATE_DAY_NAME_CONFLICTING,
        HttpDateDefect::CalendarInvalid => &HTTP_DATE_CALENDAR_INVALID,
        HttpDateDefect::Empty => &HTTP_DATE_EMPTY,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_date::check_imf_fixdate;

    /// The mapping, and the two values that reach each entry. Written against
    /// the reader rather than against the variants, because the whole point of
    /// typing it was that a `bool` sent both of these to one id.
    #[test]
    fn the_obsolete_spellings_and_the_unreadable_value_are_two_ids() {
        for value in ["Sunday, 06-Nov-94 08:49:37 GMT", "Sun Nov  6 08:49:37 1994"] {
            let defect = check_imf_fixdate(value).expect_err("a sender may generate neither");
            assert_eq!(http_date_defect(defect).id, "http_date_obsolete", "{value}");
        }
        let defect = check_imf_fixdate("not-a-date").expect_err("no format parses it");
        assert_eq!(http_date_defect(defect).id, "http_date_malformed");
        assert!(check_imf_fixdate("Sun, 06 Nov 1994 08:49:37 GMT").is_ok());

        // The trap the round trip alone walks into: this *is* the format
        // § 5.6.7 asks for, with octets around it that the production never
        // prints. Calling it obsolete would report RFC 850 at a value written
        // in neither obsolete format.
        for padded in [
            " Sun, 06 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 GMT ",
        ] {
            let defect = check_imf_fixdate(padded).expect_err("the production prints no OWS");
            assert_eq!(
                http_date_defect(defect).id,
                "http_date_whitespace_forbidden",
                "{padded:?}",
            );
        }

        // Everything else a sender might spell differently is refused by the
        // parser outright, so it arrives as the unreadable value it is.
        for refused in [
            "sun, 06 nov 1994 08:49:37 gmt",
            "Sun,  06 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08:49:37 UTC",
        ] {
            let defect = check_imf_fixdate(refused).expect_err("no format parses it");
            assert_eq!(
                http_date_defect(defect).id,
                "http_date_malformed",
                "{refused}"
            );
        }
    }

    /// **This test used to assert the opposite, and its old comment said why in
    /// as many words: "the ranking is by what a conformant recipient does with
    /// the value, not by the strength of the sentence the sender broke."**
    /// That is the doctrine the catalogue no longer holds.
    ///
    /// § 5.6.7 addresses the sender three times and this subject is all three:
    /// generate IMF-fixdate, generate no extra whitespace, and generate
    /// something the production admits. A recipient is separately required to
    /// read the obsolete formats, which is why the message still works — and
    /// working is not the question the level answers.
    /// The vocabulary is closed and the readers agree about it: one call
    /// answers "nothing was written" for every field defined as an
    /// `HTTP-date`, so no site can quietly report an absence as a value
    /// somebody got wrong. This is the claim
    /// [`HTTP_DATE_EMPTY`]'s own entry makes, held where the mapping is
    /// rather than at each of the five sites that used to make it separately or
    /// not at all.
    #[test]
    fn nothing_written_is_one_answer_and_the_mapping_is_where_it_is_made() {
        for empty in ["", " ", "\t"] {
            let defect = check_imf_fixdate(empty).expect_err("nothing was written");
            assert_eq!(http_date_defect(defect).id, "http_date_empty", "{empty:?}");
        }
        // And it is asked before the format is, so a value that *was* written
        // never reaches it.
        assert_eq!(
            http_date_defect(check_imf_fixdate("not-a-date").expect_err("no format parses it")).id,
            "http_date_malformed",
        );
    }

    #[test]
    fn the_three_ways_to_write_the_timestamp_wrongly_rank_together() {
        for def in [
            &HTTP_DATE_OBSOLETE,
            &HTTP_DATE_MALFORMED,
            &HTTP_DATE_WHITESPACE_FORBIDDEN,
        ] {
            assert_eq!(def.default_severity, Severity::Error, "{}", def.id);
        }
    }

    /// The repair names the weekday the date falls on and writes the value
    /// back as an IMF-fixdate, whichever of the three spellings it came in.
    #[rstest::rstest]
    #[case(
        "Fri, 01 Jan 1980 00:00:00 GMT",
        "01 Jan 1980 falls on a Tuesday, so write 'Tue, 01 Jan 1980 00:00:00 GMT'"
    )]
    #[case(
        "Friday, 01-Jan-80 00:00:00 GMT",
        "01 Jan 1980 falls on a Tuesday, so write 'Tue, 01 Jan 1980 00:00:00 GMT'"
    )]
    #[case(
        "Fri Jan  1 00:00:00 1980",
        "01 Jan 1980 falls on a Tuesday, so write 'Tue, 01 Jan 1980 00:00:00 GMT'"
    )]
    #[case(
        "Fri, 01 Jan 1990 00:00:00 GMT",
        "01 Jan 1990 falls on a Monday, so write 'Mon, 01 Jan 1990 00:00:00 GMT'"
    )]
    // Asked of a value naming no instant, the repair is said without numbers.
    #[case("not-a-date", "write the weekday its date falls on")]
    fn the_repair_is_the_value_with_its_dates_weekday(#[case] value: &str, #[case] said: &str) {
        assert_eq!(the_day_it_falls_on(value), said);
    }
}
