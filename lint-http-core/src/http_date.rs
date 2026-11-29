// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Parse and validate HTTP-date values.
//!
//! There are two obligations here and they are not the same one. A recipient must
//! accept all three formats; a sender must emit only IMF-fixdate. Reading a
//! timestamp is the recipient side: [`parse_http_date_to_datetime`] and
//! [`is_valid_http_date`]. Judging a timestamp somebody else generated is the
//! sender side: [`is_valid_imf_fixdate`]. A rule that asks "was this field
//! well-formed when it was sent" wants the second one, and saying `HTTP-date`
//! where it means `IMF-fixdate` is how a check ends up unable to fail.

use crate::time::{civil_date, civil_date_time};

/// Parse an HTTP-date string into a `jiff::Timestamp`.
///
/// Accepts all three formats — IMF-fixdate, RFC 850, and asctime — which is what
/// a recipient is required to do. Returns an `anyhow::Error` when parsing fails.
///
/// **Nothing is trimmed by a caller and nothing needs to be**, which is worth
/// stating because the reverse was assumed for long enough to be written down.
/// The reader refuses a value carrying any octet at or above %x80 and
/// only then trims, so a padded value parses and a non-ASCII one is refused
/// before the trim can touch it. A caller adding a trim in front of this is
/// either duplicating the second step or defeating the first.
pub fn parse_http_date_to_datetime(s: &str) -> anyhow::Result<jiff::Timestamp> {
    // cite(RFC 9110 § 5.6.7): "HTTP-date = IMF-fixdate / obs-date"
    // cite(RFC 9110 § 5.6.7): "A recipient that parses a timestamp value in an HTTP field MUST accept all three HTTP-date formats."
    read_http_date(s)
        .map(|(at, _)| at)
        .ok_or_else(|| anyhow::anyhow!("not an HTTP-date: {s:?}"))
}

/// Which of § 5.6.7's three productions a timestamp derives from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Production {
    ImfFixdate,
    Rfc850,
    Asctime,
}

/// The instant `s` names, and the production it was written in.
///
/// **The productions are read here, not by a dependency, because the
/// dependency's type was narrower than the grammar.** It held a year from 1970
/// and a second up to 59, so `Wed, 31 Dec 1969 23:59:59 GMT` and the leap
/// second `Sat, 31 Dec 2016 23:59:60 GMT` were refused — and every field that
/// carries a date reported both as deriving from no `HTTP-date`, and every
/// comparison that needed their instant went quiet. The layout is the one the
/// dependency read (fixed offsets, the exact capitalisation), the bounds are
/// the documents', and an RFC 850 two-digit year is § 5.6.7's window rather
/// than the dependency's fixed pivot (see `rfc850_parts`).
///
/// The value is refused outright when it carries an octet at or above %x80,
/// and only then trimmed, in that order: trimming first would remove an
/// `obs-text` %xA0 read as U+00A0 and hand over a value that had become a date.
fn read_http_date(s: &str) -> Option<(jiff::Timestamp, Production)> {
    if !s.is_ascii() {
        return None;
    }
    match read_layout(s.trim().as_bytes())? {
        (at, production, Weekday::Agrees) => Some((at, production)),
        (_, _, Weekday::Conflicts) => None,
    }
}

/// Whether the `day-name` written beside a date is the day that date falls on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Weekday {
    Agrees,
    Conflicts,
}

/// The instant `b` names in whichever of the three layouts it is written in,
/// the production, and whether its weekday is its date's — exactly as handed
/// over, with nothing trimmed.
///
/// **The weekday is answered here and not enforced**, because every one of
/// § 5.6.7's productions writes `day-name` (or RFC 850's `day-name-l`) and the
/// date as separate elements, and nothing in the grammar ties them together.
/// A wrong weekday therefore derives from its production in all three
/// formats, and the instant it names is the one its date and time name. The
/// recipient's reader refuses it; the sender's verdict calls it
/// [`HttpDateDefect::DayNameConflicting`] rather than a value naming nothing.
fn read_layout(b: &[u8]) -> Option<(jiff::Timestamp, Production, Weekday)> {
    let (parts, production) = read_parts(b)?;
    let (at, weekday) = instant(Calendar::Rfc5322, parts)?;
    Some((at, production, weekday))
}

/// The parts `b` writes in whichever of the three layouts it is in, and the
/// production, before any calendar bounds them. The layouts are disjoint, so
/// at most one reads.
fn read_parts(b: &[u8]) -> Option<(Parts, Production)> {
    let tagged = |production| move |parts| (parts, production);
    imf_fixdate_parts(b)
        .map(tagged(Production::ImfFixdate))
        .or_else(|| rfc850_parts(b).map(tagged(Production::Rfc850)))
        .or_else(|| asctime_parts(b).map(tagged(Production::Asctime)))
}

/// A date as its layout wrote it: every element a `DIGIT` run or a name the
/// grammar spells, and nothing yet asked of what they mean together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Parts {
    written: jiff::civil::Weekday,
    year: u32,
    month: u32,
    day: u32,
    time: (u32, u32, u32),
}

/// The twelve `month`s, in the one capitalisation the grammar admits.
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// The twelve months by name, for a sentence about one.
const MONTHS_LONG: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// RFC 850's `day-name-l`, in the order of [`DAY_NAMES`].
const DAY_NAMES_LONG: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];

/// The digits of `b` as a number, or `None` unless every octet is a `DIGIT`.
fn digits(b: &[u8]) -> Option<u32> {
    b.iter().try_fold(0u32, |n, &d| {
        d.is_ascii_digit().then(|| n * 10 + u32::from(d - b'0'))
    })
}

fn weekday(names: &[&str; 7], name: &[u8]) -> Option<jiff::civil::Weekday> {
    let at = names.iter().position(|n| n.as_bytes() == name)?;
    jiff::civil::Weekday::from_monday_zero_offset(i8::try_from(at).ok()?).ok()
}

fn month(name: &[u8]) -> Option<u32> {
    let at = MONTHS.iter().position(|m| m.as_bytes() == name)?;
    u32::try_from(at + 1).ok()
}

/// `hour ":" minute ":" second`, at the start of `b`.
fn time_of_day(b: &[u8]) -> Option<(u32, u32, u32)> {
    match b {
        [h1, h2, b':', m1, m2, b':', s1, s2] => Some((
            digits(&[*h1, *h2])?,
            digits(&[*m1, *m2])?,
            digits(&[*s1, *s2])?,
        )),
        _ => None,
    }
}

/// Which document's meaning a date's parts are read under.
///
/// The layouts are shared and the bounds are not. RFC 9110 § 5.6.7 hands the
/// meaning of `HTTP-date`'s parts to RFC 5322 § 3.3; RFC 6265 § 4.1.1 writes a
/// cookie's date as RFC 2616's `rfc1123-date`, which takes the same layout and
/// no part of RFC 5322, so it has neither the floor on the year nor the leap
/// second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Calendar {
    /// The year from 1900, and a time of day up to the leap second.
    Rfc5322,
    /// Any four-digit year, and a time of day up to `23:59:59`.
    ///
    /// cite(RFC 6265 § 4.1.1): "sane-cookie-date  = <rfc1123-date, defined in [RFC2616], Section 3.3.1>"
    /// cite(RFC 2616 § 3.3.1): "date1        = 2DIGIT SP month SP 4DIGIT"
    /// cite(RFC 2616 § 3.3.1): "; 00:00:00 - 23:59:59"
    Rfc2616,
}

/// The instant a date's parts name, if the calendar has it, and whether the
/// weekday written beside them is the one the date implies.
///
/// RFC 5322 § 3.3 is where § 5.6.7 sends the meaning of these parts, and it
/// bounds each of them: the year from 1900, the day within its month, the
/// weekday the date implies, and the time of day up to the leap second. The
/// only sixtieth second there is is the last one of a day, which names the
/// same instant as the midnight after it. The weekday is the one bound the
/// instant does not depend on, so it is answered beside the instant rather
/// than by refusing it — see [`read_layout`]. Under [`Calendar::Rfc2616`] the
/// day within its month and the weekday are the proleptic Gregorian
/// calendar's at any year, and no second is the sixtieth.
///
/// cite(RFC 9110 § 5.6.7): "The semantics of day-name, day, month, year, and time-of-day are the same as those defined for the Internet Message Format constructs with the corresponding name ([RFC5322], Section 3.3)."
/// cite(RFC 9110 § 5.6.7): "00:00:00 - 23:59:60 (leap second)"
/// cite(RFC 5322 § 3.3): "The year is any numeric year 1900 or later."
/// cite(RFC 5322 § 3.3): "the time-of-day MUST be in the range 00:00:00 through 23:59:60"
fn instant(calendar: Calendar, parts: Parts) -> Option<(jiff::Timestamp, Weekday)> {
    let Parts {
        written,
        year,
        month,
        day,
        time: (hour, minute, second),
    } = parts;
    match calendar {
        Calendar::Rfc5322 if year < 1900 => return None,
        Calendar::Rfc2616 if second > 59 => return None,
        _ => {}
    }
    let date = civil_date(year, month, day)?;
    let weekday = match date.weekday() == written {
        true => Weekday::Agrees,
        false => Weekday::Conflicts,
    };
    let at = if (hour, minute, second) == (23, 59, 60) {
        let last = crate::time::from_utc(civil_date_time(date, (23, 59, 59))?);
        last.checked_add(jiff::SignedDuration::from_secs(1))
            .unwrap_or(jiff::Timestamp::MAX)
    } else {
        crate::time::from_utc(civil_date_time(date, (hour, minute, second))?)
    };
    Some((at, weekday))
}

/// `Sun, 06 Nov 1994 08:49:37 GMT`
///
/// cite(RFC 9110 § 5.6.7): "IMF-fixdate  = day-name "," SP date1 SP time-of-day SP GMT"
fn read_imf_fixdate(b: &[u8], calendar: Calendar) -> Option<(jiff::Timestamp, Weekday)> {
    instant(calendar, imf_fixdate_parts(b)?)
}

/// The parts of an IMF-fixdate's layout.
fn imf_fixdate_parts(b: &[u8]) -> Option<Parts> {
    let [d1, d2, d3, b',', b' ', y1, y2, b' ', m1, m2, m3, b' ', rest @ ..] = b else {
        return None;
    };
    let [a, b_, c, d, b' ', time @ .., b' ', b'G', b'M', b'T'] = rest else {
        return None;
    };
    Some(Parts {
        written: weekday(&DAY_NAMES, &[*d1, *d2, *d3])?,
        year: digits(&[*a, *b_, *c, *d])?,
        month: month(&[*m1, *m2, *m3])?,
        day: digits(&[*y1, *y2])?,
        time: time_of_day(time)?,
    })
}

/// `Sunday, 06-Nov-94 08:49:37 GMT`
///
/// The two-digit year is read through § 5.6.7's window: the latest year ending
/// in those digits that is not more than fifty years after the instant the
/// message was received (see `year_rule`), or by § 5.1.1's fixed rule inside
/// a cookie's `Expires`.
///
/// **It was a fixed pivot at 70**, below it the 2000s and from it the 1900s,
/// because no caller handed over an instant to measure from. At a 2026 stamp
/// the two readings part for 70 to 76, and the band widens a year each year:
/// `Friday, 26-Sep-70` names the weekday 26 September 2070 falls on, the pivot
/// read 1970, and the sender's verdict called a correct date's day name
/// conflicting while the recipient's reader refused it, so every comparison
/// needing its instant went quiet. The epoch idiom `Thursday, 01-Jan-70` is in
/// that band too, and § 5.6.7 reads it as 2070.
// cite(RFC 9110 § 5.6.7): "Recipients of a timestamp value in rfc850-date format, which uses a two-digit year, MUST interpret a timestamp that appears to be more than 50 years in the future as representing the most recent year in the past that had the same last two digits."
fn rfc850_parts(b: &[u8]) -> Option<Parts> {
    let comma = b.iter().position(|&c| c == b',')?;
    let (name, rest) = b.split_at(comma);
    let [b',', b' ', d1, d2, b'-', m1, m2, m3, b'-', y1, y2, b' ', rest @ ..] = rest else {
        return None;
    };
    let [time @ .., b' ', b'G', b'M', b'T'] = rest else {
        return None;
    };
    let yy = digits(&[*y1, *y2])?;
    let (month, day, time) = (
        month(&[*m1, *m2, *m3])?,
        digits(&[*d1, *d2])?,
        time_of_day(time)?,
    );
    Some(Parts {
        written: weekday(&DAY_NAMES_LONG, name)?,
        year: match year_rule() {
            YearRule::Window(at) => windowed_year(yy, (month, day, time), at),
            YearRule::Cookie => cookie_year(yy),
        },
        month,
        day,
        time,
    })
}

/// The year § 5.6.7's window gives a two-digit `yy`, the rest of the date
/// being `rest`, for a message received at `at`.
///
/// "More than 50 years in the future" is asked of the whole timestamp, not of
/// the year alone, so the comparison is of (year, month, day, time) against
/// the instant fifty years on: `26-Sep-76 10:00:00` received at
/// 2026-09-26T10:00:00Z is exactly fifty years ahead and is 2076, and one
/// second later it is 1976. A tuple and not an instant, because the year
/// fifty years on may have no 29 February.
fn windowed_year(yy: u32, rest: (u32, u32, (u32, u32, u32)), at: jiff::Timestamp) -> u32 {
    let at = crate::time::utc(at);
    let field = |v: i16| u32::try_from(v).unwrap_or(0);
    let limit = (
        field(at.year()) + 50,
        field(at.month().into()),
        field(at.day().into()),
        (
            field(at.hour().into()),
            field(at.minute().into()),
            field(at.second().into()),
        ),
    );
    let century = limit.0 - limit.0 % 100;
    let mut year = century + yy;
    while year >= 100 && (year, rest.0, rest.1, rest.2) > limit {
        year -= 100;
    }
    year
}

/// The year RFC 6265 § 5.1.1 gives a two-digit cookie year: 70 to 99 in the
/// 1900s, 0 to 69 in the 2000s, whenever the cookie is read.
///
/// A cookie date is not an `HTTP-date` -- `expires-av` is `sane-cookie-date`,
/// and a user agent reads it by § 5.1.1's own algorithm -- so § 5.6.7's
/// window is not its rule. Read through the window, the epoch-deletion idiom
/// `Thursday, 01-Jan-70` became 2070, a Wednesday, and the cookie rule told a
/// sender to write a date sixty years from the one every user agent reads.
// cite(RFC 6265 § 5.1.1): "If the year-value is greater than or equal to 70 and less than or equal to 99, increment the year-value by 1900."
// cite(RFC 6265 § 5.1.1): "If the year-value is greater than or equal to 0 and less than or equal to 69, increment the year-value by 2000."
fn cookie_year(yy: u32) -> u32 {
    if yy < 70 {
        2000 + yy
    } else {
        1900 + yy
    }
}

/// Which rule turns a two-digit year into a year.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum YearRule {
    /// § 5.6.7's window, from the instant the message was received.
    Window(jiff::Timestamp),
    /// RFC 6265 § 5.1.1's, for a cookie's `Expires`.
    Cookie,
}

thread_local! {
    static YEAR_RULE: std::cell::Cell<Option<YearRule>> = const { std::cell::Cell::new(None) };
}

/// The rule the date being read takes its two-digit year by.
///
/// **Scoped and not a parameter**, because every reader of every date field
/// reaches the one place it is needed, `rfc850_parts`, and what it needs is
/// one fact about the message, or the attribute, being read: threading it
/// would have changed some hundred call sites to pass the same value. The
/// engine sets each record's stamp with [`as_received_at`], and the cookie
/// rule sets § 5.1.1's around an `Expires` with [`as_cookie_date`]. A caller
/// outside either scope is reading a message now, so the present is its
/// recipient's instant.
fn year_rule() -> YearRule {
    YEAR_RULE
        .with(std::cell::Cell::get)
        .unwrap_or_else(|| YearRule::Window(jiff::Timestamp::now()))
}

/// Run `f` with `rule` in scope, and restore the previous one afterwards, a
/// panic in `f` included.
fn with_year_rule<T>(rule: YearRule, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<YearRule>);
    impl Drop for Restore {
        fn drop(&mut self) {
            YEAR_RULE.with(|cell| cell.set(self.0));
        }
    }
    let _restore = Restore(YEAR_RULE.with(|cell| cell.replace(Some(rule))));
    f()
}

/// Run `f` reading every date as a message received at `at`.
pub fn as_received_at<T>(at: jiff::Timestamp, f: impl FnOnce() -> T) -> T {
    with_year_rule(YearRule::Window(at), f)
}

/// Run `f` reading every date as a cookie's `Expires`, whose two-digit year
/// RFC 6265 § 5.1.1 fixes rather than windows.
pub fn as_cookie_date<T>(f: impl FnOnce() -> T) -> T {
    with_year_rule(YearRule::Cookie, f)
}

/// `Sun Nov  6 08:49:37 1994`, whose day is two digits or a space and one.
fn asctime_parts(b: &[u8]) -> Option<Parts> {
    let [d1, d2, d3, b' ', m1, m2, m3, b' ', x1, x2, b' ', rest @ ..] = b else {
        return None;
    };
    let [time @ .., b' ', y1, y2, y3, y4] = rest else {
        return None;
    };
    let day = match x1 {
        b' ' => digits(&[*x2])?,
        _ => digits(&[*x1, *x2])?,
    };
    Some(Parts {
        written: weekday(&DAY_NAMES, &[*d1, *d2, *d3])?,
        year: digits(&[*y1, *y2, *y3, *y4])?,
        month: month(&[*m1, *m2, *m3])?,
        day,
        time: time_of_day(time)?,
    })
}

/// The named field read as a timestamp, if it carries one a recipient can read.
///
/// The three-step ladder this replaces — get the field, read it as text, parse
/// it — was written out at twenty-five call sites, and each step of it means
/// the same thing to every one of them: **the message stated no time here.**
/// Whether *that* is a defect is a question about the field's own grammar, and
/// it belongs to the rule that owns the field, not to a caller comparing two
/// timestamps.
///
/// Only the first field line is read. Every field defined as an `HTTP-date` is
/// a singleton, so a second line is a defect its own rule reports; reading past
/// the first here would let this function's answer depend on which duplicate a
/// sender wrote last.
// cite(RFC 9110 § 5.6.7): "A recipient that parses a timestamp value in an HTTP field MUST accept all three HTTP-date formats."
pub fn header_timestamp(headers: &hyper::HeaderMap, name: &str) -> Option<jiff::Timestamp> {
    parse_http_date_to_datetime(headers.get(name)?.to_str().ok()?).ok()
}

/// Return true when the string is a valid HTTP-date — any of the three formats.
///
/// This is the recipient's question. To ask whether a *sender* was allowed to emit
/// it, use [`is_valid_imf_fixdate`].
pub fn is_valid_http_date(s: &str) -> bool {
    parse_http_date_to_datetime(s).is_ok()
}

/// Return true when the string is specifically an IMF-fixdate — the only format a
/// sender is permitted to generate.
///
/// IMF-fixdate is fixed-length, fixed-zone and fixed-capitalization, and the
/// reader says which of the three productions a value derives from, which is
/// precisely the distinction being drawn.
///
/// **This measures the string it is given, and the whitespace question is the
/// caller's.** It used to open `let t = s.trim()` and then round-trip against `t`,
/// which had no sentence behind it and one against it. The production prints its
/// own whitespace as `SP` at fixed offsets, and § 5.6.7 states the rest as a MUST
/// NOT on the party every caller of this function is blaming. Where a *field
/// value* carries leading or trailing `OWS`, that whitespace is outside the value
/// by § 5.5 and outside the date by RFC 9112 § 5's `field-line` — a fact about the
/// field line, which is the caller's to know and not this function's to assume.
/// Each caller now excludes `OWS` itself, and says which sentence puts it there.
///
/// The comparison is also why the trim was not a harmless duplicate of the one
/// the reader performs itself: the comparison ran against the
/// *trimmed* string, so `"Sun, 06 Nov 1994 08:49:37 GMT<%xA0>"` had its %xA0
/// removed here, then reached a parser that refuses a non-ASCII string outright
/// and never saw one — and the function answered `true` for a value no
/// `IMF-fixdate` derives. Handing the whole string over lets that guard do its job.
///
/// **No caller in this workspace could reach that answer, and saying so is the
/// point.** Four of the five read their value through `HeaderValue::to_str`, which
/// admits no octet at or above %x80 at all; the fifth reads a `warn-date` one
/// `char` per octet and its own rule refuses a padded one two branches earlier. So
/// this was a wrong answer with no reachable question — until a caller arrives that
/// does not have either guard, which is what a `pub` function in a crate the proxy
/// re-exports has to be written for.
///
/// cite(RFC 9110 § 5.6.7): "IMF-fixdate  = day-name "," SP date1 SP time-of-day SP GMT"
/// cite(RFC 9110 § 5.6.7): "A sender MUST NOT generate additional whitespace in an HTTP-date beyond that specifically included as SP in the grammar"
pub fn is_valid_imf_fixdate(s: &str) -> bool {
    check_imf_fixdate(s).is_ok()
}

/// Why a timestamp is not one a sender may generate.
///
/// The three answers a `bool` cannot separate, and they are three different
/// defects: a value no format parses says nothing a recipient can act on, an
/// obsolete format says the right instant in a spelling § 5.6.7 retired and
/// every recipient must still read, and a padded one derives from no
/// `HTTP-date` at all though this parser accepts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpDateDefect {
    /// None of the three formats parses it — the value names no instant.
    Unparsable,
    /// It parses as one of the two obsolete formats: RFC 850's
    /// `Sunday, 06-Nov-94 08:49:37 GMT` or asctime's
    /// `Sun Nov  6 08:49:37 1994`. A recipient MUST accept both; a sender may
    /// generate neither.
    ObsoleteFormat,
    /// An IMF-fixdate with whitespace around it. The production prints `SP` at
    /// fixed offsets and nowhere else, so the padding derives from nothing —
    /// but this parser trims before it reads, which is why the production
    /// alone cannot tell this from an obsolete format.
    ///
    /// Where the value came off a field line, the `OWS` beside it is outside
    /// the value by § 5.5 and the caller excludes it; what reaches here is
    /// padding *inside* the value, as in a `Warning`'s quoted `warn-date`.
    SurroundingWhitespace,
    /// A timestamp whose `day-name` is not the day its own date falls on:
    /// `Fri, 01 Jan 1980 00:00:00 GMT`, where the first of January 1980 was a
    /// Tuesday — or the same fault in either obsolete spelling,
    /// `Friday, 01-Jan-80 00:00:00 GMT` or `Fri Jan  1 00:00:00 1980`.
    ///
    /// **The odd one out, because the value derives from the production.**
    /// The weekday and the date are separate elements of all three
    /// productions and nothing in them ties the two together, so a parser
    /// reading only the grammar admits this
    /// — which is why it arrived here as [`Unparsable`](Self::Unparsable) for
    /// as long as the answer came from whether the parser would read it.
    /// What the value breaks is § 5.6.7's other sentence about `day-name`, the
    /// one that hands its *semantics* to RFC 5322 § 3.3, where a date-time
    /// MUST be semantically valid and the day-of-week MUST be the day the date
    /// implies.
    ///
    /// An obsolete spelling with the wrong weekday breaks two sentences, and
    /// this is the answer for it: the weekday is what makes the value name a
    /// date that does not exist, and regenerating it as an IMF-fixdate from
    /// the instant it names repairs both.
    DayNameConflicting,
    /// A value laid out as one of the three productions whose parts name no
    /// instant: a day its month does not have (`Thu, 31 Sep 2026 11:00:00
    /// GMT`), a time of day past `23:59:60` (`24:00:00`, `11:60:00`), or a year
    /// before 1900.
    ///
    /// **[`DayNameConflicting`](Self::DayNameConflicting)'s sibling, and for
    /// the same reason.** `day`, `hour`, `minute` and `second` are `2DIGIT` and
    /// `year` is `4DIGIT`, so the value derives from the production. What it
    /// breaks is the meaning § 5.6.7 hands to RFC 5322 § 3.3, where a date-time
    /// MUST be semantically valid and a year is any year from 1900. It arrived
    /// as [`Unparsable`](Self::Unparsable) until it had a name, and every
    /// reader said of it that it derived from no `HTTP-date`.
    /// [`calendar_fault`] says which bound it crosses, in its own numbers.
    CalendarInvalid,
    /// Nothing was written: the value is empty, or holds nothing but `OWS`.
    ///
    /// **Separated from [`Unparsable`](Self::Unparsable) because the sender
    /// is.** A value that derives from none of the three formats is a sender
    /// that wrote a timestamp and got it wrong; an empty one is a sender that
    /// meant to write one and emitted nothing — a template that expanded to
    /// nothing, a proxy that dropped a value and kept the line. Every reader of
    /// this production used to make the split for itself or not at all, which
    /// is why one field made it and four did not.
    ///
    /// `OWS` and not `str::trim`, because an `obs-text` octet is not whitespace
    /// of any kind and trimming it would call a value that holds one empty.
    Empty,
}

/// The seven `day-name`s, in the one capitalization § 5.6.7 admits.
const DAY_NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/// Whether `s` holds nothing but the whitespace a field line may pad with.
///
/// cite(RFC 9110 § 5.6.3, label: OWS grammar): "OWS            = *( SP / HTAB )"
fn is_only_ows(s: &str) -> bool {
    s.bytes().all(|b| b == b' ' || b == b'\t')
}

/// Whether `s` is a timestamp, in any of the three formats, whose only fault
/// is the weekday it names.
///
/// Asked only where the parser has already refused the value. The answer is
/// narrow because the layout is read exactly — untrimmed, in one of the three
/// productions and nothing else — so a padded value and a zone that is not
/// `GMT` stay unparsable, as they are.
///
/// The value is measured as it was handed over. A caller that reads off a
/// field line has already excluded the `OWS` § 5.5 puts outside the value, and
/// one that has not is asking about a string whose first octets are not a
/// `day-name` to begin with.
fn conflicting_day_name(s: &str) -> bool {
    day_name_repaired(s).is_some()
}

/// The instant a wrong-weekday timestamp names.
///
/// The verdict and the instant are one reading, so they are one function:
/// asking *whether* the weekday is the only fault means reading the layout that
/// proves it, and the layout carries the time. [`conflicting_day_name`] is that
/// question with the answer thrown away.
///
/// **All three productions, and not the IMF-fixdate alone.** The repair used to
/// write each of the other six `day-name`s in front of the rest of the string
/// and re-read it as an IMF-fixdate, so `Sunday, 26-Sep-26 10:00:00 GMT` and
/// `Sun Sep 26 10:00:00 2026` — the twenty-sixth of September 2026 being a
/// Saturday — were called values deriving from no `HTTP-date`, in every field
/// that carries one, and the instant each names was lost to the rules that
/// compare a sender's own fields.
fn day_name_repaired(s: &str) -> Option<jiff::Timestamp> {
    match read_layout(s.as_bytes())? {
        (at, _, Weekday::Conflicts) => Some(at),
        (_, _, Weekday::Agrees) => None,
    }
}

/// The zone token `Expires` values are written with that no date production
/// admits, and the one every reading of them agrees on.
///
/// RFC 5322 § 4.3 spells zero offset `UT` and `GMT`; RFC 3339 spells it `Z`;
/// § 5.6.7 admits only `GMT`. `UTC` is in none of them and is what twenty of
/// this corpus's `Expires` values are written with.
const ZERO_OFFSET_ZONE_NO_GRAMMAR_ADMITS: &str = "UTC";

/// The instant a value names, whether or not a recipient may read it.
///
/// **A different question from [`header_timestamp`], and the difference is who
/// is being asked about.** That one answers what a conforming recipient gets
/// from the field, which is the question every rule about caching, freshness
/// and revalidation asks — a value it refuses is a value no cache can act on,
/// and that is the finding. This one answers what the *sender* wrote down, for
/// the narrower set of rules that compare two of one sender's own fields and
/// report when they disagree. A value the parser refuses says nothing to a
/// recipient and can still say plenty about the sender: `Expires` naming the
/// same instant as `Date` plus `max-age`, in a zone spelled `UTC`, is one
/// lifetime written twice, and a rule that reads it as two lifetimes reports a
/// disagreement the response does not contain.
///
/// Three readings past the three formats, each one a value that derives from
/// something and names its instant with nothing left to decide:
///
/// 1. **A weekday that is not the day its own date falls on.** The module
///    already separates this from a value no format parses; see
///    [`HttpDateDefect::DayNameConflicting`].
/// 2. **The Internet Message Format's own zones.** § 5.6.7 hands the semantics
///    of `day-name`, `day`, `month`, `year` and `time-of-day` to RFC 5322
///    § 3.3, and the `zone` beside them there is `"+" / "-" 4DIGIT` or one of
///    the obsolete names. `UT`, `+0000` and `-0500` each place the instant
///    exactly; § 5.6.7 forbids a sender all of them, which is a fact about the
///    spelling and not about the time.
/// 3. **`UTC`.** In no grammar at all — not § 5.6.7's, not RFC 5322's — and
///    the justification is not that some production admits it. It is that no
///    reading of the string places the instant anywhere else, which is the same
///    ground the weekday case stands on.
///
/// What stays `None` is what a sender wrote meaning something other than a
/// time: `0` and `-1`, the anti-caching idiom, which § 5.3 answers on its own
/// terms; and anything that names no instant. Nothing is guessed here — a value
/// missing its zone, or written with RFC 850's dashes and a four-digit year,
/// derives from no production and could be read more than one way, so it is not
/// read at all.
///
// The quote names its reference in brackets, which rustdoc reads as an
// intra-doc link, so it stays an ordinary comment beside the doc block.
// cite(RFC 9110 § 5.6.7): "The semantics of day-name, day, month, year, and time-of-day are the same as those defined for the Internet Message Format constructs with the corresponding name ([RFC5322], Section 3.3)."
pub fn intended_timestamp(s: &str) -> Option<jiff::Timestamp> {
    // The zone swap is tried as a whole second candidate rather than as a step,
    // because a value can carry both faults at once and neither one hides the
    // other: `Fri, 01 Jan 1980 00:00:00 UTC` is the wrong weekday *and* a zone
    // no grammar admits, and it names midnight on the first of January 1980
    // either way.
    read_one_spelling(s).or_else(|| read_one_spelling(&with_gmt_for_utc(s)?))
}

/// One candidate spelling, read every way that leaves nothing to decide.
fn read_one_spelling(s: &str) -> Option<jiff::Timestamp> {
    if let Ok(at) = parse_http_date_to_datetime(s) {
        return Some(at);
    }
    if let Some(at) = day_name_repaired(s) {
        return Some(at);
    }
    // The mail production, which is where § 5.6.7 says these constructs get
    // their meaning. It enforces the weekday itself, which is why the repair
    // above is a separate reading and not something this call subsumes.
    jiff::fmt::rfc2822::parse(s).ok().map(|at| at.timestamp())
}

/// `s` with a trailing `UTC` written as `GMT`, or `None` when it carries none.
///
/// The token is measured where the productions put it — last, after a `SP` —
/// so a value that merely contains the letters is untouched.
fn with_gmt_for_utc(s: &str) -> Option<String> {
    let (rest, zone) = s.trim_end().rsplit_once(' ')?;
    zone.eq_ignore_ascii_case(ZERO_OFFSET_ZONE_NO_GRAMMAR_ADMITS)
        .then(|| format!("{rest} GMT"))
}

/// [`is_valid_imf_fixdate`] with the three answers kept apart.
///
/// The reader says which production a value derives from, and that is what
/// finds them. **It trims before it reads, though, and that is the trap this
/// function exists to close**: a padded IMF-fixdate derives from the right
/// production once the padding is off — and calling it an obsolete format
/// would report RFC 850 at a value written in the very format the sender was
/// asked for. The two are separated by asking whether the value was padded,
/// which no `bool` could have carried.
///
/// This used to be a round trip — parse, re-serialise, compare — which is
/// sound only while every IMF-fixdate the parser admits serialises back to
/// itself. The leap second is one that does not: `23:59:60` names the instant
/// of the midnight after it, which prints as `00:00:00` the next day.
///
/// Everything else that is not an IMF-fixdate is refused by the parser outright
/// — a lowercase day name, a doubled interior `SP`, a zone that is not `GMT` —
/// so those arrive as [`HttpDateDefect::Unparsable`], which is what they are.
///
/// **Two values the parser refuses are not among them**, and both are asked
/// about before the verdict is written: a `day-name` in the right spelling that
/// is simply the wrong day for the date beside it derives from the production
/// and names its instant unambiguously, and a day, time or year outside RFC
/// 5322 § 3.3's bounds derives from it and names none. See
/// [`HttpDateDefect::DayNameConflicting`] and
/// [`HttpDateDefect::CalendarInvalid`].
///
/// cite(RFC 9110 § 5.6.7): "When a sender generates a field that contains one or more timestamps defined as HTTP-date, the sender MUST generate those timestamps in the IMF-fixdate format."
/// cite(RFC 9110 § 5.6.7): "obs-date = rfc850-date / asctime-date"
pub fn check_imf_fixdate(s: &str) -> Result<(), HttpDateDefect> {
    // Asked first, because everything below it reads a value that was written.
    if is_only_ows(s) {
        return Err(HttpDateDefect::Empty);
    }
    let Some((_, production)) = read_http_date(s) else {
        // The reader refuses a weekday its date does not fall on, and a
        // refusal is all it says. Two different defects arrive here as one, so
        // the split is made before the verdict is: one of them derives from the
        // production and names the instant it meant.
        //
        // cite(RFC 9110 § 5.6.7): "The semantics of day-name, day, month, year, and time-of-day are the same as those defined for the Internet Message Format constructs with the corresponding name ([RFC5322], Section 3.3)."
        //
        // The other derives from the production too, and names nothing: its
        // day, its time or its year is outside what RFC 5322 § 3.3 gives the
        // element. Asked second, because a value naming no instant has no
        // weekday to be wrong about.
        return Err(if conflicting_day_name(s) {
            HttpDateDefect::DayNameConflicting
        } else if calendar_fault(s).is_some() {
            HttpDateDefect::CalendarInvalid
        } else {
            HttpDateDefect::Unparsable
        });
    };
    // The padding is the whole of the distinction: a value that is an
    // IMF-fixdate once its padding is taken off was written in the format
    // § 5.6.7 asks for, with octets around it the production never generates.
    match (production, s.trim() == s) {
        (Production::ImfFixdate, true) => Ok(()),
        (Production::ImfFixdate, false) => Err(HttpDateDefect::SurroundingWhitespace),
        (Production::Rfc850 | Production::Asctime, _) => Err(HttpDateDefect::ObsoleteFormat),
    }
}

/// Where a value [`check_imf_fixdate`] calls [`HttpDateDefect::Unparsable`]
/// leaves `IMF-fixdate`, said in the value's own characters: `the day '1' is
/// one digit, where IMF-fixdate writes two`, `its zone is 'UTC', where
/// IMF-fixdate writes 'GMT'`. `None` for a value that does not leave it, and
/// for one holding a non-ASCII octet, which the caller already names.
///
/// **The format the sender owes, and not the three a recipient reads.** A
/// value that is none of § 5.6.7's productions is measured against the one
/// § 5.6.7 has a sender generate, so the place named is the first place the
/// repair goes. The walk follows the production's fixed layout and stops at
/// the first piece that does not fit.
///
/// cite(RFC 9110 § 5.6.7): "IMF-fixdate  = day-name "," SP date1 SP time-of-day SP GMT"
pub fn imf_fixdate_departure(s: &str) -> Option<String> {
    if !s.is_ascii() || s.is_empty() {
        return None;
    }
    if s.trim() != s {
        return Some("whitespace surrounds it, which the production does not write".into());
    }
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    // Each piece below is cut at one SP, so a second SP leaves an empty piece,
    // and quoting it says nothing: the departure is the run of spaces, named
    // after the piece it follows.
    let spaces_after = |rest: &str, piece: &str| {
        let more = rest.bytes().take_while(|&b| b == b' ').count();
        (more > 0).then(|| {
            format!(
                "'{piece}' is followed by {} spaces, where IMF-fixdate writes one",
                more + 1
            )
        })
    };
    if digits(s.trim_start_matches(['-', '+'])) {
        return Some(
            "it is a number, where IMF-fixdate writes a date such as 'Thu, 01 Jan 1970 00:00:00 GMT'"
                .into(),
        );
    }
    let b = s.as_bytes();
    if b.len() >= 10 && digits(&s[..4]) && b[4] == b'-' {
        return Some(
            "it is an ISO 8601 date, where IMF-fixdate writes 'Thu, 01 Jan 1970 00:00:00 GMT'"
                .into(),
        );
    }
    let word: String = s.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
    if !DAY_NAMES.contains(&word.as_str()) {
        return Some(match DAY_NAMES.iter().find(|d| d.eq_ignore_ascii_case(&word))
            .or_else(|| DAY_NAMES_LONG.iter().zip(DAY_NAMES.iter()).find(|(l, _)| l.eq_ignore_ascii_case(&word)).map(|(_, d)| d))
        {
            Some(d) if word.len() == 3 => format!("its day name '{word}' is written '{d}' in IMF-fixdate, which is case-sensitive"),
            Some(d) => format!("its day name '{word}' is written in full, where IMF-fixdate writes '{d}'"),
            None if word.is_empty() => format!(
                "it opens with '{}', where IMF-fixdate opens with a day name such as 'Thu'",
                s.split(' ').next().unwrap_or(s)
            ),
            None => format!("it opens with '{word}', where IMF-fixdate opens with a day name such as 'Thu'"),
        });
    }
    let rest = &s[3..];
    let Some(rest) = rest.strip_prefix(", ") else {
        return Some("the day name is not followed by ', ', as IMF-fixdate writes it".into());
    };
    if let Some(why) = spaces_after(rest, &format!("{word},")) {
        return Some(why);
    }
    let day: String = rest.chars().take_while(char::is_ascii_digit).collect();
    match day.len() {
        2 => {}
        1 => {
            return Some(format!(
                "the day '{day}' is one digit, where IMF-fixdate writes two ('0{day}')"
            ))
        }
        _ => {
            return Some(format!(
                "'{}' stands where IMF-fixdate writes a two-digit day",
                rest.split(' ').next().unwrap_or(rest)
            ))
        }
    }
    let rest = &rest[2..];
    let Some(rest) = rest.strip_prefix(' ') else {
        return Some(format!(
            "the day is followed by '{}', where IMF-fixdate separates day, month and year with spaces",
            &rest[..rest.len().min(1)]
        ));
    };
    if let Some(why) = spaces_after(rest, &day) {
        return Some(why);
    }
    let month: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    if !MONTHS.contains(&month.as_str()) {
        return Some(
            match MONTHS.iter().find(|m| m.eq_ignore_ascii_case(&month)) {
                Some(m) => format!(
                    "its month '{month}' is written '{m}' in IMF-fixdate, which is case-sensitive"
                ),
                None => format!(
                    "'{month}' stands where IMF-fixdate writes a three-letter month such as 'Jan'"
                ),
            },
        );
    }
    let rest = &rest[3..];
    let Some(rest) = rest.strip_prefix(' ') else {
        return Some(format!(
            "the month is followed by '{}', where IMF-fixdate separates day, month and year with spaces",
            &rest[..rest.len().min(1)]
        ));
    };
    if let Some(why) = spaces_after(rest, &month) {
        return Some(why);
    }
    let year: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if year.len() != 4 {
        return Some(format!(
            "the year '{year}' is {} digits, where IMF-fixdate writes four",
            year.len()
        ));
    }
    let Some(rest) = rest[4..].strip_prefix(' ') else {
        return Some("the year is not followed by a space and the time".into());
    };
    if let Some(why) = spaces_after(rest, &year) {
        return Some(why);
    }
    let time = rest.split(' ').next().unwrap_or(rest);
    let t = time.as_bytes();
    if !(t.len() == 8
        && t[2] == b':'
        && t[5] == b':'
        && [0, 1, 3, 4, 6, 7].iter().all(|&i| t[i].is_ascii_digit()))
    {
        return Some(format!("the time '{time}' is not written HH:MM:SS"));
    }
    let zone = &rest[8..];
    match zone.strip_prefix(' ') {
        Some(z) if z.starts_with(' ') => spaces_after(z, time),
        Some("GMT") => None,
        Some(z) if z.starts_with("GMT") => {
            Some(format!("'{}' follows 'GMT', where the date ends", &z[3..]))
        }
        Some(z) => Some(format!("its zone is '{z}', where IMF-fixdate writes 'GMT'")),
        None if zone.is_empty() => {
            Some("it ends at the time, where IMF-fixdate writes ' GMT' after it".into())
        }
        None => Some(format!(
            "'{zone}' follows the time, where IMF-fixdate writes ' GMT'"
        )),
    }
}

/// [`imf_fixdate_departure`] as a parenthesis a sentence saying a value
/// "derives from no HTTP-date" carries after those words, or nothing.
pub fn departure_note(s: &str) -> String {
    imf_fixdate_departure(s).map_or_else(String::new, |why| format!(" ({why})"))
}

/// What RFC 5322 § 3.3 refuses in a value laid out as one of § 5.6.7's three
/// productions, said in the value's own numbers: `September 2026 has no day
/// 31`, `hour 24 is past 23`, `year 1899 is before 1900`. `None` for a value in
/// no layout, and for one that names an instant.
///
/// The value is measured as it was handed over, as [`check_imf_fixdate`]
/// measures it, so a padded value is in no layout.
///
/// The leap second is the one sixtieth second there is: `23:59:60` names the
/// midnight after it, and a `60` in any other minute names nothing.
///
/// cite(RFC 5322 § 3.3): "the numeric day-of-month MUST be between 1 and the number of days allowed for the specified month (in the specified year), the time-of-day MUST be in the range 00:00:00 through 23:59:60"
/// cite(RFC 5322 § 3.3): "The year is any numeric year 1900 or later."
pub fn calendar_fault(s: &str) -> Option<String> {
    if !s.is_ascii() {
        return None;
    }
    fault(Calendar::Rfc5322, read_parts(s.as_bytes())?.0)
}

/// [`calendar_fault`] for RFC 2616's `rfc1123-date`, which a cookie's
/// `Expires` is written in: the IMF-fixdate layout under a calendar with no
/// floor on the year and no leap second.
///
/// cite(RFC 2616 § 3.3.1): "; 00:00:00 - 23:59:59"
pub fn rfc1123_date_fault(s: &str) -> Option<String> {
    if !s.is_ascii() {
        return None;
    }
    fault(Calendar::Rfc2616, imf_fixdate_parts(s.as_bytes())?)
}

/// Which of `calendar`'s bounds `parts` cross, or `None` when they name an
/// instant. The day is asked first, then the time, then the year, so a value
/// crossing two is told the one a reader meets first.
fn fault(calendar: Calendar, parts: Parts) -> Option<String> {
    if instant(calendar, parts).is_some() {
        return None;
    }
    let Parts {
        year,
        month,
        day,
        time: (hour, minute, second),
        ..
    } = parts;
    let named = usize::try_from(month - 1)
        .ok()
        .and_then(|at| MONTHS_LONG.get(at))?;
    let last = (28..=31)
        .rev()
        .find(|&d| civil_date(year, month, d).is_some())
        .unwrap_or(31);
    let leap = calendar == Calendar::Rfc5322;
    Some(if day == 0 || day > last {
        format!("{named} {year:04} has no day {day:02}")
    } else if hour > 23 {
        format!("hour {hour:02} is past 23")
    } else if minute > 59 {
        format!("minute {minute:02} is past 59")
    } else if second > 60 || (second == 60 && !leap) {
        match leap {
            true => format!("second {second:02} is past the leap second, 60"),
            false => format!("second {second:02} is past 59, and rfc1123-date has no leap second"),
        }
    } else if second == 60 && (hour, minute) != (23, 59) {
        format!(
            "second 60 is the leap second, which ends a day at 23:59:60 and not at \
             {hour:02}:{minute:02}"
        )
    } else {
        format!("year {year:04} is before 1900")
    })
}

/// What a value [`check_imf_fixdate`] calls [`HttpDateDefect::CalendarInvalid`]
/// is when it is RFC 2616's `rfc1123-date`: `None` unless it is written in
/// that layout with a year before 1900, and otherwise whether its `day-name`
/// is the day its date falls on, in the proleptic Gregorian calendar.
///
/// **The one `rfc1123-date` that is not an `IMF-fixdate`.** The two share a
/// layout, and the floor on the year is RFC 5322's, which § 5.6.7 imports and
/// RFC 2616 does not, so `Mon, 01 Jan 0001 00:00:00 GMT` derives from the
/// production RFC 6265 § 4.1.1 names for a cookie's date and from none of
/// § 5.6.7's. The converse is the leap second, which `IMF-fixdate` admits and
/// `rfc1123-date` does not; a caller holding a cookie's date asks both.
///
/// The value is measured as it was handed over, as [`check_imf_fixdate`]
/// measures it.
///
/// cite(RFC 5322 § 3.3): "The year is any numeric year 1900 or later."
pub fn check_rfc1123_date_before_1900(s: &str) -> Option<Result<(), HttpDateDefect>> {
    if !s.is_ascii() {
        return None;
    }
    match read_imf_fixdate(s.as_bytes(), Calendar::Rfc2616)? {
        (at, _) if crate::time::utc(at).year() >= 1900 => None,
        (_, Weekday::Agrees) => Some(Ok(())),
        (_, Weekday::Conflicts) => Some(Err(HttpDateDefect::DayNameConflicting)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(s: &str) -> jiff::Timestamp {
        s.parse::<jiff::Timestamp>().unwrap()
    }

    /// § 5.6.7's window, measured from the instant the message was received:
    /// a two-digit year is the latest year with those digits not more than
    /// fifty years after it, asked of the whole timestamp. Each value names
    /// the weekday of the year it should read as, so a wrong century also
    /// shows as a day name the date does not fall on.
    #[rstest::rstest]
    #[case::forty_four_years_ahead("Friday, 26-Sep-70 10:00:00 GMT", 2070)]
    #[case::forty_eight_years_ahead("Wednesday, 26-Sep-74 10:00:00 GMT", 2074)]
    #[case::exactly_fifty_years_ahead("Saturday, 26-Sep-76 10:00:00 GMT", 2076)]
    #[case::one_second_past_fifty("Sunday, 26-Sep-76 10:00:01 GMT", 1976)]
    #[case::the_specification_example("Sunday, 06-Nov-94 08:49:37 GMT", 1994)]
    #[case::ninety_nine("Friday, 01-Jan-99 00:00:00 GMT", 1999)]
    #[case::sixty_nine("Tuesday, 31-Dec-69 00:00:00 GMT", 2069)]
    fn a_two_digit_year_is_read_through_the_window(#[case] value: &str, #[case] year: i32) {
        as_received_at(stamp("2026-09-26T10:00:00Z"), || {
            let at = parse_http_date_to_datetime(value).expect("a date naming its own weekday");
            assert_eq!(i32::from(crate::time::utc(at).year()), year, "{value}");
            assert_eq!(
                check_imf_fixdate(value),
                Err(HttpDateDefect::ObsoleteFormat),
                "{value}"
            );
        });
    }

    /// The epoch idiom is the window's sharpest case: received in 2019 it is
    /// 1970 and names its weekday, received in 2026 it is 2070, which falls on
    /// a Wednesday. The verdict follows the instant, and the instant is the
    /// message's, not the moment it is read.
    #[test]
    fn the_epoch_idiom_reads_by_when_it_was_received() {
        let epoch = "Thursday, 01-Jan-70 00:00:00 GMT";
        as_received_at(stamp("2019-01-01T00:00:00Z"), || {
            assert_eq!(
                check_imf_fixdate(epoch),
                Err(HttpDateDefect::ObsoleteFormat)
            );
            assert_eq!(
                crate::time::utc(parse_http_date_to_datetime(epoch).unwrap()).year(),
                1970
            );
        });
        as_received_at(stamp("2026-09-26T10:00:00Z"), || {
            assert_eq!(
                check_imf_fixdate(epoch),
                Err(HttpDateDefect::DayNameConflicting)
            );
            assert!(!is_valid_http_date(epoch));
        });
    }

    /// A cookie's two-digit year is § 5.1.1's, not the window's, whenever it
    /// is read: the epoch idiom is 1970 and names its weekday, inside an
    /// engine scope stamped in 2026 too.
    #[test]
    fn a_cookie_year_is_read_by_the_cookie_rule() {
        let epoch = "Thursday, 01-Jan-70 00:00:00 GMT";
        as_received_at(stamp("2026-09-26T10:00:00Z"), || {
            as_cookie_date(|| {
                assert_eq!(
                    check_imf_fixdate(epoch),
                    Err(HttpDateDefect::ObsoleteFormat)
                );
                assert_eq!(
                    crate::time::utc(parse_http_date_to_datetime(epoch).unwrap()).year(),
                    1970
                );
            });
            assert_eq!(
                check_imf_fixdate(epoch),
                Err(HttpDateDefect::DayNameConflicting)
            );
        });
    }

    /// The scope ends with the call, a panic inside it included, so a rule
    /// that panics on one record does not leave its stamp to the next.
    #[test]
    fn the_received_instant_is_restored_after_a_panic() {
        let outer = stamp("2019-01-01T00:00:00Z");
        as_received_at(outer, || {
            let caught = std::panic::catch_unwind(|| {
                as_received_at(stamp("2026-09-26T10:00:00Z"), || panic!("a rule panicked"))
            });
            assert!(caught.is_err());
            assert_eq!(year_rule(), YearRule::Window(outer));
        });
        assert_eq!(YEAR_RULE.with(std::cell::Cell::get), None);
    }

    /// The first place a value leaves `IMF-fixdate`, for the shapes the
    /// counted wire writes (`UTC`, an ISO date, a trailing `; length=1`, a
    /// one-digit day, `Expires: 0`) and the rest of the layout.
    #[rstest::rstest]
    #[case(
        "Thu, 01 Jan 1970 00:00:00 UTC",
        "its zone is 'UTC', where IMF-fixdate writes 'GMT'"
    )]
    #[case("2026-10-09T21:39:47", "it is an ISO 8601 date")]
    #[case(
        "Wed, 28 Oct 2026 21:48:31 GMT; length=1",
        "'; length=1' follows 'GMT', where the date ends"
    )]
    #[case(
        "Wed, 4 Jun 2008 06:06:06 GMT",
        "the day '4' is one digit, where IMF-fixdate writes two ('04')"
    )]
    #[case("0", "it is a number")]
    #[case("-1", "it is a number")]
    #[case("Wed Aug 30 13:25:09 GMT 2023", "the day name is not followed by ', '")]
    #[case("Thu, 01-Jan-70 00:00:01 GMT", "the day is followed by '-'")]
    #[case(
        "Thu, 01 Jan 70 00:00:01 GMT",
        "the year '70' is 2 digits, where IMF-fixdate writes four"
    )]
    #[case("thu, 01 Jan 1970 00:00:00 GMT", "its day name 'thu' is written 'Thu'")]
    #[case(
        "Thursday, 01 Jan 1970 00:00:00 GMT",
        "its day name 'Thursday' is written in full, where IMF-fixdate writes 'Thu'"
    )]
    #[case("Thu, 01 JAN 1970 00:00:00 GMT", "its month 'JAN' is written 'Jan'")]
    #[case(
        "Thu, 01 Jan 1970 0:00:00 GMT",
        "the time '0:00:00' is not written HH:MM:SS"
    )]
    #[case("Thu, 01 Jan 1970 00:00:00", "it ends at the time")]
    #[case("Thu, 01 Jan 1970 00:00:00 +0000", "its zone is '+0000'")]
    #[case(
        "Sun,    06 Nov 1994 08:49:37 GMT",
        "'Sun,' is followed by 4 spaces, where IMF-fixdate writes one"
    )]
    #[case("Sun, 06  Nov 1994 08:49:37 GMT", "'06' is followed by 2 spaces")]
    #[case("Sun, 06 Nov   1994 08:49:37 GMT", "'Nov' is followed by 3 spaces")]
    #[case("Sun, 06 Nov 1994  08:49:37 GMT", "'1994' is followed by 2 spaces")]
    #[case("Sun, 06 Nov 1994 08:49:37  GMT", "'08:49:37' is followed by 2 spaces")]
    #[case("tomorrow", "it opens with 'tomorrow'")]
    #[case(
        "10/09/2026 21:39:11",
        "it opens with '10/09/2026', where IMF-fixdate opens with a day name"
    )]
    fn the_departure_names_the_first_piece_that_does_not_fit(
        #[case] value: &str,
        #[case] expected: &str,
    ) {
        let found = imf_fixdate_departure(value).unwrap_or_default();
        assert!(found.contains(expected), "{value}: {found}");
    }

    #[test]
    fn an_imf_fixdate_departs_nowhere() {
        assert_eq!(imf_fixdate_departure("Thu, 01 Jan 1970 00:00:00 GMT"), None);
        assert_eq!(departure_note("Thu, 01 Jan 1970 00:00:00 GMT"), "");
    }

    /// The last day of the calendar is a date, though a timestamp ends a day
    /// before it: each spelling reads as the last instant a timestamp holds,
    /// and the weekday is still the civil date's.
    #[rstest::rstest]
    #[case("Fri, 31 Dec 9999 23:59:59 GMT")]
    #[case("Fri Dec 31 23:59:59 9999")]
    #[case("Fri, 31 Dec 9999 23:59:60 GMT")]
    fn the_last_day_of_the_calendar_is_a_date(#[case] value: &str) {
        let at = |v: &str| parse_http_date_to_datetime(v).ok();
        assert_eq!(at(value), Some(jiff::Timestamp::MAX), "{value}");
        assert!(at("Thu, 31 Dec 9999 23:59:59 GMT").is_none());
    }

    #[test]
    fn parses_valid_http_date() -> anyhow::Result<()> {
        let s = "Wed, 21 Oct 2015 07:28:00 GMT";
        let dt = crate::time::utc(parse_http_date_to_datetime(s)?);
        assert_eq!(dt.year(), 2015);
        assert_eq!(dt.month(), 10);
        assert_eq!(dt.day(), 21);
        Ok(())
    }

    #[test]
    fn imf_fixdate_is_the_only_format_a_sender_may_generate() {
        // The three formats RFC 9110 5.6.7 names, by its own examples.
        let imf = "Sun, 06 Nov 1994 08:49:37 GMT";
        let rfc850 = "Sunday, 06-Nov-94 08:49:37 GMT";
        let asctime = "Sun Nov  6 08:49:37 1994";

        // A recipient must accept all three.
        assert!(is_valid_http_date(imf));
        assert!(is_valid_http_date(rfc850));
        assert!(is_valid_http_date(asctime));

        // A sender may only generate the first.
        assert!(is_valid_imf_fixdate(imf));
        assert!(!is_valid_imf_fixdate(rfc850));
        assert!(!is_valid_imf_fixdate(asctime));

        assert!(!is_valid_imf_fixdate("not-a-date"));
    }

    #[test]
    fn invalid_date_returns_error() {
        let s = "not-a-date";
        assert!(parse_http_date_to_datetime(s).is_err());
        assert!(!is_valid_http_date(s));
    }

    /// The sender-side verdict measures the whole string. `IMF-fixdate` prints
    /// its own whitespace as `SP` at fixed offsets and § 5.6.7 forbids a sender
    /// any more of it, so a padded value is not one — whatever the padding is,
    /// and whether or not the field line it came from was allowed to carry
    /// `OWS`. Excluding that `OWS` is the caller's, because only the caller knows
    /// it was a field value.
    /// The fourth answer, and the two shapes it has to keep apart. Both
    /// strings were read off real responses: the first of January 1980 was a
    /// Tuesday and the twenty-sixth of July 1997 was a Saturday, and both
    /// values name their instant without any help from the weekday. The
    /// repair-and-reread reading is narrow on purpose, so everything that
    /// fails the production for a second reason stays unparsable.
    #[test]
    fn a_weekday_that_is_the_wrong_day_is_not_a_date_that_names_no_instant() {
        for wrong in [
            "Fri, 01 Jan 1980 00:00:00 GMT",
            "Mon, 26 Jul 1997 05:00:00 GMT",
        ] {
            assert_eq!(
                check_imf_fixdate(wrong),
                Err(HttpDateDefect::DayNameConflicting),
                "{wrong}",
            );
        }

        // The day the date does imply is not a defect at all.
        assert!(check_imf_fixdate("Tue, 01 Jan 1980 00:00:00 GMT").is_ok());
        assert!(check_imf_fixdate("Sat, 26 Jul 1997 05:00:00 GMT").is_ok());

        // A second fault leaves nothing for the repair to find, and these stay
        // what they were: no format parses them.
        for unparsable in [
            // The zone is not GMT, so no weekday makes this an IMF-fixdate.
            "Fri, 01 Jan 1980 00:00:00 UTC",
            // The dashes are RFC 850's and the year is four digits, so this is
            // neither format.
            "Fri, 01-Jan-1980 00:00:00 GMT",
            "-1",
        ] {
            assert_eq!(
                check_imf_fixdate(unparsable),
                Err(HttpDateDefect::Unparsable),
                "{unparsable}",
            );
        }

        // The obsolete spellings keep their own verdict: their day-name-l is
        // not a day-name, and the parser reads them without help.
        assert_eq!(
            check_imf_fixdate("Sunday, 06-Nov-94 08:49:37 GMT"),
            Err(HttpDateDefect::ObsoleteFormat),
        );
        // Padding is measured before the weekday is, because the parser this
        // asks trims and then succeeds.
        assert_eq!(
            check_imf_fixdate(" Sun, 06 Nov 1994 08:49:37 GMT"),
            Err(HttpDateDefect::SurroundingWhitespace),
        );
    }

    /// The weekday and the date are separate elements of the obsolete
    /// productions too, so the same fault in either of them derives from its
    /// production and names its instant. The twenty-sixth of September 2026
    /// was a Saturday; each value was called one deriving from no format, in
    /// every field that carries a date, while its IMF-fixdate spelling was
    /// found as the weekday it is.
    #[rstest::rstest]
    #[case("Sunday, 26-Sep-26 10:00:00 GMT")]
    #[case("Sun Sep 26 10:00:00 2026")]
    #[case("Sun, 26 Sep 2026 10:00:00 GMT")]
    fn a_wrong_weekday_is_the_same_fault_in_every_format(#[case] wrong: &str) {
        assert_eq!(
            check_imf_fixdate(wrong),
            Err(HttpDateDefect::DayNameConflicting),
            "{wrong}"
        );
        assert_eq!(
            intended_timestamp(wrong).map(crate::time::rfc3339),
            Some("2026-09-26T10:00:00+00:00".to_string()),
            "{wrong} names its instant"
        );
        // A recipient's reader refuses it in every format alike.
        assert!(!is_valid_http_date(wrong), "{wrong}");

        // No such day of the month, whatever the weekday says: the layout is
        // the production's, and the calendar is what refuses it.
        assert_eq!(
            check_imf_fixdate("Sun, 32 Aug 2026 00:31:33 GMT"),
            Err(HttpDateDefect::CalendarInvalid),
        );
    }

    /// The other direction: the right weekday in an obsolete spelling is the
    /// obsolete format and nothing else, and a padded or second-fault value is
    /// still not read by the repair.
    #[rstest::rstest]
    #[case(
        "Saturday, 26-Sep-26 10:00:00 GMT",
        Err(HttpDateDefect::ObsoleteFormat)
    )]
    #[case("Sat Sep 26 10:00:00 2026", Err(HttpDateDefect::ObsoleteFormat))]
    #[case(" Sun Sep 26 10:00:00 2026", Err(HttpDateDefect::Unparsable))]
    #[case("Sunday, 31-Sep-26 10:00:00 GMT", Err(HttpDateDefect::CalendarInvalid))]
    #[case("Sun, 26-Sep-26 10:00:00 GMT", Err(HttpDateDefect::Unparsable))]
    fn an_obsolete_spelling_is_judged_by_its_own_faults(
        #[case] value: &str,
        #[case] verdict: Result<(), HttpDateDefect>,
    ) {
        assert_eq!(check_imf_fixdate(value), verdict, "{value}");
    }

    /// Nothing written is its own answer, and `OWS` is what "nothing" means:
    /// an `obs-text` octet is not whitespace, so a value holding one was
    /// written.
    #[test]
    fn a_value_with_nothing_on_it_is_not_a_timestamp_someone_got_wrong() {
        for empty in ["", " ", "\t", "  \t "] {
            assert_eq!(
                check_imf_fixdate(empty),
                Err(HttpDateDefect::Empty),
                "{empty:?}"
            );
        }
        assert_eq!(
            check_imf_fixdate("\u{80}"),
            Err(HttpDateDefect::Unparsable),
            "an obs-text octet is a value, not an absence",
        );
    }

    #[test]
    fn a_padded_date_is_not_an_imf_fixdate() {
        let imf = "Sun, 06 Nov 1994 08:49:37 GMT";
        assert!(is_valid_imf_fixdate(imf));

        for padded in [
            format!(" {imf}"),
            format!("{imf} "),
            format!("\t{imf}"),
            format!("{imf}\t"),
        ] {
            assert!(
                !is_valid_imf_fixdate(&padded),
                "{padded:?} was accepted as an IMF-fixdate"
            );
        }
    }

    /// The %xA0 case is the one the removed trim answered backwards. Read one
    /// `char` per octet, the padding is U+00A0 — `obs-text`, and `str::trim`
    /// removes it. Doing so *here* handed the reader a string that had become
    /// pure ASCII, so its own `is_ascii` refusal never fired and the function
    /// returned `true` for a value no date production writes.
    #[test]
    fn an_obs_text_padded_date_is_not_an_imf_fixdate() {
        let padded: String = b"Sun, 06 Nov 1994 08:49:37 GMT\xA0"
            .iter()
            .map(|&b| b as char)
            .collect();
        assert!(!is_valid_imf_fixdate(&padded));
        assert!(!is_valid_http_date(&padded));

        // What the old body did to it, spelled out: the trim made it a date.
        assert!(is_valid_imf_fixdate(padded.trim()));
    }

    /// The sender's reading and the recipient's, on the values that separate
    /// them. Every string here is one a conforming recipient refuses, and each
    /// names its instant with nothing left to decide.
    #[test]
    fn a_spelling_no_recipient_reads_can_still_name_its_instant() {
        let at = |s: &str| intended_timestamp(s).map(crate::time::rfc3339);
        let noon = Some("2026-08-30T00:27:20+00:00".to_string());

        // The spelling twenty of this corpus's `Expires` values are written
        // with, and the one the production asks for.
        assert_eq!(at("Sun, 30 Aug 2026 00:27:20 UTC"), noon);
        assert_eq!(at("Sun, 30 Aug 2026 00:27:20 GMT"), noon);
        // RFC 5322's own zones, which is where 5.6.7 sends the reader.
        assert_eq!(at("Sun, 30 Aug 2026 00:27:20 UT"), noon);
        assert_eq!(at("Sun, 30 Aug 2026 00:27:20 +0000"), noon);
        assert_eq!(at("Sun, 30 Aug 2026 02:27:20 +0200"), noon);
        // A weekday that is not the day its own date falls on.
        assert_eq!(
            at("Fri, 01 Jan 1980 00:00:00 GMT"),
            Some("1980-01-01T00:00:00+00:00".to_string()),
        );
        // Both faults at once: neither hides the other.
        assert_eq!(
            at("Fri, 01 Jan 1980 00:00:00 UTC"),
            Some("1980-01-01T00:00:00+00:00".to_string()),
        );
        // The two obsolete formats a recipient must read anyway.
        assert_eq!(
            at("Sunday, 06-Nov-94 08:49:37 GMT"),
            Some("1994-11-06T08:49:37+00:00".to_string()),
        );
        assert_eq!(
            at("Sun Nov  6 08:49:37 1994"),
            Some("1994-11-06T08:49:37+00:00".to_string()),
        );

        // None of this is a recipient's reading, and that is the point: the
        // rules asking what a cache does still get `None` from the same values.
        for refused in [
            "Sun, 30 Aug 2026 00:27:20 UTC",
            "Sun, 30 Aug 2026 00:27:20 +0000",
            "Fri, 01 Jan 1980 00:00:00 GMT",
        ] {
            assert!(
                parse_http_date_to_datetime(refused).is_err(),
                "{refused} parsed as an HTTP-date",
            );
        }
    }

    /// What names no instant stays naming none. The anti-caching idiom is the
    /// population this function exists to keep separate: `-1` is not a
    /// timestamp somebody misspelled, it is a sender asking for
    /// stale-on-arrival, and 5.3 answers it without help.
    #[test]
    fn a_value_that_names_no_instant_is_not_recovered() {
        for names_none in [
            "-1",
            "0",
            "",
            "   ",
            "already-expired",
            // No day of the month is the thirty-second.
            "Sun, 32 Aug 2026 00:31:33 GMT",
            // RFC 850's dashes with a four-digit year derive from neither
            // format, and nothing here guesses at a value's intent.
            "Fri, 01-Jan-1980 00:00:00 GMT",
            // A zone missing altogether places the instant nowhere.
            "Sun, 30 Aug 2026 00:27:20",
            // The letters are in the value; the zone token is not.
            "UTC, 30 Aug 2026 00:27:20",
        ] {
            assert_eq!(intended_timestamp(names_none), None, "{names_none:?}");
        }
    }

    /// The reader's two behaviours this module rests on, in the order it
    /// performs them: it refuses a non-ASCII string *before* trimming and then
    /// applies `str::trim` itself — so a caller needs no trim of its own, and
    /// adding one in front of it would defeat the refusal.
    #[test]
    fn the_reader_refuses_non_ascii_and_trims_ascii_whitespace_itself() {
        let imf = "Sun, 06 Nov 1994 08:49:37 GMT";
        assert!(is_valid_http_date(&format!("  {imf}  ")));

        let non_ascii: String = b"Sun, 06 Nov 1994 08:49:37 GMT\xA0"
            .iter()
            .map(|&b| b as char)
            .collect();
        assert!(!is_valid_http_date(&non_ascii));
    }

    /// The two edges where the reader's type used to be narrower than the
    /// grammar, in each of the three productions and both directions. A year
    /// from 1900 and the sixtieth second of a day's last minute are dates;
    /// the year before, and a sixtieth second anywhere else, are not.
    #[rstest::rstest]
    #[case::imf_leap_second("Sat, 31 Dec 2016 23:59:60 GMT", Some("2017-01-01T00:00:00+00:00"))]
    #[case::imf_before_the_epoch(
        "Wed, 31 Dec 1969 23:59:59 GMT",
        Some("1969-12-31T23:59:59+00:00")
    )]
    #[case::imf_1900("Mon, 01 Jan 1900 00:00:00 GMT", Some("1900-01-01T00:00:00+00:00"))]
    #[case::asctime_leap_second("Sat Dec 31 23:59:60 2016", Some("2017-01-01T00:00:00+00:00"))]
    #[case::asctime_before_the_epoch("Wed Dec 31 23:59:59 1969", Some("1969-12-31T23:59:59+00:00"))]
    #[case::rfc850_leap_second(
        "Saturday, 31-Dec-16 23:59:60 GMT",
        Some("2017-01-01T00:00:00+00:00")
    )]
    #[case::imf_1899("Sun, 31 Dec 1899 23:59:59 GMT", None)]
    #[case::imf_second_60_mid_day("Sat, 31 Dec 2016 12:00:60 GMT", None)]
    #[case::imf_second_61("Sat, 31 Dec 2016 23:59:61 GMT", None)]
    #[case::imf_hour_24("Sat, 31 Dec 2016 24:00:00 GMT", None)]
    #[case::imf_no_such_day("Mon, 29 Feb 2027 00:00:00 GMT", None)]
    #[case::imf_wrong_weekday_before_the_epoch("Thu, 31 Dec 1969 23:59:59 GMT", None)]
    fn a_date_is_read_to_the_grammar_s_edges(#[case] value: &str, #[case] at: Option<&str>) {
        assert_eq!(
            parse_http_date_to_datetime(value)
                .ok()
                .map(crate::time::rfc3339),
            at.map(str::to_string),
            "{value}",
        );
    }

    /// RFC 2616's `rfc1123-date` where it is not an `IMF-fixdate`: a year
    /// before 1900 is answered, and everything § 5.6.7's reader already reads,
    /// or that `rfc1123-date` does not admit either, is not.
    #[rstest::rstest]
    #[case::year_1899("Sun, 31 Dec 1899 23:59:59 GMT", Some(Ok(())))]
    #[case::year_0001("Mon, 01 Jan 0001 00:00:00 GMT", Some(Ok(())))]
    #[case::year_0000("Sat, 01 Jan 0000 00:00:00 GMT", Some(Ok(())))]
    #[case::year_0001_wrong_weekday(
        "Sun, 01 Jan 0001 00:00:00 GMT",
        Some(Err(HttpDateDefect::DayNameConflicting))
    )]
    #[case::year_1900("Mon, 01 Jan 1900 00:00:00 GMT", None)]
    #[case::leap_second_before_1900("Sun, 31 Dec 1899 23:59:60 GMT", None)]
    #[case::no_such_day_before_1900("Mon, 29 Feb 1899 00:00:00 GMT", None)]
    #[case::rfc850_before_1900("Sunday, 31-Dec-99 23:59:59 GMT", None)]
    #[case::padded_before_1900(" Sun, 31 Dec 1899 23:59:59 GMT", None)]
    fn a_year_before_1900_is_an_rfc1123_date(
        #[case] value: &str,
        #[case] verdict: Option<Result<(), HttpDateDefect>>,
    ) {
        assert_eq!(check_rfc1123_date_before_1900(value), verdict, "{value}");
        if verdict.is_some() {
            assert_eq!(
                check_imf_fixdate(value),
                Err(HttpDateDefect::CalendarInvalid),
                "{value}"
            );
        }
    }

    /// The same bounds under `rfc1123-date`'s calendar: no floor on the year,
    /// and no leap second.
    #[rstest::rstest]
    #[case::day_31_sep("Thu, 31 Sep 2026 11:00:00 GMT", Some("September 2026 has no day 31"))]
    #[case::year_0001("Mon, 01 Jan 0001 00:00:00 GMT", None)]
    #[case::leap_second(
        "Sat, 31 Dec 2016 23:59:60 GMT",
        Some("second 60 is past 59, and rfc1123-date has no leap second")
    )]
    #[case::leap_second_before_1900(
        "Sun, 31 Dec 1899 23:59:60 GMT",
        Some("second 60 is past 59, and rfc1123-date has no leap second")
    )]
    #[case::asctime("Sat Sep 32 11:00:00 2026", None)]
    fn a_cookie_date_is_bounded_by_its_own_calendar(
        #[case] value: &str,
        #[case] fault: Option<&str>,
    ) {
        assert_eq!(rfc1123_date_fault(value).as_deref(), fault, "{value}");
    }

    /// The values that derive from one of the three productions and name no
    /// instant, and what each is told: the day, the time or the year, in its
    /// own numbers. The rows that name an instant, or are in no layout, are
    /// the fence.
    #[rstest::rstest]
    #[case::day_31_sep("Thu, 31 Sep 2026 11:00:00 GMT", Some("September 2026 has no day 31"))]
    #[case::day_00("Sat, 00 Sep 2026 11:00:00 GMT", Some("September 2026 has no day 00"))]
    #[case::day_32("Sat, 32 Sep 2026 11:00:00 GMT", Some("September 2026 has no day 32"))]
    #[case::feb_29_2027("Mon, 29 Feb 2027 11:00:00 GMT", Some("February 2027 has no day 29"))]
    #[case::feb_29_2028("Tue, 29 Feb 2028 11:00:00 GMT", None)]
    #[case::hour_24("Sat, 26 Sep 2026 24:00:00 GMT", Some("hour 24 is past 23"))]
    #[case::minute_60("Sat, 26 Sep 2026 11:60:00 GMT", Some("minute 60 is past 59"))]
    #[case::second_61(
        "Sat, 26 Sep 2026 23:59:61 GMT",
        Some("second 61 is past the leap second, 60")
    )]
    #[case::second_60_midday(
        "Sat, 26 Sep 2026 12:00:60 GMT",
        Some("second 60 is the leap second, which ends a day at 23:59:60 and not at 12:00")
    )]
    #[case::leap_second("Sat, 31 Dec 2016 23:59:60 GMT", None)]
    #[case::year_1899("Sun, 31 Dec 1899 23:59:59 GMT", Some("year 1899 is before 1900"))]
    #[case::year_0001("Mon, 01 Jan 0001 00:00:00 GMT", Some("year 0001 is before 1900"))]
    #[case::day_before_year("Wed, 31 Feb 1899 00:00:00 GMT", Some("February 1899 has no day 31"))]
    #[case::rfc850(
        "Saturday, 32-Sep-26 11:00:00 GMT",
        Some("September 2026 has no day 32")
    )]
    #[case::asctime("Sat Sep 32 11:00:00 2026", Some("September 2026 has no day 32"))]
    #[case::asctime_1899("Sun Dec 31 23:59:59 1899", Some("year 1899 is before 1900"))]
    #[case::padded(" Thu, 31 Sep 2026 11:00:00 GMT", None)]
    #[case::wrong_weekday_only("Sun, 26 Sep 2026 11:00:00 GMT", None)]
    #[case::no_layout("not-a-date", None)]
    #[case::leap_second_before_1900(
        "Sun, 31 Dec 1899 23:59:60 GMT",
        Some("year 1899 is before 1900")
    )]
    fn a_value_naming_no_instant_says_which_bound(
        #[case] value: &str,
        #[case] fault: Option<&str>,
    ) {
        assert_eq!(calendar_fault(value).as_deref(), fault, "{value}");
        let defect = check_imf_fixdate(value);
        match fault {
            Some(_) => assert_eq!(defect, Err(HttpDateDefect::CalendarInvalid), "{value}"),
            None => assert_ne!(defect, Err(HttpDateDefect::CalendarInvalid), "{value}"),
        }
    }

    /// The sender's verdict on the same edges. A leap second written as an
    /// IMF-fixdate is one — it names the midnight after it, which prints
    /// differently, and a round trip would have called it obsolete — and a
    /// wrong weekday before the epoch is found as the weekday it is.
    #[test]
    fn the_sender_s_verdict_reads_the_production_not_a_round_trip() {
        assert!(check_imf_fixdate("Sat, 31 Dec 2016 23:59:60 GMT").is_ok());
        assert!(check_imf_fixdate("Wed, 31 Dec 1969 23:59:59 GMT").is_ok());
        assert_eq!(
            check_imf_fixdate("Sat Dec 31 23:59:60 2016"),
            Err(HttpDateDefect::ObsoleteFormat),
        );
        assert_eq!(
            check_imf_fixdate(" Sat, 31 Dec 2016 23:59:60 GMT"),
            Err(HttpDateDefect::SurroundingWhitespace),
        );
        assert_eq!(
            check_imf_fixdate("Thu, 31 Dec 1969 23:59:59 GMT"),
            Err(HttpDateDefect::DayNameConflicting),
        );
        assert_eq!(
            check_imf_fixdate("Sat, 31 Dec 1899 23:59:59 GMT"),
            Err(HttpDateDefect::CalendarInvalid),
        );
    }
}
