// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Instants as the records and the findings write them.
//!
//! Every instant here is a [`jiff::Timestamp`], and every one is read in UTC:
//! an HTTP-date names GMT, a record is stamped by the proxy's clock, and no
//! reading asks a local time. This module holds the few things a timestamp
//! does not do by itself: its calendar fields in UTC, and its spellings.
//!
//! **The spellings are the ones records already carry.** A capture written
//! before this module stamped each record with nine fractional digits, six
//! where the nanoseconds end in three zeros, three where they end in six, and
//! none for a whole second, then `Z`; a reader of an old capture and a reader
//! of a new one must see the same text. [`rfc3339`] writes `+00:00` instead of
//! `Z`, and [`display`] a space and `UTC`: the two spellings findings' messages
//! have always used.

use jiff::civil::{Date, DateTime};
use jiff::tz::TimeZone;
use jiff::Timestamp;

/// `at`'s calendar date and time of day in UTC.
pub fn utc(at: Timestamp) -> DateTime {
    at.to_zoned(TimeZone::UTC).datetime()
}

/// The instant `date_time` names in UTC, or the last (first) instant a
/// timestamp holds for a date time past (before) them.
///
/// **A timestamp ends before the calendar does.** jiff holds instants up to
/// 9999-12-30T22:00:00Z, so that each can be written at any offset, and the
/// civil calendar runs a day further. `Fri, 31 Dec 9999 23:59:59 GMT` is an
/// HTTP-date the grammar admits and a common way to write "never", and read
/// as no instant it drew `http_date_malformed`. Saturated, the last hours of
/// the calendar are one instant, which orders after every other, and the
/// date keeps its weekday, which is read off the civil date.
pub fn from_utc(date_time: DateTime) -> Timestamp {
    TimeZone::UTC
        .to_timestamp(date_time)
        .unwrap_or(if date_time > utc(Timestamp::MAX) {
            Timestamp::MAX
        } else {
            Timestamp::MIN
        })
}

/// The proleptic Gregorian date `year`-`month`-`day`, or `None` where no such
/// day exists or the year is outside the four digits a date here can write.
pub fn civil_date(year: u32, month: u32, day: u32) -> Option<Date> {
    Date::new(
        i16::try_from(year).ok()?,
        i8::try_from(month).ok()?,
        i8::try_from(day).ok()?,
    )
    .ok()
}

/// [`civil_date`] at `hour`:`minute`:`second`, or `None` where the time of day
/// is not one a clock shows; the sixtieth second is the caller's to read.
pub fn civil_date_time(date: Date, (hour, minute, second): (u32, u32, u32)) -> Option<DateTime> {
    DateTime::new(
        date.year(),
        date.month(),
        date.day(),
        i8::try_from(hour).ok()?,
        i8::try_from(minute).ok()?,
        i8::try_from(second).ok()?,
        0,
    )
    .ok()
}

/// `at`'s fractional seconds, in the fewest of 0, 3, 6 or 9 digits that hold
/// them, with the separating `.` where there are any.
fn fraction(at: DateTime) -> String {
    match at.subsec_nanosecond() {
        0 => String::new(),
        n if n % 1_000_000 == 0 => format!(".{:03}", n / 1_000_000),
        n if n % 1_000 == 0 => format!(".{:06}", n / 1_000),
        n => format!(".{n:09}"),
    }
}

/// RFC 3339 in UTC, the offset written `offset`.
fn rfc3339_with(at: Timestamp, offset: &str) -> String {
    let date_time = utc(at);
    format!(
        "{}{}{offset}",
        date_time.strftime("%Y-%m-%dT%H:%M:%S"),
        fraction(date_time)
    )
}

/// `at` in RFC 3339, `+00:00` for its offset: `2026-09-26T10:00:00+00:00`.
pub fn rfc3339(at: Timestamp) -> String {
    rfc3339_with(at, "+00:00")
}

/// `at` as a finding's sentence writes an instant: `2026-08-30 01:03:39 UTC`.
pub fn display(at: Timestamp) -> String {
    let date_time = utc(at);
    format!(
        "{}{} UTC",
        date_time.strftime("%Y-%m-%d %H:%M:%S"),
        fraction(date_time)
    )
}

/// `at` as a record stamps it: RFC 3339 with `Z`.
pub fn record_stamp(at: Timestamp) -> String {
    rfc3339_with(at, "Z")
}

/// Serde for a record's instant: written as [`record_stamp`], read as any
/// RFC 3339 instant.
pub mod stamp {
    use jiff::Timestamp;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(at: &Timestamp, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::record_stamp(*at))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Timestamp, D::Error> {
        let text = String::deserialize(d)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// [`stamp`] for an instant a record may leave out.
pub mod optional_stamp {
    use jiff::Timestamp;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(at: &Option<Timestamp>, s: S) -> Result<S::Ok, S::Error> {
        match at {
            Some(at) => s.serialize_some(&super::record_stamp(*at)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Timestamp>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|text| text.parse().map_err(serde::de::Error::custom))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record's stamp keeps the digits a capture has always carried, and
    /// reads back to the same instant.
    #[rstest::rstest]
    #[case("2026-11-29T16:55:05.829555393Z")]
    #[case("2026-11-29T16:55:05.966076Z")]
    #[case("2026-11-29T16:55:05.120Z")]
    #[case("2026-09-26T10:00:00Z")]
    fn a_stamp_is_written_as_records_carry_it(#[case] written: &str) {
        let at: Timestamp = written.parse().expect("an instant");
        assert_eq!(record_stamp(at), written);
    }

    /// A message's instant writes its offset out, or names UTC after a space.
    #[test]
    fn a_message_writes_the_zone() {
        let at: Timestamp = "1994-11-06T08:49:37Z".parse().expect("an instant");
        assert_eq!(rfc3339(at), "1994-11-06T08:49:37+00:00");
        assert_eq!(display(at), "1994-11-06 08:49:37 UTC");
        let at: Timestamp = "1994-11-06T08:49:37.25Z".parse().expect("an instant");
        assert_eq!(display(at), "1994-11-06 08:49:37.250 UTC");
    }

    /// An instant written with another offset is read as the same instant.
    #[test]
    fn a_stamp_with_an_offset_is_read_in_utc() {
        let json = r#""2026-09-26T07:00:00-03:00""#;
        let mut de = serde_json::Deserializer::from_str(json);
        let at = stamp::deserialize(&mut de).expect("an instant");
        assert_eq!(record_stamp(at), "2026-09-26T10:00:00Z");
    }
}
