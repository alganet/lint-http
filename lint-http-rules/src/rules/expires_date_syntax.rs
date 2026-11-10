// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::http_date::HttpDateDefect;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::expires::{EXPIRES_MALFORMED, RFC_9111_5_3};
use crate::violations::http_date::{
    outside_the_calendar, the_day_it_falls_on, HTTP_DATE_CALENDAR_INVALID,
};
use crate::violations::http_date::{
    HTTP_DATE_DAY_NAME_CONFLICTING, HTTP_DATE_OBSOLETE, RFC_5322_3_3, RFC_9110_5_6_7,
};
use crate::violations::ViolationDef;

pub struct ExpiresDateSyntax;

/// The two ways `Expires = HTTP-date` fails at a field line, and the field is
/// the reason one of the two is not the id every other dated field draws.
///
/// `Date`, `Last-Modified`, `Sunset`, `If-Modified-Since` and
/// `If-Unmodified-Since` all report `http_date_malformed` for a value no format
/// parses, on the reading that the field then names no instant. `Expires`
/// cannot: RFC 9111 § 5.3 names the instant for it — already expired — in a
/// `MUST` on every cache, so a value this rule refuses is a value that still
/// has a defined effect, and the entry that says so is
/// [`EXPIRES_MALFORMED`]. The obsolete spellings are unaffected by that
/// sentence: `Sunday, 06-Nov-94 08:49:37 GMT` names the instant the sender
/// meant, every recipient is obliged to read it, and § 5.6.7 refuses a sender
/// both of the formats that do — the same verdict here as on `Last-Modified`,
/// drawn from the same shared entry.
///
/// **The third way a timestamp fails the production is not declared, because
/// this site cannot reach it.** `http_date_whitespace_forbidden` reports an
/// `IMF-fixdate` padded with octets the production never prints, and by § 5.5
/// the padding around a *field value* is not part of it: the reading below
/// removes it before measuring, so what is left either derives from the
/// production or does not. That entry belongs to the sites where a timestamp
/// arrives quoted inside a larger value, such as a `Warning`'s `warn-date`.
///
/// **An `Expires` with nothing on it is `expires_malformed` and not
/// `http_date_empty`.** That entry's cost is that a recipient acts as though
/// the field were absent; § 5.3 has it act as though the response were stale,
/// which is a different answer and the one this field gets.
static DECLARED: &[&ViolationDef] = &[
    &EXPIRES_MALFORMED,
    &HTTP_DATE_OBSOLETE,
    &HTTP_DATE_DAY_NAME_CONFLICTING,
    &HTTP_DATE_CALENDAR_INVALID,
];

impl RuleMeta for ExpiresDateSyntax {
    fn id(&self) -> &'static str {
        "expires_date_syntax"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Server Expires Date Format")
    }

    fn description(&self) -> &'static str {
        "Verifies that the `Expires` response header field (when present) derives from `HTTP-date`, and that a sender generated it in the IMF-fixdate format the specification confines senders to. A value no format parses is not silently ignored by a cache: RFC 9111 §5.3 requires a cache to read it as a time already past, so the response the field was meant to keep fresh is stale on arrival. Which caches read it depends on the rest of the response, and the message says which: beside `max-age` only a cache that does not implement `Cache-Control` reads `Expires` at all, beside `no-store` a cache that does implement it never stores the response, and beside `s-maxage` a shared cache that does implement it ignores the field too. A response no cache stores whatever its fields say — one to a method that defines no caching semantics, such as a CORS preflight's `OPTIONS`, or to a `POST` with no `Content-Location` — is read by no cache, and the message says that instead; the value still breaks the format a sender is held to."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9111_5_3, RFC_9110_5_6_7, RFC_5322_3_3]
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
                snippet: "HTTP/1.1 200 OK\nDate: Wed, 21 Oct 2015 07:28:00 GMT\nExpires: Wed, 21 Oct 2015 07:38:00 GMT\n\nHello",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a leap second is a time of day, and names the midnight after it"),
                snippet: "HTTP/1.1 200 OK\nDate: Sat, 31 Dec 2016 23:59:59 GMT\nExpires: Sat, 31 Dec 2016 23:59:60 GMT\n\nHello",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— September has thirty days, so this is laid out as an IMF-fixdate and names no instant"),
                snippet: "HTTP/1.1 200 OK\nDate: Wed, 30 Sep 2026 07:28:00 GMT\nExpires: Thu, 31 Sep 2026 07:38:00 GMT\n\nHello",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a cache reads this as already expired, not as ten minutes"),
                snippet: "HTTP/1.1 200 OK\nDate: Wed, 21 Oct 2015 07:28:00 GMT\nExpires: Wed, 21 Oct 2015 07:38:00 UTC\n\nHello",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— beside max-age only a cache that does not implement Cache-Control reads this, and it reads it as already expired"),
                snippet: "HTTP/1.1 200 OK\nDate: Wed, 21 Oct 2015 07:28:00 GMT\nCache-Control: max-age=600\nExpires: Wed, 21 Oct 2015 07:38:00 UTC\n\nHello",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— beside no-store a cache that implements Cache-Control never stores the response, and one that does not reads it as already expired"),
                snippet: "HTTP/1.1 200 OK\nDate: Wed, 21 Oct 2015 07:28:00 GMT\nCache-Control: no-store\nExpires: 0\n\nHello",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— no cache stores a response to OPTIONS, so no cache reads this, and it is still no HTTP-date"),
                snippet: "OPTIONS /api HTTP/1.1\nHost: example.com\nOrigin: https://www.example.org\nAccess-Control-Request-Method: GET\n\nHTTP/1.1 204 No Content\nAccess-Control-Allow-Origin: https://www.example.org\nExpires: 0",
            },
        ]
    }
}

impl Rule for ExpiresDateSyntax {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: one field line, one value, one
        // verdict. A response that writes `Expires` twice is
        // `field_line_duplicated`'s to report, and this reads the first line as
        // a recipient does.
        let finding = || -> Option<Violation> {
            let resp = tx.response.as_ref()?;
            let hv = resp.headers.get("expires")?;
            // Read as octets rather than through the string reader, for the
            // reason `last_modified_rfc1123_syntax` records: every octet
            // `HTTP-date` prints is visible US-ASCII in all three formats, so
            // the reader's refusal and the production's are one refusal, and
            // only the production's can name what is wrong with the value.
            let line = crate::helpers::headers::field_line_as_written(hv);
            // The `OWS` around a field value is not part of it, and the trim is
            // `OWS` rather than `str::trim` so that an `obs-text` octet is
            // measured rather than removed.
            //
            // cite(RFC 9111 § 5.3, label: expires): "The Expires field value is an HTTP-date timestamp, as defined in Section 5.6.7 of [HTTP]."
            // cite(RFC 9110 § 5.5): "A field value does not include leading or trailing whitespace"
            // cite(RFC 9110 § 5.6.7): "When a sender generates a field that contains one or more timestamps defined as HTTP-date, the sender MUST generate those timestamps in the IMF-fixdate format."
            let value = crate::helpers::headers::trim_ows(line.as_str());
            let defect = crate::http_date::check_imf_fixdate(value).err()?;

            // Judge, then report. The unreadable value is the one § 5.3 speaks
            // for, so it is the one that leaves the shared entries.
            //
            // cite(RFC 9111 § 5.3): "A cache recipient MUST interpret invalid date formats, especially the value "0", as representing a time in the past (i.e., "already expired")."
            let (def, message) = match defect {
                HttpDateDefect::DayNameConflicting => (
                    &HTTP_DATE_DAY_NAME_CONFLICTING,
                    format!(
                        "Expires '{value}' names a weekday its own date does not fall on: {}; \
                         {} (RFC 9110 §5.6.7, RFC 5322 §3.3, RFC 9111 §5.3)",
                        the_day_it_falls_on(value),
                        what_a_wrong_weekday_costs(value, resp, tx.timestamp)
                    ),
                ),
                HttpDateDefect::CalendarInvalid => (
                    &HTTP_DATE_CALENDAR_INVALID,
                    format!("Expires '{value}' {}", outside_the_calendar(value)),
                ),
                HttpDateDefect::ObsoleteFormat => (
                    &HTTP_DATE_OBSOLETE,
                    format!(
                        "Expires '{value}' is written in an obsolete date format; a recipient must \
                         read it, and a sender must generate IMF-fixdate (RFC 9110 §5.6.7)"
                    ),
                ),
                // The trim above already removed the `OWS` a field line may
                // carry, so `SurroundingWhitespace` cannot arrive here — and if
                // it ever did, the sentence would still be the true one: a
                // padded timestamp derives from no `HTTP-date` either, and
                // § 5.3 reads what does not derive from it as already expired.
                //
                // `Empty` is the deliberate exception to the split every other
                // dated field makes. `http_date_empty` says a recipient acts as
                // though the field were not there; § 5.3 has it act as though
                // the response were stale, which is a different answer and the
                // one this field gets whatever the value was.
                //
                // "Every cache" is true only of a response that states no
                // lifetime of its own. Beside `max-age` a cache that implements
                // `Cache-Control` never reads this field, and beside `s-maxage`
                // a shared one does not, so the population § 5.3 reads as
                // already expired is only what is left. Presence decides it,
                // not the argument, because presence is what § 5.3 names.
                //
                // cite(RFC 9111 § 5.3): "If a response includes a Cache-Control header field with the max-age directive (Section 5.2.2.1), a recipient MUST ignore the Expires header field."
                // cite(RFC 9111 § 5.3): "Likewise, if a response includes the s-maxage directive (Section 5.2.2.10), a shared cache recipient MUST ignore the Expires header field."
                //
                // Ahead of both, whether any cache keeps the response at all,
                // since a cache that never stores it never reads its lifetime.
                // The method decides it for every cache: § 9.2.3 lets only a
                // method that defines caching semantics be cached, and a POST
                // response is kept only beside a `Content-Location`, so a POST
                // carrying none is one no cache holds. A `Content-Location`
                // naming some other URI is not compared, and that response is
                // read as one a cache may keep.
                //
                // `no-store` decides it for the caches that implement
                // `Cache-Control`, which is the same split `max-age` makes, so
                // it is asked after `max-age`: beside both, either sentence is
                // true. A `must-understand` beside it lets a cache that knows
                // the status store the response anyway (§ 5.2.2.3), so that
                // `no-store` is read here as though it were absent.
                //
                // cite(RFC 9110 § 9.2.3): "For a cache to store and use a response, the associated method needs to explicitly allow caching and to detail under what conditions a response can be used to satisfy subsequent requests; a method definition that does not do so cannot be cached."
                // cite(RFC 9110 § 9.3.3): "Responses to POST requests are only cacheable when they include explicit freshness information (see Section 4.2.1 of [CACHING]) and a Content-Location header field that has the same value as the POST's target URI (Section 8.7)."
                // cite(RFC 9111 § 3): "the no-store cache directive is not present in the response"
                // cite(RFC 9111 § 5.2.1.5): "The no-store request directive indicates that a cache MUST NOT store any part of either this request or any response to it."
                HttpDateDefect::Unparsable
                | HttpDateDefect::SurroundingWhitespace
                | HttpDateDefect::Empty => {
                    let method = tx.request.method.as_str();
                    let no_store =
                        if crate::helpers::cache_control::no_store_binds_every_cache(&resp.headers)
                        {
                            Some("response")
                        } else if crate::helpers::cache_control::has_unqualified(
                            &tx.request.headers,
                            "no-store",
                        ) {
                            Some("request")
                        } else {
                            None
                        };
                    let note = crate::http_date::departure_note(value);
                    let message =
                        if crate::helpers::stored_response::method_keeps_it_from_every_cache(
                            method,
                            &resp.headers,
                        ) {
                            if method == "POST" {
                                format!(
                                    "Expires '{value}' derives from no HTTP-date{note}; a cache stores a \
                                     response to POST only beside a Content-Location naming its \
                                     target, and this one carries none, so no cache reads the \
                                     field (RFC 9110 §9.3.3)"
                                )
                            } else {
                                format!(
                                    "Expires '{value}' derives from no HTTP-date{note}; no cache stores \
                                     a response to {method}, so no cache reads the field \
                                     (RFC 9110 §9.2.3)"
                                )
                            }
                        } else if crate::helpers::cache_control::has(&resp.headers, "max-age") {
                            format!(
                            "Expires '{value}' derives from no HTTP-date{note}; the response carries \
                             max-age, so a cache that implements Cache-Control ignores the field \
                             and one that does not reads the response as already expired \
                             (RFC 9111 §5.3)"
                        )
                        } else if let Some(side) = no_store {
                            format!(
                                "Expires '{value}' derives from no HTTP-date{note}; the {side} carries \
                             no-store, so a cache that implements Cache-Control does not store \
                             the response, and one that does not reads it as already expired \
                             (RFC 9111 §5.3)"
                            )
                        } else if crate::helpers::cache_control::has_unqualified(
                            &resp.headers,
                            "no-cache",
                        ) {
                            // Every reuse goes to the origin under a bare
                            // `no-cache`, fresh or stale, so a cache reading the
                            // directive revalidates whatever the field says: the
                            // same "changes nothing" the max-age arm states.
                            // cite(RFC 9111 § 5.2.2.4): "The no-cache response directive, in its unqualified form (without an argument), indicates that the response MUST NOT be used to satisfy any other request without forwarding it for validation and receiving a successful response; see Section 4.3."
                            format!(
                                "Expires '{value}' derives from no HTTP-date{note}; the response \
                                 carries no-cache, so a cache that implements Cache-Control \
                                 revalidates it before every reuse whatever the field says, and \
                                 one that does not reads it as already expired (RFC 9111 §5.3)"
                            )
                        } else if crate::helpers::cache_control::has(&resp.headers, "s-maxage") {
                            format!(
                            "Expires '{value}' derives from no HTTP-date{note}; the response carries \
                             s-maxage, so a shared cache that implements Cache-Control ignores \
                             the field, and a private cache or one that does not implement \
                             Cache-Control reads the response as already expired (RFC 9111 §5.3)"
                        )
                        } else {
                            format!(
                                "Expires '{value}' derives from no HTTP-date{note}, {}",
                                what_an_unreadable_date_costs(value, resp, tx.timestamp)
                            )
                        };
                    (&EXPIRES_MALFORMED, message)
                }
            };
            Some(ctx.report_with(def, message))
        };
        Vec::from_iter(finding())
    }
}

/// What a cache does with an `Expires` whose weekday is wrong, the cost § 5.3
/// states for one that refuses the value rather than the generic one, since a
/// cache is who reads the field.
///
/// **A date already past is the case where it costs nothing**, and the one the
/// wire sends most: `Fri, 01 Jan 1990` is the anti-caching idiom with the
/// weekday wrong, and a cache that refuses it reads "already expired", which is
/// what the date says too. Past is measured against the response's `Date`, or
/// the time it was received when it has none, as a cache's own clock would.
///
/// cite(RFC 9111 § 5.3): "A cache recipient MUST interpret invalid date formats, especially the value "0", as representing a time in the past (i.e., "already expired")."
fn what_a_wrong_weekday_costs(
    value: &str,
    resp: &crate::http_transaction::ResponseInfo,
    received: chrono::DateTime<chrono::Utc>,
) -> &'static str {
    let now = crate::http_date::header_timestamp(&resp.headers, "date").unwrap_or(received);
    match crate::http_date::intended_timestamp(value) {
        Some(at) if at <= now => {
            "the date is already past, so a cache that drops the name and one that holds the \
             value to RFC 5322 § 3.3 and refuses it both read the response as already expired, \
             and the weekday changes nothing a cache does"
        }
        _ => {
            "most caches read the date and drop the name, and one that holds the value to \
             RFC 5322 § 3.3 reads the response as already expired"
        }
    }
}

/// What an `Expires` no format derives costs where nothing else in the
/// response states a lifetime, the cost the finding states.
///
/// **§ 5.3 answers for a conforming cache, and caches differ from it.** Where
/// the value still names an instant a lenient reader recovers (a wrong case, a
/// `UTC` zone, the mail format's spellings), many deployed caches, browsers
/// among them, read that instant and keep the response fresh until it; the
/// published cache-tests results show the wrong-case weekday reused by eight
/// of eleven implementations, and browsers read a date from spellings past any
/// production (`02.01.18`, an RFC 850 date with a four-digit year). So "every
/// cache reads it as already expired" is said only where the value names no
/// month, or the instant recovered is past.
// cite(RFC 9111 § 5.3): "A cache recipient MUST interpret invalid date formats, especially the value "0", as representing a time in the past (i.e., "already expired")."
// cite(RFC 9110 § 5.6.7): "Recipients of timestamp values are encouraged to be robust in parsing timestamps unless otherwise restricted by the field definition."
fn what_an_unreadable_date_costs(
    value: &str,
    resp: &crate::http_transaction::ResponseInfo,
    received: chrono::DateTime<chrono::Utc>,
) -> String {
    let now = crate::http_date::header_timestamp(&resp.headers, "date").unwrap_or(received);
    match crate::http_date::intended_timestamp(value) {
        Some(at) if at <= now => "so every cache reads the response as already expired: one \
             holding to RFC 9111 §5.3 refuses the value, and one that reads dates leniently gets \
             a date already past"
            .to_string(),
        Some(at) => format!(
            "so a cache holding to RFC 9111 §5.3 reads the response as already expired, while \
             many caches, browsers among them, read dates leniently and keep it fresh until {}: \
             which one a client meets decides whether the stored copy is reused, so write the \
             date as an IMF-fixdate",
            at.format("%a, %d %b %Y %H:%M:%S GMT")
        ),
        None if names_a_month(value) => "so a cache holding to RFC 9111 §5.3 reads the \
             response as already expired, while browsers, whose date parsing is more lenient \
             still, may read a date from it: which one a client meets decides whether the stored \
             copy is reused, so write the date as an IMF-fixdate"
            .to_string(),
        // `0` is the value § 5.3 names, and the one deployed caches read as
        // past too. Any other value naming no instant is one a cache may
        // discard as unreadable instead, Chromium's among them, and then the
        // response states no expiry: a status the heuristic may be applied to
        // can be kept fresh by it, and any other gets no lifetime either way.
        // cite(RFC 9111 § 4.2.2): "Since origin servers do not always provide explicit expiration times, a cache MAY assign a heuristic expiration time when an explicit time is not specified"
        None if crate::helpers::headers::trim_ows(value) == "0" => {
            "so every cache reads the response as already expired (RFC 9111 §5.3)".to_string()
        }
        None if crate::helpers::status::is_heuristically_cacheable(resp.status) => {
            "so a cache holding to RFC 9111 §5.3 reads the response as already expired, while \
             one that discards a value it cannot read, as Chromium's does any but '0', finds no \
             expiry stated and may keep it fresh on a heuristic lifetime (RFC 9111 §4.2.2): \
             write '0', or a date already past, to say expired to both"
                .to_string()
        }
        None => format!(
            "so no cache keeps it fresh: one holding to RFC 9111 §5.3 reads it as already \
             expired, and one that discards a value it cannot read finds no expiry stated, which a \
             {} cannot be given heuristically (RFC 9111 §4.2.2)",
            resp.status
        ),
    }
}

/// Whether `value` holds one of the twelve month names, in any case: the
/// mark of a value written as a date, which a lenient parser may read.
fn names_a_month(value: &str) -> bool {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let lower = value.to_ascii_lowercase();
    MONTHS.iter().any(|m| lower.contains(m))
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ExpiresDateSyntax;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn expires(value: &str) -> Option<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("expires", value)]);
        crate::test_helpers::run_rule(
            &ExpiresDateSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["expires_date_syntax"]),
        )
    }

    /// The values the web actually sends, and which of the three ids each one
    /// draws. Both rows in the first pair were read off real responses: `-1` is
    /// the anti-caching idiom § 5.3 names, and the `UTC` spelling is a server
    /// that meant an instant ten minutes out and gets none of them from any
    /// cache that reads this field.
    #[rstest]
    #[case("-1", "expires_malformed")]
    #[case("0", "expires_malformed")]
    #[case("Sun, 30 Aug 2026 00:27:20 UTC", "expires_malformed")]
    #[case("not-a-date", "expires_malformed")]
    // Nothing on the line at all. `http_date_empty` would say a recipient acts
    // as though the field were absent; § 5.3 says it acts as though the
    // response were stale, so this field's empty value is its malformed one.
    #[case("", "expires_malformed")]
    // A recipient must read both of these, and a sender may generate neither —
    // the same verdict `Last-Modified` draws from the same entry.
    #[case("Sunday, 06-Nov-94 08:49:37 GMT", "http_date_obsolete")]
    #[case("Sun Nov  6 08:49:37 1994", "http_date_obsolete")]
    // Laid out as an IMF-fixdate, and naming no instant: a day September does
    // not have, an hour past 23, a year before RFC 5322's 1900. The value
    // derives from the production, so `expires_malformed` would say what it is
    // not.
    #[case("Thu, 31 Sep 2026 07:38:00 GMT", "http_date_calendar_invalid")]
    #[case("Sat, 26 Sep 2026 24:00:00 GMT", "http_date_calendar_invalid")]
    #[case("Sun, 31 Dec 1899 23:59:59 GMT", "http_date_calendar_invalid")]
    fn each_way_of_failing_the_production_draws_its_own_id(
        #[case] value: &str,
        #[case] expected: &str,
    ) {
        let finding = expires(value).expect("a finding");
        assert_eq!(finding.violation, expected, "{value:?}");
    }

    /// One sentence ranks every way of failing the production: § 5.6.7's MUST
    /// that a sender generate IMF-fixdate. § 5.3 giving a cache an answer for
    /// the unreadable value is what the message says, not what ranks it, so a
    /// value that loses its lifetime is not ranked below an obsolete spelling
    /// that keeps it.
    #[rstest]
    #[case("-1")]
    #[case("0")]
    #[case("Sun, 30 Aug 2026 00:27:20 UTC")]
    #[case("Sunday, 30-Aug-26 00:27:20 GMT")]
    fn every_value_a_sender_may_not_generate_is_an_error(#[case] value: &str) {
        let finding = expires(value).expect("a finding");
        assert_eq!(finding.severity, crate::lint::Severity::Error, "{value:?}");
    }

    /// The value is in the message, and it has to be: one entry covers a server
    /// that asked for stale-on-arrival and a server that asked for ten minutes,
    /// and the value is the only thing that tells a reader which happened.
    #[test]
    fn the_message_carries_the_value_that_separates_the_two_populations() {
        assert!(expires("-1").expect("a finding").message.contains("'-1'"));
        assert!(expires("Sun, 30 Aug 2026 00:27:20 UTC")
            .expect("a finding")
            .message
            .contains("'Sun, 30 Aug 2026 00:27:20 UTC'"));
    }

    fn expires_beside(value: &str, cache_control: &str) -> Violation {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[
                ("cache-control", cache_control),
                ("expires", value),
            ]);
        crate::test_helpers::run_rule(
            &ExpiresDateSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["expires_date_syntax"]),
        )
        .expect("a finding")
    }

    /// Where no lifetime sits beside it, the cost follows what a lenient
    /// reader still gets from the value: a future instant some caches keep
    /// the response fresh until, a past one every cache reads as expired, a
    /// value written as a date browsers may still read, and one naming no
    /// date at all, which every cache reads as expired only when it is `0`:
    /// a cache that discards any other unreadable value finds no expiry.
    #[rstest]
    #[case(
        "THU, 18 Aug 2050 02:01:18 GMT",
        "keep it fresh until Thu, 18 Aug 2050 02:01:18 GMT"
    )]
    #[case(
        "Thu, 18 Aug 2050 02:01:18 UTC",
        "keep it fresh until Thu, 18 Aug 2050 02:01:18 GMT"
    )]
    #[case(
        "SAT, 18 Aug 1990 02:01:18 GMT",
        "so every cache reads the response as already expired: one"
    )]
    #[case(
        "Thu, 18 Aug 2050 02.01.18 GMT",
        "whose date parsing is more lenient still"
    )]
    #[case("0", "so every cache reads the response as already expired (RFC 9111")]
    #[case(
        " 0 ",
        "so every cache reads the response as already expired (RFC 9111"
    )]
    // Any other value naming no instant is one a cache may discard as
    // unreadable, Chromium's among them, and a 200 then has no expiry stated
    // and may be kept fresh on a heuristic lifetime.
    #[case("-1", "as Chromium's does any but '0', finds no expiry stated")]
    #[case("banana", "may keep it fresh on a heuristic lifetime")]
    fn without_a_lifetime_the_cost_follows_what_is_still_readable(
        #[case] value: &str,
        #[case] says: &str,
    ) {
        let finding = expires_beside(value, "public");
        assert_eq!(finding.violation, "expires_malformed");
        assert!(
            finding.message.contains(says),
            "{value:?}: {}",
            finding.message
        );
    }

    /// A status the heuristic may not be applied to gets no lifetime from a
    /// discarded value either, so no cache keeps it fresh whichever way it
    /// reads the field.
    #[test]
    fn a_status_no_heuristic_applies_to_is_kept_fresh_by_no_cache() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(302, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("expires", "-1")]);
        let finding = crate::test_helpers::run_rule(
            &ExpiresDateSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["expires_date_syntax"]),
        )
        .expect("a finding");
        assert!(
            finding.message.contains("so no cache keeps it fresh")
                && finding
                    .message
                    .contains("which a 302 cannot be given heuristically"),
            "{}",
            finding.message
        );
    }

    /// Who reads the field is the response's to say. Beside `max-age` a cache
    /// that implements `Cache-Control` MUST ignore `Expires`, so "every cache
    /// reads the response as already expired" would be false of the very
    /// caches most recipients run; beside `s-maxage` it would be false of the
    /// shared ones. The finding stands, because the caches left over still read
    /// the zero, and only the sentence about who they are changes.
    #[rstest]
    #[case("max-age=600", "carries max-age")]
    #[case("MAX-AGE=600", "carries max-age")]
    // Presence is what § 5.3 names, not a readable argument.
    #[case("max-age=soon", "carries max-age")]
    #[case("private, max-age=0", "carries max-age")]
    #[case("public, s-maxage=600, max-age=60", "carries max-age")]
    #[case("public, s-maxage=600", "carries s-maxage")]
    // Under a bare `no-cache` a cache reading the directive revalidates
    // every reuse, so the field changes nothing for it, as beside `max-age`.
    #[case("no-cache", "carries no-cache")]
    #[case("no-cache, must-revalidate", "carries no-cache")]
    // A cache implementing `Cache-Control` stores nothing beside `no-store`,
    // the anti-caching idiom's usual company; beside `max-age` too, the
    // `max-age` sentence is as true and is the one written.
    #[case("no-store", "response carries no-store")]
    #[case("no-cache, no-store, must-revalidate", "response carries no-store")]
    #[case("max-age=0, no-store", "carries max-age")]
    #[case("s-maxage=60, no-store", "response carries no-store")]
    fn the_message_names_the_caches_that_read_the_field(
        #[case] cache_control: &str,
        #[case] expected: &str,
    ) {
        for value in ["-1", "Sun, 30 Aug 2026 00:27:20 UTC"] {
            let finding = expires_beside(value, cache_control);
            assert_eq!(finding.violation, "expires_malformed");
            assert!(
                finding.message.contains(expected),
                "{cache_control:?} beside {value:?}: {}",
                finding.message
            );
            let says_every = finding.message.contains("every cache");
            assert_eq!(
                says_every,
                expected == "every cache reads",
                "{cache_control:?}: {}",
                finding.message
            );
        }
    }

    /// Whether a cache keeps the response at all comes before which caches
    /// read the field. A response to a method that defines no caching
    /// semantics, the CORS preflight's `OPTIONS` among them, is kept by none,
    /// and so is a `POST` response with no `Content-Location`, whatever its
    /// `Cache-Control` says; a `POST` answered with one is read as a response
    /// a cache may keep. A request's `no-store` binds every cache that
    /// implements the directive, as the response's does.
    #[rstest]
    #[case("OPTIONS", &[], &[("cache-control", "max-age=600")], "no cache stores a response to OPTIONS")]
    #[case("TRACE", &[], &[("cache-control", "no-store")], "no cache stores a response to TRACE")]
    #[case("DELETE", &[], &[], "no cache stores a response to DELETE")]
    #[case("POST", &[], &[("cache-control", "max-age=600")], "only beside a Content-Location")]
    #[case("POST", &[], &[("cache-control", "no-store")], "only beside a Content-Location")]
    #[case("POST", &[], &[("content-location", "/p")], "every cache reads")]
    #[case("GET", &[("cache-control", "no-store")], &[], "request carries no-store")]
    #[case("HEAD", &[], &[("cache-control", "no-store")], "response carries no-store")]
    fn the_message_says_when_no_cache_keeps_the_response(
        #[case] method: &str,
        #[case] request: &[(&str, &str)],
        #[case] response: &[(&str, &str)],
        #[case] expected: &str,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.method = method.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(request);
        let mut fields = response.to_vec();
        fields.push(("expires", "0"));
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&fields);
        let finding = crate::test_helpers::run_rule(
            &ExpiresDateSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["expires_date_syntax"]),
        )
        .expect("a finding");
        assert_eq!(finding.violation, "expires_malformed");
        assert!(
            finding.message.contains(expected),
            "{method} {response:?}: {}",
            finding.message
        );
        assert_eq!(
            finding.message.contains("no cache reads the field"),
            expected.starts_with("no cache") || expected.starts_with("only beside"),
            "{method} {response:?}: {}",
            finding.message
        );
    }

    /// An `Expires` a sender may generate is silent, and so is a response
    /// without one.
    #[rstest]
    #[case("Wed, 21 Oct 2015 07:28:00 GMT")]
    #[case("Thu, 01 Jan 1970 00:00:00 GMT")]
    // The `OWS` a field line may carry around its value is not part of the
    // value, so an `IMF-fixdate` written with it is an `IMF-fixdate`. This is
    // why the rule declares no `http_date_whitespace_forbidden`: after the trim
    // the reader can no longer see the padding that entry names.
    #[case(" Wed, 21 Oct 2015 07:28:00 GMT")]
    #[case("Wed, 21 Oct 2015 07:28:00 GMT\t")]
    fn a_value_the_production_generates_draws_nothing(#[case] value: &str) {
        assert!(expires(value).is_none(), "{value:?}");
    }

    #[test]
    fn a_response_without_the_field_draws_nothing() {
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        assert!(crate::test_helpers::run_rule(
            &ExpiresDateSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["expires_date_syntax"]),
        )
        .is_none());
    }

    /// A wrong weekday says what a cache that refuses it does with the
    /// response, and what to write instead.
    #[test]
    fn a_wrong_weekday_says_the_repair_and_what_a_strict_cache_reads() {
        let found = expires("Mon, 01 Jan 2099 00:00:00 GMT").expect("a finding");
        assert_eq!(found.violation, "http_date_day_name_conflicting");
        assert!(
            found.message.contains(
                "01 Jan 2099 falls on a Thursday, so write 'Thu, 01 Jan 2099 00:00:00 GMT'"
            ),
            "{}",
            found.message
        );
        assert!(
            found
                .message
                .contains("most caches read the date and drop the name"),
            "{}",
            found.message
        );
    }

    /// The anti-caching idiom with the weekday wrong: refused or read, the
    /// response is already expired, and the sentence says the name costs
    /// nothing rather than a cost no cache pays.
    #[test]
    fn a_wrong_weekday_on_a_past_date_says_it_changes_nothing() {
        let found = expires("Fri, 01 Jan 1990 00:00:00 GMT").expect("a finding");
        assert_eq!(found.violation, "http_date_day_name_conflicting");
        assert!(
            found
                .message
                .contains("so write 'Mon, 01 Jan 1990 00:00:00 GMT'"),
            "{}",
            found.message
        );
        assert!(
            found
                .message
                .contains("the weekday changes nothing a cache does"),
            "{}",
            found.message
        );
    }
}
