// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cache_control::{CACHE_CONTROL_MISSING, RFC_9111_4_2_1, RFC_9111_4_2_2};
use crate::violations::expires::RFC_9111_5_3;
use crate::violations::ViolationDef;

/// One entry: a lifetime left to be guessed, separately, by every cache.
static DECLARED: &[&ViolationDef] = &[&CACHE_CONTROL_MISSING];

pub struct CacheControlPresent;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9111_5_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("5.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2",
    note: "Cache-Control — the header whose absence the rule reports",
};

impl RuleMeta for CacheControlPresent {
    fn id(&self) -> &'static str {
        "cache_control_present"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Server Cache-Control Present")
    }

    fn description(&self) -> &'static str {
        "This rule reports a response a cache could store that carries neither `Cache-Control` nor `Expires`, on any status defined as heuristically cacheable: RFC 9110 §15.1's `200`, `203`, `204`, `206`, `300`, `301`, `308`, `404`, `405`, `410`, `414` and `501`, and RFC 7725's `451`. With neither, RFC 9111 §4.2.2 lets every cache assign the response a heuristic freshness lifetime of its own, estimated from other fields such as `Last-Modified`, so how long the response is reused is decided by each cache separately rather than by the origin.\n\nThe `Cache-Control` header is the primary mechanism for defining the caching policies of a resource. Even if a resource should not be cached, it is best practice to explicitly state this (e.g., `Cache-Control: no-store`) rather than relying on default browser behaviors or heuristic caching.\n\nAn `Expires` on its own is not reported. §4.2.1 takes `Expires` minus `Date` as an explicit freshness lifetime, and §5.3 has a recipient read an invalid `Expires` — the value `0` among them — as a time already past, so a response carrying one has specified its lifetime and left nothing to guess."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9111_4_2_2, RFC_9111_4_2_1, RFC_9111_5_3, RFC_9111_5_2]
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
                label: Some("Response"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: application/json\nCache-Control: no-store",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(`Expires` alone \u{2014} \u{a7}4.2.1: an explicit lifetime, so nothing is left to guess)"),
                snippet: "HTTP/1.1 200 OK\nDate: Thu, 01 Jan 2026 00:00:00 GMT\nExpires: Fri, 02 Jan 2026 00:00:00 GMT\nContent-Type: application/json",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("Response with no Cache-Control field line"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: application/json",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(`404` \u{2014} \u{a7}15.1 lists it as heuristically cacheable, so a cache may keep the miss for as long as it guesses)"),
                snippet: "HTTP/1.1 404 Not Found\nContent-Type: text/html",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(OPTIONS — \u{a7}9.3.7: no cache stores it, so none guesses at it)"),
                snippet: "OPTIONS /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nAllow: GET, HEAD, OPTIONS\n",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some(
                    "(POST — \u{a7}9.3.3 gives a POST response no heuristic to take away)",
                ),
                snippet: "POST /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: application/json\n",
            },
        ]
    }
}

impl Rule for CacheControlPresent {
    fn needs_response(&self) -> bool {
        // Server: the heuristic-freshness concern is about what an origin's response
        // does or does not tell caches, so only responses are inspected.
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
            if let Some(resp) = &tx.response {
                // The heuristic this rule warns about is one a cache assigns to a
                // response it has stored, so the question comes after storability
                // rather than instead of it. RFC 9111 § 3 is a conjunction whose
                // first term is the request method, and § 9.2.3 names the three
                // methods that define caching semantics at all: an `OPTIONS` or a
                // `TRACE` answered `200` leaves nothing stored however it is
                // framed, so no `Cache-Control` its sender could add would take
                // any guess away from any cache. `POST` is on § 9.2.3's list and
                // is still refused here, by § 9.3.3 rather than by § 9.2.3: a POST
                // response is cacheable only with explicit freshness, so the
                // heuristic branch this rule is about is one it never reaches.
                // `response_is_storable` answers both, and the trigger below —
                // no `Cache-Control` at all — leaves it reading exactly the method
                // and the request's own `no-store`.
                // cite(RFC 9110 § 9.3.7): "Responses to the OPTIONS method are not cacheable."
                if !crate::helpers::stored_response::response_is_storable(
                    &tx.request.method,
                    &tx.request.headers,
                    resp.status,
                    &resp.headers,
                ) {
                    return None;
                }

                // Nothing requires a `Cache-Control` on a 200. What the absence of one buys is
                // a cache guessing: with no explicit expiration time, a heuristic freshness
                // lifetime is permitted, and the origin no longer decides how long its response
                // is reused. This rule asks servers to decide. It is advice, and cites the
                // sentence that makes it advice worth taking.
                // cite(RFC 9111 § 4.2.2): "Since origin servers do not always provide explicit expiration times, a cache MAY assign a heuristic expiration time when an explicit time is not specified, employing algorithms that use other field values (such as the Last-Modified time) to estimate a plausible expiration time."
                //
                // **Every heuristically cacheable status, not a `200`.** § 4.2.2 permits the
                // heuristic on any status "defined as heuristically cacheable", and
                // a `404` guessed fresh is the one an operator notices: the page
                // that now exists stays missing for as long as a cache decided.
                // This entry asked only a `200`, which left a `404`, `206` or `301`
                // with no lifetime unreported by it and by
                // `cache_control_freshness_missing` alike, since that entry asks
                // the statuses outside the list. The status is read by the
                // storability gate above: with neither field below present, the
                // heuristically cacheable status is the only licence § 3's last
                // term has left, so the two entries partition the final statuses.
                // cite(RFC 9111 § 4.2.2): "Because of the requirements in Section 3, heuristics can only be used on responses without explicit freshness whose status codes are defined as "heuristically cacheable" (e.g., see Section 15.1 of [HTTP])"
                //
                // The heuristic is the branch § 4.2.1 falls to when the response
                // specifies no explicit time, and `Expires` is one of the ways it
                // specifies one. A value that is not a date does not undo that:
                // § 5.3 has a recipient read it as a time already past, so the
                // lifetime is explicit and zero rather than absent. So the field's
                // presence is the whole question, and a response carrying it has
                // left nothing for a cache to guess.
                // cite(RFC 9111 § 4.2.1): "If the Expires response header field (Section 5.3) is present, use its value minus the value of the Date response header field (using the time the message was received if it is not present, as per Section 6.6.1 of [HTTP]), or"
                // cite(RFC 9111 § 4.2.1): "Otherwise, no explicit expiration time is present in the response. A heuristic freshness lifetime might be applicable; see Section 4.2.2."
                // cite(RFC 9111 § 5.3): "A cache recipient MUST interpret invalid date formats, especially the value "0", as representing a time in the past (i.e., "already expired")."
                if !resp.headers.contains_key("cache-control")
                    && !resp.headers.contains_key("expires")
                {
                    return Some(ctx.report_with(
                        &CACHE_CONTROL_MISSING,
                        format!(
                            "Response {} carries neither Cache-Control nor Expires, so every cache that stores it may assign a heuristic freshness lifetime of its own{}",
                            resp.status,
                            heuristic_reach(&resp.headers).unwrap_or_default()
                        ),
                    ));
                }
            }
            None
        };
        Vec::from_iter(finding())
    }
}

/// How long § 4.2.2's typical setting lets a cache reuse the response, where
/// the message carries the field the heuristic is computed from: a tenth of
/// the interval between `Last-Modified` and `Date`. **Only where both are
/// readable and in order**: with no `Date` the interval runs to the time a
/// cache received the message, which a reader of the message does not have,
/// and a `Last-Modified` after `Date` is `last_modified_conflicting`'s finding,
/// with no interval to take a fraction of. "Up to", since the sentence
/// encourages a cache to stay at or under the fraction and sets no floor.
///
/// **A tenth under one second is said as one.** Lifetimes are counted in
/// whole seconds, so an interval under ten gives none, and the sentence used
/// to say "for up to 0 seconds", which reads as no reuse at all and was
/// printed as if it were a reuse. An interval of nothing, a page stamped
/// modified the moment it was sent, is said for what it is: the typical
/// setting leaves a cache nothing to reuse it for without asking.
// cite(RFC 9111 § 4.2.2): "If the response has a Last-Modified header field (Section 8.8.2 of [HTTP]), caches are encouraged to use a heuristic expiration value that is no more than some fraction of the interval since that time. A typical setting of this fraction might be 10%."
fn heuristic_reach(headers: &hyper::HeaderMap) -> Option<String> {
    let modified = crate::http_date::header_timestamp(headers, "last-modified")?;
    let date = crate::http_date::header_timestamp(headers, "date")?;
    let since = date.duration_since(modified).as_secs();
    (since >= 0).then(|| match since {
        0 => ": its Last-Modified is its Date, so a tenth of the interval between them is nothing, \
              and a cache at that setting asks the origin again before every reuse (RFC 9111 \u{a7}4.2.2's \
              typical setting)"
            .to_string(),
        1..=9 => format!(
            ": at RFC 9111 \u{a7}4.2.2's typical setting, a tenth of the {} between its Last-Modified and its Date, a cache reuses it without asking for under a second",
            spelled_span(since)
        ),
        _ => format!(
            ": at RFC 9111 \u{a7}4.2.2's typical setting, a tenth of the {} between its Last-Modified and its Date, a cache reuses it without asking for up to {}",
            spelled_span(since),
            spelled_span(since / 10)
        ),
    })
}

/// A span of seconds in the largest unit that keeps it at two or more:
/// `5 seconds`, `about 3 hours`, `about 77 days`, `about 5 years`.
fn spelled_span(seconds: i64) -> String {
    const MINUTE: i64 = 60;
    const HOUR: i64 = 60 * MINUTE;
    const DAY: i64 = 24 * HOUR;
    const YEAR: i64 = 365 * DAY;
    match seconds {
        s if s >= 2 * YEAR => format!("about {} years", s / YEAR),
        s if s >= 2 * DAY => format!("about {} days", s / DAY),
        s if s >= 2 * HOUR => format!("about {} hours", s / HOUR),
        s if s >= 2 * MINUTE => format!("about {} minutes", s / MINUTE),
        1 => "1 second".to_string(),
        s => format!("{s} seconds"),
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CacheControlPresent;

#[cfg(test)]
mod tests {
    use super::*;

    use rstest::rstest;

    /// The method is a parameter because RFC 9111 \u{a7} 3's conjunction opens with
    /// it: the heuristic this rule warns about is assigned to a stored
    /// response, and `OPTIONS`, `TRACE` and the rest of \u{a7} 9.2.3's absentees
    /// leave none. `POST` is on \u{a7} 9.2.3's list and is still not asked, by
    /// \u{a7} 9.3.3, and `status_and_caching_semantics` next door declines it
    /// for the same section, so the two cache rules agree on every method.
    #[rstest]
    #[case(
        "GET",
        200,
        None,
        true,
        Some("Response 200 carries neither Cache-Control nor Expires, so every cache that stores it may assign a heuristic freshness lifetime of its own")
    )]
    #[case(
        "HEAD",
        200,
        None,
        true,
        Some("Response 200 carries neither Cache-Control nor Expires, so every cache that stores it may assign a heuristic freshness lifetime of its own")
    )]
    #[case("GET", 200, Some(("cache-control", "no-cache")), false, None)]
    // An `Expires` is an explicit lifetime, and so is one that is not a date.
    #[case("GET", 200, Some(("expires", "Thu, 01 Jan 2099 00:00:00 GMT")), false, None)]
    #[case("GET", 200, Some(("expires", "0")), false, None)]
    #[case("HEAD", 200, Some(("expires", "-1")), false, None)]
    // Every status § 15.1 lists is one a cache may guess a lifetime for, and
    // the message names the one that was sent.
    #[case(
        "GET",
        404,
        None,
        true,
        Some("Response 404 carries neither Cache-Control nor Expires, so every cache that stores it may assign a heuristic freshness lifetime of its own")
    )]
    #[case(
        "GET",
        206,
        None,
        true,
        Some("Response 206 carries neither Cache-Control nor Expires, so every cache that stores it may assign a heuristic freshness lifetime of its own")
    )]
    #[case(
        "GET",
        301,
        None,
        true,
        Some("Response 301 carries neither Cache-Control nor Expires, so every cache that stores it may assign a heuristic freshness lifetime of its own")
    )]
    #[case(
        "HEAD",
        410,
        None,
        true,
        Some("Response 410 carries neither Cache-Control nor Expires, so every cache that stores it may assign a heuristic freshness lifetime of its own")
    )]
    // RFC 7725 § 3 makes a 451 cacheable by default, outside § 15.1's list.
    #[case(
        "GET",
        451,
        None,
        true,
        Some("Response 451 carries neither Cache-Control nor Expires, so every cache that stores it may assign a heuristic freshness lifetime of its own")
    )]
    #[case("GET", 404, Some(("cache-control", "max-age=60")), false, None)]
    #[case("GET", 404, Some(("expires", "0")), false, None)]
    // Outside the list nothing is stored without a licence, which is the other
    // entry's finding, and an unregistered status is not in the list.
    #[case("GET", 302, None, false, None)]
    #[case("GET", 403, None, false, None)]
    #[case("GET", 500, None, false, None)]
    #[case("GET", 250, None, false, None)]
    #[case("POST", 404, None, false, None)]
    #[case("OPTIONS", 200, None, false, None)]
    #[case("TRACE", 200, None, false, None)]
    #[case("POST", 200, None, false, None)]
    #[case("PUT", 200, None, false, None)]
    #[case("DELETE", 200, None, false, None)]
    fn check_response_cases(
        #[case] method: &str,
        #[case] status: u16,
        #[case] header: Option<(&str, &str)>,
        #[case] expect_violation: bool,
        #[case] expected_message: Option<&str>,
    ) -> anyhow::Result<()> {
        let rule = CacheControlPresent;

        use crate::test_helpers::make_test_transaction_with_response;
        let mut tx = match header {
            Some((k, v)) => make_test_transaction_with_response(status, &[(k, v)]),
            None => make_test_transaction_with_response(status, &[]),
        };
        tx.request.method = method.to_string();
        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );

        if expect_violation {
            // Both of this subject's "said nothing" entries default to `info`:
            // nothing is broken, and what the finding reports is which of the two
            // opposite outcomes the silence bought.
            let found = violation.clone().expect("a finding");
            assert_eq!(found.violation, "cache_control_missing");
            assert_eq!(found.severity, crate::lint::Severity::Info);
            assert_eq!(
                violation.map(|v| v.message),
                expected_message.map(|s| s.to_string())
            );
        } else {
            assert!(violation.is_none());
        }
        Ok(())
    }

    /// Where `Last-Modified` and `Date` are both readable and in order, the
    /// finding names the reuse § 4.2.2's typical tenth buys; otherwise it says
    /// only that the lifetime is left to each cache.
    #[rstest]
    #[case(
        Some("Sun, 23 Aug 2026 07:02:00 GMT"),
        Some("Sun, 08 Nov 2026 12:27:55 GMT"),
        Some("a tenth of the about 77 days between its Last-Modified and its Date, a cache reuses it without asking for up to about 7 days")
    )]
    #[case(
        Some("Thu, 01 Jan 1970 00:00:00 GMT"),
        Some("Sun, 08 Nov 2026 12:27:55 GMT"),
        Some("a tenth of the about 56 years between its Last-Modified and its Date, a cache reuses it without asking for up to about 5 years")
    )]
    #[case(
        Some("Sun, 08 Nov 2026 12:27:00 GMT"),
        Some("Sun, 08 Nov 2026 12:27:55 GMT"),
        Some("a tenth of the 55 seconds between its Last-Modified and its Date, a cache reuses it without asking for up to 5 seconds")
    )]
    // Under ten seconds the tenth is under one: "for up to 0 seconds" read as
    // no reuse at all, and a dynamic page stamped modified-now read "a tenth
    // of the 0 seconds".
    #[case(
        Some("Sun, 08 Nov 2026 12:27:49 GMT"),
        Some("Sun, 08 Nov 2026 12:27:55 GMT"),
        Some("a tenth of the 6 seconds between its Last-Modified and its Date, a cache reuses it without asking for under a second")
    )]
    #[case(
        Some("Sun, 08 Nov 2026 12:27:55 GMT"),
        Some("Sun, 08 Nov 2026 12:27:55 GMT"),
        Some("its Last-Modified is its Date, so a tenth of the interval between them is nothing, and a cache at that setting asks the origin again before every reuse")
    )]
    #[case(Some("Sun, 08 Nov 2026 12:27:00 GMT"), None, None)]
    #[case(None, Some("Sun, 08 Nov 2026 12:27:55 GMT"), None)]
    #[case(
        Some("Mon, 09 Nov 2026 12:27:00 GMT"),
        Some("Sun, 08 Nov 2026 12:27:55 GMT"),
        None
    )]
    #[case(Some("yesterday"), Some("Sun, 08 Nov 2026 12:27:55 GMT"), None)]
    fn the_heuristic_reach_is_named_where_the_message_gives_it(
        #[case] last_modified: Option<&str>,
        #[case] date: Option<&str>,
        #[case] said: Option<&str>,
    ) {
        let mut headers = Vec::new();
        if let Some(v) = last_modified {
            headers.push(("last-modified", v));
        }
        if let Some(v) = date {
            headers.push(("date", v));
        }
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &headers);
        tx.response.as_mut().unwrap().headers.remove("date");
        if let Some(v) = date {
            tx.response
                .as_mut()
                .unwrap()
                .headers
                .insert("date", v.parse().unwrap());
        }
        let found = crate::test_helpers::run_rule(
            &CacheControlPresent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[CacheControlPresent.id()]),
        )
        .expect("a finding");
        let plain = "Response 200 carries neither Cache-Control nor Expires, so every cache that stores it may assign a heuristic freshness lifetime of its own";
        match said {
            Some(s) => assert!(
                found.message.starts_with(plain) && found.message.contains(s),
                "{}",
                found.message
            ),
            None => assert_eq!(found.message, plain),
        }
    }

    #[test]
    fn needs_a_response() {
        let rule = CacheControlPresent;
        assert!(rule.needs_response());
    }

    /// Each example is a response, and the guard says so rather than assuming
    /// it: the start line supplies the status the rule gates on, so a
    /// request-shaped example would be judged against a status it never
    /// declared. The `NonCompliant` example used to carry `# Missing
    /// Cache-Control header` as a third line — published in the docs inside an
    /// `http` block as though a comment were a field line, and reaching no
    /// parser that could say otherwise.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = CacheControlPresent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);

        let mut saw_a_finding = false;
        for ex in rule.examples() {
            // An example may open with a request line, and two of them do: the
            // method is what this rule reads first, so a guard that dropped the
            // line would judge an `OPTIONS` story as the `GET` the builder
            // defaults to and call a Compliant example a finding.
            let mut lines = ex.snippet.lines().peekable();
            let mut method = "GET".to_string();
            if lines
                .peek()
                .is_some_and(|l| !l.starts_with("HTTP/") && l.contains(" HTTP/"))
            {
                let request_line = lines.next().expect("peeked");
                method = request_line
                    .split_whitespace()
                    .next()
                    .expect("a request line has a method")
                    .to_string();
                // Then the request's own field lines, up to the blank line that
                // separates the two messages.
                for l in lines.by_ref() {
                    if l.trim().is_empty() {
                        break;
                    }
                }
            }
            let start = lines.next().expect("an example has a start line");
            let status: u16 = start
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| panic!("not a status line: {start:?}"));
            let pairs: Vec<(&str, &str)> = lines
                .filter(|l| !l.trim().is_empty())
                .map(|l| {
                    l.split_once(": ")
                        .unwrap_or_else(|| panic!("not a header line: {l:?}"))
                })
                .collect();

            let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &pairs);
            tx.request.method.clone_from(&method);
            let found = crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            );

            match ex.compliance {
                Compliance::Compliant => assert!(
                    found.is_none(),
                    "rule reports its Compliant example {:?}: {found:?}",
                    ex.snippet
                ),
                Compliance::NonCompliant => {
                    found.unwrap_or_else(|| {
                        panic!("rule accepts its NonCompliant example {:?}", ex.snippet)
                    });
                    saw_a_finding = true;
                }
            }
        }
        assert!(saw_a_finding, "no published example produced a finding");
    }
}
