// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::expires::{EXPIRES_CONFLICTING, RFC_9111_5_3};
use crate::violations::ViolationDef;

/// One entry over the two shapes of one disagreement: an `Expires` that tells
/// the caches reading only it that the response is fresh for longer than the
/// directives tell every other cache.
///
/// A future `Expires` beside `no-cache`, `no-store` or a lifetime already
/// spent, and an `Expires` later than the instant `Date` and `max-age` name,
/// are the same message read two ways: caches that implement `Cache-Control`
/// use the directive, caches that do not use the field, and the second keep
/// reusing a response the first have stopped reusing. Same sender, same
/// repair, same loss — which of the two it was is the message's to say.
///
/// **The other direction is not reported, because it is what the precedence
/// is for.** RFC 2616 § 14.9.3, where `max-age` was made to override `Expires`,
/// gives the reason in so many words: an origin server can give an HTTP/1.1
/// cache a longer lifetime than an HTTP/1.0 cache, and many of the latter read
/// an `Expires` at or before `Date` as `no-cache`. RFC 9111 § 5.3 keeps the
/// precedence and the audience. An `Expires` already past, naming no instant,
/// or earlier than the directive's lifetime tells the older caches less, and
/// on a response varied by `Cookie` — which those caches cannot read either —
/// it is what keeps one user's page from the next. The entry asked for
/// agreement there, which is the repair that hands it to them.
///
/// **What "unspent" adds, and what every shape here answered without it: the
/// age the response arrived with.** `Date` plus `max-age` is where the directive
/// population stops calling a response fresh only when that response had spent
/// none of its lifetime yet. RFC 9111 § 4.2.3 floors `current_age` at the stated
/// `Age`, so an origin serving through a cache that stamps its own `Date` states
/// the lifetime that is *left*, and `Date` plus `max-age` minus `Age` is where
/// both populations meet. It is what a CDN in front of an origin ordinarily
/// writes — 3600 seconds of lifetime with 2805 of them already spent, and an
/// `Expires` 795 seconds out — and it was read as a response holding two
/// answers when it holds one. A lifetime the age had consumed entirely was read
/// the same way, as freshness no cache had.
///
/// **What no shape here is, and used to be: a value a recipient cannot read.**
/// The first shape was every `Expires` the parser refused, which put a spelling
/// in charge of the verdict. `Sun, 30 Aug 2026 00:27:20 UTC` beside `Date:
/// 00:17:20 GMT` and `max-age=600` is the same instant twice — spell the zone
/// `GMT` and this rule is silent — and it was reported as a response holding two
/// lifetimes. That the value is unreadable is true, and
/// [`EXPIRES_MALFORMED`](crate::violations::expires::EXPIRES_MALFORMED) is the
/// entry that says so. Whether the two fields *disagree* is a question about
/// what the sender wrote, and it is now asked of what the sender wrote.
///
/// **Beside `private` the line falls at `Date`, not at the directive's
/// lifetime.** The population the field is written for cannot read the
/// directive, so to it the response is shareable: an already-expired date is
/// the only way the sender has of keeping a shared cache of that age from
/// serving it to the next user, and any future one is a lifetime that cache
/// may share, however much shorter than the user's own it is. So a future
/// `Expires` beside `private` that is not the directive's own instant is
/// reported, and its message names that repair instead of agreement.
static DECLARED: &[&ViolationDef] = &[&EXPIRES_CONFLICTING];

/// If `Expires` and `Cache-Control` are both present, `Expires` should not promise the caches
/// that read only it more freshness than the directives give. `Cache-Control: max-age` /
/// `s-maxage` override `Expires` (RFC 9111 §5.3); this rule flags `max-age=0`, `no-cache` or
/// `no-store` with a future Expires, and an Expires later than `Date + max-age`.
pub struct ExpiresAndCacheControlConsistent;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9111_4_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("4.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-4.2",
    note: "Freshness and age calculations using `max-age`, `s-maxage`, and `Expires`",
};

impl RuleMeta for ExpiresAndCacheControlConsistent {
    fn id(&self) -> &'static str {
        "expires_and_cache_control_consistent"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "If a response includes both an `Expires` header and a `Cache-Control` freshness directive\n(such as `max-age`/`s-maxage`), `Cache-Control` takes precedence for every cache that\nimplements it, and `Expires` is read only by caches that do not (RFC 9111 §5.3). This rule\nflags an `Expires` that tells those caches the response is fresh for longer than the\ndirectives tell every other one: a future `Expires` beside `no-cache`, `no-store` or a\n`max-age` already spent, or an `Expires` later than `Date` plus `max-age`. Those caches\nthen keep reusing a response the sender has told everyone else to stop reusing.\n\nThe other direction is not flagged. An `Expires` already past, naming no instant (the\ncommon `Expires: 0` or `-1`), or earlier than `Date` plus `max-age` gives the older\ncaches a shorter lifetime than the newer ones, and that is what the precedence was\nwritten for: RFC 2616 §14.9.3 introduced it so that an origin server could give an\nHTTP/1.1 cache a longer lifetime than an HTTP/1.0 cache, many of which read an `Expires`\nat or before `Date` as `no-cache`. Beside `Vary`, which those caches cannot read either,\nit is what keeps them from serving one variant to every request. That an `Expires` names\nno instant is reported separately.\n\nA response no cache keeps is not asked. A method that defines no caching semantics, such as a\nCORS preflight's `OPTIONS`, and a `POST` answered without a `Content-Location` naming its target\nleave nothing for either kind of cache to reuse, so the two fields have nothing to disagree about.\n\nA `no-store` written beside `must-understand` is not read as one: RFC 9111 §5.2.2.3 has a\ncache that implements `must-understand` ignore it when it understands the status code, and\nkeep the response for the lifetime `Expires` states.\n\nThe comparison is made against the instant the sender wrote, not the one a recipient\ncan read: a value refused only for its spelling — a zone token of `UTC`, a weekday that\nis not the day its own date falls on — still names its instant, and naming the same\ninstant `Date` plus `max-age` names is agreement however it is spelled.\n\nThe lifetime a directive advertises is compared after the age the response arrived\nwith is taken off it. A response served out of a cache has spent part of its\n`max-age` already, and an origin behind such a cache commonly writes `Expires` as\nthe instant the lifetime actually runs out — `Date` plus `max-age` minus `Age` —\nwhich is agreement, not contradiction. A `max-age` the `Age` has consumed entirely\nis a response stale on arrival, exactly as `max-age=0` is.\n\nBeside `private`, the line falls at `Date`. The caches `Expires` is written for cannot\nread `private` either, so to them the response is shareable: an already-expired date is\nwhat keeps a shared one among them from storing a response meant for one user, and any\nfuture `Expires` that is not the directive's own instant is flagged, with a message\nasking for one at or before `Date` rather than for agreement."
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9111_5_3, RFC_9111_4_2]
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nDate: Wed, 21 Oct 2015 07:28:00 GMT\nCache-Control: max-age=3600\nExpires: Wed, 21 Oct 2015 08:28:00 GMT\n\n<...>",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nDate: Wed, 21 Oct 2015 07:28:00 GMT\nCache-Control: max-age=0\nExpires: Wed, 21 Oct 2015 08:28:00 GMT\n\n<...>",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nDate: Wed, 21 Oct 2015 07:28:00 GMT\nCache-Control: no-cache\nExpires: Wed, 21 Oct 2015 08:28:00 GMT\n\n<...>",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some(
                    "Served from a cache: 3600 seconds of lifetime with 2805 spent, and an Expires 795 seconds out. Both populations stop at 07:41:15",
                ),
                snippet: "HTTP/1.1 200 OK\nDate: Wed, 21 Oct 2015 07:28:00 GMT\nAge: 2805\nCache-Control: max-age=3600\nExpires: Wed, 21 Oct 2015 07:41:15 GMT\n\n<...>",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "An Age that has consumed the whole max-age is a response stale on arrival, so an Expires an hour out is freshness no cache has",
                ),
                snippet: "HTTP/1.1 200 OK\nDate: Wed, 21 Oct 2015 07:28:00 GMT\nAge: 900\nCache-Control: max-age=600\nExpires: Wed, 21 Oct 2015 08:28:00 GMT\n\n<...>",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some(
                    "Already expired for the caches that read only Expires, many of which take that as no-cache and none of which can read Vary, and fresh for fifteen minutes in every other",
                ),
                snippet: "HTTP/1.1 200 OK\nDate: Wed, 21 Oct 2015 07:28:00 GMT\nCache-Control: public, max-age=900\nExpires: Sun, 19 Nov 1978 05:00:00 GMT\nVary: Cookie\n\n<...>",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "Ten minutes for a cache reading the directive, four hours for one reading only Expires",
                ),
                snippet: "HTTP/1.1 200 OK\nDate: Wed, 21 Oct 2015 07:28:00 GMT\nCache-Control: public, max-age=600\nExpires: Wed, 21 Oct 2015 11:28:00 GMT\n\n<...>",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some(
                    "A private response already expired for the caches that cannot read `private`, and fresh for an hour in the user's own",
                ),
                snippet: "HTTP/1.1 200 OK\nDate: Wed, 21 Oct 2015 07:28:00 GMT\nCache-Control: private, max-age=3600\nExpires: Wed, 21 Oct 2015 07:28:00 GMT\n\n<...>",
            },
        ]
    }
}

impl Rule for ExpiresAndCacheControlConsistent {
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

            // What the two fields disagree about is how long caches go on
            // reusing the response, so a response no cache keeps has nothing to
            // disagree about: the caches that read only `Expires` reuse it no
            // more than the ones that read the directive. The method decides
            // that for every cache, a CORS preflight's `OPTIONS` among them.
            if crate::helpers::stored_response::method_keeps_it_from_every_cache(
                tx.request.method.as_str(),
                &resp.headers,
            ) {
                return None;
            }

            // Expires is an HTTP-date; the recipient parser owns the grammar.
            // cite(RFC 9111 § 5.3): "The Expires field value is an HTTP-date timestamp, as defined in Section 5.6.7 of [HTTP]."
            // An Expires that names no instant is not missing information: §5.3 assigns it a
            // meaning, so it is retained here (as already-expired) rather than returning early.
            // Reporting the *invalidity* itself still belongs to other rules; what this rule
            // does with it is compare the meaning against Cache-Control.
            let expires_raw =
                crate::helpers::headers::get_header_str(&resp.headers, "expires")?.trim();
            // Read twice, because two different questions are asked of the same
            // octets below. What a conforming recipient gets from the field is
            // what decides whether the message has to say the value is
            // unreadable; what the *sender* wrote is what decides whether the
            // two fields disagree, and this rule asks only the second. A zone
            // token spelled `UTC` is refused by a recipient keeping to § 5.6.7
            // (Chromium's reads it, as it reads `EDT` and a missing zone) and
            // names its instant to anyone reading it, so `Date` plus `max-age`
            // landing on that same instant is one lifetime written twice — and
            // reporting it as two was a verdict about the spelling.
            let readable_by_recipient: Option<jiff::Timestamp> =
                crate::http_date::header_timestamp(&resp.headers, "expires");
            let expires_meant: Option<jiff::Timestamp> =
                crate::http_date::intended_timestamp(expires_raw);

            // The Cache-Control directives this rule compares against Expires.
            // `max-age` is read directly rather than through
            // `get_cache_control_max_age`, which answers None when no-cache or
            // no-store is present alongside — right for a caller asking what
            // freshness was advertised, wrong for one asking what the two fields
            // *said*, which is the contradiction below.
            let mut cc_present = false;
            let mut cc_no_cache = false;
            let mut cc_no_store = false;
            let mut cc_private = false;
            // The value read, and the argument as written: the reader clamps a
            // value past 2^31 to 2^31, the shortest reading § 1.2.2 allows a
            // cache, and the sentence that needs the longest one reads the
            // digits again.
            let mut cc_max_age_read: Option<(i64, &str)> = None;
            // The joined value is held here because a directive borrows the
            // member it was parsed from, and it is read as octets so a bad
            // one no longer hides the directives written beside it.
            let lines = crate::helpers::cache_control::field_lines(&resp.headers);
            for directive in crate::helpers::cache_control::directives_in(&lines) {
                cc_present = true;
                if directive.is("no-cache") {
                    cc_no_cache = true;
                } else if directive.is("no-store") {
                    cc_no_store = true;
                } else if directive.is("private") {
                    cc_private = true;
                } else if directive.is("max-age") {
                    // Of several, the longest. Both arms below say something
                    // of *every* cache reading the directive — stale on
                    // arrival to every one, or every one stopped by a given
                    // instant — and a cache may use the first occurrence, or
                    // treat the response as stale, or (as some do) take the
                    // last; every one of those readings is at most the
                    // longest, so only the longest makes "every" true. This
                    // kept the last, and `max-age=600, max-age=0` was called
                    // stale on arrival to every cache while one using the
                    // first, as Chromium's does, holds it for ten minutes.
                    // That the values disagree is `caching_directive_interaction`'s.
                    // cite(RFC 9111 § 4.2.1): "When there is more than one value present for a given directive (e.g., two Expires header field lines or multiple Cache-Control: max-age directives), either the first occurrence should be used or the response should be considered stale."
                    cc_max_age_read = [
                        directive.delta_seconds().zip(directive.argument),
                        cc_max_age_read,
                    ]
                    .into_iter()
                    .flatten()
                    .max_by_key(|(seconds, _)| *seconds);
                }
            }
            let cc_max_age = cc_max_age_read.map(|(seconds, _)| seconds);
            let max_age_as_written = cc_max_age_read.map_or("0", |(_, written)| written);

            if !cc_present {
                return None;
            }

            // How much of the advertised lifetime the response had already
            // spent when it arrived. Every arm below asks whether the directive
            // population still calls this response fresh, and until this was
            // read every arm answered for a response that had spent none of it.
            // §4.2.3 floors `current_age` at the stated `Age`, so a lifetime at
            // or below that number is one no recipient has any of left — which
            // is `max-age=0` written in the other field, and the arms treat it
            // the same way.
            // cite(RFC 9111 § 4.2.3): "corrected_initial_age = max(apparent_age, corrected_age_value)"
            // cite(RFC 9111 § 4.2): "response_is_fresh = (freshness_lifetime > current_age)"
            let age = crate::helpers::cache_control::stated_age(&resp.headers);
            // Not fresh to any of them. `max-age` is the arm's field here as it
            // was when the test was `== Some(0)`: a zero is a lifetime the age
            // has spent before it started, and the generalisation is the same
            // sentence with the age put back in.
            //
            // A `no-store` beside `must-understand` makes nothing stale for the
            // caches that implement it: § 5.2.2.3 has them ignore the
            // `no-store` when they understand the status code, and the lifetime
            // they keep the response for is the one `Expires` states. The two
            // fields then address different caches and do not contradict.
            // cite(RFC 9111 § 5.2.2.3): "When a cache that implements the must-understand directive receives a response that includes it, the cache SHOULD ignore the no-store directive if it understands and implements the status code's caching requirements."
            let cc_no_store = cc_no_store
                && !crate::helpers::cache_control::has(&resp.headers, "must-understand");
            let cc_stale_on_arrival =
                cc_no_cache || cc_no_store || cc_max_age.is_some_and(|s| s <= age);

            // An `Expires` naming no instant tells the caches reading only it
            // that the response is already expired, which is less than any
            // directive tells the rest, and so is no finding of this entry:
            // RFC 2616 § 14.9.3 made `max-age` override `Expires` so that an
            // origin could give HTTP/1.1 caches a longer lifetime than HTTP/1.0
            // ones, and `Expires: 0` beside a lifetime is the oldest spelling of
            // it. That the value is unreadable is `expires_malformed`'s.
            // cite(RFC 9111 § 5.3): "A cache recipient MUST interpret invalid date formats, especially the value "0", as representing a time in the past (i.e., "already expired")."
            // cite(RFC 2616 § 14.9.3): "This rule allows an origin server to provide, for a given response, a longer expiration time to an HTTP/1.1 (or later) cache than to an HTTP/1.0 cache."
            let expires = expires_meant?;

            // Where the instant came out of a spelling no recipient reads, the
            // messages below name an instant that nothing downstream will ever
            // act on, and a reader who greps the response for it finds nothing.
            // The octets go with it.
            let as_written = match readable_by_recipient {
                Some(_) => String::new(),
                // Not "no recipient": the spellings that land here (`UTC`, an
                // RFC 5322 zone, a weekday its date contradicts) are read by a
                // lenient parser such as Chromium's, which takes a missing or
                // unknown zone as GMT. What is true of every one is the grammar.
                None => format!(
                    " — written '{expires_raw}', which no HTTP-date production derives, so a recipient keeping to RFC 9110 §5.6.7 finds no instant in it and only a lenient one reads the time named"
                ),
            };

            // The reference time is the origin's clock where it stated one, and
            // the time we saw the message where it did not.
            let date_ref =
                crate::http_date::header_timestamp(&resp.headers, "date").unwrap_or(tx.timestamp);

            // Expires and the Cache-Control freshness directives can disagree. The spec resolves
            // that by *precedence*, not by calling it an error — so flagging the disagreement is
            // this rule's misconfiguration heuristic, built on two facts: for max-age the
            // recipient MUST ignore Expires (§5.3), and the freshness calculation consults max-age
            // before Expires, stopping at the first match (§4.2.1). no-cache/no-store do not
            // "ignore Expires" — their contradiction with a future Expires is a pure heuristic
            // (recorded in the tracker).
            // cite(RFC 9111 § 5.3): "If a response includes a Cache-Control header field with the max-age directive (Section 5.2.2.1), a recipient MUST ignore the Expires header field."
            // cite(RFC 9111 § 4.2.1): "If the max-age response directive (Section 5.2.2.1) is present, use its value, or If the Expires response header field (Section 5.3) is present, use its value minus the value of the Date response header field"
            if cc_stale_on_arrival && expires > date_ref {
                // What the directive does for the caches that read it, said of
                // the directive the response wrote: `no-cache` and `no-store`
                // do not make a response stale, they ask for validation before
                // each reuse and for no storage at all, and only a spent
                // lifetime is a freshness the two populations disagree on.
                // cite(RFC 9111 § 5.2.2.4): "The no-cache response directive, in its unqualified form (without an argument), indicates that the response MUST NOT be used to satisfy any other request without forwarding it for validation and receiving a successful response; see Section 4.3."
                // cite(RFC 9111 § 5.2.2.5): "The no-store response directive indicates that a cache MUST NOT store any part of either the immediate request or the response and MUST NOT use the response to satisfy any other request."
                let (directive, does, so) = if cc_no_cache {
                    (
                        "no-cache".to_string(),
                        "has every cache that implements Cache-Control revalidate it before each reuse"
                            .to_string(),
                        "reuses unasked what every other cache asks about first (RFC 9111 \u{a7}5.2.2.4, \u{a7}5.3)",
                    )
                } else if cc_no_store {
                    (
                        "no-store".to_string(),
                        "keeps every cache that implements Cache-Control from storing it at all"
                            .to_string(),
                        "may store and reuse what no other cache keeps (RFC 9111 \u{a7}5.2.2.5, \u{a7}5.3)",
                    )
                } else {
                    (
                        if age > 0 {
                            format!("max-age={max_age_as_written}")
                        } else {
                            "max-age=0".to_string()
                        },
                        if age > 0 {
                            format!("the response's 'Age: {age}' has spent, leaving it stale on arrival for every cache that implements Cache-Control")
                        } else {
                            "makes it stale on arrival for every cache that implements Cache-Control"
                                .to_string()
                        },
                        "keeps reusing what every other cache revalidates (RFC 9111 \u{a7}4.2.1, \u{a7}5.3)",
                    )
                };
                let expires = lint_http_core::time::display(expires);
                return Some(ctx.report_with(&EXPIRES_CONFLICTING, format!(
                        "Expires {expires} tells a cache that reads only it that the response is fresh until then, beside a Cache-Control '{directive}' that {does}: that cache {so}{as_written}"
                    )));
            }

            // An `Expires` at or before `Date` beside a lifetime the directive
            // still holds is the other direction, and the one the precedence
            // was written for: the caches that read only the field are told the
            // response is stale on arrival, which many of them read as
            // `no-cache`, and the rest are told the lifetime. Beside `Vary`,
            // which those caches cannot read either, it is what keeps them from
            // serving one variant to every request; beside `private` it is what
            // keeps one user's response from the next (RFC 9111 § 5.2.2.7). And
            // beside a lifetime already spent it is one answer written twice.
            // So nothing at or before `Date` is reported, and only a future
            // `Expires` is left for the distance below.
            // cite(RFC 9111 § 5.3): "In both these cases, the value in Expires is only intended for recipients that have not yet implemented the Cache-Control header field."
            // cite(RFC 2616 § 14.9.3): "Many HTTP/1.0 cache implementations will treat an Expires value that is less than or equal to the response Date value as being equivalent to the Cache-Control response directive "no-cache"."
            if expires <= date_ref {
                return None;
            }

            // A future `Expires` beside a lifetime the directive still holds:
            // the arm above has returned for every lifetime already spent, so
            // `max-age` is unspent wherever it is read here. No requirement
            // makes `Expires` equal `Date + max-age` — they are alternatives
            // and max-age wins (§4.2.1/§5.3) — so this is a heuristic with a
            // 1-second formatting/rounding leeway, and it asks one thing: does
            // the field keep the caches that read only it reusing the response
            // after every other cache has stopped?
            if resp.headers.contains_key("date") {
                if let Some(max_age) = cc_max_age {
                    // Two instants, because `Date` has two readings and the
                    // message does not say which one it was written under.
                    // Where `Date` is when the origin generated the response,
                    // the directive population goes stale at `Date + max-age`
                    // and the age is the time since. Where it is when the cache
                    // in front served this copy — which is what an `Age` beside
                    // a `Date` at the observed instant means — the lifetime left
                    // is what has not been spent, and the two populations meet
                    // at `Date + max-age - Age`. An `Expires` landing on either
                    // is one lifetime written twice. One later than both tells
                    // the older caches more under either reading; one between
                    // them tells them more under one reading and less under the
                    // other, and is not certainly the direction reported here.
                    // cite(RFC 9111 § 4.2.3): "apparent_age = max(0, response_time - date_value)"
                    //
                    // A sum past the last instant a timestamp holds is no
                    // instant, and no `Expires` is later than it: nothing is
                    // said, where the `+` panicked on a `Date` late in 9999.
                    let expected = date_ref
                        .checked_add(jiff::SignedDuration::from_secs(max_age))
                        .ok()?;
                    let expected_after_age = date_ref
                        .checked_add(jiff::SignedDuration::from_secs(max_age.saturating_sub(age)))
                        .ok()?;
                    let longest =
                        longest_reading_ends(date_ref, expected, max_age, max_age_as_written);
                    // Allow a small leeway (1 second) for formatting/rounding differences
                    let later = longest
                        .is_some_and(|longest| expires.duration_since(longest).as_secs() > 1);
                    let on_neither = expected.duration_since(expires).as_secs().abs() > 1
                        && expected_after_age.duration_since(expires).as_secs().abs() > 1;
                    // Beside `private` the line is `Date`, which every future
                    // `Expires` has crossed: a cache that cannot read the
                    // directive may share the response until then, however much
                    // shorter that is than the user's own lifetime. Agreement
                    // is still not reported, and neither usual repair is safe —
                    // agreement hands that cache the user's lifetime, and
                    // without the field it may compute one heuristically.
                    if cc_private && on_neither {
                        return Some(ctx.report_with(&EXPIRES_CONFLICTING, format!(
                                "Expires {} is a future instant beside private and max-age={}, and a cache that reads only Expires cannot read `private` and may share the response until then — write Expires at or before Date (RFC 9111 §5.3){}",
                                lint_http_core::time::display(expires),
                                max_age_as_written,
                                as_written
                            )));
                    }
                    if let Some(expected) = longest.filter(|_| !cc_private && later) {
                        let spent = expected
                            .checked_sub(jiff::SignedDuration::from_secs(age))
                            .ok()
                            .filter(|_| age > 0)
                            .map(|left| {
                                format!(
                                    ", and later still than the {} left once the Age: {age} it arrived with is taken off",
                                    lint_http_core::time::display(left)
                                )
                            })
                            .unwrap_or_default();
                        return Some(ctx.report_with(&EXPIRES_CONFLICTING, format!(
                                "Expires {} is later than the {} that Date + max-age={} names{}, so a cache that reads only Expires keeps reusing the response after every cache reading the directive has stopped — write Expires no later than {} (RFC 9111 §5.3){}",
                                lint_http_core::time::display(expires),
                                lint_http_core::time::display(expected),
                                max_age_as_written,
                                spent,
                                lint_http_core::time::display(expected),
                                as_written
                            )));
                    }
                }
            }

            None
        };
        Vec::from_iter(finding())
    }
}

/// The instant at which every cache reading `max-age` has stopped reusing
/// the response: `expected`, `Date` plus the value read, unless the reader
/// clamped it.
///
/// "Every cache reading the directive has stopped" is said at the longest
/// lifetime any of them reads, and that is the digits as written: § 1.2.2 has
/// a cache clamp only a value it cannot represent, to 2^31 or to the largest
/// it can, and one holding a 64-bit count keeps 9999999999999. Where no
/// instant holds the digits there is no `Expires` later than them, and `None`
/// says so.
// cite(RFC 9111 § 1.2.2): "If a cache receives a delta-seconds value greater than the greatest integer it can represent, or if any of its subsequent calculations overflows, the cache MUST consider the value to be 2147483648"
fn longest_reading_ends(
    date: jiff::Timestamp,
    expected: jiff::Timestamp,
    max_age: i64,
    written: &str,
) -> Option<jiff::Timestamp> {
    if max_age != crate::helpers::cache_control::DELTA_SECONDS_CAP {
        return Some(expected);
    }
    let digits = written.trim_matches('"').parse::<i64>().ok()?;
    date.checked_add(jiff::SignedDuration::from_secs(digits))
        .ok()
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ExpiresAndCacheControlConsistent;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::make_test_transaction_with_response;
    use rstest::rstest;

    #[rstest]
    #[case(Some(("cache-control","max-age=3600")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","Wed, 21 Oct 2015 08:28:00 GMT")), false)]
    #[case(Some(("cache-control","max-age=0")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","Wed, 21 Oct 2015 07:29:00 GMT")), true)]
    #[case(Some(("cache-control","no-cache")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","Wed, 21 Oct 2015 08:28:00 GMT")), true)]
    // A past `Expires` beside an unspent lifetime tells the caches reading only
    // it less than the directive tells the rest: RFC 2616 § 14.9.3's reason for
    // the precedence, and no finding.
    #[case(Some(("cache-control","max-age=60")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","Wed, 21 Oct 2015 07:27:00 GMT")), false)]
    // An invalid Expires means "already expired", which is the same direction —
    // `0` is the classic idiom. That it is invalid is another entry's.
    #[case(Some(("cache-control","max-age=3600")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","0")), false)]
    #[case(Some(("cache-control","s-maxage=3600")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","not-a-date")), false)]
    // Earlier than the directive's lifetime but still in the future: shorter
    // for the older caches, and silent; later is the finding.
    #[case(Some(("cache-control","max-age=3600")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","Wed, 21 Oct 2015 07:58:00 GMT")), false)]
    #[case(Some(("cache-control","max-age=3600")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","Wed, 21 Oct 2015 08:58:00 GMT")), true)]
    // ... but agrees with directives that already deny reuse, so those stay quiet.
    #[case(Some(("cache-control","no-store")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","0")), false)]
    // `no-store` beside `must-understand` binds only caches that do not implement
    // it (RFC 9111 § 5.2.2.3); to those that do, `Expires` is the lifetime.
    #[case(Some(("cache-control","must-understand, no-store")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","Wed, 21 Oct 2015 08:28:00 GMT")), false)]
    #[case(Some(("cache-control","no-store")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","Wed, 21 Oct 2015 08:28:00 GMT")), true)]
    #[case(Some(("cache-control","must-understand, no-store, no-cache")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","Wed, 21 Oct 2015 08:28:00 GMT")), true)]
    #[case(Some(("cache-control","max-age=0")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","0")), false)]
    // The same agreement written so a recipient can read it. `max-age=0` says stale on arrival to
    // a cache that implements the directive and a date already past says stale on arrival to the
    // one that does not, however far back it is written, so the distance from `Date` + 0 is not a
    // second answer. The epoch is the idiom; the second row is the day before the message.
    #[case(Some(("cache-control","max-age=0")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","Thu, 01 Jan 1970 00:00:00 GMT")), false)]
    #[case(Some(("cache-control","no-cache, no-store, max-age=0")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","Tue, 20 Oct 2015 07:28:00 GMT")), false)]
    // A positive max-age keeps the arm: here the two name different futures, and which one a cache
    // believes depends on whether it reads the directive.
    #[case(Some(("cache-control","max-age=600")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","Wed, 21 Oct 2015 08:28:00 GMT")), true)]
    // A spelling no recipient reads, naming the instant `Date` + `max-age` names. The
    // sender wrote one lifetime and misspelled the zone token; write `GMT` and the row
    // above it is the same response. Three spellings, one instant: the zone token in no
    // grammar at all, the mail production's own numeric offset, and a weekday that is not
    // the day its own date falls on (the twenty-first of October 2015 was a Wednesday).
    #[case(Some(("cache-control","max-age=600")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","Wed, 21 Oct 2015 07:38:00 UTC")), false)]
    #[case(Some(("cache-control","max-age=600")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","Wed, 21 Oct 2015 09:38:00 +0200")), false)]
    #[case(Some(("cache-control","max-age=600")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","Tue, 21 Oct 2015 07:38:00 GMT")), false)]
    // Unreadable is not the verdict either way: the same zone token on an instant an hour
    // out is the disagreement the entry is for, and it is the hour that says so.
    #[case(Some(("cache-control","max-age=600")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","Wed, 21 Oct 2015 08:28:00 UTC")), true)]
    // What names no instant is untouched by any of it. `-1` is not a timestamp with a
    // misspelling in it, it is a sender asking the caches that read only `Expires` for
    // stale-on-arrival beside a directive giving every other cache ten minutes, which is
    // the instruction the precedence exists to carry.
    #[case(Some(("cache-control","max-age=600")), Some(("date","Wed, 21 Oct 2015 07:28:00 GMT")), Some(("expires","-1")), false)]
    fn expires_and_cache_control_cases(
        #[case] cc: Option<(&str, &str)>,
        #[case] date: Option<(&str, &str)>,
        #[case] expires: Option<(&str, &str)>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let mut headers = Vec::new();
        if let Some(h) = cc {
            headers.push(h);
        }
        if let Some(d) = date {
            headers.push(d);
        }
        if let Some(e) = expires {
            headers.push(e);
        }

        let tx = make_test_transaction_with_response(200, &headers);
        let rule = ExpiresAndCacheControlConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(v.is_some(), "expected violation for headers={:?}", headers);
        } else {
            assert!(
                v.is_none(),
                "unexpected violation: {:?} for headers={:?}",
                v,
                headers
            );
        }
        Ok(())
    }

    /// The age a response arrived with, in each arm that asks whether the
    /// directive population still calls it fresh.
    ///
    /// `Date` is the same instant in every row and `Age` is what moves, so a
    /// verdict that changes between two rows here changed because of the age
    /// and nothing else.
    #[rstest]
    // The lifetime is 3600 seconds and 2805 of them are spent, so a cache
    // reading the directive has 795 left and a cache reading the field is told
    // 795. One instant, named twice. Read off www.iana.org.
    #[case(&[("cache-control","public, max-age=3600"),("age","2805"),("date","Sun, 30 Aug 2026 00:03:31 GMT"),("expires","Sun, 30 Aug 2026 00:16:46 GMT")], false)]
    // The same response with no age behind it: now the directive says an hour
    // and the field says thirteen minutes, which tells the older caches less.
    #[case(&[("cache-control","public, max-age=3600"),("date","Sun, 30 Aug 2026 00:03:31 GMT"),("expires","Sun, 30 Aug 2026 00:16:46 GMT")], false)]
    // And the reading the age does not license: `Date` plus the whole lifetime
    // is still an instant the two can meet at, so a response served with an age
    // it has not spent is silent on the arithmetic it was already silent on.
    #[case(&[("cache-control","public, max-age=3600"),("age","2805"),("date","Sun, 30 Aug 2026 00:03:31 GMT"),("expires","Sun, 30 Aug 2026 01:03:31 GMT")], false)]
    // Neither instant. The lifetime is ten minutes however the age is read, and
    // the field names four hours. Read off www.rfc-editor.org.
    #[case(&[("cache-control","public, max-age=600"),("age","1012"),("date","Sun, 30 Aug 2026 01:20:10 GMT"),("expires","Sun, 30 Aug 2026 05:20:10 GMT")], true)]
    // A lifetime the age has spent entirely is a response stale on arrival to
    // every cache, which is what `max-age=0` says and is already silent beside
    // a past `Expires`. Distance between two past instants is not two answers.
    #[case(&[("cache-control","max-age=600"),("age","623"),("date","Sun, 30 Aug 2026 01:44:55 GMT"),("expires","Sat, 29 Aug 2026 22:10:03 GMT")], false)]
    // One second of it left: the field says the response went stale yesterday
    // and the directive says it has not, which tells the older caches less.
    #[case(&[("cache-control","max-age=600"),("age","599"),("date","Sun, 30 Aug 2026 01:44:55 GMT"),("expires","Sat, 29 Aug 2026 22:10:03 GMT")], false)]
    // Between the two instants `Date` gives: later than the lifetime left after
    // the age, earlier than `Date + max-age`. More under one reading and less
    // under the other is not certainly more.
    #[case(&[("cache-control","max-age=3600"),("age","1800"),("date","Sun, 30 Aug 2026 00:00:00 GMT"),("expires","Sun, 30 Aug 2026 00:45:00 GMT")], false)]
    // A spent lifetime is not fresh, so a *future* `Expires` beside it is the
    // disagreement the non-fresh arm names — the arm that until now only knew
    // the lifetime written as a zero.
    #[case(&[("cache-control","max-age=600"),("age","900"),("date","Sun, 30 Aug 2026 01:20:10 GMT"),("expires","Sun, 30 Aug 2026 02:20:10 GMT")], true)]
    // An `Expires` naming no instant is already-expired, and a lifetime the age
    // has spent agrees with it; with the age dropped, or beside an unspent
    // `s-maxage`, it tells the older caches less. None is a finding.
    #[case(&[("cache-control","max-age=600"),("age","900"),("date","Sun, 30 Aug 2026 01:20:10 GMT"),("expires","-1")], false)]
    #[case(&[("cache-control","max-age=600"),("date","Sun, 30 Aug 2026 01:20:10 GMT"),("expires","-1")], false)]
    #[case(&[("cache-control","max-age=600, s-maxage=7200"),("age","900"),("date","Sun, 30 Aug 2026 01:20:10 GMT"),("expires","-1")], false)]
    // An `Age` outside `delta-seconds` states nothing about elapsed time, so it
    // is read as no age rather than as some other number: the verdict is the
    // one the response would get with the field absent. With `Age: 900` the
    // lifetime is spent and a future `Expires` beside it is the finding; read
    // as no age, ten minutes beside five is the shorter direction.
    #[case(&[("cache-control","max-age=600"),("age","900"),("date","Sun, 30 Aug 2026 01:20:10 GMT"),("expires","Sun, 30 Aug 2026 01:25:10 GMT")], true)]
    #[case(&[("cache-control","max-age=600"),("age","not-a-number"),("date","Sun, 30 Aug 2026 01:20:10 GMT"),("expires","Sun, 30 Aug 2026 01:25:10 GMT")], false)]
    fn age_is_part_of_the_lifetime_already_spent(
        #[case] headers: &[(&str, &str)],
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let tx = make_test_transaction_with_response(200, headers);
        let rule = ExpiresAndCacheControlConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            v.is_some(),
            expect_violation,
            "headers={headers:?} gave {v:?}"
        );
        Ok(())
    }

    /// The sentence says what the directive does for the caches that read it:
    /// `no-cache` asks for validation and `no-store` for no storage, neither
    /// makes a response stale, and only a spent lifetime is one.
    #[rstest]
    #[case("no-cache", &["'no-cache'", "revalidate it before each reuse", "\u{a7}5.2.2.4"])]
    #[case("no-store", &["'no-store'", "from storing it at all", "\u{a7}5.2.2.5"])]
    #[case("max-age=0", &["'max-age=0'", "stale on arrival", "\u{a7}4.2.1"])]
    fn the_sentence_names_what_the_directive_does(#[case] cc: &str, #[case] said: &[&str]) {
        let tx = make_test_transaction_with_response(
            200,
            &[
                ("cache-control", cc),
                ("date", "Sun, 30 Aug 2026 01:00:00 GMT"),
                ("expires", "Sun, 30 Aug 2026 02:00:00 GMT"),
            ],
        );
        let v = crate::test_helpers::run_rule(
            &ExpiresAndCacheControlConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "expires_and_cache_control_consistent",
            ]),
        )
        .expect("a finding");
        for s in said {
            assert!(v.message.contains(s), "{s:?} not in {}", v.message);
        }
        assert!(!v.message.contains("non-fresh"), "{}", v.message);
    }

    /// A lifetime past 2^31 is clamped only by a cache that cannot hold it
    /// (RFC 9111 § 1.2.2); one that can keeps the digits, so "after every
    /// cache reading the directive has stopped" is said only past `Date +` the
    /// digits as written. Twelve digits reach past the last instant a
    /// timestamp holds (thirteen panicked once), and an `Expires` in 2100 is
    /// earlier than them: nothing is said. `max-age=3000000000` ends in 2121,
    /// past the clamp's 2094: an `Expires` in 2100 is between the two readings
    /// and draws nothing, one in 2200 is later than both and names the digits.
    #[rstest]
    #[case("9999999999999", "Fri, 01 Jan 2100 00:00:00 GMT", None)]
    #[case("9223372036854775807", "Fri, 01 Jan 2100 00:00:00 GMT", None)]
    #[case("99999999999999999999", "Fri, 01 Jan 2100 00:00:00 GMT", None)]
    #[case("\"9999999999999\"", "Fri, 01 Jan 2100 00:00:00 GMT", None)]
    #[case("3000000000", "Fri, 01 Jan 2100 00:00:00 GMT", None)]
    #[case(
        "3000000000",
        "Wed, 01 Jan 2200 00:00:00 GMT",
        Some("later than the 2121-")
    )]
    #[case(
        "2147483648",
        "Wed, 01 Jan 2200 00:00:00 GMT",
        Some("later than the 2094-")
    )]
    fn a_lifetime_past_the_clamp_is_the_digits_to_a_cache_that_holds_them(
        #[case] max_age: &str,
        #[case] expires: &str,
        #[case] said: Option<&str>,
    ) {
        let cc = format!("max-age={max_age}");
        let tx = make_test_transaction_with_response(
            200,
            &[
                ("cache-control", cc.as_str()),
                ("date", "Sat, 26 Sep 2026 10:00:00 GMT"),
                ("expires", expires),
            ],
        );
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let v = crate::test_helpers::run_rule(
            &ExpiresAndCacheControlConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        match said {
            None => assert!(v.is_none(), "{v:?}"),
            Some(said) => {
                let v = v.expect("an Expires later than every reading");
                assert!(v.message.contains(&cc), "{}", v.message);
                assert!(v.message.contains(said), "{}", v.message);
                assert!(!v.message.contains("reads as 2147483648"), "{}", v.message);
            }
        }
    }

    /// Of several `max-age` directives, the longest: a cache may take the
    /// first, the last, or call the response stale, and "every cache" is
    /// true only of the longest of those. Read off a counted response that
    /// wrote `max-age=30, …, max-age=600` beside `Expires` = `Date` + 600.
    #[rstest]
    #[case(
        "max-age=30, no-transform, max-age=600",
        "Fri, 06 Nov 2026 22:28:46 GMT",
        None
    )]
    #[case("max-age=600, max-age=30", "Fri, 06 Nov 2026 22:28:46 GMT", None)]
    #[case("max-age=600, max-age=0", "Fri, 06 Nov 2026 22:28:46 GMT", None)]
    #[case("max-age=0, max-age=600", "Fri, 06 Nov 2026 22:28:46 GMT", None)]
    #[case(
        "max-age=600, max-age=30",
        "Fri, 06 Nov 2026 23:18:46 GMT",
        Some("max-age=600 names")
    )]
    fn of_several_max_ages_every_cache_has_stopped_by_the_longest(
        #[case] cc: &str,
        #[case] expires: &str,
        #[case] said: Option<&str>,
    ) {
        let tx = make_test_transaction_with_response(
            200,
            &[
                ("cache-control", cc),
                ("date", "Fri, 06 Nov 2026 22:18:46 GMT"),
                ("expires", expires),
            ],
        );
        let v = crate::test_helpers::run_rule(
            &ExpiresAndCacheControlConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "expires_and_cache_control_consistent",
            ]),
        );
        match said {
            None => assert!(v.is_none(), "{v:?}"),
            Some(said) => {
                let v = v.expect("an Expires later than the longest");
                assert!(v.message.contains(said), "{}", v.message);
            }
        }
    }

    /// `private` beside an `Expires` its own audience reads as already
    /// expired: one instruction per population, not two lifetimes.
    ///
    /// The future-`Expires` rows are the other half: a decline that reached
    /// them would silence the disagreement that hands a cache unable to read
    /// `private` a lifetime it may share, and beside `private` that holds of a
    /// future `Expires` shorter than the directive's lifetime too.
    #[rstest]
    // Read off pagead2.googlesyndication.com: `Expires` is `Date`.
    #[case(&[("cache-control","private, max-age=3600, stale-while-revalidate=3600"),("date","Sun, 30 Aug 2026 00:03:39 GMT"),("expires","Sun, 30 Aug 2026 00:03:39 GMT")], false)]
    #[case(&[("cache-control","private, max-age=3600"),("date","Sun, 30 Aug 2026 00:03:39 GMT"),("expires","Thu, 01 Jan 1970 00:00:00 GMT")], false)]
    #[case(&[("cache-control","private, max-age=3600"),("date","Sun, 30 Aug 2026 00:03:39 GMT"),("expires","0")], false)]
    #[case(&[("cache-control","max-age=3600, PRIVATE"),("date","Sun, 30 Aug 2026 00:03:39 GMT"),("expires","-1")], false)]
    // The qualified form names fields that cache cannot read the names of.
    #[case(&[("cache-control","private=\"set-cookie\", max-age=3600"),("date","Sun, 30 Aug 2026 00:03:39 GMT"),("expires","0")], false)]
    #[case(&[("cache-control","public, max-age=3600"),("date","Sun, 30 Aug 2026 00:03:39 GMT"),("expires","Sun, 30 Aug 2026 00:03:39 GMT")], false)]
    #[case(&[("cache-control","private, max-age=3600"),("date","Sun, 30 Aug 2026 00:03:39 GMT"),("expires","Sun, 30 Aug 2026 03:03:39 GMT")], true)]
    #[case(&[("cache-control","private, max-age=3600"),("date","Sun, 30 Aug 2026 00:03:39 GMT"),("expires","Sun, 30 Aug 2026 00:33:39 GMT")], true)]
    #[case(&[("cache-control","public, max-age=3600"),("date","Sun, 30 Aug 2026 00:03:39 GMT"),("expires","Sun, 30 Aug 2026 00:33:39 GMT")], false)]
    #[case(&[("cache-control","private, no-cache"),("date","Sun, 30 Aug 2026 00:03:39 GMT"),("expires","Sun, 30 Aug 2026 03:03:39 GMT")], true)]
    // Agreement is still agreement.
    #[case(&[("cache-control","private, max-age=3600"),("date","Sun, 30 Aug 2026 00:03:39 GMT"),("expires","Sun, 30 Aug 2026 01:03:39 GMT")], false)]
    fn an_expired_expires_is_the_answer_private_gives_an_older_cache(
        #[case] headers: &[(&str, &str)],
        #[case] expect_violation: bool,
    ) {
        let tx = make_test_transaction_with_response(200, headers);
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let v = crate::test_helpers::run_rule(
            &ExpiresAndCacheControlConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            v.is_some(),
            expect_violation,
            "headers={headers:?} gave {v:?}"
        );
    }

    /// `Date + max-age` past the last instant a timestamp holds is no instant,
    /// and no `Expires` is later than it: nothing is said, where the sum
    /// panicked on a `Date` late in 9999. The same with an `Age` taken off,
    /// and with digits wider than the clamp.
    #[rstest]
    #[case("max-age=3600", None)]
    #[case("max-age=3600", Some("100"))]
    #[case("max-age=9999999999999", Some("100"))]
    fn a_lifetime_past_the_calendar_says_nothing(#[case] cc: &str, #[case] age: Option<&str>) {
        let mut headers = vec![
            ("cache-control", cc),
            ("date", "Fri, 31 Dec 9999 23:00:00 GMT"),
            ("expires", "Fri, 31 Dec 9999 23:59:59 GMT"),
        ];
        headers.extend(age.map(|a| ("age", a)));
        let tx = make_test_transaction_with_response(200, &headers);
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let found = crate::test_helpers::run_rule(
            &ExpiresAndCacheControlConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(found.is_none(), "{found:?}");
    }

    /// Beside `private`, both of the usual repairs expose the response to a
    /// cache that cannot read the directive, so the finding names the one
    /// that does not.
    #[test]
    fn a_private_disagreement_names_the_repair_that_keeps_it_private() {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let run = |cc: &'static str| {
            let tx = make_test_transaction_with_response(
                200,
                &[
                    ("cache-control", cc),
                    ("date", "Sun, 30 Aug 2026 00:03:39 GMT"),
                    ("expires", "Sun, 30 Aug 2026 03:03:39 GMT"),
                ],
            );
            crate::test_helpers::run_rule(
                &ExpiresAndCacheControlConsistent,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            )
            .expect("a finding")
            .message
        };
        let private = run("private, max-age=3600");
        assert!(private.contains("at or before Date"), "{private}");
        assert!(!private.contains("no later than"), "{private}");
        let public = run("public, max-age=3600");
        assert!(
            public.contains("no later than 2026-08-30 01:03:39 UTC"),
            "{public}"
        );
        assert!(!public.contains("at or before Date"), "{public}");
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "expires_and_cache_control_consistent");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    #[test]
    /// `s-maxage` alone gives shared caches their own lifetime, and the
    /// private caches reading the past `Expires` beside it are told less:
    /// a lifetime for shared caches apart from the rest is what the directive
    /// is for.
    fn cache_control_s_maxage_positive_and_expires_in_past_is_not_reported() -> anyhow::Result<()> {
        let tx = make_test_transaction_with_response(
            200,
            &[
                ("cache-control", "s-maxage=60"),
                ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
                ("expires", "Wed, 21 Oct 2015 07:27:00 GMT"),
            ],
        );
        let rule = ExpiresAndCacheControlConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none(), "{v:?}");
        Ok(())
    }

    #[test]
    fn invalid_expires_beside_max_age_is_the_older_caches_shorter_lifetime() -> anyhow::Result<()> {
        let tx = make_test_transaction_with_response(
            200,
            &[("cache-control", "max-age=60"), ("expires", "not-a-date")],
        );
        let rule = ExpiresAndCacheControlConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        // Reporting the invalidity itself is another rule's job, and its *meaning*
        // is fixed by §5.3 — already expired — which tells the caches reading only
        // `Expires` less than max-age=60 tells the rest: RFC 2616 § 14.9.3's reason
        // for the precedence, not a contradiction.
        assert!(v.is_none(), "{v:?}");
        Ok(())
    }

    #[test]
    fn max_age_and_expires_within_leeway_is_ok() -> anyhow::Result<()> {
        let tx = make_test_transaction_with_response(
            200,
            &[
                ("cache-control", "max-age=3600"),
                ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
                ("expires", "Wed, 21 Oct 2015 08:28:01 GMT"),
            ],
        );
        let rule = ExpiresAndCacheControlConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
        Ok(())
    }

    #[test]
    fn non_utf8_cache_control_is_ignored() -> anyhow::Result<()> {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;
        let mut tx = make_test_transaction_with_response(200, &[]);
        let mut hm = HeaderMap::new();
        let bad = HeaderValue::from_bytes(&[0xff]).unwrap();
        hm.insert("cache-control", bad);
        hm.insert(
            "expires",
            HeaderValue::from_static("Wed, 21 Oct 2015 08:28:00 GMT"),
        );
        tx.response.as_mut().unwrap().headers = hm;
        let rule = ExpiresAndCacheControlConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        // non-UTF8 cache-control means cc_present stays false -> no violation
        assert!(v.is_none());
        Ok(())
    }

    #[test]
    fn max_age_malformed_is_ignored_and_no_violation() -> anyhow::Result<()> {
        let tx = make_test_transaction_with_response(
            200,
            &[
                ("cache-control", "max-age=abc"),
                ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
                ("expires", "Wed, 21 Oct 2015 08:28:00 GMT"),
            ],
        );
        let rule = ExpiresAndCacheControlConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
        Ok(())
    }

    #[test]
    fn missing_date_header_uses_now_and_reports_violation_for_no_cache_future_expires(
    ) -> anyhow::Result<()> {
        // Use a far-future Expires so comparison with jiff::Timestamp::now() is predictable. Build the
        // RFC1123 string from a civil date so weekday matches and parsing succeeds.
        let dt = lint_http_core::time::from_utc(jiff::civil::date(2125, 10, 21).at(8, 28, 0, 0))
            .unwrap();
        let expires = dt.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string();
        let tx = make_test_transaction_with_response(
            200,
            &[("cache-control", "no-cache"), ("expires", &expires)],
        );
        let rule = ExpiresAndCacheControlConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some(), "got {:?}", v);
        Ok(())
    }

    #[test]
    fn needs_a_response() {
        let rule = ExpiresAndCacheControlConsistent;
        assert!(!rule.needs_response());
    }

    #[test]
    fn parse_far_future_expires_works() -> anyhow::Result<()> {
        // Build a valid RFC1123 date far in the future so parsing is predictable
        let dt = lint_http_core::time::from_utc(jiff::civil::date(2125, 10, 21).at(8, 28, 0, 0))
            .unwrap();
        let s = dt.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string();
        let parsed = crate::http_date::parse_http_date_to_datetime(&s)?;
        assert_eq!(lint_http_core::time::utc(parsed).year(), 2125);
        Ok(())
    }

    #[test]
    fn max_age_and_expires_mismatch_reports_violation() -> anyhow::Result<()> {
        // Date 07:28:00, max-age=3600, Expires 08:28:10 (10 seconds later) => violation
        let tx = make_test_transaction_with_response(
            200,
            &[
                ("cache-control", "max-age=3600"),
                ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
                ("expires", "Wed, 21 Oct 2015 08:28:10 GMT"),
            ],
        );
        let rule = ExpiresAndCacheControlConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        Ok(())
    }

    /// The disagreement is over how long caches reuse the response, so where
    /// the method keeps it from every cache there is none: an `OPTIONS` or a
    /// `DELETE`, and a `POST` answered without a `Content-Location`. A `POST`
    /// answered with one may be kept, and a `GET` is.
    #[rstest]
    #[case("OPTIONS", None, false)]
    #[case("DELETE", None, false)]
    #[case("POST", None, false)]
    #[case("POST", Some("/created"), true)]
    #[case("GET", None, true)]
    #[case("HEAD", None, true)]
    fn a_response_no_cache_keeps_has_no_lifetime_to_disagree_over(
        #[case] method: &str,
        #[case] content_location: Option<&str>,
        #[case] reported: bool,
    ) {
        let mut fields = vec![
            ("cache-control", "max-age=3600"),
            ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("expires", "Wed, 22 Oct 2015 07:28:00 GMT"),
        ];
        if let Some(location) = content_location {
            fields.push(("content-location", location));
        }
        let mut tx = make_test_transaction_with_response(200, &fields);
        tx.request.method = method.to_string();
        let v = crate::test_helpers::run_rule(
            &ExpiresAndCacheControlConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "expires_and_cache_control_consistent",
            ]),
        );
        assert_eq!(
            v.is_some(),
            reported,
            "{method} {content_location:?}: {v:?}"
        );
    }

    #[test]
    fn no_store_and_future_expires_reports_violation() -> anyhow::Result<()> {
        // Use far future to avoid flakiness
        let dt = lint_http_core::time::from_utc(jiff::civil::date(2125, 10, 21).at(8, 28, 0, 0))
            .unwrap();
        let expires = dt.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string();
        let tx = make_test_transaction_with_response(
            200,
            &[("cache-control", "no-store"), ("expires", &expires)],
        );
        let rule = ExpiresAndCacheControlConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        Ok(())
    }

    #[test]
    fn multiple_cache_control_header_fields_combined_reports_violation() -> anyhow::Result<()> {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;
        let mut tx = make_test_transaction_with_response(200, &[]);
        let mut hm = HeaderMap::new();
        // two cache-control header fields appended: one is no-cache which should trigger violation
        hm.append("cache-control", HeaderValue::from_static("public"));
        hm.append("cache-control", HeaderValue::from_static("no-cache"));
        let dt = lint_http_core::time::from_utc(jiff::civil::date(2125, 10, 21).at(8, 28, 0, 0))
            .unwrap();
        let expires_s = dt.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string();
        hm.insert("expires", HeaderValue::from_str(&expires_s).unwrap());
        tx.response.as_mut().unwrap().headers = hm;
        // Sanity-check the headers we just built; ensure both cache-control header fields are present
        let hm_ref = &tx.response.as_ref().unwrap().headers;
        let cc_vals: Vec<_> = hm_ref
            .get_all("cache-control")
            .iter()
            .map(|hv| hv.to_str().ok().map(|s| s.to_string()))
            .collect();
        assert_eq!(
            cc_vals.len(),
            2,
            "expected two cache-control header fields, got {:?}",
            cc_vals
        );
        // Expires should parse as a valid HTTP date
        assert!(hm_ref
            .get_all("expires")
            .iter()
            .next()
            .and_then(|hv| hv.to_str().ok())
            .is_some());

        // Re-parse Cache-Control here like the rule does and assert we detect `no-cache`
        let mut cc_no_cache = false;
        let mut cc_present = false;
        for hv in hm_ref.get_all("cache-control").iter() {
            if let Ok(s) = hv.to_str() {
                cc_present = true;
                for part in s.split(',') {
                    let p = part.trim();
                    if p.is_empty() {
                        continue;
                    }
                    let mut it = p.splitn(2, '=');
                    let name = it.next().unwrap().trim().to_ascii_lowercase();
                    if name.as_str() == "no-cache" {
                        cc_no_cache = true;
                    }
                }
            }
        }
        assert!(cc_present, "expected cache-control present");
        assert!(
            cc_no_cache,
            "expected to detect no-cache among cache-control values"
        );

        let rule = ExpiresAndCacheControlConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        Ok(())
    }

    /// An instant recovered from a spelling no HTTP-date production derives
    /// is not in the response as written, and a reader who searches the
    /// response for it finds nothing. The message carries the octets that are
    /// there, and says who refuses them: a recipient keeping to § 5.6.7, not
    /// every one, since Chromium's reads `UTC` as GMT.
    #[test]
    fn a_recovered_instant_is_reported_beside_the_octets_it_came_from() {
        let tx = make_test_transaction_with_response(
            200,
            &[
                ("cache-control", "max-age=600"),
                ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
                ("expires", "Wed, 21 Oct 2015 08:28:00 UTC"),
            ],
        );
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let v = crate::test_helpers::run_rule(
            &ExpiresAndCacheControlConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("a finding");
        assert!(
            v.message.contains("'Wed, 21 Oct 2015 08:28:00 UTC'"),
            "{}",
            v.message
        );
        assert!(
            v.message
                .contains("a recipient keeping to RFC 9110 §5.6.7 finds no instant in it"),
            "{}",
            v.message
        );
        assert!(!v.message.contains("no recipient parses"), "{}", v.message);

        // A value the recipient does read needs no such note, and adding one
        // would say a readable field was unreadable.
        let readable = make_test_transaction_with_response(
            200,
            &[
                ("cache-control", "max-age=600"),
                ("date", "Wed, 21 Oct 2015 07:28:00 GMT"),
                ("expires", "Wed, 21 Oct 2015 08:28:00 GMT"),
            ],
        );
        let v = crate::test_helpers::run_rule(
            &ExpiresAndCacheControlConsistent,
            &readable,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("a finding");
        assert!(
            !v.message.contains("no HTTP-date production derives"),
            "{}",
            v.message
        );
    }

    #[test]
    fn non_utf8_expires_is_ignored() -> anyhow::Result<()> {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;
        let mut tx = make_test_transaction_with_response(200, &[("cache-control", "max-age=3600")]);
        let mut hm = HeaderMap::new();
        hm.insert("cache-control", HeaderValue::from_static("max-age=3600"));
        let bad = HeaderValue::from_bytes(&[0xff]).unwrap();
        hm.insert("expires", bad);
        tx.response.as_mut().unwrap().headers = hm;
        let rule = ExpiresAndCacheControlConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "expires_and_cache_control_consistent",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        // non-UTF8 expires means has_expires stays false -> no violation
        assert!(v.is_none());
        Ok(())
    }
}
