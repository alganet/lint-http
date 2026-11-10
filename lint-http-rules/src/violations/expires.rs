// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Expires` defects — two entries about a field a modern cache does not read.
//!
//! What `Expires` *says* beside a `Cache-Control` is the first of them, and
//! RFC 9111 § 5.3 settles it in a direction that makes the disagreement worth
//! reporting rather than harmless: a recipient MUST ignore `Expires` when
//! `max-age` is present, and the section adds that the field "is only intended
//! for recipients that have not yet implemented the Cache-Control header
//! field".
//!
//! **So the two values are read by two different populations of cache**, and a
//! response whose `Expires` and whose freshness directives disagree is a
//! response with two answers, sorted by how old the cache is. One direction of
//! that is what the precedence was written for: RFC 2616 § 14.9.3 made
//! `max-age` override `Expires` so an origin could give the older caches the
//! shorter lifetime. The other — the older caches told the longer one — is the
//! content of [`EXPIRES_CONFLICTING`], and it is not a conformance finding: the
//! specification resolves the disagreement by precedence and calls nothing an
//! error.
//!
//! **The second entry is here rather than in
//! [`http_date`](crate::violations::http_date) for the reason the field is
//! unlike every other one written as a timestamp**, and this module's doc
//! comment used to say the opposite in as many words — that the value's own
//! syntax was reported by the rules that measure a date. It was not reported by
//! anything: `Date`, `Last-Modified`, `Sunset` and the two conditional dates
//! each have a reader and `Expires` had none, so an `Expires` no format parses
//! passed in silence unless a `Cache-Control` happened to be beside it to make
//! the entry above fire. It has one now, and it draws
//! [`EXPIRES_MALFORMED`] rather than `http_date_malformed`, because § 5.3
//! answers for this field what "no format parses it" leaves open everywhere
//! else: the response is already expired.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;
use crate::violations::http_date::RFC_9110_5_6_7;

/// The field, the precedence that retires it, and the sentence about which
/// recipients it is still for.
pub const RFC_9111_5_3: SpecRef = SpecRef {
    spec: "RFC 9111",
    section: Some("5.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-5.3",
    note: "`Expires` — a recipient MUST ignore it when `max-age` is present and a shared cache when `s-maxage` is, an invalid date (\"0\" above all) MUST be read as already expired, and the field is only intended for recipients that have not implemented Cache-Control",
};

defects! {
    /// An `Expires` that tells the caches reading only it that the response is
    /// fresh for longer than the response's `Cache-Control` freshness
    /// directives tell every other cache: a future `Expires` beside `no-cache`,
    /// `no-store` or a lifetime already spent, or a date later than every
    /// instant `Date` and an unspent `max-age` can name. Beside `private`, any
    /// future `Expires` that is not the directive's own instant.
    ///
    /// **"Unspent" is `max-age` minus the `Age` the response arrived with, and
    /// it is what makes `max-age=0` the ordinary case rather than the special
    /// one.** § 4.2.3 floors `current_age` at the stated `Age`, so a lifetime
    /// at or below that number is one no recipient has any of left: the
    /// response is stale on arrival for the cache that reads the directive
    /// exactly as `max-age=0` is, and a *future* `Expires` beside it is the
    /// first shape above.
    ///
    /// **`Date` has two readings and the last shape allows for both.** Where it
    /// is the instant the origin generated the response, the directive
    /// population goes stale at `Date` plus `max-age`. Where it is the instant
    /// the cache in front of the origin served this copy — which is what an
    /// `Age` beside a `Date` at the observed instant means — the lifetime left
    /// is what has not been spent, and both populations meet at `Date` plus
    /// `max-age` minus `Age`. A sender who writes either has written one
    /// lifetime twice, and only a value later than both has certainly told the
    /// older caches more.
    ///
    /// **One direction, and RFC 2616 § 14.9.3 is why it is only one.** Every
    /// shape is the same message read two ways: a cache that implements
    /// `Cache-Control` uses the directive and ignores this field, and a cache
    /// that does not uses this field. Where the field says *less* — a date
    /// already past, one naming no instant, one short of the directive's
    /// lifetime — the sender has done what the precedence was introduced for,
    /// giving the HTTP/1.1 cache "a longer expiration time" than the HTTP/1.0
    /// one, and many of the latter read an `Expires` at or before `Date` as
    /// `no-cache`. Beside a `Vary` those caches cannot read either, that is
    /// what keeps one variant from every request; Drupal sends a 1978 date
    /// beside its `max-age` for exactly that reason. This entry reported that
    /// direction until it was read against the corpus, and asked for agreement,
    /// which is the repair that hands the response to those caches. Where the
    /// field says *more*, those caches keep reusing a response every other
    /// cache has been told to stop reusing, and no sentence offers that as a
    /// purpose.
    ///
    /// **Beside `private` the line is `Date`, not the directive's lifetime.**
    /// A cache that reads only this field cannot read `private`, so for it the
    /// response is shareable, and any future `Expires` is a lifetime it may
    /// share one user's response for. The message asks for a date at or before
    /// `Date`: agreement, or no field at all, leaves that cache a lifetime to
    /// share.
    ///
    /// **Not a conformance finding.** The specification resolves the
    /// disagreement by precedence and calls nothing an error, so no message
    /// reported here is malformed.
    ///
    /// `warn`. The longer lifetime is real for every recipient that has not
    /// implemented the directive, and those recipients are exactly the ones the
    /// field exists for.
    ///
    // cite(RFC 2616 § 14.9.3): "This rule allows an origin server to provide, for a given response, a longer expiration time to an HTTP/1.1 (or later) cache than to an HTTP/1.0 cache."
    // cite(RFC 9111 § 5.3): "If a response includes a Cache-Control header field with the max-age directive (Section 5.2.2.1), a recipient MUST ignore the Expires header field."
    EXPIRES_CONFLICTING = {
        id: "expires_conflicting",
        title: "Expires gives the caches that read only it a longer lifetime than Cache-Control gives the rest",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9111_5_3],
        strength: Strength::Unstated,
    }

    /// An `Expires` that derives from no `HTTP-date`, in a field whose own
    /// section has already settled what that means for a cache holding to it:
    /// the response is stale on arrival.
    ///
    /// **Not [`HTTP_DATE_MALFORMED`](crate::violations::http_date::HTTP_DATE_MALFORMED),
    /// and § 5.3 is the whole of the difference.** That entry says the field
    /// names no instant, so everything downstream of it has nothing to work
    /// from — true of a `Date` or a `Last-Modified` that will not parse, and
    /// false here. § 5.3 hands a cache an answer for every value this entry
    /// names, in a `MUST`, and names the commonest of them while doing it:
    /// `Expires: 0` is a time already past. The field still states a freshness
    /// lifetime; what this reports is that the lifetime it states is zero.
    ///
    /// **Two populations, one finding, because one sentence is true of both.**
    /// A server writing `0` or `-1` asked for stale-on-arrival, and a cache
    /// holding to § 5.3 gives it that. A server writing
    /// `Sun, 30 Aug 2026 00:27:20 UTC` asked for ten minutes and gets the same
    /// zero from such a cache, since § 5.3 sends a reader of `Expires` nowhere
    /// but the production — there is no § 5.1.1 here, no lenient algorithm of
    /// the kind RFC 6265 defines for a cookie attribute spelled the same way.
    /// **Deployed caches are not all that cache.** Browsers parse dates
    /// leniently and keep the `UTC` spelling fresh until the instant it names,
    /// and Chromium's reads only `0` as past: any other value it cannot parse
    /// is no `Expires` at all, and the response then states no expiry and may
    /// be given a heuristic lifetime. So the finding says which reading the
    /// value meets, and says "every cache" only where both agree. The message
    /// carries the value, which is what tells a reader which of the two
    /// populations is in front of them.
    ///
    /// **Who reads the field is the response's to say, and the message says
    /// it.** Beside `max-age` every cache that implements `Cache-Control` MUST
    /// ignore `Expires`, and beside `s-maxage` every shared one must, so there
    /// the zero reaches only the caches that are left. The finding stands,
    /// because they are the recipients § 5.3 writes the field for, the same
    /// population [`EXPIRES_CONFLICTING`] is argued from. Beside a bare
    /// `no-cache` the field changes nothing either, since a cache reading the
    /// directive revalidates every reuse. "Every cache reads the response as
    /// already expired" is said only of a response that states no lifetime or
    /// revalidation of its own, and whose value is `0` or an instant past. A server writing the `UTC` spelling beside
    /// `max-age=600` gives current caches their ten minutes and older ones none.
    ///
    /// `error`, and the keyword is RFC 9110 § 5.6.7's, not § 5.3's. § 5.3
    /// defines the value as an `HTTP-date` "as defined in Section 5.6.7", and
    /// § 5.6.7 binds the sender in as many words: a field whose value is an
    /// `HTTP-date` is generated in IMF-fixdate. `-1`, `0` and the `UTC` spelling
    /// all break that sentence, and it is the one
    /// [`HTTP_DATE_OBSOLETE`](crate::violations::http_date::HTTP_DATE_OBSOLETE)
    /// is ranked by on this same field. § 5.3's `MUST` binds the cache. It says
    /// what the value costs, and is why the finding is this entry and not
    /// `http_date_malformed`; it does not rank it.
    ///
    /// **It used to be `warn`/`Unstated`**, on the argument that § 5.3
    /// standardised this spelling's handling rather than refusing it. That read
    /// only the recipient's half, and it ranked a value that loses its lifetime
    /// below an obsolete spelling that keeps it: `Sunday, 30-Aug-26 00:27:20
    /// GMT` was an `error` on this rule and `Sun, 30 Aug 2026 00:27:20 UTC` a
    /// `warn`. What a recipient is obliged to do with the value is what the
    /// message tells a reader, and not what ranks the finding.
    ///
    // cite(RFC 9111 § 5.3, label: expires): "The Expires field value is an HTTP-date timestamp, as defined in Section 5.6.7 of [HTTP]."
    // cite(RFC 9110 § 5.6.7): "When a sender generates a field that contains one or more timestamps defined as HTTP-date, the sender MUST generate those timestamps in the IMF-fixdate format."
    // cite(RFC 9111 § 5.3): "A cache recipient MUST interpret invalid date formats, especially the value "0", as representing a time in the past (i.e., "already expired")."
    EXPIRES_MALFORMED = {
        id: "expires_malformed",
        title: "Expires derives from no HTTP-date, so a cache reads it as already expired",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_5_6_7],
        strength: Strength::Must,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one thing a single-entry subject can settle on its own, and here it
    /// is a claim rather than a preference: this is a disagreement between two
    /// readings of one message, not a defect in either field, so it never
    /// reaches `error`.
    #[test]
    fn a_disagreement_the_specification_resolves_is_a_warning() {
        assert_eq!(EXPIRES_CONFLICTING.default_severity, Severity::Warn);
    }
}
