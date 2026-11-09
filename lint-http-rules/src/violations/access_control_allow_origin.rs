// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Access-Control-Allow-Origin` defects — a field whose whole value is one of
//! three alternatives, and the two ways a sender writes something else.
//!
//! § 3.3.3 says what may be on the line: the literal value of the `Origin`
//! request header, which may be `null`, or `*`. Nothing else derives from it —
//! there is no list form, no wildcard host, no case folding of `null` — and the
//! CORS check compares the whole field value byte for byte, so a value that is
//! none of the three shares the response with nobody.
//!
//! **Two entries, and the split is between writing no value and writing the
//! wrong one.** That is the same line
//! [`origin_agent_cluster`](crate::violations::origin_agent_cluster) drew, for
//! the same reason: a server that emitted an empty line meant to state
//! something and emitted nothing — a template that expanded to nothing, a proxy
//! that dropped a value and kept the line — while a server that wrote
//! `example.com` stated something and got it wrong.
//!
//! **What is deliberately *not* split is the comma from the bad origin.** The
//! reader asks two questions — is there exactly one member, and is that member
//! an origin — but the field has no list form for a comma to break, so
//! `https://a, https://b` is not a list defect: it is a value deriving from
//! none of the three alternatives, exactly as `example.com` is. One sentence
//! refuses both, the repair is to write one of the three either way, and the
//! message carries which shape arrived.
//!
//! **Both are `error`, from the production.** Fetch § 3.3.4 writes the field's
//! ABNF, `origin-or-null / wildcard`, and RFC 9110 § 2.2 forbids a sender to
//! generate a protocol element that does not match its grammar — the reading
//! the catalogue already takes on the same block's
//! `Access-Control-Allow-Credentials`, on § 3.6's `X-Content-Type-Options`,
//! and on `Timing-Allow-Origin`, whose members are the same two alternatives.
//! These two entries used to cite § 3.3.3's prose alone and sit at `warn`, so
//! one `(null)` was `error` in `Timing-Allow-Origin` and `warn` here.
//! [`ACCESS_CONTROL_ALLOW_ORIGIN_CONFLICTING`] is not the production's: its
//! value is well formed.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The CORS check itself: the wildcard's condition, and the byte comparison
/// every other value is measured by.
pub const FETCH_4_10: SpecRef = SpecRef {
    spec: "Fetch",
    section: Some("4.10"),
    url: "https://fetch.spec.whatwg.org/#concept-cors-check",
    note: "Fetch CORS check — `*` succeeds only where the request's credentials mode is not `include`, and every other value is compared against the byte-serialized request origin",
};

/// The field's production, which the two value entries grade from.
pub const FETCH_3_3_4: SpecRef = SpecRef {
    spec: "Fetch",
    section: Some("3.3.4"),
    url: "https://fetch.spec.whatwg.org/#http-new-header-syntax",
    note: "`Access-Control-Allow-Origin = origin-or-null / wildcard` — one value, no list form, and `null` case-sensitive through `origin-or-null`",
};

/// The response header, and the three alternatives its value may be.
pub const FETCH_3_3_3: SpecRef = SpecRef {
    spec: "Fetch",
    section: Some("3.3.3"),
    url: "https://fetch.spec.whatwg.org/#http-access-control-allow-origin",
    note: "`Access-Control-Allow-Origin` carries one value: an echoed origin, `null`, or `*`",
};

/// MDN's page for the field, which says what Fetch leaves unsaid about the
/// `null` alternative: every opaque origin serializes to it, and any page can
/// make one.
pub const MDN_ACCESS_CONTROL_ALLOW_ORIGIN: SpecRef = SpecRef {
    spec: "MDN Access-Control-Allow-Origin",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin",
    note: "Access-Control-Allow-Origin — its `null` value should be avoided, since sandboxed documents and `data:` or `file:` resources all serialize their origin as `null`, and any origin can create such a document",
};

defects! {
    /// The header is written and no value is written on it: an empty line, or
    /// one made of nothing but the commas of a list that is not there.
    ///
    /// Separated from the value that is merely not one of the three because the
    /// senders differ and so does the fix. An `example.com` is a server that
    /// stated an origin and mis-stated it; an empty value is a server that
    /// meant to state one and emitted nothing.
    ///
    /// `error`, from the production: none of its alternatives is empty.
    ///
    // cite(Fetch § 3.3.4): "Access-Control-Allow-Origin = origin-or-null / wildcard"
    ACCESS_CONTROL_ALLOW_ORIGIN_EMPTY = {
        id: "access_control_allow_origin_empty",
        title: "Access-Control-Allow-Origin is written with no value on it",
        message: "",
        default_severity: Severity::Error,
        spec: &[FETCH_3_3_4],
        strength: Strength::Grammar,
    }

    /// A value on the line, and it derives from none of the three alternatives:
    /// more than one comma-separated member, a host with no scheme, an
    /// authority with a path after it, an uppercase `NULL` — the literal is
    /// case-sensitive — or an octet outside visible US-ASCII, which is inside
    /// none of them either.
    ///
    /// **One entry for both of the reader's questions.** It asks whether there
    /// is exactly one member and then whether that member is an origin, but the
    /// field has no list form: a comma does not break a construct here, it
    /// produces a value the CORS check's byte comparison matches against no
    /// origin at all — which is precisely what `example.com` produces. Same
    /// sentence, same repair, one id, and the message names the shape.
    ///
    /// `error`, from the production the value derives nothing from.
    ///
    // cite(Fetch § 3.3.4): "Access-Control-Allow-Origin = origin-or-null / wildcard"
    ACCESS_CONTROL_ALLOW_ORIGIN_MALFORMED = {
        id: "access_control_allow_origin_malformed",
        title: "Access-Control-Allow-Origin states a value that is none of `*`, `null` and a serialized origin",
        message: "",
        default_severity: Severity::Error,
        spec: &[FETCH_3_3_4],
        strength: Strength::Grammar,
    }

    /// A well-formed value naming the origin that asked, in a spelling the
    /// CORS check does not match: `Access-Control-Allow-Origin:
    /// https://a.example:443` or `https://A.EXAMPLE` answering a request from
    /// `https://a.example`.
    ///
    /// **A value naming another origin is not this entry.** A response the
    /// server does not share with the origin that asked carries anything but
    /// that origin, and the check refusing it is the configuration working.
    /// Fetch names "a static origin" beside `*` as the configurations needing
    /// no `Vary`, and tells a server with one to send it on every response,
    /// CORS requests included, so `https://a.example` answering a request from
    /// `https://b.example` is what Fetch asks of that server. The entry used to
    /// report it, and told a server whose configuration worked that its
    /// sharing had failed. `null` answering a tuple origin names another origin
    /// too. What is reported is the value the serializer turns back into the
    /// request's own serialization: the server meant this origin.
    ///
    /// **The third of the three alternatives, and the only one a response can
    /// get wrong while writing a real origin.** § 3.3.3 permits the *literal
    /// value of the `Origin` request header*, and § 4.10 says what the check
    /// does with it: it compares the field's value against *the result of
    /// byte-serializing the request's origin*.
    ///
    /// **Those two sides are not the same kind of thing, and the entry used to
    /// read as though they were.** The left-hand side is an algorithm run over
    /// an origin triple — RFC 6454 § 6.2, whose port step is conditional on the
    /// port differing from the scheme's default, over a triple § 4 has already
    /// lower-cased — and the right-hand side is the response's field value as it
    /// arrived. So `Origin: https://a.example:443` derives from
    /// `serialized-origin` and is not a serialization any user agent produces,
    /// and a response echoing `https://a.example` at it is *correct*. The prose
    /// here argued the opposite from the wrong alternative: no case folding
    /// applies, it said, *because byte-serializing an opaque origin yields the
    /// lowercase literal `null`* — which is true of the one alternative that has
    /// nothing to fold, and is not about the tuple origin this entry is for.
    ///
    /// The asymmetry is the whole content of the comparison: the request's
    /// origin is serialized, the response's field value is not. A canonical
    /// `Origin` answered by a line that writes the default port out is still
    /// this finding, and a browser still fails it.
    ///
    /// **`_conflicting` rather than `_invalid`**: the value derives from the
    /// production, and what disagrees is the pair — the origin that asked and
    /// the spelling it was answered in — which is what the ending is for. It is
    /// asked only of a request the check may run for: one carrying `Origin`,
    /// cross-origin, in a mode other than "navigate", "no-cors", "same-origin"
    /// or "websocket" (see
    /// [`response_tainting`](crate::helpers::response_tainting)). A same-origin
    /// `POST` carries `Origin` too, and is shared whatever this field says.
    ///
    /// **And without a requester, the same spelling.** A value the serializer
    /// writes another way equals no request's serialization, so on every
    /// other exchange -- no `Origin`, or one naming another origin --
    /// `access_control_allow_origin_valid` reports it under this entry, naming
    /// the origin it spells and how to write it. The two rules never report
    /// one exchange: beside an `Origin` serializing to the spelled origin the
    /// field rule declines, and the pairing rule decides, reading whether the
    /// check runs for that request. The claim and the repair are this entry's,
    /// and so is the level: the value names an origin, so the server meant to
    /// share with one, and the check shares with none.
    ///
    /// **And a `*` inside the host, which is no respelling.** A value such as
    /// `https://*.example.com` derives from `serialized-origin` (`*` is a
    /// sub-delim a `reg-name` may hold) and serializes to itself, so it equals
    /// only the serialization of an origin whose host is literally
    /// `*.example.com`: the wildcard is the entire value or nothing. The same
    /// field rule reports it under this entry, saying what it matches; the
    /// claim is this entry's, a value no requesting origin's serialization
    /// equals, and so is the level, since the sender meant to share with
    /// origins and the check shares with none.
    ///
    /// `warn`, below the two entries above: the value is well formed and no
    /// sentence obliges a server to share with the origin that asked. It is
    /// above `info` because the deployment is wrong about itself: the value
    /// names the origin that asked, so the server meant to share with it, and
    /// the check refuses the sharing it meant — the reading
    /// [`access_control_allow_credentials_conflicting`](crate::violations::access_control_allow_credentials::ACCESS_CONTROL_ALLOW_CREDENTIALS_CONFLICTING)
    /// ranks at `warn` for a `true` the wildcard leaves inert.
    ///
    // cite(Fetch § 4.10): "If the result of byte-serializing a request origin with request is not origin, then return failure."
    ACCESS_CONTROL_ALLOW_ORIGIN_CONFLICTING = {
        id: "access_control_allow_origin_conflicting",
        title: "Access-Control-Allow-Origin is an origin no requesting origin's serialization equals",
        message: "",
        default_severity: Severity::Warn,
        spec: &[FETCH_4_10],
    }

    /// The value is the literal `null`: `Access-Control-Allow-Origin: null`.
    ///
    /// **Grammatical, and the one alternative that names no single origin.**
    /// Fetch admits it, and the CORS check compares it with the requesting
    /// origin's serialization like any other value. But an opaque origin
    /// serializes to `null`, and opaque origins are not one origin: every
    /// sandboxed document, every `data:` document, is one, and any site can
    /// create one. So a `null` written as a deny, answering a real origin,
    /// refuses that origin and grants every opaque one, and a `null` echoing a
    /// request's `Origin: null` grants whoever made the request, which is any
    /// page that framed a sandboxed document. MDN states the consequence and
    /// the advice: the value should not be used.
    ///
    /// **`_invalid`**: well formed, and unacceptable past the grammar.
    ///
    /// `warn`, and `Unstated`: the sentence is MDN's, not a keyword in Fetch.
    /// Above `info` because the deployment is wrong about whom it shares with:
    /// it names one origin, as it believes, and shares with every page able to
    /// make an opaque one, with the user's credentials where
    /// `Access-Control-Allow-Credentials: true` stands beside it. Below `error`
    /// for the keyword's absence, the reading
    /// [`ACCESS_CONTROL_ALLOW_ORIGIN_CONFLICTING`] takes for a value that
    /// shares otherwise than its sender meant.
    ///
    // cite(MDN Access-Control-Allow-Origin): "It may seem safe to return Access-Control-Allow-Origin: "null"; however, the origin of resources that use a non-hierarchical scheme (such as data: or file:) and sandboxed documents is serialized as null."
    // cite(MDN Access-Control-Allow-Origin): "Therefore, the null value for the Access-Control-Allow-Origin header should be avoided."
    ACCESS_CONTROL_ALLOW_ORIGIN_NULL_INVALID = {
        id: "access_control_allow_origin_null_invalid",
        title: "Access-Control-Allow-Origin is null, which every opaque origin serializes to",
        message: "",
        default_severity: Severity::Warn,
        spec: &[MDN_ACCESS_CONTROL_ALLOW_ORIGIN, FETCH_4_10],
        strength: Strength::Unstated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nothing to rank. Both entries leave the response shared with nobody —
    /// the CORS check compares the whole field value, and neither an empty line
    /// nor a mis-stated origin matches one — so the two sit at the same
    /// severity rather than being differentiated to look converted.
    #[test]
    fn neither_value_shares_the_response_so_neither_outranks_the_other() {
        assert_eq!(
            ACCESS_CONTROL_ALLOW_ORIGIN_EMPTY.default_severity,
            ACCESS_CONTROL_ALLOW_ORIGIN_MALFORMED.default_severity,
        );
    }

    /// Both entries leave their message to the site, for different reasons.
    /// The malformed value's operator next asks which value arrived. The empty
    /// line has no value to name, but its repair is a value the CORS check
    /// accepts, and `*` is one only where `Access-Control-Allow-Credentials`
    /// does not turn credentialed sharing on: a fixed sentence offering `*`
    /// named a value that fails beside a `true`.
    #[test]
    fn both_entries_leave_their_message_to_the_site() {
        assert!(ACCESS_CONTROL_ALLOW_ORIGIN_EMPTY.message.is_empty());
        assert!(ACCESS_CONTROL_ALLOW_ORIGIN_MALFORMED.message.is_empty());
    }
}
