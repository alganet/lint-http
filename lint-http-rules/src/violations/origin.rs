// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Origin` defects — where a fetch says it came from.
//!
//! **The field's value is an alternation with a committing delimiter, and most
//! of what can be wrong with it belongs to somebody else.** `null` is a
//! literal; a `serialized-origin` is a scheme name, `://`, a host and an
//! optional port — so a bad scheme is
//! [`uri`](crate::violations::uri)'s scheme entries and an octet no URI is
//! composed from is that subject's too. What is left here is the three answers
//! the shared reader gives that no production owns.
//!
//! **One of them is the alternation's own limit.** *Derives from none of my
//! alternatives* is the finding a catalogue of productions cannot hold — there
//! is no production to blame, because the value reached none — and this
//! subject exists to hold it for this field.
//!
//! **Another is a component the production does not have.** A path after the
//! authority breaks nothing: the value derives from a perfectly good rule of
//! RFC 3986, just not from this one. That distinction is the whole point of the
//! field, which says where a request came from without saying what it was
//! reading.
//!
//! **The third is a number the production admits and no origin has**: a port
//! wider than sixteen bits, whose bound is the URL Standard's and not either
//! grammar's.
//
// cite(RFC 6454 § 7.1): "origin-list-or-null = %x6E %x75 %x6C %x6C / origin-list"

use crate::helpers::origin::OriginDefect;
use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::{defects, ViolationDef};

/// The field's grammar: the two alternatives, and what a serialized origin is
/// made of.
pub const RFC_6454_7_1: SpecRef = SpecRef {
    spec: "RFC 6454",
    section: Some("7.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6454.html#section-7.1",
    note: "Origin header field syntax — `origin-list-or-null` is the literal `null` or a list of `serialized-origin`, and a `serialized-origin` is a scheme, `://`, a host and an optional port, with no path component",
};

/// What the header is for, the fetches that carry it, and the grammar that
/// supplants RFC 6454's.
pub const FETCH_3_2: SpecRef = SpecRef {
    spec: "Fetch",
    section: Some("3.2"),
    url: "https://fetch.spec.whatwg.org/#origin-header",
    note: "The `Origin` request header — where a fetch originates from, sent for CORS fetches and for any request whose method is neither GET nor HEAD; its value is `origin-or-null`, one `serialized-origin` or the case-sensitive `null`, which supplants RFC 6454's `origin-list-or-null`",
};

/// Where an origin's port gets its width: a URL's port is a sixteen-bit
/// integer, and an origin's port is a URL's.
pub const URL_4_1: SpecRef = SpecRef {
    spec: "URL",
    section: Some("4.1"),
    url: "https://url.spec.whatwg.org/#url-representation",
    note: "URL representation — a URL's port is null or a 16-bit unsigned integer, which bounds the digits a serialized origin's port may hold",
};

defects! {
    /// An `Origin` carrying a path: `https://example.com/app`.
    ///
    /// **Nothing is broken and that is the finding.** The value derives from a
    /// perfectly good rule of RFC 3986; it does not derive from *this* one,
    /// because `serialized-origin` has no path component at all. A recipient
    /// comparing origins byte for byte matches it against none.
    ///
    /// `_forbidden` rather than `_malformed`: the octets are all admissible and
    /// what refuses them is the production having no room for a component,
    /// which is the line this catalogue draws between the two endings.
    ///
    /// **This is the whole point of the field**, which says where a request
    /// came from without saying what it was reading — so a path here is a
    /// sender leaking the second while answering the first.
    ///
    // cite(RFC 6454 § 7.1): "serialized-origin = scheme "://" host [ ":" port ]"
    ORIGIN_PATH_FORBIDDEN = {
        id: "origin_path_forbidden",
        title: "An Origin names a path the production has no component for",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_6454_7_1],
        strength: Strength::Grammar,
    }

    /// A value that is neither `null` nor anything a `serialized-origin`
    /// generates: no `://` at all, or an authority the host predicate refuses.
    ///
    /// **The entry that exists because a catalogue of productions cannot name
    /// this.** Every other reading of this field commits to an alternative and
    /// then fails inside it — a scheme that is not a scheme name, an octet no
    /// URI is composed from — and each of those belongs to the production it
    /// broke. Here the reading commits to nothing: `example.com` is not the
    /// literal `null` and never reaches a scheme, so there is no production
    /// whose entry could hold it.
    ///
    /// *An alternation owns no defect until the reading cannot commit* — the
    /// line `if_range_empty` drew — and this is that case for a field whose
    /// alternatives are a literal and a URI shape.
    ///
    /// **The alternatives are Fetch's, and the citation is what says so.** It
    /// named RFC 6454's `origin-list-or-null`, whose `port = *DIGIT` derives
    /// `https://example.com:` — a value this entry is drawn for, since Fetch's
    /// `serialized-port = 1*5DIGIT` does not — and whose `origin-list` derives
    /// two origins separated by a space. Fetch's production supplants that one,
    /// and the reader already follows it, so the finding cites the grammar under
    /// which it is true.
    ///
    // cite(Fetch § 3.2): "origin-or-null = serialized-origin / %s"null" ; case-sensitive"
    // cite(Fetch § 3.2): "This supplants the definition in The Web Origin Concept"
    ORIGIN_MALFORMED = {
        id: "origin_malformed",
        title: "An Origin derives from neither null nor a serialized origin",
        message: "",
        default_severity: Severity::Error,
        spec: &[FETCH_3_2],
        strength: Strength::Grammar,
    }

    /// A serialized origin whose port is a run of digits no sixteen-bit
    /// integer holds: `https://example.com:99999`, in `Origin`, in a
    /// `Timing-Allow-Origin` member or in `Access-Control-Allow-Origin`.
    ///
    /// **Every digit derives, and that is why this is not the grammar's
    /// entry.** RFC 6454's `port = *DIGIT` bounds nothing and Fetch's
    /// `serialized-port = 1*5DIGIT` bounds the length only, so `99999` derives
    /// from both, and each field's `_malformed` — which says the value derives
    /// from none of its alternatives — was a claim about a production that held.
    /// What fails is that the number is not a port: an origin's port is a URL's,
    /// and the URL Standard declares that to be sixteen bits wide. So this entry
    /// names that sentence, and the line it draws is the one
    /// `alt_svc_port_invalid` drew a subject over — a bound from outside the
    /// production is the requirement's defect, not the grammar's.
    ///
    /// **`0` is not reported.** It is a sixteen-bit integer, and no sentence
    /// here makes a reserved port an invalid one. Nor is a port of no digits,
    /// or of a character no `DIGIT` is: those break the production, and stay
    /// the field's grammar entry.
    ///
    /// `warn`, and not `error`, because no keyword binds the sender to the
    /// width and nothing is served wrongly for it: no origin serializes to the
    /// value, so a server matches it against none and a response naming it
    /// shares with no one — the request or the grant fails closed. That is the
    /// level `alt_svc_port_invalid` argues from the same absence. It is above
    /// `info` because the sender meant an origin and named none, and the
    /// exchange that depended on the match does not happen.
    ///
    /// One entry for the three fields, as `origin_path_forbidden` is one for
    /// two: the reader is shared, and the number is wrong in the same way
    /// wherever a serialized origin carries it.
    ///
    // cite(URL § 4.1): "A URL’s port is either null or a 16-bit unsigned integer that identifies a networking port."
    ORIGIN_PORT_INVALID = {
        id: "origin_port_invalid",
        title: "A serialized origin names a port no URL has",
        message: "",
        default_severity: Severity::Warn,
        spec: &[URL_4_1],
        strength: Strength::Unstated,
    }

    /// A request that needs to say where it came from and does not: a CORS
    /// preflight, found from its method and its `Access-Control-Request-*`
    /// fields, which leaves a server asked to make a decision about an origin
    /// it was not told.
    ///
    /// **A request-target and a `Host` naming different authorities is not
    /// this.** The entry had a second gate that read that disagreement as a
    /// cross-origin request and asked for the field, and no document says so:
    /// `Origin` names the fetch's initiator, and the disagreement is its own
    /// defect, `host_conflicting` over HTTP/1.1 and `authority_conflicting`
    /// over the later versions.
    ///
    /// `warn`. The request is well formed and a server may answer it; what
    /// cannot happen is the CORS decision the request was asking for.
    ///
    // cite(Fetch § 3.2): "The `Origin` request header indicates where a fetch originates from."
    ORIGIN_MISSING = {
        id: "origin_missing",
        title: "A request that must say where it came from carries no Origin",
        message: "",
        default_severity: Severity::Warn,
        spec: &[FETCH_3_2],
    }
}

/// The defect a parsed [`OriginDefect`] reports as — all five of them.
///
/// **The mapping is total and it is split across two subjects**, which is what
/// the reader's shape asks for: two of its verdicts are somebody else's
/// production and answer to
/// [`uri`](crate::violations::uri::origin_production_defect), and three are this
/// field's. A caller asks here and gets an id either way, which is the state
/// this reader was converted to reach — while the field half had no entries the
/// answer was an `Option` and every caller worded the other half itself.
pub fn origin_defect(defect: OriginDefect<'_>) -> &'static ViolationDef {
    crate::violations::uri::origin_production_defect(defect).unwrap_or(match defect {
        OriginDefect::PathPresent => &ORIGIN_PATH_FORBIDDEN,
        OriginDefect::PortInvalid(_) => &ORIGIN_PORT_INVALID,
        _ => &ORIGIN_MALFORMED,
    })
}
