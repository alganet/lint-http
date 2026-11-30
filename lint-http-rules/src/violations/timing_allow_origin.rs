// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Timing-Allow-Origin` defects — the members a user agent's TAO check
//! compares against the origin that loaded the resource.
//!
//! **Almost every defect of the field is borrowed.** The value is
//! `1#( origin-or-null / wildcard )`, so its floors are
//! [`list`](crate::violations::list)'s and a member that is no origin is
//! [`origin`](crate::violations::origin)'s, read by the reader every origin
//! field shares. **What is left is the one comparison only this field's
//! check makes**: a member that is an origin by the grammar and that no
//! request's serialization can equal, which `Access-Control-Allow-Origin` has
//! an entry for and this field had none.

use crate::lint::Severity;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The TAO check: a member counts only if it is `*` or the request origin's
/// serialization.
pub const FETCH_4_11: SpecRef = SpecRef {
    spec: "Fetch",
    section: Some("4.11"),
    url: "https://fetch.spec.whatwg.org/#concept-tao-check",
    note: "TAO check — success when the field's values contain `*` or the result of serializing the request origin",
};

/// What a failed check costs the document: an opaque entry.
pub const RESOURCE_TIMING_3_5_1: SpecRef = SpecRef {
    spec: "Resource Timing",
    section: Some("3.6.1"),
    url: "https://www.w3.org/TR/resource-timing/#sec-cross-origin-resources",
    note: "a cross-origin resource failing the timing allow check is an opaque entry, its timing attributes zero",
};

defects! {
    /// A `Timing-Allow-Origin` member that is a serialized origin by the
    /// grammar and that no request origin's serialization equals: a capital
    /// in its scheme or host, a default port written out, or a `*` inside its
    /// host.
    ///
    /// **The check compares strings, not origins.** It succeeds where the
    /// values contain `*` or *the result of serializing a request origin*, and
    /// serializing lowercases the scheme and the host and leaves a default
    /// port out. So `HTTPS://A.EXAMPLE` and `https://a.example:443` name the
    /// origin `https://a.example` and never equal its serialization, and
    /// `https://*.example.com` equals only the serialization of an origin
    /// whose host is literally `*.example.com`: the wildcard is a whole
    /// member or nothing. Each derives from `serialized-origin` (`*` is a
    /// sub-delim a `reg-name` may hold), which is why the grammar's entries
    /// do not reach them.
    ///
    /// **The `Access-Control-Allow-Origin` twin, read once per member.** That
    /// field's check makes the same byte comparison, and
    /// [`access_control_allow_origin_conflicting`](crate::violations::access_control_allow_origin::ACCESS_CONTROL_ALLOW_ORIGIN_CONFLICTING)
    /// reports the same spelling there. No request field pairs with this one:
    /// a resource is timed whatever mode loaded it, so no `Origin` is there
    /// to decline beside.
    ///
    /// `warn`, with `access_control_allow_origin_conflicting` and for its
    /// reason: the value is well formed and nothing obliges a server to expose
    /// its timing, but the member names an origin, so the server meant to
    /// expose it there, and a document on that origin gets an opaque entry
    /// instead.
    ///
    // cite(Fetch § 4.11): "If values contains the result of serializing a request origin with request, then return success."
    // cite(Resource Timing § 3.6.1): "If the timing allow check algorithm fails for a cross-origin resource, the entry will be an opaque entry."
    TIMING_ALLOW_ORIGIN_CONFLICTING = {
        id: "timing_allow_origin_conflicting",
        title: "A Timing-Allow-Origin member is an origin no request origin's serialization equals",
        message: "",
        default_severity: Severity::Warn,
        spec: &[FETCH_4_11, RESOURCE_TIMING_3_5_1],
    }
}
