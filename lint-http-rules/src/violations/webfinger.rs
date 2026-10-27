// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! WebFinger defects — the well-known resource that answers what an account
//! or other URI is, read cross-origin by the browser clients of the services
//! that federate over it.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// Cross-Origin Resource Sharing: what a WebFinger server owes a browser on
/// another origin.
pub const RFC_7033_5: SpecRef = SpecRef {
    spec: "RFC 7033",
    section: Some("5"),
    url: "https://www.rfc-editor.org/rfc/rfc7033.html#section-5",
    note: "Cross-Origin Resource Sharing (CORS) — servers MUST include Access-Control-Allow-Origin in responses, SHOULD allow any origin, and a server restricting access SHOULD send a more restrictive value",
};

defects! {
    /// A WebFinger response to a cross-origin request that carries no
    /// `Access-Control-Allow-Origin`.
    ///
    /// **§ 5 binds every WebFinger server**, a restrictive one included: the
    /// sentences after the MUST have a server that wants to limit access send
    /// a more restrictive value, not leave the field out. Without it, the CORS
    /// check fails for every origin, so a web client on any other origin
    /// cannot read the JRD at all.
    ///
    /// **Read only where the request carried `Origin`.** The deployed servers
    /// that send the field (Mastodon, Lemmy, through rack-cors and its kin)
    /// add it to a CORS request alone, which is every request a browser's
    /// cross-origin fetch makes; reading a request without `Origin` would
    /// report them for a header their browser clients do get. That is a
    /// narrowing of an unconditional MUST, and the one the cost supports.
    ///
    /// `error`, from the MUST.
    ///
    // cite(RFC 7033 § 5): "The current best practice is to make resources available to browsers through Cross-Origin Resource Sharing (CORS) [7], and servers MUST include the Access-Control-Allow-Origin HTTP header in responses."
    WEBFINGER_ACCESS_CONTROL_ALLOW_ORIGIN_MISSING = {
        id: "webfinger_access_control_allow_origin_missing",
        title: "A WebFinger response to a cross-origin request carries no Access-Control-Allow-Origin",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_7033_5],
        strength: Strength::Must,
    }
}
