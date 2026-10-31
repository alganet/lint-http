// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Proxy-Status` defects — a member or a parameter written in a type its
//! definition does not give it.
//!
//! RFC 9209 makes the field a List, so whether it parses is the Structured
//! Fields subject's. What is left is the layer above the parse: § 2 says what
//! each member is, and § 2.1.1 to § 2.1.5 the type of each parameter, two of
//! them with a MUST and three without one, and § 2.3 the type of the
//! parameters each proxy error type adds. A value that parses and has another
//! type breaks a constraint its field's definition sets, and RFC 9651 § 2.2
//! has a recipient ignore the entire field when that happens.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The field: a List, each member an intermediary's identifier, and the
/// parameters § 2.1 defines on it.
pub const RFC_9209_2: SpecRef = SpecRef {
    spec: "RFC 9209",
    section: Some("2"),
    url: "https://www.rfc-editor.org/rfc/rfc9209.html#section-2",
    note: "The Proxy-Status HTTP Response Header Field — a List whose members each identify an intermediary, an identifier that MUST be a String or Token, the parameters error, next-hop, next-protocol, received-status and details with the type of each, and the parameters each proxy error type defines in §2.3",
};

defects! {
    /// A member that identifies its intermediary with an item other than a
    /// String or a Token: `Proxy-Status: 1; error=dns_timeout`.
    ///
    /// `error`, from the MUST, which binds the intermediary that appended the
    /// member.
    ///
    // cite(RFC 9209 § 2): "Each member of the List identifies the intermediary that inserted the value and MUST have a type of either String or Token."
    PROXY_STATUS_MEMBER_INVALID = {
        id: "proxy_status_member_invalid",
        title: "A Proxy-Status member identifies its intermediary with something other than a String or Token",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9209_2],
        strength: Strength::Must,
    }

    /// A `received-status` that is no Integer: `received-status="503"`.
    ///
    /// `error`, from the MUST.
    ///
    // cite(RFC 9209 § 2.1.4): "The value MUST be an Integer."
    PROXY_STATUS_RECEIVED_STATUS_INVALID = {
        id: "proxy_status_received_status_invalid",
        title: "A Proxy-Status received-status is not an Integer",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9209_2],
        strength: Strength::Must,
    }

    /// A `next-protocol` that is neither a Token nor a Byte Sequence
    /// (`next-protocol="h2"`), or a Byte Sequence spelling an identifier a
    /// Token can (`next-protocol=:aDI=:`, which is `h2`).
    ///
    /// `error`, from the two MUSTs: the type, and the Token form wherever it
    /// can be written.
    ///
    // cite(RFC 9209 § 2.1.3): "The value MUST be either a Token or Byte Sequence representing a TLS ALPN Protocol ID"
    // cite(RFC 9209 § 2.1.3): "If the protocol identifier is able to be expressed as a Token using ASCII encoding, that form MUST be used."
    PROXY_STATUS_NEXT_PROTOCOL_INVALID = {
        id: "proxy_status_next_protocol_invalid",
        title: "A Proxy-Status next-protocol is neither a Token nor a Byte Sequence",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9209_2],
        strength: Strength::Must,
    }

    /// An `error`, `next-hop` or `details`, or a parameter the member's proxy
    /// error type defines, written in another type than its section gives
    /// it: `error="dns_timeout"`, `next-hop=1`, `details=x`.
    ///
    /// § 2.1.1 has `error` be a Token naming a proxy error type, § 2.1.2
    /// `next-hop` a String or a Token, and § 2.1.5 `details` a String, each
    /// with no keyword; § 2.1.5's own example writes `error` as a String,
    /// which the sentence defining the parameter does not admit, and the
    /// definition is read.
    ///
    /// **A proxy error type's own parameters are read the same way.** § 2.3
    /// gives some types further parameters, each typed in the type's entry
    /// with no keyword: `alert-id` an Integer for `tls_alert_received`,
    /// `rcode` a String for `dns_error`, `coding` a Token for the two coding
    /// types. One written in another type, on a member whose `error` names
    /// that type, is this entry: `error=tls_alert_received; alert-id="40"`.
    /// On a member naming another type it is a parameter the recipient does
    /// not recognise, as is any parameter neither § 2.1 nor the type defines,
    /// and is not judged.
    ///
    /// `warn`, with `cache_status_parameter_invalid`, for its reason: the
    /// types are stated with no keyword, and what is lost is the field, which
    /// RFC 9651 § 2.2 has a recipient ignore whole.
    ///
    // cite(RFC 9209 § 2.1.1): "The error parameter's value is a Token that is a proxy error type."
    // cite(RFC 9209 § 2.1.2): "The next-hop parameter's value is a String or Token that identifies the intermediary or origin server selected (and used, if contacted) to obtain this response."
    // cite(RFC 9209 § 2.1.5): "The details parameter's value is a String containing additional information not captured anywhere else."
    // cite(RFC 9209 § 2.3.15): "An Integer containing the applicable value from the "TLS Alerts" registry."
    PROXY_STATUS_PARAMETER_INVALID = {
        id: "proxy_status_parameter_invalid",
        title: "A Proxy-Status parameter defined with no keyword is written in another type",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9209_2],
        strength: Strength::Unstated,
    }

    /// A member whose `error` names a proxy error type that only an
    /// intermediary's own response carries, on a response with another
    /// status than § 2.3 recommends for it: `Proxy-Status: ExampleCDN;
    /// error=dns_timeout` on a 502, where the type's is 504.
    ///
    /// § 2.1.1 has a response generated for the error carry the type's
    /// recommended status, and § 2.3 marks the types whose response is
    /// generated by the intermediary itself; only those are read, since a
    /// type an origin's response may carry says nothing about who chose its
    /// status. `http_request_error`'s recommendation is a class, the
    /// applicable 4xx, and `proxy_internal_response`'s is none.
    ///
    /// `warn`, from the SHOULD.
    ///
    // cite(RFC 9209 § 2.1.1): "When generating an HTTP response containing the error, its HTTP status code SHOULD be set to the recommended HTTP status code."
    // cite(RFC 9209 § 2.1.1): "The presence of some proxy error types indicates that the response was generated by the intermediary itself, rather than being forwarded from the origin server."
    PROXY_STATUS_ERROR_STATUS_CONFLICTING = {
        id: "proxy_status_error_status_conflicting",
        title: "A Proxy-Status error type rides on another status than the one RFC 9209 recommends for it",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9209_2],
        strength: Strength::Should,
    }
}
