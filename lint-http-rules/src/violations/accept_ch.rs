// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Accept-CH` defects — a member RFC 8942 § 3.1 does not let the field carry.
//!
//! The field is a List, so whether it parses is the Structured Fields
//! subject's, reported by the rule that parses every Structured Field. What is
//! left is the type of its members, which § 3.1 binds with a MUST: each is a
//! Token, the name of a hint the server asks for. And the response's place:
//! § 3.1 has a user agent ignore the opt-in on a transport that is not secure.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The field: a List whose members are Tokens.
pub const RFC_8942_3_1: SpecRef = SpecRef {
    spec: "RFC 8942",
    section: Some("3.1"),
    url: "https://www.rfc-editor.org/rfc/rfc8942.html#section-3.1",
    note: "The Accept-CH Response Header Field — its value MUST be an sf-list whose members are Tokens, each a hint the server opts in to receive",
};

defects! {
    /// A member that is not a Token: `Accept-CH: "Sec-CH-UA-Model"`, a hint
    /// written as a String, or `(Sec-CH-UA)`, an Inner List.
    ///
    /// § 3.1 names each hint the server opts in to as a Token; a user agent
    /// matching the members against the hints it knows finds none in a
    /// member of another type, so the hint is not sent.
    ///
    /// `error`, from the MUST, which binds the server sending the field.
    ///
    // cite(RFC 8942 § 3.1): "Its value MUST be an sf-list (Section 3.1 of [RFC8941]) whose members are Tokens (Section 3.3.4 of [RFC8941])."
    ACCEPT_CH_MEMBER_INVALID = {
        id: "accept_ch_member_invalid",
        title: "An Accept-CH member is not a Token",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_8942_3_1],
        strength: Strength::Must,
    }

    /// An `Accept-CH` on a response to a request the target says went to a
    /// URL that is not potentially trustworthy: `http://example.com/`.
    ///
    /// § 3.1 has the user agent ignore an opt-in delivered over a transport
    /// that is not secure, so no hint the field names is sent on a later
    /// request, and the field reads to every operator as though it opted in.
    /// **Read only where the target says so**, as
    /// `cookie_secure_conflicting` is: an origin-form request states no
    /// scheme, and a request to the user agent's own machine is a secure
    /// context (Secure Contexts § 3.1), where browsers act on the field.
    ///
    /// **`_conflicting`**: the field and the transport the response answered
    /// disagree, and neither is wrong on its own.
    ///
    /// `warn`, and `Unstated`. The sentence binds the user agent, so it states
    /// nothing about the server reported here, and what is lost is the
    /// opt-in: the hints are not sent, and nothing the user agent stores is
    /// discarded, which is the difference from `cookie_secure_conflicting`'s
    /// `error`.
    ///
    // cite(RFC 8942 § 3.1): "The opt-in MUST be ignored if delivered over non-secure transport (using a scheme different from HTTPS)."
    ACCEPT_CH_CONFLICTING = {
        id: "accept_ch_conflicting",
        title: "Accept-CH is sent on a response a user agent ignores it on",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_8942_3_1],
        strength: Strength::Unstated,
    }
}
