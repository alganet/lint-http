// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Accept-CH` defects — a member RFC 8942 § 3.1 does not let the field carry.
//!
//! The field is a List, so whether it parses is the Structured Fields
//! subject's, reported by the rule that parses every Structured Field. What is
//! left is the type of its members, which § 3.1 binds with a MUST: each is a
//! Token, the name of a hint the server asks for.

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
}
