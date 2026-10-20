// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Sec-Purpose` defects — a value Fetch § 3.8 does not let the field carry.
//!
//! The field is an Item, so whether it parses is the Structured Fields
//! subject's, reported by the rule that parses every Structured Field. What is
//! left is the type of the Item: Fetch writes the field as "a structured
//! header whose value must be a token", in the lower-case keyword the Infra
//! Standard makes binding for every WHATWG document.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The field: an Item whose value is a Token, of which `prefetch` is the one
/// defined.
pub const FETCH_3_8: SpecRef = SpecRef {
    spec: "Fetch",
    section: Some("3.8"),
    url: "https://fetch.spec.whatwg.org/#sec-purpose-header",
    note: "`Sec-Purpose` — a structured header whose value must be a token; the sole token defined is `prefetch`",
};

defects! {
    /// A `Sec-Purpose` whose Item is not a Token: `"prefetch"`, a String, or
    /// `1`, `?1`, `:cHJlZmV0Y2g=:`.
    ///
    /// Fetch § 3.8 gives the field one type and binds it with a keyword the
    /// Infra Standard makes binding in lower case. A String spelling the one
    /// defined token is the usual shape, from a client quoting the value as it
    /// would a parameter; a server reading the field as a Token finds none.
    ///
    /// **Not about which Token.** § 3.8 says the sole token defined is
    /// `prefetch` and attaches no keyword to it, so another Token is a
    /// purpose this document does not name, not a value it refuses.
    ///
    /// `error`, from the `must`, which binds the user agent sending the
    /// request.
    ///
    // cite(Fetch § 3.8): "The `Sec-Purpose` header field is a structured header whose value must be a token."
    SEC_PURPOSE_VALUE_INVALID = {
        id: "sec_purpose_value_invalid",
        title: "Sec-Purpose is not a Token",
        message: "",
        default_severity: Severity::Error,
        spec: &[FETCH_3_8],
        strength: Strength::Must,
    }
}
