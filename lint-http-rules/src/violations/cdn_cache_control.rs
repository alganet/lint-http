// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `CDN-Cache-Control` defects — a targeted field's directive written as a
//! value its definition does not infer.
//!
//! RFC 9213 makes a targeted field a Dictionary, so whether it parses is the
//! Structured Fields subject's, reported by the rule that parses every
//! Structured Field. What is left is the layer above the parse: the directives
//! keep their `Cache-Control` meanings, and § 2.1 maps each one's value onto a
//! Structured Fields type — `max-age` an Integer, `no-store` the Boolean true,
//! `no-cache` the Boolean true or a String — then binds the sender to that
//! mapping. A value that parses and has another type is a well-formed
//! Dictionary member a CDN is told not to consume.
//!
//! **Only the registered field is this subject.** RFC 9213 § 2.4 forbids
//! reading the `-Cache-Control` suffix as the definition, and `CDN-Cache-Control`
//! is the one targeted field the registry holds.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The targeted field's parsing, and the sentence binding the type of each
/// directive's value.
pub const RFC_9213_2_1: SpecRef = SpecRef {
    spec: "RFC 9213",
    section: Some("2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9213.html#section-2.1",
    note: "Parsing targeted fields — a Dictionary whose members are cache directives, each value mapped onto the Structured Fields type its directive infers, and a sender bound not to generate any other",
};

defects! {
    /// `CDN-Cache-Control: max-age="3600"`, `max-age=3600.0`, `no-store=1`,
    /// `private=set-cookie` — a directive whose value parses as a type its
    /// definition does not infer.
    ///
    /// **§ 2.1 does the inference, and the directives' own sections supply
    /// it.** A `delta-seconds` directive is a non-negative Integer; a directive
    /// defined without an argument is the Boolean true, which a member with no
    /// `=` already is; `no-cache` and `private` are the Boolean true or a String
    /// listing field names. An extension directive infers whatever its own
    /// document defines, and one no document here defines infers nothing this
    /// entry can read, so it is not judged.
    ///
    /// **Not the Structured Fields entry.** The value derives: `"3600"` is a
    /// String and `3600.0` a Decimal, both legal members of a legal Dictionary,
    /// so the field is consumed and only this directive is not. That is the
    /// harm, and it is quiet: the next sentence has a CDN not consume such a
    /// value, so the lifetime the line states reaches no cache that follows it,
    /// while the field still parses and still stands in for `Cache-Control`.
    ///
    /// `error`: the sentence is a MUST NOT and it binds the sender of the
    /// field, the origin that wrote the directive.
    ///
    // cite(RFC 9213 § 2.1): "Implementations MUST NOT generate values that violate these inferred constraints on the cache directive's value."
    // cite(RFC 9213 § 2.1): "For example, the max-age directive (Section 5.2.2.1 of [HTTP-CACHING]) has an integer value; no-store (Section 5.2.2.5 of [HTTP-CACHING]) always has a Boolean true value, and no-cache (Section 5.2.2.4 of [HTTP-CACHING]) has a value that can be either Boolean true or a string containing a comma-delimited list of field names."
    // cite(RFC 9213 § 2.1): "Implementations SHOULD NOT consume values that violate these inferred constraints."
    CDN_CACHE_CONTROL_DIRECTIVE_INVALID = {
        id: "cdn_cache_control_directive_invalid",
        title: "A CDN-Cache-Control directive's value violates the type its definition infers",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9213_2_1],
        strength: Strength::Must,
    }
}
