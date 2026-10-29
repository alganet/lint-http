// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Cache-Status` defects — a member or a parameter written in a type its
//! definition does not give it.
//!
//! RFC 9211 makes the field a List, so whether it parses is the Structured
//! Fields subject's, reported by the rule that parses every Structured Field.
//! What is left is the layer above the parse: § 2 says what each member's item
//! is, and § 2.1 to § 2.8 the type of each parameter it defines. A value that
//! parses and has another type is a well-formed List member that breaks a
//! constraint its field's definition sets, and RFC 9651 § 2.2 has a recipient
//! ignore the entire field when that happens, since RFC 9211 defines no other
//! handling.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The field: a List, each member a cache's identifier, and the parameters
/// § 2.1 to § 2.8 define on it.
pub const RFC_9211_2: SpecRef = SpecRef {
    spec: "RFC 9211",
    section: Some("2"),
    url: "https://www.rfc-editor.org/rfc/rfc9211.html#section-2",
    note: "The Cache-Status HTTP Response Header Field — a List whose members each identify a cache, an identifier that MUST be a String or Token, and the eight parameters (hit, fwd, fwd-status, ttl, stored, collapsed, key, detail) with the type of each",
};

/// What a recipient does with a field whose own constraints are broken.
pub const RFC_9651_2_2: SpecRef = SpecRef {
    spec: "RFC 9651",
    section: Some("2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9651.html#section-2.2",
    note: "Error Handling — a field that fails parsing is ignored, and so is one whose field-specific constraints are violated, unless its definition defines other handling",
};

defects! {
    /// A member that identifies its cache with an item other than a String
    /// or a Token: `Cache-Status: 1; hit`, `Cache-Status: (a b); hit`.
    ///
    /// § 2 has each member identify the cache that inserted it, by a product
    /// or service name, a host name, an address or a generated string, and
    /// binds that identifier to two types in the section's one keyword. A
    /// number, a Boolean, a Byte Sequence or an Inner List is a member the
    /// List admits and the field does not.
    ///
    /// `error`, from the MUST, which binds the cache that appended the member.
    ///
    // cite(RFC 9211 § 2): "Each List member identifies the cache that inserted it, and this identifier MUST be a String or Token."
    CACHE_STATUS_MEMBER_INVALID = {
        id: "cache_status_member_invalid",
        title: "A Cache-Status member identifies its cache with something other than a String or Token",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9211_2],
        strength: Strength::Must,
    }

    /// A parameter § 2 defines, written in another type: `ttl="10"`,
    /// `hit=1`, `fwd="miss"`, a bare `ttl`.
    ///
    /// Each definition names its type in a sentence of its own — `hit`,
    /// `stored` and `collapsed` a Boolean, `fwd` a Token, `fwd-status` and
    /// `ttl` an Integer, `key` a String, `detail` a String or a Token — and a
    /// parameter written with no `=` is the Boolean true (RFC 9651 § 4.2.3.2),
    /// which only the three Boolean parameters may be. A parameter no
    /// definition names is an extension and is not judged.
    ///
    /// `warn`, and `Unstated`: the definitions state each type with no
    /// keyword, so no sentence obliges the cache in BCP 14's words, and the
    /// level is the Structured Fields subject's, for its reason. What it
    /// costs is the field: RFC 9651 § 2.2 has a recipient ignore the entire
    /// field when a constraint its definition sets is violated, and RFC 9211
    /// defines no other handling, so every cache's report in it is lost to
    /// the debugging it was sent for.
    ///
    // cite(RFC 9651 § 2.2): "When field-specific constraints are violated, the entire field is also ignored, unless the field definition defines other handling requirements."
    CACHE_STATUS_PARAMETER_INVALID = {
        id: "cache_status_parameter_invalid",
        title: "A Cache-Status parameter is written in a type its definition does not give it",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9211_2],
        strength: Strength::Unstated,
    }

    /// A member that says its cache satisfied the request and forwarded it:
    /// `ExampleCache; hit; fwd=miss`.
    ///
    /// § 2.1 defines `hit` as a request "not forwarded" and § 2.2 `fwd` as
    /// one that "went forward towards the origin", and calls the two
    /// exclusive. A member carrying a true `hit` and a `fwd` states both, so
    /// the one field a cache writes to say what it did says two things that
    /// cannot both be so of this request. A
    /// `hit=?0` beside a `fwd` agrees with it. Where a key is written twice,
    /// the value RFC 9651 § 4.2.3.2 keeps, the last, is the one read.
    ///
    /// `warn`, with `status_405_allow_conflicting`: two statements in one
    /// message contradict each other and the sender is the one to say which
    /// holds. `Unstated`: § 2.1's sentence is "should", lowercase, which RFC
    /// 8174 keeps from being a keyword, so no requirement is broken, and no
    /// recipient handling is defined for it.
    ///
    // cite(RFC 9211 § 2.1): "The value of "hit" is a Boolean that, when true, indicates that the request was satisfied by the cache; that is, it was not forwarded, and the response was obtained from the cache."
    // cite(RFC 9211 § 2.2): ""fwd", when present, indicates that the request went forward towards the origin; its value is a Token that indicates why."
    CACHE_STATUS_PARAMETER_CONFLICTING = {
        id: "cache_status_parameter_conflicting",
        title: "A Cache-Status member says its cache both satisfied the request and forwarded it",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9211_2],
        strength: Strength::Unstated,
    }
}
