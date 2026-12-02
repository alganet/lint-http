// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `entity-tag` defects — the five ways a validator is not one.
//!
//! One production, three fields: an `ETag` a response sends, and the
//! `If-Match` and `If-None-Match` lists a request sends back. RFC 9110 § 8.8.3
//! writes `entity-tag = [ weak ] opaque-tag` once and the conditional fields
//! take it by name, so a tag that never opened its quotes is the same defect
//! whichever direction it travelled in — which is worth saying out loud here,
//! because the two conditional rules are the pair Phase 4 will look at first
//! and this is the part of them that was never each rule's own.
//!
//! **The interior is not a `quoted-string`, and reading it as one is what the
//! reader beneath these entries had been doing.** `etagc` admits the backslash
//! as an ordinary character and admits no DQUOTE at all: there is no escape
//! inside an opaque-tag, so `"a\"` is a tag ending in a backslash and `"a\"b"`
//! is a tag that closed early with `b"` left over. The quoted-string reader
//! answered the opposite on both.
//!
//! **A value that ends in its DQUOTE is read with that DQUOTE closing it**, so
//! `"a\"b"` is a tag holding a DQUOTE ([`ETAG_CHARACTER_FORBIDDEN`]), and one
//! that does not is a tag closed before the end with text after it
//! ([`ETAG_TRAILING_CHARACTER_FORBIDDEN`]): one reading of where the tag ends,
//! taken from the octet a sender most plausibly meant as its last. The start
//! is read the same way from the other side: a value with two DQUOTEs that
//! does not open with one is a tag with something before it
//! ([`ETAG_LEADING_CHARACTER_FORBIDDEN`]), and not one missing a delimiter.
//!
//! **One entry is not about the production.** A strong tag is a claim about
//! the octets it names — that no other representation of the resource carries
//! it unless its data is identical — and a well-formed tag can make that claim
//! falsely. [`ETAG_CONFLICTING`] is the one case the wire shows: the same
//! strong tag on two responses whose content codings differ.

use crate::helpers::validator::EntityTagDefect;
use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::{defects, ViolationDef};

/// The whole production and its character class, which is one section: the
/// weakness indicator, the two delimiters and `etagc`.
pub const RFC_9110_8_8_3: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("8.8.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.3",
    note: "Entity Tags — `entity-tag = [ weak ] opaque-tag`, `weak = %s\"W/\"` (case-sensitive by the `%s` prefix), `opaque-tag = DQUOTE *etagc DQUOTE`, and `etagc` as VCHAR minus the DQUOTE plus obs-text",
};

/// Validator strength, and the one example § 8.8.1 gives of a validator that
/// is weak whatever it is labelled.
pub const RFC_9110_8_8_1: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("8.8.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.1",
    note: "Weak versus Strong — a validator shared by two representations of a resource at the same time is weak unless their data is identical, and a gzip-coded and an unencoded representation are the example",
};

defects! {
    /// A weakness indicator in any spelling but `W/`.
    ///
    /// `weak = %s"W/"`, and the `%s` is the whole of why this is a defect
    /// rather than a preference: RFC 5234 § 2.3 makes an unprefixed ABNF string
    /// case-insensitive, so the prefix is the author saying the case matters.
    /// A `w/"abc"` is a sender who meant a weak validator and wrote a value the
    /// production does not generate — which is a different finding from a tag
    /// with no quotes at all, and was reported as one before this subject
    /// existed.
    ///
    // cite(RFC 9110 § 8.8.3, label: weak indicator): "entity-tag = [ weak ] opaque-tag weak       = %s"W/""
    ETAG_WEAK_INDICATOR_INVALID = {
        id: "etag_weak_indicator_invalid",
        title: "Weakness indicator is not written W/",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_8_8_3],
        strength: Strength::Grammar,
    }

    /// No opening DQUOTE, or nothing closing it.
    ///
    /// The `opaque-tag` *is* its two delimiters and what they enclose, so a
    /// value missing one of them has no interior to examine rather than a bad
    /// one — the same shape `quoted_string_delimiter_missing` has, at a
    /// production that shares the delimiters and nothing else.
    ///
    // cite(RFC 9110 § 8.8.3, label: opaque-tag): "opaque-tag = DQUOTE *etagc DQUOTE"
    ETAG_DELIMITER_MISSING = {
        id: "etag_delimiter_missing",
        title: "Entity-tag is not quoted",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_8_8_3],
        strength: Strength::Grammar,
    }

    /// A character `etagc` does not admit.
    ///
    /// One entry over the whole class, and the reason is the class: `%x21 /
    /// %x23-7E / obs-text` is one line refusing the DQUOTE, SP, the controls
    /// and DEL together, and an operator who wants the tag re-quoted wants it
    /// re-quoted whichever of them arrived. Three of them reach it: the
    /// DQUOTE, SP and HTAB, which a `HeaderValue` admits (`"a b"`, `"a<HTAB>b"`);
    /// the other controls and DEL are refused before any rule reads the value.
    /// The DQUOTE is the interesting one, because a tag holding a DQUOTE closed
    /// somewhere its sender did not mean it to.
    ///
    // cite(RFC 9110 § 8.8.3): "etagc      = %x21 / %x23-7E / obs-text ; VCHAR except double quotes, plus obs-text"
    ETAG_CHARACTER_FORBIDDEN = {
        id: "etag_character_forbidden",
        title: "Entity-tag holds a character etagc does not admit",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_8_8_3],
        strength: Strength::Grammar,
    }

    /// A whole `opaque-tag`, closed before the value ends, with text after it.
    ///
    /// **Both delimiters are there**, so the defect is not
    /// [`ETAG_DELIMITER_MISSING`], which was reported here and told the sender
    /// of `"6acbdd08-5ebe6"/640` that its tag must sit between two double
    /// quotes — which it does. An image service writing the variant after the
    /// tag, `/640` for a width, is the shape: one validator per rendition was
    /// meant, and the place for the rendition is inside the quotes. The
    /// finding names the first character after the close, the way
    /// `mailbox_trailing_character_forbidden` names what follows a complete
    /// `addr-spec`.
    ///
    /// `error` with the family: one sender writing one value the production
    /// does not generate, and a recipient comparing tags character by
    /// character (§ 8.8.3.2) has no rule for which part of it is the tag.
    ///
    // cite(RFC 9110 § 8.8.3, label: opaque-tag ends the production): "entity-tag = [ weak ] opaque-tag weak = %s"W/" opaque-tag = DQUOTE *etagc DQUOTE"
    ETAG_TRAILING_CHARACTER_FORBIDDEN = {
        id: "etag_trailing_character_forbidden",
        title: "Entity-tag is followed by something after its closing quote",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_8_8_3],
        strength: Strength::Grammar,
    }

    /// A whole `opaque-tag` with something written before its opening DQUOTE.
    ///
    /// **Both delimiters are there**, so this is not [`ETAG_DELIMITER_MISSING`]
    /// either, which was reported here and told the sender of `x"abc"` that
    /// its tag must sit between two double quotes — which it does. It is the
    /// mirror of [`ETAG_TRAILING_CHARACTER_FORBIDDEN`]: the production is
    /// `[ weak ] opaque-tag` with nothing between the two parts and nothing
    /// before the first, so a space after `W/`, a `W` that lost its slash and
    /// a prefix written outside the quotes are all text where the tag must
    /// open. The finding names the first character, which is where the value
    /// stops being the production.
    ///
    /// `error` with the family: one sender writing one value the production
    /// does not generate, and a recipient comparing tags character by
    /// character (§ 8.8.3.2) has no rule for which part of it is the tag.
    ///
    // cite(RFC 9110 § 8.8.3, label: opaque-tag opens the production): "entity-tag = [ weak ] opaque-tag weak = %s"W/" opaque-tag = DQUOTE *etagc DQUOTE"
    ETAG_LEADING_CHARACTER_FORBIDDEN = {
        id: "etag_leading_character_forbidden",
        title: "Entity-tag has something before its opening quote",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_8_8_3],
        strength: Strength::Grammar,
    }

    /// An `ETag` whose whole value is `*`.
    ///
    /// **Worth an id of its own although [`ETAG_DELIMITER_MISSING`] would
    /// catch it**, and the reason is which mistake it is: `*` is the one
    /// non-tag an `ETag` plausibly holds, written by a server copying the shape
    /// of the conditional fields that *do* take it. `If-Match: *` and
    /// `If-None-Match: *` are conforming values with meanings of their own, and
    /// a server that has read those and not § 8.8.3 writes this.
    ///
    /// **`_forbidden` rather than `_malformed`** for the same reason: reporting
    /// it as a quoted string with no DQUOTEs describes the octets and not the
    /// mistake, and a sender reading that finding would go looking for a
    /// missing quote instead of a wildcard that this field has no place for.
    ///
    /// `error`, and `Grammar`, with [`ETAG_DELIMITER_MISSING`]: `*` derives
    /// from no `opaque-tag`, which opens and closes on DQUOTE, so the value is
    /// the same failed production the unquoted tag is, named for the mistake
    /// that wrote it. A separate id says which mistake; it does not make the
    /// value any less outside the grammar, and RFC 9110 § 2.2's sender MUST
    /// NOT reaches it as it reaches its sibling. What is lost is a tag a
    /// client could make a conditional request from.
    ///
    // cite(RFC 9110 § 8.8.3): "An entity tag consists of an opaque quoted string, possibly prefixed by a weakness indicator."
    // cite(RFC 9110 § 8.8.3, label: a wildcard is no opaque-tag): "opaque-tag = DQUOTE *etagc DQUOTE"
    ETAG_WILDCARD_FORBIDDEN = {
        id: "etag_wildcard_forbidden",
        title: "An ETag carries the wildcard the conditional fields take",
        message: "ETag header value '*' is invalid for responses; ETag must be an entity-tag",
        default_severity: Severity::Error,
        spec: &[RFC_9110_8_8_3],
        strength: Strength::Grammar,
    }

    /// One strong entity tag on two responses for the same resource whose
    /// representation data differ: two content codings, or two contents under
    /// one coding.
    ///
    /// **§ 8.8.1's claim is about the octets**, and the coding is the one
    /// difference § 8.8.3.3 names. A strong validator changes whenever the
    /// content a 200 to GET carries does, so two complete bodies of one coding
    /// that differ under one tag break it the same way, with the same harm.
    /// The entry once read only the codings, and five resources on real
    /// traffic sent one strong tag on two different gzip or br bodies.
    ///
    /// **A content coding is part of the representation data**, so a `gzip`
    /// response and an unencoded one are two sequences of octets, and a strong
    /// tag says its octets are the only ones that carry it. § 8.8.1 gives this
    /// pairing as *the* example of a validator that is weak — the `W/` is what
    /// the sender left off — and § 8.8.3's note says why the difference is
    /// worth keeping: a cache updating a stored response from a `304`, and a
    /// client resuming with `If-Range`, both take a matching strong tag to mean
    /// the bytes they hold are the bytes the server would send. A client that
    /// fetched the first half of the `br` body and asks for the rest under the
    /// tag gets the rest of the unencoded one.
    ///
    /// **`_conflicting`: two responses, each well formed, that cannot both be
    /// telling the truth.** Nothing in either message is wrong on its own, and
    /// which one to change — a distinct tag per coding, or `W/` on both — is
    /// the operator's choice, so the finding names both codings and the tag.
    ///
    /// **Two media types under one tag are not this.** § 8.8.1 says outright
    /// that two representations differing only in metadata may share a strong
    /// validator, and the content coding is the one difference it names as not
    /// metadata.
    ///
    /// `warn`, and `Unstated`: neither sentence carries a keyword, and the
    /// level is the consequence — a spliced range or a stored response
    /// freshened with the other coding's metadata is corrupt content, delivered
    /// by a cache or client that did everything right.
    ///
    // cite(RFC 9110 § 8.8.1): "if the origin server sends the same validator for a representation with a gzip content coding applied as it does for a representation with no content coding, then that validator is weak."
    // cite(RFC 9110 § 8.8.3.3): "Content codings are a property of the representation data, so a strong entity tag for a content-encoded representation has to be distinct from the entity tag of an unencoded representation to prevent potential conflicts during cache updates and range requests."
    ETAG_CONFLICTING = {
        id: "etag_conflicting",
        title: "One strong entity tag names two representations",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_8_8_1, RFC_9110_8_8_3],
        strength: Strength::Unstated,
    }
}

/// The defect a parsed [`EntityTagDefect`] reports as.
pub fn entity_tag_defect(defect: EntityTagDefect) -> &'static ViolationDef {
    match defect {
        EntityTagDefect::WeakIndicatorInvalid => &ETAG_WEAK_INDICATOR_INVALID,
        EntityTagDefect::DelimiterMissing => &ETAG_DELIMITER_MISSING,
        EntityTagDefect::BadCharacter(_) => &ETAG_CHARACTER_FORBIDDEN,
        EntityTagDefect::TrailingCharacter(_) => &ETAG_TRAILING_CHARACTER_FORBIDDEN,
        EntityTagDefect::LeadingCharacter(_) => &ETAG_LEADING_CHARACTER_FORBIDDEN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Five variants, five ids: the prefix, the delimiters, the class, what
    /// follows the close, and what comes before the open.
    #[test]
    fn each_entity_tag_defect_maps_to_its_own_id() {
        for (defect, id) in [
            (
                EntityTagDefect::WeakIndicatorInvalid,
                "etag_weak_indicator_invalid",
            ),
            (EntityTagDefect::DelimiterMissing, "etag_delimiter_missing"),
            (
                EntityTagDefect::BadCharacter('"'),
                "etag_character_forbidden",
            ),
            (
                EntityTagDefect::TrailingCharacter('/'),
                "etag_trailing_character_forbidden",
            ),
            (
                EntityTagDefect::LeadingCharacter('x'),
                "etag_leading_character_forbidden",
            ),
        ] {
            assert_eq!(entity_tag_defect(defect).id, id);
        }
    }

    /// The severities came out flat, and that is a finding rather than an
    /// omission: nothing here is invisible (a control octet cannot reach a
    /// field value), nothing parses into something impossible, and every one of
    /// the five is one sender writing one value the production does not
    /// generate.
    #[test]
    fn the_five_defects_rank_together() {
        for def in [
            &ETAG_WEAK_INDICATOR_INVALID,
            &ETAG_DELIMITER_MISSING,
            &ETAG_CHARACTER_FORBIDDEN,
            &ETAG_TRAILING_CHARACTER_FORBIDDEN,
            &ETAG_LEADING_CHARACTER_FORBIDDEN,
        ] {
            assert_eq!(def.default_severity, Severity::Error);
        }
    }
}
