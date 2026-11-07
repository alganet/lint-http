// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Language tag defects — the seven ways a tag or a range is not one, the
//! eighth, a tag whose subtags are out of the order only a tag is held to, and
//! the ninth, a tag repeating a variant or a singleton.
//!
//! Two fields carry two different productions: `Content-Language` a
//! `language-tag` and `Accept-Language` the broader `language-range`. One
//! validator serves both and checks only what the two agree on, so these
//! defects are the agreement — the character set, the hyphen as a separator,
//! and a first subtag that opens with a letter. A defect that only one of the
//! two productions has does not belong here, which is why there is no
//! subtag-ordering entry.
//!
//! A third reader is a *parameter* rather than a field: RFC 8288 § 3.4.1
//! prints `Language-Tag` as the whole ABNF of a `Link` member's `hreflang`,
//! importing it by name the way it imports `token` and `quoted-string`. So the
//! sentence on the reference below is worded for the production and not for
//! any of the three values that carry it.
//!
//! The severities differ for one reason worth stating: the invisible defects
//! default higher than the visible ones. A control character in a tag is a
//! thing nobody typed and something upstream mangled; a subtag that ran to
//! nine characters is a sender being wrong on purpose.

use crate::helpers::language::LanguageTagDefect;
use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::{defects, ViolationDef};

/// What a tag is made of — the sentence behind every entry here except the
/// empty one. It gives the character set, the hyphen's job as a separator and,
/// with the ABNF beside it, the eight-character ceiling on a subtag.
pub const RFC_5646_2_1: SpecRef = SpecRef {
    spec: "RFC 5646",
    section: Some("2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc5646.html#section-2.1",
    note: "Syntax: the `Language-Tag` production, wherever a field or a parameter carries one. Its prose properties are enforced; its subtag ordering and length classes are not",
};

/// Variant subtags, and the one repeat a tag may not make of them.
pub const RFC_5646_2_2_5: SpecRef = SpecRef {
    spec: "RFC 5646",
    section: Some("2.2.5"),
    url: "https://www.rfc-editor.org/rfc/rfc5646.html#section-2.2.5",
    note: "Variant subtags: the same variant MUST NOT appear twice in a tag (`de-DE-1901-1901` is the RFC's own invalid example)",
};

/// Extension subtags, and the singleton each one opens at most once.
pub const RFC_5646_2_2_6: SpecRef = SpecRef {
    spec: "RFC 5646",
    section: Some("2.2.6"),
    url: "https://www.rfc-editor.org/rfc/rfc5646.html#section-2.2.6",
    note: "Extension subtags: each singleton MUST appear at most once outside private use (`en-a-bbb-a-ccc` is the RFC's own invalid example)",
};

defects! {
    /// A tag with nothing in it: `Accept-Language: ;q=0.5`, a member that is all
    /// weight and no range, or a `Link` member's `hreflang` written with no
    /// value at all — the production is the whole grammar of each of them, and
    /// it generates no empty string. Nothing is trimmed first, so a tag of
    /// spaces reports as a character defect rather than as this one.
    ///
    /// **An empty list *member* is not this defect**, and the examples here used
    /// to say it was. `Accept-Language: en,,fr` and a field whose whole value is
    /// a comma are commas the sender wrote with nothing beside them, which is
    /// [`LIST_MEMBER_EMPTY`](crate::violations::list::LIST_MEMBER_EMPTY) — one
    /// sentence for every list-valued field. This one is the position *inside* a
    /// member that the tag was supposed to fill, which is why a weight can sit
    /// beside it.
    ///
    // cite(RFC 5646 § 2.1): "Language-Tag  = langtag             ; normal language tags"
    LANGUAGE_TAG_EMPTY = {
        id: "language_tag_empty",
        title: "Language tag is empty",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_5646_2_1],
        strength: Strength::Grammar,
    }

    /// A control octet or whitespace inside the tag — neither of which any
    /// sender types. `error` by default: both productions are ASCII
    /// alphanumerics and hyphens throughout, so an octet outside that set in a
    /// field this small is something that happened to the value in transit or
    /// in whatever assembled it.
    ///
    // cite(RFC 5646 § 2.1): "are a sequence of alphanumeric characters (letters and digits), distinguished and separated from other subtags in a tag by a hyphen"
    // cite(RFC 5646 § 2.1): "alphanum      = (ALPHA / DIGIT)     ; letters and numbers"
    LANGUAGE_TAG_WHITESPACE_OR_CONTROL_FORBIDDEN = {
        id: "language_tag_whitespace_or_control_forbidden",
        title: "Language tag holds whitespace or a control character",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_5646_2_1],
        strength: Strength::Grammar,
    }

    /// An octet outside the alphanumerics and `-`: the underscore of `en_US`,
    /// most often, which is the locale spelling of a different ecosystem. Not
    /// only a *visible* one — `obs-text` lands here too, because it is a
    /// character the sender chose that the alphabet does not admit, which is
    /// what this entry claims and what
    /// `LANGUAGE_TAG_WHITESPACE_OR_CONTROL_FORBIDDEN` does not.
    ///
    // cite(RFC 5646 § 2.1): "alphanum      = (ALPHA / DIGIT)     ; letters and numbers"
    LANGUAGE_TAG_CHARACTER_FORBIDDEN = {
        id: "language_tag_character_forbidden",
        title: "Language tag holds a character outside letters, digits and hyphen",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_5646_2_1],
        strength: Strength::Grammar,
    }

    /// A leading or trailing `-`. The hyphen separates subtags, so one at
    /// either end describes a subtag that is not there.
    ///
    /// `error`, from the production, with the subject's other grammar
    /// entries: `langtag` opens on `language` and writes every hyphen in front
    /// of the subtag it introduces.
    ///
    // cite(RFC 5646 § 2.1): "are a sequence of alphanumeric characters (letters and digits), distinguished and separated from other subtags in a tag by a hyphen"
    // cite(RFC 5646 § 2.1): "langtag = language ["-" script] ["-" region] *("-" variant) *("-" extension) ["-" privateuse]"
    LANGUAGE_TAG_EDGE_HYPHEN_FORBIDDEN = {
        id: "language_tag_edge_hyphen_forbidden",
        title: "Language tag starts or ends with a hyphen",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_5646_2_1],
        strength: Strength::Grammar,
    }

    /// Two adjacent hyphens, which is the same missing subtag as the edge case
    /// with neighbours on both sides.
    ///
    /// `error`, from the production: every subtag `langtag` writes after a
    /// hyphen is one character or more.
    ///
    // cite(RFC 5646 § 2.1): "are a sequence of alphanumeric characters (letters and digits), distinguished and separated from other subtags in a tag by a hyphen"
    // cite(RFC 5646 § 2.1): "langtag = language ["-" script] ["-" region] *("-" variant) *("-" extension) ["-" privateuse]"
    LANGUAGE_TAG_SUBTAG_EMPTY = {
        id: "language_tag_subtag_empty",
        title: "Language tag has an empty subtag",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_5646_2_1],
        strength: Strength::Grammar,
    }

    /// A first subtag holding a digit, whether it opens on one (`123-US`) or
    /// reaches one after letters (`e1-US`). The one property RFC 5646's
    /// `language` and RFC 4647's `language-range` agree on where they
    /// otherwise diverge — both write the first subtag as letters alone — which
    /// is why a validator serving both fields may still enforce it.
    ///
    /// **The id says less than the entry**, which is the `x_xss_protection_invalid`
    /// shape: it is the key an operator writes in `[violations.<id>]`, so it
    /// outlives a reading that grew past the leading character. The title and
    /// the sentence say what is wrong with the value.
    ///
    // cite(RFC 5646 § 2.1): "language      = 2*3ALPHA            ; shortest ISO 639 code"
    LANGUAGE_TAG_LEADING_LETTER_MISSING = {
        id: "language_tag_leading_letter_missing",
        title: "Language tag's first subtag is not letters alone",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_5646_2_1],
        strength: Strength::Grammar,
    }

    /// A subtag over eight characters. Every subtag alternative in the grammar
    /// is bounded at eight, the private-use one included, so nothing longer
    /// derives from either production.
    ///
    // cite(RFC 5646 § 2.1): "privateuse    = "x" 1*("-" (1*8alphanum))"
    LANGUAGE_TAG_SUBTAG_LENGTH_INVALID = {
        id: "language_tag_subtag_length_invalid",
        title: "Language subtag is longer than eight characters",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_5646_2_1],
        strength: Strength::Grammar,
    }
    /// A tag every subtag of which the shared floor admits, in an order
    /// RFC 5646's `langtag` does not: `en-US-GB` (a second region), `e-US` (a
    /// one-letter language), `en-a` (a singleton with nothing after it).
    ///
    /// Read only where a field carries a `Language-Tag` (`Content-Language`,
    /// `hreflang`): RFC 4647's `language-range` needs no well-formedness, so
    /// `Accept-Language` is held to the floor alone.
    ///
    /// `error`, from the production: `langtag` writes its subtags in one order,
    /// and a tag out of it derives from none of `Language-Tag`'s alternatives.
    ///
    // cite(RFC 5646 § 2.1): "extension     = singleton 1*("-" (2*8alphanum))"
    LANGUAGE_TAG_MALFORMED = {
        id: "language_tag_malformed",
        title: "Language tag's subtags are in an order RFC 5646 does not write",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_5646_2_1],
        strength: Strength::Grammar,
    }
    /// A variant or a singleton written twice in one tag: `de-DE-1901-1901`,
    /// `en-a-bbb-a-ccc`. Both are the RFC's own examples of a tag that is not
    /// valid.
    ///
    /// **The ABNF generates both**, since `*("-" variant)` and
    /// `*("-" extension)` repeat freely; the two sentences that forbid the
    /// repeat sit in the sections defining each subtag, and § 2.2.9 counts
    /// them among what makes a well-formed tag valid. A singleton inside
    /// private use is outside the sentence (`x-a-a` repeats nothing), so the
    /// walk stops at `x`.
    ///
    /// Read only where a field carries a `Language-Tag`: RFC 4647's ranges
    /// need no well-formedness, so `Accept-Language` is not asked.
    ///
    /// `error`, from the two MUST NOTs, which bind whoever writes the tag.
    ///
    // cite(RFC 5646 § 2.2.5): "The same variant subtag MUST NOT be used more than once within a language tag."
    // cite(RFC 5646 § 2.2.6): "Each singleton subtag MUST appear at most one time in each tag (other than as a private use subtag)."
    LANGUAGE_TAG_SUBTAG_DUPLICATED = {
        id: "language_tag_subtag_duplicated",
        title: "Language tag repeats a variant or a singleton",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_5646_2_2_5, RFC_5646_2_2_6],
        strength: Strength::Must,
    }
}

/// The defect a parsed [`LanguageTagDefect`] reports as.
pub fn tag_defect(defect: LanguageTagDefect<'_>) -> &'static ViolationDef {
    match defect {
        LanguageTagDefect::Empty => &LANGUAGE_TAG_EMPTY,
        LanguageTagDefect::WhitespaceOrControl => &LANGUAGE_TAG_WHITESPACE_OR_CONTROL_FORBIDDEN,
        LanguageTagDefect::BadCharacter(_) => &LANGUAGE_TAG_CHARACTER_FORBIDDEN,
        LanguageTagDefect::HyphenPlacement => &LANGUAGE_TAG_EDGE_HYPHEN_FORBIDDEN,
        LanguageTagDefect::FirstSubtagNotLetters(_) => &LANGUAGE_TAG_LEADING_LETTER_MISSING,
        LanguageTagDefect::EmptySubtag => &LANGUAGE_TAG_SUBTAG_EMPTY,
        LanguageTagDefect::SubtagTooLong(_) => &LANGUAGE_TAG_SUBTAG_LENGTH_INVALID,
        LanguageTagDefect::Misplaced { .. } => &LANGUAGE_TAG_MALFORMED,
        LanguageTagDefect::Repeated { .. } => &LANGUAGE_TAG_SUBTAG_DUPLICATED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Eight variants, eight ids, spelled out: the helper's split is only
    /// worth having if it survives the mapping, and a variant answering with
    /// its neighbour's def would report the right sentence under the wrong
    /// name at the wrong configured severity.
    #[test]
    fn each_language_tag_defect_maps_to_its_own_id() {
        for (defect, id) in [
            (LanguageTagDefect::Empty, "language_tag_empty"),
            (
                LanguageTagDefect::WhitespaceOrControl,
                "language_tag_whitespace_or_control_forbidden",
            ),
            (
                LanguageTagDefect::BadCharacter('_'),
                "language_tag_character_forbidden",
            ),
            (
                LanguageTagDefect::HyphenPlacement,
                "language_tag_edge_hyphen_forbidden",
            ),
            (
                LanguageTagDefect::FirstSubtagNotLetters("1a"),
                "language_tag_leading_letter_missing",
            ),
            (LanguageTagDefect::EmptySubtag, "language_tag_subtag_empty"),
            (
                LanguageTagDefect::SubtagTooLong("toolongsubtag"),
                "language_tag_subtag_length_invalid",
            ),
            (
                LanguageTagDefect::Misplaced {
                    subtag: "GB",
                    why: "",
                },
                "language_tag_malformed",
            ),
        ] {
            assert_eq!(tag_defect(defect).id, id);
        }
    }
}
