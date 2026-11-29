// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Quoted-string defects — the ways the production between two DQUOTEs is not
//! one.
//!
//! One grammar, nearly everywhere. `quoted-string` is RFC 9110 § 5.6.4's, and this
//! crate reads one out of a `WWW-Authenticate` `auth-param`, a
//! `Cache-Control` directive argument, a `Content-Disposition` `filename`, a
//! `Warning` text, a `TE` parameter and a `Strict-Transport-Security` value,
//! among the many rules and helpers that read one, all through
//! [`crate::helpers::quoted_string`]. So the defect belongs here rather than to
//! whichever field noticed it, and an operator who does not care about an
//! unescaped DQUOTE says so once.
//!
//! **One grammar, and one older notation beside it.** A field written in RFC
//! 2616's or RFC 2068's notation takes its `quoted-string` from that document,
//! whose `qdtext` admits the backslash, so `"C:\tmp\"` closes at its last
//! DQUOTE there and never closes here. Those fields — `Keep-Alive`,
//! `Content-Disposition`, `Strict-Transport-Security`, `Accept-Patch` — are
//! judged again with such backslashes read as `qdtext`, every one or some
//! ([`judged_with_backslash_as_qdtext`]), and a value any reading derives
//! draws none of these entries. `Sec-WebSocket-Extensions` is the one other
//! field read here in RFC 2616's notation, and needs no second reading: RFC
//! 6455 § 9.1 has a quoted value unescape to a `token`, and one whose string
//! closes at a backslash ends in one, which no `token` does.
//!
//! [`judged_with_backslash_as_qdtext`]: crate::helpers::quoted_string::judged_with_backslash_as_qdtext
//!
//! The interior is where the reading happens, and the messages are written
//! against the whole value: a caller embeds them after naming the parameter or
//! the directive the value belonged to.

use crate::helpers::quoted_string::QuotedStringDefect;
use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::quoted_pair::QUOTED_PAIR_MALFORMED;
use crate::violations::{defects, ViolationDef};

/// The production, its interior class and its escape — one section behind all
/// four entries, because § 5.6.4 is where the whole of `quoted-string` is
/// written.
pub const RFC_9110_5_6_4: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("5.6.4"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.4",
    note: "`quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE` — the two delimiters, the class between them, and the backslash escape",
};

defects! {
    /// No opening DQUOTE, or nothing closing it. The production *is* its two
    /// delimiters and what they enclose, so a value missing one of them has no
    /// interior to examine rather than a bad one — which is why this is the one
    /// defect answered before the walk starts.
    ///
    // cite(RFC 9110 § 5.6.4): "quoted-string  = DQUOTE *( qdtext / quoted-pair ) DQUOTE"
    QUOTED_STRING_DELIMITER_MISSING = {
        id: "quoted_string_delimiter_missing",
        title: "Quoted-string is missing one of its DQUOTEs",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_5_6_4],
        strength: Strength::Grammar,
    }

    /// A whole `quoted-string`, closed before the value ends, with text after
    /// it: `realm="x"y`, `charset="utf-8"x`, and `realm="a" charset="UTF-8"`,
    /// a second parameter whose separator was left out. A DQUOTE followed by
    /// whitespace is the close even where the value ends in another DQUOTE.
    ///
    /// **Both delimiters are there**, so the defect is not
    /// [`QUOTED_STRING_DELIMITER_MISSING`], which was reported here and told
    /// the sender a DQUOTE was missing from a value carrying both. The finding
    /// names the first character after the close, as
    /// `etag_trailing_character_forbidden` does for an `opaque-tag`, the
    /// production with the same two delimiters.
    ///
    /// **Here and not on each field**, though what derives from nothing is the
    /// field's `( token / quoted-string )` with content after one alternative
    /// finished: the reader is handed the value as the field cut it and asked
    /// whether it is a `quoted-string`, and the answer it can give is what
    /// follows the one it found. `Server-Timing` reads its values before
    /// asking and keeps its own entry, `server_timing_param_value_malformed`.
    ///
    /// `error` with the family: one sender writing one value the production
    /// does not generate.
    ///
    // cite(RFC 9110 § 5.6.4, label: the closing DQUOTE ends the production): "quoted-string  = DQUOTE *( qdtext / quoted-pair ) DQUOTE"
    QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN = {
        id: "quoted_string_trailing_character_forbidden",
        title: "Quoted-string is followed by something after its closing DQUOTE",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_5_6_4],
        strength: Strength::Grammar,
    }

    /// A whole `quoted-string` with text written before its opening DQUOTE:
    /// `x"t"` where a `Warning`'s warn-text must be one, `h":443"` where an
    /// `Alt-Svc` alt-authority must.
    ///
    /// **Both delimiters are there**, so the defect is not
    /// [`QUOTED_STRING_DELIMITER_MISSING`], which was reported here and told
    /// the sender a DQUOTE was missing from a value carrying both. It is the
    /// mirror of [`QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN`], and the
    /// finding names the first character, as `etag_leading_character_forbidden`
    /// does for an `opaque-tag`.
    ///
    /// **Reported only where the grammar admits the `quoted-string` alone.**
    /// A field writing `( token / quoted-string )` reads a value that does not
    /// open with a DQUOTE as the `token`, and the DQUOTE inside it is the
    /// token's finding, which names it.
    ///
    /// `error` with the family: one sender writing one value the production
    /// does not generate.
    ///
    // cite(RFC 9110 § 5.6.4, label: the opening DQUOTE starts the production): "quoted-string  = DQUOTE *( qdtext / quoted-pair ) DQUOTE"
    QUOTED_STRING_LEADING_CHARACTER_FORBIDDEN = {
        id: "quoted_string_leading_character_forbidden",
        title: "Quoted-string has something before its opening DQUOTE",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_5_6_4],
        strength: Strength::Grammar,
    }

    /// A DQUOTE inside the interior that no backslash introduced. The interior
    /// runs between the production's two delimiters, so a third one closes the
    /// value early and everything after it derives from nothing — which is why
    /// this is the defect most likely to change what a recipient reads rather
    /// than merely to be refused.
    ///
    /// **Only a DQUOTE with no whitespace after it.** `"a"b"` reads its final
    /// DQUOTE as the close and the one before it as inside; `"a" b="c"` is
    /// a string closed before a space and the parameter written after it,
    /// [`QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN`], whose sender left out a
    /// separator and has no quote to escape.
    ///
    // cite(RFC 9110 § 5.6.4): "qdtext         = HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text"
    QUOTED_STRING_QUOTE_ESCAPE_MISSING = {
        id: "quoted_string_quote_escape_missing",
        title: "Quoted-string holds an unescaped DQUOTE",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_5_6_4],
        strength: Strength::Grammar,
    }

    /// A control octet `qdtext` excludes — HTAB is not one of them, since it is
    /// in the class by name. `error` by default, for the reason every other
    /// subject's invisible defect is: `qdtext` runs from %x20 up, so a control
    /// octet in a quoted value is something that happened to it rather than
    /// something a sender chose, and it is in the class a field value is split
    /// with.
    ///
    // cite(RFC 9110 § 5.6.4): "qdtext         = HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text"
    QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN = {
        id: "quoted_string_control_character_forbidden",
        title: "Quoted-string holds a control character",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_5_6_4],
        strength: Strength::Grammar,
        unreachable: "the octet this names is a control octet, and no route carries one to \
                      the rules: on the wire the parser refuses the message before there is \
                      a transaction, and from a capture file `HeaderValue` refuses the \
                      record -- 0x7f with the rest of the class",
    }
}

/// The defect a parsed [`QuotedStringDefect`] reports as.
pub fn quoted_string_defect(defect: QuotedStringDefect) -> &'static ViolationDef {
    match defect {
        QuotedStringDefect::NotQuoted => &QUOTED_STRING_DELIMITER_MISSING,
        QuotedStringDefect::BadQuotedPair | QuotedStringDefect::TrailingEscape => {
            &QUOTED_PAIR_MALFORMED
        }
        QuotedStringDefect::UnescapedQuote => &QUOTED_STRING_QUOTE_ESCAPE_MISSING,
        QuotedStringDefect::ControlCharacter => &QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
        QuotedStringDefect::TrailingCharacter(_) => &QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mapping, spelled out — including the place two variants answer with
    /// one def, which is a decision and not an oversight.
    #[test]
    fn each_quoted_string_defect_maps_to_its_own_id() {
        for (defect, id) in [
            (
                QuotedStringDefect::NotQuoted,
                "quoted_string_delimiter_missing",
            ),
            (QuotedStringDefect::BadQuotedPair, "quoted_pair_malformed"),
            (QuotedStringDefect::TrailingEscape, "quoted_pair_malformed"),
            (
                QuotedStringDefect::UnescapedQuote,
                "quoted_string_quote_escape_missing",
            ),
            (
                QuotedStringDefect::ControlCharacter,
                "quoted_string_control_character_forbidden",
            ),
            (
                QuotedStringDefect::TrailingCharacter('x'),
                "quoted_string_trailing_character_forbidden",
            ),
        ] {
            assert_eq!(quoted_string_defect(defect).id, id);
        }
    }
}
