// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Base64 defects — a value that does not decode, wherever it was carried.
//!
//! RFC 4648's encoding is read in at least three places here: the
//! `basic-credentials` of an `Authorization`, the `Sec-WebSocket-Key` of a
//! handshake, and its `Sec-WebSocket-Accept` answer. None of those fields
//! restates a character of it, so what is wrong with a mangled value is never a
//! fact about credentials or about WebSockets, and an operator who does not
//! care about a mangled encoding says so in one place for all of them.
//!
//! **Three entries, and every reader says which of RFC 4648's checks a value
//! fails** — the alphabet, the quantum, or pad bits a conforming encoder
//! zeroes — through [`decode_error_defect`]. There was a fourth,
//! `base64_malformed`, which answered for a reader that asked only whether
//! the value decoded at all: the digest fields'. Its sentence was § 3.3's
//! about characters outside the alphabet, and an unpadded digest, a `=` in
//! the middle of one and one with its spare bits set drew it, none of which
//! holds such a character. It was split into the three it stood for.
//!
//! **This said the `Basic` reader could name nothing finer**, on the ground
//! that `base64::DecodeError` distinguishes nothing this catalogue could name.
//! It distinguishes exactly the three: `InvalidByte` is the alphabet (or a `=`
//! where no padding goes, which is the quantum's), `InvalidLength` and
//! `InvalidPadding` the quantum, `InvalidLastSymbol` the pad bits. So an
//! unpadded credential and one with its spare bits set drew one sentence about
//! characters outside the alphabet, which neither held.
//!
//! **The whitespace/control split `docs/development.md` mandates is declined,
//! and the reason is that no second sentence draws it.** Where a subject
//! separates the octets nobody typed from the ones a sender chose, it does so
//! because two different sentences refuse them — a field value's grammar
//! excludes the control octet, the production's alphabet excludes the rest.
//! RFC 4648 § 3.3 is one MUST over every character outside the sixty-four, and
//! it does not care which one; the message names the octet, and the catalogue
//! does not pretend to a distinction the specification declines to make.

use crate::helpers::websocket::SecWebSocketKeyDefect;
use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::{defects, ViolationDef};

/// The instruction that makes a malformed encoding a finding rather than a
/// judgment call — and it is addressed to the *decoder*, which is what a proxy
/// reading someone else's credentials is.
pub const RFC_4648_3_3: SpecRef = SpecRef {
    spec: "RFC 4648",
    section: Some("3.3"),
    url: "https://www.rfc-editor.org/rfc/rfc4648.html#section-3.3",
    note: "Interpretation of non-alphabet characters — a MUST to reject data outside the base alphabet, unless the referring specification says otherwise",
};

/// The shape of an encoding, stated as arithmetic: four characters per
/// twenty-four bits, and a final group padded out to them.
pub const RFC_4648_4: SpecRef = SpecRef {
    spec: "RFC 4648",
    section: Some("4"),
    url: "https://www.rfc-editor.org/rfc/rfc4648.html#section-4",
    note: "Base 64 Encoding — the 24-bit group written as four characters, and the padding that completes a final group of fewer bits",
};

/// The one requirement here that a decoder is free to ignore, which is why the
/// defect it names defaults below the other three.
pub const RFC_4648_3_5: SpecRef = SpecRef {
    spec: "RFC 4648",
    section: Some("3.5"),
    url: "https://www.rfc-editor.org/rfc/rfc4648.html#section-3.5",
    note: "Canonical encoding — the discarded bits of a final symbol MUST be zero in what an encoder writes, and a decoder MAY reject an encoding where they are not",
};

defects! {
    /// An octet the sixty-four characters do not hold, named by the reader —
    /// and § 3.3's MUST is the whole of what makes it a finding rather than a
    /// curiosity, since the encoding itself has no opinion about what a decoder
    /// does with a stray byte.
    ///
    // cite(RFC 4648 § 3.3): "Implementations MUST reject the encoded data if it contains characters outside the base alphabet when interpreting base-encoded data, unless the specification referring to this document explicitly states otherwise."
    BASE64_CHARACTER_FORBIDDEN = {
        id: "base64_character_forbidden",
        title: "Value holds an octet outside the base64 alphabet",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_4648_3_3],
        strength: Strength::Must,
    }

    /// Every character is one the alphabet holds, and the sequence of them is
    /// still not one the encoding produces: a symbol count no group of
    /// twenty-four bits accounts for, or a pad character somewhere other than
    /// the end. **The arithmetic, rather than the alphabet** — which is why it
    /// is a separate entry from the one above and not a severity of it: the
    /// fix is a different fix, and the encoder that produced it failed at a
    /// different step.
    ///
    /// `error`, with [`BASE64_CHARACTER_FORBIDDEN`], and no strength: § 4
    /// describes the encoding and states no keyword. A decoder refuses the
    /// value either way, so what it carried, a digest or a key, is lost.
    ///
    // cite(RFC 4648 § 4): "The encoding process represents 24-bit groups of input bits as output strings of 4 encoded characters."
    BASE64_QUANTUM_MALFORMED = {
        id: "base64_quantum_malformed",
        title: "Value is not a whole number of base64 groups",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_4648_4],
    }

    /// A final symbol carrying bits a conforming encoder sets to zero. The
    /// value decodes, and to exactly the octets it meant; what is wrong is that
    /// the same octets have a canonical spelling and this is not it.
    ///
    /// **`error`, and this entry used to be the subject's one exception.** The
    /// other three name values a decoder is instructed to reject; § 3.5 leaves
    /// a decoder a choice in the same breath it states the requirement —
    /// *"MAY chose to reject an encoding if the pad bits have not been set to
    /// zero"* — and the document defining the field this is first reported for
    /// prints such a value in its own NOTE. So the message arrives, and the
    /// octets are the right octets.
    ///
    /// **None of that is addressed to the sender.** What is addressed to the
    /// sender is that conforming encoders MUST set the bits to zero, and this
    /// finding is addressed to whoever wrote the encoder. The decoder's licence
    /// is still the reason an operator might turn this one entry down.
    ///
    /// `_invalid` rather than `_malformed` for the same reason: the value
    /// derives from the production, and what refuses it is a sentence past the
    /// grammar.
    ///
    // cite(RFC 4648 § 3.5): "These pad bits MUST be set to zero by conforming encoders, which is described in the descriptions on padding below."
    BASE64_PAD_BITS_INVALID = {
        id: "base64_pad_bits_invalid",
        title: "Final base64 symbol carries bits a conforming encoder zeroes",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_4648_3_5],
        strength: Strength::Must,
    }
}

/// The defect a decoder's refusal reports as, for every reader of the
/// standard alphabet.
///
/// `base64::DecodeError` distinguishes exactly the three checks: a byte
/// outside the alphabet, a count or a padding no group of symbols makes, and
/// a last symbol whose spare bits are set. A `=` out of place is the
/// arithmetic's, not the alphabet's: it is one of the sixty-five characters.
pub fn decode_error_defect(error: &base64::DecodeError) -> &'static ViolationDef {
    match error {
        base64::DecodeError::InvalidByte(_, b'=') => &BASE64_QUANTUM_MALFORMED,
        base64::DecodeError::InvalidByte(..) => &BASE64_CHARACTER_FORBIDDEN,
        base64::DecodeError::InvalidLength(_) | base64::DecodeError::InvalidPadding => {
            &BASE64_QUANTUM_MALFORMED
        }
        base64::DecodeError::InvalidLastSymbol { .. } => &BASE64_PAD_BITS_INVALID,
    }
}

/// The defect a [`SecWebSocketKeyDefect`] reports as.
///
/// Three of the four verdicts are this subject's and the fourth is not an
/// encoding defect at all: a base64 spelling of twelve octets is a perfectly
/// good base64 spelling, and the sixteen is RFC 6455's sentence about what the
/// field carries. That one is
/// [`sec_websocket_key`](crate::violations::sec_websocket_key)'s, which is why
/// this mapping crosses subjects rather than answering `None` — **a reader
/// whose verdicts belong to two subjects is still one mapping**, the shape
/// `word_defect` has for the alternation it splits.
///
/// The mapping lives here rather than in a file named after the helper for the
/// reason every mapping in this catalogue is shelved that way — the first thing
/// this reader measures is the encoding, and a
/// subject file holding nothing but a mapping fn would carry no `// cite` and
/// fail the citation ratchet on the spot.
pub fn sec_websocket_key_defect(defect: &SecWebSocketKeyDefect) -> &'static ViolationDef {
    match defect {
        SecWebSocketKeyDefect::Alphabet(_) => &BASE64_CHARACTER_FORBIDDEN,
        SecWebSocketKeyDefect::Shape => &BASE64_QUANTUM_MALFORMED,
        SecWebSocketKeyDefect::PadBits => &BASE64_PAD_BITS_INVALID,
        SecWebSocketKeyDefect::Length(_) => {
            &crate::violations::sec_websocket_key::SEC_WEBSOCKET_KEY_LENGTH_INVALID
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::websocket::sec_websocket_key_defect as read_key;

    /// The mapping, written against the reader: four verdicts, four ids, and
    /// the fourth belonging to the field rather than to the encoding. The
    /// values are the ones RFC 6455's own examples and NOTE reach.
    #[test]
    fn the_three_encoding_verdicts_are_three_ids_and_the_length_is_another_subjects() {
        let id = |value: &str| {
            let defect = read_key(value).expect("a defect");
            sec_websocket_key_defect(&defect).id
        };

        // `!` is not one of the sixty-four, and `=` inside the value is a pad
        // character where no padding goes.
        assert_eq!(id("dGhlIHNhbXBsZSBub25jZQ!="), "base64_character_forbidden");
        assert_eq!(id("dGhlIHNhbXBsZ=Sbm9uY2U="), "base64_quantum_malformed");
        // § 4.1's own NOTE prints this spelling of the octets 0x01..0x10.
        assert_eq!(id("AQIDBAUGBwgJCgsMDQ4PEC=="), "base64_pad_bits_invalid");
        // A well-formed encoding of the wrong number of octets is not the
        // encoding's defect, and the id it answers with says whose it is.
        assert_eq!(id("dGhlIHNhbXBsZQ=="), "sec_websocket_key_length_invalid");
        // And the value § 4.1 prints as the field's example is no defect at all.
        assert!(read_key("dGhlIHNhbXBsZSBub25jZQ==").is_none());
    }

    /// Every reader of the encoding declares the three ids its decoder's
    /// refusal sorts into, and none the coarse one that used to stand for all
    /// three. The `Basic` reader was the first to be read this way, and the
    /// digest fields' the last.
    #[test]
    fn every_reader_declares_the_three_checks() {
        for rule_id in [
            "basic_auth_base64_valid",
            "digest_header_syntax",
            "sec_websocket_headers_consistent",
        ] {
            let declared: Vec<&str> = crate::rules::all_rules()
                .find(|rule| rule.id() == rule_id)
                .expect("a registered rule")
                .violations()
                .iter()
                .map(|def| def.id)
                .collect();
            for id in [
                "base64_character_forbidden",
                "base64_quantum_malformed",
                "base64_pad_bits_invalid",
            ] {
                assert!(declared.contains(&id), "{rule_id}: {declared:?}");
            }
            assert!(crate::violations::by_id("base64_malformed").is_none());
        }
    }

    /// The three refusals, one id each, and a `=` out of place is the
    /// quantum's.
    #[test]
    fn a_decoders_refusal_says_which_check_failed() {
        use base64::Engine;
        let id = |value: &str| {
            let error = base64::engine::general_purpose::STANDARD
                .decode(value)
                .expect_err("a refusal");
            decode_error_defect(&error).id
        };
        assert_eq!(id("YWJj*/8="), "base64_character_forbidden");
        assert_eq!(id("YW=Jj+/8"), "base64_quantum_malformed");
        assert_eq!(id("YWJj+/8"), "base64_quantum_malformed");
        assert_eq!(id("YWJjZ"), "base64_quantum_malformed");
        assert_eq!(id("YWJj+/9="), "base64_pad_bits_invalid");
    }

    /// The three entries sit at one level, and the one that moved is the
    /// argument for the whole subject.
    ///
    /// `base64_pad_bits_invalid` used to sit below the rest because the value
    /// decodes to exactly the octets it meant and § 3.5 lets a decoder accept
    /// it. That is a fact about consequences. What the entry cites is *"These
    /// pad bits MUST be set to zero by conforming encoders"* — addressed to
    /// whoever wrote the encoder, which is the sender — and a catalogue that
    /// ranks by obligation cannot read a sender's MUST and report a
    /// preference. The decoder's licence is still true and is still on the
    /// entry; it is no longer what sets the level.
    #[test]
    fn the_subject_ranks_on_the_sentence_and_not_on_what_decodes() {
        assert_eq!(
            BASE64_PAD_BITS_INVALID.default_severity,
            BASE64_CHARACTER_FORBIDDEN.default_severity,
        );
        assert_eq!(
            BASE64_QUANTUM_MALFORMED.default_severity,
            BASE64_CHARACTER_FORBIDDEN.default_severity,
        );
    }
}
