// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! JSON defects shared by every field and body read as JSON.
//!
//! **One entry so far, and it exists because the three JSON readers called it
//! something it is not.** A NEL policy, a Report-To group list and a problem
//! details object are each read with `serde_json`, which refuses a number past
//! a double's range. All three reported such a text as "not JSON", under their
//! `_malformed` entries, and NEL's sentence said no policy was registered. The
//! text is JSON — RFC 8259 § 6's grammar admits every number — and a browser's
//! `JSON.parse` reads `1e400` as `Infinity`, so what happens depends on which
//! parser reads it. That is an interoperability hazard, which is what the
//! document says about it, and not a grammar failure.

use crate::lint::Severity;
use crate::rules::SpecRef;
use crate::violations::defects;

/// RFC 8259 § 6: numbers, and the range a parser is let to limit.
pub const RFC_8259_6: SpecRef = SpecRef {
    spec: "RFC 8259",
    section: Some("6"),
    url: "https://www.rfc-editor.org/rfc/rfc8259.html#section-6",
    note: "Numbers — the grammar admits any magnitude, implementations may limit range and precision, and a number past IEEE 754 double's range is named as an interoperability problem",
};

defects! {
    /// A JSON text whose only fault, to this reader, is a number past an IEEE
    /// 754 double's range: `{"max_age":1e400}`.
    ///
    /// **`_invalid`, not `_malformed`**: the number derives from RFC 8259's
    /// grammar, which bounds no magnitude, and is refused past it by a parser
    /// § 9 lets limit range. One parser refuses the text and another — every
    /// browser's — reads the number as `Infinity`, so the field means whatever
    /// the recipient's parser makes of it.
    ///
    /// Shared by the three JSON readers, and uncited by any field's own
    /// document: the sentence is RFC 8259's, and the consequence each reader
    /// states is its own.
    ///
    /// `warn`, and `Unstated`: § 6 names the hazard without a keyword, and a
    /// value two recipients read two ways is the hazard.
    ///
    // cite(RFC 8259 § 6): "This specification allows implementations to set limits on the range and precision of numbers accepted."
    // cite(RFC 8259 § 6): "A JSON number such as 1E400 or 3.141592653589793238462643383279 may indicate potential interoperability problems, since it suggests that the software that created it expects receiving software to have greater capabilities for numeric magnitude and precision than is widely available."
    // cite(RFC 8259 § 9): "An implementation may set limits on the range and precision of numbers."
    JSON_NUMBER_INVALID = {
        id: "json_number_invalid",
        title: "A JSON number is past a double's range",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_8259_6],
    }
}
