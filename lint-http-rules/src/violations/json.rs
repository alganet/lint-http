// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! JSON defects shared by every field and body read as JSON.
//!
//! **The first entry exists because the three JSON readers called it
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

/// RFC 8259 § 2: what a JSON text is, the sentence an empty or unparseable
/// content labelled as JSON fails.
pub use crate::violations::problem_details::RFC_8259_2;

/// RFC 8259 § 11: the media type a JSON text is labelled with.
pub const RFC_8259_11: SpecRef = SpecRef {
    spec: "RFC 8259",
    section: Some("11"),
    url: "https://www.rfc-editor.org/rfc/rfc8259.html#section-11",
    note: "IANA Considerations — application/json is the media type for JSON text",
};

/// RFC 6839 § 3.1: the `+json` structured syntax suffix, which names JSON as
/// the representation of any media type carrying it.
pub const RFC_6839_3_1: SpecRef = SpecRef {
    spec: "RFC 6839",
    section: Some("3.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6839.html#section-3.1",
    note: "The +json structured syntax suffix — a media type carrying it has a representation that follows application/json's",
};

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

    /// A response labelled with a JSON media type (`application/json`, or one
    /// carrying the `+json` suffix) whose content is empty.
    ///
    /// **One entry, three pieces of evidence**, as `problem_details_empty`
    /// has: captured bytes of length zero, a capture that counted zero
    /// content octets, and a declared `Content-Length: 0` with nothing
    /// overriding it. Which answered is a fact about the record, so the
    /// message names it.
    ///
    /// `warn`, and no strength, on `problem_details_empty`'s line: the message
    /// names a format its content is not, a contradiction between two things
    /// it states. `application/problem+json` is that entry's, not this.
    ///
    // cite(RFC 8259 § 2): "A JSON text is a serialized value."
    JSON_CONTENT_EMPTY = {
        id: "json_content_empty",
        title: "A response labelled as JSON carries no content",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_8259_2],
    }

    /// Content labelled with a JSON media type that does not parse as JSON,
    /// including octets that are not UTF-8, which RFC 8259 requires of any
    /// JSON text exchanged outside a closed ecosystem.
    ///
    /// A text whose only fault is a number past a double's range is JSON, and
    /// is [`JSON_NUMBER_INVALID`]'s.
    ///
    /// `warn`, and no strength, on `problem_details_malformed`'s line.
    ///
    // cite(RFC 8259 § 2): "A JSON text is a serialized value."
    JSON_CONTENT_MALFORMED = {
        id: "json_content_malformed",
        title: "Content labelled as JSON is not a JSON document",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_8259_2],
    }
}
