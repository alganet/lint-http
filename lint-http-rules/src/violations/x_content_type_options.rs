// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `X-Content-Type-Options` defects — the one value that turns sniffing off,
//! and the responses that do not carry it.
//!
//! The field has a single conformant value and a single effect, so the two
//! entries here are the two things that can be wrong with its *value*: a value
//! that is not `nosniff`, and no value at all.
//!
//! **A third thing can be wrong with the field and it is not an entry here.**
//! A response may write it on more than one line, which `field_line_duplicated`
//! reports from the same rule — the field is a singleton, and its repetition is
//! a defect of § 5.3's rather than of this field's definition. It lives with
//! every other singleton's repetition instead of being restated once per field.
//!
//! **Neither is a conformance finding**, and the entries rank apart for the
//! reason that follows from it. Nothing requires a server to send the field —
//! it is a defence a deployment opts into — so an absence is advice. A value
//! that is *not* `nosniff` is different: a server that wrote the field meant to
//! opt in, and did not.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The field: its one conformant value, and the algorithm that reads it.
pub const FETCH_3_6: SpecRef = SpecRef {
    spec: "Fetch",
    section: Some("3.6"),
    url: "https://fetch.spec.whatwg.org/#x-content-type-options-header",
    note: "`X-Content-Type-Options`: the conformance value ABNF (`\"nosniff\" ; case-insensitive`) and the determine-nosniff algorithm",
};

defects! {
    /// The field is present and its value is not `nosniff`.
    ///
    /// **`_invalid` rather than `_malformed`**: the grammar admits one literal
    /// and the comparison is a case-insensitive match against it, so there is
    /// no production to break — a value that is not that literal is simply one
    /// the algorithm reads as "not nosniff" and moves past.
    ///
    /// **A list on one line is this entry too**, `nosniff, nosniff` or
    /// `nosniff, sniff`: the production generates the one literal, and the
    /// line is what two lines recombine into, which `field_line_duplicated`
    /// reports. determine-nosniff reads only the first value, so where that
    /// is `nosniff` the protection is on and the message says so.
    ///
    /// `error`, from the production, which generates one value. The difference
    /// from the entry below is intent: a server that wrote this field meant to
    /// turn sniffing off, and has not — the deployment believes it has a
    /// protection it does not have.
    ///
    // cite(Fetch § 3.6): "X-Content-Type-Options = "nosniff" ; case-insensitive"
    X_CONTENT_TYPE_OPTIONS_INVALID = {
        id: "x_content_type_options_invalid",
        title: "X-Content-Type-Options carries a value that is not nosniff",
        message: "",
        default_severity: Severity::Error,
        spec: &[FETCH_3_6],
        strength: Strength::Grammar,
    }

    /// A response that does not carry the field at all.
    ///
    /// Nothing requires it: the field is a defence a deployment opts into, and
    /// a server that has never opted in is doing nothing wrong. What the
    /// finding says is that the recipient is left to check the `Content-Type`
    /// against the request's destination itself, or not to.
    ///
    /// `info`, with every other absence in this catalogue that no sentence
    /// asks about.
    ///
    // cite(Fetch § 3.6): "If values[0] is an ASCII case-insensitive match for "nosniff", then return true."
    X_CONTENT_TYPE_OPTIONS_MISSING = {
        id: "x_content_type_options_missing",
        title: "A response does not ask for its content type to be respected",
        message: "",
        default_severity: Severity::Info,
        spec: &[FETCH_3_6],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server that wrote the field meant to opt in; a server that wrote
    /// nothing never did. That difference in intent is the whole ranking.
    #[test]
    fn the_field_written_wrong_outranks_the_field_not_written() {
        assert!(
            X_CONTENT_TYPE_OPTIONS_MISSING.default_severity
                < X_CONTENT_TYPE_OPTIONS_INVALID.default_severity
        );
    }
}
