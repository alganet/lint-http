// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `X-Frame-Options` defects — the two values the field has, and the third one
//! it used to have.
//!
//! **Two entries for a field with a two-literal grammar, and the second is not
//! a special case of the first.** A value outside `"DENY" / "SAMEORIGIN"` is
//! one the processing model reads and moves past; `ALLOW-FROM` is a value that
//! *was* this field's, in a document a later one superseded, and that no
//! browser implements. The consequence is the same and the repair is not — one
//! sender misspelled a value that exists, the other has to leave this field
//! behind entirely.
//!
//! **The `_obsolete` entry ranks level with its sibling rather than below it,
//! which is where this catalogue's other retired spellings sit.**
//! `pragma_obsolete` and `http_date_obsolete` name a spelling recipients still
//! honour — an `obs-date` a recipient MUST accept, a `Pragma` an HTTP/1.0 cache
//! still obeys — so the finding is about tidiness. Nothing honours an
//! `ALLOW-FROM`: the deployment that wrote it has no framing protection at all,
//! which is exactly where the misspelling leaves it.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The definition in force: the conformance ABNF, the lowercasing the
/// processing model does before comparing, and the sentence retiring the third
/// variant.
pub const HTML_SPECULATIVE_LOADING_7_7: SpecRef = SpecRef {
    spec: "HTML Speculative Loading",
    section: Some("7.7"),
    url: "https://html.spec.whatwg.org/multipage/speculative-loading.html#the-x-frame-options-header",
    note: "Governing definition: conformance ABNF `\"DENY\" / \"SAMEORIGIN\"`, case-insensitive processing, `ALLOW-FROM` not to be implemented",
};

defects! {
    /// A value that is neither `DENY` nor `SAMEORIGIN`, compared without
    /// regard to case.
    ///
    /// **`_invalid` and not `_malformed`**, the reading
    /// [`crate::violations::x_content_type_options`] settled for a field of the
    /// same shape: the grammar is two literals and the comparison is a match
    /// against them, so there is no production to break. What the value does is
    /// fail to be either of the things the field can say.
    ///
    /// The comparison folds case because the processing model does, not because
    /// the ABNF says so — each raw value is converted to ASCII lowercase before
    /// anything looks at it, so `sameorigin` protects a resource exactly as
    /// `SAMEORIGIN` does and reporting it would report a spelling nothing reads.
    ///
    /// `error`, from the production, which generates two values and no others.
    /// A server that wrote this field meant to refuse being framed, and a lone
    /// value the algorithm does not recognise leaves the resource embeddable by
    /// anyone — the deployment believes it has a protection it does not
    /// have.
    ///
    /// **A list is outside the production too, and the level does not rest on
    /// what it does.** The model splits the value before it compares, so
    /// `DENY, SAMEORIGIN` is two values, and more than one naming `DENY`,
    /// `SAMEORIGIN` or `ALLOWALL` refuses every frame: a policy stricter than
    /// the sender may have meant, where the lone unrecognised value is none at
    /// all. Both are values the grammar does not generate, and each finding
    /// says which of the two the browser applies.
    ///
    // cite(HTML Speculative Loading § 7.7): "X-Frame-Options = "DENY" / "SAMEORIGIN""
    // cite(HTML Speculative Loading § 7.7): "For each value of rawXFrameOptions, append value, converted to ASCII lowercase, to xFrameOptions."
    // cite(HTML Speculative Loading § 7.7): "If xFrameOptions's size is greater than 1, and xFrameOptions contains any of "deny", "allowall", or "sameorigin", then return false."
    X_FRAME_OPTIONS_INVALID = {
        id: "x_frame_options_invalid",
        title: "X-Frame-Options carries neither DENY nor SAMEORIGIN",
        message: "",
        default_severity: Severity::Error,
        spec: &[HTML_SPECULATIVE_LOADING_7_7],
        strength: Strength::Grammar,
    }

    /// The `ALLOW-FROM` variant, whatever origin follows it.
    ///
    /// **`_obsolete` because a later document retired it, and that is the whole
    /// of what separates it from the entry above.** RFC 7034 § 2.1 defined
    /// three values; the HTML Standard supersedes that document, prints two,
    /// and says in a sentence that the third is not to be implemented. So a
    /// sender writing it is not guessing — it is reading a document that was
    /// once the definition.
    ///
    /// **`error`, level with [`X_FRAME_OPTIONS_INVALID`], where
    /// `pragma_obsolete` sits below its sibling, and the difference is what the
    /// retired value leaves behind.** A `Pragma` nothing acts on misleads no recipient and leaves
    /// the exchange as it was. Nothing honours this one either, and what that
    /// leaves is a resource as embeddable as it would be after a typo: every
    /// browser treats the value as unrecognised.
    ///
    /// It earns its own id anyway, because the repair is not the sibling's. A
    /// misspelling is fixed in this field; an `ALLOW-FROM` cannot be — the
    /// thing it was trying to say is only sayable in a Content-Security-Policy
    /// `frame-ancestors` directive, and the message says so.
    ///
    // cite(HTML Speculative Loading § 7.7): "In particular, HTTP Header Field X-Frame-Options specified an `ALLOW-FROM` variant of the header, but that is not to be implemented."
    X_FRAME_OPTIONS_ALLOW_FROM_OBSOLETE = {
        id: "x_frame_options_allow_from_obsolete",
        title: "X-Frame-Options carries the retired ALLOW-FROM variant",
        message: "",
        default_severity: Severity::Error,
        spec: &[HTML_SPECULATIVE_LOADING_7_7],
    }

    /// The `ALLOW-FROM` variant beside an enforced Content-Security-Policy
    /// `frame-ancestors` directive.
    ///
    /// **The same retired value as the entry above, in the one response where
    /// that entry's argument does not hold.** HTML's processing model returns
    /// as soon as an enforced policy names `frame-ancestors`, before it reads
    /// this field at all, and CSP3 says the directive overrides the header. So
    /// no browser that follows either document is left unprotected: the
    /// directive beside it is the framing policy, and the `ALLOW-FROM` speaks
    /// only to a user agent that predates the directive, which never
    /// implemented `ALLOW-FROM` either. A response pairing the two is the
    /// backwards-compatible deployment RFC 9700 § 4.16 prints as its example.
    ///
    /// **`_redundant` and not `_obsolete`**, because what the finding says is
    /// not that the value was retired — the entry above says that — but that
    /// the response says its framing policy twice and the directive is the one
    /// doing it. `info`, as the ending defaults to, and stated by no keyword:
    /// nothing reads the value, which costs a header and nothing else. A report-only policy
    /// enforces nothing and overrides nothing, so an `ALLOW-FROM` beside one
    /// is still the entry above, at its level.
    ///
    // cite(HTML Speculative Loading § 7.7): "If policy's directive set contains a frame-ancestors directive, then return true."
    // cite(CSP3 § 6.4.2.2): "In order to allow backwards-compatible deployment, the frame-ancestors directive overrides the ``X-Frame-Options`` header."
    X_FRAME_OPTIONS_ALLOW_FROM_REDUNDANT = {
        id: "x_frame_options_allow_from_redundant",
        title: "X-Frame-Options carries ALLOW-FROM beside the frame-ancestors directive that overrides it",
        message: "",
        default_severity: Severity::Info,
        spec: &[HTML_SPECULATIVE_LOADING_7_7, crate::violations::content_security_policy::CSP3_6_4_2],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The argument on the retired variant, asserted: it does not rank below
    /// its sibling the way this catalogue's other `_obsolete` entries once
    /// ranked below theirs, because no recipient honours what it reports.
    ///
    /// **The comparison against `http_date_obsolete` used to show that** and no
    /// longer can: that entry moved up to its own siblings for the same kind of
    /// reason, so the two now agree instead of contrasting. The claim that
    /// survives is the one inside this subject.
    /// The overridden variant ranks below both: a browser reads the directive
    /// beside it and not the field.
    #[test]
    fn the_overridden_variant_ranks_below_the_one_nothing_overrides() {
        assert!(
            X_FRAME_OPTIONS_ALLOW_FROM_REDUNDANT.default_severity
                < X_FRAME_OPTIONS_ALLOW_FROM_OBSOLETE.default_severity
        );
    }

    #[test]
    fn the_retired_variant_ranks_with_the_value_that_was_never_one() {
        assert_eq!(
            X_FRAME_OPTIONS_ALLOW_FROM_OBSOLETE.default_severity,
            X_FRAME_OPTIONS_INVALID.default_severity
        );
        assert_eq!(
            crate::violations::http_date::HTTP_DATE_OBSOLETE.default_severity,
            X_FRAME_OPTIONS_ALLOW_FROM_OBSOLETE.default_severity,
        );
    }
}
