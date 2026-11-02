// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Basic` challenge defects — what RFC 7617 § 2 and § 2.1 ask of the
//! challenge a server offers for the scheme.
//!
//! The other half of the scheme from
//! [`basic_credentials`](crate::violations::basic_credentials), which holds the
//! `user-pass` a client sends back. § 2 lists what a challenge carries: the
//! scheme name, a `realm` that is REQUIRED, a `charset` that is OPTIONAL, and
//! nothing else. Recipients ignore an unknown parameter, so one is no defect
//! of the sender's; the realm left out, and a `charset` other than the one
//! value § 2.1 allows, are.
//!
//! **Nothing about the parameter grammar is here**, for the reason it is not
//! in the Bearer and Digest subjects: a `realm` written as a `token`, an
//! unclosed `quoted-string`, a parameter written twice are
//! [`auth_param`](crate::violations::auth_param)'s and
//! [`challenge`](crate::violations::challenge)'s.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::basic_credentials::RFC_7617_2;
use crate::violations::defects;

/// The 'charset' auth-param: the one value a `Basic` challenge may give it.
pub const RFC_7617_2_1: SpecRef = SpecRef {
    spec: "RFC 7617",
    section: Some("2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc7617.html#section-2.1",
    note: "The 'charset' auth-param — advisory, and \"UTF-8\" is the only value it allows; others are reserved",
};

defects! {
    /// A `Basic` challenge with no `realm` parameter: the scheme alone, a
    /// `token68` after it, or parameters none of which is `realm`.
    ///
    /// **Every one of those shapes derives from § 11.3's `challenge`**, which
    /// makes every parameter optional; § 2 is what requires this one. The
    /// realm names the protection space (RFC 9110 § 11.5): a user agent shows
    /// it in the prompt, and it is what tells the credentials for one space
    /// from another's on the same origin. In greenbytes' `simplebasicnorealm`
    /// test every browser accepts the challenge anyway, and two present the
    /// host name where the realm would be.
    ///
    /// **`_missing`, and a tail the framework refuses is not read**, as
    /// `bearer_challenge_parameter_missing` does not: `Basic realm` and
    /// `Basic realm=` are a realm written wrong, which § 11.2's reader names,
    /// and reporting a realm the sender plainly wrote as absent would be a
    /// second finding about one defect. So is a realm written after a comma,
    /// `Basic, realm="x"`, which [`CHALLENGE_SCHEME_MISSING`] reports with the
    /// same repair.
    ///
    /// [`CHALLENGE_SCHEME_MISSING`]: crate::violations::challenge::CHALLENGE_SCHEME_MISSING
    ///
    // cite(RFC 7617 § 2): "The authentication parameter 'realm' is REQUIRED ([RFC7235], Section 2.2)."
    BASIC_CHALLENGE_REALM_MISSING = {
        id: "basic_challenge_realm_missing",
        title: "A Basic challenge carries no realm",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_7617_2],
        strength: Strength::Must,
    }

    /// A `Basic` challenge whose `charset` is a value other than `UTF-8`,
    /// compared without regard to case after `quoted-string` processing.
    ///
    /// `warn`, and `Unstated`: § 2.1 says "the only allowed value" with no
    /// keyword, and the parameter is advisory, so what is lost is the one
    /// thing it was written to say. Every other value is reserved for future
    /// use, and a user agent that knows only § 2.1 learns nothing from it.
    /// The Digest challenge's `charset` sentence is the same one, and
    /// `digest_challenge_parameter_invalid` reads it the same way.
    ///
    // cite(RFC 7617 § 2.1): "The only allowed value is "UTF-8"; it is to be matched case-insensitively (see [RFC2978], Section 2.3)."
    // cite(RFC 7617 § 2.1): "Other values are reserved for future use."
    BASIC_CHALLENGE_CHARSET_INVALID = {
        id: "basic_challenge_charset_invalid",
        title: "A Basic challenge's charset is a value RFC 7617 does not allow",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_7617_2_1],
        strength: Strength::Unstated,
    }
}
