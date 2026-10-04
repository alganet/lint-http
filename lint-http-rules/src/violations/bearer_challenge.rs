// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Bearer` challenge defects — what RFC 6750 § 3 asks of the challenge a
//! resource server offers, and what § 3.1 asks of the error it reports in one.
//!
//! The other half of the scheme from [`token68`](crate::violations::token68),
//! which holds § 2.1's credential: the client's `b64token` is that
//! production's alphabet spelled again, so its defects are the production's.
//! The challenge has no production of its own to borrow. § 3 writes it as
//! § 11.2's `#auth-param` list and then narrows that list three ways — it must
//! not be empty, four of its attributes admit fewer characters than a
//! `quoted-string` carries, and the `error` attribute's codes each name the
//! status they belong on — and those narrowings are what is here.
//!
//! **Nothing about the parameter grammar is here**, for the reason it is not
//! in the Digest subjects: a member with no `=`, a name that is no `token`, an
//! unclosed `quoted-string`, a parameter written twice are
//! [`auth_param`](crate::violations::auth_param)'s and
//! [`challenge`](crate::violations::challenge)'s, reported out of this field by
//! the rule that reads § 11.3's framework. § 3's "MUST NOT appear more than
//! once" about `realm`, `scope`, `error`, `error_description` and `error_uri` is
//! that framework's sentence about every parameter, and its entry answers it.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The WWW-Authenticate response header field for `Bearer`: the challenge's
/// shape, and the attributes it defines.
pub const RFC_6750_3: SpecRef = SpecRef {
    spec: "RFC 6750",
    section: Some("3"),
    url: "https://www.rfc-editor.org/rfc/rfc6750.html#section-3",
    note: "The WWW-Authenticate Response Header Field — a Bearer challenge is one or more auth-params, and the characters its scope, error, error_description and error_uri attributes may carry",
};

/// Error codes: the three a resource server reports in a `Bearer` challenge,
/// the status each belongs on, and when none belongs at all.
pub const RFC_6750_3_1: SpecRef = SpecRef {
    spec: "RFC 6750",
    section: Some("3.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6750.html#section-3.1",
    note: "Error Codes — invalid_request on a 400, invalid_token on a 401, insufficient_scope on a 403, and no error information answering a request that carried no authentication",
};

defects! {
    /// A `Bearer` challenge with no `auth-param` after the scheme: the scheme
    /// alone, or a `token68`.
    ///
    /// **Both shapes derive from § 11.3's `challenge`**, which is
    /// `auth-scheme [ 1*SP ( token68 / #auth-param ) ]` and so admits a
    /// scheme with nothing after it; § 3 removes both choices for this
    /// scheme. A bare `Bearer` tells a client nothing it can act on — no
    /// realm to scope a token to, no error to say why the one it sent was
    /// refused — and the section's own examples always carry a `realm`.
    ///
    /// **`_missing` and not `_malformed`**, because the field derives and the
    /// thing the section requires is not written. A tail the framework reads
    /// as a broken parameter — `Bearer realm`, `Bearer realm=` — is that
    /// framework's finding about a parameter that *was* written, and this
    /// entry does not answer it a second time.
    ///
    // cite(RFC 6750 § 3): "This scheme MUST be followed by one or more auth-param values."
    BEARER_CHALLENGE_PARAMETER_MISSING = {
        id: "bearer_challenge_parameter_missing",
        title: "A Bearer challenge carries no auth-param",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_6750_3],
        strength: Strength::Must,
    }

    /// A `scope`, `error`, `error_description` or `error_uri` attribute whose
    /// value, after `quoted-string` processing, holds a character § 3 leaves
    /// out of its set.
    ///
    /// **The set is narrower than the grammar that carries it.** § 11.2 lets
    /// any parameter be a `quoted-string`, and a `quoted-string` writes a
    /// DQUOTE or a backslash as a `quoted-pair` and any octet above %x7F as
    /// `obs-text`. § 3 refuses all of those in these four values, and `SP` in
    /// `error_uri`, so a value can derive from every production the field is
    /// built from and still be one the section forbids — which is why the
    /// value is measured after unquoting, where the character the sender
    /// meant is. The sets are RFC 6749's `NQCHAR`, `NQSCHAR` and `URI-reference`
    /// alphabets, and a client parsing them to that grammar refuses the value.
    ///
    /// **One entry for four attributes**: the sentences are one sentence
    /// written three times over different sets, and the message names the
    /// attribute, the character and the set it is outside.
    ///
    // cite(RFC 6750 § 3): "Values for the "scope" attribute (specified in Appendix A.4 of [RFC6749]) MUST NOT include characters outside the set %x21 / %x23-5B / %x5D-7E for representing scope values and %x20 for delimiters between scope values."
    // cite(RFC 6750 § 3): "Values for the "error" and "error_description" attributes (specified in Appendixes A.7 and A.8 of [RFC6749]) MUST NOT include characters outside the set %x20-21 / %x23-5B / %x5D-7E."
    // cite(RFC 6750 § 3): "Values for the "error_uri" attribute (specified in Appendix A.9 of [RFC6749]) MUST conform to the URI-reference syntax and thus MUST NOT include characters outside the set %x21 / %x23-5B / %x5D-7E."
    BEARER_CHALLENGE_ATTRIBUTE_CHARACTER_FORBIDDEN = {
        id: "bearer_challenge_attribute_character_forbidden",
        title: "A Bearer challenge attribute holds a character outside the set its definition allows",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_6750_3],
        strength: Strength::Must,
    }

    /// An `error` code on a status other than the one § 3.1 names for it:
    /// `invalid_request` off a `400`, `invalid_token` off a `401`,
    /// `insufficient_scope` off a `403`.
    ///
    /// **The code and the status say two things about one refusal**, and a
    /// client acts on the status first: a `401` invites it to obtain a new
    /// token and retry, a `403` tells it a new token of the same scope will
    /// not help. `insufficient_scope` on a `401` sends a client to refresh a
    /// token that was never the problem, and `invalid_token` on a `403` tells
    /// one holding an expired token to stop asking. An extension code names
    /// no status here, and is not read.
    ///
    // cite(RFC 6750 § 3.1): "The resource server SHOULD respond with the HTTP 400 (Bad Request) status code."
    // cite(RFC 6750 § 3.1): "The resource SHOULD respond with the HTTP 401 (Unauthorized) status code."
    // cite(RFC 6750 § 3.1): "The resource server SHOULD respond with the HTTP 403 (Forbidden) status code"
    BEARER_ERROR_STATUS_CONFLICTING = {
        id: "bearer_error_status_conflicting",
        title: "A Bearer error code is sent on a status its definition does not name",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6750_3_1],
        strength: Strength::Should,
    }

    /// A `401` whose `Bearer` challenge carries no `error` attribute,
    /// answering a request that sent a bearer token.
    ///
    /// **The other half of [`BEARER_ERROR_UNSOLICITED`]**: § 3.1 says when a
    /// challenge must not explain itself, and § 3 says when it should. A
    /// client whose token was refused is owed the reason, because the reason
    /// decides its next request: `invalid_token` means a new token may
    /// succeed, and a challenge carrying only a realm leaves it to guess
    /// whether the token expired or was never accepted. A `403` is no failed
    /// authentication, and a challenge with no auth-param at all is
    /// [`BEARER_CHALLENGE_PARAMETER_MISSING`]'s.
    ///
    // cite(RFC 6750 § 3): "If the protected resource request included an access token and failed authentication, the resource server SHOULD include the "error" attribute to provide the client with the reason why the access request was declined."
    BEARER_ERROR_MISSING = {
        id: "bearer_error_missing",
        title: "A Bearer challenge refusing a presented token does not say why",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6750_3],
        strength: Strength::Should,
    }

    /// An `error`, `error_description` or `error_uri` in a `Bearer` challenge
    /// answering a request that presented no access token.
    ///
    /// **The evidence is in the other message**, which is what `_unsolicited`
    /// names: every error code § 3.1 defines describes a token or a request
    /// for one, and a request that carried neither gave the server nothing to
    /// describe. The section's own example of such a request is one that
    /// "attempted using an unsupported authentication method", so a request
    /// carrying `Basic` credentials is one of them too. What a client is owed
    /// there is the challenge alone — the realm, and the scheme to answer it
    /// with.
    ///
    // cite(RFC 6750 § 3.1): "If the request lacks any authentication information (e.g., the client was unaware that authentication is necessary or attempted using an unsupported authentication method), the resource server SHOULD NOT include an error code or other error information."
    BEARER_ERROR_UNSOLICITED = {
        id: "bearer_error_unsolicited",
        title: "A Bearer challenge reports an error to a request that presented no access token",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6750_3_1],
        strength: Strength::Should,
    }
}
