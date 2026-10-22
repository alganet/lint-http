// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Credentials defects — the request half of the authentication framework.
//!
//! `credentials = auth-scheme [ 1*SP ( token68 / #auth-param ) ]` is RFC 9110
//! § 11.4's, and it is `challenge`'s mirror image: the same vocabulary, written
//! by the user agent instead of by the server. The subject is the production,
//! so `Proxy-Authorization` reports these same three.
//!
//! Only three, because this is deliberately the shallow reading. What the
//! credentials have to *be* is the scheme's own document's question — RFC 7617
//! for `Basic`, RFC 6750 for `Bearer` — and those have their own subjects. What
//! is here is the framework's shape: something is there, and the octets are
//! ones a field value may carry.
//!
//! The scheme name is not here either: `auth-scheme = token` is § 11.2's and
//! shared with the challenge side, so it reports as
//! [`crate::violations::auth_scheme`]'s one defect from both directions.

use crate::helpers::auth::AuthorizationDefect;
use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::auth_scheme::AUTH_SCHEME_CHARACTER_FORBIDDEN;
use crate::violations::{defects, ViolationDef};

/// The production: a scheme, and then — optionally, as far as the framework is
/// concerned — what the scheme's own document asks for.
pub const RFC_9110_11_4: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("11.4"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-11.4",
    note: "Credentials — `credentials = auth-scheme [ 1*SP ( token68 / #auth-param ) ]`, the request-side mirror of `challenge`",
};

/// The field, and the sentence that says its value carries the user agent's
/// authentication information — which is what makes a bare scheme a finding
/// where the framework grammar alone would not.
pub const RFC_9110_11_6_2: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("11.6.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-11.6.2",
    note: "Authorization — the field's value *consists of* credentials, which is stricter than § 11.4's optional second half",
};

/// The other field, whose § 11.7.2 says the same thing about its value as
/// § 11.6.2 says about `Authorization`'s.
///
/// What that section adds is about the hop and not the octets: these
/// credentials address the next inbound proxy rather than the origin, and are
/// consumed there. Which recipient reads a value does not change what the value
/// has to derive from, so every defect this module declares is the same defect
/// in this field.
pub const RFC_9110_11_7_2: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("11.7.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-11.7.2",
    note: "Proxy-Authorization — the same `credentials` addressed to the next inbound proxy instead of to the origin",
};

defects! {
    /// A field that is present and carries nothing at all. `credentials` opens
    /// with an `auth-scheme`, which is a `token`, so the empty value derives
    /// from nothing.
    ///
    // cite(RFC 9110 § 11.4): "credentials = auth-scheme [ 1*SP ( token68 / #auth-param ) ]"
    CREDENTIALS_EMPTY = {
        id: "credentials_empty",
        title: "Credentials are empty",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_11_6_2],
        strength: Strength::Grammar,
    }

    /// A scheme with nothing after it. § 11.4's grammar makes the second half
    /// optional, so this defect is *not* the grammar's — it is every concrete
    /// scheme's. `Basic` (RFC 7617), `Bearer` (RFC 6750) and `Digest` (RFC
    /// 7616) each mandate credentials, and the field's own definition says its
    /// value consists of them, which is the sentence carried here.
    ///
    /// **One rule reports it**, `authorization_credentials_valid`, for every
    /// scheme. The `Basic` and `Bearer` readers mapped their empty token to
    /// this id as well and reported it a second time about the same request;
    /// they read only what follows the scheme now. A bare `Digest` draws this
    /// and RFC 7616 § 3.4's missing parameters, one finding per document.
    ///
    /// `warn`, and no strength: each scheme's mandate is its own document's, so
    /// no one strength governs every scheme this entry is read for. A server
    /// handed a scheme and nothing else answers with its challenge, so what is
    /// lost is one round trip.
    ///
    // cite(RFC 9110 § 11.6.2): "Its value consists of credentials containing the authentication information of the user agent for the realm of the resource being requested"
    CREDENTIALS_MISSING = {
        id: "credentials_missing",
        title: "Credentials are absent after the scheme",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_11_6_2],
    }

    /// A control octet in the credentials. `error` by default, for the reason
    /// every other subject's invisible defect earns it: neither alternative of
    /// the production admits one — `token68`'s alphabet has none and an
    /// `auth-param` is tokens and quoted-strings — so an octet below %x20 in a
    /// value this shape is something that happened to it in transit. HTAB is
    /// the exception and is not reported: `#auth-param`'s `OWS` and `qdtext`
    /// both admit it.
    ///
    // cite(RFC 9110 § 11.4): "credentials = auth-scheme [ 1*SP ( token68 / #auth-param ) ]"
    CREDENTIALS_CONTROL_CHARACTER_FORBIDDEN = {
        id: "credentials_control_character_forbidden",
        title: "Credentials hold a control character",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_11_4],
        strength: Strength::Grammar,
        unreachable: "the octet this names is a control octet other than HTAB, and no route \
                      carries one to the rules: on the wire the parser refuses the message \
                      before there is a transaction, and from a capture file `HeaderValue` \
                      refuses the record -- 0x7f with the rest of the class",
    }
}

/// The defect a parsed [`AuthorizationDefect`] reports as.
///
/// **Two of the five arms leave this subject on purpose, and they leave it in
/// two directions.** An octet no `token` admits is the same defect in a
/// `WWW-Authenticate` challenge, so the scheme arm reports under
/// [`crate::violations::auth_scheme`]'s id; and what follows the scheme is a
/// production rather than a field, so the last arm hands the whole question to
/// [`crate::violations::challenge::challenge_defect`], which is the same
/// mapping the response side uses. Nothing about `[ 1*SP ( token68 /
/// #auth-param ) ]` is `credentials`' own — § 11.3 writes it too — so an id
/// spelled `credentials_*` for any of it would be naming the side that
/// happened to send the value.
pub fn credentials_defect(defect: AuthorizationDefect<'_>) -> &'static ViolationDef {
    match defect {
        AuthorizationDefect::Empty => &CREDENTIALS_EMPTY,
        AuthorizationDefect::SchemeCharacter(_) => &AUTH_SCHEME_CHARACTER_FORBIDDEN,
        AuthorizationDefect::MissingCredentials(_) => &CREDENTIALS_MISSING,
        AuthorizationDefect::CredentialsControlCharacter => {
            &CREDENTIALS_CONTROL_CHARACTER_FORBIDDEN
        }
        AuthorizationDefect::Credentials(defect) => {
            crate::violations::challenge::challenge_defect(defect)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Four variants, four ids — one of which is the challenge side's too,
    /// which is the row this test exists for.
    #[test]
    fn each_authorization_defect_maps_to_its_own_id() {
        for (defect, id) in [
            (AuthorizationDefect::Empty, "credentials_empty"),
            (
                AuthorizationDefect::SchemeCharacter('@'),
                "auth_scheme_character_forbidden",
            ),
            (
                AuthorizationDefect::MissingCredentials("Basic"),
                "credentials_missing",
            ),
            (
                AuthorizationDefect::CredentialsControlCharacter,
                "credentials_control_character_forbidden",
            ),
        ] {
            assert_eq!(credentials_defect(defect).id, id);
        }
    }

    /// The same defect, reported from both directions, is one entry: a server
    /// writing `b@d` into a challenge and a user agent writing it into
    /// `Authorization` are configured together, which is the whole reason the
    /// scheme is not one of this subject's own.
    #[test]
    fn the_scheme_defect_is_the_challenge_sides_too() {
        assert!(std::ptr::eq(
            credentials_defect(AuthorizationDefect::SchemeCharacter('@')),
            crate::violations::challenge::challenge_defect(
                crate::helpers::auth::AuthDefect::SchemeCharacter {
                    scheme: "b@d",
                    character: '@',
                }
            ),
        ));
    }
}
