// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Digest` challenge defects — what RFC 7616 § 3.3 asks of the parameters a
//! server offers.
//!
//! The mirror of [`digest_credentials`](crate::violations::digest_credentials),
//! and it exists because the two sections are not one section. § 3.4 describes
//! what a client sends back and § 3.3 describes what a server sends first;
//! they name overlapping parameters, give them different meanings, and — the
//! reason a second subject was unavoidable — write **different quoting lists**
//! over them.
//!
//! **Nothing about the parameter grammar is here**, for the same reason it is
//! not in the credentials subject: a member with no `=`, a name that is no
//! `token`, an unterminated `quoted-string` are
//! [`auth_param`](crate::violations::auth_param)'s and
//! [`quoted_string`](crate::violations::quoted_string)'s, reported out of this
//! field by the rule that reads § 11.3's framework. What is here is the layer
//! above, where a scheme's own document says how its parameters are spelled.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The WWW-Authenticate header field for `Digest`: the parameters a challenge
/// may carry, and the two historical-reasons quoting rules over them.
pub const RFC_7616_3_3: SpecRef = SpecRef {
    spec: "RFC 7616",
    section: Some("3.3"),
    url: "https://www.rfc-editor.org/rfc/rfc7616.html#section-3.3",
    note: "The WWW-Authenticate Response Header Field — the parameters a Digest challenge may carry, and the two lists saying which of them must and must not be written as a quoted-string",
};

/// Specifying Authentication Parameters: how a server orders the challenges it
/// offers, one per digest algorithm.
pub const RFC_7616_3_7: SpecRef = SpecRef {
    spec: "RFC 7616",
    section: Some("3.7"),
    url: "https://www.rfc-editor.org/rfc/rfc7616.html#section-3.7",
    note: "Hash Algorithms for HTTP Digest Authentication — a server offering several Digest challenges MUST use a different digest algorithm in each and MUST list them most preferred first; a client SHOULD use the first it supports",
};

defects! {
    /// A challenge parameter written in the one syntax § 3.3 does not admit for
    /// it: an unquoted `realm`, `domain`, `nonce`, `opaque` or `qop`, or a
    /// quoted `stale` or `algorithm`.
    ///
    /// **The sibling of
    /// [`DIGEST_CREDENTIALS_QUOTING_INVALID`](crate::violations::digest_credentials::DIGEST_CREDENTIALS_QUOTING_INVALID),
    /// and a separate entry because the lists are separate.** `qop` is the
    /// value that makes it unmistakable: § 3.3 requires it quoted in a
    /// challenge and § 3.4 requires it unquoted in credentials, so one entry
    /// answering for both would have to hold two contradictory claims about one
    /// parameter name. A finding also names a different sender each way — the
    /// server that offered the challenge, and the client that answered it.
    ///
    /// **`_invalid` and not `_malformed`, because both spellings derive.**
    /// `auth-param` gives every parameter the choice of `token` or
    /// `quoted-string`; § 3.3 then removes the choice per parameter, for
    /// historical reasons it states outright. Recipients of these parameters
    /// were deployed against one spelling each, so the wrong one is a challenge
    /// some clients will not read.
    ///
    /// **One entry for two lists pointing opposite ways**, on the credentials
    /// entry's footing: a `MUST only generate` and a `MUST NOT generate` are
    /// the same instruction addressed to different parameters, a sender fixes
    /// either by changing the spelling of one value, and both sentences are in
    /// § 3.3. The message names which list the parameter is on.
    ///
    /// `realm` is the one parameter two documents bind at once — RFC 9110
    /// § 11.5 says it of every sender of a realm — and this entry keeps it in a
    /// Digest challenge, because § 3.3 is the more specific sentence there.
    ///
    // cite(RFC 7616 § 3.3): "For historical reasons, a sender MUST only generate the quoted string syntax values for the following parameters: realm, domain, nonce, opaque, and qop."
    // cite(RFC 7616 § 3.3): "For historical reasons, a sender MUST NOT generate the quoted string syntax values for the following parameters: stale and algorithm."
    DIGEST_CHALLENGE_QUOTING_INVALID = {
        id: "digest_challenge_quoting_invalid",
        title: "A Digest challenge parameter is written in the syntax its definition refuses",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_7616_3_3],
        strength: Strength::Must,
    }

    /// Two Digest challenges in one field for one realm and one algorithm:
    /// `Digest realm="r", nonce="a", Digest realm="r", nonce="b"`, both MD5
    /// by § 3.3's default.
    ///
    /// § 3.7 has every challenge of a server's response use a different
    /// algorithm, and the client take the first it supports, so of two with
    /// the same algorithm the second is one no client following that
    /// sentence answers. **Read per realm**, because RFC 9110 § 11.5 lets one
    /// response challenge for several realms with one scheme, and a
    /// protection space is a realm: two realms each offering MD5 are two
    /// offers § 3.7's sentence may not have meant to forbid, and are not
    /// reported. What is reported is true under either reading.
    ///
    /// The realms are compared as written, since RFC 9110 § 11.5 makes the
    /// value case-sensitive. The algorithms are compared as written too, an
    /// absent one being MD5, so `MD5` and `md5` are two offers here: § 3.3
    /// says nothing about the case of the name, and a recipient matching it
    /// exactly sees two algorithms.
    ///
    /// `error`, from the server's MUST.
    ///
    // cite(RFC 7616 § 3.7): "If the server responds with multiple challenges, then each one of these challenges MUST use a different digest algorithm."
    // cite(RFC 9110 § 11.5): "Note that a response can have multiple challenges with the same auth-scheme but with different realms."
    DIGEST_CHALLENGE_ALGORITHM_DUPLICATED = {
        id: "digest_challenge_algorithm_duplicated",
        title: "Two Digest challenges for one realm offer the same algorithm",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_7616_3_7],
        strength: Strength::Must,
    }

    /// A Digest challenge parameter whose value is none § 3.3 gives it:
    /// `charset=ISO-8859-1`, where "The only allowed value is "UTF-8"", or
    /// `userhash=maybe`, where "Valid values are: "true" or "false"".
    ///
    /// Each derives from `auth-param` and is refused by its own paragraph,
    /// so a client reads a parameter it cannot act on. Compared without
    /// regard to case, which keeps the reading on the value and not its
    /// spelling.
    ///
    /// `warn`, and `Unstated`: neither sentence carries a keyword, and what
    /// is lost is the one parameter, since § 3.3 has a client ignore an
    /// option it does not recognise.
    ///
    // cite(RFC 7616 § 3.3): "The only allowed value is "UTF-8"."
    // cite(RFC 7616 § 3.3): "Valid values are: "true" or "false"."
    DIGEST_CHALLENGE_PARAMETER_INVALID = {
        id: "digest_challenge_parameter_invalid",
        title: "A Digest challenge parameter carries a value RFC 7616 does not give it",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_7616_3_3],
        strength: Strength::Unstated,
    }

    /// A Digest challenge with no `qop`: `Digest realm="r", nonce="n"`, or
    /// `Digest` alone.
    ///
    /// RFC 2617 left `qop` optional only to stay compatible with RFC 2069,
    /// and RFC 7616 drops that compatibility: § 3.3 has every implementation
    /// use the parameter, and § 3.4.1 defines the response only over a
    /// `qop`, a client nonce and a nonce count. A client answering a challenge
    /// without one can only compute RFC 2069's response, which has neither.
    ///
    /// `error`, from the server's MUST: the parameter is § 3.3's, the section
    /// about what the server sends.
    ///
    // cite(RFC 7616 § 3.3): "This parameter MUST be used by all implementations."
    DIGEST_CHALLENGE_QOP_MISSING = {
        id: "digest_challenge_qop_missing",
        title: "A Digest challenge offers no qop",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_7616_3_3],
        strength: Strength::Must,
    }

    /// A Digest challenge naming an algorithm the IANA "Hash Algorithms for
    /// HTTP Digest Authentication" registry does not list, alone or as its
    /// "-sess" variant: `algorithm=SHA-512`, `algorithm=awezum`.
    ///
    /// § 3.3 has a client that does not understand the algorithm ignore the
    /// challenge and take another one if the response offers one, so a
    /// challenge naming an algorithm no registration defines is one a client
    /// built to the document passes over.
    ///
    /// `warn`, and `Unstated`: the SHOULD binds the recipient to ignore, which
    /// is no fault of the sender by its keyword; what the sender loses is the
    /// challenge.
    ///
    // cite(RFC 7616 § 3.3): "If the algorithm is not understood, the challenge SHOULD be ignored (and a different one used, if there is more than one)."
    DIGEST_CHALLENGE_ALGORITHM_UNREGISTERED = {
        id: "digest_challenge_algorithm_unregistered",
        title: "A Digest challenge names an algorithm the registry does not list",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_7616_3_3],
        strength: Strength::Unstated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::violations::digest_credentials::DIGEST_CREDENTIALS_QUOTING_INVALID;

    /// The two entries say the same kind of thing about two sections, and the
    /// assertion is why they are two: `qop` is on the *quote* list in § 3.3 and
    /// on the *do not quote* list in § 3.4, so one id could not carry both.
    #[test]
    fn the_challenge_and_the_credential_are_two_entries() {
        assert_ne!(
            DIGEST_CHALLENGE_QUOTING_INVALID.id,
            DIGEST_CREDENTIALS_QUOTING_INVALID.id
        );
        let [challenge] = DIGEST_CHALLENGE_QUOTING_INVALID.spec else {
            panic!("one section")
        };
        let [credentials] = DIGEST_CREDENTIALS_QUOTING_INVALID.spec else {
            panic!("one section")
        };
        assert_ne!(challenge.section, credentials.section);
    }
}
