// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Which challenge, of the ones a client was sent, a Digest credential answers.
//!
//! A credential names no challenge. It carries a `realm`, a `nonce`, an
//! `opaque` and an `algorithm`, and every requirement RFC 7616 makes of those
//! values is relative to *the* challenge the client is answering — the opaque
//! "supplied in the WWW-Authenticate response header field", the nonce a
//! `stale` challenge restarted the count for. Which one that is has three
//! parts, and a reader that skips any of them compares the credential with a
//! challenge it was never answering:
//!
//! - **the exchange.** A `401`'s challenge is answered in `Authorization` and a
//!   `407`'s in `Proxy-Authorization` ([`AuthExchange`]);
//! - **the protection space.** RFC 9110 § 11.5 partitions an origin by realm,
//!   and one response can challenge for several. RFC 7616 § 3.6 has a session
//!   last until a challenge "from any server in the protection space", so a
//!   newer challenge for another realm leaves the credential's own standing;
//! - **the algorithm.** § 3.7 has a server offer one challenge per algorithm,
//!   most preferred first, and a client use the first it supports — an
//!   MD5-only client answers the second challenge, with that challenge's nonce
//!   and opaque.
//!
//! The newest response of the exchange that carries a Digest challenge for the
//! credential's realm is the one it answers; within it, the challenge whose
//! nonce and algorithm the credential repeats. A credential with no realm, or
//! an empty one, is matched across realms: what it lost is
//! `digest_auth_valid`'s finding, and narrowing on it would add a second.
//!
//! Values are read with their quotes trimmed, the way the rules reading them
//! read the credential's own, so the two sides of a comparison are spelt alike.
// cite(RFC 9110 § 11.5): "Note that a response can have multiple challenges with the same auth-scheme but with different realms."
// cite(RFC 7616 § 3.6): "The authentication session lasts until the client receives another WWW-Authenticate challenge from any server in the protection space."
// cite(RFC 7616 § 3.7): "When the client receives the first challenge, it SHOULD use the first challenge it supports, unless a local policy dictates otherwise."

use crate::helpers::auth::AuthExchange;
use std::collections::HashMap;

/// One Digest challenge's parameters, as a credential answering it returns
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestChallenge {
    pub realm: Option<String>,
    pub nonce: String,
    pub opaque: Option<String>,
    pub stale: Option<String>,
    /// As written; absent is MD5, by RFC 7616 § 3.3.
    pub algorithm: Option<String>,
}

fn unquoted(map: &HashMap<String, String>, name: &str) -> Option<String> {
    map.get(name).map(|v| v.trim_matches('"').to_string())
}

/// The algorithm a challenge or credential names, or MD5 where it names none.
// cite(RFC 7616 § 3.3): "If this is not present, it is assumed to be "MD5"."
fn algorithm_or_md5(algorithm: Option<&str>) -> &str {
    algorithm.unwrap_or("MD5")
}

/// The Digest challenges with a nonce in one response's challenge field.
fn digest_challenges(
    resp: &crate::http_transaction::ResponseInfo,
    exchange: &AuthExchange,
) -> Vec<DigestChallenge> {
    let mut out = Vec::new();
    // As written, one `char` per octet: a challenge line may hold `obs-text`
    // in a quoted-string legally, and a line `to_str` refused would hide the
    // Digest challenge beside it.
    for hv in resp.headers.get_all(exchange.challenge.key).iter() {
        let line = crate::helpers::headers::field_line_as_written(hv);
        let (challenges, _) = crate::helpers::auth::split_and_group_challenges(&line);
        for challenge in challenges {
            let (scheme, rest) = crate::helpers::auth::split_scheme_and_tail(&challenge);
            if !scheme.eq_ignore_ascii_case("digest") {
                continue;
            }
            let (params, _) = crate::helpers::auth::parse_auth_params(rest.unwrap_or(""));
            let Some(nonce) = unquoted(&params, "nonce") else {
                continue;
            };
            out.push(DigestChallenge {
                realm: unquoted(&params, "realm"),
                nonce,
                opaque: unquoted(&params, "opaque"),
                stale: unquoted(&params, "stale"),
                algorithm: unquoted(&params, "algorithm"),
            });
        }
    }
    out
}

/// The challenge a Digest credential with these parameters answers, from the
/// exchanges before it (newest first), or `None` where no response of the
/// exchange challenged for the credential's realm.
pub fn digest_challenge_answered(
    history: &crate::transaction_history::TransactionHistory,
    exchange: &AuthExchange,
    credentials: &HashMap<String, String>,
) -> Option<DigestChallenge> {
    let realm = unquoted(credentials, "realm").filter(|r| !r.is_empty());
    let nonce = unquoted(credentials, "nonce");
    let algorithm = unquoted(credentials, "algorithm");
    let algorithm = algorithm_or_md5(algorithm.as_deref());

    for prev in history.iter() {
        let Some(resp) = &prev.response else { continue };
        if resp.status != exchange.status {
            continue;
        }
        let mut best: Option<(u8, DigestChallenge)> = None;
        for challenge in digest_challenges(resp, exchange) {
            if realm.is_some() && challenge.realm != realm {
                continue;
            }
            let score = u8::from(nonce.as_deref() == Some(challenge.nonce.as_str())) * 2
                + u8::from(
                    algorithm_or_md5(challenge.algorithm.as_deref())
                        .eq_ignore_ascii_case(algorithm),
                );
            // Strictly better only: on a tie the earlier challenge, which is
            // the one § 3.7 has the server prefer.
            if best.as_ref().is_none_or(|(b, _)| score > *b) {
                best = Some((score, challenge));
            }
        }
        if let Some((_, challenge)) = best {
            return Some(challenge);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::auth::AUTH_EXCHANGES;
    use crate::transaction_history::TransactionHistory;

    fn challenges(lines: &[&str]) -> crate::http_transaction::HttpTransaction {
        let pairs: Vec<(&str, &str)> = lines.iter().map(|l| ("www-authenticate", *l)).collect();
        crate::test_helpers::make_test_transaction_with_response(401, &pairs)
    }

    fn params(credential: &str) -> HashMap<String, String> {
        crate::helpers::auth::parse_auth_params(credential).0
    }

    /// Oldest first, handed over newest first.
    fn answered(
        run: Vec<crate::http_transaction::HttpTransaction>,
        credential: &str,
    ) -> Option<DigestChallenge> {
        let mut run = run;
        run.reverse();
        digest_challenge_answered(
            &TransactionHistory::from_transactions(run),
            &AUTH_EXCHANGES[0],
            &params(credential),
        )
    }

    /// § 3.9.1 prints the SHA-256 challenge before the MD5 one; a client
    /// answering MD5 answers the second, and one naming no algorithm answers
    /// MD5 by § 3.3's default.
    #[rstest::rstest]
    #[case::sha256("algorithm=SHA-256, nonce=\"s\"", "s")]
    #[case::md5("algorithm=MD5, nonce=\"m\"", "m")]
    #[case::md5_by_default("nonce=\"m\"", "m")]
    #[case::nonce_outranks_algorithm("algorithm=MD5, nonce=\"s\"", "s")]
    #[case::unknown_nonce_takes_the_algorithm("algorithm=MD5, nonce=\"x\"", "m")]
    fn the_challenge_for_the_algorithm(#[case] credential: &str, #[case] nonce: &str) {
        let found = answered(
            vec![challenges(&[
                "Digest realm=\"r\", algorithm=SHA-256, nonce=\"s\", opaque=\"os\"",
                "Digest realm=\"r\", algorithm=MD5, nonce=\"m\", opaque=\"om\"",
            ])],
            &format!("realm=\"r\", {credential}"),
        )
        .expect("a challenge");
        assert_eq!(found.nonce, nonce);
    }

    /// RFC 9110 § 11.5: one response may challenge for two realms, and a newer
    /// response for another realm leaves the credential's own challenge the
    /// one it answers.
    #[test]
    fn the_challenge_for_the_realm() {
        let both =
            challenges(&["Digest realm=\"a\", nonce=\"na\", Digest realm=\"b\", nonce=\"nb\""]);
        assert_eq!(
            answered(vec![both], "realm=\"b\", nonce=\"nb\"")
                .unwrap()
                .nonce,
            "nb"
        );

        let found = answered(
            vec![
                challenges(&["Digest realm=\"a\", nonce=\"na\", opaque=\"oa\""]),
                challenges(&["Digest realm=\"b\", nonce=\"nb\", opaque=\"ob\""]),
            ],
            "realm=\"a\", nonce=\"na\"",
        )
        .expect("realm a's challenge");
        assert_eq!(found.opaque.as_deref(), Some("oa"));

        assert_eq!(
            answered(
                vec![challenges(&["Digest realm=\"a\", nonce=\"na\""])],
                "realm=\"z\", nonce=\"na\""
            ),
            None,
            "no challenge for realm z was sent"
        );
    }

    /// A newer challenge for the same realm ends the session the older one
    /// began, so it is the one answered whatever nonce the credential repeats.
    #[test]
    fn the_newest_challenge_for_the_realm() {
        let found = answered(
            vec![
                challenges(&["Digest realm=\"a\", nonce=\"n1\""]),
                challenges(&["Digest realm=\"a\", nonce=\"n2\""]),
            ],
            "realm=\"a\", nonce=\"n1\"",
        )
        .expect("a challenge");
        assert_eq!(found.nonce, "n2");
    }

    /// A credential that lost its realm is matched across realms, so the
    /// challenge it answers is still found and its realm can be read.
    #[test]
    fn an_empty_realm_matches_any() {
        let found = answered(
            vec![challenges(&["Digest realm=\"a\", nonce=\"na\""])],
            "realm=\"\", nonce=\"na\"",
        )
        .expect("a challenge");
        assert_eq!(found.realm.as_deref(), Some("a"));
    }

    /// The proxy exchange's challenges are not the origin's.
    #[test]
    fn the_challenge_of_the_exchange() {
        let proxy = crate::test_helpers::make_test_transaction_with_response(
            407,
            &[("proxy-authenticate", "Digest realm=\"r\", nonce=\"p\"")],
        );
        assert_eq!(answered(vec![proxy], "realm=\"r\", nonce=\"p\""), None);
    }
}
