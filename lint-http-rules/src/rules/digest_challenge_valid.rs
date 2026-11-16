// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::digest_challenge::{
    DIGEST_CHALLENGE_ALGORITHM_DUPLICATED, DIGEST_CHALLENGE_QUOTING_INVALID, RFC_7616_3_3,
    RFC_7616_3_7,
};
use crate::violations::ViolationDef;

/// The thing § 3.3 says about a challenge's parameters that nothing else in
/// this crate reads, and the thing § 3.7 says about a response's challenges
/// against each other.
static DECLARED: &[&ViolationDef] = &[
    &DIGEST_CHALLENGE_QUOTING_INVALID,
    &DIGEST_CHALLENGE_ALGORITHM_DUPLICATED,
    &crate::violations::digest_challenge::DIGEST_CHALLENGE_PARAMETER_INVALID,
    &crate::violations::digest_challenge::DIGEST_CHALLENGE_QOP_MISSING,
    &crate::violations::digest_challenge::DIGEST_CHALLENGE_ALGORITHM_UNREGISTERED,
    &crate::violations::uri::URI_CHARACTER_FORBIDDEN,
    &crate::violations::uri::PERCENT_ENCODING_DIGITS_MISSING,
    &crate::violations::uri::PERCENT_ENCODING_MALFORMED,
    &crate::violations::uri::URI_BRACKET_FORBIDDEN,
    &crate::violations::uri::URI_FRAGMENT_CHARACTER_FORBIDDEN,
];

/// The parameters § 3.3 requires a challenge to write as a `quoted-string`.
// cite(RFC 7616 § 3.3): "For historical reasons, a sender MUST only generate the quoted string syntax values for the following parameters: realm, domain, nonce, opaque, and qop."
const MUST_QUOTE: &[&str] = &["realm", "domain", "nonce", "opaque", "qop"];

/// And the ones it requires a challenge not to.
// cite(RFC 7616 § 3.3): "For historical reasons, a sender MUST NOT generate the quoted string syntax values for the following parameters: stale and algorithm."
const MUST_NOT_QUOTE: &[&str] = &["stale", "algorithm"];

/// Report a `Digest` challenge whose parameters are spelled the way § 3.3
/// refuses.
///
/// **The mirror of `digest_auth_valid`, and the reason it is a second rule is
/// the reason the entry is a second entry.** That rule reads § 3.4 over
/// `Authorization` and `Proxy-Authorization`; this reads § 3.3 over
/// `WWW-Authenticate` and `Proxy-Authenticate`. The two sections write
/// different quoting lists — `qop` is quoted in a challenge and unquoted in
/// credentials — so a reader answering for both would have to hold two
/// contradictory claims about one parameter name, and a finding names a
/// different sender each way.
///
/// **And one thing § 3.7 says of the challenges beside each other**: a server
/// offering several gives each a different algorithm. Read per realm, since RFC
/// 9110 § 11.5 lets one response challenge for several, so two challenges for
/// one realm with one algorithm are reported and two realms each offering MD5
/// are not.
///
/// **And what § 3.3 says of five parameters**: that every implementation
/// uses `qop`, that an `algorithm` not understood loses the challenge, that
/// `charset` admits one value, that `userhash` admits two, and that `domain`
/// is a space-separated list of URIs. `description()` names
/// each, because a rule named after a section is read as answering for it.
pub struct DigestChallengeValid;

impl RuleMeta for DigestChallengeValid {
    fn id(&self) -> &'static str {
        "digest_challenge_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Reports a `Digest` challenge that writes one of its parameters in the syntax RFC 7616 §3.3 refuses for it. The section closes with two sentences: \"For historical reasons, a sender MUST only generate the quoted string syntax values for the following parameters: realm, domain, nonce, opaque, and qop\", and \"For historical reasons, a sender MUST NOT generate the quoted string syntax values for the following parameters: stale and algorithm\".\n\n**The lists are the challenge's, not the credential's.** §3.4 writes the same pair of sentences about what a client sends back, over a different set of names — and `qop` is on the opposite side of each: a server must quote it, a client must not. `digest_auth_valid` enforces §3.4 over `Authorization` and `Proxy-Authorization`; this rule enforces §3.3 over `WWW-Authenticate` and `Proxy-Authenticate`, and neither answers for the other.\n\n**Both spellings derive from the grammar**, which is why this is a rule and not a parse error: §11.2's `auth-param` offers `token / quoted-string` for every value, and RFC 7616 removes the choice per parameter for reasons it states outright. What it costs a sender is that recipients of these parameters were deployed against one spelling each.\n\n**And §3.7's MUST over the challenges beside each other**: \"If the server responds with multiple challenges, then each one of these challenges MUST use a different digest algorithm.\" It is read per realm, because RFC 9110 §11.5 lets one response challenge for several realms with one scheme: two Digest challenges for one realm naming one algorithm (an absent `algorithm` is MD5) are reported, as true under either reading, and two realms each offering MD5 are not. Realms and algorithm names are compared as written.\n\n**And three values.** §3.3 also says `charset`'s only allowed value is \"UTF-8\" and that `userhash` is \"true\" or \"false\"; a value outside those is reported at `warn`, compared without regard to case. `domain` is a space-separated list of URIs, and each is read in the URI alphabet, as every other reference field's value is (RFC 3986 §2, §2.1, §3.2.2 and §3.5).\n\n**And one name.** An `algorithm` the IANA Hash Algorithms for HTTP Digest Authentication registry does not list, alone or as its `-sess` variant (§6.1), is reported at `warn`: §3.3 has a client that does not understand it ignore the challenge. Names are compared without regard to case, since RFC 7616 says nothing of it.\n\n**And one absence.** §3.3 says of `qop` that \"This parameter MUST be used by all implementations\": RFC 2617 left it optional only for RFC 2069's sake, and RFC 7616 drops that compatibility, so a Digest challenge with no `qop`, or `Digest` alone, is reported. A client answering one can only compute RFC 2069's response, with no client nonce and no nonce count.\n\n**A parameter written with nothing after its `=` is not read here either.** It has no spelling to correct, and `auth_param_value_empty` already names it, so `nonce=` draws that finding and not this one beside it."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_7616_3_3,
            RFC_7616_3_7,
            crate::violations::uri::RFC_3986_2,
            crate::violations::uri::RFC_3986_2_1,
            crate::violations::uri::RFC_3986_3_2_2,
            crate::violations::request_target::RFC_3986_3_5,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The challenge is the server's, in both fields that carry one: § 11.7.1
    /// writes `Proxy-Authenticate` as the same production offered by whoever
    /// answered, and a proxy inserting its own occupies the server position on
    /// the seam this reads.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("(every parameter on the side its own list puts it)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Digest realm=\"users\", nonce=\"abc\", qop=\"auth\", stale=false, algorithm=SHA-256",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a nonce the section admits only as a quoted-string)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Digest realm=\"users\", nonce=abc, qop=\"auth\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(qop is quoted in a challenge and unquoted in credentials)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Digest realm=\"users\", nonce=\"abc\", qop=auth",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(and the list pointing the other way)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Digest realm=\"users\", nonce=\"abc\", qop=\"auth\", stale=\"true\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(two challenges for one realm, both MD5 by default: § 3.7 gives each its own algorithm)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Digest realm=\"users\", nonce=\"a\", qop=\"auth\"\nWWW-Authenticate: Digest realm=\"users\", nonce=\"b\", qop=\"auth\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(no qop: RFC 7616 has every implementation use it)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Digest realm=\"users\", nonce=\"abc\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(an algorithm the registry does not list: a client ignores the challenge)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Digest realm=\"users\", nonce=\"abc\", qop=\"auth\", algorithm=SHA-512",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(charset's only allowed value is UTF-8)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Digest realm=\"users\", nonce=\"abc\", qop=\"auth\", charset=ISO-8859-1",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(one realm, an algorithm per challenge, most preferred first)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Digest realm=\"users\", nonce=\"a\", qop=\"auth\", algorithm=SHA-256\nWWW-Authenticate: Digest realm=\"users\", nonce=\"b\", qop=\"auth\", algorithm=MD5",
            },
        ]
    }
}

impl Rule for DigestChallengeValid {
    fn needs_response(&self) -> bool {
        // A challenge only exists in a response, so a transaction with none has
        // nothing here to read.
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let Some(resp) = &tx.response else {
            return Vec::new();
        };
        let mut out = Vec::new();
        // Both fields § 11 writes as `#challenge`, walked from the shared list
        // rather than named here: RFC 7616 § 3.8 has the scheme authenticate to
        // proxies through the second, and a reader that named only the first is
        // how the proxy half of § 11.7 came to be unread before.
        // cite(RFC 7616 § 3.8): "The Digest Authentication scheme can also be used for authenticating users to proxies, proxies to proxies, or proxies to origin servers by use of the Proxy-Authenticate and Proxy-Authorization header fields."
        for field in crate::helpers::auth::CHALLENGE_FIELDS {
            let Some(value) =
                crate::helpers::headers::combined_field_value_as_written(&resp.headers, field.key)
            else {
                continue;
            };
            // A defect of the list -- an empty member, a parameter before any
            // scheme -- is the framework reader's finding and not this one's:
            // `challenge_list_defects` reports it under the production it
            // broke, and the challenges beside it are read here as any others.
            let (challenges, _) = crate::helpers::auth::split_and_group_challenges(&value);
            // (realm, algorithm) of each Digest challenge with a realm, in the
            // order written, for § 3.7's one-algorithm-per-challenge MUST.
            let mut offered: Vec<(String, String)> = Vec::new();
            for challenge in &challenges {
                // The scheme is a case-insensitive token, and only this one
                // scheme's document writes the lists below.
                // cite(RFC 9110 § 11.1): "It uses a case-insensitive token to identify the authentication scheme"
                let (scheme, tail) = crate::helpers::auth::split_scheme_and_tail(
                    crate::helpers::headers::trim_ows(challenge),
                );
                if !scheme.eq_ignore_ascii_case("digest") {
                    continue;
                }
                // A malformed member is the framework reader's finding; the
                // members beside it are graded here as they would be alone.
                // `Digest` with nothing after it has no parameters at all.
                let params = tail
                    .map(|rest| crate::helpers::auth::parse_auth_params(rest).0)
                    .unwrap_or_default();
                if !params.contains_key("qop") {
                    out.push(ctx.by_server().report_with(
                        &crate::violations::digest_challenge::DIGEST_CHALLENGE_QOP_MISSING,
                        format!(
                            "{} offers a Digest challenge with no qop, and RFC 7616 \u{a7}3.3 has every implementation use it (\"This parameter MUST be used by all implementations\"): \u{a7}3.4.1 defines a response only over a qop, a client nonce and a nonce count, so a client answering this challenge can only compute RFC 2069's response, which has neither \u{2014} write qop=\"auth\"",
                            field.shown,
                        ),
                    ));
                }
                // A realm is case-sensitive (RFC 9110 § 11.5) and an absent
                // algorithm is MD5 (RFC 7616 § 3.3); both are compared as
                // written, which is the comparison true under any reading of
                // the name's case. A challenge with no realm names no
                // protection space to compare.
                // cite(RFC 7616 § 3.3): "If this is not present, it is assumed to be "MD5"."
                if let Some(realm) = params.get("realm") {
                    let unquote = |v: &str| {
                        crate::helpers::quoted_string::unescape_quoted_string(v)
                            .unwrap_or_else(|_| v.to_string())
                    };
                    let algorithm = params.get("algorithm").map_or_else(
                        || "MD5".to_string(),
                        |a| {
                            if a.starts_with('"') {
                                unquote(a)
                            } else {
                                a.clone()
                            }
                        },
                    );
                    let realm = if realm.starts_with('"') {
                        unquote(realm)
                    } else {
                        realm.clone()
                    };
                    let pair = (realm, algorithm);
                    if offered.contains(&pair) {
                        let (realm, algorithm) = &pair;
                        let named = if params.contains_key("algorithm") {
                            format!("'{}'", crate::helpers::shown::shown_in_finding(algorithm))
                        } else {
                            "MD5, by default".to_string()
                        };
                        out.push(ctx.by_server().report_with(
                            &DIGEST_CHALLENGE_ALGORITHM_DUPLICATED,
                            format!(
                                "{} offers a second Digest challenge for realm '{}' with the algorithm {named}, and RFC 7616 \u{a7}3.7 has each of a server's challenges use a different digest algorithm: a client uses the first it supports, so no client following that section answers this one",
                                field.shown,
                                crate::helpers::shown::shown_in_finding(realm),
                            ),
                        ));
                    } else {
                        offered.push(pair);
                    }
                }
                // **Every parameter, not the first.** A challenge writing two
                // of them in the wrong syntax is two values to respell, and one
                // finding naming one of them would leave the sender to
                // rediscover the other after the repair.
                for (name, value) in &params {
                    let quoted = value.starts_with('"');
                    let name = name.as_str();
                    // **An empty value has no spelling to correct.** `nonce=`
                    // wrote nothing after its '=', which the auth-param walk
                    // names as `auth_param_value_empty`; § 3.3's MUST is about
                    // the syntax of a value the sender generated, and calling
                    // nothing "unquoted" put a second `error` on one value with
                    // one repair. The credential reader declines it the same way.
                    if value.is_empty() {
                        continue;
                    }
                    if MUST_QUOTE.contains(&name) && !quoted {
                        // **Unquoted is not the same as a `token`.** Every
                        // value that does not open with a DQUOTE takes this
                        // branch, `x"a"` and `a\b` among them, and wrapping
                        // those in DQUOTEs writes `"x"a""`, which is no
                        // `quoted-string` either. So the repair is named where
                        // the value is a `token`, the only case where the
                        // DQUOTEs alone make it one, as the branch below names
                        // its own only where removing them leaves one; the
                        // characters that keep any other value from being a
                        // `token` are the framework reader's finding.
                        let shown = crate::helpers::shown::shown_in_finding(value);
                        let (spelled, repair) =
                            if crate::helpers::token::find_invalid_token_char(value).is_none() {
                                (
                                    format!("as the token '{shown}'"),
                                    format!(" \u{2014} write {name}=\"{shown}\" instead"),
                                )
                            } else {
                                (format!("unquoted, as '{shown}'"), String::new())
                            };
                        out.push(ctx.by_server().report_with(
                            &DIGEST_CHALLENGE_QUOTING_INVALID,
                            format!(
                                "{} writes the Digest challenge parameter '{name}' {spelled}, and RFC 7616 \u{a7}3.3 admits only the quoted string syntax for it (\"a sender MUST only generate the quoted string syntax values for the following parameters: realm, domain, nonce, opaque, and qop\"){repair}",
                                field.shown,
                            ),
                        ));
                    } else if MUST_NOT_QUOTE.contains(&name) && quoted {
                        // **The interior, not the value as written.** A
                        // `quoted-string` shown whole comes back with its
                        // DQUOTEs escaped, so the message would print a string
                        // no reader can find in the response — and the DQUOTEs
                        // are the thing being reported, not part of the value.
                        //
                        // The repair is only named where the interior is a
                        // `token`, because that is the only case where removing
                        // the DQUOTEs leaves something `auth-param` derives. An
                        // interior that is not one is a second thing wrong and
                        // this rule does not guess at it.
                        let inner = crate::helpers::quoted_string::unescape_quoted_string(value)
                            .unwrap_or_else(|_| value.to_string());
                        let shown = crate::helpers::shown::shown_in_finding(&inner);
                        let repair = if crate::helpers::token::find_invalid_token_char(&inner)
                            .is_none()
                            && !inner.is_empty()
                        {
                            format!(" \u{2014} write {name}={shown} instead")
                        } else {
                            String::new()
                        };
                        out.push(ctx.by_server().report_with(
                            &DIGEST_CHALLENGE_QUOTING_INVALID,
                            format!(
                                "{} writes the Digest challenge parameter '{name}' as a quoted string holding '{shown}', and RFC 7616 \u{a7}3.3 forbids that spelling for it (\"a sender MUST NOT generate the quoted string syntax values for the following parameters: stale and algorithm\"){repair}",
                                field.shown,
                            ),
                        ));
                    }
                }
                if let Some(f) = algorithm_unregistered(field.shown, &params, ctx) {
                    out.push(f);
                }
                out.extend(value_findings(field.shown, &params, ctx));
            }
        }
        out
    }
}

/// An `algorithm` the registry does not list, alone or as its "-sess"
/// variant, read from its interior where it was quoted: the quoting is
/// [`DIGEST_CHALLENGE_QUOTING_INVALID`]'s, and the name is the same name
/// either way. An empty value names nothing and is the framework reader's.
// cite(RFC 7616 § 3.3): "If the algorithm is not understood, the challenge SHOULD be ignored (and a different one used, if there is more than one)."
fn algorithm_unregistered(
    shown: &str,
    params: &std::collections::HashMap<String, String>,
    ctx: &crate::rules::RuleContext<'_>,
) -> Option<Violation> {
    let written = params.get("algorithm").filter(|a| !a.is_empty())?;
    let name = if written.starts_with('"') {
        crate::helpers::quoted_string::unescape_quoted_string(written)
            .unwrap_or_else(|_| written.clone())
    } else {
        written.clone()
    };
    if crate::registries::digest_auth_algorithm_registered(&name) {
        return None;
    }
    Some(ctx.by_server().report_with(
        &crate::violations::digest_challenge::DIGEST_CHALLENGE_ALGORITHM_UNREGISTERED,
        format!(
            "{shown} offers a Digest challenge with the algorithm '{}', which the IANA Hash Algorithms for HTTP Digest Authentication registry lists neither alone nor as a -sess variant, and RFC 7616 \u{a7}3.3 has a client that does not understand an algorithm ignore the challenge (\"If the algorithm is not understood, the challenge SHOULD be ignored (and a different one used, if there is more than one)\")",
            crate::helpers::shown::shown_in_finding(&name),
        ),
    ))
}

/// What § 3.3 says each of three parameters' values may be: `charset` one,
/// `userhash` two, and `domain` a space-separated list of URIs, whose octets
/// are read as every other reference's are.
// cite(RFC 7616 § 3.3): "domain A quoted, space-separated list of URIs, as specified in [RFC3986], that define the protection space."
fn value_findings(
    shown: &str,
    params: &std::collections::HashMap<String, String>,
    ctx: &crate::rules::RuleContext<'_>,
) -> Vec<Violation> {
    let interior = |v: &str| {
        crate::helpers::quoted_string::unescape_quoted_string(v).unwrap_or_else(|_| v.to_string())
    };
    let mut out = Vec::new();
    for (name, allowed) in [
        ("charset", &["UTF-8"][..]),
        ("userhash", &["true", "false"][..]),
    ] {
        let Some(value) = params.get(name).filter(|v| !v.is_empty()) else {
            continue;
        };
        let value = interior(value);
        if !allowed.iter().any(|a| a.eq_ignore_ascii_case(&value)) {
            out.push(ctx.by_server().report_with(
                &crate::violations::digest_challenge::DIGEST_CHALLENGE_PARAMETER_INVALID,
                format!(
                    "{shown} gives the Digest challenge parameter '{name}' the value '{}', where RFC 7616 \u{a7}3.3 allows only {}",
                    crate::helpers::shown::shown_in_finding(&value),
                    allowed.iter().map(|a| format!("'{a}'")).collect::<Vec<_>>().join(" or ")
                ),
            ));
        }
    }
    if let Some(domain) = params.get("domain") {
        let subject = format!("{shown} Digest domain URI");
        for uri in interior(domain).split(' ').filter(|u| !u.is_empty()) {
            if let Some(d) = crate::helpers::uri::reference_octet_defect(uri) {
                out.push(ctx.by_server().report_with(
                    crate::violations::uri::reference_octet(d),
                    d.message(&subject, uri),
                ));
            }
        }
    }
    out
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &DigestChallengeValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn judge(status: u16, field: &str, value: &str) -> Vec<Violation> {
        let tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        let mut tx = tx;
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[(field, value)]);
        crate::test_helpers::run_rule_all(
            &DigestChallengeValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["digest_challenge_valid"]),
        )
    }

    /// § 3.3's three values: `charset`, `userhash`, and the URIs of `domain`.
    #[rstest]
    #[case::charset(r#"Digest realm="r", nonce="n", qop="auth", charset=ISO-8859-1"#, &["digest_challenge_parameter_invalid"])]
    #[case::charset_utf8(r#"Digest realm="r", nonce="n", qop="auth", charset=UTF-8"#, &[])]
    #[case::charset_lowercase(r#"Digest realm="r", nonce="n", qop="auth", charset=utf-8"#, &[])]
    #[case::userhash(r#"Digest realm="r", nonce="n", qop="auth", userhash=maybe"#, &["digest_challenge_parameter_invalid"])]
    #[case::userhash_true(r#"Digest realm="r", nonce="n", qop="auth", userhash=true"#, &[])]
    #[case::domain_space_uri(r#"Digest realm="r", nonce="n", qop="auth", domain="/a /b{1}""#, &["uri_character_forbidden"])]
    #[case::domain_fine(r#"Digest realm="r", nonce="n", qop="auth", domain="/a https://e.example/b""#, &[])]
    fn the_three_values_section_3_3_gives(#[case] value: &str, #[case] ids: &[&str]) {
        let found: Vec<_> = judge(401, "www-authenticate", value)
            .into_iter()
            .map(|v| v.violation)
            .collect();
        assert_eq!(found, ids, "{value}");
    }

    /// The two lists of § 3.3, and the parameter that sits on the opposite one
    /// in § 3.4.
    #[rstest]
    #[case(r#"Digest realm="r", nonce=abc, qop="auth""#, 1)]
    #[case(r#"Digest realm=r, nonce="n", qop="auth""#, 1)]
    #[case(r#"Digest realm="r", nonce="n", qop="auth", opaque=xyz"#, 1)]
    // `qop` is quoted in a challenge and unquoted in a credential, which is the
    // whole reason this is a second entry from `digest_credentials_quoting_invalid`.
    #[case(r#"Digest realm="r", nonce="n", qop=auth"#, 1)]
    #[case(r#"Digest realm="r", nonce="n", qop="auth", stale="true""#, 1)]
    #[case(r#"Digest realm="r", nonce="n", qop="auth", algorithm="MD5""#, 1)]
    // Every parameter on the side its own list puts it.
    #[case(
        r#"Digest realm="r", nonce="n", qop="auth", stale=false, algorithm=SHA-256"#,
        0
    )]
    // A parameter on neither list is judged by neither: § 3.3 names seven and
    // says nothing about the spelling of anything else.
    #[case(
        r#"Digest realm="r", nonce="n", qop="auth", charset=UTF-8, userhash="true""#,
        0
    )]
    // Another scheme's challenge is another document's.
    #[case(r#"Basic realm=r"#, 0)]
    // A member the framework refuses is its reader's finding, and does not
    // withdraw this one: the parse used to answer the whole challenge with
    // the first refused member, so the `nonce` beside it went unread.
    #[case(r#"Digest realm="r", nonce=abc, qop="auth", =x"#, 1)]
    #[case(r#"Digest realm="r", b@d=1, nonce=abc, qop="auth""#, 1)]
    // An empty value has no spelling: `auth_param_value_empty` names it, and
    // calling it unquoted as well was two findings for one repair.
    #[case(r#"Digest realm="r", nonce=, qop="auth", algorithm=SHA-256"#, 0)]
    #[case(r#"Digest realm=, nonce="n", qop=, opaque=, domain="#, 0)]
    #[case(r#"Digest realm="r", nonce=, qop="auth", opaque=xyz"#, 1)]
    fn the_two_lists_are_read_over_a_digest_challenge(
        #[case] value: &str,
        #[case] expected: usize,
    ) {
        let v = judge(401, "www-authenticate", value);
        assert_eq!(v.len(), expected, "{value}: {v:?}");
        assert!(v
            .iter()
            .all(|f| f.violation == "digest_challenge_quoting_invalid"));
    }

    /// **Every parameter, not the first.** A challenge misspelling two of them
    /// is two values to respell, and the walk that answered once left the
    /// sender to rediscover the second after fixing the first.
    /// § 3.7's one algorithm per challenge, read per realm: an absent
    /// `algorithm` is MD5, and realms and names are compared as written.
    #[rstest]
    #[case::both_md5_by_default(
        r#"Digest realm="r", nonce="a", qop="auth", Digest realm="r", nonce="b", qop="auth""#,
        1
    )]
    #[case::md5_named_and_by_default(
        r#"Digest realm="r", nonce="a", qop="auth", algorithm=MD5, Digest realm="r", nonce="b", qop="auth""#,
        1
    )]
    #[case::sha256_twice(r#"Digest realm="r", nonce="a", qop="auth", algorithm=SHA-256, Digest realm="r", nonce="b", qop="auth", algorithm=SHA-256"#, 1)]
    #[case::three_md5_is_two(
        r#"Digest realm="r", nonce="a", qop="auth", Digest realm="r", nonce="b", qop="auth", Digest realm="r", nonce="c", qop="auth""#,
        2
    )]
    #[case::two_algorithms(r#"Digest realm="r", nonce="a", qop="auth", algorithm=SHA-256, Digest realm="r", nonce="b", qop="auth", algorithm=MD5"#, 0)]
    #[case::two_realms(
        r#"Digest realm="a", nonce="a", qop="auth", Digest realm="b", nonce="b", qop="auth""#,
        0
    )]
    #[case::realm_case_differs(
        r#"Digest realm="R", nonce="a", qop="auth", Digest realm="r", nonce="b", qop="auth""#,
        0
    )]
    #[case::name_case_differs(
        r#"Digest realm="r", nonce="a", qop="auth", algorithm=MD5, Digest realm="r", nonce="b", qop="auth", algorithm=md5"#,
        0
    )]
    #[case::another_scheme(r#"Digest realm="r", nonce="a", qop="auth", Basic realm="r""#, 0)]
    fn each_challenge_for_a_realm_offers_its_own_algorithm(#[case] value: &str, #[case] n: usize) {
        let v = judge(401, "www-authenticate", value);
        let dup: Vec<_> = v
            .iter()
            .filter(|v| v.violation == "digest_challenge_algorithm_duplicated")
            .collect();
        assert_eq!(dup.len(), n, "{value}: {v:?}");
        assert_eq!(v.len(), dup.len(), "{value}: nothing else is wrong: {v:?}");
    }

    /// § 3.3's `qop`, which every implementation uses: absent from a
    /// challenge, written, or written empty (that one is the framework
    /// reader's `auth_param_value_empty`).
    #[rstest]
    #[case::bare_scheme(401, "www-authenticate", "Digest", 1)]
    #[case::no_qop(401, "www-authenticate", r#"Digest realm="r", nonce="n""#, 1)]
    #[case::proxy(407, "proxy-authenticate", r#"Digest realm="r", nonce="n""#, 1)]
    #[case::one_of_two(
        401,
        "www-authenticate",
        r#"Digest realm="a", nonce="n", qop="auth", Digest realm="b", nonce="n""#,
        1
    )]
    #[case::uppercase_name(
        401,
        "www-authenticate",
        r#"Digest realm="r", nonce="n", QOP="auth""#,
        0
    )]
    #[case::written(
        401,
        "www-authenticate",
        r#"Digest realm="r", nonce="n", qop="auth-int""#,
        0
    )]
    #[case::written_empty(401, "www-authenticate", r#"Digest realm="r", nonce="n", qop="#, 0)]
    #[case::another_scheme(401, "www-authenticate", r#"Basic realm="r""#, 0)]
    fn a_challenge_owes_its_qop(
        #[case] status: u16,
        #[case] field: &str,
        #[case] value: &str,
        #[case] n: usize,
    ) {
        let v = judge(status, field, value);
        let missing: Vec<_> = v
            .iter()
            .filter(|v| v.violation == "digest_challenge_qop_missing")
            .collect();
        assert_eq!(missing.len(), n, "{value}: {v:?}");
        assert_eq!(v.len(), n, "{value}: nothing else is wrong: {v:?}");
    }

    /// § 3.3's algorithm, asked of the registry (§ 6.1) with its "-sess"
    /// variant and without regard to case; a quoted name is the same name.
    #[rstest]
    #[case::unknown(r#"Digest realm="r", nonce="n", qop="auth", algorithm=awezum"#, &["digest_challenge_algorithm_unregistered"])]
    #[case::sha512(r#"Digest realm="r", nonce="n", qop="auth", algorithm=SHA-512"#, &["digest_challenge_algorithm_unregistered"])]
    #[case::quoted_unknown(r#"Digest realm="r", nonce="n", qop="auth", algorithm="awezum""#, &["digest_challenge_quoting_invalid", "digest_challenge_algorithm_unregistered"])]
    #[case::sha512_256_sess(r#"Digest realm="r", nonce="n", qop="auth", algorithm=SHA-512-256-sess"#, &[])]
    #[case::lowercase(r#"Digest realm="r", nonce="n", qop="auth", algorithm=md5-sess"#, &[])]
    #[case::absent_is_md5(r#"Digest realm="r", nonce="n", qop="auth""#, &[])]
    #[case::empty(r#"Digest realm="r", nonce="n", qop="auth", algorithm="#, &[])]
    fn an_algorithm_is_the_registrys(#[case] value: &str, #[case] ids: &[&str]) {
        let found: Vec<_> = judge(401, "www-authenticate", value)
            .into_iter()
            .map(|v| v.violation)
            .collect();
        assert_eq!(found, ids, "{value}");
    }

    #[test]
    fn a_second_field_line_is_a_second_challenge_of_the_field() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(407, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[
                (
                    "proxy-authenticate",
                    r#"Digest realm="p", nonce="a", qop="auth""#,
                ),
                (
                    "proxy-authenticate",
                    r#"Digest realm="p", nonce="b", qop="auth""#,
                ),
            ]);
        let v = crate::test_helpers::run_rule_all(
            &DigestChallengeValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["digest_challenge_valid"]),
        );
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].message.starts_with("Proxy-Authenticate offers a second Digest challenge for realm 'p' with the algorithm MD5, by default"), "{}", v[0].message);
    }

    #[test]
    fn a_challenge_answers_for_each_parameter_it_misspells() {
        let v = judge(
            401,
            "www-authenticate",
            r#"Digest realm=r, nonce=n, qop="auth", stale="true""#,
        );
        assert_eq!(v.len(), 3, "{v:?}");
    }

    /// § 11.7.1 writes the proxy's field as the same production and RFC 7616
    /// § 3.8 has the scheme authenticate to proxies through it, so naming one
    /// field in the reader would have left the other unread.
    #[test]
    fn the_proxy_field_carries_the_same_challenge() {
        let v = judge(
            407,
            "proxy-authenticate",
            r#"Digest realm="r", nonce=abc, qop="auth""#,
        );
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(v[0].message.contains("Proxy-Authenticate"));
    }

    /// The DQUOTEs are what the finding is about, so the message shows the
    /// interior rather than the value as written — a `quoted-string` rendered
    /// whole comes back with its delimiters escaped, and an operator grepping
    /// the response for that string finds nothing.
    #[test]
    fn a_quoted_value_is_shown_without_the_delimiters_it_is_reported_for() {
        let v = judge(
            401,
            "www-authenticate",
            r#"Digest realm="r", nonce="n", qop="auth", stale="true""#,
        );
        let m = &v[0].message;
        assert!(m.contains("holding 'true'"), "{m}");
        assert!(!m.contains('\\'), "{m}");
        assert!(m.contains("write stale=true instead"), "{m}");
    }

    /// **The repair is named only where the DQUOTEs alone make the value one.**
    /// A `token` wrapped in DQUOTEs is a `quoted-string`; `x"a"` wrapped in
    /// them is `"x"a""`, which is not, and a finding that said "write
    /// realm="x"a"" instead" handed its sender a second malformed value. That
    /// one says it is unquoted and stops, and calls it no `token`.
    #[test]
    fn an_unquoted_value_is_given_a_repair_only_when_quoting_is_the_repair() {
        let v = judge(
            401,
            "www-authenticate",
            r#"Digest realm=abc, nonce="n", qop="auth""#,
        );
        let m = &v[0].message;
        assert!(m.contains("as the token 'abc'"), "{m}");
        assert!(m.contains(r#"write realm="abc" instead"#), "{m}");

        for realm in [r#"x"a""#, r"a\b"] {
            let v = judge(
                401,
                "www-authenticate",
                &format!(r#"Digest realm={realm}, nonce="n", qop="auth""#),
            );
            let quoting: Vec<_> = v
                .iter()
                .filter(|f| f.violation == "digest_challenge_quoting_invalid")
                .collect();
            assert_eq!(quoting.len(), 1, "{realm}: {v:?}");
            let m = &quoting[0].message;
            assert!(m.contains("'realm' unquoted, as"), "{realm}: {m}");
            assert!(!m.contains("the token"), "{realm}: {m}");
            assert!(!m.contains("instead"), "{realm}: {m}");
        }
    }
}
