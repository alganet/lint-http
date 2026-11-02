// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::basic_challenge::{
    BASIC_CHALLENGE_CHARSET_INVALID, BASIC_CHALLENGE_REALM_MISSING, RFC_7617_2_1,
};
use crate::violations::basic_credentials::RFC_7617_2;
use crate::violations::ViolationDef;

static DECLARED: &[&ViolationDef] = &[
    &BASIC_CHALLENGE_REALM_MISSING,
    &BASIC_CHALLENGE_CHARSET_INVALID,
];

/// Report a `Basic` challenge that breaks what RFC 7617 § 2 and § 2.1 say of
/// it: no `realm`, or a `charset` other than `UTF-8`.
///
/// **The mirror of `basic_auth_base64_valid`, and a second rule for the reason
/// the Bearer and Digest schemes have two.** That rule reads § 2's credential,
/// the client's; this reads § 2's challenge, the server's. § 11.2's grammar is
/// `www_authenticate_challenge_syntax`'s, and what is here is the layer above
/// it, where the scheme's own document narrows the list.
pub struct BasicChallengeValid;

impl RuleMeta for BasicChallengeValid {
    fn id(&self) -> &'static str {
        "basic_challenge_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Reports a `Basic` challenge that breaks what RFC 7617 §2 and §2.1 say of it. §2 lists what a challenge carries, and \"The authentication parameter 'realm' is REQUIRED\": a bare `Basic`, a `Basic` followed by a `token68`, and a `Basic` whose parameters name no realm are reported, since the realm is the protection space a user agent prompts for and keeps credentials under. §2.1's `charset` parameter is advisory and \"The only allowed value is \\\"UTF-8\\\"\", matched without regard to case after `quoted-string` processing; any other value is reported at `warn`, as other values are reserved.\n\nBoth `WWW-Authenticate` and `Proxy-Authenticate` are read, since §2 describes a proxy answering with the same challenge on a 407. A parameter §2 does not define is ignored by recipients and is not reported. The challenge's grammar — a realm written as a `token`, an unclosed `quoted-string`, a parameter written twice, a realm whose value is missing — is `www_authenticate_challenge_syntax`'s and `proxy_authenticate_challenge_syntax`'s, and a challenge that grammar refuses is not read for its realm here."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_7617_2, RFC_7617_2_1]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The challenge is the server's, or the proxy's answering as one.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the realm, and the one charset §2.1 allows)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic realm=\"foo\", charset=\"UTF-8\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the scheme with no realm)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a charset other than UTF-8)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic realm=\"foo\", charset=\"ISO-8859-1\"",
            },
        ]
    }
}

impl Rule for BasicChallengeValid {
    fn needs_response(&self) -> bool {
        // A challenge only exists in a response.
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
        // cite(RFC 7617 § 2): "A proxy can respond with a similar challenge using the 407 (Proxy Authentication Required) status code ([RFC7235], Section 3.2) and the Proxy-Authenticate header field ([RFC7235], Section 4.3)."
        for field in crate::helpers::auth::CHALLENGE_FIELDS {
            let Some(value) =
                crate::helpers::headers::combined_field_value_as_written(&resp.headers, field.key)
            else {
                continue;
            };
            // An empty member or a parameter before any scheme is the
            // framework reader's, and the challenges beside it are read here
            // as any others.
            let (challenges, list_defects) =
                crate::helpers::auth::split_and_group_challenges(&value);
            for challenge in &challenges {
                // cite(RFC 9110 § 11.1): "It uses a case-insensitive token to identify the authentication scheme"
                let challenge = crate::helpers::headers::trim_ows(challenge);
                let (scheme, tail) = crate::helpers::auth::split_scheme_and_tail(challenge);
                if !scheme.eq_ignore_ascii_case("basic") {
                    continue;
                }
                // A tail the framework refuses is a realm or a parameter
                // written wrong, and § 11.2's reader names what is wrong with
                // it; this reader asks only of a challenge that derives.
                let framework_refuses = !crate::helpers::auth::validate_scheme_tail(
                    challenge,
                    crate::helpers::auth::Side::Challenge,
                    crate::helpers::auth::MemberEmptiness::AlreadyRefused,
                )
                .is_empty();
                // `Basic, realm="x"` wrote its realm after the comma, where
                // the grouping reports it as a parameter of no challenge, and
                // its repair is this one's: the realm is misplaced, not absent.
                // A stranded `charset` leaves the realm absent after its
                // repair too, and is still read. The grouping names the first
                // stranded parameter only, so a realm stranded behind another
                // is reported here as well.
                let realm_stranded =
                    tail.is_none() && list_defects.iter().any(|d| strands_its_realm(d, challenge));
                if framework_refuses || realm_stranded {
                    continue;
                }
                // A `token68` is no parameter list: asked of the parameter
                // walk, `Basic dGVzdA==` is a parameter named after the token.
                let params = match tail {
                    Some(rest) if crate::helpers::auth::token68_padding(rest).is_none() => {
                        crate::helpers::auth::parse_auth_params_in_order(rest).0
                    }
                    _ => Vec::new(),
                };
                out.extend(self.realm_missing(ctx, field.shown, tail, &params));
                out.extend(self.charset_invalid(ctx, field.shown, &params));
            }
        }
        out
    }
}

/// Whether `defect` is the grouping's report of a `realm` written after a
/// comma that follows `scheme` alone.
fn strands_its_realm(defect: &crate::helpers::auth::AuthDefect<'_>, scheme: &str) -> bool {
    let crate::helpers::auth::AuthDefect::ParameterAfterSchemeAlone {
        scheme: alone,
        parameter,
    } = defect
    else {
        return false;
    };
    let (params, _) = crate::helpers::auth::parse_auth_params_in_order(parameter);
    alone.eq_ignore_ascii_case(scheme) && params.first().is_some_and(|(name, _)| name == "realm")
}

impl BasicChallengeValid {
    // cite(RFC 7617 § 2): "The authentication parameter 'realm' is REQUIRED ([RFC7235], Section 2.2)."
    fn realm_missing(
        &self,
        ctx: &crate::rules::RuleContext<'_>,
        field: &str,
        tail: Option<&str>,
        params: &[(String, String)],
    ) -> Option<Violation> {
        if params.iter().any(|(name, _)| name == "realm") {
            return None;
        }
        let written = match tail {
            None => "nothing after the scheme".to_string(),
            Some(rest) if params.is_empty() => format!(
                "the token68 '{}' after the scheme",
                crate::helpers::shown::shown_in_finding(rest)
            ),
            Some(rest) => format!(
                "the parameters '{}' and no realm among them",
                crate::helpers::shown::shown_in_finding(rest)
            ),
        };
        Some(ctx.by_server().report_with(
            &BASIC_CHALLENGE_REALM_MISSING,
            format!(
                "{field} offers a Basic challenge with {written}, and RFC 7617 §2 requires its realm; a user agent has no protection space to name in its prompt or to keep the credentials under, and invents one. Write it: Basic realm=\"…\""
            ),
        ))
    }

    // cite(RFC 7617 § 2.1): "The only allowed value is "UTF-8"; it is to be matched case-insensitively (see [RFC2978], Section 2.3)."
    fn charset_invalid(
        &self,
        ctx: &crate::rules::RuleContext<'_>,
        field: &str,
        params: &[(String, String)],
    ) -> Option<Violation> {
        let (_, value) = params.iter().find(|(name, _)| name == "charset")?;
        let interior = if value.starts_with('"') {
            crate::helpers::quoted_string::unescape_quoted_string(value).ok()?
        } else {
            value.clone()
        };
        if interior.eq_ignore_ascii_case("utf-8") {
            return None;
        }
        Some(ctx.by_server().report_with(
            &BASIC_CHALLENGE_CHARSET_INVALID,
            format!(
                "{field}'s Basic challenge writes charset '{}', and RFC 7617 §2.1 allows only \"UTF-8\" there, other values being reserved; the parameter is advisory, and a user agent learns nothing from this one about how to encode the user-pass. Write charset=\"UTF-8\" or leave it out",
                crate::helpers::shown::shown_in_finding(&interior)
            ),
        ))
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &BasicChallengeValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn judge(status: u16, field: &str, value: &str) -> Vec<String> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[(field, value)]);
        crate::test_helpers::run_rule_all(
            &BasicChallengeValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["basic_challenge_valid"]),
        )
        .iter()
        .map(|f| f.violation.as_str().to_string())
        .collect::<Vec<_>>()
    }

    /// § 2: the realm is REQUIRED, whatever else the challenge carries. A
    /// realm the framework refuses was written, and is its finding; another
    /// scheme's challenge is not read.
    #[rstest]
    #[case("Basic", &["basic_challenge_realm_missing"])]
    #[case("basic", &["basic_challenge_realm_missing"])]
    #[case("Basic dGVzdA==", &["basic_challenge_realm_missing"])]
    #[case("Basic charset=\"UTF-8\"", &["basic_challenge_realm_missing"])]
    #[case("Basic foo=\"bar\"", &["basic_challenge_realm_missing"])]
    #[case("Basic, Bearer realm=\"y\"", &["basic_challenge_realm_missing"])]
    #[case("Basic, realm=\"x\"", &[])]
    #[case("Basic, realm=\"x\", Bearer realm=\"y\"", &[])]
    #[case("Basic, charset=\"UTF-8\"", &["basic_challenge_realm_missing"])]
    #[case("Bearer realm=\"y\", Basic", &["basic_challenge_realm_missing"])]
    #[case("Basic realm=\"foo\"", &[])]
    #[case("Basic REALM=\"foo\"", &[])]
    #[case("Basic realm=\"\"", &[])]
    #[case("Basic foo=\"bar\", realm=\"foo\"", &[])]
    #[case("Basic realm", &[])]
    #[case("Basic realm=", &[])]
    #[case("Bearer", &[])]
    #[case("Newauth", &[])]
    fn a_basic_challenge_names_its_realm(#[case] value: &str, #[case] expected: &[&str]) {
        assert_eq!(judge(401, "www-authenticate", value), expected, "{value:?}");
    }

    /// § 2 has a proxy answer with the same challenge on a 407.
    #[test]
    fn a_proxy_challenge_is_read_the_same_way() {
        assert_eq!(
            judge(407, "proxy-authenticate", "Basic"),
            ["basic_challenge_realm_missing"]
        );
        assert!(judge(407, "proxy-authenticate", "Basic realm=\"proxy\"").is_empty());
    }

    /// § 2.1: "UTF-8" is the only value, matched without regard to case, and
    /// read after the quotes are processed.
    #[rstest]
    #[case("Basic realm=\"x\", charset=\"UTF-8\"", &[])]
    #[case("Basic realm=\"x\", charset=utf-8", &[])]
    #[case("Basic realm=\"x\", charset=\"Utf-8\"", &[])]
    #[case("Basic realm=\"x\", charset=\"ISO-8859-1\"", &["basic_challenge_charset_invalid"])]
    #[case("Basic realm=\"x\", charset=utf8", &["basic_challenge_charset_invalid"])]
    #[case("Basic charset=\"latin1\"", &["basic_challenge_realm_missing", "basic_challenge_charset_invalid"])]
    fn a_basic_charset_is_utf_8(#[case] value: &str, #[case] expected: &[&str]) {
        assert_eq!(judge(401, "www-authenticate", value), expected, "{value:?}");
    }
}
