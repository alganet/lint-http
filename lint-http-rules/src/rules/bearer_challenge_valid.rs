// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::bearer_challenge::{
    BEARER_CHALLENGE_ATTRIBUTE_CHARACTER_FORBIDDEN, BEARER_CHALLENGE_PARAMETER_MISSING,
    BEARER_ERROR_MISSING, BEARER_ERROR_STATUS_CONFLICTING, BEARER_ERROR_UNSOLICITED, RFC_6750_3,
    RFC_6750_3_1,
};
use crate::violations::ViolationDef;

static DECLARED: &[&ViolationDef] = &[
    &BEARER_CHALLENGE_PARAMETER_MISSING,
    &BEARER_CHALLENGE_ATTRIBUTE_CHARACTER_FORBIDDEN,
    &BEARER_ERROR_STATUS_CONFLICTING,
    &BEARER_ERROR_MISSING,
    &BEARER_ERROR_UNSOLICITED,
];

/// The status § 3.1 names for each error code it defines, and what a client
/// reads the named status as -- the half of the finding that says why the
/// status is not a detail.
const CODES: &[(&str, u16, &str)] = &[
    (
        "invalid_request",
        400,
        "the request itself is malformed, and no other token would make it succeed",
    ),
    (
        "invalid_token",
        401,
        "it may obtain a new access token and retry",
    ),
    (
        "insufficient_scope",
        403,
        "a new token of the same scope will not help",
    ),
];

/// The three attributes § 3 calls error information.
const ERROR_INFORMATION: &[&str] = &["error", "error_description", "error_uri"];

/// The set § 3 allows one attribute's value.
struct AllowedSet {
    /// Whether one character of the unquoted value is in the set.
    allows: fn(char) -> bool,
    /// The set as the section writes it, for the finding.
    written: &'static str,
}

/// The set § 3 allows one attribute's value, or `None` for an attribute it
/// does not narrow.
///
/// `scope` and the two error attributes come out as one set: `scope`'s is
/// written as a value set and `%x20` "for delimiters", which is the same
/// octets as `%x20-21 / %x23-5B / %x5D-7E`. `error_uri` is the one without
/// `SP`, since a URI-reference has none.
fn allowed_set(attribute: &str) -> Option<AllowedSet> {
    fn printable_but_quote_and_backslash(c: char) -> bool {
        matches!(c, '\x21' | '\x23'..='\x5b' | '\x5d'..='\x7e')
    }
    fn with_space(c: char) -> bool {
        c == ' ' || printable_but_quote_and_backslash(c)
    }
    match attribute {
        "scope" | "error" | "error_description" => Some(AllowedSet {
            allows: with_space,
            written: "%x20-21 / %x23-5B / %x5D-7E",
        }),
        "error_uri" => Some(AllowedSet {
            allows: printable_but_quote_and_backslash,
            written: "%x21 / %x23-5B / %x5D-7E",
        }),
        _ => None,
    }
}

/// A parameter's value with its `quoted-string` processed, or `None` for a
/// quoted value that does not close -- which is the framework reader's
/// finding, and has no interior to measure.
// cite(RFC 9110 § 11.2): "Parameter values can be expressed either as "token" or as "quoted-string" (Section 5.6)."
fn interior(value: &str) -> Option<String> {
    if value.starts_with('"') {
        crate::helpers::quoted_string::unescape_quoted_string(value).ok()
    } else {
        Some(value.to_string())
    }
}

/// Whether the request sent a bearer token where this reader can see one: in
/// `Authorization` under `Bearer`, or as the query's `access_token` (§ 2.3).
// cite(RFC 6750 § 2.3): "When sending the access token in the HTTP request URI, the client adds the access token to the request URI query component as defined by "Uniform Resource Identifier (URI): Generic Syntax" [RFC3986], using the "access_token" parameter."
fn bearer_token_sent(request: &crate::http_transaction::RequestInfo) -> bool {
    let in_authorization = authorization_schemes(request).any(|s| s.eq_ignore_ascii_case("bearer"));
    let in_query = crate::helpers::access_token::in_query(&request.uri).is_some();
    in_authorization || in_query
}

/// The scheme of each `Authorization` line, read as written.
fn authorization_schemes(
    request: &crate::http_transaction::RequestInfo,
) -> impl Iterator<Item = String> {
    crate::helpers::headers::field_lines_as_written(&request.headers, "authorization")
        .into_iter()
        .map(|line| {
            crate::helpers::auth::split_scheme_and_tail(&line)
                .0
                .to_string()
        })
}

/// Whether the request presented an access token by any of the three methods
/// § 2 defines, or could have without this reader seeing it.
///
/// **The two answers this cannot give are read as a token presented**, which
/// is the silent direction: a form-encoded body may carry `access_token`
/// (§ 2.2) and the capture's body is not read here, and a `Cookie` is
/// authentication information a deployment can carry a token in that the
/// section did not foresee and this reader cannot rule out. A `DPoP`
/// credential is a token presented under RFC 9449's scheme, and is one too.
///
/// The `Content-Type` is read as written: a line `to_str` refuses is still the
/// form-encoded body's announcement, and dropping it would make this the loud
/// direction.
// cite(RFC 6750 § 2.2): "the client adds the access token to the request-body using the "access_token" parameter."
fn token_presented(request: &crate::http_transaction::RequestInfo) -> bool {
    let dpop = authorization_schemes(request).any(|s| s.eq_ignore_ascii_case("dpop"));
    let form_body =
        crate::helpers::headers::field_lines_as_written(&request.headers, "content-type")
            .iter()
            .any(|ct| {
                crate::helpers::headers::trim_ows(ct)
                    .to_ascii_lowercase()
                    .starts_with("application/x-www-form-urlencoded")
            });
    bearer_token_sent(request) || dpop || form_body || request.headers.contains_key("cookie")
}

/// Report a `Bearer` challenge that breaks what RFC 6750 § 3 and § 3.1 say of
/// it: no auth-param after the scheme, an attribute holding a character its
/// set leaves out, an error code on a status other than its own, and error
/// information answering a request that presented no token.
///
/// **The mirror of `bearer_token_syntax`, and a second rule for the reason the
/// Digest scheme has two.** That rule reads § 2.1's credential, the client's;
/// this reads § 3's challenge, the server's. § 11.2's grammar is
/// `www_authenticate_challenge_syntax`'s, and what is here is the layer above
/// it, where the scheme's own document narrows the list.
pub struct BearerChallengeValid;

impl RuleMeta for BearerChallengeValid {
    fn id(&self) -> &'static str {
        "bearer_challenge_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Reports a `Bearer` challenge that breaks what RFC 6750 §3 and §3.1 say of it. §3 writes the challenge as RFC 9110 §11.2's auth-param list and narrows it: \"This scheme MUST be followed by one or more auth-param values\", so a bare `Bearer` or a `Bearer` followed by a `token68` is reported; and the `scope`, `error`, `error_description` and `error_uri` attributes admit only printable US-ASCII without DQUOTE or backslash (and `error_uri` no space), measured after `quoted-string` processing, so an escaped quote or a description in another script is reported though the field's grammar carries it.\n\n**§3.1 ties each error code to a status**: `invalid_request` to 400, `invalid_token` to 401, `insufficient_scope` to 403, each a SHOULD, because a client acts on the status first and a 401 invites it to fetch a new token. An extension code names no status and is not read. **A 401 refusing a token the request sent owes the `error` attribute**, which the server SHOULD include to give the client \"the reason why the access request was declined\"; and **a request that presented no access token gets no error information**: \"the resource server SHOULD NOT include an error code or other error information\". A token counts as presented in `Authorization` (under `Bearer`, or `DPoP`), in the query's `access_token` parameter, or possibly in a form-encoded body or a cookie, which this rule does not read and so treats as presented.\n\nBoth `WWW-Authenticate` and `Proxy-Authenticate` are read for the challenge's shape and characters, since RFC 6750 §1 declines to preclude the scheme's use for proxy authentication. The error-code readings are about a resource server's statuses and read `WWW-Authenticate` only. The challenge's grammar — an unclosed `quoted-string`, a parameter written twice — is `www_authenticate_challenge_syntax`'s and is not reported here."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_6750_3, RFC_6750_3_1]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The challenge is the server's, and so is the status it rides on and the
    /// error it reports; the request is read only as the evidence for
    /// `_unsolicited`.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a request with no token, and the challenge alone)"),
                snippet: "> GET /resource HTTP/1.1\n> Host: server.example.com\n\n< HTTP/1.1 401 Unauthorized\n< WWW-Authenticate: Bearer realm=\"example\"",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(an expired token, reported on the status its code names)"),
                snippet: "> GET /resource HTTP/1.1\n> Host: server.example.com\n> Authorization: Bearer mF_9.B5f-4.1JqM\n\n< HTTP/1.1 401 Unauthorized\n< WWW-Authenticate: Bearer realm=\"example\", error=\"invalid_token\", error_description=\"The access token expired\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the scheme with no auth-param after it)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Bearer",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a DQUOTE the quoted-string carries and the attribute's set does not)"),
                snippet: "> GET /resource HTTP/1.1\n> Host: server.example.com\n> Authorization: Bearer mF_9.B5f-4.1JqM\n\n< HTTP/1.1 401 Unauthorized\n< WWW-Authenticate: Bearer error=\"invalid_token\", error_description=\"token \\\"mF_9\\\" expired\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(insufficient_scope belongs on a 403)"),
                snippet: "> GET /resource HTTP/1.1\n> Host: server.example.com\n> Authorization: Bearer mF_9.B5f-4.1JqM\n\n< HTTP/1.1 401 Unauthorized\n< WWW-Authenticate: Bearer error=\"insufficient_scope\", scope=\"admin\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a token refused with no word on why)"),
                snippet: "> GET /resource HTTP/1.1\n> Host: server.example.com\n> Authorization: Bearer mF_9.B5f-4.1JqM\n\n< HTTP/1.1 401 Unauthorized\n< WWW-Authenticate: Bearer realm=\"example\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(an error reported to a request that sent no token)"),
                snippet: "> GET /resource HTTP/1.1\n> Host: server.example.com\n\n< HTTP/1.1 401 Unauthorized\n< WWW-Authenticate: Bearer realm=\"example\", error=\"invalid_token\"",
            },
        ]
    }
}

impl Rule for BearerChallengeValid {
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
        // RFC 6750 § 1 writes the scheme for `WWW-Authenticate` and declines to
        // preclude its use toward a proxy, so the challenge's shape is read in
        // both fields § 11 writes as `#challenge`, as the credential rule reads
        // both fields that carry the credential.
        // cite(RFC 6750 § 1): "The Bearer authentication scheme is intended primarily for server authentication using the WWW-Authenticate and Authorization HTTP headers but does not preclude its use for proxy authentication."
        for field in crate::helpers::auth::CHALLENGE_FIELDS {
            let Some(value) =
                crate::helpers::headers::combined_field_value_as_written(&resp.headers, field.key)
            else {
                continue;
            };
            // An empty member or a parameter before any scheme is the
            // framework reader's, and the challenges beside it are read here
            // as any others.
            let (challenges, _) = crate::helpers::auth::split_and_group_challenges(&value);
            for challenge in &challenges {
                // cite(RFC 9110 § 11.1): "It uses a case-insensitive token to identify the authentication scheme"
                let challenge = crate::helpers::headers::trim_ows(challenge);
                let (scheme, tail) = crate::helpers::auth::split_scheme_and_tail(challenge);
                if !scheme.eq_ignore_ascii_case("bearer") {
                    continue;
                }
                // **The scheme alone, or a `token68` after it, is a challenge
                // with no auth-param.** Asked of the parameter walk instead,
                // `Bearer mF_9.B5f-4.1JqM==` is a parameter named after the
                // token with `=` for its value: the walk splits at the first
                // `=`, which in a `token68` is padding.
                let Some(rest) =
                    tail.filter(|rest| crate::helpers::auth::token68_padding(rest).is_none())
                else {
                    out.extend(self.parameter_missing(ctx, field.shown, challenge, tail));
                    continue;
                };
                // § 3's "MUST NOT appear more than once" about five attributes is
                // § 11.2's sentence about every parameter, and the framework
                // reader's `challenge_parameter_duplicated` answers it; the walk
                // keeps the first of each, as a recipient does.
                // cite(RFC 6750 § 3): "The "realm" attribute MUST NOT appear more than once."
                // cite(RFC 6750 § 3): "The "scope" attribute MUST NOT appear more than once."
                // cite(RFC 6750 § 3): "The "error", "error_description", and "error_uri" attributes MUST NOT appear more than once."
                let (params, _) = crate::helpers::auth::parse_auth_params_in_order(rest);
                out.extend(self.attribute_characters(ctx, field.shown, &params));
                if field.key == "www-authenticate" {
                    out.extend(self.error_information(ctx, tx, resp.status, challenge, &params));
                }
            }
        }
        out
    }
}

impl BearerChallengeValid {
    /// § 3's first requirement on the shape: something after the scheme, and
    /// that something parameters.
    ///
    /// **A tail the framework refuses is its finding, not this one's.**
    /// `Bearer realm` and `Bearer realm=` are parameters written wrong, and
    /// § 11.2's reader names what is wrong with each; reporting the absence of
    /// a parameter the sender plainly wrote would be a second finding about one
    /// defect, and the less useful of the two. What is left is the scheme
    /// alone and a `token68` the framework derives.
    // cite(RFC 6750 § 3): "This scheme MUST be followed by one or more auth-param values."
    fn parameter_missing(
        &self,
        ctx: &crate::rules::RuleContext<'_>,
        field: &str,
        challenge: &str,
        tail: Option<&str>,
    ) -> Option<Violation> {
        let framework_refuses = !crate::helpers::auth::validate_scheme_tail(
            challenge,
            crate::helpers::auth::Side::Challenge,
            crate::helpers::auth::MemberEmptiness::AlreadyRefused,
        )
        .is_empty();
        if framework_refuses {
            return None;
        }
        let written = match tail {
            None => "nothing after the scheme".to_string(),
            Some(rest) => format!(
                "the token68 '{}' after the scheme",
                crate::helpers::shown::shown_in_finding(rest)
            ),
        };
        Some(ctx.by_server().report_with(
            &BEARER_CHALLENGE_PARAMETER_MISSING,
            format!(
                "{field} offers a Bearer challenge with {written}, and the scheme is defined as one or more auth-params after it; a client has no realm to scope a token to and no error to act on. Write at least a realm: Bearer realm=\"…\""
            ),
        ))
    }

    /// § 3's character sets, one finding per attribute that leaves its set:
    /// a challenge writing two such values is two values to rewrite.
    fn attribute_characters(
        &self,
        ctx: &crate::rules::RuleContext<'_>,
        field: &str,
        params: &[(String, String)],
    ) -> Vec<Violation> {
        let mut out = Vec::new();
        for (name, value) in params {
            let Some(set) = allowed_set(name) else {
                continue;
            };
            let Some(inner) = interior(value) else {
                continue;
            };
            let Some(c) = inner.chars().find(|&c| !(set.allows)(c)) else {
                continue;
            };
            // cite(RFC 6750 § 3): "Values for the "error" and "error_description" attributes (specified in Appendixes A.7 and A.8 of [RFC6749]) MUST NOT include characters outside the set %x20-21 / %x23-5B / %x5D-7E."
            out.push(ctx.by_server().report_with(
                &BEARER_CHALLENGE_ATTRIBUTE_CHARACTER_FORBIDDEN,
                format!(
                    "{field}'s Bearer challenge writes {name} holding '{shown}', whose {octet} is outside the set the attribute is defined over ({written}); quoting carries it, and a client reading the value to OAuth's grammar refuses it. Keep {name} to printable US-ASCII without DQUOTE or backslash{space}",
                    shown = crate::helpers::shown::shown_in_finding(&inner),
                    octet = crate::helpers::shown::describe_char(c),
                    space = if name == "error_uri" { " or SP" } else { "" },
                    written = set.written,
                ),
            ));
        }
        out
    }

    /// § 3.1's two readings of the `error` information: whether its code sits
    /// on the status the section names for it, and whether the request gave
    /// the server any token to report an error about.
    fn error_information(
        &self,
        ctx: &crate::rules::RuleContext<'_>,
        tx: &crate::http_transaction::HttpTransaction,
        status: u16,
        challenge: &str,
        params: &[(String, String)],
    ) -> Vec<Violation> {
        let mut out = Vec::new();
        let code = params
            .iter()
            .find(|(name, _)| name == "error")
            .and_then(|(_, value)| interior(value));
        // cite(RFC 6750 § 3.1): "When a request fails, the resource server responds using the appropriate HTTP status code (typically, 400, 401, 403, or 405) and includes one of the following error codes in the response:"
        if let Some((code, owed, meaning)) = code
            .as_deref()
            .and_then(|code| CODES.iter().find(|(c, _, _)| *c == code))
        {
            if status != *owed {
                out.push(ctx.by_server().report_with(
                    &BEARER_ERROR_STATUS_CONFLICTING,
                    format!(
                        "WWW-Authenticate's Bearer challenge reports error=\"{code}\" on a {status}, and the code is defined to be answered with a {owed}, which tells the client {meaning}; send the {owed} or the code that matches the {status}"
                    ),
                ));
            }
        }

        let written: Vec<&str> = params
            .iter()
            .map(|(name, _)| name.as_str())
            .filter(|name| ERROR_INFORMATION.contains(name))
            .collect();
        // cite(RFC 6750 § 3): "If the protected resource request included an access token and failed authentication, the resource server SHOULD include the "error" attribute to provide the client with the reason why the access request was declined."
        let error_written = params.iter().any(|(name, _)| name == "error");
        if status == 401 && !error_written && bearer_token_sent(&tx.request) {
            out.push(ctx.by_server().report_with(
                &BEARER_ERROR_MISSING,
                format!(
                    "WWW-Authenticate's challenge '{}' refuses a request that sent a bearer token, with a 401 and no error attribute; the client cannot tell an expired token, which a new one fixes, from one that was never accepted. Add error=\"invalid_token\" (or the code that applies)",
                    crate::helpers::shown::shown_in_finding(challenge)
                ),
            ));
        }

        if !written.is_empty() && !token_presented(&tx.request) {
            // cite(RFC 6750 § 3.1): "If the request lacks any authentication information (e.g., the client was unaware that authentication is necessary or attempted using an unsupported authentication method), the resource server SHOULD NOT include an error code or other error information."
            out.push(ctx.by_server().report_with(
                &BEARER_ERROR_UNSOLICITED,
                format!(
                    "WWW-Authenticate's challenge '{}' carries {} answering a request that presented no access token (no Bearer Authorization, no access_token query parameter); such a request is owed the challenge alone, so drop the error information and keep the realm",
                    crate::helpers::shown::shown_in_finding(challenge),
                    written.join(", ")
                ),
            ));
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &BearerChallengeValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    const TOKEN: (&str, &str) = ("authorization", "Bearer mF_9.B5f-4.1JqM");

    fn judge(
        status: u16,
        field: &str,
        value: &str,
        request: &[(&str, &str)],
        uri: Option<&str>,
    ) -> Vec<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[(field, value)]);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(request);
        if let Some(uri) = uri {
            tx.request.uri = uri.to_string();
        }
        crate::test_helpers::run_rule_all(
            &BearerChallengeValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["bearer_challenge_valid"]),
        )
    }

    fn ids(v: &[Violation]) -> Vec<&str> {
        v.iter().map(|f| f.violation.as_str()).collect()
    }

    /// § 3: a challenge is one or more auth-params after the scheme. The
    /// framework's own refusals are its findings and are not repeated here.
    #[rstest]
    #[case("Bearer", &["bearer_challenge_parameter_missing"])]
    #[case("bearer", &["bearer_challenge_parameter_missing"])]
    #[case("Bearer abc.def", &["bearer_challenge_parameter_missing"])]
    #[case("Bearer mF_9.B5f-4.1JqM==", &["bearer_challenge_parameter_missing"])]
    #[case("Basic realm=\"x\", Bearer", &["bearer_challenge_parameter_missing"])]
    #[case("Bearer realm=\"example\"", &[])]
    #[case("Bearer realm=example", &[])]
    // A parameter written wrong is the framework reader's finding.
    #[case("Bearer realm", &[])]
    #[case("Bearer realm=", &[])]
    #[case("Bearer mF_9.B5f-4.1JqM=", &[])]
    // Another scheme's challenge is its own document's.
    #[case("Basic", &[])]
    #[case("Negotiate", &[])]
    fn a_bearer_challenge_carries_an_auth_param(#[case] value: &str, #[case] expected: &[&str]) {
        let v = judge(401, "www-authenticate", value, &[], None);
        assert_eq!(ids(&v), expected, "{value}: {v:?}");
    }

    /// § 3's sets, measured on the value after `quoted-string` processing.
    #[rstest]
    #[case(
        r#"Bearer error="invalid_token", error_description="token \"x\" expired""#,
        1
    )]
    #[case(r#"Bearer error="invalid_token", error_description="a\\b""#, 1)]
    #[case(
        "Bearer error=\"invalid_token\", error_description=\"jeton expir\u{e9}\"",
        1
    )]
    #[case(
        r#"Bearer error="invalid_token", error_description="The access token expired""#,
        0
    )]
    #[case(
        r#"Bearer error="invalid_token", error_uri="https://e.example/a b""#,
        1
    )]
    #[case(
        r#"Bearer error="invalid_token", error_uri="https://e.example/errors?c=1""#,
        0
    )]
    #[case(
        r#"Bearer error="insufficient_scope", scope="openid profile email""#,
        0
    )]
    #[case(r#"Bearer error="insufficient_scope", scope="a\\b""#, 1)]
    #[case(r#"Bearer error=insufficient_scope, scope=openid"#, 0)]
    // Two attributes outside their sets are two values to rewrite.
    #[case(
        r#"Bearer error="invalid_token", error_description="\"", error_uri="a b""#,
        2
    )]
    // `realm` is no attribute § 3 narrows: RFC 9110's grammar is its only set.
    #[case(r#"Bearer realm="a \"b\"""#, 0)]
    fn the_attribute_sets_are_read_after_unquoting(#[case] value: &str, #[case] expected: usize) {
        let v = judge(401, "www-authenticate", value, &[TOKEN], None);
        let forbidden: Vec<_> = v
            .iter()
            .filter(|f| f.violation == "bearer_challenge_attribute_character_forbidden")
            .collect();
        assert_eq!(forbidden.len(), expected, "{value}: {v:?}");
    }

    /// The octet is named, and the value shown is the interior an operator
    /// can find in the response.
    #[test]
    fn the_finding_names_the_attribute_and_the_octet() {
        let v = judge(
            401,
            "www-authenticate",
            r#"Bearer error="invalid_token", error_description="token \"x\" expired""#,
            &[TOKEN],
            None,
        );
        let m = &v[0].message;
        assert!(m.contains("error_description"), "{m}");
        assert!(m.contains("'\"'"), "{m}");
    }

    /// § 3.1's three codes, each on its own status and off it; an extension
    /// code names no status.
    #[rstest]
    #[case(400, "invalid_request", false)]
    #[case(401, "invalid_request", true)]
    #[case(401, "invalid_token", false)]
    #[case(403, "invalid_token", true)]
    #[case(403, "insufficient_scope", false)]
    #[case(401, "insufficient_scope", true)]
    #[case(401, "insufficient_user_authentication", false)]
    #[case(200, "invalid_token", true)]
    fn each_error_code_names_its_status(
        #[case] status: u16,
        #[case] code: &str,
        #[case] conflicting: bool,
    ) {
        let v = judge(
            status,
            "www-authenticate",
            &format!("Bearer realm=\"r\", error=\"{code}\""),
            &[TOKEN],
            None,
        );
        assert_eq!(
            ids(&v).contains(&"bearer_error_status_conflicting"),
            conflicting,
            "{status} {code}: {v:?}"
        );
    }

    /// What a client reads the owed status as, written as one clause after
    /// "which tells the client".
    #[rstest]
    #[case(
        400,
        "insufficient_scope",
        "tells the client a new token of the same scope will not help"
    )]
    #[case(
        403,
        "invalid_token",
        "tells the client it may obtain a new access token and retry"
    )]
    #[case(
        401,
        "invalid_request",
        "tells the client the request itself is malformed"
    )]
    fn the_owed_status_says_what_it_tells_the_client(
        #[case] status: u16,
        #[case] code: &str,
        #[case] said: &str,
    ) {
        let v = judge(
            status,
            "www-authenticate",
            &format!("Bearer realm=\"r\", error=\"{code}\""),
            &[TOKEN],
            None,
        );
        let found = v
            .iter()
            .find(|v| v.violation == "bearer_error_status_conflicting")
            .expect("a status finding");
        assert!(found.message.contains(said), "{}", found.message);
    }

    /// § 3.1: no error information for a request that presented no token,
    /// by any of § 2's three methods.
    #[rstest]
    #[case(&[], None, true)]
    #[case(&[("authorization", "Basic dXNlcjpwYXNz")], None, true)]
    #[case(&[TOKEN], None, false)]
    #[case(&[("authorization", "bearer abc")], None, false)]
    #[case(&[("authorization", "DPoP abc")], None, false)]
    #[case(&[], Some("http://example.com/r?a=1&access_token=abc"), false)]
    #[case(&[], Some("http://example.com/r?my_access_token=abc"), true)]
    // What this reader cannot see is read as a token presented.
    #[case(&[("content-type", "application/x-www-form-urlencoded")], None, false)]
    #[case(&[("cookie", "session=abc")], None, false)]
    fn error_information_needs_a_token_to_be_about(
        #[case] request: &[(&str, &str)],
        #[case] uri: Option<&str>,
        #[case] unsolicited: bool,
    ) {
        let v = judge(
            401,
            "www-authenticate",
            "Bearer realm=\"r\", error=\"invalid_token\"",
            request,
            uri,
        );
        assert_eq!(
            ids(&v).contains(&"bearer_error_unsolicited"),
            unsolicited,
            "{request:?} {uri:?}: {v:?}"
        );
    }

    /// § 3: a 401 refusing a bearer token the request sent says why. A
    /// token under another scheme, a 403, and a challenge already carrying a
    /// code (however it is spelled) are not this.
    #[rstest]
    #[case(401, "Bearer realm=\"r\"", &[TOKEN], None, true)]
    #[case(401, "Bearer realm=\"r\"", &[], Some("http://example.com/r?access_token=abc"), true)]
    #[case(401, "Bearer realm=\"r\"", &[], None, false)]
    #[case(401, "Bearer realm=\"r\"", &[("authorization", "DPoP abc")], None, false)]
    #[case(401, "Bearer realm=\"r\"", &[("cookie", "token=abc")], None, false)]
    #[case(403, "Bearer realm=\"r\", scope=\"admin\"", &[TOKEN], None, false)]
    #[case(401, "Bearer realm=\"r\", error=\"invalid_token\"", &[TOKEN], None, false)]
    #[case(401, "Bearer realm=\"r\", error=\"unclosed", &[TOKEN], None, false)]
    // A bare scheme is the parameter entry's, and says the rest.
    #[case(401, "Bearer", &[TOKEN], None, false)]
    fn a_refused_token_is_told_why(
        #[case] status: u16,
        #[case] value: &str,
        #[case] request: &[(&str, &str)],
        #[case] uri: Option<&str>,
        #[case] missing: bool,
    ) {
        let v = judge(status, "www-authenticate", value, request, uri);
        assert_eq!(
            ids(&v).contains(&"bearer_error_missing"),
            missing,
            "{status} {value} {request:?}: {v:?}"
        );
    }

    /// The challenge is named as written: a response offering two realms is
    /// told which one refused the token.
    #[test]
    fn the_refusal_names_its_challenge() {
        let v = judge(
            401,
            "www-authenticate",
            "Bearer realm=\"one\", Bearer realm=\"two\", error=\"invalid_token\"",
            &[TOKEN],
            None,
        );
        let missing: Vec<_> = v
            .iter()
            .filter(|f| f.violation == "bearer_error_missing")
            .collect();
        assert_eq!(missing.len(), 1, "{v:?}");
        assert!(
            missing[0].message.contains("realm=\"one\""),
            "{}",
            missing[0].message
        );
    }

    /// A form-encoded body is announced by its `Content-Type` even on a line
    /// `to_str` refuses, and is read as a token possibly presented.
    #[test]
    fn a_form_body_announced_with_obs_text_is_still_a_form_body() {
        let v = judge(
            401,
            "www-authenticate",
            "Bearer realm=\"r\", error=\"invalid_token\"",
            &[(
                "content-type",
                "application/x-www-form-urlencoded; a=\u{a4}",
            )],
            None,
        );
        assert!(!ids(&v).contains(&"bearer_error_unsolicited"), "{v:?}");
    }

    /// `error_description` and `error_uri` are error information too, and the
    /// realm alone is the challenge the section asks for.
    #[rstest]
    #[case("Bearer realm=\"r\", error_description=\"Sign in first\"", true)]
    #[case("Bearer realm=\"r\", error_uri=\"https://e.example/e\"", true)]
    #[case("Bearer realm=\"r\", scope=\"read\"", false)]
    #[case("Bearer realm=\"r\"", false)]
    fn any_error_attribute_is_error_information(#[case] value: &str, #[case] unsolicited: bool) {
        let v = judge(401, "www-authenticate", value, &[], None);
        assert_eq!(
            ids(&v).contains(&"bearer_error_unsolicited"),
            unsolicited,
            "{value}: {v:?}"
        );
    }

    /// The challenge's shape is read toward a proxy too; the statuses and the
    /// error a resource server owes are not a proxy's.
    #[test]
    fn the_proxy_field_is_read_for_shape_only() {
        let v = judge(407, "proxy-authenticate", "Bearer", &[], None);
        assert_eq!(ids(&v), ["bearer_challenge_parameter_missing"], "{v:?}");
        assert!(v[0].message.contains("Proxy-Authenticate"));
        let v = judge(
            407,
            "proxy-authenticate",
            "Bearer realm=\"p\", error=\"invalid_token\"",
            &[],
            None,
        );
        assert!(v.is_empty(), "{v:?}");
    }
}
