// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::auth_scheme::RFC_9110_11_2;
use crate::violations::credentials::CREDENTIALS_MISSING;
use crate::violations::credentials::RFC_9110_11_6_2;
use crate::violations::token68::{
    bearer_token_defect, TOKEN68_BODY_EMPTY, TOKEN68_CHARACTER_FORBIDDEN,
    TOKEN68_PADDING_MALFORMED, TOKEN68_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::ViolationDef;

pub struct BearerTokenSyntax;

/// The defects this rule reports, and not one of them is `Bearer`'s. RFC 6750
/// § 2.1 gives the scheme `b64token`, which is § 11.2's `token68` spelled
/// again with the same alphabet — so the four grammar defects are the
/// production's, and a `WWW-Authenticate` challenge carrying a bare word
/// reports the first of them under the same id. A `Bearer` with nothing after
/// it is the framework's `credentials_missing`, which
/// `authorization_credentials_valid` reports, and not this rule's.
static DECLARED: &[&ViolationDef] = &[
    &TOKEN68_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &TOKEN68_CHARACTER_FORBIDDEN,
    &TOKEN68_BODY_EMPTY,
    &TOKEN68_PADDING_MALFORMED,
    // Closure, not reach: a shared reader this rule calls can return the ids
    // below, and no value it reads arrives at them. Declared so an operator's
    // `[violations.<id>]` resolves against this rule rather than being dropped,
    // and so this list is not read as a claim about inputs. The narrowing:
    // CREDENTIALS_MISSING: BearerTokenDefect::Empty is returned only for a token
    //   that is empty once OWS is trimmed, and the rule continues on an empty tail
    //   before calling validate_bearer_token -- a bare Bearer is the framework
    //   rule's credentials_missing (RFC 9110 § 11.6.2), which this rule reported a
    //   second time.
    &CREDENTIALS_MISSING,
];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_6750_2_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6750",
    section: Some("2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6750.html#section-2.1",
    note: "Bearer credentials — `credentials = \"Bearer\" 1*SP b64token`; the Authorization header form and grammar for the Bearer scheme",
};

impl RuleMeta for BearerTokenSyntax {
    fn id(&self) -> &'static str {
        "bearer_token_syntax"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Validate `Bearer <token>` credentials, in either field that carries them — RFC 6750 §1 says the scheme is intended primarily for `WWW-Authenticate` and `Authorization` and in the same sentence declines to preclude its use for proxy authentication, so a `Proxy-Authorization` naming `Bearer` is read too and the finding names the field. The Bearer token MUST be present, MUST NOT contain whitespace, and MUST conform to the `token68`-like form used for credential tokens (characters from the set ALPHA / DIGIT / \"-\" / \".\" / \"_\" / \"~\" / \"+\" / \"/\" followed by optional trailing `=` padding). Malformed Bearer tokens can lead to authentication failures or token parsing issues."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_6750_2_1, RFC_9110_11_2, RFC_9110_11_6_2]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "GET / HTTP/1.1\nAuthorization: Bearer abc123",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(whitespace in token)"),
                snippet: "GET / HTTP/1.1\nAuthorization: Bearer a b",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(invalid character `@`)"),
                snippet: "GET / HTTP/1.1\nAuthorization: Bearer a@b",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the field RFC 6750 §1 declines to preclude the scheme from)"),
                snippet: "GET / HTTP/1.1\nProxy-Authorization: Bearer a@b",
            },
        ]
    }
}

impl Rule for BearerTokenSyntax {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            // Read as octets: `b64token`'s alphabet is where an octet outside
            // visible US-ASCII belongs, and the reader that refused the value
            // outright reported it as the field's encoding instead.
            // Both fields § 11 writes as `credentials`. RFC 6750 § 1 says the
            // scheme is *intended primarily* for `WWW-Authenticate` and
            // `Authorization` and in the same sentence declines to preclude its
            // use for proxy authentication, so a `Proxy-Authorization` naming
            // `Bearer` is a value this grammar describes and the recipient it
            // addresses has to read it.
            for (shown, s) in crate::helpers::auth::credentials_field_lines(&tx.request.headers) {
                let s = s.as_str();

                // Split scheme and credentials. Auth-scheme names match case-insensitively.
                // cite(RFC 9110 § 11.1): "It uses a case-insensitive token to identify the authentication scheme"
                let (scheme, tail) = crate::helpers::auth::split_scheme_and_tail(s);
                if scheme.eq_ignore_ascii_case("bearer") {
                    // `credentials = "Bearer" 1*SP b64token` requires a non-empty b64token
                    // after the scheme, which is what the empty check and the helper call
                    // enforce; the b64token grammar itself is owned by helpers::auth (§2.1).
                    // cite(RFC 6750 § 2.1): "credentials = "Bearer" 1*SP b64token"
                    let creds = tail.unwrap_or("");
                    // **A bare `Bearer` is the field's finding, and the
                    // framework rule reports it.** `credentials_missing` is
                    // § 11.6.2's -- the value "consists of credentials" -- and
                    // `authorization_credentials_valid` says it of every
                    // scheme; this said it again under the same id, so one
                    // missing token was two findings.
                    if creds.is_empty() {
                        continue;
                    }

                    if let Err(defect) = crate::helpers::auth::validate_bearer_token(creds) {
                        return Some(ctx.report_with(
                            bearer_token_defect(defect),
                            format!("Invalid Bearer token in {shown}: {}", defect.message()),
                        ));
                    }
                }
            }
            None
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &BearerTokenSyntax;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// Four names where the rule had one, and none of them is `Bearer`'s: the
    /// token is `token68` under another spelling. The whitespace row defaults
    /// a level above the rest — a space inside credentials is the value having
    /// been split or joined by something on the way, not a sender's choice.
    #[rstest]
    #[case(
        "Bearer a b",
        "token68_whitespace_or_control_forbidden",
        crate::lint::Severity::Error
    )]
    #[case(
        "Bearer a@b",
        "token68_character_forbidden",
        crate::lint::Severity::Error
    )]
    #[case("Bearer ==", "token68_body_empty", crate::lint::Severity::Error)]
    #[case(
        "Bearer ab=c",
        "token68_padding_malformed",
        crate::lint::Severity::Error
    )]
    fn each_finding_names_the_defect_and_carries_its_severity(
        #[case] header: &str,
        #[case] violation: &str,
        #[case] severity: crate::lint::Severity,
    ) -> anyhow::Result<()> {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers.append(
            "authorization",
            hyper::header::HeaderValue::from_str(header)?,
        );
        let v = crate::test_helpers::run_rule(
            &BearerTokenSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["bearer_token_syntax"]),
        )
        .unwrap_or_else(|| panic!("expected a finding for {header:?}"));
        assert_eq!(v.violation, violation, "{}", v.message);
        assert_eq!(v.severity, severity, "{}", v.message);
        Ok(())
    }

    /// **Both fields § 11 writes as `credentials`, and each finding names the
    /// one it read.**
    ///
    /// `Proxy-Authorization: Bearer a@b` drew nothing, where the identical
    /// value in `Authorization` is a finding. RFC 6750 §1 puts the scheme in
    /// the origin's two fields *primarily* and declines, in the same sentence,
    /// to preclude it from proxy authentication, so the token's grammar is the
    /// same one either recipient has to read. The message is asserted because
    /// it named `Authorization` outright before there was a second field to
    /// name.
    #[rstest]
    #[case("authorization", "Authorization")]
    #[case("proxy-authorization", "Proxy-Authorization")]
    fn the_token_is_read_in_both_fields_that_carry_it(#[case] key: &str, #[case] shown: &str) {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(key, "Bearer a@b")]);
        let v = crate::test_helpers::run_rule(
            &BearerTokenSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["bearer_token_syntax"]),
        )
        .unwrap_or_else(|| panic!("nothing reported for {key}"));
        assert_eq!(v.violation, "token68_character_forbidden");
        assert!(
            v.message.contains(shown),
            "a finding about {key} says {:?}, which does not name the field it read",
            v.message
        );
    }

    #[rstest]
    #[case(Some("Bearer abc123"), false)]
    #[case(Some("Bearer abc.def~+/_"), false)]
    #[case(Some("Bearer abc=="), false)]
    #[case(Some("Bearer a b"), true)]
    #[case(Some("Bearer"), false)]
    #[case(Some("Bearer \"quoted\""), true)]
    #[case(Some("Bearer a@b"), true)]
    #[case(None, false)]
    fn check_bearer_cases(
        #[case] header: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = BearerTokenSyntax;
        use crate::test_helpers::make_test_transaction;
        use hyper::header::HeaderValue;

        let mut tx = make_test_transaction();
        if let Some(h) = header {
            tx.request
                .headers
                .append("authorization", HeaderValue::from_str(h)?);
        }

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        if expect_violation {
            assert!(v.is_some(), "expected violation for header={:?}", header);
        } else {
            assert!(
                v.is_none(),
                "unexpected violation for header={:?}: {:?}",
                header,
                v
            );
        }
        Ok(())
    }

    #[test]
    /// An octet outside visible US-ASCII is outside `b64token`'s alphabet,
    /// which is the production this rule reads — not a verdict about the
    /// field's encoding, which is what the reader this replaces reported.
    fn an_obs_text_octet_is_outside_the_b64token_alphabet() -> anyhow::Result<()> {
        let rule = BearerTokenSyntax;
        use crate::test_helpers::make_test_transaction;
        use hyper::header::HeaderValue;

        let mut tx = make_test_transaction();
        tx.request.headers.append(
            "authorization",
            HeaderValue::from_bytes(b"Bearer \xff").unwrap(),
        );

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let v = v.expect("a finding");
        assert_eq!(v.violation, "token68_character_forbidden");
        Ok(())
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "bearer_token_syntax");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    #[test]
    fn scheme_case_insensitive_ok() {
        let rule = BearerTokenSyntax;
        use crate::test_helpers::make_test_transaction;
        use hyper::header::HeaderValue;

        let mut tx = make_test_transaction();
        tx.request
            .headers
            .append("authorization", HeaderValue::from_static("bearer abc123"));

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn multiple_authorization_headers_one_invalid_is_violation() {
        let rule = BearerTokenSyntax;
        use crate::test_helpers::make_test_transaction;
        use hyper::header::HeaderValue;

        let mut tx = make_test_transaction();
        tx.request.headers.append(
            "authorization",
            HeaderValue::from_static("Bearer goodtoken"),
        );
        tx.request
            .headers
            .append("authorization", HeaderValue::from_static("Bearer a b"));

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
    }

    #[test]
    fn token_with_eq_in_middle_is_violation() {
        let rule = BearerTokenSyntax;
        use crate::test_helpers::make_test_transaction;
        use hyper::header::HeaderValue;

        let mut tx = make_test_transaction();
        tx.request
            .headers
            .append("authorization", HeaderValue::from_static("Bearer ab=c"));

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        let msg = v.unwrap().message;
        assert!(msg.contains("Invalid Bearer token") || msg.contains("padding"));
    }

    #[test]
    fn token_starting_with_eq_is_violation() {
        let rule = BearerTokenSyntax;
        use crate::test_helpers::make_test_transaction;
        use hyper::header::HeaderValue;

        let mut tx = make_test_transaction();
        tx.request
            .headers
            .append("authorization", HeaderValue::from_static("Bearer =abc"));

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
    }

    #[test]
    fn needs_no_response() {
        let rule = BearerTokenSyntax;
        assert!(!rule.needs_response());
    }

    /// A bare `Bearer` is the field's `credentials_missing`, which
    /// `authorization_credentials_valid` reports for every scheme; this rule
    /// reported it a second time under the same id. The next field line is
    /// still read.
    #[test]
    fn a_bare_scheme_is_the_frameworks_finding() {
        let judge = |pairs: &[(&str, &str)]| {
            let mut tx = crate::test_helpers::make_test_transaction();
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(pairs);
            crate::test_helpers::run_rule(
                &BearerTokenSyntax,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&["bearer_token_syntax"]),
            )
        };
        assert!(judge(&[("authorization", "Bearer")]).is_none());
        assert_eq!(
            judge(&[
                ("authorization", "Bearer"),
                ("proxy-authorization", "Bearer a@b")
            ])
            .map(|v| v.violation),
            Some("token68_character_forbidden".into())
        );
    }
}
