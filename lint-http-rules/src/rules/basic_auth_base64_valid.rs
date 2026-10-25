// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::base64::{
    BASE64_CHARACTER_FORBIDDEN, BASE64_PAD_BITS_INVALID, BASE64_QUANTUM_MALFORMED, RFC_4648_3_3,
    RFC_4648_3_5, RFC_4648_4,
};
use crate::violations::basic_credentials::{
    basic_credentials_defect, BASIC_CREDENTIALS_CONTROL_CHARACTER_FORBIDDEN,
    BASIC_CREDENTIALS_SEPARATOR_MISSING, RFC_7617_2,
};
use crate::violations::credentials::CREDENTIALS_MISSING;
use crate::violations::credentials::RFC_9110_11_6_2;
use crate::violations::ViolationDef;

pub struct BasicAuthBase64Valid;

/// The defects this rule reports. Two are RFC 7617's own — the separator and
/// the control characters it forbids — and three are not this scheme's at all:
/// a value that does not decode is one of the encoding's three, which the
/// WebSocket handshake's key and the digest fields report under the same
/// names. Naming them after this scheme would give an operator one id per
/// field for one mistake. A `Basic` with
/// nothing after it is the framework's `credentials_missing`, which
/// `authorization_credentials_valid` reports, and not this rule's.
static DECLARED: &[&ViolationDef] = &[
    &BASIC_CREDENTIALS_SEPARATOR_MISSING,
    &BASIC_CREDENTIALS_CONTROL_CHARACTER_FORBIDDEN,
    &BASE64_CHARACTER_FORBIDDEN,
    &BASE64_QUANTUM_MALFORMED,
    &BASE64_PAD_BITS_INVALID,
    // Closure, not reach: a shared reader this rule calls can return the ids
    // below, and no value it reads arrives at them. Declared so an operator's
    // `[violations.<id>]` resolves against this rule rather than being dropped,
    // and so this list is not read as a claim about inputs. The narrowing:
    // CREDENTIALS_MISSING: BasicCredentialsDefect::Empty is returned only for a
    //   token68 that is empty once OWS is trimmed, and the rule continues on an
    //   empty tail before calling validate_basic_credentials -- a bare Basic is the
    //   framework rule's credentials_missing (RFC 9110 § 11.6.2), which this rule
    //   reported a second time.
    &CREDENTIALS_MISSING,
];

// Every reference this rule names lives on the subject it reports through and
// is imported back for `specifications()`, so a def's citation and the rule's
// documented reading are the same value rather than two copies of it.

impl RuleMeta for BasicAuthBase64Valid {
    fn id(&self) -> &'static str {
        "basic_auth_base64_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Validate that `Basic` credentials are syntactically valid Base64-encoded `user-id:password` octet sequences as defined by RFC 7617, in either field that carries them: RFC 7617 §2 prints `Proxy-Authorization: Basic ...` beside the `Authorization` spelling of the same value, so the two are one reading and the finding names which field it read. The rule ensures the credentials decode successfully, include the required `:` separator, and that neither the user-id nor the password contains control characters."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_7617_2,
            RFC_4648_4,
            RFC_4648_3_3,
            RFC_4648_3_5,
            RFC_9110_11_6_2,
        ]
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
                snippet: "GET /protected HTTP/1.1\nHost: example.com\nAuthorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "GET /protected HTTP/1.1\nHost: example.com\nAuthorization: Basic not-base64",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "GET /protected HTTP/1.1\nHost: example.com\nAuthorization: Basic YWJj",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the same credential in the field RFC 7617 §2 prints it in for a proxy)"),
                snippet: "GET /protected HTTP/1.1\nHost: example.com\nProxy-Authorization: Basic YWJj",
            },
        ]
    }
}

impl Rule for BasicAuthBase64Valid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            // Read as octets: the credential is Base64, whose alphabet is
            // where an octet outside visible US-ASCII belongs, and the reader
            // that refused the value outright reported it as the field's
            // encoding instead.
            // Both fields § 11 writes as `credentials`. RFC 7617 § 2 prints
            // `Proxy-Authorization: Basic dGVzdDoxMjPCow==` beside the
            // `Authorization` spelling of the same credential, so the
            // user-id-and-password reading below is the scheme's in either
            // field and the value is built the same way for both.
            for (shown, s) in crate::helpers::auth::credentials_field_lines(&tx.request.headers) {
                let s = s.as_str();
                // Scheme names match case-insensitively.
                // cite(RFC 9110 § 11.1): "It uses a case-insensitive token to identify the authentication scheme"
                let (scheme, tail) = crate::helpers::auth::split_scheme_and_tail(s);
                if scheme.eq_ignore_ascii_case("Basic") {
                    let creds = tail.unwrap_or("");
                    // **A bare `Basic` is the field's finding, and the
                    // framework rule reports it.** `credentials_missing` is
                    // § 11.6.2's -- the value "consists of credentials" -- and
                    // `authorization_credentials_valid` says it of every
                    // scheme; this said it again under the same id, so one
                    // missing credential was two findings.
                    if creds.is_empty() {
                        continue;
                    }
                    // The rule's own claim: the credential the client sends encodes a
                    // user-id and password. How that value is built and checked — the
                    // Base64 alphabet, the ":" separator, control characters — is owned
                    // by validate_basic_credentials (RFC 7617 §2 / RFC 4648).
                    // cite(RFC 7617 § 2): "The value is computed based on user-id and password as defined below."
                    if let Err(defect) = crate::helpers::auth::validate_basic_credentials(creds) {
                        return Some(ctx.report_with(
                            basic_credentials_defect(&defect),
                            format!(
                                "Invalid Basic credentials in {shown}: {} (RFC 7617)",
                                defect.message()
                            ),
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
static REGISTRATION: &dyn crate::rules::Rule = &BasicAuthBase64Valid;

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use hyper::header::HeaderValue;
    use rstest::rstest;

    /// Three names where the rule had one, and one of them is not this
    /// scheme's: a value that does not decode is the encoding's. The control
    /// octet defaults a level above the rest — RFC 7617 forbids it in either
    /// half in so many words. A `Basic` with nothing after it is the
    /// framework's `credentials_missing`, and this rule draws nothing on it.
    #[rstest]
    #[case(
        "Basic not-base64",
        "base64_character_forbidden",
        crate::lint::Severity::Error
    )]
    #[case(
        "Basic dXNlcjpwYXNzMQ",
        "base64_quantum_malformed",
        crate::lint::Severity::Error
    )]
    #[case(
        "Basic dXNlcjpwYXNzMR==",
        "base64_pad_bits_invalid",
        crate::lint::Severity::Error
    )]
    #[case(
        "Basic YWJj",
        "basic_credentials_separator_missing",
        crate::lint::Severity::Warn
    )]
    #[case(
        "Basic YQE6Yg==",
        "basic_credentials_control_character_forbidden",
        crate::lint::Severity::Error
    )]
    fn each_finding_names_the_defect_and_carries_its_severity(
        #[case] header: &str,
        #[case] violation: &str,
        #[case] severity: crate::lint::Severity,
    ) -> anyhow::Result<()> {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request
            .headers
            .append("authorization", HeaderValue::from_str(header)?);
        let v = crate::test_helpers::run_rule(
            &BasicAuthBase64Valid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["basic_auth_base64_valid"]),
        )
        .unwrap_or_else(|| panic!("expected a finding for {header:?}"));
        assert_eq!(v.violation, violation, "{}", v.message);
        assert_eq!(v.severity, severity, "{}", v.message);
        Ok(())
    }

    /// **Both fields RFC 7617 §2 prints the credential in, and each finding
    /// names the one it read.**
    ///
    /// `Proxy-Authorization: Basic YWJj` drew nothing, where the identical
    /// value in `Authorization` is a finding — §2 writes both spellings of the
    /// same credential one example apart. The message is asserted because it
    /// used to name `Authorization` in the arm below it, so a second reader
    /// through it would have named the wrong field on a true finding.
    #[rstest]
    #[case("authorization", "Authorization")]
    #[case("proxy-authorization", "Proxy-Authorization")]
    fn the_credential_is_read_in_both_fields_that_carry_it(#[case] key: &str, #[case] shown: &str) {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(key, "Basic YWJj")]);
        let v = crate::test_helpers::run_rule(
            &BasicAuthBase64Valid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["basic_auth_base64_valid"]),
        )
        .unwrap_or_else(|| panic!("nothing reported for {key}"));
        assert_eq!(v.violation, "basic_credentials_separator_missing");
        assert!(
            v.message.contains(shown),
            "a finding about {key} says {:?}, which does not name the field it read",
            v.message
        );
    }

    #[rstest]
    #[case(Some("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="), false)]
    #[case(Some("Basic not-base64"), true)]
    #[case(Some("Basic YWJj"), true)] // 'abc' -> missing colon
    #[case(Some("Bearer abc"), false)]
    #[case(None, false)]
    fn check_basic_cases(
        #[case] header: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = BasicAuthBase64Valid;
        let mut tx = crate::test_helpers::make_test_transaction();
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
            assert!(v.is_some(), "expected violation for header '{:?}'", header);
        } else {
            assert!(
                v.is_none(),
                "unexpected violation for header '{:?}': {:?}",
                header,
                v
            );
        }
        Ok(())
    }

    #[test]
    fn basic_with_ctl_in_password_reports_violation() {
        let creds = b"user:\x01pass";
        let enc = base64::engine::general_purpose::STANDARD.encode(creds);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers.append(
            "authorization",
            HeaderValue::from_str(&format!("Basic {}", enc)).unwrap(),
        );
        let rule = BasicAuthBase64Valid;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("control"));
    }

    #[test]
    fn multiple_auth_headers_one_invalid_is_violation() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers.append(
            "authorization",
            HeaderValue::from_static("Bearer goodtoken"),
        );
        tx.request.headers.append(
            "authorization",
            HeaderValue::from_static("Basic not-base64"),
        );
        let rule = BasicAuthBase64Valid;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
    }

    /// An octet outside visible US-ASCII is an octet the Base64 alphabet does
    /// not hold, which is what the credential is measured against — not a
    /// verdict about the field's encoding, which is what the reader this
    /// replaces reported.
    #[test]
    fn an_obs_text_octet_is_outside_the_base64_alphabet() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers.append(
            "authorization",
            HeaderValue::from_bytes(b"Basic \xff").unwrap(),
        );
        let rule = BasicAuthBase64Valid;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(v.violation, "base64_character_forbidden");
        assert!(v.message.contains("0xFF"), "{}", v.message);
    }

    #[test]
    fn basic_lowercase_scheme_is_accepted() {
        // scheme is case-insensitive
        let creds = b"Aladdin:open sesame";
        let enc = base64::engine::general_purpose::STANDARD.encode(creds);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers.append(
            "authorization",
            HeaderValue::from_str(&format!("basic {}", enc)).unwrap(),
        );
        let rule = BasicAuthBase64Valid;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn basic_empty_password_allowed() {
        // 'user:' should be allowed (empty password)
        let creds = b"user:";
        let enc = base64::engine::general_purpose::STANDARD.encode(creds);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers.append(
            "authorization",
            HeaderValue::from_str(&format!("Basic {}", enc)).unwrap(),
        );
        let rule = BasicAuthBase64Valid;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "basic_auth_base64_valid");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// A bare `Basic` is the field's `credentials_missing`, which
    /// `authorization_credentials_valid` reports for every scheme; this rule
    /// reported it a second time under the same id.
    #[test]
    fn a_bare_scheme_is_the_frameworks_finding() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("authorization", "Basic")]);
        assert!(crate::test_helpers::run_rule(
            &BasicAuthBase64Valid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["basic_auth_base64_valid"]),
        )
        .is_none());
    }
}
