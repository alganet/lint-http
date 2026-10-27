// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::content_security_policy_valid::{nonces, POLICY_FIELDS};
use crate::rules::{Rule, RuleMeta};
use crate::violations::content_security_policy::{
    CONTENT_SECURITY_POLICY_NONCE_DUPLICATED, CONTENT_SECURITY_POLICY_NONCE_LENGTH_INVALID,
    CSP3_7_1,
};
use crate::violations::ViolationDef;

/// Two entries, one per sentence § 7.1 addresses to the server delivering a
/// nonce: a new value each time, and one long enough not to be predicted.
static DECLARED: &[&ViolationDef] = &[
    &CONTENT_SECURITY_POLICY_NONCE_DUPLICATED,
    &CONTENT_SECURITY_POLICY_NONCE_LENGTH_INVALID,
];

/// Fewer `base64-value` characters than this hold fewer than 128 bits: each
/// is one of 64, so it carries six bits at most, and 21 of them carry 126.
const MIN_NONCE_CHARACTERS: usize = 22;

/// The CSP nonces a response delivers, read for what § 7.1 asks of them.
pub struct ContentSecurityPolicyNonceValid;

impl RuleMeta for ContentSecurityPolicyNonceValid {
    fn id(&self) -> &'static str {
        "content_security_policy_nonce_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("CSP Nonces Are Unique and Unpredictable")
    }

    fn description(&self) -> &'static str {
        "Reads every `'nonce-…'` source in a directive that takes a source list, in both fields a policy is delivered in, for the two things CSP3 §7.1 asks of the server. A nonce overrides the other restrictions of its directive, so a script carrying it runs whatever else the policy forbids, and the value is only a protection while nobody but the page knows it.\n\n**A new value each time a policy is transmitted.** A nonce an earlier response from the same origin already carried, in either field, is reported at `error`, from the MUST. The deployed shape is a shared cache: a `public` page holding a nonce is stored once and handed to everyone who asks, so the value is no secret from any of them. A `304`, a `206` and an answer to `HEAD` are not compared, on either side: each speaks for a response already stored (RFC 9111 has a cache update a stored response with a `304`'s or a `HEAD` response's header fields), whose markup carries the nonce it was first sent with.\n\n**At least 128 bits.** A value of fewer than 22 characters, not counting `=` padding, is reported at `warn`, from the SHOULD: a `base64-value` character is one of 64, so it holds six bits at most whatever encoding wrote it. A longer value is not judged, since 32 hex digits are 128 bits and nothing on the wire says how a value was made.\n\nA nonce whose value does not derive from `base64-value` is `content_security_policy_valid`'s finding and is not read here."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[CSP3_7_1]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The server**: the origin generates the value, and a cache repeating
    /// it repeats what the origin let it store.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("(16 random bytes, base64-encoded)"),
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy: script-src 'nonce-fyv1vOvJPvsY5H+KrabfOg=='",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(8 characters hold 48 bits at most)"),
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy: script-src 'nonce-v5I1YZKO'",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a shared cache hands the nonce it stored to the next client)"),
                snippet: "GET / HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nCache-Control: public, max-age=300\nContent-Security-Policy: script-src 'nonce-fyv1vOvJPvsY5H+KrabfOg=='\n\nGET / HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nAge: 8\nCache-Control: public, max-age=300\nContent-Security-Policy: script-src 'nonce-fyv1vOvJPvsY5H+KrabfOg=='",
            },
        ]
    }
}

/// The nonces `resp` delivers, each once, beside the name of the field it was
/// first read in.
fn delivered(resp: &crate::http_transaction::ResponseInfo) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for (shown, key) in POLICY_FIELDS {
        for line in crate::helpers::headers::field_lines_as_written(&resp.headers, key) {
            for nonce in nonces(&line) {
                if !out.iter().any(|(_, seen)| seen == nonce) {
                    out.push((shown, nonce.to_string()));
                }
            }
        }
    }
    out
}

/// Whether the policy `tx`'s response carries is its own, rather than the
/// one a stored response was sent with: a `304` updates a stored response's
/// header fields, a `206` is part of one, and a cache updates a stored `GET`
/// response with the header fields of a `HEAD` response for the same target.
/// The markup inside the stored response carries the nonce it was first sent
/// with, so a fresh value in any of these would break the page.
// cite(RFC 9111 § 4.3.5): "If a cache updates a stored response with the metadata provided in a HEAD response, the cache MUST use the header fields provided in the HEAD response to update the stored response (see Section 3.2)."
// cite(RFC 9111 § 4.3.4): "For each stored response identified, the cache MUST update its header fields with the header fields provided in the 304 (Not Modified) response, as per Section 3.2."
fn transmits_its_own(tx: &crate::http_transaction::HttpTransaction) -> bool {
    tx.request.method != "HEAD"
        && tx
            .response
            .as_ref()
            .is_some_and(|r| !matches!(r.status, 304 | 206))
}

impl Rule for ContentSecurityPolicyNonceValid {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let Some(resp) = tx.response.as_ref() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (shown, nonce) in delivered(resp) {
            let value = crate::helpers::shown::shown_in_finding(&nonce);

            // cite(CSP3 § 7.1): "If a server delivers a nonce-source expression as part of a policy, the server MUST generate a unique value each time it transmits a policy."
            let earlier: Vec<&crate::http_transaction::HttpTransaction> = if transmits_its_own(tx) {
                history
                    .responses()
                    .filter(|(past_tx, past)| {
                        transmits_its_own(past_tx)
                            && delivered(past).iter().any(|(_, n)| *n == nonce)
                    })
                    .map(|(past_tx, _)| past_tx)
                    .collect()
            } else {
                Vec::new()
            };
            if let Some(latest) = earlier.first() {
                let more = match earlier.len() - 1 {
                    0 => String::new(),
                    1 => " and in 1 response before it".to_string(),
                    n => format!(" and in {n} responses before it"),
                };
                out.push(ctx.report_with(
                    &CONTENT_SECURITY_POLICY_NONCE_DUPLICATED,
                    format!(
                        "{shown} nonce '{value}' was already sent by this origin, in the \
                         response to {} {}{more}: CSP3 \u{a7}7.1 has the server generate a new \
                         nonce each time it transmits a policy, since a nonce lifts the other \
                         restrictions of its directive, and one sent before is no secret from \
                         whoever received it; generate one per response, and keep a response \
                         carrying one out of shared caches, which hand the stored value to \
                         every client",
                        latest.request.method,
                        crate::helpers::shown::shown_in_finding(&latest.request.uri),
                    ),
                ));
            }

            // cite(CSP3 § 7.1): "The generated value SHOULD be at least 128 bits long (before encoding), and SHOULD be generated via a cryptographically secure random number generator in order to ensure that the value is difficult for an attacker to predict."
            let characters = nonce.trim_end_matches('=').len();
            if characters < MIN_NONCE_CHARACTERS {
                out.push(ctx.report_with(
                    &CONTENT_SECURITY_POLICY_NONCE_LENGTH_INVALID,
                    format!(
                        "{shown} nonce '{value}' is {characters} characters, which hold at most \
                         {} bits however they were encoded, since a base64-value character is \
                         one of 64: CSP3 \u{a7}7.1 asks for at least 128 bits before encoding, so \
                         that the value is difficult for an attacker to predict; generate 16 \
                         random bytes or more and base64-encode them",
                        characters * 6
                    ),
                ));
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ContentSecurityPolicyNonceValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn response(status: u16, headers: &[(&str, &str)]) -> crate::http_transaction::HttpTransaction {
        crate::test_helpers::make_test_transaction_with_response(status, headers)
    }

    fn found(
        tx: &crate::http_transaction::HttpTransaction,
        earlier: Vec<crate::http_transaction::HttpTransaction>,
    ) -> Vec<Violation> {
        crate::test_helpers::run_rule_all(
            &ContentSecurityPolicyNonceValid,
            tx,
            &crate::transaction_history::TransactionHistory::from_transactions(earlier),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_security_policy_nonce_valid",
            ]),
        )
    }

    fn ids(found: &[Violation]) -> Vec<&str> {
        found.iter().map(|v| v.violation.as_str()).collect()
    }

    const LONG: &str = "fyv1vOvJPvsY5H+KrabfOg==";

    /// The length is the alphabet's bound: 21 characters hold 126 bits and
    /// 22 hold 132; padding holds none; a source list's nonce is read in
    /// either field, in any case, and nowhere a source list is not.
    #[rstest]
    #[case::eight("content-security-policy", "script-src 'nonce-v5I1YZKO'", true)]
    #[case::twenty_one(
        "content-security-policy",
        "script-src 'nonce-abcdefghijklmnopqrstu'",
        true
    )]
    #[case::twenty_two(
        "content-security-policy",
        "script-src 'nonce-abcdefghijklmnopqrstuv'",
        false
    )]
    #[case::padding_is_not_counted(
        "content-security-policy",
        "script-src 'nonce-abcdefghijklmnopqrst=='",
        true
    )]
    #[case::sixteen_bytes(
        "content-security-policy",
        "script-src 'nonce-fyv1vOvJPvsY5H+KrabfOg=='",
        false
    )]
    #[case::report_only(
        "content-security-policy-report-only",
        "style-src 'nonce-abc123'",
        true
    )]
    #[case::any_case("content-security-policy", "default-src 'NONCE-abc123'", true)]
    #[case::second_policy(
        "content-security-policy",
        "default-src 'self', script-src 'nonce-abc123'",
        true
    )]
    #[case::not_a_source_list("content-security-policy", "sandbox 'nonce-abc123'", false)]
    #[case::unquoted("content-security-policy", "script-src nonce-abc123", false)]
    #[case::malformed_is_the_syntax_rules(
        "content-security-policy",
        "script-src 'nonce-ab!c'",
        false
    )]
    fn a_nonce_under_22_characters_is_short(
        #[case] field: &str,
        #[case] policy: &str,
        #[case] reported: bool,
    ) {
        let got = found(&response(200, &[(field, policy)]), vec![]);
        let expected: &[&str] = if reported {
            &["content_security_policy_nonce_length_invalid"]
        } else {
            &[]
        };
        assert_eq!(ids(&got), expected);
    }

    /// The finding says how many bits the value can hold at most.
    #[test]
    fn the_short_finding_names_the_bits() {
        let got = found(
            &response(
                200,
                &[("content-security-policy", "script-src 'nonce-v5I1YZKO'")],
            ),
            vec![],
        );
        assert!(
            got[0]
                .message
                .contains("is 8 characters, which hold at most 48 bits"),
            "{}",
            got[0].message
        );
    }

    /// A nonce one earlier response carried is reported on the later one; a
    /// `304`, a `206` or an answer to `HEAD` on either side speaks for a
    /// stored response and is not compared, and one response naming the
    /// value twice, or in both fields, transmits it once.
    #[rstest]
    #[case::repeated("GET", 200, "GET", 200, true)]
    #[case::head_repeats_get("GET", 200, "HEAD", 200, false)]
    #[case::get_repeats_head("HEAD", 200, "GET", 200, false)]
    #[case::earlier_not_modified("GET", 304, "GET", 200, false)]
    #[case::later_not_modified("GET", 200, "GET", 304, false)]
    #[case::later_partial("GET", 200, "GET", 206, false)]
    #[case::earlier_partial("GET", 206, "GET", 200, false)]
    fn a_nonce_an_earlier_response_carried_is_duplicated(
        #[case] earlier_method: &str,
        #[case] earlier: u16,
        #[case] method: &str,
        #[case] later: u16,
        #[case] reported: bool,
    ) {
        let policy = format!("script-src 'nonce-{LONG}'");
        let mut past = response(earlier, &[("content-security-policy", &policy)]);
        past.request.method = earlier_method.to_string();
        let mut now = response(later, &[("content-security-policy", &policy)]);
        now.request.method = method.to_string();
        let expected: &[&str] = if reported {
            &["content_security_policy_nonce_duplicated"]
        } else {
            &[]
        };
        assert_eq!(ids(&found(&now, vec![past])), expected);
    }

    #[test]
    fn one_response_naming_a_nonce_twice_transmits_it_once() {
        let policy = format!("script-src 'nonce-{LONG}'; style-src 'nonce-{LONG}'");
        let now = response(
            200,
            &[
                ("content-security-policy", &policy),
                ("content-security-policy-report-only", &policy),
            ],
        );
        assert_eq!(ids(&found(&now, vec![])), Vec::<&str>::new());
    }

    /// A different value earlier is a new nonce, as § 7.1 asks.
    #[test]
    fn a_new_value_each_time_is_not_reported() {
        let past = response(
            200,
            &[(
                "content-security-policy",
                "script-src 'nonce-4ZpnaHIMOtxbCIAeAIDXPg=='",
            )],
        );
        let now = response(
            200,
            &[(
                "content-security-policy",
                &format!("script-src 'nonce-{LONG}'"),
            )],
        );
        assert_eq!(ids(&found(&now, vec![past])), Vec::<&str>::new());
    }

    /// The finding names the latest earlier response and counts the rest.
    #[test]
    fn the_duplicated_finding_names_the_earlier_response() {
        let policy = format!("script-src 'nonce-{LONG}'");
        let mut a = response(200, &[("content-security-policy", &policy)]);
        a.request.uri = "/a".to_string();
        let mut b = response(200, &[("content-security-policy", &policy)]);
        b.request.uri = "/b".to_string();
        let now = response(200, &[("content-security-policy-report-only", &policy)]);
        let got = found(&now, vec![b, a]);
        assert!(
            got[0].message.starts_with(&format!(
                "Content-Security-Policy-Report-Only nonce '{LONG}' was already sent by this \
                 origin, in the response to GET /b and in 1 response before it:"
            )),
            "{}",
            got[0].message
        );
    }
}
