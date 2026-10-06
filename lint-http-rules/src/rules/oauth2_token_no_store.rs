// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::oauth2::{OAUTH2_TOKEN_NO_STORE_MISSING, RFC_6749_5_1};
use crate::violations::ViolationDef;

/// One entry, and it is half of one sentence: the `Cache-Control` the
/// authorization server must write beside a token. The sentence's `Pragma`
/// half is not reported; the entry says why.
static DECLARED: &[&ViolationDef] = &[&OAUTH2_TOKEN_NO_STORE_MISSING];

pub struct Oauth2TokenNoStore;

/// The directive the sentence names, and what it asks of a cache.
const RFC_9111_5_2_2_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("5.2.2.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2.5",
    note: "no-store: a cache MUST NOT store any part of the response, which is what keeps a token out of it",
};

impl RuleMeta for Oauth2TokenNoStore {
    fn id(&self) -> &'static str {
        "oauth2_token_no_store"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("OAuth 2.0 Token Response Not Stored")
    }

    // cite(RFC 9111 § 5.2.2.3): "When a cache that implements the must-understand directive receives a response that includes it, the cache SHOULD ignore the no-store directive if it understands and implements the status code's caching requirements."
    fn description(&self) -> &'static str {
        "Reports an OAuth 2.0 token response whose `Cache-Control` does not carry `no-store`. RFC 6749 §5.1 binds the authorization server: it \"MUST include the HTTP \\\"Cache-Control\\\" response header field with a value of \\\"no-store\\\" in any response containing tokens\". An access token is a bearer credential, and `no-store` is the directive that forbids every cache to keep any part of the response, so a token response without it can leave the token with a cache that hands it to whoever asks next.\n\n**What a token response is, is read from the content**, because the sentence is about the content: a JSON object carrying `access_token` and `token_type` at its top level, the two members §5.1 makes REQUIRED, each a non-empty string as §5.1's values are. A §5.2 error a serializer wrote with `\"access_token\": null` holds no token. The status and the `Content-Type` do not decide it, and neither does the request that asked for it. A body the capture cannot read as that object — none for the exchange, octets under a coding the capture did not undo, a body cut short, a body that is not an object — is not reported.\n\n**Any `Cache-Control` carrying `no-store` answers the sentence**, whatever else it carries: `no-cache, no-store, max-age=0, must-revalidate` is a common spelling and says the same thing to a cache. That includes `must-understand, no-store`, which is the value the sentence names and is not reported, though it does not say the same thing to every cache: RFC 9111 §5.2.2.3 has a cache that implements `must-understand` ignore the `no-store` when it understands the status code, so such a cache may keep the token. A response that is not storable for other reasons is still reported, because the MUST is about what the server writes.\n\n**The sentence's other half is not reported.** It also asks for `Pragma: no-cache`, a field RFC 9111 §5.4 deprecates and never defined for a response; `cache_control_and_pragma_consistent` declines its `pragma_obsolete` finding on a token response carrying that field, and no entry reports its absence."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_6749_5_1, RFC_9111_5_2_2_5]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The authorization server writes the response, and the token beside it.
    // cite(RFC 6749 § 5.1): "The authorization server issues an access token and optional refresh token, and constructs the response by adding the following parameters to the entity-body of the HTTP response with a 200 (OK) status code:"
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("RFC 6749 §5.1's own example"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: application/json;charset=UTF-8\nCache-Control: no-store\nPragma: no-cache\n\n{\"access_token\":\"2YotnFZFEjr1zCsicMWpAA\",\"token_type\":\"example\",\"expires_in\":3600}",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(other directives beside `no-store` say the same thing to a cache)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: application/json\nCache-Control: no-cache, no-store, max-age=0, must-revalidate\n\n{\"access_token\":\"2YotnFZFEjr1zCsicMWpAA\",\"token_type\":\"Bearer\"}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— no Cache-Control at all"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"access_token\":\"2YotnFZFEjr1zCsicMWpAA\",\"token_type\":\"Bearer\"}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a lifetime a cache may store the token for"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: application/json\nCache-Control: private, max-age=3600\n\n{\"access_token\":\"2YotnFZFEjr1zCsicMWpAA\",\"token_type\":\"Bearer\"}",
            },
        ]
    }
}

impl Rule for Oauth2TokenNoStore {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            let resp = tx.response.as_ref()?;

            // cite(RFC 6749 § 5.1): "The authorization server MUST include the HTTP "Cache-Control" response header field [RFC2616] with a value of "no-store" in any response containing tokens, credentials, or other sensitive information, as well as the "Pragma" response header field [RFC2616] with a value of "no-cache"."
            if !crate::helpers::access_token::issued_in(tx, resp) {
                return None;
            }

            // The directive, wherever in the field it sits: a response carrying
            // `no-store` beside other directives has told every cache not to keep
            // it, which is what the sentence asks the value to do.
            // cite(RFC 9111 § 5.2.2.5): "The no-store response directive indicates that a cache MUST NOT store any part of either the immediate request or the response and MUST NOT use the response to satisfy any other request."
            if crate::helpers::cache_control::has(&resp.headers, "no-store") {
                return None;
            }

            let written = crate::helpers::headers::combined_field_value_as_written(
                &resp.headers,
                "cache-control",
            );
            let what = match written {
                Some(value) => format!("its Cache-Control '{value}' carries no `no-store`"),
                None => "it carries no Cache-Control field".to_owned(),
            };
            Some(ctx.report_with(
                &OAUTH2_TOKEN_NO_STORE_MISSING,
                format!(
                    "Response carries an OAuth 2.0 access token and {what}; RFC 6749 §5.1 requires \
                     `Cache-Control: no-store` on any response containing tokens, and without it a \
                     cache may keep the token and hand it to the next client that asks"
                ),
            ))
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &Oauth2TokenNoStore;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    const TOKEN: &[u8] =
        br#"{"access_token":"2YotnFZFEjr1zCsicMWpAA","token_type":"example","expires_in":3600}"#;

    #[rstest]
    #[case::the_sentence_answered(&[("cache-control", "no-store"), ("pragma", "no-cache")], TOKEN, None)]
    #[case::without_its_pragma(&[("cache-control", "no-store")], TOKEN, None)]
    #[case::beside_other_directives(&[("cache-control", "no-cache, no-store, max-age=0, must-revalidate")], TOKEN, None)]
    #[case::on_a_second_line(&[("cache-control", "private"), ("cache-control", "no-store")], TOKEN, None)]
    #[case::directive_folds_case(&[("cache-control", "No-Store")], TOKEN, None)]
    #[case::no_field(&[("pragma", "no-cache")], TOKEN, Some("it carries no Cache-Control field"))]
    #[case::a_lifetime(&[("cache-control", "private, max-age=3600")], TOKEN, Some("its Cache-Control 'private, max-age=3600' carries no `no-store`"))]
    #[case::no_cache_is_not_no_store(&[("cache-control", "no-cache")], TOKEN, Some("'no-cache'"))]
    #[case::no_token_error(&[], br#"{"error":"invalid_request"}"#, None)]
    #[case::no_token_document(&[], br#"{"a":1}"#, None)]
    fn a_token_response_forbids_caches_to_store_it(
        #[case] fields: &[(&str, &str)],
        #[case] body: &[u8],
        #[case] expected: Option<&str>,
    ) {
        let rule = Oauth2TokenNoStore;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.method = "POST".into();
        let mut pairs = vec![("content-type", "application/json")];
        pairs.extend_from_slice(fields);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&pairs);
        tx.response_body = Some(bytes::Bytes::copy_from_slice(body));
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        match expected {
            None => assert!(found.is_empty(), "{fields:?} -> {found:?}"),
            Some(part) => {
                assert_eq!(found.len(), 1, "{fields:?} -> {found:?}");
                assert_eq!(found[0].violation, "oauth2_token_no_store_missing");
                assert_eq!(found[0].severity, crate::lint::Severity::Error);
                assert!(found[0].message.contains(part), "{}", found[0].message);
            }
        }
    }
}
