// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::webfinger::{RFC_7033_5, WEBFINGER_ACCESS_CONTROL_ALLOW_ORIGIN_MISSING};
use crate::violations::ViolationDef;

/// One entry: the CORS field a WebFinger answer owes a cross-origin request.
static DECLARED: &[&ViolationDef] = &[&WEBFINGER_ACCESS_CONTROL_ALLOW_ORIGIN_MISSING];

/// The path RFC 7033 § 4 fixes for a WebFinger URI.
const WEBFINGER_PATH: &str = "/.well-known/webfinger";

/// A WebFinger answer to a cross-origin request, read for the
/// `Access-Control-Allow-Origin` RFC 7033 § 5 asks it to carry.
pub struct WebfingerAccessControlAllowOriginPresent;

impl RuleMeta for WebfingerAccessControlAllowOriginPresent {
    fn id(&self) -> &'static str {
        "webfinger_access_control_allow_origin_present"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("WebFinger Answers Cross-Origin Requests with CORS")
    }

    fn description(&self) -> &'static str {
        "Reads a `2xx` answering a `GET` for `/.well-known/webfinger` whose request carried `Origin`, the request a browser's cross-origin fetch makes. RFC 7033 §5 has every WebFinger server include `Access-Control-Allow-Origin`, allowing any origin with `*` unless it means to restrict access, in which case it sends a more restrictive value rather than none. A response without the field fails the CORS check for every origin, so a web client served from anywhere else cannot read the JRD. Reported at `error`, from the MUST.\n\n**Only a request carrying `Origin` is asked.** The servers that do send the field, Mastodon and Lemmy among them, add it to a CORS request alone; a request without `Origin` is not one a browser's cross-origin fetch sends, and reading it would report them for a header their browser clients get. What the value allows is not judged here."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_7033_5]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The server**, which writes the WebFinger answer.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "GET /.well-known/webfinger?resource=acct:alice@example.com HTTP/1.1\nHost: example.com\nOrigin: https://client.example\n\nHTTP/1.1 200 OK\nContent-Type: application/jrd+json\nAccess-Control-Allow-Origin: *",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a web client on another origin cannot read the JRD)"),
                snippet: "GET /.well-known/webfinger?resource=acct:alice@example.com HTTP/1.1\nHost: example.com\nOrigin: https://client.example\n\nHTTP/1.1 200 OK\nContent-Type: application/jrd+json",
            },
        ]
    }
}

impl Rule for WebfingerAccessControlAllowOriginPresent {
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
            if tx.request.method != "GET" || !(200..300).contains(&resp.status) {
                return None;
            }
            let path =
                crate::helpers::request_target::extract_path_from_request_target(&tx.request.uri)?;
            if path != WEBFINGER_PATH {
                return None;
            }
            let origin =
                crate::helpers::headers::field_lines_as_written(&tx.request.headers, "origin")
                    .into_iter()
                    .next()
                    .filter(|o| !crate::helpers::headers::trim_ows(o).is_empty())?;
            if resp.headers.contains_key("access-control-allow-origin") {
                return None;
            }
            // cite(RFC 7033 § 5): "The current best practice is to make resources available to browsers through Cross-Origin Resource Sharing (CORS) [7], and servers MUST include the Access-Control-Allow-Origin HTTP header in responses."
            // cite(RFC 7033 § 5): "A server that wishes to restrict access to information from external entities SHOULD use a more restrictive Access-Control-Allow-Origin header."
            Some(ctx.report_with(
                &WEBFINGER_ACCESS_CONTROL_ALLOW_ORIGIN_MISSING,
                format!(
                    "WebFinger response {} to a request from origin '{}' carries no \
                     Access-Control-Allow-Origin, so the CORS check fails for every origin and a \
                     web client served from anywhere else cannot read the JRD: RFC 7033 \u{a7}5 has \
                     a WebFinger server include the field, '*' unless it means to restrict access, \
                     and a more restrictive value then rather than none",
                    resp.status,
                    crate::helpers::shown::shown_in_finding(&origin)
                ),
            ))
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &WebfingerAccessControlAllowOriginPresent;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// Only a 2xx to a GET for the WebFinger path whose request carried a
    /// non-empty `Origin` is asked, and only the field's absence is reported.
    #[rstest]
    #[case::cross_origin_without_field("GET", "/.well-known/webfinger?resource=acct:a@example.com", Some("https://client.example"), 200, &[], true)]
    #[case::absolute_target("GET", "https://example.com/.well-known/webfinger?resource=acct:a@example.com", Some("https://client.example"), 200, &[], true)]
    #[case::wildcard("GET", "/.well-known/webfinger?resource=acct:a@example.com", Some("https://client.example"), 200, &[("access-control-allow-origin", "*")], false)]
    #[case::restrictive_value("GET", "/.well-known/webfinger?resource=acct:a@example.com", Some("https://client.example"), 200, &[("access-control-allow-origin", "https://intranet.example")], false)]
    #[case::no_origin("GET", "/.well-known/webfinger?resource=acct:a@example.com", None, 200, &[], false)]
    #[case::empty_origin("GET", "/.well-known/webfinger?resource=acct:a@example.com", Some(""), 200, &[], false)]
    #[case::not_found("GET", "/.well-known/webfinger?resource=acct:nobody@example.com", Some("https://client.example"), 404, &[], false)]
    #[case::head("HEAD", "/.well-known/webfinger?resource=acct:a@example.com", Some("https://client.example"), 200, &[], false)]
    #[case::other_path("GET", "/.well-known/host-meta", Some("https://client.example"), 200, &[], false)]
    fn a_cross_origin_webfinger_answer_names_who_may_read_it(
        #[case] method: &str,
        #[case] target: &str,
        #[case] origin: Option<&str>,
        #[case] status: u16,
        #[case] headers: &[(&str, &str)],
        #[case] reported: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, headers);
        tx.request.method = method.to_string();
        tx.request.uri = target.to_string();
        if let Some(o) = origin {
            tx.request.headers.insert(
                "origin",
                hyper::header::HeaderValue::from_str(o).expect("value"),
            );
        }
        let found = crate::test_helpers::run_rule_all(
            &WebfingerAccessControlAllowOriginPresent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "webfinger_access_control_allow_origin_present",
            ]),
        );
        assert_eq!(found.len(), usize::from(reported), "{found:?}");
        if let Some(v) = found.first() {
            assert!(
                v.message.contains("from origin 'https://client.example'"),
                "{}",
                v.message
            );
        }
    }
}
