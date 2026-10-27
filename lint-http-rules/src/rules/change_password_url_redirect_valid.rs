// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::change_password::{
    CHANGE_PASSWORD_STATUS_INVALID, CHANGE_PASSWORD_URL_3, RFC_9110_15_4_2,
};
use crate::violations::ViolationDef;

/// One entry: the status a redirect of the URL is written with.
static DECLARED: &[&ViolationDef] = &[&CHANGE_PASSWORD_STATUS_INVALID];

/// The path the draft fixes for the change password URL.
const CHANGE_PASSWORD_PATH: &str = "/.well-known/change-password";

/// A response to the change password URL read for how it redirects.
pub struct ChangePasswordUrlRedirectValid;

impl RuleMeta for ChangePasswordUrlRedirectValid {
    fn id(&self) -> &'static str {
        "change_password_url_redirect_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Change Password URL Redirects Temporarily")
    }

    fn description(&self) -> &'static str {
        "Reads the response to a GET or HEAD for `/.well-known/change-password`, the URL a password manager opens to send a user to the page where a password is changed.\n\n**The draft has the server redirect it with 302, 303 or 307**, and its note says that restricts servers to temporary codes: the URL is an indirection, so the page behind it can move while clients keep asking the same URL. A `301` or `308` says the well-known URL itself has moved, and RFC 9110 §15.4.2 has a 301 suggest that a user agent with link-editing capability replace its reference with the target. Reported at `warn`, from the draft's \"should\", which its conformance section reads as RFC 2119's SHOULD.\n\n**Nothing else is judged.** A `404` is an origin with no such URL, which is allowed. A `200` may be the HTML page with a refresh the draft permits, and a capture cannot tell it from the change password page itself, which the draft forbids there. Where the redirect points is not read either."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[CHANGE_PASSWORD_URL_3, RFC_9110_15_4_2]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The server**, which chooses the status it redirects with.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "GET /.well-known/change-password HTTP/1.1\nHost: example.com\n\nHTTP/1.1 302 Found\nLocation: /settings/password",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a permanent redirect says the well-known URL itself moved)"),
                snippet: "GET /.well-known/change-password HTTP/1.1\nHost: example.com\n\nHTTP/1.1 301 Moved Permanently\nLocation: /settings/password",
            },
        ]
    }
}

impl Rule for ChangePasswordUrlRedirectValid {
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
            // A GET or HEAD is the request a client opening the URL makes; an
            // OPTIONS answered with a redirect is about the resource's methods.
            if !matches!(tx.request.method.as_str(), "GET" | "HEAD") {
                return None;
            }
            let path =
                crate::helpers::request_target::extract_path_from_request_target(&tx.request.uri)?;
            if path != CHANGE_PASSWORD_PATH || !matches!(resp.status, 301 | 308) {
                return None;
            }
            // cite(Change Password URL § 3): "Servers should redirect HTTP requests for an origin’s change password url to the actual page on which users may change their password by returning a response with a redirect status of 302, 303, or 307, and a Location header."
            // cite(RFC 9110 § 15.4.2): "The server is suggesting that a user agent with link-editing capability can permanently replace references to the target URI with one of the new references sent by the server."
            Some(ctx.report_with(
                &CHANGE_PASSWORD_STATUS_INVALID,
                format!(
                    "The change password URL is redirected with {}, a permanent status, where the \
                     draft defining it asks for 302, 303 or 307: a permanent redirect says future \
                     references to the well-known URL ought to use the target, the opposite of the \
                     indirection the URL exists for, which lets the page behind it move; redirect \
                     with {} instead",
                    resp.status,
                    if resp.status == 308 { "307" } else { "302" }
                ),
            ))
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ChangePasswordUrlRedirectValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// A permanent redirect of the URL is reported, on GET and HEAD; a
    /// temporary one, another path, another status or another method is not.
    #[rstest]
    #[case("GET", "/.well-known/change-password", 301, true)]
    #[case("HEAD", "https://example.com/.well-known/change-password", 308, true)]
    #[case("GET", "/.well-known/change-password", 302, false)]
    #[case("GET", "/.well-known/change-password", 303, false)]
    #[case("GET", "/.well-known/change-password", 307, false)]
    #[case("GET", "/.well-known/change-password", 404, false)]
    #[case("GET", "/.well-known/change-password", 200, false)]
    #[case("OPTIONS", "/.well-known/change-password", 301, false)]
    #[case("GET", "/.well-known/change-password/", 301, false)]
    #[case("GET", "/settings/password", 301, false)]
    fn a_permanent_redirect_of_the_url_is_reported(
        #[case] method: &str,
        #[case] target: &str,
        #[case] status: u16,
        #[case] reported: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            status,
            &[("location", "/settings/password")],
        );
        tx.request.method = method.to_string();
        tx.request.uri = target.to_string();
        let found = crate::test_helpers::run_rule_all(
            &ChangePasswordUrlRedirectValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "change_password_url_redirect_valid",
            ]),
        );
        assert_eq!(found.len(), usize::from(reported), "{found:?}");
        if let Some(v) = found.first() {
            let repair = if status == 308 {
                "redirect with 307 instead"
            } else {
                "redirect with 302 instead"
            };
            assert!(v.message.ends_with(repair), "{}", v.message);
        }
    }
}
