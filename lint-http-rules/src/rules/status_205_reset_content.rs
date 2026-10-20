// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::status::{RFC_9110_15_3_6, STATUS_205_CONTENT_FORBIDDEN};
use crate::violations::ViolationDef;

static DECLARED: &[&ViolationDef] = &[&STATUS_205_CONTENT_FORBIDDEN];

/// A `205 (Reset Content)` read for the content RFC 9110 § 15.3.6 says a
/// server does not generate.
pub struct Status205ResetContent;

impl RuleMeta for Status205ResetContent {
    fn id(&self) -> &'static str {
        "status_205_reset_content"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("205 Reset Content Carries No Content")
    }

    fn description(&self) -> &'static str {
        "Reports a `205 (Reset Content)` response that carries content. RFC 9110 §15.3.6: \"Since the 205 status code implies that no additional content will be provided, a server MUST NOT generate content in a 205 response.\" The status asks the user agent to reset the view its request was submitted from, and content handed with it is something to show instead.\n\n**Content generated, not framing.** Unlike `1xx`, `204` and `304`, which end at their header section whatever their fields say (`no_body_for_1xx_204_304`), a `205` is framed as any response is, so `Content-Length: 0` on it conforms. What is reported is content octets received or, where the capture holds none, a `Content-Length` above zero on a response that does not answer `HEAD`, whose content is never sent."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9110_15_3_6]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The server generates the response, and the content in it.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a Content-Length of 0 is ordinary framing on a 205)"),
                snippet: "HTTP/1.1 205 Reset Content\nContent-Length: 0",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a 205 declaring content it generated)"),
                snippet:
                    "HTTP/1.1 205 Reset Content\nContent-Type: text/plain\nContent-Length: 2\n\nok",
            },
        ]
    }
}

impl Rule for Status205ResetContent {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let Some(resp) = tx.response.as_ref().filter(|r| r.status == 205) else {
            return Vec::new();
        };
        // What arrived first; the declared length only where nothing was
        // captured, and never for a HEAD, whose response carries no content.
        // cite(RFC 9110 § 15.3.6): "Since the 205 status code implies that no additional content will be provided, a server MUST NOT generate content in a 205 response."
        let generated = match resp.body_length {
            Some(n) if n > 0 => Some(format!("{n} content octets were received")),
            Some(_) => None,
            None if tx.request.method != "HEAD" => {
                crate::helpers::content_length::declared_content_length(&resp.headers)
                    .filter(|&n| n > 0)
                    .map(|n| format!("its Content-Length declares {n} octets of content"))
            }
            None => None,
        };
        generated
            .map(|what| {
                vec![ctx.report_with(
                    &STATUS_205_CONTENT_FORBIDDEN,
                    format!(
                        "205 Reset Content carries content: {what}; RFC 9110 \u{a7}15.3.6 has a server generate none in a 205, which asks the user agent to reset the view its request came from rather than show it something"
                    ),
                )]
            })
            .unwrap_or_default()
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &Status205ResetContent;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn run(method: &str, headers: &[(&str, &str)], body: Option<u64>) -> Vec<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(205, headers);
        tx.request.method = method.into();
        tx.response.as_mut().expect("a response").body_length = body;
        crate::test_helpers::run_rule_all(
            &Status205ResetContent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&Status205ResetContent),
        )
    }

    #[rstest]
    #[case::octets_received("POST", &[], Some(10), true)]
    #[case::declared_not_captured("POST", &[("content-length", "2")], None, true)]
    #[case::zero_length("POST", &[("content-length", "0")], Some(0), false)]
    #[case::zero_declared("POST", &[("content-length", "0")], None, false)]
    #[case::nothing("POST", &[], Some(0), false)]
    #[case::head_declares_but_sends_none("HEAD", &[("content-length", "2")], None, false)]
    fn a_205_generates_no_content(
        #[case] method: &str,
        #[case] headers: &[(&str, &str)],
        #[case] body: Option<u64>,
        #[case] reported: bool,
    ) {
        let found = run(method, headers, body);
        assert_eq!(found.len(), usize::from(reported), "{found:?}");
        assert!(found
            .iter()
            .all(|v| v.violation == "status_205_content_forbidden"));
    }

    #[test]
    fn another_status_is_not_read() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").body_length = Some(10);
        let found = crate::test_helpers::run_rule_all(
            &Status205ResetContent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&Status205ResetContent),
        );
        assert!(found.is_empty(), "{found:?}");
    }
}
