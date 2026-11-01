// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::shown::{shown_elided, shown_in_finding};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::content_length::RFC_9112_6_3;
use crate::violations::response::RESPONSE_MALFORMED;
use crate::violations::ViolationDef;

/// One entry: the origin's answer that no parser here read.
static DECLARED: &[&ViolationDef] = &[&RESPONSE_MALFORMED];

/// An origin's answer the proxy's parser refused, read off the record that
/// stands in for it.
pub struct ResponseParseable;

impl RuleMeta for ResponseParseable {
    fn id(&self) -> &'static str {
        "response_parseable"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("The Origin's Response Parses")
    }

    fn description(&self) -> &'static str {
        "Reports an origin's answer that no HTTP parser here reads: two differing `Content-Length` lines, a `Content-Length` that is no number, an unparseable status line; an HTTP/2 header block the h2 client rejects as malformed, such as one carrying a connection-specific field or an uppercase field name; or a body whose framing breaks part-way after the head was already forwarded: a chunk-size line or chunk end no grammar derives, or HTTP/2 DATA summing to other than the `content-length` (RFC 9113 §8.1.1).\n\n**Every other rule reads a message that parsed, so none of them can see this one.** RFC 9112 §6.3 has a proxy that receives a response whose framing it cannot trust close the connection, discard the response and send a 502 in its place, and this proxy does: the record of the exchange holds that 502, marked as the proxy's own, and the parser's reason for refusing the origin's answer. RFC 9113 §8.1.1 asks the same of an HTTP/2 intermediary. This rule reads the reason. A failure that is no answer at all — a refused connection, a reset before any octet, a timeout — carries no reason and is not reported, and neither does an answer refused only for its size, since no HTTP document bounds a field section and that limit is the proxy's.\n\n**Live traffic only.** A capture written by something other than this proxy holds whatever its writer parsed, and a record of an unparseable answer exists only where this proxy refused one."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9112_6_3]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The origin, whose answer it was.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        &[]
    }
}

impl Rule for ResponseParseable {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // A chunked body the origin's framing broke part-way: the head was
        // forwarded, so there was no 502 to send, and the client received the
        // body cut short where the decoder stopped.
        // cite(RFC 9112 § 7.1): "chunked-body   = *chunk last-chunk trailer-section CRLF"
        //
        // Only where the exchange gives the response a body at all: a reason
        // beside a response to `HEAD`, a `1xx`, `204`, `205` or `304`, or a
        // `2xx` to `CONNECT` is about octets no message of that shape holds.
        let has_body = tx.response.as_ref().is_some_and(|r| {
            crate::helpers::response_content::response_content(
                &tx.request.method,
                r.status,
                &r.headers,
            ) != crate::helpers::response_content::ResponseContent::Absent
        });
        if let Some(reason) = tx.response_body_malformed.as_deref().filter(|_| has_body) {
            let arrived = tx
                .response
                .as_ref()
                .and_then(|r| r.body_length)
                .unwrap_or(0);
            return vec![ctx.report_with(
                &RESPONSE_MALFORMED,
                format!(
                    "The origin's body for {} {} breaks its framing after {arrived} octets ({}): no recipient reads past that point, so the client received the body cut short, as from a connection that dropped",
                    tx.request.method,
                    shown_elided(&tx.request.uri),
                    shown_in_finding(reason)
                ),
            )];
        }
        // cite(RFC 9112 § 6.3): "If it is in a response message received by a proxy, the proxy MUST close the connection to the server, discard the received response, and send a 502 (Bad Gateway) response to the client."
        let Some(reason) = tx.upstream_unparseable.as_deref() else {
            return Vec::new();
        };
        vec![ctx.report_with(
            &RESPONSE_MALFORMED,
            format!(
                "The origin answered {} {} with a response no HTTP parser here reads ({}), so a proxy discards it and answers 502 in its place, as this one did: a client behind a proxy never receives what the origin sent",
                tx.request.method,
                shown_elided(&tx.request.uri),
                shown_in_finding(reason)
            ),
        )]
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ResponseParseable;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// The reason a parser gave is reported as the origin's; a record with
    /// none — an origin that never answered, or one whose answer parsed — is
    /// not.
    #[rstest]
    #[case(Some("invalid content-length parsed"), true)]
    #[case(Some("invalid HTTP status-code parsed"), true)]
    #[case(
        Some(
            "an HTTP/2 response the client side rejects as malformed (stream error PROTOCOL_ERROR)"
        ),
        true
    )]
    #[case(None, false)]
    fn the_parsers_reason_is_reported(#[case] reason: Option<&str>, #[case] reported: bool) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(502, &[]);
        tx.upstream_never_answered = true;
        tx.upstream_unparseable = reason.map(str::to_string);
        let found = crate::test_helpers::run_rule_all(
            &ResponseParseable,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&ResponseParseable),
        );
        assert_eq!(found.len(), usize::from(reported), "{reason:?}");
        if let (Some(reason), Some(v)) = (reason, found.first()) {
            assert_eq!(v.violation, "response_malformed");
            assert!(v.message.contains(reason), "{}", v.message);
        }
    }

    /// A chunked body whose framing broke is the origin's, on a response it
    /// did send; an interruption with no decoder reason is not reported, and
    /// neither is a reason beside a response that holds no body at all.
    #[rstest]
    #[case("GET", 200, Some("Invalid chunk size line: Invalid Size"), true)]
    #[case("GET", 200, None, false)]
    #[case("GET", 204, Some("Invalid chunk size line: Invalid Size"), false)]
    #[case("GET", 304, Some("Invalid chunk size line: Invalid Size"), false)]
    #[case("HEAD", 200, Some("Invalid chunk size line: Invalid Size"), false)]
    fn a_body_whose_framing_broke_is_reported(
        #[case] method: &str,
        #[case] status: u16,
        #[case] reason: Option<&str>,
        #[case] reported: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            status,
            &[("transfer-encoding", "chunked")],
        );
        tx.request.method = method.to_string();
        if let Some(r) = tx.response.as_mut() {
            r.body_length = Some(5);
            r.body_interrupted = true;
        }
        tx.response_body_malformed = reason.map(str::to_string);
        let found = crate::test_helpers::run_rule_all(
            &ResponseParseable,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&ResponseParseable),
        );
        assert_eq!(
            found.len(),
            usize::from(reported),
            "{method} {status} {reason:?}"
        );
        if let Some(v) = found.first() {
            assert!(v.message.contains("after 5 octets"), "{}", v.message);
        }
    }
}
