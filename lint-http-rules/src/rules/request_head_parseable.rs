// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::shown::shown_in_finding;
use crate::lint::Violation;
use crate::protocol_event::{ProtocolEvent, ProtocolEventHistory, ProtocolEventKind};
use crate::rules::{ProtocolRule, RuleMeta};
use crate::violations::request::{REQUEST_HEAD_MALFORMED, RFC_9112_2_2};
use crate::violations::ViolationDef;

/// One entry: the request head the client sent and no parser here read.
static DECLARED: &[&ViolationDef] = &[&REQUEST_HEAD_MALFORMED];

/// A client's request head the server side refused, read off the event that
/// stands in for the request that never existed.
pub struct RequestHeadParseable;

impl RuleMeta for RequestHeadParseable {
    fn id(&self) -> &'static str {
        "request_head_parseable"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("The Client's Request Head Parses")
    }

    fn description(&self) -> &'static str {
        "Reports a request head the client sent that no HTTP parser here reads: an invalid method token, whitespace between a field name and its colon, two differing `Content-Length` lines; or, over HTTP/2, a field name with an uppercase letter, which h2 refuses by closing the connection (RFC 9113 §8.2.1).\n\n**No transaction rule can see it, because no request exists.** The server side of this proxy answers such a head with a 400 before handing anything on, as RFC 9112 §2.2 has a server answer octets that do not match the message grammar, so the exchange leaves no transaction record. The refusal is recorded instead as an event on the connection carrying the parser's reason, and this rule reads that. A head refused only for its size is not recorded, since no HTTP document bounds a field section and that limit is the proxy's; neither is a connection that failed for any reason other than a parse.\n\n**Live traffic only.** The event exists only where this proxy's server side refused a head."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9112_2_2]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The client, whose request head it was.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        &[]
    }
}

impl ProtocolRule for RequestHeadParseable {
    fn findings(
        &self,
        event: &ProtocolEvent,
        _history: &ProtocolEventHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let ProtocolEventKind::RequestUnparseable { reason, over_http2 } = &event.kind else {
            return Vec::new();
        };
        let answered = match over_http2 {
            true => "closed the connection with PROTOCOL_ERROR",
            false => "answered 400",
        };
        // cite(RFC 9112 § 2.2): "When a server listening only for HTTP request messages, or processing what appears from the start-line to be an HTTP request message, receives a sequence of octets that does not match the HTTP-message grammar aside from the robustness exceptions listed above, the server SHOULD respond with a 400 (Bad Request) response and close the connection."
        vec![ctx.report_with(
            &REQUEST_HEAD_MALFORMED,
            format!(
                "The client sent a request head no HTTP parser here reads ({}), so this proxy {answered} and forwarded nothing: a server parsing as strictly refuses it the same way",
                shown_in_finding(reason)
            ),
        )]
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_PROTOCOL_RULES)]
static REGISTRATION: &dyn crate::rules::ProtocolRule = &RequestHeadParseable;

#[cfg(test)]
mod tests {
    use super::*;

    /// The parser's reason is reported as the client's; any other event is
    /// not this rule's.
    #[test]
    fn the_parsers_reason_is_reported() {
        let cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["request_head_parseable"]);
        let event = |kind| ProtocolEvent {
            timestamp: jiff::Timestamp::now(),
            connection_id: uuid::Uuid::new_v4(),
            kind,
        };
        let found = crate::test_helpers::run_protocol_rule(
            &RequestHeadParseable,
            &event(ProtocolEventKind::RequestUnparseable {
                reason: "invalid HTTP header parsed".to_string(),
                over_http2: false,
            }),
            &ProtocolEventHistory::empty(),
            &cfg,
        )
        .expect("a refused head is reported");
        assert_eq!(found.violation, "request_head_malformed");
        assert!(found.message.contains("invalid HTTP header parsed"));
        assert!(found.message.contains("answered 400"));
        let over_http2 = crate::test_helpers::run_protocol_rule(
            &RequestHeadParseable,
            &event(ProtocolEventKind::RequestUnparseable {
                reason: "HTTP/2 frames the server side rejects".to_string(),
                over_http2: true,
            }),
            &ProtocolEventHistory::empty(),
            &cfg,
        )
        .expect("a refused HTTP/2 head is reported");
        assert!(over_http2
            .message
            .contains("closed the connection with PROTOCOL_ERROR"));
        assert!(crate::test_helpers::run_protocol_rule(
            &RequestHeadParseable,
            &event(ProtocolEventKind::H3StreamClosed { stream_id: 0 }),
            &ProtocolEventHistory::empty(),
            &cfg,
        )
        .is_none());
    }
}
