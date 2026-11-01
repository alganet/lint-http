// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::shown::{shown_elided, shown_in_finding};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::request::REQUEST_MALFORMED;
use crate::violations::transfer_coding::RFC_9112_7;
use crate::violations::ViolationDef;

/// One entry: the client's body whose framing broke.
static DECLARED: &[&ViolationDef] = &[&REQUEST_MALFORMED];

/// A client's chunked request body that broke its framing, read off the
/// decoder's reason the record keeps.
pub struct RequestParseable;

impl RuleMeta for RequestParseable {
    fn id(&self) -> &'static str {
        "request_parseable"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("The Client's Request Body Parses")
    }

    fn description(&self) -> &'static str {
        "Reports a client's request body whose framing breaks part-way: a chunk-size line or chunk end no grammar derives, or HTTP/2 DATA summing to other than the `content-length` (RFC 9113 §8.1.1). The field section parsed and was forwarded; the body then stopped deriving from RFC 9112 §7.1's `chunked-body`, and every recipient stops reading at that octet, so the origin would receive the request cut short. This proxy answers such a request with a 400 instead, and keeps the decoder's reason on the record, which is what this rule reads.\n\n**A body that stopped for any other reason is not reported**: a client that went away, a connection reset, a body over this proxy's limits. Each leaves the request body marked as interrupted, with no reason, and none is the client's grammar.\n\n**Live traffic only**, as `response_parseable` is: a record of a broken request body exists only where this proxy read one."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9112_7]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The client, whose request it was.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        &[]
    }
}

impl Rule for RequestParseable {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // cite(RFC 9112 § 7.1): "chunked-body   = *chunk last-chunk trailer-section CRLF"
        let Some(reason) = tx.request_body_malformed.as_deref() else {
            return Vec::new();
        };
        vec![ctx.report_with(
            &REQUEST_MALFORMED,
            format!(
                "The client's body for {} {} breaks its framing after {} octets ({}): no recipient reads past that point, so the origin would receive the request cut short; this proxy answered 400 instead",
                tx.request.method,
                shown_elided(&tx.request.uri),
                tx.request.body_length.unwrap_or(0),
                shown_in_finding(reason)
            ),
        )]
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &RequestParseable;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// The decoder's reason is reported as the client's; a request body that
    /// stopped with none is not.
    #[rstest]
    #[case(Some("Invalid chunk size line: missing size digit"), true)]
    #[case(None, false)]
    fn the_decoders_reason_is_reported(#[case] reason: Option<&str>, #[case] reported: bool) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(400, &[]);
        tx.upstream_never_answered = true;
        tx.request.body_length = Some(5);
        tx.request.body_interrupted = true;
        tx.request_body_malformed = reason.map(str::to_string);
        let found = crate::test_helpers::run_rule_all(
            &RequestParseable,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&RequestParseable),
        );
        assert_eq!(found.len(), usize::from(reported), "{reason:?}");
        if let Some(v) = found.first() {
            assert_eq!(v.violation, "request_malformed");
            assert!(v.message.contains("after 5 octets"), "{}", v.message);
        }
    }
}
