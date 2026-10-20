// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::transfer_encoding::{
    RFC_9112_6_1, TRANSFER_ENCODING_VERSION_CONFLICTING, TRANSFER_ENCODING_VERSION_FORBIDDEN,
};
use crate::violations::ViolationDef;

static DECLARED: &[&ViolationDef] = &[
    &TRANSFER_ENCODING_VERSION_FORBIDDEN,
    &TRANSFER_ENCODING_VERSION_CONFLICTING,
];

/// `Transfer-Encoding` read against the HTTP/1.x version of the exchange it is
/// in: RFC 9112 § 6.1's two sentences about HTTP/1.0.
pub struct TransferEncodingVersionValid;

impl RuleMeta for TransferEncodingVersionValid {
    fn id(&self) -> &'static str {
        "transfer_encoding_version_valid"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("Transfer-Encoding and HTTP/1.0")
    }

    fn description(&self) -> &'static str {
        "Reads `Transfer-Encoding` against the HTTP/1.0 side of an exchange. The coding was added in HTTP/1.1, and RFC 9112 §6.1 says so twice.\n\n**A response to an HTTP/1.0 request.** \"A server MUST NOT send a response containing Transfer-Encoding unless the corresponding request indicates HTTP/1.1 (or later minor revisions).\" An HTTP/1.0 client is assumed not to undo a transfer coding, and reads the chunk framing as content. Reported at `error`.\n\n**An HTTP/1.0 message carrying the field**, a request or a response to an HTTP/1.1 request. \"A server or client that receives an HTTP/1.0 message containing a Transfer-Encoding header field MUST treat the message as if the framing is faulty, even if a Content-Length is present, and close the connection after processing the message.\" So the message is misread whatever its sender meant; reported at `error` with no strength, since the sentence binds the recipient and a client's own MUST NOT turns on whether it knows the server handles HTTP/1.1, which no message shows.\n\n**What this rule does not decide.** HTTP/2 and HTTP/3 have no `Transfer-Encoding` at all, and the field there is `no_connection_specific_fields`'s finding. The order and the repetition of codings are `transfer_encoding_chunked_final`'s."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9112_6_1]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// Each entry names its sender: the server answering an HTTP/1.0 client,
    /// and the client writing an HTTP/1.0 request.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a chunked response to an HTTP/1.0 request)"),
                snippet: "> GET / HTTP/1.0\n\n< HTTP/1.1 200 OK\n< Transfer-Encoding: chunked",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(an HTTP/1.0 request its recipient reads as faulty framing)"),
                snippet: "POST /upload HTTP/1.0\nTransfer-Encoding: chunked",
            },
        ]
    }
}

impl Rule for TransferEncodingVersionValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let mut out = Vec::new();
        let te_of = |headers: &hyper::HeaderMap| {
            headers.get("transfer-encoding").map(|hv| {
                crate::helpers::shown::shown_in_finding(
                    &crate::helpers::headers::field_line_as_written(hv),
                )
            })
        };
        // The digits, not a spelling: § 2.6 has the version be `HTTP-name "/"
        // DIGIT "." DIGIT`, and HTTP/1.0 is major 1, minor 0.
        let is_http_10 =
            |v: &str| crate::http_version::parse(v).is_ok_and(|p| p.major == 1 && p.minor == 0);
        let request_10 = is_http_10(&tx.request.version);
        // cite(RFC 9112 § 6.1): "A server or client that receives an HTTP/1.0 message containing a Transfer-Encoding header field MUST treat the message as if the framing is faulty, even if a Content-Length is present, and close the connection after processing the message."
        if let Some(te) = te_of(&tx.request.headers).filter(|_| request_10) {
            out.push(ctx.by_client().report_with(
                &TRANSFER_ENCODING_VERSION_CONFLICTING,
                format!(
                    "HTTP/1.0 request carries Transfer-Encoding '{te}', and RFC 9112 \u{a7}6.1 has its recipient treat the framing of an HTTP/1.0 message with the field as faulty and close the connection: send the request as HTTP/1.1, or frame it with Content-Length"
                ),
            ));
        }
        if let Some(resp) = &tx.response {
            if let Some(te) = te_of(&resp.headers) {
                if request_10 {
                    // cite(RFC 9112 § 6.1): "A server MUST NOT send a response containing Transfer-Encoding unless the corresponding request indicates HTTP/1.1 (or later minor revisions)."
                    out.push(ctx.by_server().report_with(
                        &TRANSFER_ENCODING_VERSION_FORBIDDEN,
                        format!(
                            "Response carries Transfer-Encoding '{te}' to an HTTP/1.0 request, and RFC 9112 \u{a7}6.1 has a server send the field only to a request that indicates HTTP/1.1: an HTTP/1.0 client reads the chunk framing as content; frame the response with Content-Length or by closing the connection"
                        ),
                    ));
                } else if is_http_10(&resp.version) {
                    out.push(ctx.by_server().report_with(
                        &TRANSFER_ENCODING_VERSION_CONFLICTING,
                        format!(
                            "HTTP/1.0 response carries Transfer-Encoding '{te}', and RFC 9112 \u{a7}6.1 has its recipient treat the framing of an HTTP/1.0 message with the field as faulty and close the connection: answer as HTTP/1.1, or frame the response with Content-Length"
                        ),
                    ));
                }
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &TransferEncodingVersionValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn run(version: &str, rq: &[(&str, &str)], rs: &[(&str, &str)]) -> Vec<String> {
        run_with(version, "HTTP/1.1", rq, rs)
    }

    fn run_with(
        version: &str,
        response_version: &str,
        rq: &[(&str, &str)],
        rs: &[(&str, &str)],
    ) -> Vec<String> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, rs);
        tx.request.version = version.into();
        tx.response.as_mut().expect("a response").version = response_version.into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(rq);
        crate::test_helpers::run_rule_all(
            &TransferEncodingVersionValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&TransferEncodingVersionValid),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect()
    }

    const TE: (&str, &str) = ("transfer-encoding", "chunked");

    #[rstest]
    #[case::response_to_10("HTTP/1.0", &[], &[TE], &["transfer_encoding_version_forbidden"])]
    #[case::request_10("HTTP/1.0", &[TE], &[], &["transfer_encoding_version_conflicting"])]
    #[case::both("HTTP/1.0", &[TE], &[TE], &["transfer_encoding_version_conflicting", "transfer_encoding_version_forbidden"])]
    #[case::response_to_11("HTTP/1.1", &[], &[TE], &[])]
    #[case::request_11("HTTP/1.1", &[TE], &[], &[])]
    #[case::h2_is_another_rules("HTTP/2.0", &[TE], &[TE], &[])]
    #[case::no_field("HTTP/1.0", &[], &[], &[])]
    fn transfer_encoding_meets_http_10(
        #[case] version: &str,
        #[case] rq: &[(&str, &str)],
        #[case] rs: &[(&str, &str)],
        #[case] ids: &[&str],
    ) {
        assert_eq!(run(version, rq, rs), ids);
    }

    /// An HTTP/1.0 response carrying the field to an HTTP/1.1 request is the
    /// recipient's faulty framing; to an HTTP/1.0 request it is the server's
    /// MUST NOT alone, not both.
    #[test]
    fn an_http_10_response_is_one_finding() {
        assert_eq!(
            run_with("HTTP/1.1", "HTTP/1.0", &[], &[TE]),
            ["transfer_encoding_version_conflicting"]
        );
        assert_eq!(
            run_with("HTTP/1.0", "HTTP/1.0", &[], &[TE]),
            ["transfer_encoding_version_forbidden"]
        );
    }
}
