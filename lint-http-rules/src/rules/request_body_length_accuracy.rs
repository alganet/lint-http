// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::content_length::{CONTENT_LENGTH_CONFLICTING, RFC_9112_6_2};
use crate::violations::ViolationDef;

pub struct RequestBodyLengthAccuracy;

/// The one defect this rule and its mirror both report. A declared length that
/// disagrees with the octets received is the same defect whichever end of the
/// exchange wrote it, so the id names `Content-Length` and neither the
/// direction nor the rule — and the `error` default the two rules had each
/// chosen for themselves is now stated once, where an operator can change it
/// for both at once.
///
/// The rule's other findings, where it has them, are about *whether* a length
/// may be declared at all rather than about it being wrong, and they belong to
/// the message-framing subject nothing has written yet.
static DECLARED: &[&ViolationDef] = &[&CONTENT_LENGTH_CONFLICTING];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9112_6_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9112",
    section: Some("6.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3",
    note: "Message body length — item 6 is what licenses this rule at all, and its condition is 'without Transfer-Encoding'; item 3 is why a message carrying both is measured by neither",
};
const RFC_9110_8_6: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.6"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6",
    note: "Where the field and its `1*DIGIT` grammar are actually defined — the syntax itself is `content_length_valid`'s subject, not this rule's",
};

impl RuleMeta for RequestBodyLengthAccuracy {
    fn id(&self) -> &'static str {
        "request_body_length_accuracy"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Checks that a request's `Content-Length` matches the number of body octets actually observed. RFC 9112 §6.2 makes that number the framing — \"the Content-Length field value provides the framing information necessary for determining where the data (and message) ends\" — and §6.3 says a recipient that does not receive that many octets \"MUST consider the message to be incomplete and close the connection\". A mismatch is that message.\n\n**Only when there is no `Transfer-Encoding`.** §6.3 licenses the comparison in exactly those terms: \"If a valid Content-Length header field is present *without Transfer-Encoding*, its decimal value defines the expected message body length in octets.\" When both fields are present the Transfer-Encoding overrides, and the declared length is a number the specification says to disregard — so this rule stays silent. Sending both is its own MUST NOT (§6.2) and `content_length_vs_transfer_encoding` reports it. **That is HTTP/1.x's.** HTTP/2 and HTTP/3 have no transfer codings, so there the field overrides nothing: it is forbidden, `no_connection_specific_fields` reports it, and the length is still the one the content is held to (RFC 9113 §8.1.1, RFC 9114 §4.1.2), so it is still compared.\n\n**Syntax belongs to another rule.** A `Content-Length` that is not a valid `1*DIGIT` — or whose field lines disagree, or which no integer can represent — leaves no number to compare, so this rule declines and `content_length_valid` reports it. That rule is also where §6.3's comma-list allowance lives: `Content-Length: 3, 3` is one value of three, not a malformed field.\n\n**What the comparison is against.** The recorded length counts the octets that streamed through with the transfer coding resolved and any `Content-Encoding` left encoded — which is what `Content-Length` counts too, so the two are directly comparable. Where no body was captured, nothing is claimed — and where the reading of one stopped before its end, nothing is claimed either. An upload the client abandoned leaves an incomplete message on the wire, which is §6.3's business with the recipient, and not a `Content-Length` the client declared wrongly, which is what this finding says; a partial count cannot be told from a genuinely short body, so the comparison declines. This is not the same condition as an over-limit capture, where only the retained prefix is short and the count stays exact."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9112_6_3, RFC_9112_6_2, RFC_9110_8_6]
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
                snippet: "POST /upload HTTP/1.1\nHost: example.com\nContent-Length: 3\n\nabc",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a comma list of equal values is one value)"),
                snippet: "POST /upload HTTP/1.1\nHost: example.com\nContent-Length: 3, 3\n\nabc",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(Transfer-Encoding overrides, so nothing here is measured)"),
                snippet: "POST /upload HTTP/1.1\nHost: example.com\nContent-Length: 10\nTransfer-Encoding: chunked\n\nabc",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the request is incomplete)"),
                snippet: "POST /upload HTTP/1.1\nHost: example.com\nContent-Length: 10\n\nabc",
            },
            // The published `Content-Length: abc` example was labelled
            // "(invalid Content-Length)" and is `content_length_valid`'s
            // finding, not this rule's -- it is gone rather than relabelled,
            // because this rule reports nothing for it.
        ]
    }
}

impl Rule for RequestBodyLengthAccuracy {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            let req = &tx.request;

            // This rule used to transcribe the whole `Content-Length` grammar
            // inline -- `1*DIGIT`, the u128 ceiling, the multiple-values-differ
            // check, the non-UTF8 branch -- and emit findings for each, with
            // message strings byte-identical to `content_length_valid`'s. That
            // rule owns the field's syntax, on both sides, and delegates to
            // `validate_content_length`. So every malformed value here produced two
            // identical findings for one defect.
            //
            // Worse, the copy had fallen behind the original. § 6.3 makes a
            // comma-separated list valid when every value parses and they all
            // agree, and says what such a message means; the helper implements
            // that, and the inline copy rejected `Content-Length: 5, 5` as an
            // invalid value.
            // cite(RFC 9112 § 6.3): "If a message is received without Transfer-Encoding and with an invalid Content-Length header field, then the message framing is invalid and the recipient MUST treat it as an unrecoverable error, unless the field value can be successfully parsed as a comma-separated list (Section 5.6.1 of [HTTP]), all values in the list are valid, and all values in the list are the same (in which case, the message is processed with that single value used as the Content-Length field value)."
            //
            // Nothing is re-quoted here on purpose. A syntax error means there is
            // no number to compare a body against, so this rule declines and
            // `content_length_valid` makes the report.
            // cite(RFC 9112 § 6.3): "The length of a message body is determined by one of the following (in order of precedence)"
            let declared =
                crate::helpers::content_length::validate_content_length(&req.headers).ok()??;

            // The sentence that licenses this entire rule carries a condition the
            // rule did not honour. § 6.3's sixth item is what makes a declared
            // length mean anything about a body -- and it applies only *without*
            // Transfer-Encoding:
            // cite(RFC 9112 § 6.3): "If a valid Content-Length header field is present without Transfer-Encoding, its decimal value defines the expected message body length in octets."
            //
            // When both are present, the number this rule was comparing is one the
            // specification says to disregard, and the body length comes from
            // decoding the transfer coding instead:
            // cite(RFC 9112 § 6.3): "If a message is received with both a Transfer-Encoding and a Content-Length header field, the Transfer-Encoding overrides the Content-Length."
            // cite(RFC 9112 § 6.3): "If a Transfer-Encoding header field is present and the chunked transfer coding (Section 7.1) is the final encoding, the message body length is determined by reading and decoding the chunked data until the transfer coding indicates the data is complete."
            //
            // So `Content-Length: 10` beside `Transfer-Encoding: chunked` and a
            // three-octet chunked body was reported as an inaccurate length, when
            // the length was never the operative one. The message is certainly
            // suspect -- § 6.3 calls it a possible smuggling attempt -- and
            // `content_length_vs_transfer_encoding` is the rule that says
            // so. This one has nothing left to measure.
            //
            // Presence is all that matters here, not what the field contains: the
            // overriding is unconditional on the transfer coding being valid or
            // even parseable. § 6.2 states the condition from the other end, and
            // makes sending both a MUST NOT in its own right -- which is
            // `content_length_vs_transfer_encoding`'s finding, not this
            // rule's.
            // cite(RFC 9112 § 6.2): "When a message does not have a Transfer-Encoding header field, a Content-Length header field (Section 8.6 of [HTTP]) can provide the anticipated size, as a decimal number of octets, for potential content."
            // cite(RFC 9112 § 6.2): "A sender MUST NOT send a Content-Length header field in any message that contains a Transfer-Encoding header field."
            //
            // § 6.3 is HTTP/1.1's, and so is the field that overrides. HTTP/2 and
            // HTTP/3 have no transfer codings: the field is forbidden there, and
            // `no_connection_specific_fields` reports it, while the length is the
            // one the content is held to and a disagreement makes the message
            // malformed. So on those versions a `Transfer-Encoding` overrides
            // nothing and the comparison below is still owed.
            // cite(RFC 9113 § 8.1.1): "A request or response is also malformed if the value of a content-length header field does not equal the sum of the DATA frame payload lengths that form the content, unless the message is defined as having no content."
            // cite(RFC 9114 § 4.1.2): "A request or response that is defined as having content when it contains a Content-Length header field (Section 8.6 of [HTTP]) is malformed if the value of the Content-Length header field does not equal the sum of the DATA frame lengths received."
            if req.headers.contains_key(hyper::header::TRANSFER_ENCODING)
                && !matches!(crate::http_version::major(&req.version), Some(2 | 3))
            {
                return None;
            }

            // The comparison itself. What makes a difference worth reporting is not
            // arithmetic: § 6.2 says this number is the framing, and § 6.3 says a
            // recipient that does not receive that many octets has an incomplete
            // message on its hands and must close the connection. A request whose
            // declared length does not match the octets that arrived is one of
            // those, whichever way the difference runs.
            // cite(RFC 9112 § 6.2): "For messages that do include content, the Content-Length field value provides the framing information necessary for determining where the data (and message) ends."
            // cite(RFC 9112 § 6.3): "If the sender closes the connection or the recipient times out before the indicated number of octets are received, the recipient MUST consider the message to be incomplete and close the connection."
            //
            // `body_length` counts the octets that streamed through, with the
            // transfer coding already resolved and any `Content-Encoding` left
            // alone -- which is the same thing `Content-Length` counts, so the two
            // are comparable as they stand. It is `None` when nothing was captured,
            // and then there is nothing to compare.
            //
            // `request_body_over_limit` is deliberately *not* consulted, and that
            // was checked rather than assumed. It reads like a reason to distrust
            // the length -- a truncated capture -- but neither producer makes it
            // one: the streaming path counts every octet that passes and truncates
            // only the retained prefix, so the total stays exact; the one buffered
            // path records no body at all when it rejects an over-limit request, so
            // the length is `None` and this rule has already declined. Skipping on
            // the flag would lose real findings and prevent none.
            // cite(RFC 9110 § 8.6): "The "Content-Length" header field indicates the associated representation's data length as a decimal non-negative integer number of octets."
            //
            // What `request_body_over_limit` is not, `body_interrupted` is. It
            // does not say the retained prefix is short while the count stays
            // exact; it says the counting itself stopped early, because the
            // upload was abandoned or the stream failed part-way. A client that
            // declared 4000 octets and was cut off after 1700 has an incomplete
            // message on the wire, which § 6.3 addresses to the recipient, and
            // not a `Content-Length` it declared wrongly, which is what this
            // finding says. With no way to tell those apart from a partial
            // count, the comparison declines.
            //
            // **Only where the count fell short, though.** An interruption
            // stops the counting; it cannot add to it. The octets already
            // counted arrived, so a count that has passed the declared length
            // is decided by what it holds however the upload ended, and only a
            // count still under it is the undecidable case above.
            //
            // The direction matters most here, on the side § 8.6 addresses to
            // an intermediary: a request body that outruns its own framing is
            // read by the next hop as a second request, which is where this
            // becomes smuggling rather than an accounting error. Declining on
            // the flag alone hid exactly that, and the two conditions are not
            // independent: overrunning a declared length is one of the ways a
            // stream errors, and an errored stream is what sets the flag, so
            // the guard was likeliest to engage on the very messages the
            // finding is for.
            if let Some(body_len) = req.body_length {
                let counted = u128::from(body_len);
                if req.body_interrupted && counted <= declared {
                    return None;
                }
                if declared != counted {
                    return Some(ctx.report_with(
                        &CONTENT_LENGTH_CONFLICTING,
                        // The side is named, and it is not decoration: the
                        // other direction's rule reports the same defect id
                        // with the same wording, so a transaction whose request
                        // and response were both wrong by the same numbers
                        // produced two findings an operator could not tell
                        // apart. A message is what a report *is*; two of them
                        // saying the identical thing about different halves of
                        // one exchange is a defect of this rule and not of
                        // whatever reads the output.
                        //
                        // An interrupted count is quoted as the lower bound it
                        // is, because that is what carries the finding: the
                        // report would otherwise offer a total the reading
                        // never established, and an operator checking it
                        // against the client would find more octets than the
                        // number here and read the finding as wrong.
                        if req.body_interrupted {
                            format!(
                                "Request Content-Length ({declared}) is shorter than the \
                                 {counted} body octets that had already arrived when the \
                                 transfer was interrupted"
                            )
                        } else {
                            format!(
                                "Request Content-Length ({declared}) does not match captured \
                                 body bytes ({counted}){}",
                                crate::helpers::content_length::mismatch_cost(declared, counted)
                            )
                        },
                    ));
                }
            }

            None
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &RequestBodyLengthAccuracy;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[test]
    fn matching_content_length_and_body_no_violation() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request = crate::http_transaction::RequestInfo {
            method: "POST".into(),
            uri: "http://example/".into(),
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[("content-length", "3")]),
            body_length: Some(3),
            body_interrupted: false,
            trailers: None,
        };

        let rule = RequestBodyLengthAccuracy;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    /// An upload the client abandoned, and the same upload read to its end. The
    /// numbers are identical; only the flag differs, and only one of them is a
    /// statement about the `Content-Length` the client declared.
    #[test]
    fn an_abandoned_upload_is_not_a_misdeclared_length() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request = crate::http_transaction::RequestInfo {
            method: "POST".into(),
            uri: "http://example/".into(),
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[("content-length", "4000")]),
            body_length: Some(1700),
            body_interrupted: false,
            trailers: None,
        };

        let rule = RequestBodyLengthAccuracy;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let hist = crate::transaction_history::TransactionHistory::empty();

        let v = crate::test_helpers::run_rule(&rule, &tx, &hist, &cfg)
            .expect("a complete short body is a real conflict");
        assert_eq!(v.violation, "content_length_conflicting");

        tx.request.body_interrupted = true;
        assert!(
            crate::test_helpers::run_rule(&rule, &tx, &hist, &cfg).is_none(),
            "a count that stopped where the reading stopped says nothing about \
             the sender's Content-Length"
        );
    }

    /// The other direction of the same flag. An interruption stops the
    /// counting and cannot add to it, so a count already past the declaration
    /// is decided by the octets it holds -- which is the half a next hop reads
    /// as a second request.
    #[test]
    fn an_interrupted_upload_still_decides_an_overrun() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request = crate::http_transaction::RequestInfo {
            method: "POST".into(),
            uri: "http://example/".into(),
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[("content-length", "10")]),
            body_length: Some(5000),
            body_interrupted: true,
            trailers: None,
        };

        let rule = RequestBodyLengthAccuracy;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a count past the declaration is decided");
        assert_eq!(v.violation, "content_length_conflicting");
        // The count is quoted as the lower bound it is, not as a total.
        assert!(v.message.contains("already arrived"), "{}", v.message);
    }

    #[test]
    fn mismatching_content_length_and_body_reports_violation() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request = crate::http_transaction::RequestInfo {
            method: "POST".into(),
            uri: "http://example/".into(),
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[("content-length", "10")]),
            body_length: Some(3),
            body_interrupted: false,
            trailers: None,
        };

        let rule = RequestBodyLengthAccuracy;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("Content-Length"));
    }

    #[test]
    fn no_content_length_present_no_violation() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request = crate::http_transaction::RequestInfo {
            method: "POST".into(),
            uri: "http://example/".into(),
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[]),
            body_length: Some(5),
            body_interrupted: false,
            trailers: None,
        };

        let rule = RequestBodyLengthAccuracy;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn content_length_present_but_no_captured_body_no_violation() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request = crate::http_transaction::RequestInfo {
            method: "POST".into(),
            uri: "http://example/".into(),
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[("content-length", "3")]),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        };

        let rule = RequestBodyLengthAccuracy;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn multiple_identical_content_length_headers_no_violation() {
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        use hyper::header::HeaderValue;
        hm.append("content-length", HeaderValue::from_static("10"));
        hm.append("content-length", HeaderValue::from_static("10"));
        tx.request = crate::http_transaction::RequestInfo {
            method: "POST".into(),
            uri: "http://example/".into(),
            version: "HTTP/1.1".into(),
            headers: hm,
            body_length: Some(10),
            body_interrupted: false,
            trailers: None,
        };

        let rule = RequestBodyLengthAccuracy;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn whitespace_in_content_length_is_accepted() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request = crate::http_transaction::RequestInfo {
            method: "POST".into(),
            uri: "http://example/".into(),
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[("content-length", "  3  ")]),
            body_length: Some(3),
            body_interrupted: false,
            trailers: None,
        };

        let rule = RequestBodyLengthAccuracy;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    fn req_with(
        headers: &[(&str, &str)],
        body_length: Option<u64>,
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request = crate::http_transaction::RequestInfo {
            method: "POST".into(),
            uri: "http://example/".into(),
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(headers),
            body_length,
            body_interrupted: false,
            trailers: None,
        };
        tx
    }

    fn run(tx: &crate::http_transaction::HttpTransaction) -> Option<crate::lint::Violation> {
        let rule = RequestBodyLengthAccuracy;
        crate::test_helpers::run_rule(
            &rule,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
    }

    /// Every published snippet is run through the rule, with the body length
    /// taken from the snippet's own body rather than asserted separately --
    /// which is the only way these examples mean anything, since the whole
    /// finding is a comparison between the two.
    ///
    /// One of the three used to be `Content-Length: abc`, labelled "(invalid
    /// Content-Length)". That is `content_length_valid`'s finding, and this
    /// rule now reports nothing for it, so it is gone rather than relabelled.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = RequestBodyLengthAccuracy;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);

        for ex in rule.examples() {
            let (head, body) = ex
                .snippet
                .split_once("\n\n")
                .unwrap_or_else(|| panic!("example has no body: {:?}", ex.snippet));
            let pairs: Vec<(&str, &str)> = head
                .lines()
                .skip(1)
                .map(|l| {
                    l.split_once(": ")
                        .unwrap_or_else(|| panic!("not a header line: {l:?}"))
                })
                .collect();

            let mut tx = crate::test_helpers::make_test_transaction();
            tx.request.method = "POST".into();
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&pairs);
            // The snippets show the body as it appears on the wire. For the
            // chunked example that is not the decoded length, but that example
            // is never measured -- the Transfer-Encoding sees to it.
            tx.request.body_length = Some(body.len() as u64);

            let found = crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            );
            match ex.compliance {
                Compliance::Compliant => assert!(
                    found.is_none(),
                    "rule rejects its Compliant example {:?}: {found:?}",
                    ex.snippet
                ),
                Compliance::NonCompliant => {
                    let found = found.unwrap_or_else(|| {
                        panic!("rule accepts its NonCompliant example {:?}", ex.snippet)
                    });
                    assert!(
                        found.message.contains("does not match captured body bytes"),
                        "{found:?}"
                    );
                }
            }
        }
    }

    /// § 6.3's sixth item -- the sentence that gives a declared length any
    /// bearing on a body -- applies only *without* Transfer-Encoding. With one
    /// present, the Transfer-Encoding overrides and the number this rule
    /// compares is one the specification says to disregard. The message is
    /// still suspect, and `content_length_vs_transfer_encoding` is the
    /// rule that says so.
    #[rstest]
    #[case("chunked")]
    #[case("gzip, chunked")]
    // Presence is what overrides, not validity: a transfer coding this rule
    // could make nothing of still displaces the Content-Length.
    #[case("nonsense")]
    #[case("")]
    fn transfer_encoding_overrides_and_leaves_nothing_to_measure(#[case] te: &str) {
        let tx = req_with(
            &[("content-length", "10"), ("transfer-encoding", te)],
            Some(3),
        );
        assert!(
            run(&tx).is_none(),
            "Transfer-Encoding: {te:?} overrides the Content-Length"
        );
    }

    /// On a version with no transfer codings the field overrides nothing. It is
    /// forbidden there, which is another rule's finding, and the length is the
    /// one the content is held to.
    #[rstest]
    #[case("HTTP/2.0")]
    #[case("HTTP/3.0")]
    fn a_version_with_no_transfer_codings_still_has_its_length_measured(#[case] version: &str) {
        let mut tx = req_with(
            &[("content-length", "10"), ("transfer-encoding", "chunked")],
            Some(3),
        );
        tx.request.version = version.into();
        let v = run(&tx).expect("a length the content does not match");
        assert_eq!(v.violation, "content_length_conflicting");
    }

    /// Without one, the comparison is exactly what § 6.3 licenses.
    #[test]
    fn without_transfer_encoding_the_comparison_stands() {
        let tx = req_with(&[("content-length", "10")], Some(3));
        assert!(run(&tx).is_some_and(|v| v.message.contains("does not match")));
    }

    /// A malformed value leaves no number to compare a body against, so this
    /// rule declines and `content_length_valid` -- which owns the field's
    /// syntax on both sides and reports these with the same message strings --
    /// makes the report. These five used to be duplicated here.
    #[rstest]
    #[case("abc")]
    #[case("+1")]
    #[case("")]
    #[case("340282366920938463463374607431768211456")]
    fn a_malformed_value_is_left_to_the_rule_that_owns_the_syntax(#[case] cl: &str) {
        let tx = req_with(&[("content-length", cl)], Some(3));
        assert!(run(&tx).is_none(), "{cl:?} is the syntax rule's finding");
    }

    /// The same, for values that disagree across field lines.
    #[test]
    fn values_that_disagree_are_left_to_the_syntax_rule() {
        use hyper::header::HeaderValue;
        let mut tx = req_with(&[], Some(10));
        let mut hm = hyper::HeaderMap::new();
        hm.append("content-length", HeaderValue::from_static("10"));
        hm.append("content-length", HeaderValue::from_static("20"));
        tx.request.headers = hm;
        assert!(run(&tx).is_none());
    }

    /// A value the sending side never wrote as a violation: § 6.3 makes a
    /// comma-separated list valid when every value parses and they all agree,
    /// and says the message is processed with that single value. The inline
    /// copy of the grammar rejected this; the helper has always accepted it.
    #[rstest]
    #[case("3, 3", Some(3), false)]
    #[case("3, 3", Some(4), true)]
    fn a_comma_list_of_equal_values_is_one_value(
        #[case] cl: &str,
        #[case] body: Option<u64>,
        #[case] expect: bool,
    ) {
        let tx = req_with(&[("content-length", cl)], body);
        assert_eq!(run(&tx).is_some(), expect, "{cl:?} vs {body:?}");
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "request_body_length_accuracy");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// The mirror rule reports the same id for the same defect, and at the
    /// same level — which is now a property of one def rather than of two
    /// configuration examples that happened to agree. The severity is `error`
    /// where nearly everything else in the catalogue defaults to `warn`,
    /// because the value is what a recipient frames the message with.
    #[test]
    fn both_directions_report_one_id_at_one_level() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = "POST".into();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-length", "5")]);
        tx.request.body_length = Some(9);
        let found = crate::test_helpers::run_rule(
            &RequestBodyLengthAccuracy,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "request_body_length_accuracy",
            ]),
        )
        .expect("a finding");
        assert_eq!(found.violation, "content_length_conflicting");
        assert_eq!(found.severity, crate::lint::Severity::Error);
        assert_eq!(
            crate::rules::response_body_length_accuracy::ResponseBodyLengthAccuracy
                .violations()
                .first()
                .map(|d| d.id),
            Some("content_length_conflicting"),
        );
    }
}
