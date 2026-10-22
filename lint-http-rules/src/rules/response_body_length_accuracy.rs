// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::content_length::{CONTENT_LENGTH_CONFLICTING, RFC_9112_6_2};
use crate::violations::method::{METHOD_HEAD_CONTENT_FORBIDDEN, RFC_9110_9_3_2};
use crate::violations::ViolationDef;

pub struct ResponseBodyLengthAccuracy;

/// The one defect this rule and its mirror both report. A declared length that
/// disagrees with the octets received is the same defect whichever end of the
/// exchange wrote it, so the id names `Content-Length` and neither the
/// direction nor the rule — and the `error` default the two rules had each
/// chosen for themselves is now stated once, where an operator can change it
/// for both at once.
///
/// **The rule's other finding is about *whether* a body may be there at all
/// rather than about the length being wrong, and it is the method's.** § 9.3.2
/// defines `HEAD` as identical to `GET` except that the server MUST NOT send
/// content, so a response to one carrying octets breaks the method's own
/// definition — whatever its status code, which is exactly what the sibling
/// rule reading `1xx`, `204` and `304` cannot see.
static DECLARED: &[&ViolationDef] = &[&CONTENT_LENGTH_CONFLICTING, &METHOD_HEAD_CONTENT_FORBIDDEN];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9112_6_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9112",
    section: Some("6.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3",
    note: "Message body length, in precedence order — this rule is item 6, and items 1, 2 and 3 are why most responses are exempt rather than checked",
};
const RFC_9110_8_6: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.6"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6",
    note: "Content-Length: the field, its grammar, the MUSTs that make a HEAD or 304 response's value describe a body it did not send, and the MUST NOT against forwarding a value known to be incorrect — this rule's reason to exist",
};

impl RuleMeta for ResponseBodyLengthAccuracy {
    fn id(&self) -> &'static str {
        "response_body_length_accuracy"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Checks that a response's `Content-Length` matches the number of body octets actually observed. RFC 9112 §6.2 makes that value the framing — \"necessary for determining where the data (and message) ends\" — and RFC 9110 §8.6 says why a proxy in particular must care: \"a sender MUST NOT forward a message with a Content-Length header field value that is known to be incorrect\". A length that disagrees with the framing is how response splitting reaches the next hop.\n\n**RFC 9112 §6.3 lists eight ways a body length is determined, in precedence order, and this rule is item 6.** The items above it are the reason most of what follows is an exemption rather than a check:\n\n- *Item 1* — a response to `HEAD`, and any `1xx`, `204` or `304`, ends at the blank line \"regardless of the header fields present\". Its `Content-Length` describes a body that was deliberately not sent: §8.6 requires, in a MUST, that a HEAD response's value equal what a `GET` would have returned, and a 304's equal what a `200` would have. Comparing either against zero captured octets reports a conforming response, so these are not measured here. Whether the value matches what a GET *would* have returned needs two transactions; `head_response_headers_match_get` has them. What item 1 *does* say about these is checkable and is checked: there must be no body at all, so a `204` that answered with content is reported for the body's existence rather than for any mismatch. Nothing else looks — the rule covering these statuses reads the header fields that advertise a body, not the body.\n- *Item 2* — a `2xx` to `CONNECT` becomes a tunnel, and a client \"MUST ignore any Content-Length or Transfer-Encoding header fields received in such a message\".\n- *Item 3* — when `Transfer-Encoding` is also present it overrides, so the declared length is disregarded. Carrying both is its own MUST NOT (§6.2) and `content_length_vs_transfer_encoding` reports it. That is HTTP/1.x's: HTTP/2 and HTTP/3 have no transfer codings, the field is forbidden there and `no_connection_specific_fields` reports it, and a length that disagrees with the content makes the message malformed (RFC 9113 §8.1.1, RFC 9114 §4.1.2) — so on those versions the length is still compared.\n- *Item 8* — a response with no declared length is close-delimited; there is nothing to compare.\n\n**Syntax belongs to another rule.** A value that is not `1*DIGIT`, or whose field lines disagree, leaves no number to compare, so this rule declines and `content_length_valid` reports it. That rule also implements §6.3's allowance for `Content-Length: 42, 42` — a comma list of equal values is one value, not a malformed field.\n\n**What the comparison is against.** The recorded length counts octets that streamed through with the transfer coding resolved and any `Content-Encoding` left encoded — which is what `Content-Length` counts. Where no body was captured, nothing is claimed — and where the reading of one stopped before its end, nothing is claimed either. A client that abandons a download leaves a count of the octets that arrived rather than a measure of the body, and the shortfall is the reading's, not the sender's; a partial count cannot be told from a genuinely short body, so the comparison declines. This is not the same condition as an over-limit capture, where only the retained prefix is short and the count stays exact."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9112_6_3, RFC_9110_8_6, RFC_9112_6_2, RFC_9110_9_3_2]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "GET /x HTTP/1.1\n\nHTTP/1.1 200 OK\nContent-Length: 3\n\nabc",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a HEAD response declares what a GET would have returned)"),
                snippet: "HEAD /large.iso HTTP/1.1\n\nHTTP/1.1 200 OK\nContent-Length: 1048576\n\n",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(304 declares what a 200 would have returned)"),
                snippet: "GET /x HTTP/1.1\n\nHTTP/1.1 304 Not Modified\nContent-Length: 1024\n\n",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(Transfer-Encoding overrides, so nothing here is measured)"),
                snippet: "GET /x HTTP/1.1\n\nHTTP/1.1 200 OK\nContent-Length: 10\nTransfer-Encoding: chunked\n\nabc",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the response is incomplete, and must not be forwarded)"),
                snippet: "GET /x HTTP/1.1\n\nHTTP/1.1 200 OK\nContent-Length: 10\n\nabc",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a HEAD response must send no content, and nothing here declares a length to notice it by)"),
                snippet: "HEAD /x HTTP/1.1\n\nHTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\nabc",
            },
        ]
    }
}

impl Rule for ResponseBodyLengthAccuracy {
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

            // § 9.3.2's MUST NOT is about *content*, and this is the only
            // question in this rule that no declared length takes part in --
            // which is why it is asked here, above the one that does. It used to
            // sit below, inside the `head_request || bodiless_status` arm, and
            // the `?` on the declared length above it meant a response whose
            // framing came from anywhere else was never asked at all: 49 of the
            // 127 HEAD responses on the wire this was measured against carry no
            // `Content-Length`, and over HTTP/2 and HTTP/3 content arrives in
            // DATA frames with no framing field in the message at all. A
            // response that sent content and declared nothing read exactly like
            // one that sent none.
            //
            // Compared exactly. `Head` is not HEAD, so a folded match would
            // forbid a body the request was entitled to.
            // cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
            // cite(RFC 9110 § 9.3.2): "The HEAD method is identical to GET except that the server MUST NOT send content in the response."
            //
            // The three statuses are not read here. `no_body_for_1xx_204_304`
            // reads the same octets for them and reads them without a declared
            // length either, so keeping both would be two findings for one
            // defect; what is left here is the half its status gate cannot
            // reach, a response to HEAD carrying octets whatever its status.
            if tx.request.method == "HEAD" && resp.body_length.is_some_and(|n| n > 0) {
                return Some(ctx.report_with(
                    &METHOD_HEAD_CONTENT_FORBIDDEN,
                    format!(
                        "A {} response to HEAD cannot contain a message body, but {} body \
                         octets were received",
                        resp.status,
                        resp.body_length.unwrap_or(0)
                    ),
                ));
            }

            // The whole `Content-Length` grammar used to be transcribed here --
            // `1*DIGIT`, the u128 ceiling, the multiple-values-differ check, the
            // non-UTF8 branch -- with message strings byte-identical to
            // `content_length_valid`'s, which owns the field's syntax on both
            // sides. Two identical findings for one defect, and a copy that had
            // stopped receiving the owner's fixes: it rejected `Content-Length:
            // 3, 3`, which § 6.3 makes valid. The request-side twin of this rule
            // carried the same two problems.
            //
            // Nothing is re-quoted. A syntax error leaves no number to compare, so
            // this rule declines and the syntax rule reports.
            // cite(RFC 9112 § 6.3): "The length of a message body is determined by one of the following (in order of precedence)"
            let declared =
                crate::helpers::content_length::validate_content_length(&resp.headers).ok()??;

            // § 6.3's list is in precedence order, and the first two items are
            // about responses that cannot carry a body at all. This rule started at
            // item 6 and never read up.
            //
            // Item 1: a response to HEAD, and any 1xx, 204 or 304, ends at the
            // blank line -- "regardless of the header fields present". So the
            // captured length is zero by construction, and comparing a declared
            // length against it measures nothing.
            // cite(RFC 9112 § 6.3): "Any response to a HEAD request and any response with a 1xx (Informational), 204 (No Content), or 304 (Not Modified) status code is always terminated by the first empty line after the header fields, regardless of the header fields present in the message, and thus cannot contain a message body or trailer section."
            //
            // The Content-Length is not wrong in such a response -- it is
            // *deliberately* the length of a body that was not sent, and RFC 9110
            // makes that its defined meaning, twice, in a MUST:
            // cite(RFC 9110 § 8.6): "A server MAY send a Content-Length header field in a response to a HEAD request (Section 9.3.2); a server MUST NOT send Content-Length in such a response unless its field value equals the decimal number of octets that would have been sent in the content of a response if the same request had used the GET method."
            // cite(RFC 9110 § 8.6): "A server MAY send a Content-Length header field in a 304 (Not Modified) response to a conditional GET request (Section 15.4.5); a server MUST NOT send Content-Length in such a response unless its field value equals the decimal number of octets that would have been sent in the content of a 200 (OK) response to the same request."
            //
            // So the rule was reporting
            //
            //     HEAD /large.iso
            //     HTTP/1.1 200 OK
            //     Content-Length: 1048576
            //
            // -- a response conforming to a MUST -- for every HEAD of a non-empty
            // resource. § 9.3.2 asks servers to answer HEAD with the same fields
            // they would send for GET, so this is the common case, not a corner.
            // cite(RFC 9110 § 9.3.2): "The server SHOULD send the same header fields in response to a HEAD request as it would have sent if the request method had been GET."
            //
            // Whether the declared length matches what a GET *would* have returned
            // is the real requirement, and nothing in one transaction can answer
            // it: the octets it describes were never sent. `head_response_headers_match_get`
            // is the rule with two transactions to compare.
            //
            // Compared exactly: `Head` is not HEAD, so a folded match would
            // excuse a length disagreement the response owes an answer for.
            // The other half of what this comparison used to decide -- whether
            // carrying octets is forbidden -- is asked above, where no declared
            // length gates it.
            // cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
            if tx.request.method == "HEAD"
                || (100..200).contains(&resp.status)
                || resp.status == 204
                || resp.status == 304
            {
                return None;
            }

            // Item 2: a 2xx to CONNECT turns the connection into a tunnel, and what
            // follows the header section is tunnelled octets rather than content.
            // The field is to be ignored outright.
            // cite(RFC 9112 § 6.3): "Any 2xx (Successful) response to a CONNECT request implies that the connection will become a tunnel immediately after the empty line that concludes the header fields."
            // cite(RFC 9112 § 6.3): "A client MUST ignore any Content-Length or Transfer-Encoding header fields received in such a message."
            //
            // **What this decline does not say, and used to be read as saying.**
            // Both sentences quoted here bind the *recipient*, and they answer
            // only whether a length can be measured against octets that are not
            // content. Whether the server was entitled to write the field at all
            // is a different sentence with a different subject — RFC 9110
            // § 9.3.6's "A server MUST NOT send any Transfer-Encoding or
            // Content-Length header fields in a 2xx (Successful) response to
            // CONNECT" — and for as long as this was the only rule reading the
            // shape, that MUST NOT had no reader anywhere and a `200 Connection
            // Established` carrying a `Content-Length` drew nothing at all. It is
            // `connect_response_framing_valid`'s finding now, so the silence here
            // is this rule declining a measurement rather than the catalogue
            // having nothing to say about the message.
            //
            // Compared exactly: no tunnel is established by a method token
            // nobody defined, so a `Connect` answered `200` with a wrong
            // `Content-Length` has a length disagreement to report.
            // cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
            if tx.request.method == "CONNECT" && (200..300).contains(&resp.status) {
                return None;
            }

            // Item 3, and then item 6 -- the sentence that licenses the comparison
            // at all, whose condition is "without Transfer-Encoding". With one
            // present the declared length is a number the specification says to
            // disregard, and the body length comes from decoding the transfer
            // coding instead, which is what the captured count already reflects.
            // cite(RFC 9112 § 6.3): "If a message is received with both a Transfer-Encoding and a Content-Length header field, the Transfer-Encoding overrides the Content-Length."
            // cite(RFC 9112 § 6.3): "If a valid Content-Length header field is present without Transfer-Encoding, its decimal value defines the expected message body length in octets."
            //
            // Carrying both is its own MUST NOT and its own rule's finding;
            // presence is what overrides, not validity.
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
            if resp.headers.contains_key(hyper::header::TRANSFER_ENCODING)
                && !matches!(crate::http_version::major(&resp.version), Some(2 | 3))
            {
                return None;
            }

            // What is left is item 6's case, and § 8.6 says why a difference in it
            // is worth reporting rather than merely noting: this proxy is an
            // intermediary, and forwarding such a message is how a length
            // disagreement becomes a response-splitting bug downstream.
            // cite(RFC 9110 § 8.6): "As a result, a sender MUST NOT forward a message with a Content-Length header field value that is known to be incorrect."
            // cite(RFC 9112 § 6.2): "For messages that do include content, the Content-Length field value provides the framing information necessary for determining where the data (and message) ends."
            //
            // A response with neither field is close-delimited and declares no
            // length, so there is nothing to check and the early return above has
            // already happened.
            // cite(RFC 9112 § 6.3): "Otherwise, this is a response message without a declared message body length, so the message body length is determined by the number of octets received prior to the server closing the connection."
            //
            // `body_length` counts the octets that streamed through with the
            // transfer coding resolved and any `Content-Encoding` left encoded,
            // which is what `Content-Length` counts too.
            // cite(RFC 9110 § 8.6): "The "Content-Length" header field indicates the associated representation's data length as a decimal non-negative integer number of octets."
            //
            // It counts them only as far as the reading got, though, and that is
            // the condition this comparison rests on. When the client abandons a
            // download the tee stops counting where the reading stopped, and the
            // shortfall that leaves behind is the reading's, not the sender's:
            // `Content-Length: 4000000` against 1700000 counted octets said the
            // origin had misdeclared a message it had framed correctly and was
            // still sending. The finding named the wrong party at the catalogue's
            // highest severity, and it named it on the most ordinary event a
            // proxy sees -- every image a browser cancels, every navigation away
            // from a page still loading.
            //
            // A partial count cannot distinguish the two cases, so there is no
            // comparison left to make and this declines. The sentence quoted at
            // the report is about a sender forwarding a length it knows to be
            // wrong; nothing here knows that.
            //
            // **Which holds in one direction only, and the flag alone does not
            // say which.** An interruption stops the counting; it cannot add to
            // it. So a count that fell *short* of the declaration is the
            // undecidable case described above -- the missing octets may be
            // ones the origin was still sending -- while a count that has
            // already *passed* the declaration is decided by the octets it
            // holds. Those arrived. Nothing that ends a transfer un-sends them,
            // and a message whose body has already outrun its own framing is
            // misdeclared whatever happens next.
            //
            // Declining on the flag alone gave that half away, and gave away
            // the half § 8.6 is quoted for: a recipient that stops at the
            // declared length reads the surplus as the beginning of the next
            // message, which is where a length disagreement becomes a
            // response-splitting bug. The two conditions are not independent
            // either: overrunning a declared length is one of the ways a
            // stream errors, and an errored stream is what sets the flag, so
            // the guard was likeliest to engage on the very messages the
            // finding is for.
            if let Some(body_len) = resp.body_length {
                let counted = u128::from(body_len);
                if resp.body_interrupted && counted <= declared {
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
                        // against the origin would find more octets than the
                        // number here and read the finding as wrong.
                        if resp.body_interrupted {
                            format!(
                                "Response Content-Length ({declared}) is shorter than the \
                                 {counted} body octets that had already arrived when the \
                                 transfer was interrupted"
                            )
                        } else {
                            format!(
                                "Response Content-Length ({declared}) does not match captured \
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
static REGISTRATION: &dyn crate::rules::Rule = &ResponseBodyLengthAccuracy;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[test]
    fn matching_content_length_and_body_no_violation() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[("content-length", "3")]),
            body_length: Some(3),
            body_interrupted: false,
            trailers: None,
        });

        let rule = ResponseBodyLengthAccuracy;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn mismatching_content_length_and_body_reports_violation() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[("content-length", "10")]),
            body_length: Some(3),
            body_interrupted: false,
            trailers: None,
        });

        let rule = ResponseBodyLengthAccuracy;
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
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[]),
            body_length: Some(5),
            body_interrupted: false,
            trailers: None,
        });

        let rule = ResponseBodyLengthAccuracy;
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
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[("content-length", "3")]),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let rule = ResponseBodyLengthAccuracy;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn response_304_with_matching_content_length_no_violation() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(304, &[]);
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 304,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[("content-length", "0")]),
            body_length: Some(0),
            body_interrupted: false,
            trailers: None,
        });

        let rule = ResponseBodyLengthAccuracy;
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
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        use hyper::header::HeaderValue;
        hm.append("content-length", HeaderValue::from_static("3"));
        hm.append("content-length", HeaderValue::from_static("3"));
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hm,
            body_length: Some(3),
            body_interrupted: false,
            trailers: None,
        });

        let rule = ResponseBodyLengthAccuracy;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(
            v.is_none(),
            "identical multiple Content-Length headers should not be a violation"
        );
    }

    fn resp_with(
        status: u16,
        headers: &[(&str, &str)],
        body_length: Option<u64>,
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(headers),
            body_length,
            body_interrupted: false,
            trailers: None,
        });
        tx
    }

    /// The shortfall a client's own disconnect leaves behind. The origin framed
    /// the message correctly and was still sending it; the reading stopped. Both
    /// rows carry the identical numbers and differ only in whether the count
    /// reached the end of the body, which is the whole of what the flag says.
    #[test]
    fn an_interrupted_reading_is_not_a_misdeclared_length() {
        let mut tx = resp_with(200, &[("content-length", "4000000")], Some(1700000));

        // Read to the end, a count 2300000 octets short of the declaration is a
        // message whose framing does not add up, and saying so is the point of
        // the rule.
        let v = run(&tx).expect("a complete short body is a real conflict");
        assert_eq!(v.violation, "content_length_conflicting");

        // The same numbers, from a reading that never reached the body's end.
        tx.response.as_mut().expect("response").body_interrupted = true;
        assert!(
            run(&tx).is_none(),
            "a count that stopped where the reading stopped says nothing about \
             the sender's Content-Length"
        );
    }

    /// The other direction of the same flag, which the count's own reading
    /// decides: an interruption stops the counting, it cannot add to it, so
    /// octets already counted are octets that arrived.
    #[test]
    fn an_interrupted_reading_still_decides_an_overrun() {
        let mut tx = resp_with(200, &[("content-length", "10")], Some(5000));
        tx.response.as_mut().expect("response").body_interrupted = true;
        let v = run(&tx).expect("a count past the declaration is decided");
        assert_eq!(v.violation, "content_length_conflicting");
        // The count is quoted as the lower bound it is, not as a total.
        assert!(v.message.contains("already arrived"), "{}", v.message);
    }

    fn run(tx: &crate::http_transaction::HttpTransaction) -> Option<crate::lint::Violation> {
        let rule = ResponseBodyLengthAccuracy;
        crate::test_helpers::run_rule(
            &rule,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
    }

    /// Every published snippet is run through the rule. These now carry the
    /// request line as well, because three of the five exemptions depend on the
    /// request method and the old snippets showed only the response -- a HEAD
    /// example that does not say it is a HEAD cannot illustrate anything.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = ResponseBodyLengthAccuracy;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);

        for ex in rule.examples() {
            // request-line \n\n status-line \n headers \n\n body
            let (req_part, resp_part) = ex
                .snippet
                .split_once("\n\n")
                .unwrap_or_else(|| panic!("no request/response split: {:?}", ex.snippet));
            let method = req_part
                .split_whitespace()
                .next()
                .unwrap_or_else(|| panic!("no method: {req_part:?}"));
            let (head, body) = resp_part
                .split_once("\n\n")
                .unwrap_or_else(|| panic!("no header/body split: {resp_part:?}"));
            let mut lines = head.lines();
            let status_line = lines.next().expect("no status line");
            let status: u16 = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| panic!("no status: {status_line:?}"));
            let pairs: Vec<(&str, &str)> = lines
                .map(|l| {
                    l.split_once(": ")
                        .unwrap_or_else(|| panic!("not a header line: {l:?}"))
                })
                .collect();

            let mut tx = resp_with(status, &pairs, Some(body.len() as u64));
            tx.request.method = method.to_string();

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
                    // Which entry, and not merely that something fired. This
                    // assertion was one blanket message string, which was true
                    // for as long as the rule had exactly one non-compliant
                    // example -- so the second one to arrive failed here for
                    // drawing the *right* finding under the other of the two
                    // entries this rule declares. An example demonstrates one
                    // entry, and the rule's two are told apart by the same
                    // question the code asks: § 9.3.2 refuses octets in a
                    // response to HEAD whatever its length, and § 6.3 item 6
                    // measures a declared length against them anywhere else.
                    let expected = if method == "HEAD" {
                        "method_head_content_forbidden"
                    } else {
                        "content_length_conflicting"
                    };
                    assert_eq!(found.violation, expected, "{found:?}");
                }
            }
        }
    }

    /// § 6.3 item 6 licenses this comparison only "without Transfer-Encoding";
    /// item 3 says the Transfer-Encoding overrides. Presence is what overrides,
    /// not validity.
    #[rstest]
    #[case("chunked")]
    #[case("gzip, chunked")]
    #[case("nonsense")]
    #[case("")]
    fn transfer_encoding_overrides_and_leaves_nothing_to_measure(#[case] te: &str) {
        let tx = resp_with(
            200,
            &[("content-length", "10"), ("transfer-encoding", te)],
            Some(3),
        );
        assert!(run(&tx).is_none(), "Transfer-Encoding: {te:?} overrides");
    }

    /// On a version with no transfer codings the field overrides nothing. It is
    /// forbidden there, which is another rule's finding, and the length is the
    /// one the content is held to.
    #[rstest]
    #[case("HTTP/2.0")]
    #[case("HTTP/3.0")]
    fn a_version_with_no_transfer_codings_still_has_its_length_measured(#[case] version: &str) {
        let mut tx = resp_with(
            200,
            &[("content-length", "10"), ("transfer-encoding", "chunked")],
            Some(3),
        );
        tx.response.as_mut().expect("a response").version = version.into();
        let v = run(&tx).expect("a length the content does not match");
        assert_eq!(v.violation, "content_length_conflicting");
    }

    /// § 6.3 item 1: these responses end at the blank line "regardless of the
    /// header fields present", so the captured length is zero by construction.
    /// The declared length is not wrong -- RFC 9110 § 8.6 makes it, in a MUST,
    /// the size of the body a GET would have returned. Every HEAD of a
    /// non-empty resource was reported.
    #[rstest]
    #[case("HEAD", 200, "1048576")]
    #[case("HEAD", 200, "3")]
    #[case("GET", 304, "1024")]
    #[case("GET", 204, "1024")]
    #[case("GET", 100, "1024")]
    #[case("GET", 199, "1024")]
    fn a_response_that_cannot_carry_a_body_is_not_measured(
        #[case] method: &str,
        #[case] status: u16,
        #[case] cl: &str,
    ) {
        let mut tx = resp_with(status, &[("content-length", cl)], Some(0));
        tx.request.method = method.to_string();
        assert!(
            run(&tx).is_none(),
            "{method} -> {status} with Content-Length: {cl} declares a body it did not send"
        );
    }

    /// § 9.3.2's MUST NOT is about content, and a response frames content
    /// however it likes -- so the question must not wait on a `Content-Length`.
    /// It used to: the declared length was this closure's entry point and every
    /// test above supplies one, so the gate over-reached invisibly. **49 of the
    /// 127 HEAD responses on the counted wire carry no `Content-Length` at
    /// all**, and each of these rows is one of their shapes: chunked framing,
    /// close-delimited framing, and HTTP/2 or HTTP/3, where content arrives in
    /// DATA frames and the message names no framing field anywhere. A server
    /// that sent content in any of them read exactly like one that sent none.
    #[rstest]
    #[case::chunked(&[("transfer-encoding", "chunked")])]
    #[case::close_delimited(&[])]
    #[case::h2_data_frames(&[("content-type", "text/plain")])]
    fn a_head_response_that_sent_octets_is_reported_without_a_declared_length(
        #[case] headers: &[(&str, &str)],
    ) {
        let mut tx = resp_with(200, headers, Some(7));
        tx.request.method = "HEAD".into();
        let v = run(&tx).expect("a HEAD response carrying octets breaks § 9.3.2");
        assert_eq!(v.violation, "method_head_content_forbidden");
        assert!(v.message.contains("cannot contain a message body"), "{v:?}");
    }

    /// The other direction, and it is the one the hoist could have broken: a
    /// HEAD response that declares nothing and sent nothing is what every
    /// conformant HEAD of an empty resource looks like, and it must stay silent.
    /// A count that is absent is not a count of zero -- nothing was captured, so
    /// nothing is claimed either way.
    #[rstest]
    #[case(Some(0))]
    #[case(None)]
    fn a_head_response_with_no_octets_and_no_declared_length_is_silent(
        #[case] body_length: Option<u64>,
    ) {
        let mut tx = resp_with(200, &[], body_length);
        tx.request.method = "HEAD".into();
        assert!(run(&tx).is_none(), "body_length {body_length:?}");
    }

    /// Item 1 still says something checkable about a HEAD response: not that the
    /// declared length is wrong, but that there must be no body at all. This is
    /// the half of item 1 the sibling's status gate cannot reach.
    #[rstest]
    #[case(200)]
    #[case(404)]
    fn a_head_response_that_sent_octets_is_reported(#[case] status: u16) {
        let mut tx = resp_with(status, &[("content-length", "1024")], Some(7));
        tx.request.method = "HEAD".into();
        assert!(
            run(&tx).is_some_and(|v| v.message.contains("cannot contain a message body")),
            "HEAD -> {status} sent 7 octets"
        );
    }

    /// The method token is case-sensitive, and this one comparison decides two
    /// things at once, so folding it was wrong in both directions at the same
    /// site: a response to `Head` was excused the length comparison it owes,
    /// *and* was told it could carry no body. Neither is true of a request
    /// whose method nobody defined — it gets measured like any other.
    #[rstest]
    #[case("Head")]
    #[case("head")]
    fn a_method_spelled_in_another_case_is_not_head(#[case] method: &str) {
        let mut tx = resp_with(200, &[("content-length", "1024")], Some(7));
        tx.request.method = method.into();
        let found = run(&tx).expect("an undefined method carries a body like any other");
        assert!(
            found.message.contains("does not match"),
            "the length is measured rather than the body forbidden: {found:?}"
        );
    }

    /// The finding is the body's existence, not its size: a response whose
    /// captured octets happen to equal its declared length still has a body, and
    /// the message says so rather than reporting a match.
    #[test]
    fn the_finding_is_the_body_not_the_mismatch() {
        let mut tx = resp_with(200, &[("content-length", "7")], Some(7));
        tx.request.method = "HEAD".into();
        let v = run(&tx).expect("a HEAD response with 7 body octets has a body");
        assert!(v.message.contains("cannot contain a message body"), "{v:?}");
        assert!(!v.message.contains("does not match"), "{v:?}");
        // The method's entry and not the length's: § 9.3.2 is what refuses the
        // octets, and § 8.6 makes the `Content-Length` beside them conforming.
        assert_eq!(v.violation, "method_head_content_forbidden");
        assert_eq!(v.severity, crate::lint::Severity::Error);
    }

    /// The three statuses moved to the rule named for them, and the handover is
    /// checked by running it rather than by reading it: this rule declines, and
    /// the sibling reports -- including the case that has no `Content-Length` for
    /// this rule's entry point to have found in the first place.
    #[rstest]
    #[case(204, &[("content-length", "1024")][..])]
    #[case(304, &[("content-length", "1024")][..])]
    #[case(100, &[("content-length", "1024")][..])]
    #[case(204, &[][..])]
    #[case(304, &[("transfer-encoding", "chunked")][..])]
    fn the_three_statuses_are_reported_by_the_sibling_and_not_here(
        #[case] status: u16,
        #[case] headers: &[(&str, &str)],
    ) {
        let mut tx = resp_with(status, headers, Some(7));
        tx.request.method = "GET".into();
        assert!(run(&tx).is_none(), "{status} is not this rule's to report");

        let sibling = crate::rules::REGISTERED_RULES
            .iter()
            .find(|r| r.id() == "no_body_for_1xx_204_304")
            .expect("the sibling rule is registered");
        let found = crate::test_helpers::run_rule(
            *sibling,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[sibling.id()]),
        );
        assert!(
            found.is_some_and(|v| v.message.contains("content octets")),
            "{status} sent 7 octets and nothing reported it"
        );
    }

    /// § 6.3 item 2: the octets after a tunnelling 2xx are not content, and the
    /// field is to be ignored outright.
    #[rstest]
    #[case(200)]
    #[case(299)]
    fn a_tunnelling_connect_response_is_not_measured(#[case] status: u16) {
        let mut tx = resp_with(status, &[("content-length", "10")], Some(0));
        tx.request.method = "CONNECT".into();
        assert!(run(&tx).is_none());
    }

    /// The exemptions are bounded: an ordinary GET still gets measured, and a
    /// CONNECT that did not tunnel is an ordinary response.
    #[rstest]
    #[case("GET", 200)]
    #[case("CONNECT", 405)]
    #[case("GET", 404)]
    // The method token is case-sensitive, so `Connect` establishes no tunnel
    // and its 2xx is an ordinary response with a length to measure. This is the
    // decline that a folded comparison excused.
    #[case("Connect", 200)]
    #[case("connect", 299)]
    fn ordinary_responses_are_still_measured(#[case] method: &str, #[case] status: u16) {
        let mut tx = resp_with(status, &[("content-length", "10")], Some(3));
        tx.request.method = method.to_string();
        assert!(run(&tx).is_some_and(|v| v.message.contains("does not match")));
    }

    /// A malformed value leaves no number to compare, so this rule declines and
    /// `content_length_valid` -- which owns the field's syntax and reports
    /// these with the same message strings -- makes the report. Six tests here
    /// used to assert the duplicates.
    #[rstest]
    #[case("abc")]
    #[case("+1")]
    #[case("")]
    #[case("340282366920938463463374607431768211456")]
    fn a_malformed_value_is_left_to_the_rule_that_owns_the_syntax(#[case] cl: &str) {
        assert!(run(&resp_with(200, &[("content-length", cl)], Some(3))).is_none());
    }

    #[test]
    fn values_that_disagree_are_left_to_the_syntax_rule() {
        use hyper::header::HeaderValue;
        let mut tx = resp_with(200, &[], Some(10));
        let mut hm = hyper::HeaderMap::new();
        hm.append("content-length", HeaderValue::from_static("10"));
        hm.append("content-length", HeaderValue::from_static("20"));
        tx.response.as_mut().unwrap().headers = hm;
        assert!(run(&tx).is_none());
    }

    /// § 6.3 makes a comma-separated list of equal values one value, and RFC
    /// 9110 § 8.6 names `Content-Length: 42, 42` as the case it is thinking of.
    /// The inline copy of the grammar rejected it.
    #[rstest]
    #[case("3, 3", Some(3), false)]
    #[case("3, 3", Some(4), true)]
    fn a_comma_list_of_equal_values_is_one_value(
        #[case] cl: &str,
        #[case] body: Option<u64>,
        #[case] expect: bool,
    ) {
        assert_eq!(
            run(&resp_with(200, &[("content-length", cl)], body)).is_some(),
            expect
        );
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "response_body_length_accuracy");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
