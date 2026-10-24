// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::status::{RFC_9110_15_3_1, STATUS_200_AMBIGUOUS};
use crate::violations::ViolationDef;

/// One entry, and it makes no verdict: two readings of an empty success, with
/// nothing on the wire to choose between them.
static DECLARED: &[&ViolationDef] = &[&STATUS_200_AMBIGUOUS];

pub struct Status200Vs204BodyConsistent;

impl Status200Vs204BodyConsistent {
    /// The one place a finding is built. Both call sites say the same thing about
    /// the message and differ only in what showed the content to be empty, so
    /// `evidence` is the clause that distinguishes them and the clause a test keys
    /// on.
    fn report(
        ctx: &crate::rules::RuleContext<'_>,
        tx: &crate::http_transaction::HttpTransaction,
        evidence: &str,
    ) -> Violation {
        // This is the sentence the whole rule rests on, and it is worth reading
        // twice. Its modal is "ought to", weaker than a SHOULD, and its condition
        // is about the *request*. One field on the wire states it: a `Prefer`
        // asking `return=minimal` is a client preferring a minimal response,
        // which RFC 7240 says is typically a 204. Without one the condition is
        // one nothing records, and the finding is advice with an unobserved
        // premise, which is what the message says and what `description()`
        // opens with.
        // cite(RFC 9110 § 15.3.1): "If some aspect of the request indicates a preference for no content upon success, the origin server ought to send a 204 (No Content) response instead."
        // cite(RFC 7240 § 4.2): "The "return=minimal" preference, on the other hand, indicates that the client wishes the server to return only a minimal response to a successful request."
        //
        // The alternative the advice names, and why it is one: a 204 says the same
        // "succeeded" as a 200 and says the emptiness on purpose.
        // cite(RFC 9110 § 15.3.5): "The 204 (No Content) status code indicates that the server has successfully fulfilled the request and that there is no additional content to send in the response content."
        // cite(RFC 9110 § 15.3.5): "A 204 response is terminated by the end of the header section; it cannot contain content or trailers."
        let premise = if asks_for_minimal(&tx.request.headers) {
            "The request's 'Prefer: return=minimal' is that preference (RFC 7240 §4.2), so a 204 is the answer the sentence describes"
        } else {
            "That condition is about the request, and this one states no such preference (no 'Prefer: return=minimal'), so this is advice: a 200 whose framing says the content is empty violates nothing"
        };
        ctx.report_with(
            &STATUS_200_AMBIGUOUS,
            format!(
                "200 (OK) response carries no content ({evidence}); RFC 9110 §15.3.1 says an origin server ought to send 204 (No Content) instead if some aspect of the request indicates a preference for no content upon success. {premise}"
            ),
        )
    }
}

/// Whether the request's `Prefer` asks `return=minimal`. The preference name is
/// compared case-insensitively and its value as written, token or
/// quoted-string, as RFC 7240 § 2 compares them.
// cite(RFC 7240 § 2): "For both preference token names and parameter names, comparison is case insensitive while values are case sensitive regardless of whether token or quoted-string values are used."
fn asks_for_minimal(headers: &hyper::HeaderMap) -> bool {
    crate::helpers::headers::combined_field_value_as_written(headers, "prefer").is_some_and(
        |value| {
            crate::helpers::list::list_members_as_written(&value)
                .iter()
                .any(|member| {
                    let segments = crate::helpers::list::split_semicolons_respecting_quotes(member);
                    let preference = segments.first().copied().unwrap_or("");
                    let (name, word) = preference.split_once('=').unwrap_or((preference, ""));
                    let word = crate::helpers::headers::trim_ows(word);
                    crate::helpers::headers::trim_ows(name).eq_ignore_ascii_case("return")
                        && (word == "minimal" || word == "\"minimal\"")
                })
        },
    )
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_15_3_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("15.3.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.5",
    note: "204 (No Content) — the alternative the advice names: success, no content, and terminated by the end of the header section",
};
const RFC_9110_6_4_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("6.4.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-6.4.1",
    note: "Content Semantics — which responses have no content (HEAD, 2xx to CONNECT, 1xx, 204, 304) and, for every other response, that its content \"might be of zero length\": a zero-length 200 is contemplated by the specification",
};
const RFC_9110_9_3_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("9.3.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2",
    note: "HEAD — \"the server MUST NOT send content in the response\", so an empty response to HEAD says nothing about what the server intended",
};
const RFC_9110_9_3_6: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("9.3.6"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6",
    note: "CONNECT — a 2xx switches the connection to tunnel mode immediately after the header section; 204 is not an alternative there",
};
const RFC_9110_9_3_7: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("9.3.7"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.7",
    note: "OPTIONS — \"The response content, if any\", so a successful OPTIONS carrying none is anticipated by the method's definition. It is reported like any other 200: the sentence describing the method is not the sentence this rule enforces",
};
const RFC_9112_6_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9112",
    section: Some("6.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3",
    note: "Message body length — a Transfer-Encoding overrides a Content-Length, so the declared length is read only in its absence; the captured content length is still consulted",
};

impl RuleMeta for Status200Vs204BodyConsistent {
    fn id(&self) -> &'static str {
        "status_200_vs_204_body_consistent"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Reports a `200 (OK)` response that carries no content, so an operator can check whether `204 (No Content)` was meant instead. **Nothing is being violated.** RFC 9110 §15.3.1 says an origin server *\"ought to\"* send a 204 *\"if some aspect of the request indicates a preference for no content upon success\"* — a modal weaker than SHOULD, and a condition about the *request*. One field states it: a `Prefer` asking `return=minimal` is a client wishing for a minimal response (RFC 7240 §4.2), and the finding says so when the request carries one. Otherwise the request does not state the condition, so this rule cannot tell the case the sentence is about from the case it is not, and reports both. The same section's preceding sentence expects a 200 to contain content *\"unless the message framing explicitly indicates that the content has zero length\"*, which is the very state reported here, and §6.4.1 says of every response that is not a HEAD response, a CONNECT tunnel, a 1xx, a 204 or a 304: *\"All other responses do include content, although that content might be of zero length.\"* A 200 returning an empty representation — an empty file, an empty collection — is therefore conforming, and reads as a finding only because the alternative status code is often the better answer. `OPTIONS` is the case an operator will meet most often: §9.3.7 says of a successful OPTIONS that *\"the response content, if any\"* describes the communication options, so having none is anticipated by the method's own definition, and it is still reported here. Two responses are exempt because they cannot carry content at all: responses to `HEAD` (§9.3.2) and 2xx responses to `CONNECT`, where the tunnel begins where the content would be and a 204 would not open it. Method tokens are compared case-sensitively (§9.1). Emptiness is read from the declared `Content-Length` when the response has no `Transfer-Encoding`, and otherwise from the captured content length; when neither is available the response is not reported, and an invalid `Content-Length` is left to `content_length_valid`. The captured count answers only where the counting reached the body's end: a chunked response whose client hung up before the first chunk counts zero as well, and advising a 204 there would describe the reading rather than the message."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_15_3_1,
            RFC_9110_15_3_5,
            RFC_9110_6_4_1,
            RFC_9110_9_3_2,
            RFC_9110_9_3_6,
            RFC_9110_9_3_7,
            RFC_9112_6_3,
        ]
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
                snippet: "HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Length: 24\n\n{\"status\":\"ok\",\"data\":1}",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(HEAD request)"),
                snippet: "HEAD /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nDate: Mon, 01 Jan 2024 00:00:00 GMT\n",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(CONNECT tunnel — the content is where the tunnel starts)"),
                snippet: "CONNECT server.example.com:443 HTTP/1.1\nHost: server.example.com:443\n\nHTTP/1.1 200 OK\n\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nContent-Length: 0\n",
            },
        ]
    }
}

impl Rule for Status200Vs204BodyConsistent {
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

            // Both sentences this rule rests on are written for one status code. The
            // first is the expectation, and reading it to the end matters: the case
            // this rule reports -- framing that says the content is empty -- is the
            // exception the expectation carves out, not a breach of it. What licenses
            // a finding at all is the second sentence, quoted at the report below.
            // cite(RFC 9110 § 15.3.1): "The 200 (OK) status code indicates that the request has succeeded."
            // cite(RFC 9110 § 15.3.1): "Aside from responses to CONNECT, a 200 response is expected to contain message content unless the message framing explicitly indicates that the content has zero length."
            if resp.status != 200 {
                return None;
            }

            // The method token is compared byte for byte in both exemptions below. A
            // fold would exempt `head` and `connect`, which are not those methods and
            // are not what the sentences quoted there are about.
            // cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
            //
            // A response to HEAD cannot carry content whatever the server intended, so
            // its emptiness is not evidence that 204 was meant.
            // cite(RFC 9110 § 9.3.2): "The HEAD method is identical to GET except that the server MUST NOT send content in the response."
            // cite(RFC 9110 § 6.4.1): "Responses to the HEAD request method (Section 9.3.2) never include content; the associated response header fields indicate only what their values would have been if the request method had been GET (Section 9.3.1)."
            //
            // The exemption has to be here, above the framing, and not only because the
            // emptiness is uninformative: a `Content-Length` in a HEAD response is the
            // length of a message that was never sent, so the branch below would read
            // the GET's content length as this response's.
            // cite(RFC 9110 § 8.6): "A server MAY send a Content-Length header field in a response to a HEAD request (Section 9.3.2); a server MUST NOT send Content-Length in such a response unless its field value equals the decimal number of octets that would have been sent in the content of a response if the same request had used the GET method."
            if tx.request.method == "HEAD" {
                return None;
            }

            // A 200 answering CONNECT is the successful end of the handshake: the tunnel
            // starts where the content would have been. The advice this rule gives would
            // be actively wrong here, because a 204 does not open a tunnel -- and the
            // first sentence quoted above excludes CONNECT before any of that.
            // cite(RFC 9110 § 15.3.1): "For CONNECT, there is no content because the successful result is a tunnel, which begins immediately after the 200 response header section."
            // cite(RFC 9110 § 6.4.1): "2xx (Successful) responses to a CONNECT request method (Section 9.3.6) switch the connection to tunnel mode instead of having content."
            if tx.request.method == "CONNECT" {
                return None;
            }

            // A declared length is the message's framing only when nothing overrides it.
            // The sentence is HTTP/1.1's, and so is the field it names; whether a message
            // of another version may carry a `Transfer-Encoding` at all is a question for
            // the rules that own that version, and this one does not answer it. What holds
            // wherever the field appears is that the length beside it is not the framing.
            //
            // Skipping the *field* is all this buys. The captured octet count below is
            // still evidence, and consulting it is the only way a chunked 200 with an
            // empty body is seen at all -- chunked framing is precisely the case that
            // declares no length.
            // cite(RFC 9112 § 6.3): "If a message is received with both a Transfer-Encoding and a Content-Length header field, the Transfer-Encoding overrides the Content-Length."
            if !resp.headers.contains_key("transfer-encoding") {
                // cite(RFC 9112 § 6.3): "If a valid Content-Length header field is present without Transfer-Encoding, its decimal value defines the expected message body length in octets."
                // cite(RFC 9110 § 8.6): "The "Content-Length" header field indicates the associated representation's data length as a decimal non-negative integer number of octets."
                match crate::helpers::content_length::validate_content_length(&resp.headers) {
                    // Zero octets, said by the sender rather than counted by the capture.
                    Ok(Some(0)) => return Some(Self::report(ctx, tx, "Content-Length: 0")),
                    // A declared length above zero is content, and the expectation quoted
                    // at the status gate is met.
                    Ok(Some(_)) => return None,
                    // No declared length: the capture's count is the remaining evidence.
                    Ok(None) => {}
                    // An invalid `Content-Length` is a framing error, not a statement that
                    // the content is empty, and `content_length_valid` is the rule that
                    // reports it. There is nothing left here to conclude "no content" from,
                    // so this declines rather than falling through to the captured count.
                    Err(_) => return None,
                }
            }

            match resp.body_length {
                // Nothing was declared, and the capture counted no content octets. The
                // count is of content, not of framing: chunk sizes and the trailer section
                // are not in it.
                // cite(RFC 9110 § 6.4): "This abstract definition of content reflects the data after it has been extracted from the message framing."
                //
                // Zero counted octets are evidence of an empty body only when the
                // counting ran to the body's end. A chunked 200 whose client hung
                // up before the first chunk arrived counts zero too, and reading
                // that as an empty success advised a 204 for a response that was
                // carrying content when the reading stopped. This branch is the
                // one place the emptiness comes from the capture rather than the
                // sender, so it is the only one that has to ask.
                Some(0) if resp.body_interrupted => None,
                Some(0) => Some(Self::report(ctx, tx, "captured length 0")),
                // Content was counted.
                Some(_) => None,
                // Neither the sender nor the capture says how long the content is (a
                // close-delimited response, or a transaction deserialized without the
                // field). Emptiness is not observable, so nothing is reported.
                None => None,
            }
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &Status200Vs204BodyConsistent;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn make_tx_with_response(
        status: u16,
        method: &str,
        headers: &[(&str, &str)],
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, headers);
        tx.request.method = method.into();
        tx
    }

    /// The one entry, and the severity that goes with an ending making no
    /// verdict: a client reads zero octets either way, so nothing it does
    /// depends on which of the two readings is right.
    #[test]
    fn the_finding_names_its_entry_and_makes_no_verdict() {
        let tx = make_tx_with_response(200, "GET", &[("content-length", "0")]);
        let found = crate::test_helpers::run_rule(
            &Status200Vs204BodyConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_200_vs_204_body_consistent",
            ]),
        )
        .expect("a finding");
        assert_eq!(found.violation, "status_200_ambiguous");
        assert_eq!(found.severity, crate::lint::Severity::Info);
    }

    /// The request's `Prefer` is the one place the sentence's condition is on
    /// the wire: `return=minimal` states it, in any case for the name and as a
    /// token or a quoted-string, and anything else leaves it unstated.
    #[rstest]
    #[case(Some("return=minimal"), true)]
    #[case(Some("RETURN = \"minimal\""), true)]
    #[case(Some("respond-async, return=minimal; x=1"), true)]
    #[case(Some("return=Minimal"), false)]
    #[case(Some("return=representation"), false)]
    #[case(None, false)]
    fn a_stated_preference_is_named(#[case] prefer: Option<&str>, #[case] stated: bool) {
        let mut tx = make_tx_with_response(200, "POST", &[("content-length", "0")]);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(
            &prefer
                .map(|p| ("prefer", p))
                .into_iter()
                .collect::<Vec<_>>(),
        );
        let message = crate::test_helpers::run_rule(
            &Status200Vs204BodyConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_200_vs_204_body_consistent",
            ]),
        )
        .expect("a finding")
        .message;
        assert_eq!(message.contains("is that preference"), stated, "{message}");
        assert_eq!(
            message.contains("states no such preference"),
            !stated,
            "{message}"
        );
    }

    /// The capture's own zero, and the only branch that reads one. A chunked 200
    /// declares no length, so the counted octets are the whole of the evidence --
    /// and a client that hung up before the first chunk arrived counts zero for a
    /// response that was carrying content. Advising a 204 there describes the
    /// reading, not the message.
    #[test]
    fn a_zero_the_reading_never_got_past_is_not_an_empty_success() {
        let mut tx = make_tx_with_response(200, "GET", &[("transfer-encoding", "chunked")]);
        tx.response.as_mut().expect("response").body_length = Some(0);

        let run = |tx: &crate::http_transaction::HttpTransaction| {
            crate::test_helpers::run_rule(
                &Status200Vs204BodyConsistent,
                tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "status_200_vs_204_body_consistent",
                ]),
            )
        };

        // Counted to the end, zero octets is the empty success the advice is about.
        assert_eq!(
            run(&tx).expect("a finding").violation,
            "status_200_ambiguous"
        );

        tx.response.as_mut().expect("response").body_interrupted = true;
        assert!(
            run(&tx).is_none(),
            "a count that stopped before the first chunk says nothing about \
             whether the response was empty"
        );
    }

    #[rstest]
    #[case(200, "POST", &[("content-length","0")], None, true)]
    #[case(200, "GET", &[("content-length","0")], None, true)]
    #[case(200, "GET", &[("content-length","0"),("transfer-encoding","chunked")], None, false)]
    #[case(200, "GET", &[("content-length","00")], None, true)]
    #[case(200, "GET", &[("content-length","10"), ("content-length","20")], None, false)]
    #[case(200, "GET", &[("content-length","abc")], None, false)]
    #[case(200, "HEAD", &[("content-length","0")], None, false)]
    #[case(200, "GET", &[("content-length","123")], None, false)]
    #[case(200, "GET", &[], None, false)]
    #[case(200, "GET", &[], Some(0), true)]
    #[case(200, "GET", &[], Some(10), false)]
    #[case(200, "GET", &[ ("transfer-encoding", "chunked") ], None, false)]
    #[case(204, "GET", &[ ("content-length", "0") ], None, false)]
    // Chunked framing declares no length, so the captured count is the only thing
    // that can show the content is empty -- and it used to be skipped along with
    // the `Content-Length` the Transfer-Encoding overrode.
    #[case(200, "GET", &[ ("transfer-encoding", "chunked") ], Some(0), true)]
    #[case(200, "GET", &[ ("transfer-encoding", "chunked") ], Some(10), false)]
    #[case(200, "GET", &[ ("content-length", "0"), ("transfer-encoding", "chunked") ], Some(10), false)]
    // A 2xx to CONNECT is a tunnel handshake: no content is the successful outcome,
    // and 204 would not open the tunnel.
    #[case(200, "CONNECT", &[], Some(0), false)]
    #[case(200, "CONNECT", &[("content-length", "0")], None, false)]
    // An invalid declared length is a framing error rather than a statement that
    // the content is empty, so the captured count is not read behind it.
    #[case(200, "GET", &[("content-length","abc")], Some(0), false)]
    // Neither exemption folds case: `head` and `connect` are not those methods.
    #[case(200, "head", &[("content-length", "0")], None, true)]
    #[case(200, "connect", &[], Some(0), true)]
    fn check_cases(
        #[case] status: u16,
        #[case] method: &str,
        #[case] headers: &[(&str, &str)],
        #[case] body_len: Option<u64>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = Status200Vs204BodyConsistent;
        let mut tx = make_tx_with_response(status, method, headers);
        // If the test case specifies a captured body length, apply it to the response
        // so the rule can observe it during checking.
        if let Some(len) = body_len {
            if let Some(resp) = tx.response.as_mut() {
                resp.body_length = Some(len);
            }
        }

        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(
                v.is_some(),
                "expected violation for status {} method {} headers {:?} body_len {:?}",
                status,
                method,
                headers,
                body_len
            );
        } else {
            assert!(v.is_none(), "unexpected violation: {:?}", v);
        }
        Ok(())
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "status_200_vs_204_body_consistent");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    #[test]
    fn no_response_returns_none() -> anyhow::Result<()> {
        let rule = Status200Vs204BodyConsistent;
        let tx = crate::test_helpers::make_test_transaction();
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
        Ok(())
    }

    #[test]
    fn violation_message_for_content_length_zero() -> anyhow::Result<()> {
        let rule = Status200Vs204BodyConsistent;
        let tx = make_tx_with_response(200, "GET", &[("content-length", "0")]);
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("expected violation");
        assert!(v.message.contains("Content-Length: 0"));
        Ok(())
    }

    #[test]
    fn violation_message_for_captured_zero() -> anyhow::Result<()> {
        let rule = Status200Vs204BodyConsistent;
        let mut tx = make_tx_with_response(200, "GET", &[]);
        // Simulate a captured decoded response body of length zero
        if let Some(resp) = tx.response.as_mut() {
            resp.body_length = Some(0);
        }
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("expected violation");
        assert!(v.message.contains("captured length 0"));
        Ok(())
    }

    #[test]
    fn needs_a_response() {
        let rule = Status200Vs204BodyConsistent;
        assert!(rule.needs_response());
    }

    #[test]
    fn id_is_rule_name() {
        let rule = Status200Vs204BodyConsistent;
        assert_eq!(rule.id(), "status_200_vs_204_body_consistent");
    }

    /// Builds a transaction out of a published snippet: an optional request
    /// message, then the response, whose content is whatever follows the blank
    /// line that ends its header section.
    fn tx_from_snippet(snippet: &str) -> crate::http_transaction::HttpTransaction {
        let mut lines = snippet.split('\n');
        let mut method = "GET".to_string();

        if !snippet.starts_with("HTTP/") {
            let request_line = lines.next().expect("a request line");
            method = request_line
                .split(' ')
                .next()
                .expect("a method token")
                .to_string();
            // Skip the request's field lines, up to the blank line between the
            // two messages.
            for line in lines.by_ref() {
                if line.is_empty() {
                    break;
                }
            }
        }

        let status_line = lines.next().expect("a status line");
        let status: u16 = status_line
            .split(' ')
            .nth(1)
            .expect("a status code")
            .parse()
            .expect("a numeric status code");

        let mut headers = hyper::HeaderMap::new();
        let mut body_length = None;
        while let Some(line) = lines.next() {
            if line.is_empty() {
                let content: Vec<&str> = lines.collect();
                body_length = Some(content.join("\n").len() as u64);
                break;
            }
            let (name, value) = line.split_once(": ").expect("a field line");
            headers.insert(
                hyper::header::HeaderName::from_bytes(name.as_bytes()).expect("a field name"),
                hyper::header::HeaderValue::from_str(value).expect("a field value"),
            );
        }

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = method;
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status,
            version: "HTTP/1.1".into(),
            headers,
            body_length,
            body_interrupted: false,
            trailers: None,
        });
        tx
    }

    /// Nothing runs a rule's own `examples()` through the engine, so a
    /// `Compliant` snippet the rule reports is published as guidance. The
    /// CONNECT example is the one with teeth: before the exemption existed, the
    /// rule advised a tunnel handshake to become a 204.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() -> anyhow::Result<()> {
        use crate::rules::Compliance;
        let rule = Status200Vs204BodyConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let mut saw_a_finding = false;

        for ex in rule.examples() {
            let found = crate::test_helpers::run_rule(
                &rule,
                &tx_from_snippet(ex.snippet),
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            );
            match ex.compliance {
                Compliance::Compliant => assert!(
                    found.is_none(),
                    "rule reports its Compliant example {:?}: {found:?}",
                    ex.snippet
                ),
                Compliance::NonCompliant => {
                    found.unwrap_or_else(|| {
                        panic!("rule accepts its NonCompliant example {:?}", ex.snippet)
                    });
                    saw_a_finding = true;
                }
            }
        }

        assert!(saw_a_finding, "no published example produced a finding");
        Ok(())
    }

    #[test]
    fn non_utf8_content_length_is_ignored() -> anyhow::Result<()> {
        // Create a response with a non-UTF8 Content-Length header and ensure
        // the rule does not report a violation (another rule handles malformed CL).
        let rule = Status200Vs204BodyConsistent;
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = hyper::HeaderMap::new();
        let bad_value = hyper::header::HeaderValue::from_bytes(&[0xFF])?;
        hm.insert(hyper::header::CONTENT_LENGTH, bad_value);
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hm,
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
        Ok(())
    }
}
