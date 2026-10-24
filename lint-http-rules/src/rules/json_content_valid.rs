// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::json::{
    JSON_CONTENT_EMPTY, JSON_CONTENT_MALFORMED, JSON_NUMBER_INVALID, RFC_6839_3_1, RFC_8259_11,
    RFC_8259_2, RFC_8259_6,
};
use crate::violations::ViolationDef;

/// Content labelled with a JSON media type, read for whether it is a JSON
/// text at all.
pub struct JsonContentValid;

/// The defects this rule may report.
static DECLARED: &[&ViolationDef] = &[
    &JSON_CONTENT_EMPTY,
    &JSON_CONTENT_MALFORMED,
    &JSON_NUMBER_INVALID,
];

/// The media type the response's one `Content-Type` line names, where it is
/// `application/json` or carries the `+json` suffix; `None` for every other
/// response, and for one whose exchange hands over no document to read.
///
/// `application/problem+json` is `problem_details_structure_valid`'s, which
/// reads the same two questions of it and the object's members besides.
// cite(RFC 8259 § 11): "The media type for JSON text is application/json."
// cite(RFC 6839 § 3.1): "The suffix "+json" MAY be used with any media type whose representation follows that established for "application/json"."
fn labelled_json(tx: &crate::http_transaction::HttpTransaction) -> Option<String> {
    let resp = tx.response.as_ref()?;
    // A response to HEAD, a 1xx, 204, 205 or 304, and a 2xx to CONNECT carry
    // no content, and a single-part 206 encloses one range of the
    // representation, which is a slice of a document and not one.
    if crate::helpers::response_content::response_content(
        &tx.request.method,
        resp.status,
        &resp.headers,
    ) != crate::helpers::response_content::ResponseContent::Labelled
    {
        return None;
    }
    // An answer to a CORS-preflight request is read for its status and its
    // CORS headers, and no step of the fetch that sent it reads its content,
    // so no recipient parses it whatever it is labelled. The preflight is the
    // `OPTIONS` request carrying the header § 3.3.2 names.
    // cite(Fetch § 3.3.2): "A CORS-preflight request is a CORS request that checks to see if the CORS protocol is understood. It uses `OPTIONS` as method and includes the following header:"
    // cite(Fetch § 4.8): "If a CORS check for request and response returns success and response’s status is an ok status, then:"
    if tx.request.method == "OPTIONS"
        && tx
            .request
            .headers
            .contains_key("access-control-request-method")
    {
        return None;
    }
    // Two field lines name no one format the content could contradict, and
    // `content_type_valid` reports the repetition.
    if resp.headers.get_all("content-type").iter().count() > 1 {
        return None;
    }
    let written =
        crate::helpers::headers::first_field_line_as_written(&resp.headers, "content-type")?;
    let parsed = crate::helpers::media_type::parse_media_type(&written).ok()?;
    // cite(RFC 9110 § 8.3.1): "The type and subtype tokens are case-insensitive."
    let essence = format!(
        "{}/{}",
        parsed.type_.to_ascii_lowercase(),
        parsed.subtype.to_ascii_lowercase()
    );
    let json = essence == "application/json"
        || (essence.ends_with("+json") && essence != "application/problem+json");
    json.then_some(essence)
}

impl JsonContentValid {
    fn report(
        ctx: &crate::rules::RuleContext<'_>,
        def: &'static ViolationDef,
        essence: &str,
        detail: &str,
    ) -> Violation {
        ctx.report_with(
            def,
            format!(
                "Response declares '{essence}' but {detail}, which is no JSON text, so a \
                 recipient parsing the content as the media type says fails"
            ),
        )
    }
}

impl RuleMeta for JsonContentValid {
    fn id(&self) -> &'static str {
        "json_content_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Reports a response whose `Content-Type` is `application/json`, or a media type carrying the `+json` suffix, but whose content is not a JSON text: content that is empty, or that does not parse as JSON. RFC 8259 §11 names `application/json` the media type for JSON text, and RFC 6839 §3.1 has a `+json` type's representation follow it; §2 defines a JSON text as a serialized value, which zero octets and a sentence of prose are not.\n\n**`application/problem+json` is not read here.** `problem_details_structure_valid` asks it the same two questions and reads the object's members besides.\n\n**What the finding rests on** is the footing that rule states: no RFC puts a keyword on content matching its `Content-Type`, and RFC 9110 §8.1 and §8.3 make the media type the format the content is in and the one a recipient processes it as. So the finding is a contradiction between two things the message states.\n\n**Only where there is a document to read.** A response to `HEAD`, a `1xx`, `204`, `205` or `304`, a `2xx` to `CONNECT`, and a single-part `206` are not read, nor the answer to a CORS-preflight request, which Fetch reads for its status and CORS headers and whose content nothing parses. Neither is content a `Content-Encoding`, or a `Transfer-Encoding` other than `chunked`, leaves coded in the capture, nor a body captured as a truncated prefix or whose reading stopped early; where no bytes were captured, emptiness is still answered from the counted octets or from a `Content-Length` of zero with nothing overriding it. Two `Content-Type` lines are declined, as `content_type_valid`'s.\n\n**A number past a double's range is JSON**, which `serde_json` refuses: such a text is reported as `json_number_invalid`, not as content that is not JSON."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_8259_2, RFC_8259_11, RFC_6839_3_1, RFC_8259_6]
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
                label: Some("a JSON text"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Length: 9\n\n{\"id\":42}",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("a HEAD response sends no content, whatever its Content-Length says"),
                snippet: "HEAD /items/42 HTTP/1.1\n\nHTTP/1.1 200 OK\nContent-Type: application/json\nContent-Length: 9\n\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("the media type says JSON; the content is a sentence"),
                snippet: "HTTP/1.1 412 Precondition Failed\nContent-Type: application/json;charset=utf-8\nContent-Length: 20\n\nPrecondition failed.",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("labelled as JSON, and empty"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Length: 0\n\n",
            },
        ]
    }
}

impl Rule for JsonContentValid {
    fn needs_response(&self) -> bool {
        // Captures keep a response's content, and the question is about it.
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // A single-finding body behind an Option: `?` ends it early.
        let finding = || -> Option<Violation> {
            let essence = labelled_json(tx)?;
            let resp = tx.response.as_ref()?;
            // The octets a capture holds are the coded form under a coding, so
            // they are not read as JSON; how many there are is still evidence.
            let coded = crate::helpers::content_coding::captured_octets_coded(&resp.headers);
            if let Some(b) = tx
                .response_body
                .as_ref()
                .filter(|_| !tx.response_body_over_limit && !resp.body_interrupted)
            {
                if b.is_empty() {
                    return Some(Self::report(
                        ctx,
                        &JSON_CONTENT_EMPTY,
                        &essence,
                        "its content is empty",
                    ));
                }
                if coded {
                    return None;
                }
                // `from_slice` also refuses octets that are not UTF-8.
                // cite(RFC 8259 § 8.1): "JSON text exchanged between systems that are not part of a closed ecosystem MUST be encoded using UTF-8"
                if serde_json::from_slice::<serde_json::Value>(b).is_ok() {
                    return None;
                }
                return Some(
                    match std::str::from_utf8(b)
                        .ok()
                        .and_then(crate::helpers::json::out_of_range_number)
                    {
                        Some(number) => ctx.report_with(
                            &JSON_NUMBER_INVALID,
                            format!(
                                "Response declares '{essence}' and its content is JSON, but its \
                                 number '{number}' is past a double's range: a parser may refuse \
                                 the document, and a browser's reads the number as {}",
                                crate::helpers::json::browser_reading(number)
                            ),
                        ),
                        None => Self::report(
                            ctx,
                            &JSON_CONTENT_MALFORMED,
                            &essence,
                            &format!("its content, {}, does not parse as JSON", shown_start(b)),
                        ),
                    },
                );
            }
            // No usable bytes: the counted octets answer emptiness, where the
            // counting reached the body's end.
            // cite(RFC 9110 § 6.4): "This abstract definition of content reflects the data after it has been extracted from the message framing."
            if let Some(len) = resp.body_length {
                if resp.body_interrupted || len != 0 {
                    return None;
                }
                return Some(Self::report(
                    ctx,
                    &JSON_CONTENT_EMPTY,
                    &essence,
                    "the capture counted zero content octets",
                ));
            }
            // Nothing counted either: a declared zero is the last evidence, and
            // it is the framing only when nothing overrides it.
            // cite(RFC 9112 § 6.3): "If a message is received with both a Transfer-Encoding and a Content-Length header field, the Transfer-Encoding overrides the Content-Length."
            (!resp.headers.contains_key("transfer-encoding")
                && matches!(
                    crate::helpers::content_length::validate_content_length(&resp.headers),
                    Ok(Some(0))
                ))
            .then(|| {
                Self::report(
                    ctx,
                    &JSON_CONTENT_EMPTY,
                    &essence,
                    "it declares a Content-Length of zero",
                )
            })
        };
        Vec::from_iter(finding())
    }
}

/// The content's first octets, shown for a finding: up to 40 characters,
/// with an ellipsis where it goes on.
fn shown_start(b: &[u8]) -> String {
    let text: String = b.iter().copied().map(char::from).collect();
    let mut start: String = text.chars().take(40).collect();
    if text.chars().count() > 40 {
        start.push('…');
    }
    format!("'{}'", crate::helpers::shown::shown_in_finding(&start))
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &JsonContentValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn run(
        method: &str,
        status: u16,
        ct: &str,
        body: Option<&[u8]>,
        extra: &[(&str, &str)],
    ) -> Vec<String> {
        let mut pairs: Vec<(&str, &str)> = vec![("content-type", ct)];
        pairs.extend_from_slice(extra);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &pairs);
        tx.request.method = method.into();
        tx.response_body = body.map(bytes::Bytes::copy_from_slice);
        if let Some(resp) = tx.response.as_mut() {
            resp.body_length = body.map(|b| b.len() as u64);
        }
        crate::test_helpers::run_rule_all(
            &JsonContentValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["json_content_valid"]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect()
    }

    /// A JSON text, in either label, draws nothing; a sentence or nothing at all
    /// labelled JSON draws the entry for what it is.
    #[rstest]
    #[case("application/json", b"{\"a\":1}", &[])]
    #[case("application/json; charset=utf-8", b"[1,2]", &[])]
    #[case("Application/JSON", b"\"a string is a JSON text\"", &[])]
    #[case("application/ld+json", b"{}", &[])]
    #[case("application/json", b"Precondition failed.", &["json_content_malformed"])]
    #[case("application/vnd.api+json", b"<html>", &["json_content_malformed"])]
    #[case("application/json", b"", &["json_content_empty"])]
    #[case("application/json", b"{\"n\":1e400}", &["json_number_invalid"])]
    #[case("application/json", b"\xff", &["json_content_malformed"])]
    // problem_details_structure_valid's, and text that is not labelled JSON.
    #[case("application/problem+json", b"oops", &[])]
    #[case("text/plain", b"oops", &[])]
    fn content_is_read_against_its_label(
        #[case] ct: &str,
        #[case] body: &[u8],
        #[case] ids: &[&str],
    ) {
        assert_eq!(run("GET", 200, ct, Some(body), &[]), ids, "{ct}");
    }

    /// No document where the exchange hands over none, nor where the captured
    /// octets are a coding of it.
    #[rstest]
    #[case("HEAD", 200, &[])]
    #[case("GET", 204, &[])]
    #[case("GET", 304, &[])]
    #[case("GET", 200, &[("content-encoding", "gzip")])]
    fn no_document_is_not_read(
        #[case] method: &str,
        #[case] status: u16,
        #[case] extra: &[(&str, &str)],
    ) {
        assert!(run(method, status, "application/json", Some(b"oops"), extra).is_empty());
    }

    /// The answer to a CORS preflight is read for its status and headers, so
    /// its empty JSON-labelled content is nobody's to parse; the same empty
    /// answer to an `OPTIONS` that is no preflight is.
    #[rstest]
    #[case(&[("origin", "https://a.example"), ("access-control-request-method", "POST")], &[])]
    #[case(&[("origin", "https://a.example")], &["json_content_empty"])]
    fn a_preflight_answer_is_not_read(#[case] request: &[(&str, &str)], #[case] ids: &[&str]) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[
                ("content-type", "application/json"),
                ("content-length", "0"),
            ],
        );
        tx.request.method = "OPTIONS".into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(request);
        tx.response_body = Some(bytes::Bytes::new());
        let found: Vec<String> = crate::test_helpers::run_rule_all(
            &JsonContentValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["json_content_valid"]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, ids);
    }

    /// With no captured bytes, a declared zero is the evidence, and a declared
    /// length of something is none.
    #[rstest]
    #[case("0", &["json_content_empty"])]
    #[case("12", &[])]
    fn a_declared_length_answers_emptiness(#[case] length: &str, #[case] ids: &[&str]) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[
                ("content-type", "application/json"),
                ("content-length", length),
            ],
        );
        tx.response.as_mut().expect("a response").body_length = None;
        let found: Vec<String> = crate::test_helpers::run_rule_all(
            &JsonContentValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["json_content_valid"]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, ids);
    }

    /// The finding quotes the start of what was sent.
    #[test]
    fn the_finding_quotes_the_content() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            412,
            &[("content-type", "application/json;charset=utf-8")],
        );
        tx.response_body = Some(bytes::Bytes::from_static(b"Precondition failed."));
        tx.response.as_mut().expect("a response").body_length = Some(20);
        let v = crate::test_helpers::run_rule(
            &JsonContentValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["json_content_valid"]),
        )
        .expect("a finding");
        assert!(
            v.message.contains("'Precondition failed.'")
                && v.message.contains("'application/json'"),
            "{}",
            v.message
        );
    }
}
