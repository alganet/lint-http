// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::violations::multipart_body::{
    MULTIPART_BODY_DELIMITER_MISSING, MULTIPART_BODY_PART_MISSING,
    MULTIPART_BODY_TERMINATOR_MISSING, RFC_2046_5_1_1,
};
use crate::violations::ViolationDef;

/// Three entries, and a body reaches at most one: it carries no delimiter line,
/// or its only one is the terminator, or it never terminates. The boundary
/// *value* is `multipart_boundary_syntax`'s question and answers under the
/// `boundary` subject.
static DECLARED: &[&ViolationDef] = &[
    &MULTIPART_BODY_DELIMITER_MISSING,
    &MULTIPART_BODY_PART_MISSING,
    &MULTIPART_BODY_TERMINATOR_MISSING,
];
use crate::rules::{Rule, RuleMeta};

pub struct MultipartContentTypeAndBodyConsistent;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_8_3_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.3.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3.3",
    note: "Multipart Types: where HTTP adopts RFC 2046 §5.1.1, and the CRLF-between-parts requirement this rule tolerates rather than enforces. It also says HTTP framing does not use the boundary as a length indicator, so nothing here is a framing check",
};
const RFC_9110_8_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3",
    note: "Content-Type: the field describes a representation in either direction, which is what puts request and response bodies both in scope",
};

impl RuleMeta for MultipartContentTypeAndBodyConsistent {
    fn id(&self) -> &'static str {
        "multipart_content_type_and_body_consistent"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Message Multipart Content-Type and Body Consistency")
    }

    fn description(&self) -> &'static str {
        "When a `Content-Type` declares a `multipart/*` media type, the body it describes has to be delimited by the `boundary` the header names. This rule reads a captured body and checks that it carries at least one **boundary delimiter line** opening a part, and the terminating one — `--<boundary>--` — that says no further parts follow.\n\n**A delimiter is a line, not text.** RFC 2046 §5.1.1 requires the delimiter to occur at the beginning of a line, so a body carrying the boundary text mid-line delimits nothing: `hello --abc-- world` is reported, and the finding says the text occurs but never at a line start rather than claiming the boundary is absent. Matching is a *prefix* match against the start of each candidate line, which §5.1.1 instructs implementors to do — the rest of the line may be `transport-padding`.\n\n**A body whose only delimiter line is the closing one is reported.** The closing line is defined as the one following the last body part, so with no part to follow it the body encapsulates nothing. A single part is the documented minimum, and it passes.\n\n**RFC 9110 §8.3.3 is why a MIME grammar governs an HTTP body**, and it is also careful about what this rule is not: HTTP framing does not use the boundary as a length indicator, so nothing here says anything about where the message ends.\n\n**Known leniency: line endings.** §8.3.3 requires senders to generate only CRLF between body parts, and this rule locates line starts on LF, so a body using bare LF has its delimiters recognised rather than reported as missing. The wrong line ending is a real defect and a different one; blaming the boundary for it would name the wrong thing. No rule currently reports it.\n\n**The epilogue is not read.** A delimiter line written after the closing one is `discard-text` that implementations must ignore, so it opens no part — a body consisting of a closing line followed by something that looks like a delimiter still encapsulates nothing and is reported.\n\n**Cost:** a conforming body settles the question in its first two lines and the scan stops there. A body that never carries the delimiter is walked in full, which is inherent — the answer is only known at the end — and is bounded by `max_body_bytes`.\n\n**A request with no body is not read.** RFC 9112 §6 has a request signal its body with `Content-Length` or `Transfer-Encoding`, so a request carrying a multipart `Content-Type` and neither field sent no body and is not reported for its missing delimiters; one that declares `Content-Length: 0` sent a body of zero octets, which delimit nothing, and is. Over HTTP/2 and HTTP/3 zero octets with no declared length are read as no body.\n\n**Only a response that carries the document is read.** A response to `HEAD`, a `1xx`, `204`, `205` or `304`, and a `2xx` to `CONNECT` carry no content, so the delimiters are absent along with everything else. A single-part `206` encloses one range of the multipart document its `Content-Type` names, so its delimiters are wherever the range happened to fall; a `206` whose range is the whole document is read, and so is a `multipart/byteranges` `206`, whose `Content-Type` names the content itself.\n\n**A coded content is not scanned.** Under a `Content-Encoding`, or a `Transfer-Encoding` naming any coding but `chunked`, the octets are the coded form of the multipart document and its delimiter lines are inside the coding: RFC 9110 §8.4 says the coding has to be undone to obtain data in the media type `Content-Type` names, and a capture removes the chunked framing and nothing else. Nothing here decodes, so such a body is not read, in either direction. An empty content still is, since zero octets decode to nothing.\n\n**Scope:** every `Content-Type` field line in each message is read, since recipients differ over which one they act on; that there is more than one is `content_type_valid`'s finding. Whether the boundary *value* is syntactically legal is `multipart_boundary_syntax`'s. A body captured only as a prefix is skipped entirely — the terminating delimiter sits at a body's end, so a truncated capture would always look like it is missing one. So is a body whose reading stopped before the message ended, for the same reason and on different evidence: such a capture keeps every octet it counted, so nothing marks it truncated, and the delimiter is missing because the reading left rather than because the sender did. Nothing before the first delimiter line or after the last is examined, which §5.1.1 requires: the preamble and epilogue are to be ignored."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_2046_5_1_1, RFC_9110_8_3_3, RFC_9110_8_3]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **A body that does not match the boundary its own header declared is
    /// the sender's defect, and either peer can send one.** The reader is run
    /// over the request's header-and-body pair and then the response's, so the
    /// party travels with the pair rather than with the field.
    ///
    /// Both directions carry a representation, and both carry multipart ones:
    /// RFC 9110 §8.3.3 names `multipart/form-data` for requests and
    /// `multipart/byteranges` for 206 responses in the same paragraph. (That
    /// sentence cannot be quoted as one span — the media type name is broken
    /// across a line at its slash — so the field's own definition stands here.)
    /// cite(RFC 9110 § 8.3): "The "Content-Type" header field indicates the media type of the associated representation: either the representation enclosed in the message content or the selected representation, as determined by the message semantics."
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nContent-Type: multipart/mixed; boundary=abc\n\n--abc\nContent-Type: text/plain\n\nhello\n--abc--",
            },
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nContent-Type: multipart/mixed; boundary=\"a b\"\n\n--a b\nContent-Type: text/plain\n\nhello\n--a b--",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a HEAD response sends no content, so it carries no delimiter)"),
                snippet: "HEAD /bundle HTTP/1.1\n\nHTTP/1.1 200 OK\nContent-Type: multipart/mixed; boundary=abc\nContent-Length: 45\n\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(missing boundary)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: multipart/mixed; boundary=abc\n\nno boundaries here",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(missing final boundary)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: multipart/mixed; boundary=abc\n\n--abc\nContent-Type: text/plain\n\nhello\n--abc",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the boundary text never begins a line, so it delimits nothing)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: multipart/mixed; boundary=abc\n\nhello --abc-- world",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the closing delimiter has no part to follow)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: multipart/mixed; boundary=abc\n\n--abc--",
            },
        ]
    }
}

impl Rule for MultipartContentTypeAndBodyConsistent {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each section is read on its own and the finding it yields is kept. A
        // request whose multipart body does not agree with the boundary its
        // `Content-Type` declares says nothing about the response's body, and
        // the two are different peers' content.
        let mut out = Vec::new();
        {
            // Why a MIME grammar governs an HTTP body at all, and why the boundary
            // named in the header is the one the body must use: RFC 9110 adopts
            // §5.1.1 for every multipart type and makes the parameter part of the
            // media type value. The same paragraph is careful that this is a claim
            // about the *content*, not about framing — the boundary tells a
            // recipient nothing about where the message ends, so nothing here is a
            // length check.
            // cite(RFC 9110 § 8.3.3): "All multipart types share a common syntax, as defined in Section 5.1.1 of [RFC2046], and include a boundary parameter as part of the media type value."
            // cite(RFC 9110 § 8.3.3): "HTTP message framing does not use the multipart boundary as an indicator of message body length, though it might be used by implementations that generate or process the content."
            // cite(RFC 2046 § 5.1.1): "The Content-Type field for multipart entities requires one parameter, "boundary"."
            let check_message = |which: &str,
                                 party: crate::lint::Party,
                                 headers: &hyper::HeaderMap,
                                 body: Option<&bytes::Bytes>|
             -> Option<Violation> {
                // A body captured only as a prefix is not scanned: the terminating
                // delimiter sits at the body's end, so every truncated capture would
                // be reported as missing one. Nothing licenses this — it is a fact
                // about the capture, not about the message. A message with no body
                // is skipped for the plainer reason that §5.1.1's grammar describes
                // content, and there is none to describe.
                let body = body?;

                // A coded content is not the multipart document: the delimiters
                // are inside the coding, and the octets a capture keeps are the
                // coded form, since it removes chunked framing and nothing else.
                // A gzip-coded multipart body was reported for carrying no
                // delimiter line it had carried correctly, in either direction.
                // Only the scan is declined. Zero octets decode to nothing, so
                // an empty content is empty whatever coding it names, and it is
                // still read.
                if !body.is_empty()
                    && crate::helpers::content_coding::captured_octets_coded(headers)
                {
                    return None;
                }

                // Every Content-Type field line, not just the first. `HeaderMap::get`
                // returns one value, and RFC 9110 §8.3 says recipients differ over
                // which member of a duplicated Content-Type they act on, so a
                // multipart declaration on a second line names a boundary the peer
                // may well be the one to look for. That there is more than one line
                // is `content_type_valid`'s finding, not this one's.
                for hv in headers.get_all("content-type").iter() {
                    // Decoded from the raw octets rather than through `to_str`,
                    // which refuses `obs-text` — legal inside a `quoted-string`, so
                    // a boundary is not unreadable merely because a neighbouring
                    // parameter carries one.
                    //
                    // One `char` per octet, and not `String::from_utf8_lossy`, which
                    // is what this said until the boundary was followed as far as the
                    // body: that decoder reads the octets as UTF-8 and hands back the
                    // text they spell, so %xA0 arrives as U+FFFD — a character no
                    // sender can write — and the scan hunted the body for it.
                    // cite(RFC 9110 § 5.5): "A recipient SHOULD treat other allowed octets in field content (i.e., obs-text) as opaque data."
                    let s = crate::helpers::headers::field_line_as_written(hv);
                    if let Some(boundary) =
                        crate::helpers::media_type::extract_multipart_boundary(&s)
                    {
                        if let Some(v) =
                            check_body_delimiters(which, &boundary, body.as_ref(), party, ctx)
                        {
                            return Some(v);
                        }
                    }
                }
                None
            };

            // Two ways a captured body can be less than the message's, and the
            // parser below cannot survive either. `*_body_over_limit` says the
            // retained prefix stopped at the capture's bound; `body_interrupted`
            // says the reading itself stopped before the body ended, which leaves
            // every counted octet retained and so is marked untruncated. A
            // multipart body cut off before its closing delimiter is missing that
            // delimiter for a reason that is not the sender's.
            //
            // A request with no body is a third, and the capture cannot tell it
            // apart from an empty one: both are recorded as zero octets. A GET
            // carrying a multipart `Content-Type` and neither framing field was
            // reported for a body with no delimiter line, when it sent no body.
            // So zero octets are read as a body only where the request signals
            // one. Over HTTP/2 and HTTP/3 no field signals it, and zero octets
            // with no declared length are no evidence that a body was sent.
            // cite(RFC 9112 § 6): "The presence of a message body in a request is signaled by a Content-Length or Transfer-Encoding header field."
            let signals_a_body = tx.request.headers.contains_key("content-length")
                || tx.request.headers.contains_key("transfer-encoding");
            out.extend(check_message(
                "request",
                crate::lint::Party::Client,
                &tx.request.headers,
                tx.request_body
                    .as_ref()
                    .filter(|_| !tx.request_body_over_limit && !tx.request.body_interrupted)
                    .filter(|body| !body.is_empty() || signals_a_body),
            ));

            // The response's octets are read only where they are the multipart
            // document its Content-Type declares. A response to HEAD, a 1xx, 204,
            // 205 or 304, and a 2xx to CONNECT carry no content, so the absent
            // delimiters are absent with it: a HEAD for a multipart resource was
            // reported for not sending the body it must not send. A single-part
            // 206 encloses one range of that document, whose delimiters are
            // wherever the range fell; a multipart/byteranges 206 is the
            // document, and is read.
            if let Some(resp) = tx.response.as_ref().filter(|resp| {
                crate::helpers::response_content::response_content(
                    &tx.request.method,
                    resp.status,
                    &resp.headers,
                ) == crate::helpers::response_content::ResponseContent::Labelled
            }) {
                out.extend(check_message(
                    "response",
                    crate::lint::Party::Server,
                    &resp.headers,
                    tx.response_body
                        .as_ref()
                        .filter(|_| !tx.response_body_over_limit && !resp.body_interrupted),
                ));
            }
        }
        out
    }
}

/// What the scan below found in the body: delimiter *lines*, not text.
#[derive(Default)]
struct DelimiterScan {
    /// A delimiter line that is not the closing one, so it opens a body part.
    opens_a_part: bool,
    /// The closing delimiter line, `dash-boundary` followed by two more hyphens.
    closes: bool,
    /// The `dash-boundary` text occurs somewhere, but never at the start of a
    /// line. Kept only so the finding can say which of the two is wrong.
    appears_off_line: bool,
}

/// `boundary` is the octets the field line carried, not text.
///
/// The body is octets and the comparison below is octet for octet, so the
/// boundary has to arrive the same way. It used to arrive as a `&str` from
/// `String::from_utf8_lossy`, and both halves of that were wrong: an octet
/// beginning no valid UTF-8 sequence became U+FFFD, so a boundary of `x<%xA0>y`
/// was hunted for as `x<%xEF %xBF %xBD>y`; and `str::as_bytes` on the `char`-per
/// -octet reading that replaces it would re-encode, making the same boundary
/// `x<%xC2 %xA0>y`. Neither is in the body. `obs-text` is legal in the
/// `quoted-string` alternative a boundary may be written in, so this is a value a
/// conforming sender can produce — and it was reported for a body that carried it
/// correctly.
fn scan_delimiter_lines(body: &[u8], boundary: &[u8]) -> DelimiterScan {
    // The two hyphens are not decoration: `dash-boundary` is what the body
    // carries, and the boundary parameter is only its tail.
    // cite(RFC 2046 § 5.1.1): "dash-boundary := "--" boundary"
    // cite(RFC 2046 § 5.1.1): "The boundary delimiter line is then defined as a line consisting entirely of two hyphen characters ("-", decimal value 45) followed by the boundary parameter value from the Content-Type header field, optional linear whitespace, and a terminating CRLF."
    let dash_boundary = [b"--".as_slice(), boundary].concat();
    let db = dash_boundary.as_slice();
    let mut scan = DelimiterScan::default();

    if db.len() > body.len() {
        return scan;
    }

    // Only line starts are candidates, and the position is the requirement —
    // it is the whole difference between a delimiter and some bytes that look
    // like one. Offset zero counts because the preamble is optional, so the
    // first delimiter may open the body with no CRLF before it.
    //
    // The line break is located on LF rather than CRLF so that a body using
    // bare LF is still read as having delimiter lines. Such a body violates the
    // CRLF requirement below, but that is a different finding from "the
    // delimiter is not there", and naming the wrong one helps nobody. This rule
    // does not report line endings; it only declines to blame the boundary for
    // them.
    // cite(RFC 2046 § 5.1.1): "The boundary delimiter MUST occur at the beginning of a line, i.e., following a CRLF, and the initial CRLF is considered to be attached to the boundary delimiter line rather than part of the preceding part."
    // cite(RFC 9110 § 8.3.3): "The message body is itself a protocol element; a sender MUST generate only CRLF to represent line breaks between body parts."
    for i in 0..=(body.len() - db.len()) {
        // Once one delimiter line has opened a part and another has closed the
        // body, the verdict is settled and the rest cannot change it. A body
        // may be as large as `max_body_bytes` — 64 MiB by default — so this is
        // the difference between reading a delimiter and reading a file.
        // `appears_off_line` is consulted only when neither flag is set, so
        // stopping here loses nothing.
        if scan.opens_a_part && scan.closes {
            break;
        }
        // `dash-boundary` begins with a hyphen, so one byte rejects nearly
        // every position before a slice comparison is set up. Every position is
        // examined, not only line starts, because a body with no delimiter line
        // still has to be told apart from one whose boundary text is merely in
        // the wrong place — and doing that here costs a byte rather than a
        // second walk over the body.
        if body[i] != b'-' {
            continue;
        }
        // A prefix match, deliberately: the rest of the line may be
        // `transport-padding`, and §5.1.1 tells implementors in as many words
        // not to require the whole line to match. Comparing whole lines would
        // reject conforming bodies whose delimiter lines carry padding.
        // cite(RFC 2046 § 5.1.1): "Boundary string comparisons must compare the boundary value with the beginning of each candidate line."
        // cite(RFC 2046 § 5.1.1): "An exact match of the entire candidate line is not required; it is sufficient that the boundary appear in its entirety following the CRLF."
        if &body[i..i + db.len()] != db {
            continue;
        }
        if !(i == 0 || body[i - 1] == b'\n') {
            scan.appears_off_line = true;
            continue;
        }
        // `close-delimiter := delimiter "--"`: the two extra hyphens are the
        // only thing distinguishing the closing line from one that opens a
        // part, so this comparison is the whole classification.
        // cite(RFC 2046 § 5.1.1): "close-delimiter := delimiter "--""
        if body[i + db.len()..].starts_with(b"--") {
            scan.closes = true;
        } else if !scan.closes {
            // Only before the closing line. What follows it is epilogue, and
            // the epilogue is `discard-text` that implementations must ignore —
            // so a line down there that looks like a delimiter opens nothing,
            // and counting it would let a body with no parts at all pass by
            // writing one after the end.
            scan.opens_a_part = true;
        }
    }
    scan
}

fn check_body_delimiters(
    which: &str,
    boundary: &str,
    body: &[u8],
    party: crate::lint::Party,
    ctx: &crate::rules::RuleContext<'_>,
) -> Option<Violation> {
    // The boundary is text for the three findings below and octets for the scan,
    // and the two are not the same string. `boundary` is the as-written reading —
    // one `char` per octet — so this is the exact inverse of the decode that made
    // it, and the only reason it can fail is a caller passing a value from
    // somewhere else. There is no such caller, and `None` says so rather than
    // truncating one into a boundary nobody wrote.
    let octets = crate::helpers::headers::as_written_octets(boundary)?;
    let scan = scan_delimiter_lines(body, &octets);
    let shown = crate::helpers::shown::shown_in_finding(boundary);

    // Nothing outside the delimiter lines is judged, and that is the spec's
    // instruction rather than this rule's convenience: the preamble and the
    // epilogue are to be ignored, so their content can neither satisfy a check
    // nor fail one.
    if !scan.opens_a_part && !scan.closes {
        let detail = if scan.appears_off_line {
            format!(
                "the text '--{}' occurs in the body but never at the start of a line, so it delimits nothing",
                shown
            )
        } else {
            format!("body does not contain boundary marker '--{}'", shown)
        };
        return Some(ctx.by(party).report_with(
            &MULTIPART_BODY_DELIMITER_MISSING,
            format!("Invalid multipart Content-Type in {}: {}", which, detail),
        ));
    }

    // The closing line is defined as the one *following the last body part*, so
    // a body in which it is the only delimiter line has no part for it to
    // follow. §5.1.1 calls a single body part the useful minimum, not zero.
    // cite(RFC 2046 § 5.1.1): "The boundary delimiter line following the last body part is a distinguished delimiter that indicates that no further body parts will follow."
    if !scan.opens_a_part {
        return Some(ctx.by(party).report_with(
            &MULTIPART_BODY_PART_MISSING,
            format!(
                "Invalid multipart Content-Type in {}: the only boundary delimiter line is the terminating '--{}--', so the body encapsulates no part",
                which, shown
            ),
        ));
    }

    // Without the closing line nothing tells a recipient the parts have ended,
    // which is the whole function §5.1.1 gives it.
    // cite(RFC 2046 § 5.1.1): "Such a delimiter line is identical to the previous delimiter lines, with the addition of two more hyphens after the boundary parameter value."
    if !scan.closes {
        return Some(ctx.by(party).report_with(
            &MULTIPART_BODY_TERMINATOR_MISSING,
            format!(
                "Invalid multipart Content-Type in {}: body missing terminating boundary '--{}--'",
                which, boundary
            ),
        ));
    }
    None
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &MultipartContentTypeAndBodyConsistent;

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use rstest::rstest;

    /// A request signals its body with a framing field, and the capture
    /// records a request with no body as zero octets. Zero octets are a body
    /// only where one is signaled: a GET with neither field sent none, and a
    /// declared `Content-Length: 0` or a chunked body of no chunks sent one
    /// that delimits nothing.
    #[rstest]
    #[case::no_body(&[], None)]
    #[case::declared_empty(&[("content-length", "0")], Some("multipart_body_delimiter_missing"))]
    #[case::chunked_empty(&[("transfer-encoding", "chunked")], Some("multipart_body_delimiter_missing"))]
    fn a_request_with_no_body_carries_no_delimiter(
        #[case] framing: &[(&str, &str)],
        #[case] id: Option<&str>,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut headers = vec![("content-type", "multipart/form-data; boundary=xyz")];
        headers.extend_from_slice(framing);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&headers);
        tx.request_body = Some(Bytes::new());
        let rule = MultipartContentTypeAndBodyConsistent;
        let found = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(found.map(|v| v.violation), id.map(String::from));
    }

    #[test]
    fn valid_multipart_with_final_boundary_ok() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=abc")],
        );
        tx.response_body = Some(Bytes::from_static(
            b"--abc\r\nContent-Type: text/plain\r\n\r\nhi\r\n--abc--\r\n",
        ));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    /// `valid_multipart_with_final_boundary_ok` with one `obs-text` octet in the
    /// boundary, which is legal inside the `quoted-string` alternative and is the
    /// case this rule has to compare octet for octet. The delimiter lines carry
    /// the same octet the field line did, so the body encapsulates its part and
    /// there is nothing to report.
    ///
    /// It was reported, because the boundary reached the body scan as *text*: the
    /// field line went through `String::from_utf8_lossy`, which turns %xA0 into
    /// U+FFFD, and the scan then compared `--x<U+FFFD>y` against a body holding
    /// `--x<%xA0>y`. Re-encoding the same string as UTF-8 does not help either —
    /// U+00A0 is two octets — so what this needs is the boundary as the octets it
    /// was written in.
    #[test]
    fn a_boundary_carrying_obs_text_is_matched_octet_for_octet() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_octet_pairs(&[(
                "content-type",
                b"multipart/mixed; boundary=\"x\xA0y\"".as_slice(),
            )]);
        tx.response_body = Some(Bytes::from_static(
            b"--x\xA0y\r\nContent-Type: text/plain\r\n\r\nhi\r\n--x\xA0y--\r\n",
        ));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none(), "{v:?}");
    }

    /// The other half of reading the boundary as octets: the three findings name
    /// it, and a boundary may hold characters that corrupt the sentence carrying
    /// them. `shown_in_finding` escapes those and leaves `obs-text` legible, so a
    /// backslash a `quoted-pair` produced reads as a backslash rather than as an
    /// escape nobody wrote.
    #[test]
    fn a_boundary_named_in_a_finding_is_escaped() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", r#"multipart/mixed; boundary="a\\b""#)],
        );
        tx.response_body = Some(Bytes::from_static(b"no delimiter here"));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let message = v
            .expect("a body with no delimiter line is a finding")
            .message;
        assert!(message.contains(r"--a\\b"), "{message}");
    }

    /// Both messages carry a multipart body missing its delimiter, and both are
    /// reported. The request's finding used to end the reading, so a response
    /// whose body did not match the boundary it declared went unreported
    /// whenever the request's body had the same defect — two bodies, two
    /// senders, one finding between them.
    #[test]
    fn each_message_is_reported_and_neither_ends_the_other() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=abc")],
        );
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-type",
            "multipart/mixed; boundary=xyz",
        )]);
        tx.request_body = Some(Bytes::from_static(b"no boundaries here"));
        tx.response_body = Some(Bytes::from_static(b"no boundaries here"));

        let rule = MultipartContentTypeAndBodyConsistent;
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(
            found.len(),
            2,
            "one finding per offending message: {found:?}"
        );
        assert!(found
            .iter()
            .any(|v| v.party == Some(crate::lint::Party::Client) && v.message.contains("--xyz")));
        assert!(found
            .iter()
            .any(|v| v.party == Some(crate::lint::Party::Server) && v.message.contains("--abc")));
    }

    #[test]
    fn missing_boundary_marker_reports_violation() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=abc")],
        );
        tx.response_body = Some(Bytes::from_static(b"no boundaries here"));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("--abc"));
    }

    /// The boundary this rule hunts for has to be one the message declared. A
    /// `;` inside a quoted parameter value is not a separator, so there is no
    /// boundary parameter here — the text that reads like one is part of
    /// `foo`'s value. Reading it as a parameter made the rule demand `--abc`
    /// delimiters of a body that was never told to have them.
    #[test]
    fn a_boundary_inside_a_quoted_value_is_not_a_boundary_parameter() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[(
                "content-type",
                "multipart/mixed; foo=\"a; boundary=abc; b=1\"",
            )],
        );
        tx.response_body = Some(Bytes::from_static(b"no boundaries here"));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(
            v.is_none(),
            "no boundary was declared, so there is nothing to look for: {v:?}"
        );
    }

    /// A multipart body the client stopped reading is missing its closing
    /// delimiter for a reason that is not the sender's, and it carries no
    /// over-limit flag to say so: the reading kept every octet it counted.
    #[test]
    fn an_interrupted_body_is_not_a_missing_closing_delimiter() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=abc")],
        );
        tx.response_body = Some(Bytes::from_static(
            b"--abc\r\nContent-Type: text/plain\r\n\r\nhi",
        ));
        let rule = MultipartContentTypeAndBodyConsistent;
        let run = |tx: &crate::http_transaction::HttpTransaction| {
            crate::test_helpers::run_rule(
                &rule,
                tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
            )
        };

        assert!(
            run(&tx).is_some(),
            "read to its end, that body really does lack its closing delimiter"
        );

        tx.response.as_mut().expect("response").body_interrupted = true;
        assert!(
            run(&tx).is_none(),
            "a delimiter the reading never reached is not one the sender omitted"
        );
    }

    #[test]
    fn truncated_body_prefix_skips_boundary_scan() {
        // A truncated prefix is missing the terminating boundary (it sits at the
        // body's end); the rule must skip the scan rather than false-positive.
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=abc")],
        );
        tx.response_body = Some(Bytes::from_static(b"--abc\r\nContent-Type: text/pl"));
        tx.response_body_over_limit = true;
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none(), "truncated prefix must not be boundary-scanned");
    }

    #[test]
    fn missing_final_boundary_reports_violation() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=abc")],
        );
        tx.response_body = Some(Bytes::from_static(b"--abc\r\nPart\r\n--abc\r\n"));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("missing terminating boundary"));
    }

    #[test]
    fn non_multipart_content_type_is_ignored() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "text/plain")],
        );
        tx.response_body = Some(Bytes::from_static(b"no boundaries"));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn no_body_present_is_ignored() {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=abc")],
        );
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn request_body_checked_too() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-type",
            "multipart/form-data; boundary=xyz",
        )]);
        tx.request_body = Some(Bytes::from_static(b"--xyz\r\nfoo\r\n--xyz--\r\n"));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn quoted_boundary_unescaped_ok() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=\"a b\"")],
        );
        tx.response_body = Some(Bytes::from_static(b"--a b\r\nx\r\n--a b--\r\n"));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn malformed_content_type_is_ignored() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "not-a-media-type")],
        );
        tx.response_body = Some(Bytes::from_static(b"no boundaries"));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn empty_or_malformed_boundary_is_ignored() {
        // quoted empty -> helper should treat as missing
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=\"\"")],
        );
        tx.response_body = Some(Bytes::from_static(b"no boundaries"));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());

        // malformed quoted-string -> ignored
        let mut tx2 = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=\"unterminated")],
        );
        tx2.response_body = Some(Bytes::from_static(b"no boundaries"));
        let v2 = crate::test_helpers::run_rule(
            &rule,
            &tx2,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v2.is_none());
    }

    #[test]
    fn request_missing_boundary_marker_reports_violation() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-type",
            "multipart/form-data; boundary=xyz",
        )]);
        tx.request_body = Some(Bytes::from_static(b"no boundaries here"));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        let msg = v.unwrap().message;
        assert!(msg.contains("--xyz"));
        assert!(msg.contains("request"));
    }

    #[test]
    fn request_missing_final_boundary_reports_violation() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-type",
            "multipart/form-data; boundary=xyz",
        )]);
        tx.request_body = Some(Bytes::from_static(b"--xyz\r\nPart\r\n--xyz\r\n"));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("terminating boundary"));
    }

    /// `multipart-body` brackets the preamble and the epilogue but not the
    /// first `dash-boundary ... body-part`, so a body whose only delimiter line
    /// is the closing one encapsulates nothing. This used to pass: the closing
    /// line starts with `--abc`, which was all the first check looked for, so
    /// that check could never fail while the second one passed.
    #[test]
    fn a_body_with_only_the_closing_delimiter_encapsulates_no_part() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=abc")],
        );
        tx.response_body = Some(Bytes::from_static(b"--abc--\r\n"));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a multipart body with no part is not a multipart body");
        assert!(v.message.contains("encapsulates no part"), "{v:?}");
    }

    /// A delimiter line written *after* the closing one is in the epilogue,
    /// which §5.1.1 says implementations must ignore, so it opens no part. The
    /// body below encapsulates nothing at all; counting that line would have
    /// let it pass the check added for exactly this case.
    #[test]
    fn a_delimiter_in_the_epilogue_opens_nothing() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=abc")],
        );
        tx.response_body = Some(Bytes::from_static(b"--abc--\r\n--abc\r\nnot a part\r\n"));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("the only part-opening line is in the epilogue");
        assert!(v.message.contains("encapsulates no part"), "{v:?}");
    }

    /// The minimum RFC 2046 permits, and it must still pass: one part, opened
    /// by a delimiter line and closed by the terminating one.
    #[test]
    fn a_single_empty_part_is_permitted() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=abc")],
        );
        tx.response_body = Some(Bytes::from_static(b"--abc\r\n\r\n\r\n--abc--\r\n"));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none(), "one part is the documented minimum: {v:?}");
    }

    #[test]
    fn quoted_escaped_boundary_unescaped_ok() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=\"a\\\"b\"")],
        );
        // unescaped boundary is: a"b
        tx.response_body = Some(Bytes::from_static(b"--a\"b\r\nx\r\n--a\"b--\r\n"));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn quoted_colon_boundary_ok() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[(
                "content-type",
                "multipart/mixed; boundary=\"gc0pJq0M:08jU534c0p\"",
            )],
        );
        tx.response_body = Some(Bytes::from_static(
            b"--gc0pJq0M:08jU534c0p\r\npart\r\n--gc0pJq0M:08jU534c0p--\r\n",
        ));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    /// Binary part content must not disturb the scan. The fixture used to put
    /// the delimiters *inside* the binary run, where they delimit nothing —
    /// it passed only because the scan was a substring search, so it asserted
    /// the defect rather than the behaviour it was named for.
    #[test]
    fn binary_body_marker_ok() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=bin")],
        );
        tx.response_body = Some(Bytes::from_static(
            b"--bin\r\n\r\n\x00\x01\x02--bin\x03\r\n--bin--\r\n",
        ));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    /// The delimiter is a *line*. Text that merely contains `--abc` delimits
    /// nothing, and a body made entirely of such text used to satisfy both
    /// checks — the exact defect this rule exists to catch, passing.
    #[rstest]
    #[case(b"hello --abc-- world", true)]
    #[case(b"the text --abc appears mid-line and --abc-- too", true)]
    #[case(b"prologue\r\n--abc\r\nx\r\n--abc--\r\n", false)]
    // Bare LF is malformed per RFC 9110 §8.3.3, but the delimiters are plainly
    // there; this rule must not report them as absent.
    #[case(b"--abc\nx\n--abc--\n", false)]
    // A body shorter than the delimiter cannot contain one.
    #[case(b"--a", true)]
    #[case(b"", true)]
    fn delimiter_must_begin_a_line(#[case] body: &[u8], #[case] expect_violation: bool) {
        let rule = MultipartContentTypeAndBodyConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=abc")],
        );
        tx.response_body = Some(Bytes::copy_from_slice(body));
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(
            v.is_some(),
            expect_violation,
            "{:?} -> {v:?}",
            String::from_utf8_lossy(body)
        );
    }

    /// A conforming body settles the question in its first two lines, and the
    /// scan must stop there. Without the early exit it read to the end of every
    /// well-formed multipart message — 34 ms of release-build work for a 16 MiB
    /// body whose answer was known after 150 bytes, and a body may be
    /// `max_body_bytes` large, 64 MiB by default.
    ///
    /// The bound is coarse on purpose: this guards against the scan losing its
    /// exit and walking the whole body again, which costs milliseconds, not
    /// against small changes in constant factors. The measured figure with the
    /// exit in place is tens of microseconds either way.
    #[test]
    fn a_settled_verdict_stops_the_scan() {
        let boundary = "a".repeat(70);
        let mut body = Vec::with_capacity(16 * 1024 * 1024);
        body.extend_from_slice(format!("--{boundary}\r\n\r\n\r\n--{boundary}--\r\n").as_bytes());
        body.resize(16 * 1024 * 1024, b'x');

        let started = std::time::Instant::now();
        // The same conversion production uses. `boundary.as_bytes()` happens to
        // agree here because this fixture is ASCII, and copying that spelling is
        // exactly the re-encoding trap `scan_delimiter_lines` documents.
        let octets = crate::helpers::headers::as_written_octets(&boundary).expect("as-written");
        let scan = scan_delimiter_lines(&body, &octets);
        let elapsed = started.elapsed();

        assert!(scan.opens_a_part && scan.closes);
        assert!(
            elapsed < std::time::Duration::from_millis(50),
            "scanning 16 MiB took {elapsed:?}; the verdict was settled in the first two lines"
        );
    }

    /// Every published snippet is run through the rule, and each NonCompliant
    /// one is pinned to the finding it illustrates. Nothing in the engine does
    /// this, and a rule cannot catch a bad example of its own — the three
    /// families before this one each shipped a snippet their own rule judged
    /// differently from the label. Pinning the *specific* message matters here:
    /// every finding this rule emits mentions the boundary, so asserting that
    /// would assert nothing.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = MultipartContentTypeAndBodyConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let reasons: [(&str, &str); 4] = [
            ("no boundaries here", "does not contain boundary marker"),
            (
                "--abc\nContent-Type: text/plain\n\nhello\n--abc",
                "missing terminating boundary",
            ),
            ("hello --abc-- world", "never at the start of a line"),
            ("--abc--", "encapsulates no part"),
        ];

        for ex in rule.examples() {
            // A snippet may open with the request whose method decides whether
            // the response carries content at all.
            let (method, response) = match ex.snippet.split_once(' ') {
                Some((m, _)) if !m.starts_with("HTTP/") => {
                    let (_, response) = ex
                        .snippet
                        .split_once("\n\n")
                        .expect("a request, then a response");
                    (m, response)
                }
                _ => ("GET", ex.snippet),
            };
            let (head, body) = response
                .split_once("\n\n")
                .unwrap_or_else(|| panic!("example has no body: {:?}", ex.snippet));
            let pairs: Vec<(&str, &str)> = head
                .lines()
                .filter(|l| !l.starts_with("HTTP/"))
                .map(|l| {
                    l.split_once(": ")
                        .unwrap_or_else(|| panic!("not a header line: {l:?}"))
                })
                .collect();
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
            tx.request.method = method.into();
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&pairs);
            tx.response_body = Some(Bytes::copy_from_slice(body.as_bytes()));

            let v = crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            );
            match ex.compliance {
                Compliance::Compliant => assert!(
                    v.is_none(),
                    "rule rejects its Compliant example {:?}: {v:?}",
                    ex.snippet
                ),
                Compliance::NonCompliant => {
                    let v = v.unwrap_or_else(|| {
                        panic!("rule accepts its NonCompliant example {:?}", ex.snippet)
                    });
                    let expected = *reasons
                        .iter()
                        .find(|(b, _)| *b == body)
                        .map(|(_, reason)| reason)
                        .unwrap_or_else(|| {
                            panic!("NonCompliant example {body:?} has no expected finding here")
                        });
                    assert!(
                        v.message.contains(expected),
                        "NonCompliant example {body:?} should fail with {expected:?}: {v:?}"
                    );
                }
            }
        }
    }

    /// The response's octets are the multipart document only where the
    /// exchange hands the document over. A HEAD, 1xx, 204, 205 or 304 response
    /// carries none, and a single-part 206 carries a range of it whose
    /// delimiters fall wherever the range did; a whole-range 206 and a
    /// multipart/byteranges 206 carry the document and are read.
    #[rstest]
    #[case::head("HEAD", 200, "multipart/mixed; boundary=B", None, b"".as_slice(), None)]
    #[case::head_error("HEAD", 404, "multipart/mixed; boundary=B", None, b"".as_slice(), None)]
    #[case::not_modified("GET", 304, "multipart/mixed; boundary=B", None, b"".as_slice(), None)]
    #[case::reset_content("GET", 205, "multipart/mixed; boundary=B", None, b"".as_slice(), None)]
    #[case::no_content("PUT", 204, "multipart/mixed; boundary=B", None, b"".as_slice(), None)]
    #[case::one_range("GET", 206, "multipart/mixed; boundary=B", Some("bytes 0-9/47"), b"--B\r\nConte".as_slice(), None)]
    #[case::whole_range("GET", 206, "multipart/mixed; boundary=B", Some("bytes 0-9/10"), b"--B\r\nConte".as_slice(), Some("multipart_body_terminator_missing"))]
    #[case::byteranges("GET", 206, "multipart/byteranges; boundary=B", None, b"--B\r\nContent-Range: bytes 0-4/100\r\n\r\nhello\r\n".as_slice(), Some("multipart_body_terminator_missing"))]
    #[case::head_is_case_sensitive("Head", 200, "multipart/mixed; boundary=B", None, b"".as_slice(), Some("multipart_body_delimiter_missing"))]
    #[case::get("GET", 200, "multipart/mixed; boundary=B", None, b"".as_slice(), Some("multipart_body_delimiter_missing"))]
    fn only_content_the_exchange_hands_over_is_read(
        #[case] method: &str,
        #[case] status: u16,
        #[case] content_type: &str,
        #[case] content_range: Option<&str>,
        #[case] body: &'static [u8],
        #[case] expected: Option<&str>,
    ) {
        let mut headers = vec![("content-type", content_type)];
        headers.extend(content_range.map(|cr| ("content-range", cr)));
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &headers);
        tx.request.method = method.into();
        tx.response_body = Some(Bytes::from_static(body));
        let rule = MultipartContentTypeAndBodyConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(v.map(|v| v.violation).as_deref(), expected);
    }

    /// A recipient may act on any Content-Type line, so a multipart
    /// declaration on the second one names a boundary the body still has to
    /// use. Only the first line was ever read.
    #[test]
    fn every_content_type_line_is_read() {
        let rule = MultipartContentTypeAndBodyConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[
            ("content-type", "text/plain"),
            ("content-type", "multipart/mixed; boundary=abc"),
        ]);
        tx.response_body = Some(Bytes::from_static(b"no boundaries here"));
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some(), "the second line declares a boundary: {v:?}");
    }

    /// obs-text is legal in a quoted-string, so this is a well-formed
    /// media-type whose boundary is perfectly readable. `to_str` refused the
    /// whole value and the body went unchecked.
    #[test]
    fn obs_text_in_a_neighbouring_parameter_does_not_hide_the_boundary() {
        use hyper::header::HeaderValue;
        let rule = MultipartContentTypeAndBodyConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers.insert(
            "content-type",
            HeaderValue::from_bytes(b"multipart/mixed; boundary=abc; foo=\"\xe4\"").unwrap(),
        );
        tx.response_body = Some(Bytes::from_static(b"no boundaries here"));
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some(), "the boundary is readable: {v:?}");
    }

    /// When the text is present but never at a line start, the finding says so
    /// rather than claiming the boundary is absent — the body does carry it,
    /// just nowhere it can delimit anything.
    #[test]
    fn off_line_text_is_named_as_such() {
        let rule = MultipartContentTypeAndBodyConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=abc")],
        );
        tx.response_body = Some(Bytes::from_static(b"hello --abc-- world"));
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("text that delimits nothing is a violation");
        assert!(v.message.contains("never at the start of a line"), "{v:?}");
    }

    /// A gzip member header, the ten octets every gzip-coded body begins with:
    /// no line in it begins with the boundary.
    const GZIP_OCTETS: &[u8] = &[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff];

    /// A coded content is not the multipart document, so its octets are not
    /// scanned for delimiter lines, in either direction. A capture removes the
    /// chunked framing and nothing else, so a transfer coding beneath it is
    /// still on the octets; `chunked` alone and `identity` leave them the
    /// document, and the missing delimiter is reported.
    #[rstest]
    #[case::content_coded(true, ("content-encoding", "gzip"), false)]
    #[case::content_coded_request(false, ("content-encoding", "gzip"), false)]
    #[case::content_coded_folded(true, ("content-encoding", "GZip"), false)]
    #[case::transfer_coded(true, ("transfer-encoding", "gzip, chunked"), false)]
    #[case::transfer_coded_request(false, ("transfer-encoding", "gzip, chunked"), false)]
    #[case::chunked_only(true, ("transfer-encoding", "chunked"), true)]
    #[case::chunked_only_request(false, ("transfer-encoding", "chunked"), true)]
    #[case::identity(true, ("content-encoding", "identity"), true)]
    fn a_coded_body_is_not_scanned(
        #[case] response: bool,
        #[case] coding: (&str, &str),
        #[case] expect_violation: bool,
    ) {
        let rule = MultipartContentTypeAndBodyConsistent;
        let mut tx = if response {
            crate::test_helpers::make_test_transaction_with_response(
                200,
                &[("content-type", "multipart/mixed; boundary=abc"), coding],
            )
        } else {
            let mut tx = crate::test_helpers::make_test_transaction();
            tx.request.method = "POST".into();
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
                ("content-type", "multipart/form-data; boundary=abc"),
                coding,
            ]);
            tx
        };
        let body = Some(Bytes::from_static(GZIP_OCTETS));
        if response {
            tx.response_body = body;
        } else {
            tx.request_body = body;
        }
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(v.is_some(), expect_violation, "{v:?}");
    }

    /// Only the scan is declined. Zero octets decode to nothing whatever coding
    /// the field names, so an empty coded content still carries no delimiter.
    #[rstest]
    #[case::content_coded(("content-encoding", "gzip"))]
    #[case::transfer_coded(("transfer-encoding", "gzip, chunked"))]
    fn an_empty_coded_body_still_carries_no_delimiter(#[case] coding: (&str, &str)) {
        let rule = MultipartContentTypeAndBodyConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "multipart/mixed; boundary=abc"), coding],
        );
        tx.response_body = Some(Bytes::new());
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(
            v.map(|v| v.violation).as_deref(),
            Some("multipart_body_delimiter_missing"),
        );
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "multipart_content_type_and_body_consistent");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
