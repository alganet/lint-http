// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::problem_details::{PROBLEM_DETAILS_MISSING, RFC_9457_1};
use crate::violations::ViolationDef;

/// One entry, and it is advice: an error response with no error format on it.
static DECLARED: &[&ViolationDef] = &[&PROBLEM_DETAILS_MISSING];

pub struct ProblemDetailsContentType;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9457_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9457",
    section: Some("3"),
    url: "https://www.rfc-editor.org/rfc/rfc9457.html#section-3",
    note: "The problem details JSON object, and the media type that identifies it: `application/problem+json`",
};
const RFC_9457_B: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9457",
    section: Some("B"),
    url: "https://www.rfc-editor.org/rfc/rfc9457.html#appendix-B",
    note: "The equivalent XML format and its media type, `application/problem+xml` — the second value this rule accepts is defined in an appendix, not in the body of the document",
};
const RFC_9110_8_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3",
    note: "The field this rule reads: that it is a singleton and what recipients do when it is sent twice (the reason a duplicated field line is declined), and, in §8.3.1, that its type and subtype tokens are case-insensitive",
};

const RFC_4918_16: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 4918",
    section: Some("16"),
    url: "https://www.rfc-editor.org/rfc/rfc4918.html#section-16",
    note: "WebDAV's error format: a top-level `error` element in the \"DAV:\" namespace, which a server SHOULD use for the conditions the document defines, served as `application/xml` (§8.2) -- the reason an error body in that format is not advised",
};
const SOAP_1_1_6_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "SOAP 1.1",
    section: Some("6.2"),
    url: "https://www.w3.org/TR/2000/NOTE-SOAP-20000508/#_Toc478383529",
    note: "A SOAP 1.1 error is a 500 carrying a SOAP Fault in an `Envelope`, served as `text/xml` (§6) -- the reason an error body in that format is not advised",
};
const ODATA_JSON_21_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "OData JSON Format",
    section: Some("21.1"),
    url: "https://docs.oasis-open.org/odata/odata-json-format/v4.01/odata-json-format-v4.01.html#sec_ErrorResponse",
    note: "OData's JSON error body, a single object with one `error` member, which Protocol §9.4 defers to and Protocol §8.1.5 names by the `OData-Version` field every OData response carries -- the reason an OData error is not advised",
};
const JSON_RPC_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "JSON-RPC 2.0",
    section: Some("5"),
    url: "https://www.jsonrpc.org/specification#response_object",
    note: "A JSON-RPC server MUST reply with a Response object, named by a `jsonrpc` member of exactly \"2.0\" and carrying an `error` member on error -- the reason a JSON-RPC error is not advised",
};

impl RuleMeta for ProblemDetailsContentType {
    fn id(&self) -> &'static str {
        "problem_details_content_type"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Reports an error response (4xx or 5xx) whose `Content-Type` is one of the three **generic** JSON or XML media types — `application/json`, `application/xml`, `text/xml` — as a candidate for problem details, the format RFC 9457 defines to carry machine-readable details of an error as `application/problem+json` or `application/problem+xml`. RFC 9457 obsoletes RFC 7807.\n\n**The finding is advisory: no RFC requires problem details.** RFC 9457 says they \"can be used with any HTTP status code, but they most naturally fit the semantics of 4xx and 5xx responses\", which is where this rule looks, and it twice says that a sender with a format of its own should keep it: §1 notes that where the response is still a representation of a resource \"it's often preferable to describe the relevant details in that application's format\", and §4 that problem details are \"intended to avoid the necessity of establishing new 'fault' or 'error' document formats, not to replace existing domain-specific formats\". A finding means this error response carries no error format at all, not that its sender did anything wrong.\n\nThat is why the reported set stops at the three generic media types. A subtype ending in `+json` or `+xml` (`application/hal+json`, `application/vnd.api+json`) names a specific format, so the sender has the one RFC 9457 prefers and the rule says nothing. Five protocols that ride on HTTP fix the format of their errors under a generic type, and name themselves where a reader can see it. An OAuth 2.0 token request names its protocol in the `grant_type` its form-encoded content carries (RFC 6749 §4.1.3), and §5.2 fixes the error that answers it: an `error` member, with its siblings, in an `application/json` object. An OData service MUST name its protocol in `OData-Version` on every response, and OData JSON Format §21.1 fixes the error body. A JSON-RPC 2.0 response names its protocol in a `jsonrpc` member of exactly \"2.0\" and carries its error in an `error` member (§5), and a batch is an array of them (§6). An XML document names its format in its document element: RFC 4918 §16's top-level `error` element in the \"DAV:\" namespace, which a WebDAV server SHOULD use and serves as `application/xml`, and SOAP 1.1 §6.2's `Envelope` holding a fault, which a SOAP 1.1 server MUST send on a 500 as `text/xml`. An error in any of the five is not reported: problem details in its place would break the sentence its client reads errors by. All but OData are read from the captured octets, so content under a content coding, or beside a response to HEAD, is not read and the advice stands. It also says nothing about a `Content-Type` it cannot parse, which is `content_type_valid`'s finding, nor about a response carrying no `Content-Type` at all, which is `content_type_present`'s. A response carrying **two** `Content-Type` field lines is declined for a third reason: RFC 9110 §8.3 says recipients often act on the last syntactically valid member, so which media type the peer reads is not knowable, and `content_type_valid` reports the duplication itself."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9457_1,
            RFC_9457_3,
            RFC_9457_B,
            RFC_9110_8_3,
            RFC_4918_16,
            SOAP_1_1_6_2,
            ODATA_JSON_21_1,
            JSON_RPC_5,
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
                label: Some("problem details, in the media type that names them"),
                snippet: "HTTP/1.1 400 Bad Request\nContent-Type: application/problem+json\n\n{\"type\":\"https://example.com/probs/out-of-credit\",\"title\":\"You do not have enough credit\",\"status\":400}",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("an application's own error format — RFC 9457 §4 says to keep it"),
                snippet: "HTTP/1.1 422 Unprocessable Content\nContent-Type: application/vnd.api+json\n\n{\"errors\":[{\"status\":\"422\",\"title\":\"must be a positive integer\"}]}",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("WebDAV's own error format, which RFC 4918 §16 asks a server to use"),
                snippet: "HTTP/1.1 403 Forbidden\nContent-Type: application/xml; charset=\"utf-8\"\n\n<?xml version=\"1.0\" encoding=\"utf-8\" ?>\n<D:error xmlns:D=\"DAV:\"><D:need-privileges/></D:error>",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("the content is problem details; the media type does not say so"),
                snippet: "HTTP/1.1 500 Internal Server Error\nContent-Type: application/json\n\n{\"type\":\"https://example.com/probs/internal\",\"title\":\"Internal error\",\"status\":500}",
            },
        ]
    }
}

impl Rule for ProblemDetailsContentType {
    // No sentence scopes this rule to responses on its own. What does is the
    // status gate below: the question the rule asks is about a status code, and
    // only a response has one. The cite lives there, at its narrowest site,
    // rather than being repeated here.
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

            // The permission is unconditional and the fit is not, so the gate is the
            // second half of the sentence: nothing is wrong with problem details on
            // a 200, and there is nothing to advise about one either.
            // cite(RFC 9457 § 1): "Problem details can be used with any HTTP status code, but they most naturally fit the semantics of 4xx and 5xx responses."
            if resp.status < 400 {
                return None;
            }

            // A response with no `Content-Type` is `content_type_present`'s
            // finding, and a value that is not a media type is
            // `content_type_valid`'s. Neither is answered here.
            //
            // Neither is a second field line: that rule reports it, and this one
            // cannot advise past it, because `get` reads the first value while the
            // recipient is likely to act on the last. Advising against a media type
            // the peer never reads would be advice about a message that does not
            // exist -- and the last line here may well be `application/problem+json`.
            // cite(RFC 9110 § 8.3): "Recipients often attempt to handle this error by using the last syntactically valid member of the list, leading to potential interoperability and security issues if different implementations have different error handling behaviors."
            if resp.headers.get_all("content-type").iter().count() > 1 {
                return None;
            }

            // As written: a parameter may carry `obs-text` in a quoted-string.
            let ct_str = crate::helpers::headers::first_field_line_as_written(
                &resp.headers,
                "content-type",
            )?;
            let parsed = crate::helpers::media_type::parse_media_type(&ct_str).ok()?;

            // Folded once, here, rather than at each comparison below.
            // cite(RFC 9110 § 8.3.1): "The type and subtype tokens are case-insensitive."
            let t = parsed.type_.to_ascii_lowercase();
            let sub = parsed.subtype.to_ascii_lowercase();

            // The response already carries problem details. The JSON serialization
            // is named in the body of the document and the XML one only in an
            // appendix, so the two halves of this test come from two places.
            // cite(RFC 9457 § 3): "When serialized in a JSON document, that format is identified with the "application/problem+json" media type."
            // cite(RFC 9457 § B): "The media type for this format is "application/problem+xml"."
            if t == "application" && (sub == "problem+json" || sub == "problem+xml") {
                return None;
            }

            // Only the three media types that name a syntax and no format on top of
            // it: `application/json` is the media type for JSON text, and RFC 7303
            // names its two XML counterparts in the same breath as "a more specific
            // media type", which is the distinction this table draws. What the
            // §4.1 SHOULD requires is not borrowed here -- it is the *document
            // entities* bullet of a four-way list, and it is quoted for the contrast
            // it draws, not for its modal. `text/xml` is in the table because its
            // registration is `application/xml`'s with one field changed.
            // cite(RFC 8259 § 11): "The media type for JSON text is application/json."
            // cite(RFC 7303 § 4.1): "The media types application/xml or text/xml, or a more specific media type (see Section 9.6), SHOULD be used."
            // cite(RFC 7303 § 9.2): "The registration information for text/xml is in all respects the same as that given for application/xml above (Section 9.1), except that the "Type name" is "text"."
            //
            // A `+json` or `+xml` subtype is a sender naming a format it already
            // has, which is the case the document twice says to leave alone.
            // cite(RFC 9457 § 1): "If the response is still a representation of a resource, for example, it's often preferable to describe the relevant details in that application's format."
            // cite(RFC 9457 § 4): "Problem details are intended to avoid the necessity of establishing new "fault" or "error" document formats, not to replace existing domain-specific formats."
            if !matches!(
                (t.as_str(), sub.as_str()),
                ("application", "json") | ("application", "xml") | ("text", "xml")
            ) {
                return None;
            }

            // A protocol that fixes the format of its errors leaves nothing to
            // advise: problem details in its place would break the sentence the
            // client reads errors by, and the finding's premise, an error with no
            // format at all, is untrue of it.
            if carries_a_protocols_error_format(tx, resp, &sub) {
                return None;
            }

            // No sentence in RFC 9457 is violated by any of this: what is left once
            // the document's own exemptions are honoured is the case it was written
            // for, an application with no error format of its own. So the finding is
            // advice and the message says so.
            Some(ctx.report_with(&PROBLEM_DETAILS_MISSING, format!(
                    "Error response carries the generic media type '{}'; problem details (RFC 9457) would describe the error in a machine-readable form, as 'application/problem+json' or 'application/problem+xml'. Advisory: no RFC requires them, and an application that already has an error format of its own should keep using it",
                    ct_str
                )))
        };
        Vec::from_iter(finding())
    }
}

/// Whether an error response carries the format a protocol fixes for its
/// errors, named the way that protocol names itself: OData in a field, OAuth
/// 2.0 in its token request's `grant_type`, JSON-RPC in a member of the body,
/// and WebDAV and SOAP 1.1 in an XML document element.
fn carries_a_protocols_error_format(
    tx: &crate::http_transaction::HttpTransaction,
    resp: &crate::http_transaction::ResponseInfo,
    subtype: &str,
) -> bool {
    // Every OData response names its protocol, and the protocol fixes the error
    // body for each of its formats.
    // cite(OData Protocol § 8.1.5): "OData services MUST include the OData-Version header on a response to specify the version of the protocol used to generate the response payload."
    // cite(OData Protocol § 9.4): "The representation of an error response body is format-specific."
    // cite(OData JSON Format § 21.1): "The error response MUST be a single JSON object."
    // cite(OData JSON Format § 21.1): "This object MUST have a single name/value pair named error."
    if resp.headers.contains_key("odata-version") {
        return true;
    }

    // An OAuth 2.0 token request names its protocol in the `grant_type` its
    // form-encoded content carries, and § 5.2 fixes the error that answers it:
    // `error` and its siblings in an `application/json` object, which is what an
    // OAuth client parses.
    if crate::helpers::access_token::token_error_in(tx, resp) {
        return true;
    }

    // The other two are read from the content, so only where the octets are
    // the document the type labels. A content coding leaves them the coded
    // form, and a response to HEAD has none to read; in either the advice
    // stands, as it did before any octet was read.
    let labelled = crate::helpers::response_content::response_content(
        &tx.request.method,
        resp.status,
        &resp.headers,
    ) == crate::helpers::response_content::ResponseContent::Labelled;
    let Some(octets) = tx.response_body.as_ref().filter(|_| {
        labelled && !crate::helpers::content_coding::captured_octets_coded(&resp.headers)
    }) else {
        return false;
    };

    // An XML document names its format in its document element. WebDAV's error
    // is a top-level `error` in the "DAV:" namespace, served as
    // `application/xml` (and as `text/xml`, deprecated and still accepted);
    // SOAP 1.1's is an `Envelope` holding a fault, served as `text/xml` on a 500.
    // cite(RFC 4918 § 16): "A server supporting this specification SHOULD use the XML error whenever a precondition or postcondition defined in this document is violated."
    // cite(RFC 4918 § 16): "In all other error responses where this specification's 'error' body is used, the precondition/postcondition XML element MUST be returned as the child of a top-level 'error' element in the response body, unless otherwise negotiated by the request, along with an appropriate response status."
    // cite(RFC 4918 § 14): "All elements defined here are in the "DAV:" namespace."
    // cite(RFC 4918 § 8.2): "When XML is used for a request or response body, the Content-Type type SHOULD be application/xml."
    // cite(SOAP 1.1 § 6.2): "In case of a SOAP error while processing the request, the SOAP HTTP server MUST issue an HTTP 500 "Internal Server Error" response and include a SOAP message in the response containing a SOAP Fault element (see section 4.4) indicating the SOAP processing error."
    // cite(SOAP 1.1 § 6): "HTTP applications MUST use the media type "text/xml" according to RFC 2376 [3] when including SOAP entity bodies in HTTP messages."
    // cite(SOAP 1.1 § 4.1.2): "A SOAP message MUST have an Envelope element associated with the "http://schemas.xmlsoap.org/soap/envelope/" namespace."
    if subtype == "xml" {
        return document_element(octets)
            .is_some_and(|(ns, local)| names_a_protocols_error_format(ns, local));
    }

    // A JSON-RPC 2.0 response names its protocol in its `jsonrpc` member, and a
    // batch is an array of such responses.
    // cite(JSON-RPC 2.0 § 5): "When a rpc call is made, the Server MUST reply with a Response, except for in the case of Notifications."
    // cite(JSON-RPC 2.0 § 5): "A String specifying the version of the JSON-RPC protocol. MUST be exactly "2.0"."
    // cite(JSON-RPC 2.0 § 5): "This member is REQUIRED on error."
    // cite(JSON-RPC 2.0 § 6): "The Server should respond with an Array containing the corresponding Response objects, after all of the batch Request objects have been processed."
    let is_response =
        |v: &serde_json::Value| v.get("jsonrpc").and_then(serde_json::Value::as_str) == Some("2.0");
    match serde_json::from_slice::<serde_json::Value>(octets) {
        Ok(serde_json::Value::Array(items)) => !items.is_empty() && items.iter().all(is_response),
        Ok(value) => is_response(&value),
        Err(_) => false,
    }
}

/// Whether a document element's expanded name is one of the two error formats
/// a protocol fixes: WebDAV's `error` and SOAP 1.1's `Envelope`.
fn names_a_protocols_error_format(ns: Option<&[u8]>, local: &[u8]) -> bool {
    // cite(SOAP 1.1 § 4): "The Envelope is the top element of the XML document representing the message."
    matches!(
        (ns, local),
        (Some(b"DAV:"), b"error")
            | (
                Some(b"http://schemas.xmlsoap.org/soap/envelope/"),
                b"Envelope"
            )
    )
}

/// The document element of an XML document, as its namespace name and local
/// part: the one question this rule asks of the octets, and not a parser.
///
/// `None` wherever the answer is not in hand -- a start tag that does not close
/// inside the octets, a prefix no attribute on it binds, octets that are not an
/// XML document. The document element is the first element, so its own
/// attributes are the only namespace declarations in scope. A `None` leaves the
/// advice standing, which is what this rule said before it read any octet.
fn document_element(octets: &[u8]) -> Option<(Option<&[u8]>, &[u8])> {
    // cite(XML 1.0 § 2.8): "prolog ::= XMLDecl? Misc* (doctypedecl Misc*)?"
    let tag =
        skip_prolog(octets.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(octets))?.strip_prefix(b"<")?;
    let name_end = tag
        .iter()
        .position(|&b| is_xml_space(b) || b == b'/' || b == b'>')?;
    let (qname, attributes) = tag.split_at(name_end);
    let declared = namespace_declarations(attributes)?;
    // cite(Namespaces in XML § 6.2): "If there is a default namespace declaration in scope, the expanded name corresponding to an unprefixed element name has the URI of the default namespace as its namespace name."
    match qname.iter().position(|&b| b == b':') {
        Some(colon) => {
            let (prefix, local) = (&qname[..colon], &qname[colon + 1..]);
            let (_, ns) = declared.iter().find(|(p, _)| *p == Some(prefix))?;
            Some((Some(*ns), local))
        }
        None => {
            // cite(Namespaces in XML § 6.2): "The attribute value in a default namespace declaration MAY be empty. This has the same effect, within the scope of the declaration, of there being no default namespace."
            let ns = declared
                .iter()
                .find(|(p, _)| p.is_none())
                .map(|(_, ns)| *ns)
                .filter(|ns| !ns.is_empty());
            Some((ns, qname))
        }
    }
}

// cite(XML 1.0 § 2.3): "S ::= (#x20 | #x9 | #xD | #xA)+"
fn is_xml_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn trim_xml_space(octets: &[u8]) -> &[u8] {
    let start = octets
        .iter()
        .position(|&b| !is_xml_space(b))
        .unwrap_or(octets.len());
    let end = octets
        .iter()
        .rposition(|&b| !is_xml_space(b))
        .map_or(start, |i| i + 1);
    octets.get(start..end).unwrap_or_default()
}

/// What follows `open` and the first `close` after it, or `None` when it does
/// not start with `open` or `close` never comes.
fn past<'a>(octets: &'a [u8], open: &[u8], close: &[u8]) -> Option<&'a [u8]> {
    let after = octets.strip_prefix(open)?;
    let at = after.windows(close.len()).position(|w| w == close)?;
    after.get(at + close.len()..)
}

/// The octets from the document element's `<` on: the XML declaration, comments,
/// processing instructions, white space and a document type declaration skipped.
// cite(XML 1.0 § 2.8): "Misc ::= Comment | PI | S"
fn skip_prolog(mut rest: &[u8]) -> Option<&[u8]> {
    loop {
        rest = trim_xml_space(rest);
        if rest.starts_with(b"<!DOCTYPE") {
            // An internal subset holds `>` inside its brackets.
            let mut depth = 0usize;
            let end = rest.iter().position(|&b| {
                if b == b'[' {
                    depth += 1;
                } else if b == b']' {
                    depth = depth.saturating_sub(1);
                }
                b == b'>' && depth == 0
            })?;
            rest = rest.get(end + 1..)?;
        } else if let Some(after) = past(rest, b"<?", b"?>").or_else(|| past(rest, b"<!--", b"-->"))
        {
            rest = after;
        } else {
            return Some(rest);
        }
    }
}

/// One namespace declaration: the prefix it binds, `None` for the default
/// namespace, and the namespace name.
type Declaration<'a> = (Option<&'a [u8]>, &'a [u8]);

/// The namespace declarations on a start tag, as `(prefix, namespace name)`,
/// with `None` for the default namespace; `None` for the whole when the tag
/// does not close inside the octets or an attribute is not `name = "value"`.
// cite(XML 1.0 § 3.1): "Attribute ::= Name Eq AttValue"
// cite(Namespaces in XML § 3): "PrefixedAttName ::= 'xmlns:' NCName"
fn namespace_declarations(mut rest: &[u8]) -> Option<Vec<Declaration<'_>>> {
    let mut declared = Vec::new();
    loop {
        rest = trim_xml_space(rest);
        if matches!(rest.first()?, b'>' | b'/') {
            return Some(declared);
        }
        let eq = rest.iter().position(|&b| b == b'=')?;
        let name = trim_xml_space(&rest[..eq]);
        let value = trim_xml_space(&rest[eq + 1..]);
        let quote = *value.first().filter(|q| matches!(q, b'"' | b'\''))?;
        let close = value[1..].iter().position(|&b| b == quote)? + 1;
        if name == b"xmlns" {
            declared.push((None, &value[1..close]));
        } else if let Some(prefix) = name.strip_prefix(b"xmlns:") {
            declared.push((Some(prefix), &value[1..close]));
        }
        rest = &value[close + 1..];
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ProblemDetailsContentType;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// The one entry, and its severity: `info`, because no sentence is broken
    /// and the message contradicts nothing. A `[violations.*]` key is what
    /// raises it for an operator who wants problem details everywhere.
    #[test]
    fn the_advisory_finding_names_its_entry_and_carries_its_severity() {
        let rule = ProblemDetailsContentType;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            500,
            &[("content-type", "application/json")],
        );
        let found = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(found.violation, "problem_details_missing");
        assert_eq!(found.severity, crate::lint::Severity::Info);
    }

    #[rstest]
    #[case(400, Some("application/problem+json"), false)]
    #[case(400, Some("application/PROBLEM+JSON"), false)]
    #[case(400, Some("application/problem+JSON"), false)]
    #[case(500, Some("application/problem+xml"), false)]
    #[case(500, Some("application/json"), true)]
    #[case(500, Some("APPLICATION/JSON"), true)]
    #[case(404, Some("application/json; charset=utf-8"), true)]
    #[case(500, Some("application/xml"), true)]
    #[case(500, Some("text/xml"), true)]
    // A `+json` / `+xml` subtype names a format the sender already has, which is
    // the case RFC 9457 §1 and §4 say is often the better answer. Each of these
    // was reported before the premise was audited.
    #[case(500, Some("application/hal+json"), false)]
    #[case(500, Some("application/vnd.api+json"), false)]
    #[case(500, Some("application/soap+xml"), false)]
    // Not a registered media type at all, so the rule has nothing to say.
    #[case(500, Some("text/problem+json"), false)]
    #[case(500, Some("text/json"), false)]
    #[case(500, Some("application/problem+xml; charset=utf-8"), false)]
    #[case(500, Some("text/html"), false)]
    #[case(500, Some("not-a-media"), false)]
    #[case(200, Some("application/json"), false)]
    #[case(399, Some("application/json"), false)]
    #[case(404, None, false)]
    fn check_cases(
        #[case] status: u16,
        #[case] content_type: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = ProblemDetailsContentType;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(
                &content_type
                    .map(|v| ("content-type", v))
                    .into_iter()
                    .collect::<Vec<_>>(),
            ),

            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        if expect_violation {
            assert!(v.is_some(), "expected a finding for {content_type:?}");
            let msg = v.unwrap().message;
            // Keyed on the clause that distinguishes this finding, not on the
            // wording of the advice around it.
            assert!(msg.contains("generic media type"), "{msg}");
            assert!(msg.contains(content_type.unwrap()), "{msg}");
        } else {
            assert!(
                v.is_none(),
                "unexpected finding for {content_type:?}: {v:?}"
            );
        }
        Ok(())
    }

    /// Two `Content-Type` field lines: `content_type_valid`
    /// reports the duplication, and this rule declines rather than advise
    /// against a value the recipient is unlikely to be the one acting on. Both
    /// orders, because reading the first value is what makes the order matter.
    #[rstest]
    #[case(&["application/json", "application/problem+json"])]
    #[case(&["application/problem+json", "application/json"])]
    fn duplicate_content_type_lines_are_declined(#[case] values: &[&str]) {
        let rule = ProblemDetailsContentType;
        let pairs: Vec<(&str, &str)> = values.iter().map(|v| ("content-type", *v)).collect();
        let tx = crate::test_helpers::make_test_transaction_with_response(500, &pairs);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none(), "{values:?}: {v:?}");
    }

    /// The neighbour named above reports the message this rule declines, so the
    /// decline costs no coverage. Executed rather than assumed.
    #[test]
    fn the_owning_rule_reports_the_duplication_this_rule_declines() {
        use crate::rules::RuleMeta as _;
        let owner = crate::rules::content_type_valid::ContentTypeValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            500,
            &[
                ("content-type", "application/json"),
                ("content-type", "application/problem+json"),
            ],
        );
        let v = crate::test_helpers::run_rule(
            &owner,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[owner.id()]),
        );
        assert!(v.is_some(), "the owning rule said nothing");
    }

    #[test]
    fn needs_a_response() {
        let rule = ProblemDetailsContentType;
        assert!(rule.needs_response());
    }

    /// Each published snippet, judged by this rule, must reach the verdict its
    /// label carries -- and at least one of them must actually produce the
    /// finding, so the guard cannot pass by never firing.
    #[test]
    fn published_examples_are_judged_by_this_rule() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = ProblemDetailsContentType;
        let mut saw_a_finding = false;

        for ex in rule.examples() {
            let mut lines = ex.snippet.lines();
            let status = lines
                .next()
                .and_then(|line| line.strip_prefix("HTTP/1.1 "))
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|code| code.parse::<u16>().ok())
                .unwrap_or_else(|| {
                    panic!(
                        "the first line of an example is its status line: {:?}",
                        ex.snippet
                    )
                });
            let headers: Vec<(&str, &str)> = lines
                .by_ref()
                .take_while(|l| !l.trim().is_empty())
                .map(|l| {
                    l.split_once(": ")
                        .unwrap_or_else(|| panic!("not a field line: {l:?}"))
                })
                .collect();
            // The content is judged too: a WebDAV error is compliant for what its
            // document element says, not for its media type.
            let body = lines.collect::<Vec<_>>().join("\n");

            let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &headers);
            tx.response_body = Some(bytes::Bytes::from(body));
            let v = crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
            );
            match ex.compliance {
                Compliance::Compliant => assert!(v.is_none(), "{}: {v:?}", ex.snippet),
                Compliance::NonCompliant => {
                    assert!(v.is_some(), "{}", ex.snippet);
                    saw_a_finding = true;
                }
            }
        }
        assert!(saw_a_finding, "no published example reaches the finding");
    }

    /// An error in the format a protocol fixes -- OData's, named by its field,
    /// JSON-RPC's, named by its member, WebDAV's `error` and SOAP 1.1's
    /// `Envelope`, named by their document element -- is not advised to replace
    /// it. Everything else keeps the advice: the same shape with nothing naming
    /// the protocol, an element of that name in another namespace, a prefix
    /// nothing binds, an application's own `<Error>`, content under a coding,
    /// and octets that stop before the answer.
    #[rstest]
    #[case::dav_prefixed("application/xml; charset=\"utf-8\"", &[], "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\n<D:error xmlns:D=\"DAV:\"><D:need-privileges/></D:error>", false)]
    #[case::dav_default("application/xml", &[], "<error xmlns=\"DAV:\"><no-conflicting-lock/></error>", false)]
    #[case::dav_single_quotes("text/xml", &[], "<d:error xmlns:s='http://sabredav.org/ns' xmlns:d='DAV:'><s:exception>NotFound</s:exception></d:error>", false)]
    #[case::dav_bom_comment_pi("application/xml", &[], "\u{feff}<?xml version=\"1.0\"?>\n<!-- held -->\n<?proc x?>\n<D:error\n  xmlns:D = \"DAV:\"\n><D:lock-token-submitted/></D:error>", false)]
    #[case::dav_doctype_subset("application/xml", &[], "<?xml version=\"1.0\"?><!DOCTYPE error [ <!ELEMENT error ANY> ]><error xmlns=\"DAV:\"/>", false)]
    #[case::soap11_fault("text/xml; charset=utf-8", &[], "<?xml version=\"1.0\"?><soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><soap:Fault><faultcode>soap:Server</faultcode><faultstring>x</faultstring></soap:Fault></soap:Body></soap:Envelope>", false)]
    #[case::other_namespace("application/xml", &[], "<D:error xmlns:D=\"urn:example:\"><D:x/></D:error>", true)]
    #[case::unbound_prefix("application/xml", &[], "<D:error><D:need-privileges/></D:error>", true)]
    #[case::undeclared_default("application/xml", &[], "<error><x/></error>", true)]
    #[case::emptied_default("application/xml", &[], "<error xmlns=\"\"><x/></error>", true)]
    #[case::dav_child_not_root("application/xml", &[], "<wrap xmlns:D=\"DAV:\"><D:error/></wrap>", true)]
    #[case::soap12_namespace("application/xml", &[], "<env:Envelope xmlns:env=\"http://www.w3.org/2003/05/soap-envelope\"/>", true)]
    #[case::s3_own_format("application/xml", &[], "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>NoSuchKey</Code></Error>", true)]
    #[case::coded("application/xml", &[("content-encoding", "gzip")], "<error xmlns=\"DAV:\"/>", true)]
    #[case::tag_never_closes("application/xml", &[], "<D:error xmlns:D=\"DAV:", true)]
    #[case::xml_in_json_is_not_read("application/json", &[], "<error xmlns=\"DAV:\"/>", true)]
    #[case::odata_json("application/json;odata.metadata=minimal", &[("odata-version", "4.0")], "{\"error\":{\"code\":\"NotFound\",\"message\":\"x\"}}", false)]
    #[case::odata_xml("application/xml", &[("odata-version", "4.01")], "<m:error xmlns:m=\"http://docs.oasis-open.org/odata/ns/metadata\"/>", false)]
    #[case::odata_shape_without_the_field("application/json", &[], "{\"error\":{\"code\":\"NotFound\",\"message\":\"x\"}}", true)]
    #[case::jsonrpc("application/json", &[], "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32603,\"message\":\"Internal error\"},\"id\":1}", false)]
    #[case::jsonrpc_batch("application/json", &[], "[{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"x\"},\"id\":null}]", false)]
    #[case::jsonrpc_member_absent("application/json", &[], "{\"error\":{\"code\":-32603,\"message\":\"x\"},\"id\":1}", true)]
    #[case::jsonrpc_other_version("application/json", &[], "{\"jsonrpc\":\"1.0\",\"error\":{\"code\":-32603,\"message\":\"x\"}}", true)]
    #[case::jsonrpc_version_not_a_string("application/json", &[], "{\"jsonrpc\":2.0,\"error\":{}}", true)]
    #[case::jsonrpc_batch_mixed("application/json", &[], "[{\"jsonrpc\":\"2.0\",\"error\":{},\"id\":1},{\"error\":{}}]", true)]
    #[case::empty_array("application/json", &[], "[]", true)]
    #[case::jsonrpc_coded("application/json", &[("content-encoding", "gzip")], "{\"jsonrpc\":\"2.0\",\"error\":{},\"id\":1}", true)]
    #[case::jsonrpc_truncated("application/json", &[], "{\"jsonrpc\":\"2.0\",\"error\":{", true)]
    fn an_error_format_a_protocol_fixes(
        #[case] content_type: &str,
        #[case] extra: &[(&str, &str)],
        #[case] body: &str,
        #[case] expect_violation: bool,
    ) {
        let mut fields = vec![("content-type", content_type)];
        fields.extend_from_slice(extra);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(403, &fields);
        tx.response_body = Some(bytes::Bytes::copy_from_slice(body.as_bytes()));
        let v = crate::test_helpers::run_rule(
            &ProblemDetailsContentType,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "problem_details_content_type",
            ]),
        );
        assert_eq!(v.is_some(), expect_violation, "{body}: {v:?}");
    }

    /// RFC 6749 § 5.2 fixes a token request's error, and the request names the
    /// protocol in the `grant_type` its form-encoded content carries. Without
    /// that request an `error` member names nothing, and the advice stands; so
    /// it does for an `error` that is not a string, or content under a coding.
    #[rstest]
    #[case::invalid_grant("grant_type=authorization_code&code=x", "application/x-www-form-urlencoded", "POST", "{\"error\":\"invalid_grant\",\"error_description\":\"expired\"}", &[], false)]
    #[case::refresh("client_id=c&grant_type=refresh_token&refresh_token=r", "application/x-www-form-urlencoded; charset=UTF-8", "POST", "{\"error\":\"invalid_client\"}", &[], false)]
    #[case::no_grant_type("name=widget", "application/x-www-form-urlencoded", "POST", "{\"error\":\"invalid_request\"}", &[], true)]
    #[case::a_name_that_only_ends_in_it("x_grant_type=y", "application/x-www-form-urlencoded", "POST", "{\"error\":\"invalid_request\"}", &[], true)]
    #[case::json_request("{\"grant_type\":\"password\"}", "application/json", "POST", "{\"error\":\"invalid_request\"}", &[], true)]
    #[case::not_a_post("grant_type=password", "application/x-www-form-urlencoded", "PUT", "{\"error\":\"invalid_request\"}", &[], true)]
    #[case::error_not_a_string("grant_type=password", "application/x-www-form-urlencoded", "POST", "{\"error\":{\"code\":1}}", &[], true)]
    #[case::coded("grant_type=password", "application/x-www-form-urlencoded", "POST", "{\"error\":\"invalid_grant\"}", &[("content-encoding", "gzip")], true)]
    fn a_token_requests_error_is_in_the_format_rfc_6749_fixes(
        #[case] request_body: &str,
        #[case] request_type: &str,
        #[case] method: &str,
        #[case] body: &str,
        #[case] extra: &[(&str, &str)],
        #[case] expect_violation: bool,
    ) {
        let mut fields = vec![("content-type", "application/json;charset=UTF-8")];
        fields.extend_from_slice(extra);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(400, &fields);
        tx.request.method = method.to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", request_type)]);
        tx.request_body = Some(bytes::Bytes::copy_from_slice(request_body.as_bytes()));
        tx.response_body = Some(bytes::Bytes::copy_from_slice(body.as_bytes()));
        let v = crate::test_helpers::run_rule(
            &ProblemDetailsContentType,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "problem_details_content_type",
            ]),
        );
        assert_eq!(
            v.is_some(),
            expect_violation,
            "{request_body} -> {body}: {v:?}"
        );
    }

    /// A response to HEAD has no content, so octets a capture holds beside one
    /// are not the document its type labels, and the advice stands.
    #[test]
    fn a_head_response_has_no_document_element_to_read() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            404,
            &[("content-type", "application/xml")],
        );
        tx.request.method = "HEAD".into();
        tx.response_body = Some(bytes::Bytes::from_static(b"<error xmlns=\"DAV:\"/>"));
        let v = crate::test_helpers::run_rule(
            &ProblemDetailsContentType,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "problem_details_content_type",
            ]),
        );
        assert!(v.is_some());
    }

    /// A `Content-Type` parameter may carry `obs-text` in a quoted-string, and the
    /// type beside it is still the type: a line `to_str` refused used to be skipped.
    /// `octet` is `e` for the ASCII control, which draws the same entry.
    #[rstest::rstest]
    #[case::latin1(0xE9)]
    #[case::ascii(b'e')]
    fn a_quoted_latin1_octet_leaves_the_type_read(#[case] octet: u8) {
        let value = |before: &str, after: &str| {
            let mut v = before.as_bytes().to_vec();
            v.push(octet);
            v.extend_from_slice(after.as_bytes());
            hyper::header::HeaderValue::from_bytes(&v).expect("obs-text is a field value")
        };
        let mut tx = crate::test_helpers::make_test_transaction_with_response(404, &[]);
        tx.response
            .as_mut()
            .unwrap()
            .headers
            .insert("content-type", value("application/json; x=\"caf", "\""));
        let history = crate::transaction_history::TransactionHistory::empty();
        let found = crate::test_helpers::run_rule_all(
            &ProblemDetailsContentType,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "problem_details_content_type",
            ]),
        );
        assert!(
            found
                .iter()
                .any(|v| v.violation == "problem_details_missing"),
            "{found:?}"
        );
    }
}
