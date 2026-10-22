// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::problem_details::{
    PROBLEM_DETAILS_EMPTY, PROBLEM_DETAILS_EXTENSION_NAME_INVALID, PROBLEM_DETAILS_INVALID,
    PROBLEM_DETAILS_MALFORMED, PROBLEM_DETAILS_MEMBER_INVALID,
    PROBLEM_DETAILS_RELATIVE_REFERENCE_INVALID, PROBLEM_DETAILS_STATUS_CONFLICTING,
    PROBLEM_DETAILS_TITLE_CONFLICTING, PROBLEM_DETAILS_TYPE_TITLE_CONFLICTING, RFC_8259_2,
    RFC_9457_3, RFC_9457_3_1, RFC_9457_3_1_2, RFC_9457_3_1_3, RFC_9457_3_1_5, RFC_9457_4,
    RFC_9457_4_2_1,
};
use crate::violations::ViolationDef;

/// Three ways content contradicts the format its own `Content-Type` names:
/// nothing there, not a JSON document, not a JSON object. And two ways an
/// object's members do: a member that is not its type, a `status` that is not
/// the response's, an `about:blank` title that is not the status's phrase, a
/// relative `type` or `instance` without its full path or written in octets
/// no URI reference is, an extension member's name, and a type titled one way
/// here and another way earlier.
static DECLARED: &[&ViolationDef] = &[
    &PROBLEM_DETAILS_EMPTY,
    &PROBLEM_DETAILS_MALFORMED,
    &PROBLEM_DETAILS_INVALID,
    &PROBLEM_DETAILS_MEMBER_INVALID,
    &PROBLEM_DETAILS_STATUS_CONFLICTING,
    &PROBLEM_DETAILS_TITLE_CONFLICTING,
    &PROBLEM_DETAILS_RELATIVE_REFERENCE_INVALID,
    &PROBLEM_DETAILS_EXTENSION_NAME_INVALID,
    &PROBLEM_DETAILS_TYPE_TITLE_CONFLICTING,
    &crate::violations::json::JSON_NUMBER_INVALID,
    &crate::violations::uri::URI_CHARACTER_FORBIDDEN,
    &crate::violations::uri::PERCENT_ENCODING_DIGITS_MISSING,
    &crate::violations::uri::PERCENT_ENCODING_MALFORMED,
    &crate::violations::uri::URI_BRACKET_FORBIDDEN,
    &crate::violations::uri::URI_FRAGMENT_CHARACTER_FORBIDDEN,
];

/// Phrases an earlier specification recommended for a code whose registered
/// phrase has since changed, each a phrase senders were told to write and
/// still write. RFC 2616 recommends two spellings for three of them: its
/// table writes `Request Time-out`, `Request-URI Too Large` and `Gateway
/// Time-out`, and its section headings `Request Timeout`, `Request-URI Too
/// Long` and `Gateway Timeout`. The registry's own phrase is
/// [`crate::registries::status_phrase`]'s.
// cite(RFC 2068 § 6.1.1): "| "302" ; Moved Temporarily"
// cite(RFC 2616 § 6.1.1): "| "408" ; Section 10.4.9: Request Time-out"
// cite(RFC 2616 § 6.1.1): "| "413" ; Section 10.4.14: Request Entity Too Large"
// cite(RFC 2616 § 6.1.1): "| "414" ; Section 10.4.15: Request-URI Too Large"
// cite(RFC 2616 § 6.1.1): "| "416" ; Section 10.4.17: Requested range not satisfiable"
// cite(RFC 2616 § 6.1.1): "| "504" ; Section 10.5.5: Gateway Time-out"
// cite(RFC 7231 § 6.5.11): "The 413 (Payload Too Large) status code indicates that the server is refusing to process a request because the request payload is larger than the server is willing or able to process."
// cite(RFC 4918 § 11.2): "The 422 (Unprocessable Entity) status code means the server understands the content type of the request entity (hence a 415(Unsupported Media Type) status code is inappropriate), and the syntax of the request entity is correct (thus a 400 (Bad Request) status code is inappropriate) but was unable to process the contained instructions."
const EARLIER_PHRASES: &[(u16, &str)] = &[
    (302, "Moved Temporarily"),
    (408, "Request Time-out"),
    (413, "Request Entity Too Large"),
    (413, "Payload Too Large"),
    (414, "Request-URI Too Large"),
    (414, "Request-URI Too Long"),
    (416, "Requested Range Not Satisfiable"),
    (422, "Unprocessable Entity"),
    (504, "Gateway Time-out"),
];

/// What an extension member's name breaks of § 4's three conditions, each
/// worded to follow the name in a sentence; empty when it breaks none.
/// `ALPHA` and `DIGIT` are ABNF's, so a letter outside ASCII is not one.
// cite(RFC 5234 § B.1): "ALPHA          =  %x41-5A / %x61-7A   ; A-Z / a-z"
fn extension_name_defects(name: &str) -> Vec<String> {
    let mut breaks = Vec::new();
    if !name.starts_with(|c: char| c.is_ascii_alphabetic()) {
        breaks.push(match name.chars().next() {
            Some(c) => format!("starts with {}", describe_decoded_char(c)),
            None => "is empty".to_owned(),
        });
    }
    if let Some(c) = name
        .chars()
        .skip(1)
        .find(|&c| !(c.is_ascii_alphanumeric() || c == '_'))
    {
        breaks.push(format!("holds {}", describe_decoded_char(c)));
    }
    if (1..3).contains(&name.chars().count()) {
        breaks.push(format!("is {} long", plural(name.chars().count())));
    }
    breaks
}

/// A character of a decoded JSON name as a finding names it: quoted where it
/// is visible ASCII, and by code point otherwise.
///
/// Not [`crate::helpers::shown::describe_char`], which reads a `char` as the
/// octet it came from: a JSON string is decoded text, so `é` here is the code
/// point U+00E9 and not the octet %xE9.
fn describe_decoded_char(c: char) -> String {
    if c.is_ascii_graphic() {
        format!("'{c}'")
    } else {
        format!("U+{:04X}", u32::from(c))
    }
}

/// "one character" or "two characters", for the length clause.
fn plural(n: usize) -> &'static str {
    if n == 1 {
        "one character"
    } else {
        "two characters"
    }
}

/// The response, where the exchange hands over content its one
/// `Content-Type` line labels `application/problem+json`; `None` for every
/// other response. The content itself is not read here.
fn labelled_problem_json(
    tx: &crate::http_transaction::HttpTransaction,
) -> Option<&crate::http_transaction::ResponseInfo> {
    let resp = tx.response.as_ref()?;

    // The content measured below has to be the document the media type
    // names, and two exchanges hand over something else. A response to
    // HEAD, a 1xx, 204, 205 or 304, and a 2xx to CONNECT carry no content
    // at all, so an empty capture there is the absence the exchange
    // requires and not an empty document: a HEAD to an endpoint that
    // answers errors as problem details was reported for the body it is
    // forbidden to send. And a single-part 206 encloses one range of the
    // representation, whose first five octets are not a JSON document
    // however well-formed the whole is.
    if crate::helpers::response_content::response_content(
        &tx.request.method,
        resp.status,
        &resp.headers,
    ) != crate::helpers::response_content::ResponseContent::Labelled
    {
        return None;
    }

    // Two field lines: `get` below reads the first while the recipient is
    // likely to act on the last, so the format this message declares is not
    // the one in force, and there is nothing to measure the content against.
    // `content_type_valid` reports the duplication itself.
    // cite(RFC 9110 § 8.3): "Recipients often attempt to handle this error by using the last syntactically valid member of the list, leading to potential interoperability and security issues if different implementations have different error handling behaviors."
    if resp.headers.get_all("content-type").iter().count() > 1 {
        return None;
    }

    // With no `Content-Type` there is no declared format for the content to
    // contradict — the recipient is left to guess, which is a different
    // finding and `content_type_present`'s. A value that is not a
    // media type is `content_type_valid`'s.
    // cite(RFC 9110 § 8.3): "If a Content-Type header field is not present, the recipient MAY either assume a media type of "application/octet-stream" ([RFC2046], Section 4.5.1) or examine the data to determine its type."
    // As written: a parameter may carry `obs-text` in a quoted-string.
    let ct_str =
        crate::helpers::headers::first_field_line_as_written(&resp.headers, "content-type")?;
    let parsed = crate::helpers::media_type::parse_media_type(&ct_str).ok()?;

    // Folded once, here, rather than at the comparison below.
    // cite(RFC 9110 § 8.3.1): "The type and subtype tokens are case-insensitive."
    let t = parsed.type_.to_ascii_lowercase();
    let sub = parsed.subtype.to_ascii_lowercase();

    // The JSON serialization only. RFC 9457 defines an equivalent XML one
    // and names its media type in an appendix; measuring an XML document
    // against that format needs an XML parser this crate does not have, so
    // `application/problem+xml` is excluded deliberately and `description()`
    // says so rather than leaving the omission to look like an oversight.
    // cite(RFC 9457 § 3): "When serialized in a JSON document, that format is identified with the "application/problem+json" media type."
    // cite(RFC 9457 § B): "The media type for this format is "application/problem+xml"."
    if t != "application" || sub != "problem+json" {
        return None;
    }
    Some(resp)
}

/// The problem details object an earlier exchange carried, read as this
/// rule reads the current one: labelled content, captured whole, with no
/// coding on its octets, parsing as a JSON object. `None` for anything else,
/// which says nothing about that exchange's title.
fn problem_object(
    tx: &crate::http_transaction::HttpTransaction,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    let resp = labelled_problem_json(tx)?;
    if crate::helpers::content_coding::captured_octets_coded(&resp.headers) {
        return None;
    }
    let body = tx
        .response_body
        .as_ref()
        .filter(|_| !tx.response_body_over_limit && !resp.body_interrupted)?;
    match serde_json::from_slice(body).ok()? {
        serde_json::Value::Object(object) => Some(object),
        _ => None,
    }
}

/// The `type` a problem is compared by across occurrences on one origin: a
/// string with a scheme, or a path from the root, both of which two resources
/// on the origin resolve alike. `about:blank` has a title per status, and a
/// relative reference without its path resolves per resource, so neither is
/// compared.
fn compared_type(object: &serde_json::Map<String, serde_json::Value>) -> Option<&str> {
    match object.get("type")? {
        serde_json::Value::String(t)
            if !is_about_blank(t)
                && (crate::helpers::scheme::scheme_prefix(t).is_some() || t.starts_with('/')) =>
        {
            Some(t)
        }
        _ => None,
    }
}

/// Whether a `type` member names `about:blank`. The scheme is
/// case-insensitive and the rest is compared as written.
// cite(RFC 3986 § 3.1): "Although schemes are case-insensitive, the canonical form is lowercase and documents that specify schemes must do so with lowercase letters."
fn is_about_blank(type_: &str) -> bool {
    type_
        .split_once(':')
        .is_some_and(|(scheme, rest)| scheme.eq_ignore_ascii_case("about") && rest == "blank")
}

/// Whether the response says its content is in a language other than
/// English: a `Content-Language` naming at least one language and no English
/// one. A title in that language may be the phrase translated.
fn localized_away_from_english(headers: &hyper::HeaderMap) -> bool {
    let tags: Vec<String> =
        crate::helpers::headers::field_lines_as_written(headers, "content-language")
            .iter()
            .flat_map(|line| {
                crate::helpers::list::list_members(line)
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect();
    !tags.is_empty()
        && !tags
            .iter()
            .any(|tag| crate::helpers::language::names_english(tag))
}

/// The five members § 3.1 defines, each beside the JSON type its definition
/// names. An extension member is the sender's own and has no type here.
// cite(RFC 9457 § 3.1.1): "The "type" member is a JSON string containing a URI reference [URI] that identifies the problem type."
// cite(RFC 9457 § 3.1.2): "The "status" member is a JSON number indicating the HTTP status code ([HTTP], Section 15) generated by the origin server for this occurrence of the problem."
// cite(RFC 9457 § 3.1.3): "The "title" member is a JSON string containing a short, human-readable summary of the problem type."
// cite(RFC 9457 § 3.1.4): "The "detail" member is a JSON string containing a human-readable explanation specific to this occurrence of the problem."
// cite(RFC 9457 § 3.1.5): "The "instance" member is a JSON string containing a URI reference that identifies the specific occurrence of the problem."
const MEMBERS: &[(&str, &str)] = &[
    ("type", "string"),
    ("status", "number"),
    ("title", "string"),
    ("detail", "string"),
    ("instance", "string"),
];

/// A member's value short enough for a sentence: an array or an object is
/// cut, since the finding is about its type and the operator needs only enough
/// of it to find the line. `written` is the value as the sender spelled it,
/// where the caller has it; the parsed value printed again is the fallback, and
/// it respells a number (`1e3` prints as `1000.0`).
fn member_as_written(written: Option<&str>, value: &serde_json::Value) -> String {
    let written = written.map_or_else(|| value.to_string(), str::to_string);
    match written.char_indices().nth(40) {
        Some((at, _)) => format!("{}…", &written[..at]),
        None => written,
    }
}

pub struct ProblemDetailsStructureValid;

/// The JSON type of a parsed value, for a finding that has to say what the
/// content turned out to be instead of an object.
fn json_kind(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

impl ProblemDetailsStructureValid {
    /// Every finding names the same contradiction — the declared media type
    /// against the content — and differs only in what the content turned out to
    /// be. `detail` is that clause, and it is what the tests key on.
    ///
    /// The contradiction is between two things the message itself states, and
    /// what makes it one is definitional rather than a modal: the first sentence
    /// says the representation *is* in the format its metadata names, and the
    /// second says the recipient will process it as that format. No RFC writes a
    /// MUST that content match its `Content-Type`; §8.3 goes no further than
    /// calling the matching one the "correct" one and the alternative a
    /// misconfiguration. `description()` says so on the page an operator reads
    /// before enabling this rule.
    // cite(RFC 9110 § 8.1): "The representation data is in a format and encoding defined by the representation metadata header fields."
    // cite(RFC 9110 § 8.3): "The indicated media type defines both the data format and how that data is intended to be processed by a recipient, within the scope of the received message semantics, after any content codings indicated by Content-Encoding are decoded."
    // cite(RFC 9110 § 8.3): "In practice, resource owners do not always properly configure their origin server to provide the correct Content-Type for a given representation."
    fn report(
        ctx: &crate::rules::RuleContext<'_>,
        def: &'static ViolationDef,
        detail: &str,
    ) -> Violation {
        ctx.report_with(
            def,
            format!(
                "Response declares 'application/problem+json' but {detail}; the content is not the problem details JSON object that media type identifies"
            ),
        )
    }

    /// What an object's members say against their definitions and against the
    /// status the response carries: one finding per member that is not its
    /// type, and one for a `status` number that is not the response's code.
    fn member_findings(
        ctx: &crate::rules::RuleContext<'_>,
        resp: &crate::http_transaction::ResponseInfo,
        object: &serde_json::Map<String, serde_json::Value>,
        as_written: &std::collections::HashMap<String, String>,
    ) -> Vec<Violation> {
        let status = resp.status;
        // A member of another type is one the recipient discards, so what it
        // says is not read below: a `status` written as `"404"` names no status
        // to disagree with.
        // cite(RFC 9457 § 3.1): "If a member's value type does not match the specified type, the member MUST be ignored -- i.e., processing will continue as if the member had not been present."
        let mut out: Vec<Violation> = MEMBERS
            .iter()
            .filter_map(|&(name, kind)| {
                let value = object.get(name)?;
                let written = json_kind(value);
                (written != kind).then(|| {
                    ctx.report_with(
                        &PROBLEM_DETAILS_MEMBER_INVALID,
                        format!(
                            "Problem details member \"{name}\" is a JSON {written}, {}, where its definition is a JSON {kind}; a recipient ignores the member as if it had not been sent, so write it as a {kind} or leave it out",
                            member_as_written(as_written.get(name).map(String::as_str), value)
                        ),
                    )
                })
            })
            .collect();

        // The number has one grammar, so `404.0` is the number 404; a fraction
        // or a code of another width is a number naming no status the response
        // could carry, and it disagrees with the one it does.
        // cite(RFC 9457 § 3.1.2): "Generators MUST use the same status code in the actual HTTP response, to assure that generic HTTP software that does not understand this format still behaves correctly."
        if let Some(serde_json::Value::Number(n)) = object.get("status") {
            let same =
                n.as_u64() == Some(u64::from(status)) || n.as_f64() == Some(f64::from(status));
            if !same {
                out.push(ctx.report_with(
                    &PROBLEM_DETAILS_STATUS_CONFLICTING,
                    format!(
                        "Problem details \"status\" member is {}, but the response's status code is {status}; generic HTTP software acts on the {status} and never reads the member, so send the response with the status the object names or name the status the response carries; where a proxy or cache rewrote the status in transit, the two parted there",
                        as_written.get("status").map_or_else(|| n.to_string(), String::clone),

                    ),
                ));
            }
        }

        out.extend(Self::title_finding(ctx, resp, object));

        // A relative reference is resolved against the document's base, so
        // one that does not start from the root names a different type or
        // instance at every resource that sends it. A scheme, a leading `/`
        // and a network-path `//` each carry the path whatever the base.
        // cite(RFC 9457 § 3.1.1): "When "type" contains a relative URI, it is resolved relative to the document's base URI, as per [URI], Section 5."
        for name in ["type", "instance"] {
            let Some(serde_json::Value::String(reference)) = object.get(name) else {
                continue;
            };
            // § 3.1.1 and § 3.1.5 make each a URI reference, so its octets are
            // read as every other reference's are.
            // cite(RFC 9457 § 3.1.5): "The "instance" member is a JSON string containing a URI reference that identifies the specific occurrence of the problem."
            if let Some(d) = crate::helpers::uri::reference_octet_defect(reference) {
                out.push(ctx.report_with(
                    crate::violations::uri::reference_octet(d),
                    d.message(&format!("Problem details member \"{name}\""), reference),
                ));
            }
            if crate::helpers::scheme::scheme_prefix(reference).is_none()
                && !reference.starts_with('/')
            {
                out.push(ctx.report_with(
                    &PROBLEM_DETAILS_RELATIVE_REFERENCE_INVALID,
                    format!(
                        "Problem details member \"{name}\" is the relative reference {}, which resolves against the URI of whichever resource sends it, so one value names a different {name} at each; write it as an absolute URI or as a path from the root",
                        member_as_written(None, &serde_json::Value::String(reference.clone()))
                    ),
                ));
            }
        }

        // Every member that is not one of the five is an extension, and its
        // name is the problem type definition's.
        out.extend(
            object
                .keys()
                .filter(|name| MEMBERS.iter().all(|&(member, _)| member != name.as_str()))
                .filter_map(|name| {
                    let breaks = extension_name_defects(name);
                    (!breaks.is_empty()).then(|| {
                        ctx.report_with(
                            &PROBLEM_DETAILS_EXTENSION_NAME_INVALID,
                            format!(
                                "Problem details extension member {} {}; a name starts with a letter, holds only letters, digits and \"_\", and is three characters or longer, so the object can be written in formats other than JSON",
                                member_as_written(None, &serde_json::Value::String(name.clone())),
                                breaks.join(", ")
                            ),
                        )
                    })
                }),
        );
        out
    }

    /// § 3.1.3's title across occurrences: the newest earlier problem on this
    /// origin of the same type, in the same language, titled another way.
    fn type_title_finding(
        ctx: &crate::rules::RuleContext<'_>,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        object: &serde_json::Map<String, serde_json::Value>,
    ) -> Option<Violation> {
        let resp = tx.response.as_ref()?;
        let type_ = compared_type(object)?;
        let title = object.get("title")?.as_str()?;
        let language = crate::helpers::headers::combined_field_value_as_written(
            &resp.headers,
            "content-language",
        );
        // cite(RFC 9457 § 3.1.3): "It SHOULD NOT change from occurrence to occurrence of the problem, except for localization (e.g., using proactive content negotiation; see [HTTP], Section 12.1)."
        history.iter().find_map(|past| {
            let earlier = problem_object(past)?;
            let earlier_title = earlier.get("title")?.as_str()?;
            let past_resp = past.response.as_ref()?;
            let same_language = crate::helpers::headers::combined_field_value_as_written(
                &past_resp.headers,
                "content-language",
            ) == language;
            (compared_type(&earlier)? == type_ && earlier_title != title && same_language).then(|| {
                ctx.report_with(
                    &PROBLEM_DETAILS_TYPE_TITLE_CONFLICTING,
                    format!(
                        "Problem details type {} is titled {} here and was titled {} in the response to {} {}; a title summarizes the problem type and should not change from one occurrence to the next, so keep one title for the type and put what varies in \"detail\"",
                        member_as_written(None, &serde_json::Value::String(type_.to_owned())),
                        member_as_written(None, &serde_json::Value::String(title.to_owned())),
                        member_as_written(None, &serde_json::Value::String(earlier_title.to_owned())),
                        past.request.method,
                        past.request.uri,
                    ),
                )
            })
        })
    }

    /// § 4.2.1's title, for a problem whose type is `about:blank`: the type
    /// written, a `type` left out, or one of another JSON type, which the
    /// recipient ignores and so leaves the object with none.
    fn title_finding(
        ctx: &crate::rules::RuleContext<'_>,
        resp: &crate::http_transaction::ResponseInfo,
        object: &serde_json::Map<String, serde_json::Value>,
    ) -> Option<Violation> {
        // A title of another type is ignored, and says nothing to compare.
        let title = object.get("title")?;
        let written = title.as_str()?;
        // cite(RFC 9457 § 4.2.1): "Consequently, any problem details object not carrying an explicit "type" member implicitly uses this URI."
        let how = match object.get("type") {
            Some(serde_json::Value::String(t)) if is_about_blank(t) => "is of type about:blank",
            Some(serde_json::Value::String(_)) => return None,
            Some(_) => "has no type a recipient reads, so it is of type about:blank",
            None => "has no type, so it is of type about:blank",
        };
        // cite(RFC 9457 § 4.2.1): "When "about:blank" is used, the title SHOULD be the same as the recommended HTTP status phrase for that code (e.g., "Not Found" for 404, and so on), although it MAY be localized to suit client preferences (expressed with the Accept-Language request header)."
        let phrase = crate::registries::status_phrase(resp.status)?;
        let recommended = std::iter::once(phrase).chain(
            EARLIER_PHRASES
                .iter()
                .filter(|&&(code, _)| code == resp.status)
                .map(|&(_, earlier)| earlier),
        );
        if recommended
            .into_iter()
            .any(|p| p.eq_ignore_ascii_case(written))
        {
            return None;
        }
        if localized_away_from_english(&resp.headers) {
            return None;
        }
        Some(ctx.report_with(
            &PROBLEM_DETAILS_TITLE_CONFLICTING,
            format!(
                "Problem details object {how}, which has nothing to say beyond the status code, and its title {} is not the phrase for {}, \"{phrase}\"; title it \"{phrase}\", or name the problem type the title describes",
                member_as_written(None, title),
                resp.status,
            ),
        ))
    }
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_8_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.1",
    note: "Representation data is in the format its metadata names — the sentence that makes a mismatch between the content and the `Content-Type` a contradiction rather than a preference; §8.3 adds what the recipient does with the indicated media type, and §8.4 that a content coding has to be undone first",
};

impl RuleMeta for ProblemDetailsStructureValid {
    fn id(&self) -> &'static str {
        "problem_details_structure_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Reports a response whose `Content-Type` is `application/problem+json` but whose content is not the problem details JSON object that media type identifies — content that is empty, that does not parse as JSON, or that parses as some other JSON value (an array, a string, a number). RFC 9457 defines the format; it obsoletes RFC 7807.\n\n**Any status code.** RFC 9457 says problem details \"can be used with any HTTP status code, but they most naturally fit the semantics of 4xx and 5xx responses\". Whether they *suit* a status is `problem_details_content_type`'s question; this rule's is whether content labelled as problem details is problem details, and that question reads the same on a 200 as on a 500.\n\n**Only where there is a document to read.** A response to `HEAD`, a `1xx`, `204`, `205` or `304`, and a `2xx` to `CONNECT` carry no content, so an empty capture there is what the exchange requires and not an empty document. A single-part `206` encloses one range of the representation, which is a slice of the format rather than a document in it, so it is not parsed either; a `206` whose range is the whole representation is.\n\n**An empty JSON object is conforming and is not reported.** Every member is optional: §3.1 introduces them with \"can have\", §3.1.1 says that when `type` is absent \"its value is assumed to be `about:blank`\", and §4.2.1 confirms that \"any problem details object not carrying an explicit `type` member implicitly uses this URI\" — the registered type meaning the problem has no semantics beyond the status code. So `{}` is a problem details object that says exactly that.\n\n**Then an object's members are read against their definitions.** §3.1 defines five members and the JSON type of each — `type`, `title`, `detail` and `instance` are strings, `status` is a number — and has a recipient ignore a member of another type as if it had not been sent, so one written as another type is reported once per member. A `status` number has to be the response's own status code: generic HTTP software acts on the status line and never reads the object, and §3.1.2 requires the generator to use the same code in both. `404.0` is the number 404. A `status` that is not a number is ignored, so it names no status to compare. Extension members are the sender's own and are not read.\n\n**And a problem with no type of its own is titled with its status's phrase.** An object whose `type` is `about:blank`, or that has no `type` a recipient reads, says nothing beyond the status code, and §4.2.1 has its `title` be the phrase recommended for that code: the HTTP Status Code registry's, or one an earlier specification recommended for the same code (`Unprocessable Entity` for 422), compared without regard to case. A code the registry gives no phrase is not read, and neither is a response whose `Content-Language` names no English language, since the title may be the phrase translated.\n\n**A relative `type` or `instance` carries its full path**, as §3.1.1 and §3.1.5 recommend: a relative reference resolves against the URI of whichever resource sends it, so `\"out-of-credit\"` names a different problem type at every endpoint. A reference with a scheme, one starting with `/`, and a network-path reference are not reported. Either member is also read in the URI alphabet, as every reference field's value is: a character RFC 3986 §2 gives no place (a space, `{`), a `%` not followed by two hex digits (§2.1), a square bracket anywhere but around an IP-literal host (§3.2.2), and a second `#` inside the fragment (§3.5) are each reported.\n\n**A problem type keeps its title from one occurrence to the next**, as §3.1.3 asks: this rule reads the origin's earlier responses, and a problem of the same type — one with a scheme, or a path from the root — titled another way in the same `Content-Language` is reported, naming the request that drew it. What varies between occurrences belongs in `detail`.\n\n**And an extension member's name is one §4 describes**: it starts with a letter, holds only letters, digits and `_`, and is three characters or longer, so the problem can be serialized in formats other than JSON. Each name that is not is one finding, naming what it breaks.\n\n**What the finding rests on.** No RFC states a MUST that content match its `Content-Type`. RFC 9110 §8.1 defines representation data as being \"in a format and encoding defined by the representation metadata header fields\", §8.3 says the indicated media type \"defines both the data format and how that data is intended to be processed by a recipient\", and the same section calls a server that does otherwise one that has not been configured \"to provide the correct Content-Type for a given representation\". A finding is a contradiction between two things the message itself states, not a matter of taste — but it is definitional in origin, not a stated requirement.\n\n**Limits.** Only the JSON serialization is checked: RFC 9457 defines an equivalent XML format (`application/problem+xml`) in Appendix B, and measuring an XML document against it needs a parser this crate does not have. A `Content-Encoding`, or a `Transfer-Encoding` naming any coding but `chunked`, means the captured octets are the coded form, since a capture removes the chunked framing and nothing else, so they are not parsed as JSON — the emptiness checks still apply, since a coded representation of nothing is still nothing. Two `Content-Type` field lines are declined: `Content-Type` is a singleton, recipients often act on the last member, and `content_type_valid` reports the duplication. A response carrying no `Content-Type` at all is `content_type_present`'s finding, and an unparseable one is `content_type_valid`'s.\n\nCaptured bodies are available to rules in memory, and `captures_include_body` decides whether they are also written to the captures file — a file written with it reads its bodies back, so this rule reaches the same content on a replay that it reached live, and a file written without it carries none. A body captured as a truncated prefix is not parsed. Nor is a counted zero read as an empty document when the reading stopped before the body's end — the zero is then where the reading stopped, not where the content ran out. Where no bytes are available at all, the emptiness half of the question is still answered from the counted octets, or failing that from a declared `Content-Length` of zero, which is evidence only when no `Transfer-Encoding` overrides it."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9457_3,
            RFC_9457_3_1,
            RFC_9457_3_1_2,
            RFC_9457_3_1_3,
            RFC_9457_3_1_5,
            RFC_9457_4,
            RFC_9457_4_2_1,
            RFC_9110_8_1,
            RFC_8259_2,
            crate::violations::json::RFC_8259_6,
            crate::violations::uri::RFC_3986_2,
            crate::violations::uri::RFC_3986_2_1,
            crate::violations::uri::RFC_3986_3_2_2,
            crate::violations::request_target::RFC_3986_3_5,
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
                label: Some("a problem details object"),
                snippet: "HTTP/1.1 403 Forbidden\nContent-Type: application/problem+json\nContent-Length: 70\n\n{\"type\":\"https://example.com/probs/out-of-credit\",\"title\":\"No credit\"}",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("no member is required — this one means \"about:blank\""),
                snippet: "HTTP/1.1 404 Not Found\nContent-Type: application/problem+json\nContent-Length: 2\n\n{}",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("a HEAD response sends no content, whatever its Content-Length says"),
                snippet: "HEAD /accounts/42 HTTP/1.1\n\nHTTP/1.1 404 Not Found\nContent-Type: application/problem+json\nContent-Length: 34\n\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("the media type says JSON; the content is not a JSON document"),
                snippet: "HTTP/1.1 500 Internal Server Error\nContent-Type: application/problem+json\nContent-Length: 21\n\nInternal Server Error",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("the object names a status the response was not sent with"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: application/problem+json\nContent-Length: 46\n\n{\"title\":\"Internal Server Error\",\"status\":500}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a status member written as a string, which a recipient ignores"),
                snippet: "HTTP/1.1 404 Not Found\nContent-Type: application/problem+json\nContent-Length: 36\n\n{\"title\":\"Not Found\",\"status\":\"404\"}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("no type of its own, and a title that is not the status's phrase"),
                snippet: "HTTP/1.1 422 Unprocessable Content\nContent-Type: application/problem+json\nContent-Length: 58\n\n{\"title\":\"Validation failed\",\"detail\":\"email is required\"}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a relative type, which names a different problem at every resource"),
                snippet: "HTTP/1.1 403 Forbidden\nContent-Type: application/problem+json\nContent-Length: 65\n\n{\"type\":\"out-of-credit\",\"title\":\"You do not have enough credit.\"}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a type holding spaces, which no URI reference does"),
                snippet: "HTTP/1.1 403 Forbidden\nContent-Type: application/problem+json\nContent-Length: 76\n\n{\"type\":\"https://example.com/probs/out of credit\",\"title\":\"No credit left.\"}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an extension member named with a hyphen"),
                snippet: "HTTP/1.1 400 Bad Request\nContent-Type: application/problem+json\nContent-Length: 53\n\n{\"title\":\"Bad Request\",\"trace-id\":\"4bf92f3577b34da6\"}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("one problem type, titled with each occurrence"),
                snippet: "GET /users/12 HTTP/1.1\nHost: example.com\n\nHTTP/1.1 404 Not Found\nContent-Type: application/problem+json\nContent-Length: 77\n\n{\"type\":\"https://example.com/probs/no-such-user\",\"title\":\"User 12 not found\"}\n\nGET /users/13 HTTP/1.1\nHost: example.com\n\nHTTP/1.1 404 Not Found\nContent-Type: application/problem+json\nContent-Length: 77\n\n{\"type\":\"https://example.com/probs/no-such-user\",\"title\":\"User 13 not found\"}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("well-formed JSON, but not the object the media type names"),
                snippet: "HTTP/1.1 422 Unprocessable Content\nContent-Type: application/problem+json\nContent-Length: 41\n\n[{\"detail\":\"must be a positive integer\"}]",
            },
        ]
    }
}

impl Rule for ProblemDetailsStructureValid {
    // No sentence scopes this rule to responses. RFC 9457 describes problem
    // details only as content conveyed in a response and gives no meaning to a
    // request carrying the media type, so there is nothing here to measure such
    // a request against — but "the document never mentions it" is a claim about
    // silence, not a requirement, and it is recorded here rather than cited.
    // Note the status code is not part of this: §1 permits problem details on
    // any status, and the rule reports on all of them.
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // A body behind an Option: `?` ends it early. The content is one
        // finding at most, and an object's members may be several.
        let findings = || -> Option<Vec<Violation>> {
            let resp = labelled_problem_json(tx)?;

            // A coding makes the octets the capture holds the coded form, so they
            // are not a JSON document and were never meant to be. What that
            // disqualifies is reading them as one -- and nothing else: how many of
            // them there are is still evidence, and an empty content is empty
            // whatever was applied to it. The coding is a content coding or a
            // transfer coding other than chunked, which the capture does not undo;
            // this read only `Content-Encoding`, and parsed a document sent
            // `Transfer-Encoding: gzip, chunked` as malformed JSON.
            let coded = crate::helpers::content_coding::captured_octets_coded(&resp.headers);

            // Skip byte inspection when the captured body is a truncated prefix
            // (streaming): a truncated JSON object would mis-parse. The bound is the
            // capture's, not the protocol's — no sentence licenses it — and the
            // length-based checks below use the real `body_length`, so coverage
            // degrades gracefully. An untruncated capture with an empty prefix is an
            // empty body: the tee marks a capture truncated whenever the total
            // exceeds the prefix it kept, so the two cannot be confused.
            //
            // That last sentence was true of the only short capture this rule knew
            // about and false of the other. A body whose reading stopped early keeps
            // every octet it counted, so its total never exceeds its prefix and it is
            // marked untruncated -- a complete-looking capture of an incomplete
            // document. The first hundred octets of a well-formed problem document
            // are not well-formed JSON, and parsing them reported the origin for a
            // document it had written correctly and was still sending. The two ways
            // a capture can be short are different conditions and both have to be
            // asked.
            if let Some(b) = tx
                .response_body
                .as_ref()
                .filter(|_| !tx.response_body_over_limit && !resp.body_interrupted)
            {
                // Zero octets is not a JSON document. The sentence is about what a
                // JSON text is, and an empty octet sequence serializes no value.
                if b.is_empty() {
                    return Some(vec![Self::report(
                        ctx,
                        &PROBLEM_DETAILS_EMPTY,
                        "its content is empty",
                    )]);
                }
                if coded {
                    return None;
                }
                return match serde_json::from_slice::<serde_json::Value>(b) {
                    // An object of no members is a conforming problem details
                    // object: every member is optional, and the one that carries the
                    // format's meaning has a defined value for its own absence. So
                    // `{}` says "no semantics beyond the status code", which is
                    // what the registered `about:blank` type means.
                    // cite(RFC 9457 § 3.1): "Problem detail objects can have the following members."
                    // cite(RFC 9457 § 3.1.1): "When this member is not present, its value is assumed to be "about:blank"."
                    // cite(RFC 9457 § 4.2.1): "Consequently, any problem details object not carrying an explicit "type" member implicitly uses this URI."
                    //
                    // An object with members is read for them.
                    Ok(serde_json::Value::Object(object)) => {
                        let written = std::str::from_utf8(b)
                            .ok()
                            .and_then(crate::helpers::json::object_members_as_written)
                            .unwrap_or_default();
                        let mut out = Self::member_findings(ctx, resp, &object, &written);
                        out.extend(Self::type_title_finding(ctx, tx, history, &object));
                        Some(out)
                    }
                    // Well-formed JSON, but not the structure the media type names.
                    Ok(other) => Some(vec![Self::report(
                        ctx,
                        &PROBLEM_DETAILS_INVALID,
                        &format!(
                            "its content is a JSON {}, not a JSON object",
                            json_kind(&other)
                        ),
                    )]),
                    // Not JSON at all. `from_slice` also refuses octets that are not
                    // UTF-8, which is the second sentence: this is content the
                    // recipient cannot decode, let alone parse.
                    // cite(RFC 8259 § 8.1): "JSON text exchanged between systems that are not part of a closed ecosystem MUST be encoded using UTF-8"
                    Err(_) => Some(vec![
                        match std::str::from_utf8(b)
                            .ok()
                            .and_then(crate::helpers::json::out_of_range_number)
                        {
                            // JSON, with a number this parser will not hold.
                            Some(number) => ctx.report_with(
                                &crate::violations::json::JSON_NUMBER_INVALID,
                                format!(
                                    "Response declares 'application/problem+json' and its content \
                                     is JSON, but its number '{number}' is past a double's range: a \
                                     parser may refuse the document, and a browser's reads the \
                                     number as {}, so the problem it describes depends on \
                                     who parses it",
                                    crate::helpers::json::browser_reading(number)
                                ),
                            ),
                            None => Self::report(
                                ctx,
                                &PROBLEM_DETAILS_MALFORMED,
                                "its content is not a JSON document",
                            ),
                        },
                    ]),
                };
            }

            // No usable bytes. The capture's own octet count is the next evidence,
            // and it answers only the emptiness half of the question. The count is
            // of content: chunk sizes and the trailer section are not in it, so a
            // zero here is zero octets of representation.
            // cite(RFC 9110 § 6.4): "This abstract definition of content reflects the data after it has been extracted from the message framing."
            if let Some(len) = resp.body_length {
                // ...and only where the counting reached the body's end. Otherwise
                // the zero is where the reading stopped, and "the capture counted
                // zero content octets" would be reporting the capture.
                if resp.body_interrupted {
                    return None;
                }
                return (len == 0).then(|| {
                    vec![Self::report(
                        ctx,
                        &PROBLEM_DETAILS_EMPTY,
                        "the capture counted zero content octets",
                    )]
                });
            }

            // Nothing counted either -- a transaction deserialized from a capture
            // file carries no body bytes at all, because they are not serialized.
            // What the sender declared is the last evidence, and it is the framing
            // only when nothing overrides it. The overriding sentence is HTTP/1.1's,
            // and so is the field it names; what holds wherever that field appears
            // is that the length beside it is not the length.
            // cite(RFC 9112 § 6.3): "If a message is received with both a Transfer-Encoding and a Content-Length header field, the Transfer-Encoding overrides the Content-Length."
            // cite(RFC 9112 § 6.3): "If a valid Content-Length header field is present without Transfer-Encoding, its decimal value defines the expected message body length in octets."
            // cite(RFC 9110 § 8.6): "The "Content-Length" header field indicates the associated representation's data length as a decimal non-negative integer number of octets."
            if !resp.headers.contains_key("transfer-encoding")
                && matches!(
                    crate::helpers::content_length::validate_content_length(&resp.headers),
                    Ok(Some(0))
                )
            {
                return Some(vec![Self::report(
                    ctx,
                    &PROBLEM_DETAILS_EMPTY,
                    "it declares a Content-Length of zero",
                )]);
            }

            // A declared length above zero, an unreadable one, or none at all: the
            // content may be anything and nothing here has seen it.
            None
        };
        findings().unwrap_or_default()
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ProblemDetailsStructureValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// One constructor for every fixture, so no test is silent about an input
    /// the rule reads: the status, the field lines, the captured octets and the
    /// counted length are all named at each call site.
    fn fixture(
        status: u16,
        headers: &[(&str, &str)],
        body: Option<&'static [u8]>,
        body_length: Option<u64>,
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(headers),
            body_length,
            body_interrupted: false,
            trailers: None,
        });
        tx.response_body = body.map(bytes::Bytes::from_static);
        tx
    }

    fn check(tx: &crate::http_transaction::HttpTransaction) -> Option<crate::lint::Violation> {
        let rule = ProblemDetailsStructureValid;
        crate::test_helpers::run_rule(
            &rule,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
    }

    /// The counted zero is the last evidence the rule reaches for, and it is
    /// evidence only where the counting finished. A problem document whose
    /// reading was cut off before its first octet is not an empty one.
    #[test]
    fn an_interrupted_zero_is_not_an_empty_problem_document() {
        let mut tx = fixture(400, &[PJ], None, Some(0));

        assert_eq!(
            check(&tx).expect("a finding").violation,
            "problem_details_empty"
        );

        tx.response.as_mut().expect("response").body_interrupted = true;
        assert!(
            check(&tx).is_none(),
            "zero counted octets from an unfinished reading is not an empty body"
        );
    }

    const PJ: (&str, &str) = ("content-type", "application/problem+json");

    /// Three ways the content contradicts the media type, and three entries —
    /// while the three pieces of evidence for an empty body are one. Which
    /// reading answered is a fact about the record, and the record is not the
    /// defect.
    #[rstest]
    #[case::no_bytes(Some(b"".as_slice()), Some(0), &[PJ], "problem_details_empty")]
    #[case::counted_zero(None, Some(0), &[PJ], "problem_details_empty")]
    #[case::declared_zero(None, None, &[PJ, ("content-length", "0")], "problem_details_empty")]
    #[case::not_json(Some(b"Internal Server Error".as_slice()), Some(21), &[PJ], "problem_details_malformed")]
    #[case::wrong_json(Some(b"[1,2]".as_slice()), Some(5), &[PJ], "problem_details_invalid")]
    fn each_finding_names_its_entry(
        #[case] body: Option<&'static [u8]>,
        #[case] body_length: Option<u64>,
        #[case] headers: &[(&str, &str)],
        #[case] id: &str,
    ) {
        let tx = fixture(500, headers, body, body_length);
        let found = check(&tx).unwrap_or_else(|| panic!("a finding for {id}"));
        assert_eq!(found.violation, id);
        assert_eq!(found.severity, crate::lint::Severity::Warn);
    }

    /// The octets are read against the media type only where the exchange
    /// hands over the document it names. A HEAD, 1xx, 204, 205 or 304 response
    /// has no content to be empty, and a single-part 206 carries a range of the
    /// document, not the document -- unless the range is the whole of it.
    #[rstest]
    #[case::head("HEAD", 404, &[("content-length", "34")], Some(b"".as_slice()), Some(0), None)]
    #[case::head_counted("HEAD", 404, &[("content-length", "34")], None, Some(0), None)]
    #[case::head_declared_zero("HEAD", 404, &[("content-length", "0")], None, None, None)]
    #[case::reset_content("GET", 205, &[("content-length", "0")], Some(b"".as_slice()), Some(0), None)]
    #[case::not_modified("GET", 304, &[], Some(b"".as_slice()), Some(0), None)]
    #[case::no_content("DELETE", 204, &[], Some(b"".as_slice()), Some(0), None)]
    #[case::one_range("GET", 206, &[("content-range", "bytes 0-4/34")], Some(b"{\"tit".as_slice()), Some(5), None)]
    #[case::whole_range("GET", 206, &[("content-range", "bytes 0-4/5")], Some(b"hello".as_slice()), Some(5), Some("problem_details_malformed"))]
    #[case::head_is_case_sensitive("Head", 404, &[], Some(b"".as_slice()), Some(0), Some("problem_details_empty"))]
    #[case::get("GET", 404, &[], Some(b"".as_slice()), Some(0), Some("problem_details_empty"))]
    fn only_content_the_exchange_hands_over_is_read(
        #[case] method: &str,
        #[case] status: u16,
        #[case] extra: &[(&str, &str)],
        #[case] body: Option<&'static [u8]>,
        #[case] body_length: Option<u64>,
        #[case] expected: Option<&str>,
    ) {
        let headers: Vec<(&str, &str)> = std::iter::once(PJ).chain(extra.iter().copied()).collect();
        let mut tx = fixture(status, &headers, body, body_length);
        tx.request.method = method.into();
        assert_eq!(check(&tx).map(|v| v.violation).as_deref(), expected);
    }

    /// Every member of a problem details object is optional, so `{}` is a
    /// conforming one: it means "no semantics beyond the status code". §3.1
    /// introduces the members with "can have", §3.1.1 supplies "about:blank"
    /// when "type" is absent, and §4.2.1 closes it by saying that an object
    /// carrying no explicit "type" implicitly uses that URI.
    #[test]
    fn empty_object_is_a_conforming_problem_details_object() {
        let tx = fixture(500, &[PJ], Some(b"{}"), Some(2));
        assert!(check(&tx).is_none(), "{:?}", check(&tx));
    }

    /// The rule asks whether content labelled as problem details is problem
    /// details. That question does not depend on the status code, and RFC 9457
    /// says the format can be used with any of them.
    #[rstest]
    #[case(200)]
    #[case(201)]
    #[case(400)]
    #[case(500)]
    fn status_is_not_a_condition(#[case] status: u16) {
        let tx = fixture(status, &[PJ], Some(b"not json"), Some(8));
        let v = check(&tx).expect("expected a finding");
        assert!(v.message.contains("not a JSON document"), "{}", v.message);
    }

    #[rstest]
    #[case(b"[1,2]", "JSON array")]
    #[case(b"\"a\"", "JSON string")]
    #[case(b"42", "JSON number")]
    #[case(b"true", "JSON boolean")]
    #[case(b"null", "JSON null")]
    fn valid_json_that_is_not_an_object_is_reported(
        #[case] body: &'static [u8],
        #[case] clause: &str,
    ) {
        let tx = fixture(500, &[PJ], Some(body), Some(body.len() as u64));
        let v = check(&tx).expect("expected a finding");
        assert!(v.message.contains(clause), "{}", v.message);
    }

    #[test]
    fn a_problem_details_object_is_not_reported() {
        let tx = fixture(
            500,
            &[PJ],
            Some(b"{\"type\":\"about:blank\",\"title\":\"Internal Server Error\"}"),
            Some(52),
        );
        assert!(check(&tx).is_none(), "{:?}", check(&tx));
    }

    #[test]
    fn empty_captured_body_is_reported() {
        let tx = fixture(500, &[PJ], Some(b""), Some(0));
        let v = check(&tx).expect("expected a finding");
        assert!(v.message.contains("content is empty"), "{}", v.message);
    }

    /// A coding makes the captured octets the coded form, so they cannot be
    /// parsed as JSON. The four bytes here are a gzip header. A capture removes
    /// the chunked framing and nothing else, so a transfer coding beneath it is
    /// still on the octets, and a document sent `gzip, chunked` was reported as
    /// malformed JSON.
    #[rstest]
    #[case::content_coding(("content-encoding", "gzip"))]
    #[case::transfer_coding_under_chunked(("transfer-encoding", "gzip, chunked"))]
    #[case::transfer_coding_to_the_close(("transfer-encoding", "gzip"))]
    fn a_coding_suppresses_the_json_parse(#[case] coding: (&str, &str)) {
        let tx = fixture(500, &[PJ, coding], Some(&[0x1f, 0x8b, 0x08, 0x00]), Some(4));
        assert!(check(&tx).is_none(), "{:?}", check(&tx));
    }

    /// ...and a field naming no coding does not. Chunked is framing the capture
    /// has removed, and `identity` is the absence of a coding, so the octets
    /// are the document and the gzip header is not one.
    #[rstest]
    #[case::chunked(("transfer-encoding", "chunked"))]
    #[case::identity(("content-encoding", "identity"))]
    fn no_coding_leaves_the_octets_the_document(#[case] field: (&str, &str)) {
        let tx = fixture(500, &[PJ, field], Some(&[0x1f, 0x8b, 0x08, 0x00]), Some(4));
        let v = check(&tx).expect("expected a finding");
        assert!(v.message.contains("not a JSON document"), "{}", v.message);
    }

    /// ...and nothing else. A coded representation of zero octets is still no
    /// representation at all.
    #[test]
    fn content_encoding_does_not_suppress_the_emptiness_finding() {
        let tx = fixture(500, &[PJ, ("content-encoding", "gzip")], Some(b""), Some(0));
        let v = check(&tx).expect("expected a finding");
        assert!(v.message.contains("content is empty"), "{}", v.message);
    }

    /// Two `Content-Type` field lines: the media type this message states is
    /// not the one the recipient is likely to act on, so there is nothing to
    /// measure the content against. Both orders, because reading the first
    /// value is what makes the order matter.
    #[rstest]
    #[case(&["application/problem+json", "text/html"])]
    #[case(&["text/html", "application/problem+json"])]
    fn duplicate_content_type_lines_are_declined(#[case] values: &[&str]) {
        let pairs: Vec<(&str, &str)> = values.iter().map(|v| ("content-type", *v)).collect();
        let tx = fixture(500, &pairs, Some(b"not json"), Some(8));
        assert!(check(&tx).is_none(), "{values:?}: {:?}", check(&tx));
    }

    /// The neighbour named at the decline reports that message, so the decline
    /// costs no coverage. Executed rather than assumed.
    #[test]
    fn the_owning_rule_reports_the_duplication_this_rule_declines() {
        let owner = crate::rules::content_type_valid::ContentTypeValid;
        let tx = fixture(
            500,
            &[
                ("content-type", "application/problem+json"),
                ("content-type", "text/html"),
            ],
            Some(b"not json"),
            Some(8),
        );
        let v = crate::test_helpers::run_rule(
            &owner,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[owner.id()]),
        );
        assert!(v.is_some(), "the owning rule said nothing");
    }

    /// A truncated prefix of a problem+json body would mis-parse; the rule must
    /// skip byte inspection and fall back to `body_length` (the real size).
    #[test]
    fn truncated_body_prefix_skips_byte_inspection() {
        let mut tx = fixture(500, &[PJ], Some(b"{\"type\":\"abo"), Some(4096));
        tx.response_body_over_limit = true;
        assert!(check(&tx).is_none(), "{:?}", check(&tx));
    }

    /// The other way a capture comes up short, and the one the over-limit flag
    /// does not cover. Every octet the reading counted was retained, so the
    /// capture is marked untruncated -- and the opening of a well-formed problem
    /// document is not itself well-formed JSON.
    #[test]
    fn an_interrupted_body_is_not_a_malformed_document() {
        let mut tx = fixture(500, &[PJ], Some(b"{\"type\":\"abo"), Some(12));

        // Nothing says this reading was cut short, so the bytes are the document.
        assert!(
            check(&tx).is_some(),
            "a complete capture of those bytes really is malformed"
        );

        tx.response.as_mut().expect("response").body_interrupted = true;
        assert!(
            check(&tx).is_none(),
            "the opening of a document is not a malformed document: {:?}",
            check(&tx)
        );
    }

    /// No captured bytes: the counted octets are the remaining evidence, and
    /// they answer only the emptiness half of the question.
    #[rstest]
    #[case(0, true)]
    #[case(10, false)]
    fn counted_length_cases(#[case] len: u64, #[case] expect_violation: bool) {
        let tx = fixture(500, &[PJ], None, Some(len));
        let v = check(&tx);
        assert_eq!(v.is_some(), expect_violation, "{v:?}");
        if let Some(v) = v {
            assert!(
                v.message.contains("counted zero content octets"),
                "{}",
                v.message
            );
        }
    }

    /// Nothing counted either — a transaction deserialized from a capture file
    /// carries no body bytes. What the sender declared is the last evidence.
    #[rstest]
    #[case(&[], false)]
    #[case(&[("content-length", "0")], true)]
    #[case(&[("content-length", " 0 ")], true)]
    #[case(&[("content-length", "10")], false)]
    #[case(&[("content-length", "0, 0")], true)]
    #[case(&[("content-length", "nonsense")], false)]
    // A declared length is the message's framing only when nothing overrides it.
    #[case(&[("content-length", "0"), ("transfer-encoding", "chunked")], false)]
    fn declared_length_cases(#[case] extra: &[(&str, &str)], #[case] expect_violation: bool) {
        let mut headers = vec![PJ];
        headers.extend_from_slice(extra);
        let tx = fixture(500, &headers, None, None);
        let v = check(&tx);
        assert_eq!(v.is_some(), expect_violation, "{extra:?}: {v:?}");
        if let Some(v) = v {
            assert!(
                v.message.contains("Content-Length of zero"),
                "{}",
                v.message
            );
        }
    }

    /// The media type is matched case-insensitively, and a parameter on it does
    /// not change which media type it is.
    #[rstest]
    #[case("application/problem+json", true)]
    #[case("APPLICATION/PROBLEM+JSON", true)]
    #[case("application/problem+json; charset=utf-8", true)]
    #[case("application/json", false)]
    #[case("application/problem+xml", false)]
    #[case("text/problem+json", false)]
    #[case("not-a-media-type", false)]
    fn media_type_gate(#[case] ct: &str, #[case] expect_violation: bool) {
        let tx = fixture(500, &[("content-type", ct)], Some(b"not json"), Some(8));
        assert_eq!(check(&tx).is_some(), expect_violation, "{ct}");
    }

    #[test]
    fn no_content_type_is_not_this_rules_finding() {
        let tx = fixture(500, &[], Some(b"not json"), Some(8));
        assert!(check(&tx).is_none());
    }

    #[test]
    fn needs_a_response() {
        assert!(ProblemDetailsStructureValid.needs_response());
    }

    /// Each published snippet, judged by this rule, must reach the verdict its
    /// label carries — and at least one of them must actually produce the
    /// finding, so the guard cannot pass by never firing. The body after the
    /// blank line is fed as the captured content, because for this rule it *is*
    /// the input under test.
    #[test]
    fn published_examples_are_judged_by_this_rule() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = ProblemDetailsStructureValid;
        let mut saw_a_finding = false;

        for ex in rule.examples() {
            // A story -- two exchanges, judged on the second with the first
            // as its history -- is the crate's example gate's to judge, since
            // this one builds a single response and no history.
            if ex
                .snippet
                .lines()
                .filter(|line| line.starts_with("HTTP/1.1 "))
                .count()
                > 1
            {
                continue;
            }
            // A snippet may open with the request whose exchange decides what the
            // response carries: its method is read, and the response follows the
            // blank line after it.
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
            let (head, body) = response.split_once("\n\n").unwrap_or((response, ""));
            let mut lines = head.lines();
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
                .map(|l| {
                    l.split_once(": ")
                        .unwrap_or_else(|| panic!("not a field line: {l:?}"))
                })
                .collect();

            // A published `Content-Length` is part of the message an operator
            // reads, so it has to agree with the octets beside it -- except on a
            // HEAD response, where § 8.6 has it state what a GET would have sent.
            if let Some((_, declared)) = headers
                .iter()
                .find(|(n, _)| *n == "Content-Length")
                .filter(|_| method != "HEAD")
            {
                assert_eq!(
                    declared.parse::<usize>().ok(),
                    Some(body.len()),
                    "declared length disagrees with the content: {:?}",
                    ex.snippet
                );
            }

            let mut tx = crate::test_helpers::make_test_transaction();
            tx.request.method = method.into();
            tx.response = Some(crate::http_transaction::ResponseInfo {
                status,
                version: "HTTP/1.1".into(),
                headers: crate::test_helpers::make_headers_from_pairs(&headers),
                body_length: Some(body.len() as u64),
                body_interrupted: false,
                trailers: None,
            });
            tx.response_body = Some(bytes::Bytes::copy_from_slice(body.as_bytes()));

            let v = check(&tx);
            match ex.compliance {
                Compliance::Compliant => assert!(v.is_none(), "{}: {v:?}", ex.snippet),
                Compliance::NonCompliant => {
                    assert!(v.is_some(), "{}", ex.snippet);
                    saw_a_finding = true;
                }
            }
        }
        assert!(saw_a_finding, "no published example produced a finding");
    }

    /// Every finding the rule makes on one response, for the member readings
    /// that can make several.
    fn check_all(tx: &crate::http_transaction::HttpTransaction) -> Vec<crate::lint::Violation> {
        let rule = ProblemDetailsStructureValid;
        crate::test_helpers::run_rule_all(
            &rule,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
    }

    /// § 3.1.2: the `status` member and the status line are one code. A number
    /// naming another — a different code, a fraction, a code of another width —
    /// is reported at `error` and names both; the same code, with or without a
    /// zero fraction part, is not.
    #[rstest]
    #[case::other(500, b"{\"status\":404}".as_slice(), true)]
    #[case::on_a_success(200, b"{\"status\":500}".as_slice(), true)]
    #[case::fraction(404, b"{\"status\":404.5}".as_slice(), true)]
    #[case::four_digits(422, b"{\"status\":4220}".as_slice(), true)]
    #[case::negative(404, b"{\"status\":-404}".as_slice(), true)]
    #[case::same(404, b"{\"status\":404}".as_slice(), false)]
    #[case::same_with_zero_fraction(404, b"{\"status\":404.0}".as_slice(), false)]
    #[case::same_as_exponent(400, b"{\"status\":4e2}".as_slice(), false)]
    #[case::absent(500, b"{\"detail\":\"x\"}".as_slice(), false)]
    fn the_status_member_is_the_responses_status(
        #[case] status: u16,
        #[case] body: &'static [u8],
        #[case] conflicting: bool,
    ) {
        let tx = fixture(status, &[PJ], Some(body), Some(body.len() as u64));
        let found = check_all(&tx);
        let hit: Vec<_> = found
            .iter()
            .filter(|v| v.violation == "problem_details_status_conflicting")
            .collect();
        assert_eq!(hit.len(), usize::from(conflicting), "{found:?}");
        assert!(
            found
                .iter()
                .all(|v| v.violation == "problem_details_status_conflicting"),
            "{found:?}"
        );
        if let Some(v) = hit.first() {
            assert_eq!(v.severity, crate::lint::Severity::Error);
            assert!(
                v.message.contains(&format!("status code is {status}")),
                "{}",
                v.message
            );
        }
    }

    /// A member is quoted as the sender spelled it. A parsed number prints
    /// `4.04e2` back as `404.0` and `1e3` as `1000.0`, neither of which is in
    /// the message.
    #[rstest]
    #[case(404, b"{\"status\":4.0e2}".as_slice(), "member is 4.0e2,")]
    #[case(404, b"{\"type\":1e3}".as_slice(), "number, 1e3,")]
    fn a_member_is_quoted_as_written(
        #[case] status: u16,
        #[case] body: &'static [u8],
        #[case] said: &str,
    ) {
        let tx = fixture(status, &[PJ], Some(body), Some(body.len() as u64));
        let found = check_all(&tx);
        assert!(
            found.iter().any(|v| v.message.contains(said)),
            "{said:?} in none of {found:?}"
        );
        assert!(
            found
                .iter()
                .all(|v| !v.message.contains("400.0") && !v.message.contains("1000.0")),
            "{found:?}"
        );
    }

    /// § 3.1: a member that is not its type is one a recipient ignores. Each
    /// is reported with its name and the type it was written as, and a
    /// `status` that is not a number is not then compared with the status
    /// line, since it states none.
    #[rstest]
    #[case::status_string(404, b"{\"status\":\"404\"}".as_slice(), "\"status\" is a JSON string, \"404\"")]
    #[case::status_string_other(500, b"{\"status\":\"404\"}".as_slice(), "\"status\" is a JSON string")]
    #[case::status_boolean(404, b"{\"status\":true}".as_slice(), "\"status\" is a JSON boolean")]
    #[case::title_number(404, b"{\"title\":42}".as_slice(), "\"title\" is a JSON number, 42,")]
    #[case::type_null(404, b"{\"type\":null}".as_slice(), "\"type\" is a JSON null")]
    #[case::detail_array(400, b"{\"detail\":[\"name is required\"]}".as_slice(), "\"detail\" is a JSON array")]
    #[case::instance_object(409, b"{\"instance\":{\"id\":\"abc\"}}".as_slice(), "\"instance\" is a JSON object")]
    fn a_member_of_another_type_is_reported(
        #[case] status: u16,
        #[case] body: &'static [u8],
        #[case] clause: &str,
    ) {
        let tx = fixture(status, &[PJ], Some(body), Some(body.len() as u64));
        let found = check_all(&tx);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].violation, "problem_details_member_invalid");
        assert_eq!(found[0].severity, crate::lint::Severity::Warn);
        assert!(found[0].message.contains(clause), "{}", found[0].message);
    }

    /// One finding per member: two mistyped members are two things to repair.
    #[test]
    fn each_mistyped_member_is_its_own_finding() {
        let body = b"{\"title\":1,\"detail\":2,\"status\":\"404\"}";
        let tx = fixture(404, &[PJ], Some(body), Some(body.len() as u64));
        let found = check_all(&tx);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found
            .iter()
            .all(|v| v.violation == "problem_details_member_invalid"));
    }

    /// RFC 9457 § 3's own example, extension members of any type beside the
    /// five, and a long value cut to what the operator needs to find it.
    #[test]
    fn the_rfc_example_and_extension_members_draw_nothing() {
        let body: &'static [u8] = b"{\"type\":\"https://example.com/probs/out-of-credit\",\"title\":\"You do not have enough credit.\",\"detail\":\"Your current balance is 30, but that costs 50.\",\"instance\":\"/account/12345/msgs/abc\",\"balance\":30,\"accounts\":[\"/account/12345\",\"/account/67890\"],\"errors\":null}";
        let tx = fixture(403, &[PJ], Some(body), Some(body.len() as u64));
        assert!(check_all(&tx).is_empty(), "{:?}", check_all(&tx));
    }

    #[test]
    fn a_long_member_value_is_cut() {
        let body: &'static [u8] = b"{\"detail\":[\"aaaaaaaaaa\",\"bbbbbbbbbb\",\"cccccccccc\",\"dddddddddd\",\"eeeeeeeeee\"]}";
        let tx = fixture(400, &[PJ], Some(body), Some(body.len() as u64));
        let found = check_all(&tx);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0]
                .message
                .contains("[\"aaaaaaaaaa\",\"bbbbbbbbbb\",\"cccccccccc\",…"),
            "{}",
            found[0].message
        );
        assert!(
            !found[0].message.contains("eeeeeeeeee"),
            "{}",
            found[0].message
        );
    }

    /// § 4.2.1: a problem of type `about:blank` — written, left out, or
    /// written as another JSON type and so ignored — is titled with its
    /// status code's phrase. The registry's phrase and one an earlier
    /// specification recommended both are, without regard to case; a named
    /// type has a title of its own, a code with no phrase has nothing to match,
    /// and a response in a language other than English may translate it.
    #[rstest]
    #[case::written(404, b"{\"type\":\"about:blank\",\"title\":\"Oops\"}".as_slice(), &[], true)]
    #[case::left_out(404, b"{\"title\":\"Resource missing\"}".as_slice(), &[], true)]
    #[case::another_codes_phrase(500, b"{\"title\":\"Not Found\"}".as_slice(), &[], true)]
    #[case::scheme_case(503, b"{\"type\":\"ABOUT:blank\",\"title\":\"Down\"}".as_slice(), &[], true)]
    #[case::english(404, b"{\"title\":\"Oops\"}".as_slice(), &[("content-language", "en-GB")], true)]
    #[case::english_among_others(404, b"{\"title\":\"Oops\"}".as_slice(), &[("content-language", "de, en")], true)]
    #[case::phrase(404, b"{\"type\":\"about:blank\",\"title\":\"Not Found\"}".as_slice(), &[], false)]
    #[case::phrase_case(404, b"{\"title\":\"not found\"}".as_slice(), &[], false)]
    #[case::rfc_4918(422, b"{\"title\":\"Unprocessable Entity\"}".as_slice(), &[], false)]
    #[case::rfc_7231(413, b"{\"title\":\"Payload Too Large\"}".as_slice(), &[], false)]
    #[case::rfc_2616_heading(414, b"{\"title\":\"Request-URI Too Long\"}".as_slice(), &[], false)]
    #[case::named_type(404, b"{\"type\":\"https://example.net/probs/missing\",\"title\":\"Resource missing\"}".as_slice(), &[], false)]
    #[case::blank_rest_is_case_sensitive(404, b"{\"type\":\"about:Blank\",\"title\":\"Oops\"}".as_slice(), &[], false)]
    #[case::no_title(404, b"{\"type\":\"about:blank\"}".as_slice(), &[], false)]
    #[case::unused_code(418, b"{\"title\":\"I'm a teapot\"}".as_slice(), &[], false)]
    #[case::unassigned_code(499, b"{\"title\":\"Client Closed Request\"}".as_slice(), &[], false)]
    #[case::localized(404, b"{\"title\":\"Nicht gefunden\"}".as_slice(), &[("content-language", "de")], false)]
    fn an_about_blank_title_is_the_status_phrase(
        #[case] status: u16,
        #[case] body: &'static [u8],
        #[case] extra: &[(&str, &str)],
        #[case] conflicting: bool,
    ) {
        let headers: Vec<(&str, &str)> = std::iter::once(PJ).chain(extra.iter().copied()).collect();
        let tx = fixture(status, &headers, Some(body), Some(body.len() as u64));
        let found = check_all(&tx);
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        if conflicting {
            assert_eq!(ids, ["problem_details_title_conflicting"], "{found:?}");
            assert_eq!(found[0].severity, crate::lint::Severity::Warn);
        } else {
            assert!(ids.is_empty(), "{found:?}");
        }
    }

    /// A `type` the recipient ignores leaves the object with none, so its
    /// title is read as about:blank's, beside the member's own finding; and
    /// the sentence says which of the three ways the type came to be blank.
    #[rstest]
    #[case(b"{\"type\":42,\"title\":\"Validation failed\"}".as_slice(), "has no type a recipient reads")]
    #[case(b"{\"title\":\"Validation failed\"}".as_slice(), "has no type, so")]
    #[case(b"{\"type\":\"about:blank\",\"title\":\"Validation failed\"}".as_slice(), "is of type about:blank,")]
    fn the_title_finding_says_how_the_type_is_blank(
        #[case] body: &'static [u8],
        #[case] how: &str,
    ) {
        let tx = fixture(422, &[PJ], Some(body), Some(body.len() as u64));
        let found = check_all(&tx);
        let title = found
            .iter()
            .find(|v| v.violation == "problem_details_title_conflicting")
            .unwrap_or_else(|| panic!("{found:?}"));
        assert!(title.message.contains(how), "{}", title.message);
        assert!(
            title.message.contains("\"Validation failed\"")
                && title.message.contains("\"Unprocessable Content\""),
            "{}",
            title.message
        );
    }

    /// § 3.1.1 and § 3.1.5: each member is a URI reference, so its octets
    /// are read as every other reference's are, absolute or relative.
    #[rstest]
    #[case::space(b"{\"type\":\"https://example.com/probs/out of credit\",\"title\":\"x\"}".as_slice(), &["uri_character_forbidden"])]
    #[case::bad_percent(b"{\"title\":\"Forbidden\",\"instance\":\"/msgs/a%zz\"}".as_slice(), &["percent_encoding_malformed"])]
    #[case::bracket(b"{\"type\":\"/probs/x[1]\",\"title\":\"x\"}".as_slice(), &["uri_bracket_forbidden"])]
    #[case::second_hash(b"{\"type\":\"/probs#a#b\",\"title\":\"x\"}".as_slice(), &["uri_fragment_character_forbidden"])]
    #[case::relative_too(b"{\"type\":\"out of credit\",\"title\":\"x\"}".as_slice(), &["uri_character_forbidden", "problem_details_relative_reference_invalid"])]
    #[case::encoded(b"{\"type\":\"https://example.com/probs/out%20of%20credit\",\"title\":\"x\"}".as_slice(), &[])]
    #[case::tag(b"{\"type\":\"tag:example@example.org,2021-09-17:OutOfLuck\",\"title\":\"x\"}".as_slice(), &[])]
    fn a_type_or_instance_is_written_in_the_uri_alphabet(
        #[case] body: &'static [u8],
        #[case] ids: &[&str],
    ) {
        let tx = fixture(403, &[PJ], Some(body), Some(body.len() as u64));
        let found: Vec<_> = check_all(&tx).into_iter().map(|v| v.violation).collect();
        assert_eq!(found, ids, "{}", String::from_utf8_lossy(body));
    }

    /// § 3.1.1 and § 3.1.5: a relative `type` or `instance` carries its full
    /// path. One that does not resolves to a different URI at each resource;
    /// a scheme, a leading `/` or a network path does not depend on the base.
    #[rstest]
    #[case::type_segment(b"{\"type\":\"out-of-credit\",\"title\":\"No credit\"}".as_slice(), Some("\"type\" is the relative reference \"out-of-credit\""))]
    #[case::instance_segment(b"{\"title\":\"Forbidden\",\"instance\":\"msgs/abc\"}".as_slice(), Some("\"instance\" is the relative reference \"msgs/abc\""))]
    #[case::dot_segment(b"{\"type\":\"../probs/x\",\"title\":\"x\"}".as_slice(), Some("\"../probs/x\""))]
    #[case::query_only(b"{\"type\":\"?kind=credit\",\"title\":\"x\"}".as_slice(), Some("\"?kind=credit\""))]
    #[case::full_path(b"{\"type\":\"/types/123\",\"title\":\"x\",\"instance\":\"/instances/123\"}".as_slice(), None)]
    #[case::network_path(b"{\"type\":\"//example.com/probs/x\",\"title\":\"x\"}".as_slice(), None)]
    #[case::https(b"{\"type\":\"https://example.com/probs/x\",\"title\":\"x\"}".as_slice(), None)]
    #[case::tag(b"{\"type\":\"tag:example@example.org,2021-09-17:OutOfLuck\",\"title\":\"x\"}".as_slice(), None)]
    #[case::urn(b"{\"title\":\"Forbidden\",\"instance\":\"urn:uuid:6e8bc430-9c3a-11d9-9669-0800200c9a66\"}".as_slice(), None)]
    fn a_relative_reference_carries_its_full_path(
        #[case] body: &'static [u8],
        #[case] clause: Option<&str>,
    ) {
        let tx = fixture(403, &[PJ], Some(body), Some(body.len() as u64));
        let found = check_all(&tx);
        match clause {
            Some(clause) => {
                assert_eq!(found.len(), 1, "{found:?}");
                assert_eq!(
                    found[0].violation,
                    "problem_details_relative_reference_invalid"
                );
                assert_eq!(found[0].severity, crate::lint::Severity::Warn);
                assert!(found[0].message.contains(clause), "{}", found[0].message);
            }
            None => assert!(found.is_empty(), "{found:?}"),
        }
    }

    /// § 4: an extension member's name starts with a letter, holds letters,
    /// digits and `_`, and is three characters or longer. Each name is its own
    /// finding and says which of the three it breaks; the five members § 3.1
    /// defines are not extensions.
    #[rstest]
    #[case::hyphen("trace-id", Some("holds '-'"))]
    #[case::short("id", Some("is two characters long"))]
    #[case::one_letter("x", Some("is one character long"))]
    #[case::underscore_first("_links", Some("starts with '_'"))]
    #[case::digit_first("2fa", Some("starts with '2'"))]
    #[case::at_sign("@context", Some("starts with '@'"))]
    #[case::two_breaks("_x", Some("starts with '_', is two characters long"))]
    #[case::non_ascii_letter("café", Some("holds U+00E9"))]
    #[case::empty("", Some("is empty"))]
    #[case::camel("traceId", None)]
    #[case::snake("error_code", None)]
    #[case::three("req", None)]
    #[case::digits_after("v2api", None)]
    fn an_extension_name_is_letters_digits_and_underscore(
        #[case] name: &str,
        #[case] clause: Option<&str>,
    ) {
        let body = format!(
            "{{\"title\":\"Not Found\",{}:1}}",
            serde_json::Value::from(name)
        );
        let mut tx = fixture(404, &[PJ], None, Some(body.len() as u64));
        tx.response_body = Some(bytes::Bytes::from(body));
        let found = check_all(&tx);
        match clause {
            Some(clause) => {
                assert_eq!(found.len(), 1, "{found:?}");
                assert_eq!(found[0].violation, "problem_details_extension_name_invalid");
                assert!(found[0].message.contains(clause), "{}", found[0].message);
            }
            None => assert!(found.is_empty(), "{found:?}"),
        }
    }

    #[test]
    fn each_extension_name_is_its_own_finding() {
        let body = b"{\"title\":\"Not Found\",\"id\":1,\"trace-id\":\"a\",\"traceId\":\"a\",\"detail\":\"d\"}";
        let tx = fixture(404, &[PJ], Some(body), Some(body.len() as u64));
        let found = check_all(&tx);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found
            .iter()
            .all(|v| v.violation == "problem_details_extension_name_invalid"));
    }

    /// One response after another on the origin, both problems: what the
    /// rule finds in the second, with the first as its history.
    fn after(
        earlier: (u16, &'static [u8], &[(&str, &str)]),
        later: (u16, &'static [u8], &[(&str, &str)]),
    ) -> Vec<crate::lint::Violation> {
        let exchange = |(status, body, extra): (u16, &'static [u8], &[(&str, &str)])| {
            let headers: Vec<(&str, &str)> =
                std::iter::once(PJ).chain(extra.iter().copied()).collect();
            fixture(status, &headers, Some(body), Some(body.len() as u64))
        };
        let mut first = exchange(earlier);
        first.request.uri = "/users/12".into();
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![first]);
        let rule = ProblemDetailsStructureValid;
        crate::test_helpers::run_rule_all(
            &rule,
            &exchange(later),
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
    }

    /// § 3.1.3: a type titled one way earlier and another way now is reported,
    /// naming both titles and the earlier request. A type compared is one
    /// both responses resolve alike; `about:blank` and a relative reference
    /// without its path are not, and a different `Content-Language` may be
    /// the same title localized.
    #[rstest]
    #[case::varies(
        b"{\"type\":\"https://example.net/probs/no-such-user\",\"title\":\"User 12 not found\"}".as_slice(), &[],
        b"{\"type\":\"https://example.net/probs/no-such-user\",\"title\":\"User 13 not found\"}".as_slice(), &[],
        true)]
    #[case::root_relative(
        b"{\"type\":\"/probs/stale\",\"title\":\"Version 3 is stale\"}".as_slice(), &[],
        b"{\"type\":\"/probs/stale\",\"title\":\"Version 4 is stale\"}".as_slice(), &[],
        true)]
    #[case::same_language(
        b"{\"type\":\"https://example.net/p\",\"title\":\"A\"}".as_slice(), &[("content-language", "en")],
        b"{\"type\":\"https://example.net/p\",\"title\":\"B\"}".as_slice(), &[("content-language", "en")],
        true)]
    #[case::same_title(
        b"{\"type\":\"https://example.net/p\",\"title\":\"No such user\",\"detail\":\"12\"}".as_slice(), &[],
        b"{\"type\":\"https://example.net/p\",\"title\":\"No such user\",\"detail\":\"13\"}".as_slice(), &[],
        false)]
    #[case::localized(
        b"{\"type\":\"https://example.net/p\",\"title\":\"Out of credit\"}".as_slice(), &[("content-language", "en")],
        b"{\"type\":\"https://example.net/p\",\"title\":\"Kein Guthaben\"}".as_slice(), &[("content-language", "de")],
        false)]
    #[case::two_types(
        b"{\"type\":\"https://example.net/a\",\"title\":\"A\"}".as_slice(), &[],
        b"{\"type\":\"https://example.net/b\",\"title\":\"B\"}".as_slice(), &[],
        false)]
    #[case::about_blank(
        b"{\"type\":\"about:blank\",\"title\":\"Not Found\"}".as_slice(), &[],
        b"{\"type\":\"about:blank\",\"title\":\"Not Found!\"}".as_slice(), &[],
        false)]
    #[case::relative_without_path(
        b"{\"type\":\"p\",\"title\":\"A\"}".as_slice(), &[],
        b"{\"type\":\"p\",\"title\":\"B\"}".as_slice(), &[],
        false)]
    #[case::earlier_title_not_a_string(
        b"{\"type\":\"https://example.net/p\",\"title\":7}".as_slice(), &[],
        b"{\"type\":\"https://example.net/p\",\"title\":\"B\"}".as_slice(), &[],
        false)]
    fn a_type_keeps_its_title_from_one_occurrence_to_the_next(
        #[case] earlier: &'static [u8],
        #[case] earlier_extra: &[(&str, &str)],
        #[case] later: &'static [u8],
        #[case] later_extra: &[(&str, &str)],
        #[case] conflicting: bool,
    ) {
        let found: Vec<_> = after((404, earlier, earlier_extra), (404, later, later_extra))
            .into_iter()
            .filter(|v| v.violation == "problem_details_type_title_conflicting")
            .collect();
        assert_eq!(found.len(), usize::from(conflicting), "{found:?}");
        if let Some(v) = found.first() {
            assert_eq!(v.severity, crate::lint::Severity::Warn);
            assert!(
                v.message.contains("in the response to GET /users/12"),
                "{}",
                v.message
            );
        }
    }

    /// An earlier response this rule would not read as problem details is no
    /// occurrence: a coded body, or one the capture cut short, says nothing
    /// about the title it held.
    #[rstest]
    #[case::coded(("content-encoding", "gzip"))]
    #[case::other_media_type(("content-type", "application/json"))]
    fn an_earlier_response_not_read_as_problem_details_is_no_occurrence(
        #[case] field: (&str, &str),
    ) {
        let earlier = b"{\"type\":\"https://example.net/p\",\"title\":\"A\"}";
        let mut first = fixture(404, &[], Some(earlier), Some(earlier.len() as u64));
        let mut headers = vec![PJ];
        if field.0 == "content-type" {
            headers = vec![field];
        } else {
            headers.push(field);
        }
        first.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&headers);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![first]);
        let later = b"{\"type\":\"https://example.net/p\",\"title\":\"B\"}";
        let tx = fixture(404, &[PJ], Some(later), Some(later.len() as u64));
        let rule = ProblemDetailsStructureValid;
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(found.is_empty(), "{found:?}");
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
        let mut tx = fixture(404, &[], Some(b"ok"), Some(2));
        tx.response.as_mut().unwrap().headers.insert(
            "content-type",
            value("application/problem+json; x=\"caf", "\""),
        );
        let history = crate::transaction_history::TransactionHistory::empty();
        let found = crate::test_helpers::run_rule_all(
            &ProblemDetailsStructureValid,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "problem_details_structure_valid",
            ]),
        );
        assert!(
            found
                .iter()
                .any(|v| v.violation == "problem_details_malformed"),
            "{found:?}"
        );
    }

    /// A number past a double's range is JSON this parser will not hold: the
    /// content is not "not a JSON document".
    #[test]
    fn a_number_past_a_double_is_not_a_syntax_error() {
        let body = b"{\"status\":1e400}";
        let tx = fixture(403, &[PJ], Some(body), Some(body.len() as u64));
        let v = check(&tx).expect("expected a finding");
        assert_eq!(v.violation, "json_number_invalid", "{}", v.message);
        assert!(v.message.contains("'1e400'"), "{}", v.message);
    }
}
