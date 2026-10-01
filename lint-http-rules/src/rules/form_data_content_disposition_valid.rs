// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::headers::trim_ows;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::content_disposition::{
    CONTENT_DISPOSITION_FORM_DATA_MISSING, CONTENT_DISPOSITION_NAME_EMPTY,
    CONTENT_DISPOSITION_NAME_MISSING, RFC_7578_4_2,
};
use crate::violations::multipart_body::RFC_2046_5_1_1;
use crate::violations::ViolationDef;

pub struct FormDataContentDispositionValid;

/// The three ways a part names no form field, all the field's own entries: no
/// `form-data` disposition to carry a name, or one carrying none, or one
/// carrying a name of nothing.
///
/// **The position is a part of a `multipart/form-data` body, and the field
/// there is MIME's.** RFC 7578 § 4.2 states its requirements about each part,
/// and the `Content-Disposition` a part carries is RFC 2183's, whose grammar is
/// not HTTP's: so the entries this rule used to borrow for a malformed
/// `quoted-string` or a `name=` with no value, each citing RFC 9110, are not
/// reported here. What stays is what § 4.2 says the `name` parameter *is*,
/// and that reading does not depend on which grammar wrote the value: a part
/// whose disposition carries no `name`, or one whose `name` holds nothing, has
/// given the receiving application no field to put its data in.
static DECLARED: &[&ViolationDef] = &[
    &CONTENT_DISPOSITION_FORM_DATA_MISSING,
    &CONTENT_DISPOSITION_NAME_MISSING,
    &CONTENT_DISPOSITION_NAME_EMPTY,
];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_6266_4_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6266",
    section: Some("4.2"),
    url: "https://www.rfc-editor.org/rfc/rfc6266.html#section-4.2",
    note: "The disposition types HTTP messages use, and an unknown one handled as `attachment`: why a message-level `form-data` disposition owes no `name`, and is not read",
};

impl RuleMeta for FormDataContentDispositionValid {
    fn id(&self) -> &'static str {
        "form_data_content_disposition_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Form-Data Part Content-Disposition Validity")
    }

    fn description(&self) -> &'static str {
        "Ensure that each part of a `multipart/form-data` body names the form field it carries. RFC 7578 §4.2 requires every part's `Content-Disposition` to carry a `name` parameter and defines its value as the original field name from the form; a receiving application associates the part's data with a field by that name, so a part with no `name`, or with a `name` of nothing, delivers data that belongs to no field.\n\n**The parts are read, not the message's own field.** The body is split at the delimiter lines the `Content-Type`'s `boundary` names, as RFC 2046 §5.1.1 describes, and each part's header section — the lines up to its first empty one, with folded lines joined — is searched for `Content-Disposition`. A message-level `Content-Disposition: form-data` is not read: RFC 7578 says nothing about it, and RFC 6266 §4.2 has a recipient handle a disposition type it does not know as `attachment`. The preamble before the first delimiter line and the epilogue after the closing one are ignored, as §5.1.1 requires. Line ends are located on LF, so a body using bare LF is still read.\n\n**Both `name=\"\"` and `name=` are reported as an empty name.** A part's header is MIME's and not HTTP's, so whether `name=` is a well-formed parameter is a question for RFC 2183's grammar, which this rule does not judge; what it does judge is that either spelling gives the form field no name. A `name` whose quoted value does not parse is present and is not reported as missing; nor is a `name` hidden behind quoting that never closes, since whether that text is a parameter is exactly what the broken quoting makes unknowable.\n\n**A part with no `form-data` disposition is reported first.** §4.2 requires each part to carry a `Content-Disposition` whose type is `form-data`, and `name` is a parameter of that field, so a part with no such field — none at all, or only one of another type such as `attachment` — is reported for that and not for its name.\n\n**Scope:** a part is judged only once its header section is complete, so a body captured only as a prefix still has every part before the cut read. A coded content (`Content-Encoding`, or a `Transfer-Encoding` other than `chunked`) is not read, since the parts are inside the coding. A response is read when it carries its content, which is what a client parsing form data out of a response reads."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_7578_4_2, RFC_2046_5_1_1, RFC_6266_4_2]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The body that names no field is its sender's**, and either peer can
    /// send a `multipart/form-data` body: a request submitting a form, and a
    /// response a client reads form data out of. The reader runs over each
    /// message's `Content-Type` and content, and the party travels with them.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "POST /upload HTTP/1.1\nContent-Type: multipart/form-data; boundary=B\n\n--B\nContent-Disposition: form-data; name=\"user\"\n\nalice\n--B\nContent-Disposition: form-data; name=\"photo\"; filename=\"photo.png\"\nContent-Type: image/png\n\nPNG\n--B--",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a message's own form-data disposition is not a part, and owes no name)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/csv\nContent-Disposition: form-data; filename=\"report.csv\"\n\na,b",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the part names no form field)"),
                snippet: "POST /upload HTTP/1.1\nContent-Type: multipart/form-data; boundary=B\n\n--B\nContent-Disposition: form-data; filename=\"photo.png\"\nContent-Type: image/png\n\nPNG\n--B--",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the part carries no Content-Disposition)"),
                snippet: "POST /upload HTTP/1.1\nContent-Type: multipart/form-data; boundary=B\n\n--B\nContent-Type: text/plain\n\nalice\n--B--",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the second part's name is empty)"),
                snippet: "POST /upload HTTP/1.1\nContent-Type: multipart/form-data; boundary=B\n\n--B\nContent-Disposition: form-data; name=\"user\"\n\nalice\n--B\nContent-Disposition: form-data; name=\"\"\n\nbob\n--B--",
            },
        ]
    }
}

impl Rule for FormDataContentDispositionValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each message is read on its own: a request's form and a response's
        // are two peers' bodies, and every part of each that names no field is
        // a part to correct.
        //
        // A capture cut short is still read. The claim here is about a part's
        // header section, and `body_parts` hands over only parts whose section
        // ended before the octets did, so a prefix judges the parts it holds
        // and never the one it cut.
        let mut out = check_message(
            crate::lint::Party::Client,
            &tx.request.headers,
            tx.request_body.as_deref(),
            ctx,
        );

        // A response carries form data only where it carries its content: a
        // response to HEAD, a 1xx, 204, 205 or 304 and a 2xx to CONNECT have
        // none, and a single-part 206 holds one range of the document, whose
        // parts begin wherever the range fell.
        if let Some(resp) = tx.response.as_ref().filter(|resp| {
            crate::helpers::response_content::response_content(
                &tx.request.method,
                resp.status,
                &resp.headers,
            ) == crate::helpers::response_content::ResponseContent::Labelled
        }) {
            out.extend(check_message(
                crate::lint::Party::Server,
                &resp.headers,
                tx.response_body.as_deref(),
                ctx,
            ));
        }
        out
    }
}

/// Every part of one message's `multipart/form-data` body that names no form
/// field, in the order the parts were written.
fn check_message(
    party: crate::lint::Party,
    headers: &hyper::HeaderMap,
    body: Option<&[u8]>,
    ctx: &crate::rules::RuleContext<'_>,
) -> Vec<Violation> {
    let Some(body) = body else {
        return Vec::new();
    };
    // The parts of a coded content are inside the coding, and a capture
    // removes chunked framing and nothing else.
    if crate::helpers::content_coding::captured_octets_coded(headers) {
        return Vec::new();
    }

    // The boundary of the first `Content-Type` line that declares the type.
    // Recipients differ over which of several lines they act on, and that
    // there is more than one is `content_type_valid`'s finding; a body has one
    // set of parts, and reading it under two boundaries would report one part
    // twice where both lines agree.
    let Some(boundary) = headers.get_all("content-type").iter().find_map(|hv| {
        let s = crate::helpers::headers::field_line_as_written(hv);
        let parsed = crate::helpers::media_type::parse_media_type(&s).ok()?;
        if !parsed.type_.eq_ignore_ascii_case("multipart")
            || !parsed.subtype.eq_ignore_ascii_case("form-data")
        {
            return None;
        }
        crate::helpers::media_type::extract_multipart_boundary(&s)
    }) else {
        return Vec::new();
    };
    let Some(boundary) = crate::helpers::headers::as_written_octets(&boundary) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (index, dispositions) in body_parts(body, &boundary).into_iter().enumerate() {
        let Some((def, why)) = part_defect(&dispositions) else {
            continue;
        };
        out.push(ctx.by(party).report_with(
            def,
            format!("multipart/form-data part {}: {}", index + 1, why),
        ));
    }
    out
}

/// Each part of a multipart body whose header section is complete, as the
/// `Content-Disposition` values that section carries (one `char` per octet).
///
/// A part is the octets between one delimiter line and the next. Its header
/// section is RFC 822's: field lines up to the first empty one, and a line
/// beginning with whitespace continues the line before it. A part whose
/// section never ended is left out, which is what makes a captured prefix
/// safe to read, unless a delimiter line follows it, which says the part's
/// octets are all here and every one of them is header.
///
// cite(RFC 2046 § 5.1.1): "each with a structure that is syntactically identical to an RFC 822 message, except that the header area is allowed to be completely empty"
// cite(RFC 2046 § 5.1.1): "It is then terminated by either another CRLF and the header fields for the next part, or by two CRLFs, in which case there are no header fields for the next part."
fn body_parts(body: &[u8], boundary: &[u8]) -> Vec<Vec<String>> {
    // cite(RFC 2046 § 5.1.1): "dash-boundary := "--" boundary"
    let dash_boundary = [b"--".as_slice(), boundary].concat();
    let mut parts = Vec::new();

    // The part being read: the dispositions found so far, the field line being
    // unfolded, and whether its header section has ended.
    struct Open {
        dispositions: Vec<String>,
        field: Option<String>,
        ended: bool,
    }
    let finish = |open: &mut Open| {
        if let Some(field) = open.field.take() {
            if let Some(value) = disposition_value(&field) {
                open.dispositions.push(value);
            }
        }
    };
    let mut open: Option<Open> = None;

    // Line starts are located on LF, so a body using bare LF still has its
    // parts read; the CR before an LF is not part of the line.
    // cite(RFC 2046 § 5.1.1): "Boundary string comparisons must compare the boundary value with the beginning of each candidate line."
    for line in body.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(&dash_boundary) {
            if let Some(mut part) = open.take() {
                finish(&mut part);
                parts.push(part.dispositions);
            }
            // The closing line ends the parts, and the epilogue after it is
            // ignored like the preamble before the first delimiter line.
            // cite(RFC 2046 § 5.1.1): "implementations must ignore anything that appears before the first boundary delimiter line or after the last one."
            if line[dash_boundary.len()..].starts_with(b"--") {
                return parts;
            }
            open = Some(Open {
                dispositions: Vec::new(),
                field: None,
                ended: false,
            });
            continue;
        }
        let Some(part) = open.as_mut() else {
            continue; // the preamble
        };
        if part.ended {
            continue; // the part's own content
        }
        if line.is_empty() {
            finish(part);
            part.ended = true;
        } else if matches!(line.first(), Some(b' ' | b'\t')) {
            if let Some(field) = part.field.as_mut() {
                field.extend(line.iter().copied().map(char::from));
            }
        } else {
            finish(part);
            part.field = Some(line.iter().copied().map(char::from).collect());
        }
    }
    // The octets ended inside a part: its header section is judged only if it
    // ended too, since the cut may have fallen in the middle of it.
    if let Some(mut part) = open.filter(|part| part.ended) {
        finish(&mut part);
        parts.push(part.dispositions);
    }
    parts
}

/// The value of a header field line if its name is `Content-Disposition`.
fn disposition_value(field: &str) -> Option<String> {
    let (name, value) = field.split_once(':')?;
    name.trim_end_matches([' ', '\t'])
        .eq_ignore_ascii_case("content-disposition")
        .then(|| value.to_string())
}

/// Why a part names no form field, if it names none: the entry, and the words
/// that say so, quoting the line.
///
/// § 4.2's two requirements in their order: a `Content-Disposition` whose type
/// is `form-data`, and then a `name` among that field's parameters. A part
/// carrying two `Content-Disposition` lines carries one too many for RFC 2183,
/// and a field named by either is not a field named by nobody, so the part is
/// reported only when no line names one.
fn part_defect(dispositions: &[String]) -> Option<(&'static ViolationDef, String)> {
    // cite(RFC 7578 § 4.2): "Each part MUST contain a Content-Disposition header field"
    // cite(RFC 7578 § 4.2): "where the disposition type is "form-data"."
    let form_data: Vec<&str> = dispositions
        .iter()
        .map(|value| trim_ows(value))
        .filter(|value| {
            let dispo = value.split(';').next().unwrap_or(value);
            trim_ows(dispo).eq_ignore_ascii_case("form-data")
        })
        .collect();
    if form_data.is_empty() {
        let why = match dispositions.first() {
            None => "it carries no Content-Disposition, so it names no form field".to_string(),
            Some(value) => format!(
                "its Content-Disposition '{}' is not of type form-data, so it names no form field",
                crate::helpers::shown::shown_in_finding(trim_ows(value))
            ),
        };
        return Some((&CONTENT_DISPOSITION_FORM_DATA_MISSING, why));
    }

    let mut defects = form_data.iter().map(|value| (value, name_defect(value)));
    let (value, (def, why)) = match defects.next()? {
        (value, Some(found)) => (value, found),
        (_, None) => return None,
    };
    if defects.any(|(_, found)| found.is_none()) {
        return None;
    }
    Some((
        def,
        format!(
            "its Content-Disposition '{}' names no form field: {}",
            crate::helpers::shown::shown_in_finding(value),
            why
        ),
    ))
}

/// What a `form-data` disposition says about the form field it names, if it
/// names none: the entry, and the words that say why.
fn name_defect(value: &str) -> Option<(&'static ViolationDef, &'static str)> {
    let params = value.split_once(';').map_or("", |(_, params)| params);

    // cite(RFC 7578 § 4.2): "The Content-Disposition header field MUST also contain an additional parameter of "name"; the value of the "name" parameter is the original field name from the form"
    //
    // Every `name` is read. One that names a field settles it, whatever the
    // others say, since a receiver taking either finds a field; the part names
    // nothing only when every `name` it wrote holds nothing.
    let mut named_nothing = false;
    for raw in crate::helpers::list::split_semicolons_respecting_quotes(params) {
        let Some((name, val)) = trim_ows(raw).split_once('=') else {
            continue;
        };
        if !trim_ows(name).eq_ignore_ascii_case("name") {
            continue;
        }
        let val = trim_ows(val);
        // Nothing after the `=`, or a pair of DQUOTEs around nothing: either
        // way the receiving application is handed a field name of nothing. A
        // quoted value that does not parse names *something*, and what is
        // wrong with it is the grammar's question, not this one.
        let nothing = val.is_empty()
            || (val.starts_with('"')
                && crate::helpers::quoted_string::quoted_string_inner_trimmed_is_empty(val)
                    == Ok(true));
        if !nothing {
            return None;
        }
        named_nothing = true;
    }
    if named_nothing {
        return Some((
            &CONTENT_DISPOSITION_NAME_EMPTY,
            "its 'name' parameter is empty",
        ));
    }

    // After a stray DQUOTE no separator past it is a separator, so
    // `p="x; name="a"` -- which plainly carries a name -- would be announced as
    // missing one. Whether that text is a parameter is exactly what the broken
    // quoting makes unknowable, and this is a claim about absence.
    crate::helpers::list::quoting_is_balanced(params).then_some((
        &CONTENT_DISPOSITION_NAME_MISSING,
        "it carries no 'name' parameter",
    ))
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &FormDataContentDispositionValid;

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use rstest::rstest;

    const FORM: &str = "multipart/form-data; boundary=B";

    fn part(disposition: &str) -> String {
        format!("--B\r\nContent-Disposition: {disposition}\r\n\r\n1\r\n")
    }

    fn request_with(content_type: &str, body: &[u8]) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = "POST".into();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", content_type)]);
        tx.request_body = Some(Bytes::copy_from_slice(body));
        tx
    }

    fn all(tx: &crate::http_transaction::HttpTransaction) -> Vec<Violation> {
        crate::test_helpers::run_rule_all(
            &FormDataContentDispositionValid,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "form_data_content_disposition_valid",
            ]),
        )
    }

    /// One part, and the entry its disposition draws, if any. The pairs
    /// either side of a line: `name=""` and `name=` both name a field of
    /// nothing, a `name` that does not parse names something, and quoting
    /// that never closes leaves the absence unknowable.
    #[rstest]
    #[case("form-data; name=\"user\"", None)]
    #[case("form-data; name=user; filename=photo.png", None)]
    #[case("Form-Data; NAME=User", None)]
    #[case(
        "form-data; filename=\"photo.png\"",
        Some("content_disposition_name_missing")
    )]
    #[case("form-data", Some("content_disposition_name_missing"))]
    #[case("form-data;", Some("content_disposition_name_missing"))]
    #[case("form-data; badparam", Some("content_disposition_name_missing"))]
    #[case("form-data; p=\"a;b\"", Some("content_disposition_name_missing"))]
    #[case("form-data; name=\"\"", Some("content_disposition_name_empty"))]
    #[case("form-data; name=\"   \"", Some("content_disposition_name_empty"))]
    #[case("form-data; name=", Some("content_disposition_name_empty"))]
    #[case("form-data; name=\"unterminated", None)]
    // Two `name`s, one of them naming a field: a receiver taking either finds
    // one. Two naming nothing name nothing.
    #[case("form-data; name=; name=\"a\"", None)]
    #[case("form-data; name=\"a\"; name=", None)]
    #[case("form-data; name=; name=\"\"", Some("content_disposition_name_empty"))]
    #[case("form-data; p=\"x; name=\"a\"", None)]
    #[case("form-data; p=a\"b; name=\"a\"", None)]
    // § 4.2's first requirement: the part's disposition is `form-data`.
    #[case(
        "attachment; filename=photo.png",
        Some("content_disposition_form_data_missing")
    )]
    #[case(
        "attachment; name=\"a\"",
        Some("content_disposition_form_data_missing")
    )]
    #[case("; name=\"a\"", Some("content_disposition_form_data_missing"))]
    fn one_part_draws_what_its_disposition_says(#[case] cd: &str, #[case] id: Option<&str>) {
        let body = format!("{}--B--\r\n", part(cd));
        let found = all(&request_with(FORM, body.as_bytes()));
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            id.into_iter().collect::<Vec<_>>(),
            "{cd}"
        );
    }

    /// Every part is read, and the finding says which one.
    #[test]
    fn each_part_that_names_no_field_is_its_own_finding() {
        let body = format!(
            "{}{}{}--B--\r\n",
            part("form-data; filename=\"a.txt\""),
            part("form-data; name=\"b\""),
            part("form-data; name=\"\""),
        );
        let found = all(&request_with(FORM, body.as_bytes()));
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].violation, "content_disposition_name_missing");
        assert!(found[0].message.contains("part 1"), "{}", found[0].message);
        assert!(
            found[0].message.contains("form-data; filename=\"a.txt\""),
            "{}",
            found[0].message
        );
        assert_eq!(found[1].violation, "content_disposition_name_empty");
        assert!(found[1].message.contains("part 3"), "{}", found[1].message);
    }

    /// What the message carries outside its parts is not a part: its own
    /// `Content-Disposition`, the preamble, the epilogue, and a body under any
    /// other media type.
    #[rstest]
    #[case::message_level(&[("content-disposition", "form-data; filename=\"a.txt\"")], b"" as &[u8])]
    #[case::preamble(&[("content-type", FORM)], b"Content-Disposition: form-data\r\n\r\n--B\r\nContent-Disposition: form-data; name=a\r\n\r\n1\r\n--B--\r\n")]
    #[case::epilogue(&[("content-type", FORM)], b"--B\r\nContent-Disposition: form-data; name=a\r\n\r\n1\r\n--B--\r\n--B\r\nContent-Disposition: form-data\r\n\r\n")]
    #[case::mixed(&[("content-type", "multipart/mixed; boundary=B")], b"--B\r\nContent-Disposition: form-data\r\n\r\n1\r\n--B--\r\n")]
    #[case::coded(&[("content-type", FORM), ("content-encoding", "gzip")], b"--B\r\nContent-Disposition: form-data\r\n\r\n1\r\n--B--\r\n")]
    fn only_a_part_is_read(#[case] headers: &[(&str, &str)], #[case] body: &[u8]) {
        let mut tx = request_with(FORM, body);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(headers);
        assert!(all(&tx).is_empty());
    }

    /// The header section is RFC 822's: a folded line is one field, a field
    /// name folds case, bare LF still ends a line, and a part with no header
    /// section at all carries no disposition, which is § 4.2's first finding.
    #[rstest]
    #[case::folded(b"--B\r\nContent-Disposition: form-data;\r\n name=\"a\"\r\n\r\n1\r\n--B--\r\n" as &[u8], 0)]
    #[case::folded_missing(
        b"--B\r\nContent-Disposition: form-data;\r\n\tfilename=\"a\"\r\n\r\n1\r\n--B--\r\n",
        1
    )]
    #[case::lowercase(b"--B\r\ncontent-disposition: form-data\r\n\r\n1\r\n--B--\r\n", 1)]
    #[case::bare_lf(b"--B\nContent-Disposition: form-data\n\n1\n--B--\n", 1)]
    #[case::bare_lf_named(b"--B\nContent-Disposition: form-data; name=a\n\n1\n--B--\n", 0)]
    #[case::no_headers(b"--B\r\n\r\n1\r\n--B--\r\n", 1)]
    #[case::no_disposition(b"--B\r\nContent-Type: text/plain\r\n\r\n1\r\n--B--\r\n", 1)]
    // A form-data line beside another type's: the field is the form-data one.
    #[case::beside_another(b"--B\r\nContent-Disposition: attachment\r\nContent-Disposition: form-data; name=a\r\n\r\n1\r\n--B--\r\n", 0)]
    // A disposition in the part's content is content.
    #[case::in_content(b"--B\r\nContent-Disposition: form-data; name=a\r\n\r\nContent-Disposition: form-data\r\n--B--\r\n", 0)]
    // Two lines, one naming the field: the field is named.
    #[case::two_lines(b"--B\r\nContent-Disposition: form-data\r\nContent-Disposition: form-data; name=a\r\n\r\n1\r\n--B--\r\n", 0)]
    // A part's octets all here, the delimiter after them, and no empty line:
    // every one of them is header.
    #[case::header_only(b"--B\r\nContent-Disposition: form-data\r\n--B--\r\n", 1)]
    fn the_header_section_is_read_as_mime_writes_it(#[case] body: &[u8], #[case] n: usize) {
        assert_eq!(all(&request_with(FORM, body)).len(), n);
    }

    /// A body cut short judges the parts it holds and never the one it cut:
    /// the last part's header section did not end, so whether a `name` line
    /// was about to follow is unknown.
    #[rstest]
    #[case::cut_in_header(b"--B\r\nContent-Disposition: form-data; name=a\r\n\r\n1\r\n--B\r\nContent-Disposition: form-data" as &[u8], 0)]
    #[case::cut_in_content(b"--B\r\nContent-Disposition: form-data\r\n\r\n1234", 1)]
    #[case::earlier_part(
        b"--B\r\nContent-Disposition: form-data\r\n\r\n1\r\n--B\r\nContent-Dis",
        1
    )]
    fn a_prefix_is_read_as_far_as_it_goes(#[case] body: &[u8], #[case] n: usize) {
        let mut tx = request_with(FORM, body);
        tx.request_body_over_limit = true;
        assert_eq!(all(&tx).len(), n);
    }

    /// § 4.2: "Some commonly deployed systems use multipart/form-data with
    /// file names directly encoded including octets outside the US-ASCII
    /// range." The octets are read as written, and the missing `name` beside
    /// them is still found.
    #[test]
    fn a_filename_outside_us_ascii_does_not_hide_a_missing_name() {
        let found = all(&request_with(
            FORM,
            "--B\r\nContent-Disposition: form-data; filename=\"café.txt\"\r\n\r\n1\r\n--B--\r\n"
                .as_bytes(),
        ));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].violation, "content_disposition_name_missing");
    }

    /// A response carrying form data is its server's, and a response that
    /// carries no content carries no parts.
    #[rstest]
    #[case("GET", 200, 1)]
    #[case("HEAD", 200, 0)]
    #[case("GET", 304, 0)]
    fn a_responses_parts_are_its_servers(
        #[case] method: &str,
        #[case] status: u16,
        #[case] n: usize,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            status,
            &[("content-type", FORM)],
        );
        tx.request.method = method.into();
        tx.response_body = Some(Bytes::from_static(
            b"--B\r\nContent-Disposition: form-data\r\n\r\n1\r\n--B--\r\n",
        ));
        let found = all(&tx);
        assert_eq!(found.len(), n);
        if let Some(v) = found.first() {
            assert_eq!(v.party, Some(crate::lint::Party::Server));
        }
    }

    /// Both bodies offend, and each is its sender's: the request's parts are
    /// the client's and the response's the server's. The fixture in
    /// `rules::tests` that asks this of the header-reading rules carries no
    /// bodies, so this rule is held here.
    #[test]
    fn a_body_in_each_message_is_reported_in_each() {
        let mut tx = request_with(
            FORM,
            b"--B\r\nContent-Disposition: form-data\r\n\r\n1\r\n--B--\r\n",
        );
        tx.response = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", FORM)],
        )
        .response;
        tx.response_body = Some(Bytes::from_static(
            b"--B\r\nContent-Disposition: form-data; name=\"\"\r\n\r\n1\r\n--B--\r\n",
        ));
        let found = all(&tx);
        assert_eq!(
            found
                .iter()
                .map(|v| (v.violation.as_str(), v.party))
                .collect::<Vec<_>>(),
            [
                (
                    "content_disposition_name_missing",
                    Some(crate::lint::Party::Client)
                ),
                (
                    "content_disposition_name_empty",
                    Some(crate::lint::Party::Server)
                ),
            ]
        );
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "form_data_content_disposition_valid");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
