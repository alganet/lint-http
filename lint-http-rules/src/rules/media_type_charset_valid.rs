// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::media_type::{charset_names, is_javascript, parse_media_type};
use crate::lint::{Party, Violation};
use crate::rules::{Rule, RuleMeta};
use crate::violations::charset::{
    EVENT_STREAM_CHARSET_FORBIDDEN, HTML_CHARSET_FORBIDDEN, HTML_IANA_17_7, HTML_SEMANTICS_4_2_5_4,
    JAVASCRIPT_CHARSET_FORBIDDEN, RFC_6350_3_1, RFC_9239_4, VCARD_CHARSET_FORBIDDEN,
};
use crate::violations::ViolationDef;

pub struct MediaTypeCharsetValid;

/// One entry per document that says which charset its type may carry, each
/// cited to that document alone: RFC 9239 for the JavaScript types, HTML for a
/// page and for an event stream, RFC 6350 for a vCard.
static DECLARED: &[&ViolationDef] = &[
    &JAVASCRIPT_CHARSET_FORBIDDEN,
    &HTML_CHARSET_FORBIDDEN,
    &EVENT_STREAM_CHARSET_FORBIDDEN,
    &VCARD_CHARSET_FORBIDDEN,
];

const RFC_9110_8_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3",
    note: "Content-Type: the media type of the representation, in a request or a response, which is where the charset parameter this rule reads is written",
};
const ENCODING_4_2: crate::rules::SpecRef = crate::violations::charset::ENCODING_4_2;

/// Which document speaks for a type's charset, as far as this rule reads one.
#[derive(Clone, Copy)]
enum Fixed {
    /// RFC 9239: UTF-8 asked of the encoding a label names.
    JavaScript,
    /// HTML § 4.2.5.4: the label is `utf-8`.
    Html,
    /// HTML § 17.7: the label is `utf-8`.
    EventStream,
    /// RFC 6350 § 3.1: the label is `UTF-8`.
    Vcard,
}

impl Fixed {
    fn of(parsed: &crate::helpers::media_type::ParsedMediaType<'_>) -> Option<Self> {
        // cite(RFC 9110 § 8.3.1): "The type and subtype tokens are case-insensitive."
        let is = |t: &str, s: &str| {
            parsed.type_.eq_ignore_ascii_case(t) && parsed.subtype.eq_ignore_ascii_case(s)
        };
        if is_javascript(parsed) {
            Some(Self::JavaScript)
        } else if is("text", "html") {
            Some(Self::Html)
        } else if is("text", "event-stream") {
            Some(Self::EventStream)
        } else if is("text", "vcard") {
            Some(Self::Vcard)
        } else {
            None
        }
    }
}

impl RuleMeta for MediaTypeCharsetValid {
    fn id(&self) -> &'static str {
        "media_type_charset_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Checks a `Content-Type`'s `charset` against what the media type's own definition says it may be, for the four types whose definitions say: the JavaScript types (RFC 9239), `text/html` (HTML §4.2.5.4), `text/event-stream` (HTML §17.7) and `text/vcard` (RFC 6350 §3.1).\n\n**Three of them fix the label.** HTML has a page's encoding declaration name `utf-8` and the page be UTF-8; HTML's definition of the event stream admits the parameter with the value `utf-8` alone; RFC 6350 calls any value but `UTF-8` invalid. So on those types any other name is reported, compared without regard to case, and that includes `utf8`: a label the Encoding Standard reads as UTF-8, which the finding says, and not the one these documents name.\n\n**The JavaScript types ask about the encoding.** RFC 9239 §4 asks a classic script to be UTF-8 and discourages every other scheme, and a user agent decodes a classic script by its label unless it opens with a byte order mark. So a name the Encoding Standard or the IANA registry knows as an encoding other than UTF-8 is reported, at `warn` on the SHOULD; `utf8`, and a name nobody knows, are §4.1's registry question and `charset_registered`'s finding. A module script is decoded as UTF-8 whatever its label says, and a header does not say which of the two a script is, so the finding names both. The finding is about the label and not the octets, which a header reader cannot see.\n\n**What is not here.** Whether a `text/*` type carries the parameter at all is `charset_present`'s question, and whether a name is registered is `charset_registered`'s. A value that is no `media-type`, and a `charset` parameter that is no `parameter-value`, are `content_type_valid`'s. `text/vtt` lists no parameter in its registration, which is a question about the parameter rather than its value. Every `Content-Type` line in the header section of each message is read, in both directions, and the first offending name in a section is reported, attributed to whoever wrote it. Where a section carries several lines, which one a user agent decodes by is the recipient's (Fetch keeps the last media type and drops a charset an earlier line gave another), so the finding says what the label does to a user agent taking that line."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_8_3,
            RFC_9239_4,
            HTML_SEMANTICS_4_2_5_4,
            HTML_IANA_17_7,
            RFC_6350_3_1,
            ENCODING_4_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The peer that wrote the field section wrote the parameter, and a
    /// `Content-Type` describes a representation in either direction.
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
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/html; charset=UTF-8\nX-Content-Type-Options: nosniff\n\n<html>...</html>",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(no charset: a classic script with none is decoded as UTF-8)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/javascript\nX-Content-Type-Options: nosniff",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a script labelled with an encoding other than UTF-8)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/javascript; charset=ISO-8859-1\nX-Content-Type-Options: nosniff",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a page declaring any encoding but utf-8)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/html; charset=iso-8859-1\nX-Content-Type-Options: nosniff\n\n<html>...</html>",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(an event stream, whose definition in HTML fixes the value)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/event-stream; charset=iso-8859-1",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a vCard, whose charset cannot be overridden)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/vcard; charset=iso-8859-1",
            },
        ]
    }
}

impl Rule for MediaTypeCharsetValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let mut out = Vec::new();
        out.extend(section(ctx, &tx.request.headers, Party::Client));
        if let Some(resp) = &tx.response {
            out.extend(section(ctx, &resp.headers, Party::Server));
        }
        out
    }
}

/// The first offending name in one field section, which is one peer's.
///
/// Every `Content-Type` line is read and not just the first: § 8.3 says
/// recipients differ over which of several they act on, so none can be
/// dismissed as the one nobody reads. That there are several is
/// `content_type_valid`'s finding.
fn section(
    ctx: &crate::rules::RuleContext<'_>,
    headers: &hyper::HeaderMap,
    party: Party,
) -> Option<Violation> {
    let lines = crate::helpers::headers::field_lines_as_written(headers, "content-type");
    // Of several lines a user agent acts on one, and which is the recipient's:
    // Fetch § 3.5 keeps the last essence and drops a charset an earlier line
    // gave another, so `text/html;charset=gbk` then `text/plain` then
    // `text/html` is decoded by no label. What a line's label does is then
    // what it does to a user agent taking that line.
    // cite(Fetch § 3.5): "If mimeType’s essence is not essence, then:"
    let taking = if lines.len() > 1 {
        " taking this line"
    } else {
        ""
    };
    lines.into_iter().find_map(|line| {
        // A value that is no `media-type` has no parameters to read, and
        // saying so is `content_type_valid`'s finding.
        let parsed = parse_media_type(&line).ok()?;
        let fixed = Fixed::of(&parsed)?;
        // An empty name is `charset_registered`'s: the parameter is there
        // and names nothing, which is no encoding and no label.
        charset_names(parsed.params?)
            .into_iter()
            .filter(|name| !name.is_empty())
            .find_map(|name| judged(fixed, &line, &name, taking))
            .map(|(def, message)| ctx.by(party).report_with(def, message))
    })
}

/// The finding a name draws on its type, if it draws one.
fn judged(
    fixed: Fixed,
    line: &str,
    name: &str,
    taking: &str,
) -> Option<(&'static ViolationDef, String)> {
    let value = crate::helpers::shown::shown_in_finding(crate::helpers::headers::trim_ows(line));
    // What a user agent decodes a label as, by the table every browser
    // implements.
    // cite(Encoding § 4.2): "If label is an ASCII case-insensitive match for any of the labels listed in the table below, then return the corresponding encoding; otherwise return failure."
    let encoding = crate::registries::encoding_for_label(name);
    match fixed {
        Fixed::JavaScript => {
            let other = names_another_encoding(name, encoding)?;
            // RFC 9239 § 4.2's order: a signature first, then the label, then
            // UTF-8; and a module script is UTF-8 whatever it is labelled.
            // cite(RFC 9239 § 4.2): "Else, if a charset parameter is specified and its value is valid and supported by the implementation, the value determines the character encoding scheme."
            // cite(RFC 9239 § 4.1): "The charset parameter is only used when processing a Script goal source; Module goal sources MUST always be processed as UTF-8."
            let decoded = match encoding {
                Some("replacement") => format!("a user agent{taking} running it as a classic script decodes none of it, since the Encoding Standard maps the label to its replacement encoding"),
                Some(encoding) => format!(
                    "a user agent{taking} running it as a classic script decodes it as {encoding} unless it opens with a byte order mark"
                ),
                None => format!("a user agent{taking} that supports that encoding decodes a classic script by it"),
            };
            Some((
                &JAVASCRIPT_CHARSET_FORBIDDEN,
                format!(
                    "Content-Type '{value}' labels the script '{name}', {other}: {decoded}, and one running it as a module decodes it as UTF-8 whatever the label says. RFC 9239 asks a script to be UTF-8 and discourages every other encoding scheme"
                ),
            ))
        }
        Fixed::Html | Fixed::EventStream | Fixed::Vcard => {
            // cite(RFC 9110 § 8.3.2): "In both cases, charset names are matched case-insensitively."
            if name.eq_ignore_ascii_case("utf-8") {
                return None;
            }
            let reads = match encoding {
                Some("UTF-8") => format!(
                    "; '{name}' is a label the Encoding Standard reads as UTF-8, so the content is decoded as intended and only the label is wrong"
                ),
                _ => String::new(),
            };
            Some(match fixed {
                Fixed::Html => {
                    let decoded = match encoding {
                        Some("UTF-8") | None => String::new(),
                        Some("replacement") => {
                            format!(", and a user agent{taking} decodes none of it by this label")
                        }
                        Some(encoding) => format!(
                            ", and a user agent{taking} decodes the page as {encoding} by this label, ahead of anything the markup declares, unless it opens with a byte order mark"
                        ),
                    };
                    (
                        &HTML_CHARSET_FORBIDDEN,
                        format!(
                            "Content-Type '{value}' declares the page's encoding as '{name}', where HTML has a declaration name utf-8 and the page be UTF-8{decoded}{reads}"
                        ),
                    )
                }
                Fixed::EventStream => (
                    &EVENT_STREAM_CHARSET_FORBIDDEN,
                    format!(
                        "Content-Type '{value}' labels the event stream '{name}', where HTML's definition of the type lets the parameter carry utf-8 alone; an EventSource decodes every stream as UTF-8 whatever the label says, so the label misdescribes the stream to every other reader{reads}"
                    ),
                ),
                Fixed::Vcard | Fixed::JavaScript => (
                    &VCARD_CHARSET_FORBIDDEN,
                    format!(
                        "Content-Type '{value}' labels the vCard '{name}', where a vCard is UTF-8 with no way to override it and any other value of the parameter is invalid{reads}"
                    ),
                ),
            })
        }
    }
}

/// `Some(clause)` naming the encoding when `name` names one other than
/// UTF-8, and `None` when it names UTF-8 or nothing anybody knows.
///
/// The Encoding Standard's table first, since it is what a user agent decodes
/// by; then the registry, which holds names no browser decodes and says of
/// each that it is a charset. The registry's own names for UTF-8 are the
/// preferred one and `csUTF8`, and a name it holds besides those is another
/// encoding's.
// cite(RFC 9110 § 8.3.2): "Charset names ought to be registered in the IANA "Character Sets" registry (<https://www.iana.org/assignments/character-sets>) according to the procedures defined in Section 2 of [RFC2978]."
fn names_another_encoding(name: &str, encoding: Option<&str>) -> Option<String> {
    match encoding {
        Some("UTF-8") => None,
        Some(encoding) => Some(format!("a label for {encoding}")),
        None if crate::registries::charset_registered(name)
            && !name.eq_ignore_ascii_case("csUTF8") =>
        {
            Some("a registered charset other than UTF-8".to_string())
        }
        None => None,
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &MediaTypeCharsetValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn found(request: bool, values: &[&str]) -> Vec<(String, Option<Party>, String)> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let pairs: Vec<(&str, &str)> = values.iter().map(|v| ("content-type", *v)).collect();
        let headers = crate::test_helpers::make_headers_from_pairs(&pairs);
        if request {
            tx.request.headers = headers;
        } else {
            tx.response.as_mut().unwrap().headers = headers;
        }
        crate::test_helpers::run_rule_all(
            &MediaTypeCharsetValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&MediaTypeCharsetValid),
        )
        .into_iter()
        .map(|v| (v.violation.to_string(), v.party, v.message))
        .collect()
    }

    /// Of several lines, which one a user agent decodes by is the recipient's
    /// (Fetch keeps the last essence and drops an earlier line's charset), so
    /// the consequence is said of a user agent taking the reported line; with
    /// one line it is said outright.
    #[rstest]
    #[case(&["text/html;charset=gbk", "text/plain", "text/html"], true)]
    #[case(&["text/javascript;charset=iso-8859-1", "text/javascript"], true)]
    #[case(&["text/html;charset=gbk"], false)]
    fn several_lines_say_whose_decoding(#[case] values: &[&str], #[case] several: bool) {
        let got = found(false, values);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(
            got[0].2.contains("a user agent taking this line"),
            several,
            "{}",
            got[0].2
        );
    }

    /// Each document's entry, on the value it refuses, in either direction,
    /// naming the value and the name.
    #[rstest]
    #[case(
        "text/javascript; charset=ISO-8859-1",
        "javascript_charset_forbidden",
        "decodes it as windows-1252"
    )]
    #[case(
        "Application/JavaScript; Charset=\"latin1\"",
        "javascript_charset_forbidden",
        "decodes it as windows-1252"
    )]
    #[case(
        "text/ecmascript; charset=Shift_JIS",
        "javascript_charset_forbidden",
        "decodes it as Shift_JIS"
    )]
    #[case(
        "text/javascript; charset=iso-2022-kr",
        "javascript_charset_forbidden",
        "decodes none of it"
    )]
    #[case(
        "text/javascript; charset=IBM037",
        "javascript_charset_forbidden",
        "a registered charset other than UTF-8"
    )]
    #[case(
        "text/html; charset=iso-8859-1",
        "html_charset_forbidden",
        "decodes the page as windows-1252"
    )]
    #[case(
        "TEXT/HTML; CHARSET=\"Windows-1252\"",
        "html_charset_forbidden",
        "decodes the page as windows-1252"
    )]
    #[case(
        "text/html; charset=utf8",
        "html_charset_forbidden",
        "only the label is wrong"
    )]
    #[case(
        "text/html; charset=no-such-charset",
        "html_charset_forbidden",
        "where HTML has a declaration name utf-8"
    )]
    #[case(
        "text/event-stream; charset=iso-8859-1",
        "event_stream_charset_forbidden",
        "carry utf-8 alone"
    )]
    #[case(
        "text/event-stream; charset=utf8",
        "event_stream_charset_forbidden",
        "only the label is wrong"
    )]
    #[case(
        "text/vcard; charset=iso-8859-1",
        "vcard_charset_forbidden",
        "no way to override it"
    )]
    fn a_charset_its_type_does_not_allow(#[case] ct: &str, #[case] id: &str, #[case] says: &str) {
        for (request, party) in [(false, Party::Server), (true, Party::Client)] {
            let found = found(request, &[ct]);
            assert_eq!(found.len(), 1, "{ct}: {found:?}");
            let (got, got_party, message) = &found[0];
            assert_eq!(got, id, "{ct}: {message}");
            assert_eq!(*got_party, Some(party));
            assert!(message.contains(ct), "the value is named: {message}");
            assert!(message.contains(says), "{message}");
        }
    }

    /// HTML writes `text/event-stream` as a registration template IANA has not
    /// entered, and `media_type_unregistered` says so beside this entry on the
    /// same response. The sentence named "its registration", so one report said
    /// the type was registered and was not.
    #[rstest]
    #[case("text/event-stream; charset=iso-8859-1")]
    #[case("text/event-stream; charset=utf8")]
    fn an_event_stream_finding_claims_no_registration(#[case] ct: &str) {
        let found = found(false, &[ct]);
        assert_eq!(found.len(), 1, "{ct}: {found:?}");
        let message = &found[0].2;
        assert!(message.contains("HTML's definition"), "{message}");
        assert!(!message.contains("registration"), "{message}");
    }

    /// The other direction: UTF-8 in any case and either form, a type no
    /// document here speaks for, no parameter, a name that is RFC 9239 § 4.1's
    /// question rather than § 4's, and a value that names no charset.
    #[rstest]
    #[case("text/javascript; charset=UTF-8")]
    #[case("text/javascript; charset=\"utf-8\"")]
    #[case("text/javascript; charset=csUTF8")]
    #[case("text/javascript; charset=utf8")]
    #[case("text/javascript; charset=no-such-charset")]
    #[case("text/javascript")]
    #[case("text/html; charset=UTF-8")]
    #[case("text/html")]
    #[case("text/event-stream; charset=utf-8")]
    #[case("text/vcard; charset=UTF-8")]
    #[case("text/plain; charset=iso-8859-1")]
    #[case("text/x-javascript; charset=iso-8859-1")]
    #[case("text/vtt; charset=iso-8859-1")]
    #[case("text/html; charset=\"\"")]
    #[case("text/html; charset=")]
    #[case("text/html; charset=\"iso-8859-1")]
    #[case("text/html; boundary=\"x; charset=iso-8859-1\"")]
    #[case("html")]
    fn a_charset_its_type_allows_or_no_charset_at_all(#[case] ct: &str) {
        assert!(
            found(false, &[ct]).is_empty(),
            "{ct}: {:?}",
            found(false, &[ct])
        );
        assert!(found(true, &[ct]).is_empty(), "{ct}");
    }

    /// Every line is read, since recipients differ over which they act on, and
    /// one section yields one finding.
    #[test]
    fn every_line_is_read_and_a_section_answers_once() {
        let found_ = found(
            false,
            &["text/html; charset=utf-8", "text/html; charset=iso-8859-1"],
        );
        assert_eq!(found_.len(), 1, "{found_:?}");
        assert!(found_[0].2.contains("iso-8859-1"));
        assert_eq!(
            found(
                false,
                &[
                    "text/html; charset=iso-8859-1",
                    "text/html; charset=windows-1252"
                ]
            )
            .len(),
            1
        );
    }
}
