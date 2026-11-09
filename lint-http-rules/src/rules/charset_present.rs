// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::content_type::{CONTENT_TYPE_CHARSET_MISSING, RFC_9110_8_3_2};
use crate::violations::ViolationDef;

/// One entry: a text media type that does not say which encoding it used.
static DECLARED: &[&ViolationDef] = &[
    &CONTENT_TYPE_CHARSET_MISSING,
    &crate::violations::content_type::CONTENT_TYPE_MARKDOWN_CHARSET_MISSING,
    &crate::violations::content_type::CONTENT_TYPE_CALENDAR_CHARSET_MISSING,
    &crate::violations::content_type::CONTENT_TYPE_SECURITY_TXT_CHARSET_MISSING,
];

pub struct CharsetPresent;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_8_3_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.3.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3.1",
    note: "`media-type` and the case-insensitivity of its type/subtype tokens, which decides what counts as `text/*` here",
};
const RFC_9239_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9239",
    section: Some("4"),
    url: "https://www.rfc-editor.org/rfc/rfc9239.html#section-4",
    note: "The JavaScript types' own registration: the `charset` parameter is optional on them despite BCP 13's recommendation for `text/*`, a module script is UTF-8 whatever it says, and UTF-8 is assumed without it — which is why those types are outside this rule",
};
const HTML_IANA_17_7: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "HTML IANA",
    section: Some("17.7"),
    url: "https://html.spec.whatwg.org/multipage/iana.html#text/event-stream",
    note: "HTML's definition of `text/event-stream`: the `charset` parameter's only value is `utf-8` and it \"serves no purpose\", since a stream is always decoded as UTF-8 — which is why that type is outside this rule",
};
const RFC_6350_3_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6350",
    section: Some("3.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6350.html#section-3.1",
    note: "vCard's charset is UTF-8 and there is no way to override it — which is why `text/vcard` is outside this rule",
};
const WEBVTT_6_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "WebVTT",
    section: Some("6.1"),
    url: "https://www.w3.org/TR/webvtt1/#file-parsing",
    note: "A WebVTT parser decodes its input as UTF-8, and the `text/vtt` registration lists no parameter — which is why that type is outside this rule",
};
const HTML_SEMANTICS_4_2_5_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "HTML Semantics",
    section: Some("4.2.5.4"),
    url: "https://html.spec.whatwg.org/multipage/semantics.html#charset",
    note: "Specifying the document's character encoding — the three places an HTML page may declare it, of which this field is the only one a header reader sees",
};
const MDN_CONTENT_TYPE: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "MDN Content-Type",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Type",
    note: "Content-Type",
};

impl RuleMeta for CharsetPresent {
    fn id(&self) -> &'static str {
        "charset_present"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "This rule checks if `Content-Type` headers for text-based resources (starting with `text/`) include a `charset` parameter. Responses only, and the type is matched case-insensitively, so `TEXT/HTML` is in scope.\n\nThe parameter tells a recipient which character encoding the text was written in. Without it the recipient looks to the content itself, and where the content declares nothing either, it decodes by a default or a guess of its own — and text decoded in an encoding it was not written in is garbled. For `text/html` the finding says where else the page may declare it: HTML requires a page with no byte order mark and no `charset` here to carry a `<meta charset>`, and a header reader cannot see which of those a page has.\n\nHTTP does not require the parameter — RFC 9110 defines what `charset` means and mandates nothing about sending it — and most `text/*` registrations leave it optional, so this rule is a deliberate policy rather than a conformance check, reported at one level for every type it asks except the two whose registrations do require it (below). Only the parameter's presence is checked; whether its value names a registered charset is a separate rule's concern.\n\n**The JavaScript types are outside the policy**, because their own registration declines it: RFC 9239 §4 makes the parameter optional on `text/javascript` and the other `text/*` names it registers \"despite the recommendation in BCP 13 [RFC6838] for text/* types\", a module script is decoded as UTF-8 whatever the parameter says, and UTF-8 is assumed without it. The names are the ones RFC 9239 registers — `text/javascript` with its alias names, and `text/ecmascript` with its — so `text/x-javascript`, which browsers run and nothing registers, is still asked.\n\n**So are the types whose registration fixes the encoding at UTF-8**, for the same reason in stronger terms. HTML's registration of `text/event-stream` (§17.7) admits the parameter only with the value `utf-8`, says it \"serves no purpose\" and is allowed \"for compatibility with legacy servers\", and HTML decodes every event stream as UTF-8 (§9.2.6). RFC 6350 §3.1 makes vCard's charset UTF-8 with \"no way to override this\". WebVTT registers `text/vtt` with no parameter at all, and its parser decodes every file as UTF-8 (§6.1). There is no recipient guessing the encoding for the finding to warn about. `text/markdown` and `text/calendar` go the other way: RFC 7763 §2 says \"charset is REQUIRED\" and RFC 5545 §3.1.4 that it \"MUST be used in MIME transports\", so each is reported under an entry of its own, at `error`. One file asks for it by where it is served: RFC 9116 §3 has a `security.txt` carry `text/plain` with `charset=utf-8`, so a 2xx `text/plain` answering `/.well-known/security.txt`, or the legacy `/security.txt`, with no charset is `content_type_security_txt_charset_missing`, at `error`.\n\n**A response with no content to render is skipped**: `1xx`, `204`, `205` and `304`. The hazard this rule names is a recipient guessing the encoding of text it is about to render, and none of those messages carries any — the field beside them describes something the recipient is not receiving. A `304` is the case where the advice was not merely idle but contradictory, since §15.4.5 tells the sender not to generate representation metadata on one at all and `status_304_representation_metadata` reports it. **A response to `HEAD` is deliberately not skipped**: §8.2 makes its representation header fields describe the data a `GET` would have enclosed, so a charset absent there is absent from the representation.

The parameter list is read quote-aware, so a `;` inside a quoted value does not start a new parameter and text that merely looks like `charset=` inside another value does not count. If the quoting never closes, the rule declines to judge rather than report a charset missing that the value plainly carries — an unreadable parameter list is `content_type_valid`'s finding, not an absent charset."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_8_3_1,
            RFC_9110_8_3_2,
            crate::violations::content_type::RFC_7763_2,
            crate::violations::content_type::RFC_5545_3_1_4,
            crate::violations::content_type::RFC_9116_3,
            RFC_9239_4,
            HTML_IANA_17_7,
            RFC_6350_3_1,
            WEBVTT_6_1,
            HTML_SEMANTICS_4_2_5_4,
            MDN_CONTENT_TYPE,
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
                label: Some("Response"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/html; charset=utf-8",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("Response"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/html\n# Missing charset parameter",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("JavaScript, whose registration makes the parameter optional"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/javascript",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("An event stream, which is always decoded as UTF-8"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/event-stream",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "(text/markdown's registration requires the parameter, with no default)",
                ),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/markdown",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(iCalendar has the parameter used in every MIME transport)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/calendar",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(RFC 9116 has a security.txt carry charset=utf-8)"),
                snippet: "GET /.well-known/security.txt HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: text/plain",
            },
        ]
    }
}

impl Rule for CharsetPresent {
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
            // Response-only, though Content-Type is equally a request field. The concern
            // driving this rule — a recipient guessing the encoding of text it renders —
            // is a response-side one, so a request that omits charset is left alone.
            // A scope choice, not something a sentence narrows.
            let Some(resp) = &tx.response else {
                return None;
            };

            // A message with no content has no text for a recipient to render, so
            // the hazard this rule names is not reachable from it and the advice
            // improves a field describing nothing. The sibling that reads the same
            // field for its *presence*, `content_type_present`, has asked this
            // since a 205 was reported for omitting a Content-Type it had nothing
            // to describe; this rule never asked it at all.
            // cite(RFC 9112 § 6.3): "Any response to a HEAD request and any response with a 1xx (Informational), 204 (No Content), or 304 (Not Modified) status code is always terminated by the first empty line after the header fields, regardless of the header fields present in the message, and thus cannot contain a message body or trailer section."
            // cite(RFC 9110 § 15.3.6): "Since the 205 status code implies that no additional content will be provided, a server MUST NOT generate content in a 205 response."
            //
            // **The 304 is the case that makes it a contradiction rather than
            // merely idle advice.** § 15.4.5 tells the sender not to generate
            // representation metadata on one at all, and
            // `status_304_representation_metadata` says so, so a report carrying
            // both told an operator to take the field off and to improve it.
            //
            // **A HEAD response is deliberately not in this set**, and the
            // difference is a sentence rather than a preference: § 8.2 makes the
            // representation header fields of a HEAD response describe the data a
            // GET would have enclosed, so a charset absent there is absent from
            // the representation itself and an operator can act on it. § 6.3
            // groups HEAD with these statuses for *framing*, which is a different
            // question from whether the field describes anything.
            // cite(RFC 9110 § 8.2): "In a response to a HEAD request, the representation header fields describe the representation data that would have been enclosed in the content if the same request had been a GET."
            let status = resp.status;
            if (100..200).contains(&status) || status == 204 || status == 205 || status == 304 {
                return None;
            }

            // As written: a parameter may carry `obs-text` in a quoted-string,
            // and a line `to_str` refused read as no Content-Type at all.
            if let Some(ct_str) =
                crate::helpers::headers::first_field_line_as_written(&resp.headers, "content-type")
            {
                // Parse content-type to inspect type and parameters reliably
                // The `media-type` grammar itself is owned by the helper; what matters
                // here is that the top-level type compares case-insensitively, so
                // `TEXT/HTML` is in scope exactly as `text/html` is.
                // cite(RFC 9110 § 8.3.1): "The type and subtype tokens are case-insensitive."
                if let Ok(parsed) = crate::helpers::media_type::parse_media_type(&ct_str) {
                    let essence = format!(
                        "{}/{}",
                        parsed.type_.to_ascii_lowercase(),
                        parsed.subtype.to_ascii_lowercase()
                    );
                    // **RFC 9239 declines this rule's policy for the
                    // JavaScript names**, and says why: the parameter is
                    // optional on those types to match what implementations
                    // do, a module script ignores it, and without it UTF-8 is
                    // assumed. Asking for it would ask for something the
                    // type's own document chose not to. Which names those are
                    // is the registrations', and the helper carries the list.
                    // cite(RFC 9239 § 4): "In order to ensure interoperability and align with widespread implementation practices, the charset parameter is optional rather than required, despite the recommendation in BCP 13 [RFC6838] for text/* types."
                    // cite(RFC 9239 § 4.1): "The charset parameter is only used when processing a Script goal source; Module goal sources MUST always be processed as UTF-8."
                    // cite(RFC 9239 § 4.2): "Else, the character encoding scheme is assumed to be UTF-8."
                    if parsed.type_.eq_ignore_ascii_case("text")
                        && !crate::helpers::media_type::is_javascript(&parsed)
                        && !UTF8_ONLY_TEXT_ESSENCES.contains(&essence.as_str())
                    {
                        // Parameter *names* are case-insensitive too, which is why the
                        // key comparison folds case. Only the name is compared — the
                        // charset value is never inspected here, so this rule takes no
                        // position on whether it is registered (that is the IANA-charset
                        // rule's job).
                        // cite(RFC 9110 § 8.3.2): "HTTP uses "charset" names to indicate or negotiate the character encoding scheme"
                        let params = parsed.params.unwrap_or("");

                        // An odd number of DQUOTEs means the quoting never closes,
                        // and then no parameter boundary after it can be trusted.
                        // Saying "missing charset" about such a value would be a
                        // false statement — `text/html; p="x; charset=utf-8` plainly
                        // carries one — so the rule declines to judge instead. The
                        // malformed value is `content_type_valid`'s
                        // finding; unreadable parameters are not an absent charset.
                        // The check lives beside the splitter it guards, so the two
                        // cannot drift apart over what counts as a quote.
                        if !crate::helpers::list::quoting_is_balanced(params) {
                            return None;
                        }

                        // Quote-aware: a `;` inside a quoted parameter value does not
                        // start a new parameter. A raw `split(';')` cut such a value
                        // apart and then read the pieces as parameters, so text that
                        // merely *looks* like `charset=` inside another value — say
                        // `boundary="x; charset=utf-8"` — satisfied this check and
                        // suppressed the finding for a response that has no charset.
                        let has_charset =
                            crate::helpers::list::split_semicolons_respecting_quotes(params)
                                .into_iter()
                                .any(|p| {
                                    let p = crate::helpers::headers::trim_ows(p);
                                    p.split_once('=').is_some_and(|(k, _)| {
                                        crate::helpers::headers::trim_ows(k)
                                            .eq_ignore_ascii_case("charset")
                                    })
                                });

                        // HTTP does not require `charset` on a `text/*` response, and nor do most
                        // registrations — searched for. RFC 9110 mentions the parameter twice and
                        // mandates nothing; MDN defines it and stops there. Requiring it is this
                        // linter's policy, and the cite is the definition it rests on, not a MUST
                        // it does not have. Two registrations do require it (`text/markdown`,
                        // `text/calendar`), and they are their own entries below.
                        // cite(MDN Content-Type): "Indicates the character encoding standard used. The value is case insensitive but lowercase is preferred."
                        // Two registrations require the parameter, and each is
                        // its own entry at its own keyword's level.
                        // cite(RFC 7763 § 2): "Per Section 4.2.1 of [RFC6838], charset is REQUIRED."
                        // cite(RFC 5545 § 3.1.4): "The "charset" Content-Type parameter MUST be used in MIME transports to specify the charset being used."
                        // One file asks for it by where it is served, not by its
                        // type: a security.txt, at the path RFC 9116 fixes or the
                        // legacy top-level one, a GET or HEAD answered with a 2xx
                        // (an OPTIONS 200 there describes the resource's methods,
                        // not the file).
                        // cite(RFC 9116 § 3): "It MUST have a Content-Type of "text/plain" with the default charset parameter set to "utf-8" (as per Section 4.1.3 of [RFC2046])."
                        let security_txt = essence == "text/plain"
                            && (200..300).contains(&resp.status)
                            && matches!(tx.request.method.as_str(), "GET" | "HEAD")
                            && crate::helpers::request_target::extract_path_from_request_target(
                                &tx.request.uri,
                            )
                            .is_some_and(|p| {
                                p == "/.well-known/security.txt" || p == "/security.txt"
                            });
                        if !has_charset {
                            let (def, why) = match essence.as_str() {
                                _ if security_txt => (
                                    &crate::violations::content_type::CONTENT_TYPE_SECURITY_TXT_CHARSET_MISSING,
                                    "; RFC 9116 \u{a7}3 has a security.txt carry text/plain with charset=utf-8",
                                ),
                                "text/markdown" => (
                                    &crate::violations::content_type::CONTENT_TYPE_MARKDOWN_CHARSET_MISSING,
                                    "; RFC 7763 \u{a7}2 makes the parameter REQUIRED for text/markdown, with no default",
                                ),
                                "text/calendar" => (
                                    &crate::violations::content_type::CONTENT_TYPE_CALENDAR_CHARSET_MISSING,
                                    "; RFC 5545 \u{a7}3.1.4 has the parameter used in every MIME transport",
                                ),
                                _ => (&CONTENT_TYPE_CHARSET_MISSING, ""),
                            };
                            return Some(ctx.report_with(
                                def,
                                format!("{}{why}", missing_sentence(&ct_str, &essence)),
                            ));
                        }
                    }
                }
            }
            None
        };
        Vec::from_iter(finding())
    }
}

/// The `text/*` types whose registration fixes the encoding at UTF-8,
/// lowercase. **Each declines this rule's policy in stronger terms than RFC
/// 9239 does**: the recipient the finding describes, falling back on the
/// content or on a default of its own, does not exist for them, because the
/// document that defines the type decodes it as UTF-8 whatever the field says.
///
/// - `text/event-stream`: HTML's definition admits the parameter only with
///   the value `utf-8` and says it "serves no purpose", and every stream is
///   decoded as UTF-8.
/// - `text/vcard`: RFC 6350 makes the charset UTF-8 with "no way to override
///   this".
/// - `text/vtt`: WebVTT's registration lists no parameter at all, and its
///   parser decodes every file as UTF-8.
///
/// A value other than UTF-8 on the first two is a different question, and
/// `media_type_charset_valid`'s. `text/markdown` and `text/calendar` are not here: their
/// registrations require the parameter.
// cite(HTML IANA § 17.7): "The charset parameter may be provided. The parameter's value must be "utf-8". This parameter serves no purpose; it is only allowed for compatibility with legacy servers."
// cite(HTML Server-Sent Events § 9.2.6): "Streams must be decoded using the UTF-8 decode algorithm."
// cite(RFC 6350 § 3.1): "The charset (see [RFC3536] for internationalization terminology) for vCard is UTF-8 as defined in [RFC3629]. There is no way to override this."
// cite(WebVTT § 6.1): "A WebVTT parser, given an input byte stream, a text track list of cues output, and a collection of CSS style sheets stylesheets, must decode the byte stream using the UTF-8 decode algorithm, and then must parse the resulting string according to the WebVTT parser algorithm below."
const UTF8_ONLY_TEXT_ESSENCES: &[&str] = &["text/event-stream", "text/vcard", "text/vtt"];

/// The finding, naming the value that drew it and what a recipient does
/// without the parameter.
///
/// **An HTML page has two other places to say it**, and HTML requires one of
/// the three: a page that starts with no byte order mark and gets no `charset`
/// here must carry a `<meta charset>`. A header reader sees only this one, so
/// the sentence names the other two rather than implying the page declares
/// nothing. **A stylesheet's fallback is the page that links it**: CSS Syntax
/// § 3.2 decodes one with no label here by its byte order mark, then an
/// opening `@charset`, then the environment encoding, which HTML makes the
/// linking document's, and only then UTF-8, so the sentence names that chain.
/// For every other `text/*` type the sentence claims no more than the message
/// shows: its fields do not say, and a recipient falls back on the content or
/// on a default of its own.
// cite(HTML Semantics § 4.2.5.4): "If an HTML document does not start with a BOM, and its encoding is not explicitly given by Content-Type metadata, and the document is not an iframe srcdoc document, then the encoding must be specified using a meta element with a charset attribute or a meta element with an http-equiv attribute in the Encoding declaration state."
// cite(CSS Syntax § 3.2): "Otherwise, if an environment encoding is provided by the referring document, return it."
// cite(HTML Links § 4.6.8.23): "Otherwise, return the document's character encoding."
fn missing_sentence(value: &str, essence: &str) -> String {
    if essence == "text/css" {
        return format!(
            "Content-Type '{value}' names no charset, so a browser decodes the stylesheet by its \
             byte order mark, else by an opening `@charset`, else by the encoding of the page \
             that links it, and only then as UTF-8: one with neither, linked from a page in \
             another encoding, has its non-ASCII text misread; naming it here, as in \
             `text/css; charset=utf-8` for a UTF-8 stylesheet, decides it whatever page links it"
        );
    }
    if essence == "text/html" {
        format!(
            "Content-Type '{value}' names no charset, so HTML requires the page itself to \
             declare its encoding, with a byte order mark or a `<meta charset>` element, which \
             a reader of the header fields cannot see; naming it here, as in \
             `text/html; charset=utf-8` for a UTF-8 page, declares it without relying on the \
             markup"
        )
    } else {
        format!(
            "Content-Type '{value}' names no charset, so nothing in the message says which \
             character encoding its text is in, and a recipient decodes it by what the \
             content declares, if anything, or by a default of its own"
        )
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CharsetPresent;

#[cfg(test)]
mod tests {
    use super::*;

    use rstest::rstest;

    /// A security.txt asks for the parameter by where it is served: the path
    /// RFC 9116 fixes or the legacy top-level one, a 2xx, `text/plain`.
    /// Anything else there is the general policy's, or nothing, an OPTIONS
    /// answered 200 included.
    #[rstest]
    #[case(
        "https://example.com/.well-known/security.txt",
        200,
        "text/plain",
        Some("content_type_security_txt_charset_missing")
    )]
    #[case(
        "/.well-known/security.txt",
        200,
        "TEXT/PLAIN",
        Some("content_type_security_txt_charset_missing")
    )]
    #[case(
        "/security.txt",
        200,
        "text/plain",
        Some("content_type_security_txt_charset_missing")
    )]
    #[case("/.well-known/security.txt", 200, "text/plain; charset=utf-8", None)]
    #[case(
        "/.well-known/security.txt",
        404,
        "text/plain",
        Some("content_type_charset_missing")
    )]
    #[case(
        "/.well-known/security.txt",
        200,
        "text/html",
        Some("content_type_charset_missing")
    )]
    #[case(
        "/docs/security.txt",
        200,
        "text/plain",
        Some("content_type_charset_missing")
    )]
    #[case(
        "OPTIONS /.well-known/security.txt",
        200,
        "text/plain",
        Some("content_type_charset_missing")
    )]
    fn a_security_txt_asks_for_the_charset_by_where_it_is_served(
        #[case] target: &str,
        #[case] status: u16,
        #[case] content_type: &str,
        #[case] expected: Option<&str>,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            status,
            &[("content-type", content_type)],
        );
        match target.split_once(' ') {
            Some((method, uri)) => {
                tx.request.method = method.to_string();
                tx.request.uri = uri.to_string();
            }
            None => tx.request.uri = target.to_string(),
        }
        let found = crate::test_helpers::run_rule(
            &CharsetPresent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["charset_present"]),
        );
        assert_eq!(
            found.as_ref().map(|v| v.violation.as_str()),
            expected,
            "{found:?}"
        );
        if let Some(v) = found.filter(|v| v.violation.starts_with("content_type_security")) {
            assert_eq!(v.severity, crate::lint::Severity::Error);
            assert!(
                v.message.ends_with(
                    "RFC 9116 \u{a7}3 has a security.txt carry text/plain with charset=utf-8"
                ),
                "{}",
                v.message
            );
        }
    }

    #[rstest]
    #[case("text/html; charset=utf-8", false, None)]
    #[case("text/html;charset=utf-8", false, None)]
    #[case("TEXT/HTML;CHARSET=UTF-8", false, None)]
    #[case(
        "text/html",
        true,
        Some("Content-Type 'text/html' names no charset, so HTML requires the page itself to declare its encoding, with a byte order mark or a `<meta charset>` element, which a reader of the header fields cannot see; naming it here, as in `text/html; charset=utf-8` for a UTF-8 page, declares it without relying on the markup")
    )]
    // A `;` inside a quoted parameter value is not a separator, so the text
    // `charset=` inside another value is not a charset parameter and must not
    // suppress the finding.
    #[case(
        "text/html; boundary=\"x; charset=utf-8\"",
        true,
        Some("Content-Type 'text/html; boundary=\"x; charset=utf-8\"' names no charset, so HTML requires the page itself to declare its encoding, with a byte order mark or a `<meta charset>` element, which a reader of the header fields cannot see; naming it here, as in `text/html; charset=utf-8` for a UTF-8 page, declares it without relying on the markup")
    )]
    // A real charset following a quoted value that carries a ";" is still found.
    #[case("text/html; boundary=\"a;b\"; charset=utf-8", false, None)]
    // Unbalanced quoting: no parameter boundary after the stray DQUOTE can be
    // trusted, and a charset is plainly present, so "missing charset" would be
    // a false statement. The malformed value is a sibling's finding.
    #[case("text/html; p=a\"b; charset=utf-8", false, None)]
    #[case("text/html; p=\"a\"\"; charset=utf-8", false, None)]
    #[case("text/html; p=\"x; charset=utf-8", false, None)]
    // A backslash outside a quoted-string escapes nothing, so this list is
    // readable and the charset is found.
    #[case(r"text/html; p=a\; charset=utf-8", false, None)]
    // Balanced quoting with no charset is still reported.
    #[case(
        "text/html; p=\"a;b\"",
        true,
        Some("Content-Type 'text/html; p=\"a;b\"' names no charset, so HTML requires the page itself to declare its encoding, with a byte order mark or a `<meta charset>` element, which a reader of the header fields cannot see; naming it here, as in `text/html; charset=utf-8` for a UTF-8 page, declares it without relying on the markup")
    )]
    // A stylesheet is told the chain CSS Syntax decodes it by, the linking
    // page's encoding among it. Every other text type is told only what the
    // message shows: its fields do not say, and the recipient falls back on the
    // content or a default. The HTML sentence is said of `text/html` in any
    // case and of nothing else.
    #[case(
        "text/css",
        true,
        Some("Content-Type 'text/css' names no charset, so a browser decodes the stylesheet by its byte order mark, else by an opening `@charset`, else by the encoding of the page that links it, and only then as UTF-8: one with neither, linked from a page in another encoding, has its non-ASCII text misread; naming it here, as in `text/css; charset=utf-8` for a UTF-8 stylesheet, decides it whatever page links it")
    )]
    #[case(
        "TEXT/HTML",
        true,
        Some("Content-Type 'TEXT/HTML' names no charset, so HTML requires the page itself to declare its encoding, with a byte order mark or a `<meta charset>` element, which a reader of the header fields cannot see; naming it here, as in `text/html; charset=utf-8` for a UTF-8 page, declares it without relying on the markup")
    )]
    // RFC 9239 § 4 makes the parameter optional on the JavaScript types, in
    // any case, and on the alias names their registrations list.
    #[case("text/javascript", false, None)]
    #[case("Text/JavaScript", false, None)]
    #[case("text/ecmascript", false, None)]
    #[case("text/javascript1.5", false, None)]
    #[case("text/x-ecmascript", false, None)]
    // A name browsers run as JavaScript and RFC 9239 does not register is not
    // one its sentence speaks for, so it is asked like any other text type.
    #[case(
        "text/x-javascript",
        true,
        Some("Content-Type 'text/x-javascript' names no charset, so nothing in the message says which character encoding its text is in, and a recipient decodes it by what the content declares, if anything, or by a default of its own")
    )]
    // HTML § 17.7: an event stream's parameter "serves no purpose", since
    // every stream is decoded as UTF-8; in any case, and beside another
    // parameter.
    #[case("text/event-stream", false, None)]
    #[case("Text/Event-Stream", false, None)]
    #[case("text/event-stream; charset=utf-8", false, None)]
    #[case("text/event-stream; x=1", false, None)]
    // RFC 6350 § 3.1 and WebVTT § 6.1 fix vCard and WebVTT at UTF-8 too.
    #[case("text/vcard", false, None)]
    #[case("text/vtt", false, None)]
    #[case("Text/VTT", false, None)]
    // Registrations that require the parameter are asked like the rest.
    #[case(
        "text/markdown",
        true,
        Some("Content-Type 'text/markdown' names no charset, so nothing in the message says which character encoding its text is in, and a recipient decodes it by what the content declares, if anything, or by a default of its own; RFC 7763 \u{a7}2 makes the parameter REQUIRED for text/markdown, with no default")
    )]
    #[case(
        "text/calendar",
        true,
        Some("Content-Type 'text/calendar' names no charset, so nothing in the message says which character encoding its text is in, and a recipient decodes it by what the content declares, if anything, or by a default of its own; RFC 5545 \u{a7}3.1.4 has the parameter used in every MIME transport")
    )]
    // A name that only begins like it is another type, and is asked.
    #[case(
        "text/event-streams",
        true,
        Some("Content-Type 'text/event-streams' names no charset, so nothing in the message says which character encoding its text is in, and a recipient decodes it by what the content declares, if anything, or by a default of its own")
    )]
    #[case("application/json", false, None)]
    #[case("", false, None)]
    fn check_response_cases(
        #[case] content_type: &str,
        #[case] expect_violation: bool,
        #[case] expected_message: Option<&str>,
    ) -> anyhow::Result<()> {
        let rule = CharsetPresent;

        let mut tx = crate::test_helpers::make_test_transaction();
        if !content_type.is_empty() {
            tx.response = Some(crate::http_transaction::ResponseInfo {
                status: 200,
                version: "HTTP/1.1".into(),
                headers: crate::test_helpers::make_headers_from_pairs(&[(
                    "content-type",
                    content_type,
                )]),

                body_length: None,
                body_interrupted: false,
                trailers: None,
            });
        }

        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );

        if expect_violation {
            // The absence one sentence asks about outranks the one no sentence
            // asks about, which is the whole of this subject's ranking.
            let found = violation.clone().expect("a finding");
            // Two registrations require the parameter, and each has its own
            // entry at its keyword's level; every other type is the policy's.
            let (id, level) = match found.message.as_str() {
                m if m.contains("'text/markdown'") => (
                    "content_type_markdown_charset_missing",
                    crate::lint::Severity::Error,
                ),
                m if m.contains("'text/calendar'") => (
                    "content_type_calendar_charset_missing",
                    crate::lint::Severity::Error,
                ),
                _ => ("content_type_charset_missing", crate::lint::Severity::Info),
            };
            assert_eq!(found.violation, id);
            assert_eq!(found.severity, level);
            assert_eq!(
                violation.map(|v| v.message),
                expected_message.map(|s| s.to_string())
            );
        } else {
            assert!(violation.is_none());
        }
        Ok(())
    }

    /// A message with no content has no text to render, so `text/html` without
    /// a charset beside it describes something the recipient is not receiving.
    ///
    /// **The `304` row is the one that was a contradiction and not merely idle
    /// advice**: § 15.4.5 tells the sender not to generate the field at all, and
    /// `status_304_representation_metadata` says so, so one report carried both
    /// "take it off" and "improve it".
    #[rstest]
    #[case(100)]
    #[case(204)]
    #[case(205)]
    #[case(304)]
    fn a_response_with_no_content_is_not_asked_for_a_charset(#[case] status: u16) {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            status,
            &[("content-type", "text/html")],
        );
        let found = crate::test_helpers::run_rule_all(
            &CharsetPresent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["charset_present"]),
        );
        assert!(found.is_empty(), "{status}: {found:?}");
    }

    /// A response to `HEAD` is not in that set, and the difference is § 8.2
    /// rather than a preference: its representation header fields describe the
    /// data a `GET` would have enclosed, so the charset is absent from the
    /// representation and an operator can act on it. § 6.3 groups `HEAD` with
    /// those statuses for *framing*, which is a different question.
    #[test]
    fn a_head_response_is_still_asked_for_a_charset() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "text/html")],
        );
        tx.request.method = "HEAD".into();
        let found = crate::test_helpers::run_rule_all(
            &CharsetPresent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["charset_present"]),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].violation, "content_type_charset_missing");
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
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response
            .as_mut()
            .unwrap()
            .headers
            .insert("content-type", value("text/html; x=\"caf", "\""));
        let history = crate::transaction_history::TransactionHistory::empty();
        let found = crate::test_helpers::run_rule_all(
            &CharsetPresent,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["charset_present"]),
        );
        assert!(
            found
                .iter()
                .any(|v| v.violation == "content_type_charset_missing"),
            "{found:?}"
        );
    }
}
