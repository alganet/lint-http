// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::content_location::{
    CONTENT_LOCATION_AMBIGUOUS, CONTENT_LOCATION_EMPTY, CONTENT_LOCATION_FRAGMENT_FORBIDDEN,
    RFC_9110_4_1, RFC_9110_8_7,
};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::uri::{
    reference_authority as host_and_port_defect, scheme_name, PERCENT_ENCODING_DIGITS_MISSING,
    PERCENT_ENCODING_MALFORMED, RFC_3986_2, RFC_3986_2_1, RFC_3986_3_1, RFC_3986_3_2_1,
    RFC_3986_3_2_2, RFC_3986_3_2_3, RFC_9110_4_2_1, RFC_9110_4_2_2, RFC_9110_4_2_4,
    URI_BRACKET_FORBIDDEN, URI_CHARACTER_FORBIDDEN, URI_HOST_BRACKET_FORBIDDEN,
    URI_HOST_CHARACTER_FORBIDDEN, URI_HOST_CLOSING_BRACKET_MISSING, URI_HOST_EMPTY,
    URI_HOST_IP_LITERAL_DELIMITER_MISSING, URI_HOST_IP_LITERAL_MALFORMED,
    URI_HOST_TRAILING_CHARACTER_FORBIDDEN, URI_PORT_CHARACTER_FORBIDDEN,
    URI_SCHEME_CHARACTER_FORBIDDEN, URI_SCHEME_EMPTY, URI_SCHEME_LEADING_LETTER_MISSING,
    URI_USERINFO_CHARACTER_FORBIDDEN, URI_USERINFO_FORBIDDEN,
};
use crate::violations::ViolationDef;

pub struct ContentLocationAndUriConsistent;

/// The triplet's two defects, borrowed like every other reader of a URI
/// reference.
///
/// What this rule is named for — whether the value the response gave equals the
/// target URI — is a comparison and not a grammar, and the rest of its reading
/// is `Content-Location = absolute-URI / partial-URI` measured piece by piece.
/// Only the percent triplet has a subject so far; the scheme's three ids are
/// one wrapper away and the alphabet's is § 2's character set, which no subject
/// holds.
///
/// **The empty host is the one entry here whose sentences are RFC 9110's.** An
/// `http` or `https` reference identifies an origin server in its authority and
/// may not leave that identifier empty, where the generic syntax generates one
/// happily — so a `Content-Location` naming no host names no representation, and
/// the id is the same one a `Location`, a `Referer` and an absolute-form request
/// target answer with.
///
/// **The last of the host ids are the mapper's closure, not this rule's reach.**
/// `violations::uri::uri_host` can answer with any of them, and `severity_for`
/// resolves a def by identity against this list — an id missing from it keeps
/// the finding and silently drops the operator's `[violations.<id>]`, so the
/// closure is what is declared. `uri_host_character_forbidden` is the one no
/// input here can produce: every octet that would raise it is refused by the
/// value's own alphabet check first, or splits the authority instead (`:` a
/// port, `@` a userinfo, `/` `?` `#` the component's end, `[` and `]` the
/// bracket arm). It is declared anyway, and this is the note saying the list is
/// a claim about the mapper rather than about the values that reach it.
static DECLARED: &[&ViolationDef] = &[
    &CONTENT_LOCATION_FRAGMENT_FORBIDDEN,
    &CONTENT_LOCATION_EMPTY,
    &CONTENT_LOCATION_AMBIGUOUS,
    &FIELD_LINE_DUPLICATED,
    &URI_CHARACTER_FORBIDDEN,
    &PERCENT_ENCODING_DIGITS_MISSING,
    &PERCENT_ENCODING_MALFORMED,
    &URI_BRACKET_FORBIDDEN,
    &URI_SCHEME_EMPTY,
    &URI_SCHEME_LEADING_LETTER_MISSING,
    &URI_SCHEME_CHARACTER_FORBIDDEN,
    &URI_HOST_EMPTY,
    &crate::violations::uri::URI_AUTHORITY_MISSING,
    &URI_HOST_CLOSING_BRACKET_MISSING,
    &URI_HOST_TRAILING_CHARACTER_FORBIDDEN,
    &URI_HOST_IP_LITERAL_DELIMITER_MISSING,
    &URI_HOST_IP_LITERAL_MALFORMED,
    &URI_HOST_BRACKET_FORBIDDEN,
    &URI_HOST_CHARACTER_FORBIDDEN,
    &URI_PORT_CHARACTER_FORBIDDEN,
    &URI_USERINFO_CHARACTER_FORBIDDEN,
    &URI_USERINFO_FORBIDDEN,
];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_5_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("5.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-5.5",
    note: "Field Values: singleton fields, and the US-ASCII range field values are constrained to",
};
const RFC_9110_2_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-2.2",
    note: "The sender MUST NOT behind the fragment finding: unlike Referer's, this field's section names no component, so a fragment is a protocol element matching no ABNF rule and nothing more",
};
const RFC_3986_4_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 3986",
    section: Some("4.3"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-4.3",
    note: "Absolute URI: the form without a fragment identifier — the other half of the alternation, saying the same thing about its half",
};
const RFC_3986_5_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 3986",
    section: Some("5.2"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-5.2",
    note: "Relative Resolution: the transform, merge and remove_dot_segments routines used to convert a partial-URI to absolute form before comparing it",
};
const RFC_3986_6_2_2_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 3986",
    section: Some("6.2.2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-6.2.2.1",
    note: "Case Normalization: scheme and host fold case, the remaining components do not, and the hexadecimal of a percent-triplet that stays encoded is folded to upper case",
};
const RFC_3986_6_2_2_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 3986",
    section: Some("6.2.2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-6.2.2.2",
    note: "Percent-Encoding Normalization: a triplet standing for an unreserved character is decoded on both sides before comparison, so `/a~b` and `/a%7Eb` are one path. Nothing else is decoded — a delimiter would move the component boundaries (§2.4)",
};
const RFC_3986_6_2_2_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 3986",
    section: Some("6.2.2.3"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-6.2.2.3",
    note: "Path Segment Normalization: dot-segments are removed from both sides before comparison, after the decoding above — §2.3 names the period among the octets a normalizer decodes, so `%2E%2E` is a dot segment",
};
const RFC_9110_4_2_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("4.2.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.3",
    note: "http(s) Normalization and Comparison: the authorities compare in the normal form this section gives them, so a default or empty port and a percent-encoded host letter spell the target's own authority. Where neither side states a scheme, a difference is reported only if both schemes leave it",
};

impl RuleMeta for ContentLocationAndUriConsistent {
    fn id(&self) -> &'static str {
        "content_location_and_uri_consistent"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Validate `Content-Location` header values. The value must derive from `Content-Location = absolute-URI / partial-URI`: written only with characters a URI is composed from (RFC 3986 §2, which excludes whitespace and the nine visible characters that are not URI characters either — less-than, greater-than, double quote, the two braces, pipe, backslash, caret and backtick — along with every octet at or above %x80), sound percent-encoding and a valid scheme where one is present, and — since neither alternative of the grammar is a comma-separated list — a message carries at most one `Content-Location` field line (RFC 9110 §5.3).\n\n**Both messages are read.** RFC 9110 §8.7 defines the field in a request as well, where a user agent states where it originally obtained the content it encloses, and the grammar is the same production in either direction; each finding names the peer that wrote the value. What an origin server does with a request's value is its own business and is not checked.\n\n**The value is not a `URI-reference`, and the fragment is the whole difference.** `URI` and `relative-ref` each end in an optional `[ \"#\" fragment ]` group; `absolute-URI` and `partial-URI` are those two rules with the group dropped, which RFC 9110 §4.1 states in as many words. So `Content-Location: /foo#frag` derives from no reading of the grammar and is reported. Unlike `Referer` — the other field carrying this production — no MUST NOT names the component here: the finding rests on the grammar and §2.2's sender requirement alone, and the message cites those. A percent-encoded `%23` is data, not a fragment.\n\n**An `http` or `https` reference may not carry a userinfo**, in either message. RFC 9110 §4.2.4 forbids a sender to generate the subcomponent and its `@` in an `http` or `https` reference sent as a field value, and tells a recipient to treat one as an error. A network-path reference (`//user@host/p`) takes the target URI's scheme and is read the same way; a reference under another scheme is outside the sentence. Each field line is read, and the finding withholds whatever follows the userinfo's first colon (RFC 3986 §3.2.1).\n\nFor 2xx responses the rule additionally compares the value against the request target, resolving a `partial-URI` against it first as RFC 9110 §8.7 requires (\"after conversion to absolute form\"), so a relative reference that names the target resource is not reported. Both sides are compared in the normal form RFC 9110 §4.2.3 and RFC 3986 §6.2.2 give them — the scheme and host without regard to case, a percent-encoded `unreserved` octet decoded, dot segments removed, and a port that is empty or the scheme's default omitted — because \"Two HTTP URIs that are equivalent after normalization (using any method) can be assumed to identify the same resource\": `https://example.com:443/foo` names the target `https://example.com/foo`. Where neither the target nor the value states a scheme (an origin-form target and a network-path reference), the difference is reported only if it holds under both `http` and `https`.\n\n**A difference is not a protocol error.** RFC 9110 §8.7 attaches no requirement to a differing `Content-Location`: it means \"the origin server claims that the URI is an identifier for a different resource\", which is exactly what a negotiated variant, a 201 pointing at the created resource, or a POST report is supposed to say. The rule reports the difference as an advisory — `config_example.toml` ships it at `info` — because the claim \"can only be trusted if both identifiers share the same resource owner, which cannot be programmatically determined via HTTP\", so it is worth a human glance and nothing stronger. Raise the severity only if your deployment intends `Content-Location` to always echo the target."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_8_7,
            RFC_9110_5_3,
            RFC_9110_5_5,
            RFC_9110_4_1,
            RFC_9110_2_2,
            RFC_3986_4_3,
            RFC_3986_5_2,
            RFC_3986_6_2_2_1,
            RFC_3986_6_2_2_2,
            RFC_3986_6_2_2_3,
            RFC_9110_4_2_3,
            RFC_3986_2,
            RFC_3986_2_1,
            RFC_3986_3_1,
            RFC_9110_4_2_1,
            RFC_9110_4_2_2,
            RFC_9110_4_2_4,
            RFC_3986_3_2_2,
            RFC_3986_3_2_1,
            RFC_3986_3_2_3,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "GET /foo HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Location: /foo\nContent-Type: text/plain\n\nHello",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(absolute)"),
                snippet: "GET /foo HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Location: http://example.com/foo\nContent-Type: text/plain\n\nHello",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(relative reference resolving to the target)"),
                snippet: "GET /dir/foo.html HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Location: foo.html\nContent-Type: text/html\n\n<p>Hello",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(invalid percent-encoding)"),
                snippet: "HTTP/1.1 200 OK\nContent-Location: /bad%2G",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(holds a character no URI is composed from)"),
                snippet: "HTTP/1.1 200 OK\nContent-Location: /bad path",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(in a request: the grammar does not change with the direction)"),
                snippet: "PUT /drafts/7 HTTP/1.1\nHost: example.com\nContent-Location: /docs/7#section-2\nContent-Type: text/plain\n\nHello",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(two field lines — Content-Location is a singleton)"),
                snippet: "HTTP/1.1 200 OK\nContent-Location: /foo\nContent-Location: /bar",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a fragment: neither alternative of the grammar generates one)"),
                snippet: "HTTP/1.1 200 OK\nContent-Location: /foo#frag",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(negotiated variant — reported as an advisory, not an error)"),
                snippet: "GET /foo HTTP/1.1\nHost: example.com\nAccept-Language: en\n\nHTTP/1.1 200 OK\nContent-Location: /foo.en.html\nContent-Type: text/html\n\n<p>Hello",
            },
        ]
    }
}

impl Rule for ContentLocationAndUriConsistent {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // §8.7 defines the field in both messages, and the grammar is one
        // production in both, so the value is read wherever it is sent and the
        // finding names the peer that wrote it. What a request's value means is
        // the origin server's to act on ("MUST treat the information as
        // transitory request context"), which no observer of the wire can
        // check; what it is written as is the sender's, and is checked here.
        // The comparison with the target URI is a 2xx response's alone.
        // cite(RFC 9110 § 8.7): "A user agent that sends Content-Location in a request message is stating that its value refers to where the user agent originally obtained the content of the enclosed representation (prior to any modifications made by that user agent)."
        let mut out = syntax_findings(*ctx, &tx.request.headers, crate::lint::Party::Client);
        out.extend(userinfo_findings(
            *ctx,
            &tx.request.headers,
            crate::lint::Party::Client,
        ));
        let Some(resp) = &tx.response else {
            return out;
        };
        // The comparison reads the value, so it waits on the value's own
        // findings and not on a repetition of it.
        let syntax = syntax_findings(*ctx, &resp.headers, crate::lint::Party::Server);
        let value_defective = syntax
            .iter()
            .any(|v| v.violation != FIELD_LINE_DUPLICATED.id);
        out.extend(syntax);
        if !value_defective {
            out.extend(comparison(*ctx, tx, resp));
        }
        out.extend(userinfo_findings(
            *ctx,
            &resp.headers,
            crate::lint::Party::Server,
        ));
        out
    }
}

/// One message's `Content-Location` lines that are an `http` or `https`
/// reference carrying a userinfo, each reported about `party`.
///
/// Beside [`syntax_findings`] rather than one more `return` in it: the
/// userinfo is no defect of the grammar, a malformed host or a stray octet
/// beside it would hide it, and the credential is out either way. Each line is
/// read on its own, since a second line is a reference the sender generated
/// too.
// cite(RFC 9110 § 4.2.4): "A sender MUST NOT generate the userinfo subcomponent (and its "@" delimiter) when an "http" or "https" URI reference is generated within a message as a target URI or field value."
fn userinfo_findings(
    ctx: crate::rules::RuleContext<'_>,
    headers: &hyper::HeaderMap,
    party: crate::lint::Party,
) -> Vec<Violation> {
    crate::helpers::headers::field_lines_as_written(headers, "content-location")
        .iter()
        .filter_map(|line| {
            crate::helpers::authority::http_reference_userinfo(crate::helpers::headers::trim_ows(
                line,
            ))
            .map(|userinfo| {
                ctx.by(party).report_with(
                    &URI_USERINFO_FORBIDDEN,
                    userinfo.message("Content-Location value"),
                )
            })
        })
        .collect()
}

/// What one message's `Content-Location` field lines are written as, judged
/// against `Content-Location = absolute-URI / partial-URI` and § 5.3's single
/// line, and reported about `party`, the peer that wrote the section.
///
/// A repetition is reported and the lines are still read: each is a value its
/// sender wrote, and the repetition is a second thing wrong with the section.
fn syntax_findings(
    ctx: crate::rules::RuleContext<'_>,
    headers: &hyper::HeaderMap,
    party: crate::lint::Party,
) -> Vec<Violation> {
    // The field this rule recognizes, and the reason a mismatch is worth
    // saying anything about at all: the value is a claim about *which*
    // resource the enclosed representation belongs to.
    // cite(RFC 9110 § 8.7): "The "Content-Location" header field references a URI that can be used as an identifier for a specific resource corresponding to the representation in this message's content."
    let vals: Vec<_> = headers.get_all("content-location").iter().collect();

    // Neither alternative of the grammar is a `#(...)` list, so the §5.3 exception
    // does not apply and a message carries at most one Content-Location field line.
    //
    // The preamble is `helpers::headers::singleton_field_preamble`'s, and the
    // sentence appended to it is the one `referer_uri_valid` appends,
    // word for word, because the two fields carry the same production and the
    // comma is the same character in it. That sentence used to live in this
    // comment while the four neighbours put theirs in the message, so the
    // damage the rule knew about was the one thing it did not tell an
    // operator — along with how many lines there were and what they join into.
    // cite(RFC 9110 § 8.7): "Content-Location = absolute-URI / partial-URI"
    // cite(RFC 3986 § 2.2): "sub-delims  = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "=""
    let mut out = Vec::new();
    if vals.len() > 1 {
        let joined =
            crate::helpers::headers::combined_field_value_as_written(headers, "content-location")
                .expect("the branch is reached only when the field has more than one line");
        out.push(ctx.by(party).report_with(&FIELD_LINE_DUPLICATED, format!(
                        "{}. The comma a recipient joins them with is a `sub-delims` character both alternatives admit inside a path or a query (RFC 3986 §2.2), so the joined value is a well-formed reference to a resource neither line named",
                        crate::helpers::headers::singleton_field_preamble(
                            "Content-Location",
                            vals.len(),
                            &crate::helpers::shown::shown_in_finding(&joined),
                            "`Content-Location = absolute-URI / partial-URI`, and neither alternative is a comma-separated list",
                        )
                    )));
    }

    let line_defect = || -> Option<Violation> {
        for hv in vals {
            // One `char` per octet, which is what the branch above already does
            // for the joined value. `to_str` stood here and refused every octet
            // at or above %x80 with the message *"is not valid UTF-8"* — a claim
            // about an encoding where the truth is about the URI alphabet, and
            // one that put the octet class most obviously outside that alphabet
            // beyond the reach of the check that names it. The finding for such
            // an octet is the alphabet's, below.
            // cite(RFC 9110 § 5.5): "Field values are usually constrained to the range of US-ASCII characters [USASCII]."
            // cite(RFC 9110 § 5.5): "A recipient SHOULD treat other allowed octets in field content (i.e., obs-text) as opaque data."
            let value = crate::helpers::headers::field_line_as_written(hv);
            // The whitespace around the line is no part of the value: ` /a ` is
            // the reference `/a`, and read as stored its SP was named as a
            // character no URI holds.
            // cite(RFC 9110 § 5.5): "A field value does not include leading or trailing whitespace.  When a specific version of HTTP allows such whitespace to appear in a message, a field parsing implementation MUST exclude such whitespace prior to evaluating the field value."
            let s = crate::helpers::headers::trim_ows(&value);

            // No honest quote for this one, and it is worth saying so. An empty
            // value is a *legal* `partial-URI` — `relative-part` admits
            // `path-empty` — and reference resolution gives it the target URI, so
            // the grammar has no complaint. The rule is deliberately stricter:
            // a sender that emits `Content-Location:` with nothing after it is
            // stating nothing, and means to state something.
            // Empty after `OWS`, not after `str::trim`: a value that is the octet
            // %xA0 or %x85 holds a character no URI is composed from, which the
            // alphabet check below names.
            if crate::helpers::headers::trim_ows(s).is_empty() {
                return Some(ctx.by(party).report_with(
                &CONTENT_LOCATION_EMPTY,
                // What is true of it, where "must not be empty" claimed a
                // requirement: an empty partial-URI derives, and resolves to
                // the target, which is the identifier the field exists to add to.
                "Content-Location is empty, which resolves to the target URI itself: the field states no identifier the recipient did not already have".into(),
            ));
            }

            // What follows validates the value as a URI reference, which is what
            // the field definition says it is. The alphabet comes first, before
            // any component question: the union of every component's character
            // set is a floor and not a ceiling, so a character passing here has
            // only been found somewhere in the generic syntax.
            //
            // **The sentence below was already here and the check under it was
            // one sixth of it.** `contains_whitespace` found SP, HTAB, CR, LF
            // and FF; `<`, `>`, `"`, `{`, `}`, `|`, `\`, `^`, `` ` `` and every
            // octet at or above %x80 are the rest of the characters no URI is
            // composed from, and each of them was clean in a field whose value
            // *is* a URI reference.
            //
            // cite(RFC 9110 § 8.7): "The field value is either an absolute-URI or a partial-URI."
            // cite(RFC 3986 § 2): "A URI is composed from a limited set of characters consisting of digits, letters, and a few graphic symbols."
            if let Some(c) = crate::helpers::uri::find_non_uri_char(s) {
                return Some(ctx.by(party).report_with(&URI_CHARACTER_FORBIDDEN, format!(
                            "Content-Location value '{}' holds {}, which no part of a URI is composed from: an octet outside that set is percent-encoded before the reference is formed, or the value is not a URI reference at all",
                            crate::helpers::shown::shown_in_finding(s),
                            crate::helpers::shown::describe_char(c)
                        )));
            }

            // The `pct-encoded` production and the `scheme` production are the
            // helpers' to state; both carry the grammar at their definitions.
            if let Some(defect) = crate::helpers::percent_encoding::percent_encoding_defect(s) {
                return Some(ctx.by(party).report_with(
                    crate::violations::uri::percent_encoding(defect),
                    defect.message(),
                ));
            }

            // The brackets passed the alphabet because a host is written with them,
            // and the host is the only place they are; past the authority they are
            // data the path and query do not list. Inside it they are the host
            // readers' below.
            // cite(RFC 3986 § 3.2.2): "This is the only place where square bracket characters are allowed in the URI syntax."
            if let Some(ch) = crate::helpers::uri::find_bracket_outside_authority(s) {
                return Some(ctx.by(party).report_with(&URI_BRACKET_FORBIDDEN, format!(
                "Content-Location value '{}' holds {} in its path, query or fragment, where a square bracket is data: the URI syntax allows one only around an IP-literal host, so anywhere else it is percent-encoded, as '%{:02X}'",
                crate::helpers::shown::shown_in_finding(s),
                crate::helpers::shown::describe_char(ch),
                ch as u32
            )));
            }

            // Only the `absolute-URI` alternative has a scheme; the helper is a
            // no-op on a `partial-URI`, which is why nothing here gates on form.
            if let Some(defect) = crate::helpers::scheme::scheme_if_present(s) {
                return Some(ctx.by(party).report_with(
                    scheme_name(defect),
                    format!(
                        "Content-Location value's scheme is not one: {}",
                        defect.message()
                    ),
                ));
            }

            // A scheme that *is* one, naming no host after it. Not a grammar
            // finding — `reg-name` is `*( ... )`, so the generic syntax
            // generates `https:///p` — but each of the two schemes HTTP mints
            // identifiers in says a sender may not, because the authority is
            // what identifies the origin server this field claims a
            // representation on. The reader carries the condition and the case
            // fold; the entry names both sentences, so the message names the
            // one that governs the value read.
            if let Some(empty) = crate::helpers::authority::http_reference_empty_host(s) {
                return Some(
                    ctx.by(party)
                        .report_with(&URI_HOST_EMPTY, empty.message("Content-Location value")),
                );
            }
            if let Some(missing) = crate::helpers::authority::http_reference_authority_missing(s) {
                return Some(ctx.by(party).report_with(
                    &crate::violations::uri::URI_AUTHORITY_MISSING,
                    missing.message("Content-Location value"),
                ));
            }

            // `uri-host [ ":" port ]` is one question with one answer, and
            // the shared reader is where it lives. Asked after the empty
            // host because that one is not a grammar finding and this one
            // is: § 8.7 borrows `absolute-URI / partial-URI` whole, and
            // § 2.2 forbids a sender to generate a protocol element that
            // does not match its ABNF — the same footing the fragment
            // finding below rests on, for the same reason. `Referer` and
            // `Location` reach the same reader from the same production.
            // The userinfo is stepped over here because it is § 4.2.4's
            // finding, which `userinfo_findings` makes beside this one.
            if let Some(defect) = crate::helpers::authority::reference_host_defect(s) {
                return Some(ctx.by(party).report_with(
                    host_and_port_defect(defect),
                    format!(
                        "Content-Location value '{}' does not carry a well-formed authority: {}",
                        crate::helpers::shown::shown_in_finding(
                            &crate::helpers::authority::reference_password_withheld(s)
                                .unwrap_or_else(|| s.to_owned())
                        ),
                        defect.message()
                    ),
                ));
            }

            // The value's production is not `URI-reference`, and the fragment
            // is the whole difference: `URI` and `relative-ref` each end in an
            // optional `[ "#" fragment ]` group, and § 8.7 hands this field the
            // two rules that are those two with the group dropped. A number
            // sign is the only character that opens the component and appears
            // in no other one — `query` is `*( pchar / "/" / "?" )` and `pchar`
            // has none — so finding one is finding a fragment, and a
            // percent-encoded `%23` is data and is not this.
            //
            // Unlike `Referer`, no MUST NOT names the component for this field:
            // the finding rests on the grammar and § 2.2's sender requirement
            // alone, and the message cites those rather than borrowing the
            // neighbour's stronger sentence. The same character reaching the
            // 2xx comparison below used to be silently carried into resolution,
            // which is a reading `partial-URI` does not have.
            //
            // cite(RFC 9110 § 8.7): "The field value is either an absolute-URI or a partial-URI."
            // cite(RFC 9110 § 4.1): "A "partial-URI" rule is defined for protocol elements that can contain a relative URI but not a fragment component."
            // cite(RFC 9110 § 4.1): "Each protocol element in HTTP that allows a URI reference will indicate in its ABNF production whether the element allows any form of reference (URI-reference), only a URI in absolute form (absolute-URI), only the path and optional query components (partial-URI), or some combination of the above."
            // cite(RFC 3986 § 4.3): "Some protocol elements allow only the absolute form of a URI without a fragment identifier."
            // cite(RFC 9110 § 2.2): "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules."
            if let Some(hash) = s.find('#') {
                return Some(ctx.by(party).report_with(&CONTENT_LOCATION_FRAGMENT_FORBIDDEN, format!(
                            "Content-Location value '{}' carries the fragment component '{}': neither alternative of `Content-Location = absolute-URI / partial-URI` generates one — each is a URI rule with the `[ \"#\" fragment ]` group dropped (RFC 9110 §4.1, RFC 3986 §4.3) — so the value derives from no reading of the grammar (RFC 9110 §2.2)",
                            crate::helpers::shown::shown_in_finding(s),
                            crate::helpers::shown::shown_in_finding(&s[hash..])
                        )));
            }
        }

        None
    };
    out.extend(line_defect());
    out
}

/// The one reading that is not a grammar: a 2xx response's value set against
/// the target URI. Reached only once [`syntax_findings`] found the response's
/// value sound, so it reads one reference: the first line, which a repetition
/// beside it does not change.
fn comparison(
    ctx: crate::rules::RuleContext<'_>,
    tx: &crate::http_transaction::HttpTransaction,
    resp: &crate::http_transaction::ResponseInfo,
) -> Option<Violation> {
    let value =
        crate::helpers::headers::field_line_as_written(resp.headers.get("content-location")?);
    let s = value.as_str();
    // Both halves of the gate come from one sentence: the comparison is
    // scoped to 2xx, and it is a comparison of the value *after
    // conversion to absolute form*, not of the two strings.
    // cite(RFC 9110 § 8.7): "If Content-Location is included in a 2xx (Successful) response message and its value refers (after conversion to absolute form) to a URI that is the same as the target URI, then the recipient MAY consider the content to be a current representation of that resource at the time indicated by the message origination date."
    if !(200..300).contains(&resp.status) {
        return None;
    }
    // Request path (if any) — preserve query when present and ignore fragment
    let req_path_opt =
        crate::helpers::request_target::extract_path_and_query_from_request_target(&tx.request.uri);

    // Two of the four request-target forms carry no path, so there is
    // no target URI to resolve against and nothing to compare. The
    // form grammar is the helper's to state; skipping is this rule's
    // choice, and no sentence demands it.
    let req_path = req_path_opt?;
    // Both sides get all of §6.2.2 before they meet — the helper
    // resolving the reference below applies the same three
    // normalizations to its result — so neither a dot segment nor a
    // needlessly percent-encoded `unreserved` character makes a
    // `Content-Location` naming this resource read as naming another
    // one. This branch reports a *difference*, so every equivalence
    // §6.2.2 states and this comparison misses is a finding about a
    // spelling.
    let req_path = crate::helpers::reference::normalize_path_and_query(&req_path);

    // "Conversion to absolute form", concretely: a `partial-URI`
    // means nothing on its own — it names a resource only once
    // resolved against the target URI.
    // cite(RFC 9110 § 8.7): "In the latter case (Section 4), the referenced URI is relative to the target URI ([URI], Section 5)."
    let cl_path_opt = crate::helpers::reference::resolve_reference_path_and_query(&req_path, s);

    // The scheme each side states, where it states one. An
    // origin-form target states none: RFC 9112 § 3.3 takes it
    // from the connection, which the message does not carry.
    let req_scheme = crate::helpers::scheme::scheme_prefix(&tx.request.uri);
    let cl_scheme = crate::helpers::scheme::scheme_prefix(s);

    // The target URI's authority is in the request-target only when
    // that is in absolute form; an origin-form target keeps it in
    // Host. Without this fallback the path decides alone, which is
    // wrong in both directions at once — a Content-Location naming a
    // different host but the same path passes silently, while a
    // network-path reference naming *this* host is reported. The
    // reconstruction and the sentences licensing it live in the
    // helper: `redirect_chain_valid` needed the same
    // three lines, and a second copy of them is a second place for
    // the answer to drift.
    let req_authority =
        crate::helpers::request_target::target_uri_authority(&tx.request.uri, &tx.request.headers);
    let cl_authority = crate::helpers::reference::reference_authority(s);

    let mut matches = false;
    if let Some(cl_path) = cl_path_opt.as_deref() {
        // Scheme and host fold case; the path and query do not, so
        // they compare byte for byte. Both halves are one sentence.
        // cite(RFC 3986 § 6.2.2.1): "the scheme and host are case-insensitive and therefore should be normalized to lowercase"
        // cite(RFC 3986 § 6.2.2.1): "The other generic syntax components are assumed to be case-sensitive unless specifically defined otherwise by the scheme (see Section 6.2.3)."
        let schemes_agree = match (req_scheme, cl_scheme) {
            (Some(req), Some(cl)) => req.eq_ignore_ascii_case(cl),
            // Only one side carries a scheme, and the target URI's
            // scheme is not on the wire for an origin-form request.
            // The authority check below still applies.
            _ => true,
        };
        // The authorities compare in the normal form § 4.2.3 gives
        // them, so the target's own authority with its default
        // port written out, left empty, or with a letter
        // percent-encoded is the target's authority. This branch
        // reports a *difference*, so a spelling left apart here is
        // a finding claiming another resource. The scheme that
        // decides the default port is whichever side states one:
        // where only the reference does, the comparison above has
        // already read the target as sharing it. Where neither
        // does -- an origin-form target and a network-path
        // reference -- the connection decided it, and the two are
        // one authority if either scheme it could have been makes
        // them one: a difference is reported only when it holds
        // however the request arrived.
        //
        // cite(RFC 9110 § 4.2.3): "Two HTTP URIs that are equivalent after normalization (using any method) can be assumed to identify the same resource, and any HTTP component MAY perform normalization."
        let schemes: &[Option<&str>] = match req_scheme.or(cl_scheme) {
            Some(_) => &[req_scheme.or(cl_scheme)],
            None => &[Some("http"), Some("https")],
        };
        let authorities_agree = match (req_authority.as_deref(), cl_authority.as_deref()) {
            (Some(req_auth), Some(cl_auth)) => schemes.iter().any(|&scheme| {
                crate::helpers::authority::normal_form(req_auth, scheme)
                    == crate::helpers::authority::normal_form(cl_auth, scheme)
            }),
            // The reference defines no authority of its own, so
            // it inherits the target's — or the target's is
            // unknown (no Host, no absolute-form target), and
            // nothing can be concluded from it.
            _ => true,
        };
        matches = schemes_agree && authorities_agree && req_path == cl_path;
    }

    // This is the one branch in the rule that reports something the
    // spec permits, which is why it ships as an advisory. §8.7 gives
    // the difference a meaning rather than forbidding it. What makes
    // it worth a human's glance is the sentence after: the claim is
    // unverifiable.
    // cite(RFC 9110 § 8.7): "If Content-Location is included in a 2xx (Successful) response message and its field value refers to a URI that differs from the target URI, then the origin server claims that the URI is an identifier for a different resource corresponding to the enclosed representation."
    // cite(RFC 9110 § 8.7): "Such a claim can only be trusted if both identifiers share the same resource owner, which cannot be programmatically determined via HTTP."
    if !matches {
        let method = tx.request.method.as_str();
        // **The meaning is the exchange's, and there is one per
        // shape.** §8.7 reads the same difference three ways by
        // what was asked and what answered, so a sentence listing
        // all three told an operator what the value might mean
        // rather than what this response says with it -- and an
        // `OPTIONS` answer carrying a negotiated page's name is
        // claiming the third reading, which is the one worth a look.
        // cite(RFC 9110 § 8.7): "For a response to a GET or HEAD request, this is an indication that the target URI refers to a resource that is subject to content negotiation and the Content-Location field value is a more specific identifier for the selected representation."
        // cite(RFC 9110 § 8.7): "For a 201 (Created) response to a state-changing method, a Content-Location field value that is identical to the Location field value indicates that this content is a current representation of the newly created resource."
        // cite(RFC 9110 § 8.7): "Otherwise, such a Content-Location indicates that this content is a representation reporting on the requested action's status and that the same report is available (for future access with GET) at the given URI."
        let location = resp
            .headers
            .get("location")
            .map(crate::helpers::headers::field_line_as_written);
        let names_the_location = location.as_deref().map(crate::helpers::headers::trim_ows)
            == Some(crate::helpers::headers::trim_ows(s));
        let reading = if method == "GET" || method == "HEAD" {
            format!(
                                "for a response to {method}, RFC 9110 §8.7 reads that as the target being subject to content negotiation and '{}' identifying the representation selected",
                                crate::helpers::shown::shown_in_finding(s)
                            )
        } else if resp.status == 201 && names_the_location {
            "for a 201 whose Location names the same URI, RFC 9110 §8.7 reads that as this content being the current representation of the resource just created".to_string()
        } else {
            format!(
                                "for a {} response to {method}, RFC 9110 §8.7 reads that as this content being a report on the action's status, and the same report being available to a later GET at '{}'",
                                resp.status,
                                crate::helpers::shown::shown_in_finding(s)
                            )
        };
        return Some(ctx.by(crate::lint::Party::Server).report_with(
                            &CONTENT_LOCATION_AMBIGUOUS,
                            format!(
                                "Content-Location '{}' names a different resource than the request target '{}': {reading}. The claim can only be trusted if both identifiers share a resource owner, which HTTP cannot establish, so confirm it is deliberate",
                                crate::helpers::shown::shown_in_finding(s),
                                crate::helpers::shown::shown_in_finding(&tx.request.uri)
                            ),
                        ));
    }
    None
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ContentLocationAndUriConsistent;

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;
    use rstest::rstest;

    fn make_tx_with_req_uri(
        req_uri: &str,
        status: u16,
        headers: &[(&str, &str)],
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.uri = req_uri.into();
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(headers),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        tx
    }

    /// **One reading per exchange shape, and the finding names the one its own
    /// exchange makes.** § 8.7 gives a differing value three meanings, chosen by
    /// the method and the status: a negotiated variant for GET and HEAD, the
    /// created resource for a 201 whose `Location` names the same URI, and a
    /// retrievable status report otherwise. The sentence used to list all three
    /// for every value, so an `OPTIONS` answer naming a page's variant read the
    /// same as the `GET` that negotiated it.
    #[rstest]
    #[case::get("GET", 200, None, "subject to content negotiation")]
    #[case::head("HEAD", 200, None, "subject to content negotiation")]
    #[case::created("POST", 201, Some("/items/7"), "the resource just created")]
    #[case::created_elsewhere("POST", 201, Some("/items/8"), "a report on the action's status")]
    #[case::options("OPTIONS", 200, None, "a report on the action's status")]
    fn the_reading_is_the_exchanges(
        #[case] method: &str,
        #[case] status: u16,
        #[case] location: Option<&str>,
        #[case] reading: &str,
    ) {
        let mut headers = vec![("content-location", "/items/7")];
        if let Some(location) = location {
            headers.push(("location", location));
        }
        let mut tx = make_tx_with_req_uri("http://example.com/items", status, &headers);
        tx.request.method = method.into();
        let v = crate::test_helpers::run_rule(
            &ContentLocationAndUriConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_location_and_uri_consistent",
            ]),
        )
        .expect("a differing Content-Location on a 2xx is reported");
        assert_eq!(v.violation, "content_location_ambiguous");
        assert!(v.message.contains(reading), "{}", v.message);
        assert!(
            v.message.contains("'/items/7'") && v.message.contains("'http://example.com/items'"),
            "the finding names the value and the target: {}",
            v.message
        );
    }

    /// The four findings that are the field's own, and three kinds between
    /// them: a production refuses the fragment, no document complains about the
    /// empty value, and the mismatch is a claim rather than a value. The
    /// repeated line is not the field's at all.
    #[rstest]
    #[case::fragment("/a/b#frag", "content_location_fragment_forbidden")]
    #[case::blank("", "content_location_empty")]
    #[case::mismatch("/somewhere/else", "content_location_ambiguous")]
    fn each_finding_of_the_field_names_its_entry(#[case] value: &str, #[case] id: &str) {
        let tx = make_tx_with_req_uri("/foo", 200, &[("content-location", value)]);
        let found = crate::test_helpers::run_rule(
            &ContentLocationAndUriConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_location_and_uri_consistent",
            ]),
        )
        .unwrap_or_else(|| panic!("a finding for {value:?}"));
        assert_eq!(found.violation, id, "{value:?}");
    }

    /// A second field line is § 5.3's rather than this field's, and twenty
    /// other fields report it under the same id.
    #[test]
    fn a_second_field_line_is_the_field_orders_defect() {
        let mut tx = make_tx_with_req_uri("/foo", 200, &[]);
        let headers = &mut tx.response.as_mut().expect("a response").headers;
        headers.append("content-location", HeaderValue::from_static("/a"));
        headers.append("content-location", HeaderValue::from_static("/b"));
        let found = crate::test_helpers::run_rule(
            &ContentLocationAndUriConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_location_and_uri_consistent",
            ]),
        )
        .expect("a finding");
        assert_eq!(found.violation, "field_line_duplicated");
    }

    /// The repetition does not withdraw the value's own reading: a
    /// Content-Location naming another resource than a 200's target is still
    /// compared, and a line with a fragment is still that line's defect.
    #[rstest]
    #[case::compared(&["/a", "/a"], &["field_line_duplicated", "content_location_ambiguous"])]
    #[case::line_defect(&["/a#x", "/a#x"], &["field_line_duplicated", "content_location_fragment_forbidden"])]
    #[case::the_target(&["/foo", "/foo"], &["field_line_duplicated"])]
    fn a_repeated_content_location_is_still_read(#[case] lines: &[&str], #[case] ids: &[&str]) {
        let mut tx = make_tx_with_req_uri("/foo", 200, &[]);
        let headers = &mut tx.response.as_mut().expect("a response").headers;
        for line in lines {
            headers.append(
                "content-location",
                HeaderValue::from_str(line).expect("a value"),
            );
        }
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &ContentLocationAndUriConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_location_and_uri_consistent",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, ids, "{lines:?}");
    }

    /// The field claims a representation at a URI, and a scheme with no host
    /// after it names no origin server to claim it at. Only the two schemes
    /// whose definitions say so are asked: `file:///x` is a URI in daily use.
    #[rstest]
    #[case("https:///page", true, "4.2.2")]
    #[case("http:///page", true, "4.2.1")]
    #[case("HTTP://?q=1", true, "4.2.1")]
    #[case("///page", true, "network-path reference")]
    #[case("file:///etc/hosts", false, "")]
    #[case("/page", false, "")]
    #[case("//example.com/page", false, "")]
    fn a_value_naming_no_host_is_reported_for_the_two_schemes_that_forbid_it(
        #[case] value: &str,
        #[case] reported: bool,
        #[case] section: &str,
    ) {
        let tx = make_tx_with_req_uri("/foo", 200, &[("content-location", value)]);
        let finding = crate::test_helpers::run_rule(
            &ContentLocationAndUriConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_location_and_uri_consistent",
            ]),
        );
        match reported {
            true => {
                let v = finding.unwrap_or_else(|| panic!("accepted {value}"));
                assert_eq!(v.violation, "uri_host_empty", "{value}");
                assert!(v.message.contains(section), "{}", v.message);
            }
            false => assert!(
                finding.is_none_or(|v| v.violation != "uri_host_empty"),
                "{value}"
            ),
        }
    }

    /// The same production, one field over: `uri-host [ ":" port ]` is read by
    /// the shared reader four fields call, and each defect it can answer with
    /// reaches its own id. The conforming half is not decoration — an IPv6
    /// literal beside a port is exactly what the reader takes apart, and a
    /// reference carrying no authority must come back with nothing rather than
    /// being skipped.
    #[rstest]
    #[case("http://[::1/p", Some("uri_host_closing_bracket_missing"))]
    #[case("http://[not:an:addr:!]/p", Some("uri_host_ip_literal_malformed"))]
    #[case("http://ex[ample.test/p", Some("uri_host_bracket_forbidden"))]
    #[case("http://example.test:80a/p", Some("uri_port_character_forbidden"))]
    #[case("https://[2001:db8::1]:8443/p", None)]
    #[case("https://example.test:8443/p", None)]
    #[case("/no-authority-at-all", None)]
    fn an_authority_that_derives_from_no_host_production_is_reported(
        #[case] value: &str,
        #[case] id: Option<&str>,
    ) {
        let tx = make_tx_with_req_uri(value, 200, &[("content-location", value)]);
        let finding = crate::test_helpers::run_rule(
            &ContentLocationAndUriConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_location_and_uri_consistent",
            ]),
        );
        match id {
            Some(id) => {
                let v = finding.unwrap_or_else(|| panic!("accepted {value}"));
                assert_eq!(v.violation, id, "{}", v.message);
                assert!(
                    v.message.contains("does not carry a well-formed authority"),
                    "{}",
                    v.message
                );
            }
            None => assert!(
                finding.is_none_or(|v| !v.message.contains("well-formed authority")),
                "{value}"
            ),
        }
    }

    #[rstest]
    #[case("/foo", 200, &[ ("content-location", "/foo") ], false)]
    #[case("/foo", 200, &[ ("content-location", "/bar") ], true)]
    #[case("/foo", 200, &[ ("content-location", "http://example.com/foo") ], false)]
    #[case("http://example.com/foo", 200, &[ ("content-location", "http://example.com/foo") ], false)]
    #[case("http://example.com/foo", 200, &[ ("content-location", "http://example.com/bar") ], true)]
    // Query-string preservation: mismatched queries should be considered inconsistent
    #[case("/foo?x=1", 200, &[ ("content-location", "/foo?x=1") ], false)]
    #[case("/foo?x=1", 200, &[ ("content-location", "/foo?x=2") ], true)]
    #[case("http://example.com/foo?x=1", 200, &[ ("content-location", "http://example.com/foo?x=2") ], true)]
    // Authority-form request-targets (e.g., CONNECT) carry no path — skip consistency check
    #[case("example.com:443", 200, &[ ("content-location", "/foo") ], false)]
    fn check_consistency_cases(
        #[case] req_uri: &str,
        #[case] status: u16,
        #[case] headers: &[(&str, &str)],
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = ContentLocationAndUriConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_location_and_uri_consistent",
        ]);
        let tx = make_tx_with_req_uri(req_uri, status, headers);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(v.is_some());
        } else {
            assert!(v.is_none());
        }
        Ok(())
    }

    #[test]
    fn bad_percent_encoding_reports_violation() {
        let rule = ContentLocationAndUriConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_location_and_uri_consistent",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-location", "/bad%2G")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("Invalid percent-encoding"));
    }

    /// The space is one of eleven, and the other ten were clean until the check
    /// stopped being `contains_whitespace`. Each is reported by the character it
    /// names, so a message asserting the finding cannot pass on the wrong one.
    #[rstest]
    #[case(b"/a b", "' '")]
    #[case(b"/a<b", "'<'")]
    #[case(b"/a>b", "'>'")]
    #[case(b"/a\"b", "'\"'")]
    #[case(b"/a{b", "'{'")]
    #[case(b"/a}b", "'}'")]
    #[case(b"/a|b", "'|'")]
    #[case(b"/a\\b", "'\\'")]
    #[case(b"/a^b", "'^'")]
    #[case(b"/a`b", "'`'")]
    // The octet, not its UTF-8 encoding: writing this case as the Rust string
    // "/a\u{e9}b" puts %xC3 %xA9 on the wire, and the finding named %xC3.
    #[case(b"/a\xe9b", "0xE9")]
    fn a_character_no_uri_is_composed_from_reports_violation(
        #[case] value: &[u8],
        #[case] shown: &str,
    ) {
        use hyper::header::{HeaderName, HeaderValue};
        let rule = ContentLocationAndUriConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_location_and_uri_consistent",
        ]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers.append(
            HeaderName::from_static("content-location"),
            HeaderValue::from_bytes(value).expect("a test Content-Location value"),
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let v = v.unwrap_or_else(|| panic!("expected a violation for {value:?}"));
        assert!(
            v.message
                .contains(&format!("holds {shown}, which no part of a URI")),
            "{}",
            v.message
        );
    }

    #[test]
    fn non_utf8_header_value_is_violation() {
        let rule = ContentLocationAndUriConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_location_and_uri_consistent",
        ]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = hyper::HeaderMap::new();
        hm.insert(
            "content-location",
            HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        tx.response.as_mut().unwrap().headers = hm;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
    }

    #[test]
    fn empty_value_reports_violation() {
        let rule = ContentLocationAndUriConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_location_and_uri_consistent",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-location", "")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
    }

    /// A value that is one `obs-text` octet is not empty, and the octet is a
    /// character no URI is composed from, whichever octet it is. Read as
    /// U+00A0 and U+0085, %xA0 and %x85 were taken by `str::trim`, and the
    /// value was called empty where %xA4 was named.
    #[rstest]
    #[case(b"\xa0")]
    #[case(b"\x85")]
    #[case(b"\xa4")]
    fn a_value_that_is_one_obs_text_octet_is_not_empty(#[case] value: &[u8]) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_octet_pairs(&[("content-location", value)]);
        let found = crate::test_helpers::run_rule_all(
            &ContentLocationAndUriConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_location_and_uri_consistent",
            ]),
        );
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, ["uri_character_forbidden"], "{value:?}");
    }

    /// This test used to assert the exact opposite — that `/foo#frag` was
    /// *ignored for matching* — which was the tolerance RULECITES P33 named:
    /// the fragment is the one component `URI-reference` has and this field's
    /// production does not, and the rule was carrying it into resolution.
    #[test]
    fn a_fragment_is_reported_against_both_halves_of_the_alternation() {
        let rule = ContentLocationAndUriConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_location_and_uri_consistent",
        ]);
        let tx = make_tx_with_req_uri("/foo", 200, &[("content-location", "/foo#frag")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            v.expect("a fragment is a finding").message,
            "Content-Location value '/foo#frag' carries the fragment component '#frag': neither \
             alternative of `Content-Location = absolute-URI / partial-URI` generates one — each \
             is a URI rule with the `[ \"#\" fragment ]` group dropped (RFC 9110 §4.1, RFC 3986 \
             §4.3) — so the value derives from no reading of the grammar (RFC 9110 §2.2)"
        );

        // The `absolute-URI` half, and an empty fragment: the group is absent
        // from that rule too, and `#` alone still opens the component.
        for value in ["http://example.com/foo#s", "/foo#"] {
            let tx = make_tx_with_req_uri("/foo", 200, &[("content-location", value)]);
            let v = crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            );
            assert!(
                v.is_some_and(|v| v.message.contains("carries the fragment component")),
                "{value}"
            );
        }

        // A percent-encoded `%23` is data, not a fragment — and it is not an
        // `unreserved` octet, so neither side decodes it and the two spellings
        // match byte for byte.
        let tx = make_tx_with_req_uri("/foo%23bar", 200, &[("content-location", "/foo%23bar")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    #[rstest]
    // A relative-path reference that resolves straight back to the target URI.
    #[case("/dir/foo.html", "foo.html", false)]
    #[case("/dir/foo.html", "./foo.html", false)]
    #[case("/dir/sub/foo", "../sub/foo", false)]
    // Dot-segments in an absolute-path reference normalize away.
    #[case("/foo", "/a/../foo", false)]
    // The query rides along through resolution.
    #[case("/dir/foo?x=1", "foo?x=1", false)]
    #[case("/dir/foo?x=1", "foo?x=2", true)]
    // §6.2.2.2: a triplet standing for an `unreserved` character identifies the
    // same resource as the character, so the two sides agree and this branch —
    // which reports a *difference* — has nothing to say. Either side may carry
    // it, and the query is normalized too.
    #[case("/dir/foo.html", "%66oo.html", false)]
    #[case("/dir/%66oo.html", "foo.html", false)]
    #[case("/dir/foo?x=~1", "foo?x=%7E1", false)]
    // …and §2.3 names the period among those octets, so this resolves.
    #[case("/dir/foo.html", "sub/%2E%2E/foo.html", false)]
    // `%2F` is not one of them: decoding it would move a segment boundary, so
    // `/dir/a%2Fb` is one segment and names something `/dir/a/b` does not.
    #[case("/dir/a/b", "a%2Fb", true)]
    // A relative reference that really does name something else still reports.
    #[case("/dir/foo.html", "bar.html", true)]
    #[case("/dir/sub/foo", "../bar", true)]
    // No comparable path: reported, since the rule cannot show they agree.
    #[case("/foo", "mailto:a@b", true)]
    fn relative_references_resolve_against_the_target(
        #[case] req_uri: &str,
        #[case] content_location: &str,
        #[case] expect_violation: bool,
    ) {
        let rule = ContentLocationAndUriConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_location_and_uri_consistent",
        ]);
        let tx = make_tx_with_req_uri(req_uri, 200, &[("content-location", content_location)]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            v.is_some(),
            expect_violation,
            "{req_uri} + Content-Location: {content_location} -> {v:?}"
        );
    }

    #[rstest]
    // Names a different host with the same path — reported, and only Host can
    // reveal it: the paths are identical.
    #[case("https://evil.example/foo", true)]
    #[case("http://example.com:8080/foo", true)]
    // Network-path reference naming this very host: resolves to the target.
    #[case("//example.com/foo", false)]
    #[case("//EXAMPLE.com/foo", false)]
    #[case("//evil.example/foo", true)]
    // Absolute form naming this host still matches.
    #[case("http://example.com/foo", false)]
    fn authority_is_taken_from_host_for_an_origin_form_target(
        #[case] content_location: &str,
        #[case] expect_violation: bool,
    ) {
        let rule = ContentLocationAndUriConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_location_and_uri_consistent",
        ]);
        let mut tx = make_tx_with_req_uri("/foo", 200, &[("content-location", content_location)]);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("host", "example.com")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            v.is_some(),
            expect_violation,
            "Content-Location: {content_location} -> {v:?}"
        );
    }

    /// The rule's own severity used to be the claim, read out of the shipped
    /// config; it is the catalogue's now. **`content_location_ambiguous` is the
    /// entry that carried it** — § 8.7 attaches no requirement to a differing
    /// `Content-Location`, and the claim it makes can only be trusted if both
    /// identifiers share a resource owner, which cannot be determined via HTTP.
    /// The grammar entries beside it are not advisory and never were.
    #[test]
    fn the_difference_is_advisory_and_the_grammar_is_not() {
        assert_eq!(
            CONTENT_LOCATION_AMBIGUOUS.default_severity,
            crate::lint::Severity::Info
        );
        assert_eq!(
            CONTENT_LOCATION_FRAGMENT_FORBIDDEN.default_severity,
            crate::lint::Severity::Error
        );
    }

    #[test]
    fn multiple_content_location_field_lines_report_violation() {
        let rule = ContentLocationAndUriConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_location_and_uri_consistent",
        ]);
        // Both lines are individually well-formed and the first even matches the
        // target, so nothing else in the rule can catch this.
        let tx = make_tx_with_req_uri(
            "/foo",
            200,
            &[("content-location", "/foo"), ("content-location", "/bar")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        // Pinned rather than `contains`-ed: the message is the shared preamble
        // plus this field's own second sentence, and a `contains` on the field
        // name would still pass if either half went missing. It has to name how
        // many lines there were and what a recipient joins them into, because
        // that joined value is the whole finding — `/foo,/bar` is a well-formed
        // reference to neither representation.
        assert_eq!(
            v.expect("two field lines for a singleton").message,
            "Content-Location is written on 2 header lines, which recombine into the one value \
             '/foo,/bar'; the field is a singleton — `Content-Location = absolute-URI / \
             partial-URI`, and neither alternative is a comma-separated list — so a sender must \
             not generate more than one field line for it (RFC 9110 §5.3). The comma a recipient \
             joins them with is a `sub-delims` character both alternatives admit inside a path or \
             a query (RFC 3986 §2.2), so the joined value is a well-formed reference to a resource \
             neither line named"
        );
    }

    #[test]
    fn colon_in_path_segment_is_not_read_as_a_scheme() {
        let rule = ContentLocationAndUriConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_location_and_uri_consistent",
        ]);
        // ':' is a legal `pchar`; these are absolute-path references, not
        // schemed URIs, and must not be reported as a malformed scheme.
        for target in ["/users/urn:uuid:1", "/v1/entities/x:batchGet", "/a?x=b:c"] {
            let tx = make_tx_with_req_uri(target, 200, &[("content-location", target)]);
            let v = crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            );
            assert!(v.is_none(), "unexpected violation for {target}: {v:?}");
        }
    }

    #[test]
    fn trailing_slash_mismatch_reports_violation() {
        let rule = ContentLocationAndUriConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_location_and_uri_consistent",
        ]);
        let tx = make_tx_with_req_uri("/foo", 200, &[("content-location", "/foo/")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
    }

    /// RFC 9110 § 4.2.3's equivalents of the target are the target: a default
    /// port written out or left empty, a host letter percent-encoded, and the
    /// same on the target's side. A port the scheme does not default to, and
    /// another scheme, stay another resource. Under an origin-form target a
    /// reference stating no scheme either is compared under both, and reported
    /// only for a difference neither removes.
    #[rstest]
    #[case::default_port("https://example.com/foo", "https://example.com:443/foo", false)]
    #[case::empty_port("https://example.com/foo", "https://example.com:/foo", false)]
    #[case::leading_zero_port("https://example.com/foo", "https://example.com:0443/foo", false)]
    #[case::percent_encoded_host("https://example.com/foo", "https://%65xample.com/foo", false)]
    #[case::network_path_port("https://example.com/foo", "//example.com:443/foo", false)]
    #[case::target_port("https://example.com:443/foo", "https://example.com/foo", false)]
    #[case::http_default_port("http://example.com/foo", "http://example.com:80/foo", false)]
    #[case::scheme_case("https://example.com/foo", "HTTPS://example.com/foo", false)]
    #[case::other_port("https://example.com/foo", "https://example.com:8443/foo", true)]
    #[case::other_default_port("https://example.com/foo", "https://example.com:80/foo", true)]
    #[case::other_scheme("https://example.com/foo", "http://example.com/foo", true)]
    #[case::origin_form_either_default("/foo", "//example.com:443/foo", false)]
    #[case::origin_form_neither_default("/foo", "//example.com:8443/foo", true)]
    #[case::origin_form_stated_scheme("/foo", "https://example.com:443/foo", false)]
    fn a_spelling_of_the_target_names_the_target(
        #[case] req_uri: &str,
        #[case] content_location: &str,
        #[case] expect_violation: bool,
    ) {
        let rule = ContentLocationAndUriConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_location_and_uri_consistent",
        ]);
        let mut tx = make_tx_with_req_uri(req_uri, 200, &[("content-location", content_location)]);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("host", "example.com")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            v.as_ref().map(|v| v.violation.as_str()),
            expect_violation.then_some("content_location_ambiguous"),
            "{req_uri} + Content-Location: {content_location} -> {v:?}"
        );
    }

    #[test]
    fn origin_case_insensitive_match() {
        let rule = ContentLocationAndUriConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_location_and_uri_consistent",
        ]);
        let tx = make_tx_with_req_uri(
            "http://EXAMPLE.com/foo",
            200,
            &[("content-location", "http://example.com/foo")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "content_location_and_uri_consistent");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// § 8.7 defines the field in a request too, and the grammar does not
    /// change with the direction: a request's value is read with no response in
    /// the exchange, the finding names the client, and a request naming another
    /// resource is no finding, because the comparison with the target is a 2xx
    /// response's.
    #[rstest]
    #[case::space(&["/a b"], Some("uri_character_forbidden"))]
    // The whitespace around a line is no part of the value (RFC 9110 § 5.5).
    #[case::padded(&[" https://elsewhere.example/a "], None)]
    #[case::tab_first(&["\thttps://elsewhere.example/a"], None)]
    #[case::fragment(&["/a#frag"], Some("content_location_fragment_forbidden"))]
    #[case::two_lines(&["/a", "/b"], Some("field_line_duplicated"))]
    #[case::elsewhere(&["https://elsewhere.example/a"], None)]
    #[case::userinfo(&["https://editor:pw@example.test/draft"], Some("uri_userinfo_forbidden"))]
    fn a_request_value_is_read_as_the_clients(#[case] lines: &[&str], #[case] id: Option<&str>) {
        let rule = ContentLocationAndUriConsistent;
        assert!(!rule.needs_response());
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = "PUT".into();
        let mut headers = hyper::HeaderMap::new();
        for line in lines {
            headers.append(
                "content-location",
                HeaderValue::from_str(line).expect("a field value"),
            );
        }
        tx.request.headers = headers;
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, Vec::from_iter(id), "{found:?}");
        assert!(
            found
                .iter()
                .all(|v| v.party == Some(crate::lint::Party::Client)),
            "{found:?}"
        );
    }

    /// § 4.2.4's userinfo, on the server's half: read beside the grammar and
    /// the comparison, so neither hides it, and outside the two schemes and
    /// the authority it is nothing.
    #[rstest]
    #[case::password("http://u:s3cret@example.com/foo", true)]
    #[case::network_path("//u@example.com/foo", true)]
    #[case::beside_a_host_defect("http://u@[::1/foo", true)]
    #[case::other_scheme("ftp://u@example.com/foo", false)]
    #[case::at_in_path("/foo/u@x", false)]
    fn a_userinfo_in_the_servers_value_is_reported(#[case] value: &str, #[case] reported: bool) {
        let tx = make_tx_with_req_uri(
            "http://example.com/foo",
            200,
            &[("content-location", value)],
        );
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &ContentLocationAndUriConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_location_and_uri_consistent",
            ]),
        )
        .into_iter()
        .filter(|v| v.violation == "uri_userinfo_forbidden")
        .collect();
        assert_eq!(found.len(), usize::from(reported), "{value}: {found:?}");
        if let Some(v) = found.first() {
            assert_eq!(v.party, Some(crate::lint::Party::Server));
            assert!(!v.message.contains("s3cret"), "{}", v.message);
        }
    }

    /// One reading per message: a client's defect does not stand in for the
    /// server's, and the server's value is still set against the target.
    #[test]
    fn each_message_answers_for_its_own_value() {
        let mut tx = make_tx_with_req_uri(
            "http://example.com/foo",
            200,
            &[("content-location", "/elsewhere")],
        );
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-location", "/a#frag")]);
        let found = crate::test_helpers::run_rule_all(
            &ContentLocationAndUriConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_location_and_uri_consistent",
            ]),
        );
        let got: Vec<_> = found
            .iter()
            .map(|v| (v.violation.as_str(), v.party))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "content_location_fragment_forbidden",
                    Some(crate::lint::Party::Client)
                ),
                (
                    "content_location_ambiguous",
                    Some(crate::lint::Party::Server)
                ),
            ],
            "{found:?}"
        );
    }
}
