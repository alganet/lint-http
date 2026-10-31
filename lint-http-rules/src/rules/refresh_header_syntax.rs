// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::refresh::{
    HTML_SEMANTICS_4_2_5_3, REFRESH_URL_EMPTY, REFRESH_URL_MALFORMED, REFRESH_VALUE_MALFORMED,
    URL_4_3,
};
use crate::violations::uri::{
    RFC_9110_4_2_1, RFC_9110_4_2_2, RFC_9110_4_2_4, URI_HOST_EMPTY, URI_USERINFO_FORBIDDEN,
};
use crate::violations::ViolationDef;

/// Three of the field's own, and one that is not: a second `Refresh` field line
/// is RFC 9110 § 5.3's defect about any field whose definition offers no list
/// alternative, and HTML's note that it specifies no handling for more than one
/// is the reason this field's definition offers none.
static DECLARED: &[&ViolationDef] = &[
    &FIELD_LINE_DUPLICATED,
    &REFRESH_VALUE_MALFORMED,
    &REFRESH_URL_EMPTY,
    &REFRESH_URL_MALFORMED,
    &URI_HOST_EMPTY,
    &crate::violations::uri::URI_AUTHORITY_MISSING,
    &URI_USERINFO_FORBIDDEN,
];

pub struct RefreshHeaderSyntax;

// This rule holds four of the tree's six WHATWG transcriptions -- the URL
// Standard's *URL code points* and *URL units* below, Infra's *ASCII
// whitespace*, and HTML's *valid non-negative integer* inside
// `refresh_value_error`, whose own two-form authoring requirement is the fifth.
// The sixth is `server_timing_header_syntax`'s *valid floating-point
// number*.
//
// **All six stay private, and the reason is written at `helpers/mod.rs`**: that
// module is shelved by question and never by document, so a `microsyntax.rs`
// collecting these would be filed by publisher. They are two character-class
// sets, a whitespace set, two number productions and a prose shape -- no two the
// same question, none a subroutine of another, one caller each. A second caller
// asking the *same* question is what moves one of them, and reading the same
// document is not that.

/// Whether `c` is one of the code points a URL may be written with.
///
/// Transcribed from the WHATWG URL Standard § 4.3, not from RFC 3986 — the two
/// alphabets differ in both directions, and this is the one HTML's "valid URL
/// string" is defined against. `helpers::uri::find_non_uri_char` is RFC 3986's
/// and would refuse every code point above U+007F, which this one admits.
///
/// The sentence excludes surrogates and noncharacters. Neither is reachable
/// here: the caller's input is isomorphic-decoded field octets, so every code
/// point is U+0000 to U+00FF.
fn is_url_code_point(c: char) -> bool {
    // cite(URL § 4.3): "The URL code points are ASCII alphanumeric, U+0021 (!), U+0024 ($), U+0026 (&), U+0027 ('), U+0028 LEFT PARENTHESIS, U+0029 RIGHT PARENTHESIS, U+002A (*), U+002B (+), U+002C (,), U+002D (-), U+002E (.), U+002F (/), U+003A (:), U+003B (;), U+003D (=), U+003F (?), U+0040 (@), U+005F (_), U+007E (~), and code points in the range U+00A0 to U+10FFFD, inclusive, excluding surrogates and noncharacters."
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '!' | '$'
                | '&'
                | '\''
                | '('
                | ')'
                | '*'
                | '+'
                | ','
                | '-'
                | '.'
                | '/'
                | ':'
                | ';'
                | '='
                | '?'
                | '@'
                | '_'
                | '~'
        )
        || ('\u{A0}'..='\u{10FFFD}').contains(&c)
}

/// The reason `s` cannot be a *valid URL string*, or `None`.
///
/// This answers the alphabet half of that question and nothing else: whether the
/// components are in a legal order, and whether a host parses, are the URL
/// parser's questions and are not decided here.
///
/// Three ASCII code points that are not URL code points are still admitted,
/// because the grammar spends them as delimiters rather than as data. The two
/// sentences that name them are cited at the exclusion below; no other code
/// point outside the set has one. The brackets are admitted only where that
/// sentence puts them, inside the host: `/a[b]` and `?x=[1]` are a path segment
/// and a query, which are URL units and nothing else.
fn find_invalid_url_unit(s: &str) -> Option<String> {
    let host = crate::helpers::uri::authority_span(s).unwrap_or(0..0);
    for (i, c) in s.char_indices() {
        if c == '%' {
            // cite(URL § 4.3): "URL units are URL code points and percent-encoded bytes."
            // A percent-encoded byte is `%` and exactly two hex digits, so a `%`
            // that does not open one is the code point itself, unescaped.
            let mut rest = s[i + 1..].chars();
            let two_hex = matches!((rest.next(), rest.next()),
                (Some(a), Some(b)) if a.is_ascii_hexdigit() && b.is_ascii_hexdigit());
            if !two_hex {
                return Some(
                    "has a '%' not followed by two hex digits, so it is not a percent-encoded byte"
                        .into(),
                );
            }
            continue;
        }
        // cite(URL § 4.3): "An absolute-URL-with-fragment string must be an absolute-URL string, optionally followed by U+0023 (#) and a URL-fragment string."
        // cite(URL § 3.4): "A valid host string must be a valid domain string, a valid IPv4-address string, or: U+005B ([), followed by a valid IPv6-address string, followed by U+005D (])."
        // `#`, `[` and `]` are named by the grammar as the delimiters they are,
        // and the brackets only around a host.
        // cite(URL § 4.3): "A URL-path-segment string must be one of the following: zero or more URL units excluding U+002F (/) and U+003F (?), that together are not a single-dot URL path segment or a double-dot URL path segment."
        // cite(URL § 4.3): "A URL-query string must be zero or more URL units."
        // cite(URL § 4.3): "A URL-fragment string must be zero or more URL units."
        if is_url_code_point(c) || c == '#' || (matches!(c, '[' | ']') && host.contains(&i)) {
            continue;
        }
        // cite(URL § 1.1): "A code point is found that is not a URL unit."
        return Some(format!(
            "contains {}, which is not a URL unit",
            crate::helpers::shown::describe_char(c)
        ));
    }
    None
}

/// Whether `c` is ASCII whitespace, as the WHATWG documents above use the term.
///
/// `char::is_ascii_whitespace` is the same five code points today, and
/// `std_agrees_on_ascii_whitespace` pins that. This exists anyway because the
/// sentence has to have somewhere to attach: a call to std carries no
/// transcription, so there would be nothing for the cite to sit on.
fn is_ascii_whitespace(c: char) -> bool {
    // cite(Infra § 4.6): "ASCII whitespace is U+0009 TAB, U+000A LF, U+000C FF, U+000D CR, or U+0020 SPACE."
    matches!(c, '\t' | '\n' | '\u{C}' | '\r' | ' ')
}

/// The reason `s` is not a conforming `Refresh` value, or `None`.
///
/// `s` is the whole field value, isomorphic-decoded and with HTTP's leading and
/// trailing whitespace already removed. The production is the authoring
/// conformance requirement for the `meta` pragma, which § 7.8 makes this field's
/// too — two forms, and everything else is a finding.
fn refresh_value_error(
    s: &str,
    subresource: Option<&str>,
) -> Option<(&'static ViolationDef, String)> {
    // cite(HTML Semantics § 4.2.5.3): "For meta elements with an http-equiv attribute in the Refresh state, the content attribute must have a value consisting either of:"
    // cite(HTML Semantics § 4.2.5.3): "just a valid non-negative integer, or"
    // cite(HTML Semantics § 4.2.5.3): "a valid non-negative integer, followed by a U+003B SEMICOLON character (;), followed by one or more ASCII whitespace, followed by a substring that is an ASCII case-insensitive match for the string "URL", followed by a U+003D EQUALS SIGN character (=), followed by a valid URL string"
    // The sentence runs on into the quote clause, which is cited at the check
    // that enforces it below: the trailing `(")` leaves this fragment's
    // quotation marks unpaired, and the cite grammar has no escape for that.
    //
    // The `;` is the only structural delimiter in either form, and the URL runs
    // from `URL=` to the end of the value. So this splits once, at the first
    // `;`, and never again — a `;` or a `,` further along is data inside the URL,
    // which the second form admits.
    let (time, after_semicolon) = match s.find(';') {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    };

    // cite(HTML Common Microsyntaxes § 2.3.4.2): "A string is a valid non-negative integer if it consists of one or more ASCII digits."
    // One or more ASCII digits and nothing else — no sign, no radix point. This
    // is why the check is not `parse::<u64>()`, which accepts a leading `+`.
    if time.is_empty() || !time.chars().all(|c| c.is_ascii_digit()) {
        // A delay that derived, followed by a `,` or whitespace where the `;`
        // belongs: the integer is not what is wrong, so the finding names the
        // separator rather than calling the whole value a bad number.
        let digits = time.len() - time.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        let rest = &time[digits..];
        if digits > 0 && rest.starts_with(|c: char| c == ',' || is_ascii_whitespace(c)) {
            return Some((
                &REFRESH_VALUE_MALFORMED,
                format!(
                    "the delay '{}' is followed by '{}', where the second form separates the \
                     URL with `;` and whitespace: `<seconds>; URL=<url>`",
                    &time[..digits],
                    crate::helpers::shown::shown_in_finding(rest)
                ),
            ));
        }
        // On the answer to a subresource request no browser runs the steps.
        let browser = match (subresource, refresh_delay(s)) {
            (Some(dest), _) => format!(
                "it answers a subresource request (Sec-Fetch-Dest: {dest}), which becomes no \
                 Document, so no browser reads the header here"
            ),
            (None, Some(delay)) => format!(
                "a browser's refresh steps read the leading digits and still refresh, after \
                 {delay} seconds"
            ),
            (None, None) => {
                "a browser's refresh steps stop at it, so the page never refreshes".to_string()
            }
        };
        return Some((
            &REFRESH_VALUE_MALFORMED,
            format!(
                "'{time}' is not a valid non-negative integer; the value is a delay in seconds, \
                 optionally followed by `; URL=<url>`, and {browser}"
            ),
        ));
    }

    // No `;`: the value is the first form, and the first form is complete.
    let after_semicolon = after_semicolon?;

    let after_ws = after_semicolon.trim_start_matches(is_ascii_whitespace);
    if after_ws.is_empty() {
        return Some((
            &REFRESH_VALUE_MALFORMED,
            "the ';' is followed by nothing; the second form is `<seconds>; URL=<url>`".into(),
        ));
    }
    if !after_semicolon.starts_with(is_ascii_whitespace) {
        return Some((
            &REFRESH_VALUE_MALFORMED,
            format!(
                "the ';' is not followed by whitespace; the second form is `<seconds>; URL=<url>`, \
                 not `;{after_ws}`"
            ),
        ));
    }

    let mut it = after_ws.chars();
    let keyword = (it.next(), it.next(), it.next(), it.next());
    let is_url_eq = matches!(keyword, (Some(u), Some(r), Some(l), Some('='))
        if u.eq_ignore_ascii_case(&'U') && r.eq_ignore_ascii_case(&'R') && l.eq_ignore_ascii_case(&'L'));
    if !is_url_eq {
        return Some((
            &REFRESH_VALUE_MALFORMED,
            format!(
                "'{after_ws}' is not a `URL=` parameter; `URL` is the only name the second form \
                 admits, and no whitespace is permitted around its '='"
            ),
        ));
    }

    let url: String = it.collect();
    if url.is_empty() {
        return Some((
            &REFRESH_URL_EMPTY,
            "`URL=` names the empty URL, which is valid and refreshes this document, as the \
             delay alone would; a target the sender meant to write is not in the value"
                .into(),
        ));
    }
    // cite(HTML Semantics § 4.2.5.3): "that does not start with a literal U+0027 APOSTROPHE (') or U+0022 QUOTATION MARK"
    // The rest of the second form's sentence, above. A quoted URL is not a
    // conforming value even though the processing model reads one, and the
    // reading is why: the closing quote and everything after it are discarded,
    // so a sender who quotes a URL loses whatever followed the second mark.
    // cite(HTML Semantics § 4.2.5.3): "If quote is not the empty string, and there is a code point in urlString equal to quote, then truncate urlString at that code point, so that it and all subsequent code points are removed."
    if url.starts_with('\'') || url.starts_with('"') {
        return Some((
            &REFRESH_URL_MALFORMED,
            format!("the URL {url:?} starts with a quote character, which the value may not do"),
        ));
    }
    // cite(URL § 4.3): "A valid URL string must be either a relative-URL-with-fragment string or an absolute-URL-with-fragment string."
    // Relative is a conforming form, which is why nothing here asks for a
    // scheme: `1http://example/` names none and is an ordinary relative path,
    // not a malformed absolute URL.
    find_invalid_url_unit(&url)
        .map(|why| (&REFRESH_URL_MALFORMED, format!("the URL {url:?} {why}")))
}

/// The delay a browser refreshes after, as the digits it collects, or `None`
/// where the shared declarative refresh steps return before refreshing.
///
/// The steps collect the leading digits and then ignore any digits and dots
/// after them, so `5.5` refreshes after 5 seconds and `.5` after 0; a value
/// opening with anything else, `-1`, or whose number runs on into a character
/// other than `;`, `,` or whitespace, `5x`, refreshes nothing.
// cite(HTML Semantics § 4.2.5.3): "If the code point in input pointed to by position is not U+002E (.), then return."
// cite(HTML Semantics § 4.2.5.3): "Collect a sequence of code points that are ASCII digits and U+002E FULL STOP characters (.) from input given position. Ignore any collected characters."
// cite(HTML Semantics § 4.2.5.3): "If the code point in input pointed to by position is not U+003B (;), U+002C (,), or ASCII whitespace, then return."
fn refresh_delay(input: &str) -> Option<&str> {
    let rest = input.trim_start_matches(is_ascii_whitespace);
    let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    let (time, rest) = rest.split_at(digits);
    if time.is_empty() && !rest.starts_with('.') {
        return None;
    }
    let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
    if !rest.is_empty() && !rest.starts_with([';', ',']) && !rest.starts_with(is_ascii_whitespace) {
        return None;
    }
    Some(if time.is_empty() { "0" } else { time })
}

/// The URL a recipient navigates to, or `None` when the value names none.
///
/// The processing model's reading and not the authoring production's, because
/// the userinfo's harm is where the user agent goes, and a value the authoring
/// walk refuses — `0;url=…`, `0 URL = …` — is still navigated. Each step below
/// is one of the shared declarative refresh steps, in their order.
// cite(HTML Semantics § 4.2.5.3): "If the code point in input pointed to by position is not U+003B (;), U+002C (,), or ASCII whitespace, then return."
// cite(HTML Semantics § 4.2.5.3): "If the code point in input pointed to by position is U+0055 (U) or U+0075 (u), then advance position to the next code point. Otherwise, jump to the step labeled skip quotes."
// cite(HTML Semantics § 4.2.5.3): "If the code point in input pointed to by position is U+003D (=), then advance position to the next code point. Otherwise, jump to the step labeled parse."
fn refresh_url(input: &str) -> Option<&str> {
    let rest = input.trim_start_matches(is_ascii_whitespace);
    if !rest.starts_with(|c: char| c.is_ascii_digit() || c == '.') {
        return None;
    }
    let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
    if !rest.is_empty() && !rest.starts_with([';', ',']) && !rest.starts_with(is_ascii_whitespace) {
        return None;
    }
    let rest = rest.trim_start_matches(is_ascii_whitespace);
    let rest = rest.strip_prefix([';', ',']).unwrap_or(rest);
    let url_string = rest.trim_start_matches(is_ascii_whitespace);
    if url_string.is_empty() {
        return None;
    }
    let Some(after_u) = url_string.strip_prefix(['U', 'u']) else {
        return Some(without_quotes(url_string));
    };
    let keyword = after_u
        .strip_prefix(['R', 'r'])
        .and_then(|r| r.strip_prefix(['L', 'l']))
        .map(|l| l.trim_start_matches(is_ascii_whitespace))
        .and_then(|l| l.strip_prefix('='));
    match keyword {
        Some(after_eq) => Some(without_quotes(
            after_eq.trim_start_matches(is_ascii_whitespace),
        )),
        // Jumped to "parse": the URL string set before the keyword was tried.
        None => Some(url_string),
    }
}

/// The "skip quotes" step: a URL opened by a quote ends at the matching one.
// cite(HTML Semantics § 4.2.5.3): "If quote is not the empty string, and there is a code point in urlString equal to quote, then truncate urlString at that code point, so that it and all subsequent code points are removed."
fn without_quotes(rest: &str) -> &str {
    match rest.chars().next() {
        Some(quote @ ('\'' | '"')) => {
            let inner = &rest[1..];
            &inner[..inner.find(quote).unwrap_or(inner.len())]
        }
        _ => rest,
    }
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const HTML_SPECULATIVE_LOADING_7_8: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "HTML Speculative Loading",
    section: Some("7.8"),
    url: "https://html.spec.whatwg.org/multipage/speculative-loading.html#the-refresh-header",
    note: "The `Refresh` header. Three sentences: it is the `meta` pragma's HTTP equivalent, it takes the same value, and its processing model is elsewhere. It states no requirement of its own",
};
const HTML_DOCUMENT_LIFECYCLE_7_5_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "HTML Document Lifecycle",
    section: Some("7.5.1"),
    url: "https://html.spec.whatwg.org/multipage/document-lifecycle.html#initialise-the-document-object",
    note: "Create and initialize a Document object: the field is isomorphic-decoded before parsing, and a note records that multiple field lines are unspecified",
};
const MDN_REFRESH: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "MDN Refresh",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Refresh",
    note: "`Refresh` header, with browser support notes",
};

impl RuleMeta for RefreshHeaderSyntax {
    fn id(&self) -> &'static str {
        "refresh_header_syntax"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Refresh header syntax")
    }

    fn description(&self) -> &'static str {
        "Validate the syntax of the `Refresh` response header. Long treated as non-standard, it is now specified by the HTML Standard (§ 7.8), which says it is the HTTP equivalent of a `meta` element with `http-equiv=\"refresh\"` and *takes the same value*. That value has exactly two conforming forms: a delay in seconds on its own, or a delay followed by `;`, one or more spaces, `URL=` (in any case), and a valid URL string that does not begin with a quote. This rule reports a value matching neither, and, at `info`, a `URL=` with nothing after it: the empty string is a valid URL string and refreshes the document itself, so the value conforms and only the target it may have meant is missing.\n\nWhere the verdicts come from, since § 7.8 states no requirement of its own: the `must` is the authoring conformance requirement written for the `meta` pragma's content attribute, and \"takes the same value\" is the sentence that carries it to the field. The URL is judged against the WHATWG URL Standard's alphabet — its *URL units* — rather than RFC 3986's, so a non-ASCII octet is a URL code point here, and a relative reference such as `1http://x` is a conforming URL rather than a malformed scheme.\n\nOnly the URL's alphabet is checked. Whether its components are in a legal order, and whether its host parses, are the URL parser's questions and are not asked.\n\n**An `http` or `https` URL may not carry a userinfo.** RFC 9110 §4.2.4 forbids a sender to generate the subcomponent and its `@` in such a reference sent as a field value, and tells a recipient to treat one as an error, since it is likely there to obscure where the refresh navigates. The URL is the one HTML's processing model navigates to, so a value the authoring requirement refuses — `0;url=…`, a quoted URL — is still read, and a network-path URL takes the document's scheme. The finding withholds whatever follows the userinfo's first colon (RFC 3986 §3.2.1). An `http` or `https` URL naming no host — `0; url=https:///next` — is reported too, under RFC 9110 §4.2.1 and §4.2.2, which forbid a sender to generate one with an empty host identifier; one naming no authority at all (`0; url=https:/next`) fails the two schemes' own grammars.\n\nMore than one `Refresh` field line is reported on its own terms: HTML records that it has no specification for that case, so the finding is an interoperability report rather than a violation of a stated requirement, and nothing further is measured — the string a recipient parses is the combination of the lines, not any one of them. The userinfo is the exception, read on each line: §4.2.4 is about the reference the sender generated, and each line holds one.\n\n**On the answer to a subresource request** the header is not read, since the response becomes no Document, and an empty `URL=` there says so in place of the refresh it would cause."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            HTML_SPECULATIVE_LOADING_7_8,
            HTML_SEMANTICS_4_2_5_3,
            HTML_DOCUMENT_LIFECYCLE_7_5_1,
            URL_4_3,
            MDN_REFRESH,
            RFC_9110_5_3,
            RFC_9110_4_2_1,
            RFC_9110_4_2_2,
            RFC_9110_4_2_4,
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
                snippet: "HTTP/1.1 200 OK\nRefresh: 5\n\nHTTP/1.1 200 OK\nRefresh: 10; url=/new\n\nHTTP/1.1 200 OK\nRefresh: 0; URL=/report?from=a,b;to=c",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nRefresh: bad\n\nHTTP/1.1 200 OK\nRefresh: +5\n\nHTTP/1.1 200 OK\nRefresh: 10;url=/new\n\nHTTP/1.1 200 OK\nRefresh: 5; url=\n\nHTTP/1.1 200 OK\nRefresh: 5; url=\"/new\"\n\nHTTP/1.1 200 OK\nRefresh: 5; foo=bar\n\nHTTP/1.1 200 OK\nRefresh: 5, 10",
            },
        ]
    }
}

impl Rule for RefreshHeaderSyntax {
    fn needs_response(&self) -> bool {
        // cite(HTML Speculative Loading § 7.8): "The `Refresh` HTTP response header is the HTTP-equivalent to a meta element with an http-equiv attribute in the Refresh state."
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

            let lines = resp.headers.get_all("refresh");
            let count = lines.iter().count();
            if count == 0 {
                return None;
            }

            // cite(HTML Document Lifecycle § 7.5.1): "We do not currently have a spec for how to handle multiple `Refresh` headers."
            // cite(Fetch § 2.2.2): "Return the values of all headers in list whose name is a byte-case-insensitive match for name, separated from each other by 0x2C 0x20"
            // The processing model is handed one string, and that string is the
            // combination of every field line — so HTML's note is not about a choice
            // between the lines, it is about a value none of them carries. Nothing is
            // measured after this: judging the first line would judge something no
            // recipient reads.
            if count > 1 {
                return Some(ctx.report_with(
                    &FIELD_LINE_DUPLICATED,
                    format!(
                        "Response carries {count} Refresh header field lines; HTML specifies no \
                         handling for more than one, so what a recipient does with them is not \
                         interoperable"
                    ),
                ));
            }

            let raw = lines.iter().next()?.as_bytes();
            // cite(HTML Document Lifecycle § 7.5.1): "Let value be the isomorphic decoding of the value of the header."
            // cite(Infra § 4.5): "To isomorphic decode a byte sequence input, return a string whose code point length is equal to input’s length and whose code points have the same values as the values of input’s bytes, in the same order."
            // Not `to_str()`. Every octet becomes the code point of the same value,
            // so an `obs-text` byte reaches the check that owns it — `%xE9` is a URL
            // code point and `%x85` is not, and a UTF-8 decode cannot tell them
            // apart because it refuses both.
            let decoded: String = raw.iter().map(|&b| b as char).collect();

            // cite(RFC 9110 §5.5): "A field value does not include leading or trailing whitespace."
            // HTTP's whitespace, not Infra's: the octets a sender may pad with are
            // SP and HTAB, and `str::trim` would also eat `%xA0`, which is `obs-text`
            // and belongs to the value.
            let value = decoded.trim_matches(|c| c == ' ' || c == '\t');

            // cite(HTML Speculative Loading § 7.8): "It takes the same value and works largely the same."
            // The conformance requirement `refresh_value_error` implements is written
            // for the `meta` pragma's content attribute; this is the sentence that
            // makes it this field's requirement too.
            //
            // The header is read only where the response becomes a Document, so
            // on the answer to a subresource request the empty URL refreshes
            // nothing, and the finding says so in place of what it would do.
            // cite(Fetch § 2.2.5): "A subresource request is a request whose destination is "audio", "audioworklet", "font", "image", "json", "manifest", "paintworklet", "script", "style", "text", "track", "video", "xslt", or the empty string."
            let subresource = crate::helpers::fetch_destination::subresource(&tx.request.headers);
            refresh_value_error(value, subresource.as_deref()).map(|(def, why)| {
                let why = match &subresource {
                    Some(dest) if std::ptr::eq(def, &REFRESH_URL_EMPTY) => format!(
                        "`URL=` names the empty URL, which refreshes the document that reads it, \
                         as the delay alone would; it answers a subresource request \
                         (Sec-Fetch-Dest: {dest}), which becomes no Document, so no browser \
                         reads the header here; a target the sender meant to write is not in \
                         the value"
                    ),
                    _ => why,
                };
                ctx.report_with(
                    def,
                    format!(
                        "Refresh header value '{}': {why}",
                        crate::helpers::shown::shown_in_finding(value)
                    ),
                )
            })
        };
        let mut out = Vec::from_iter(finding());

        // The URL's userinfo and its empty host, beside the authoring walk
        // rather than inside it: neither is a defect of the value's form, and a
        // value the walk refuses is still navigated. Each line is read on its
        // own, the way the duplicated-line finding above leaves them.
        // cite(RFC 9110 § 4.2.4): "A sender MUST NOT generate the userinfo subcomponent (and its "@" delimiter) when an "http" or "https" URI reference is generated within a message as a target URI or field value."
        // cite(RFC 9110 § 4.2.1): "A sender MUST NOT generate an "http" URI with an empty host identifier."
        // cite(RFC 9110 § 4.2.2): "A sender MUST NOT generate an "https" URI with an empty host identifier."
        if let Some(resp) = tx.response.as_ref() {
            for line in resp.headers.get_all("refresh") {
                let decoded: String = line.as_bytes().iter().map(|&b| b as char).collect();
                let value = decoded.trim_matches(|c| c == ' ' || c == '\t');
                let Some(url) = refresh_url(value) else {
                    continue;
                };
                if let Some(userinfo) = crate::helpers::authority::http_reference_userinfo(url) {
                    out.push(
                        ctx.report_with(&URI_USERINFO_FORBIDDEN, userinfo.message("Refresh URL")),
                    );
                }
                if let Some(empty) = crate::helpers::authority::http_reference_empty_host(url) {
                    out.push(ctx.report_with(&URI_HOST_EMPTY, empty.message("Refresh URL")));
                }
                if let Some(missing) =
                    crate::helpers::authority::http_reference_authority_missing(url)
                {
                    out.push(ctx.report_with(
                        &crate::violations::uri::URI_AUTHORITY_MISSING,
                        missing.message("Refresh URL"),
                    ));
                }
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &RefreshHeaderSyntax;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// One constructor for every fixture, taking the field's octets as written.
    /// The rule reads the raw bytes, so a fixture that can only carry a `&str`
    /// cannot express the values the isomorphic decode exists for.
    fn make_tx_with_refresh(values: &[&[u8]]) -> crate::http_transaction::HttpTransaction {
        use hyper::header::{HeaderName, HeaderValue};

        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = hyper::HeaderMap::new();
        for v in values {
            hm.append(
                HeaderName::from_static("refresh"),
                HeaderValue::from_bytes(v).expect("fixture value is a legal field value"),
            );
        }
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hm,
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        tx
    }

    fn userinfo_findings(values: &[&[u8]]) -> Vec<Violation> {
        let config =
            crate::test_helpers::make_test_config_with_enabled_rules(&["refresh_header_syntax"]);
        crate::test_helpers::run_rule_all(
            &RefreshHeaderSyntax,
            &make_tx_with_refresh(values),
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        )
        .into_iter()
        .filter(|v| v.violation == "uri_userinfo_forbidden")
        .collect()
    }

    /// § 4.2.4 on the URL HTML's processing model navigates to, which reaches
    /// values the authoring requirement refuses: no whitespace after the `;`,
    /// whitespace around the `=`, a quoted URL, a bare URL after the delay.
    #[rstest]
    #[case::conforming(b"0; url=https://u:pw@example.test/next", 1)]
    #[case::no_whitespace(b"0;url=https://u@example.test/", 1)]
    #[case::spaced_equals(b"5 ; URL = https://u@example.test/", 1)]
    #[case::quoted(b"0; url='https://u@example.test/'x", 1)]
    #[case::no_keyword(b"0 https://u@example.test/", 1)]
    #[case::network_path(b"0; url=//u@example.test/", 1)]
    #[case::delay_only(b"5", 0)]
    #[case::at_in_query(b"0; url=https://example.test/p?m=a@b", 0)]
    #[case::other_scheme(b"0; url=ftp://u@example.test/f", 0)]
    #[case::no_delay(b"url=https://u@example.test/", 0)]
    fn a_userinfo_in_the_refresh_url_is_reported(#[case] value: &[u8], #[case] expected: usize) {
        let v = userinfo_findings(&[value]);
        assert_eq!(
            v.len(),
            expected,
            "{}: {v:?}",
            String::from_utf8_lossy(value)
        );
    }

    /// The password is not printed.
    #[test]
    fn the_refresh_url_finding_withholds_the_password() {
        let v = userinfo_findings(&[b"0; url=https://u:s3cret@example.test/next"]);
        assert!(!v[0].message.contains("s3cret"), "{}", v[0].message);
        assert!(
            v[0].message.starts_with("Refresh URL '"),
            "{}",
            v[0].message
        );
    }

    /// The empty URL refreshes the document that reads it, and on the answer
    /// to a subresource request no browser reads the header at all.
    #[rstest]
    #[case(Some("image"), "it answers a subresource request (Sec-Fetch-Dest: image), which becomes no Document, so no browser reads the header here")]
    #[case(Some("document"), "which is valid and refreshes this document")]
    #[case(None, "which is valid and refreshes this document")]
    fn an_empty_url_on_a_subresource_answer_refreshes_nothing(
        #[case] dest: Option<&str>,
        #[case] said: &str,
    ) {
        let mut tx = make_tx_with_refresh(&[b"5; URL="]);
        if let Some(dest) = dest {
            tx.request.headers.insert(
                "sec-fetch-dest",
                hyper::header::HeaderValue::from_str(dest).unwrap(),
            );
        }
        let v = judge(&tx).expect("a finding");
        assert_eq!(v.violation, "refresh_url_empty");
        assert!(v.message.contains(said), "{}", v.message);
    }

    /// A delay that is no integer: on a subresource answer no browser runs
    /// the refresh steps, so the sentence says that instead of what they do.
    #[rstest]
    #[case(
        Some("image"),
        "(Sec-Fetch-Dest: image), which becomes no Document, so no browser reads the header here"
    )]
    #[case(None, "the page never refreshes")]
    fn a_bad_delay_on_a_subresource_answer_is_read_by_no_browser(
        #[case] dest: Option<&str>,
        #[case] said: &str,
    ) {
        let mut tx = make_tx_with_refresh(&[b"-1"]);
        if let Some(dest) = dest {
            tx.request.headers.insert(
                "sec-fetch-dest",
                hyper::header::HeaderValue::from_str(dest).unwrap(),
            );
        }
        let v = judge(&tx).expect("a finding");
        assert_eq!(v.violation, "refresh_value_malformed");
        assert!(v.message.contains(said), "{}", v.message);
        assert!(
            !v.message.contains("refresh steps") || dest.is_none(),
            "{}",
            v.message
        );
    }

    fn judge(tx: &crate::http_transaction::HttpTransaction) -> Option<Violation> {
        let rule = RefreshHeaderSyntax;
        crate::test_helpers::run_rule(
            &rule,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
    }

    #[rstest]
    // Form one: a valid non-negative integer on its own.
    #[case(b"5")]
    #[case(b"0")]
    #[case(b"007")]
    // Form two, in both cases of the keyword and with each ASCII whitespace.
    #[case(b"10; url=/new")]
    #[case(b"10; URL=/new")]
    #[case(b"10;\turl=/new")]
    #[case(b"10;   url=/new")]
    #[case(b"10; url=http://example/")]
    // A `,` and a `;` further along are data inside the URL; the value is split
    // once, at the first `;`, and the URL runs to the end of it.
    #[case(b"5; url=/a,b")]
    #[case(b"5; url=/a;b")]
    #[case(b"0; URL=/report?from=a,b;to=c")]
    // No scheme is required: a relative reference is a valid URL string.
    #[case(b"5; url=1http://example/")]
    // `%xE9` is a URL code point. `to_str()` refused the whole field for this.
    #[case(b"5; url=/caf\xe9")]
    // A host is the one place a bracket belongs: around an IPv6 address.
    #[case(b"0; url=http://[2001:db8::1]/a")]
    #[case(b"0; url=//[2001:db8::1]:8443/a?x=%5B1%5D")]
    fn conforming_values_are_not_reported(#[case] value: &[u8]) {
        let v = judge(&make_tx_with_refresh(&[value]));
        assert!(v.is_none(), "{:?}: {v:?}", String::from_utf8_lossy(value));
    }

    #[rstest]
    #[case(b"bad", "not a valid non-negative integer")]
    #[case(b"", "not a valid non-negative integer")]
    #[case(b"   ", "not a valid non-negative integer")]
    #[case(b"5.5; url=/x", "not a valid non-negative integer")]
    // `u64::from_str` accepts a leading `+`; `1*ASCII digit` does not.
    #[case(b"+5", "not a valid non-negative integer")]
    // Neither form admits a `,` where the `;` belongs, and the delay before
    // it derived, so the finding names the separator.
    #[case(b"5, 10", "the delay '5' is followed by ', 10'")]
    #[case(b"5, url=/x", "the delay '5' is followed by ', url=/x'")]
    #[case(
        b"0 https://example.test/",
        "the delay '0' is followed by ' https://example.test/'"
    )]
    #[case(b"5.5", "'5.5' is not a valid non-negative integer")]
    // What a browser does with the delay it was given: the refresh steps
    // collect the leading digits and ignore the digits and dots after them,
    // and return on anything else.
    #[case(b"5.5", "still refresh, after 5 seconds")]
    #[case(b".5", "still refresh, after 0 seconds")]
    #[case(b"-1", "the page never refreshes")]
    #[case(b"5x", "the page never refreshes")]
    // The second form is missing entirely, so the `;` delimits nothing.
    #[case(b"5;", "followed by nothing")]
    #[case(b"5;   ", "followed by nothing")]
    // "followed by one or more ASCII whitespace" is part of the requirement.
    #[case(b"10;url=/new", "not followed by whitespace")]
    #[case(b"5; foo=bar", "is not a `URL=` parameter")]
    #[case(b"5; url =/new", "is not a `URL=` parameter")]
    #[case(b"5; url= /new", "is not a URL unit")]
    // "a valid URL string that does not start with a literal U+0027 … or U+0022".
    #[case(b"5; url=\"/new\"", "starts with a quote")]
    #[case(b"5; url='/new'", "starts with a quote")]
    #[case(b"5; url=/in valid", "is not a URL unit")]
    #[case(b"5; url=/x<y>", "is not a URL unit")]
    // A bracket outside the host is in a path segment, a query or a fragment,
    // and each of those is URL units, which `[` and `]` are not.
    #[case(b"0; url=/a[b]", "'[', which is not a URL unit")]
    #[case(b"0; url=/a?x=1]", "']', which is not a URL unit")]
    #[case(b"0; url=https://example.com/#a[1]", "'[', which is not a URL unit")]
    // `%x85` is `obs-text` and is not a URL code point; `%xE9` (above) is.
    #[case(b"5; url=/x\x85", "is not a URL unit")]
    #[case(b"5; url=/x%G1", "not followed by two hex digits")]
    #[case(b"5; url=/x%2", "not followed by two hex digits")]
    fn non_conforming_values_are_reported(#[case] value: &[u8], #[case] expected: &str) {
        let v = judge(&make_tx_with_refresh(&[value])).unwrap_or_else(|| {
            panic!(
                "expected a finding for {:?}",
                String::from_utf8_lossy(value)
            )
        });
        assert!(v.message.contains(expected), "{}", v.message);
    }

    /// `URL=` with nothing after it is the second form with the empty URL,
    /// which is a valid URL string, so the finding says the value conforms and
    /// what it does, and stands at `info`.
    #[rstest]
    #[case(b"5; url=")]
    #[case(b"0; URL=")]
    fn an_empty_url_is_valid_and_reported_as_the_target_left_out(#[case] value: &[u8]) {
        let v = judge(&make_tx_with_refresh(&[value])).expect("a finding");
        assert_eq!(v.violation, "refresh_url_empty");
        assert_eq!(v.severity, crate::lint::Severity::Info);
        assert!(v.message.contains("which is valid"), "{}", v.message);
        assert!(
            v.message.contains("refreshes this document"),
            "{}",
            v.message
        );
    }

    /// Which entry answers for which failure — the structure of the value, the
    /// slot left blank, and the URL itself.
    #[rstest]
    #[case(b"bad", "refresh_value_malformed")]
    #[case(b"5;", "refresh_value_malformed")]
    #[case(b"10;url=/new", "refresh_value_malformed")]
    #[case(b"5; foo=bar", "refresh_value_malformed")]
    #[case(b"5; url=", "refresh_url_empty")]
    #[case(b"5; url='/new'", "refresh_url_malformed")]
    #[case(b"5; url=/x<y>", "refresh_url_malformed")]
    fn each_failure_names_the_entry_that_answers_it(#[case] value: &[u8], #[case] id: &str) {
        let v = judge(&make_tx_with_refresh(&[value])).expect("a finding");
        assert_eq!(v.violation, id, "{}", v.message);
    }

    #[test]
    fn std_agrees_on_ascii_whitespace() {
        // The doc comment on `is_ascii_whitespace` says std's set is the same
        // five code points. That is a claim about another crate, so it is pinned
        // here rather than trusted.
        for b in 0u8..=0x7F {
            let c = b as char;
            assert_eq!(is_ascii_whitespace(c), c.is_ascii_whitespace(), "{c:?}");
        }
    }

    #[test]
    fn no_refresh_field_is_not_a_finding() {
        assert!(judge(&make_tx_with_refresh(&[])).is_none());
    }

    #[test]
    fn several_field_lines_are_reported_even_when_each_would_pass() {
        // Both lines are conforming on their own. What a recipient parses is
        // neither of them, and HTML does not say what it is.
        let v = judge(&make_tx_with_refresh(&[b"5", b"10; url=/x"])).expect("expected a finding");
        // Not this field's entry: two field lines of a name whose definition
        // offers no list alternative is § 5.3's defect wherever it happens.
        assert_eq!(v.violation, "field_line_duplicated");
        assert!(
            v.message.contains("2 Refresh header field lines"),
            "{}",
            v.message
        );
    }

    #[test]
    fn published_examples_are_judged_by_this_rule() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = RefreshHeaderSyntax;

        for ex in rule.examples() {
            for block in ex.snippet.split("\n\n") {
                let mut values: Vec<&[u8]> = Vec::new();
                for (i, line) in block.lines().enumerate() {
                    if i == 0 {
                        assert!(
                            line.starts_with("HTTP/1.1 "),
                            "the first line of an example message is its status line: {line:?}"
                        );
                        continue;
                    }
                    let (name, value) = line.split_once(':').unwrap_or_else(|| {
                        panic!("example header line is not `Name: value`: {line:?}")
                    });
                    assert_eq!(name.to_ascii_lowercase(), "refresh", "{line:?}");
                    values.push(value.trim_start_matches(' ').as_bytes());
                }
                assert!(
                    !values.is_empty(),
                    "example message carries no field: {block:?}"
                );

                let v = judge(&make_tx_with_refresh(&values));
                match ex.compliance {
                    Compliance::Compliant => assert!(v.is_none(), "{block}: {v:?}"),
                    Compliance::NonCompliant => assert!(v.is_some(), "{block}"),
                }
            }
        }
    }

    #[test]
    fn needs_a_response() {
        let rule = RefreshHeaderSyntax;
        assert!(rule.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let rule = RefreshHeaderSyntax;
        let mut cfg = crate::config::Config::default();
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(true));
        cfg.rules
            .insert("refresh_header_syntax".into(), toml::Value::Table(table));

        rule.prepare(&cfg)?;
        Ok(())
    }

    /// § 4.2.1 and § 4.2.2 on the same URL § 4.2.4 is read of: an `http` or
    /// `https` URL naming no host is reported, whatever its scheme's case and
    /// beside a userinfo; another scheme, a host, a path and a URL with no
    /// authority at all are not.
    #[rstest]
    #[case::https(b"0; url=https:///next", 1)]
    #[case::http_upper(b"0; url=HTTP:///next", 1)]
    #[case::beside_a_userinfo(b"0; url=https://u@/next", 1)]
    #[case::network_path(b"0; url=///next", 1)]
    #[case::a_host(b"0; url=https://example.test/", 0)]
    #[case::other_scheme(b"0; url=ftp:///f", 0)]
    #[case::path(b"0; url=/next", 0)]
    #[case::no_authority(b"0; url=https:/next", 0)]
    fn an_empty_host_in_the_refresh_url_is_reported(#[case] value: &[u8], #[case] expected: usize) {
        let v: Vec<_> = crate::test_helpers::run_rule_all(
            &RefreshHeaderSyntax,
            &make_tx_with_refresh(&[value]),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["refresh_header_syntax"]),
        )
        .into_iter()
        .filter(|v| v.violation == "uri_host_empty")
        .collect();
        assert_eq!(
            v.len(),
            expected,
            "{}: {v:?}",
            String::from_utf8_lossy(value)
        );
        if let Some(v) = v.first() {
            assert!(v.message.starts_with("Refresh URL '"), "{}", v.message);
        }
    }
}
