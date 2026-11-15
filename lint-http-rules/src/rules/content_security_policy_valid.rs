// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::content_security_policy::{
    CONTENT_SECURITY_POLICY_BASE64_VALUE_EMPTY, CONTENT_SECURITY_POLICY_BASE64_VALUE_MALFORMED,
    CONTENT_SECURITY_POLICY_DIRECTIVE_DUPLICATED, CONTENT_SECURITY_POLICY_DIRECTIVE_EMPTY,
    CONTENT_SECURITY_POLICY_DIRECTIVE_NAME_CHARACTER_FORBIDDEN,
    CONTENT_SECURITY_POLICY_DIRECTIVE_OBSOLETE, CONTENT_SECURITY_POLICY_EMPTY,
    CONTENT_SECURITY_POLICY_HOST_SOURCE_AMBIGUOUS, CONTENT_SECURITY_POLICY_NONE_IGNORED,
    CONTENT_SECURITY_POLICY_SOURCE_DELIMITER_MISSING, CONTENT_SECURITY_POLICY_SOURCE_EMPTY,
    CONTENT_SECURITY_POLICY_SOURCE_MALFORMED,
    CONTENT_SECURITY_POLICY_SOURCE_TRAILING_CHARACTER_FORBIDDEN, CSP3_2_2, CSP3_2_2_1, CSP3_2_3,
    CSP3_2_3_1, CSP3_3_2, MIXED_CONTENT_6_1,
};
use crate::violations::list::{LIST_MEMBER_EMPTY, RFC_9110_5_6_1_1};
use crate::violations::uri::{
    RFC_9110_4_2_1, RFC_9110_4_2_2, RFC_9110_4_2_4, URI_HOST_EMPTY, URI_USERINFO_FORBIDDEN,
};
use crate::violations::ViolationDef;

/// The policy and directive level of the field, which is what the rule reads
/// before it reaches a source expression, and then the source expressions.
///
/// Of the entries, three are the policy's and its directives': a header
/// enforcing nothing at all, a directive name a user agent will not recognise
/// and therefore not apply, and a semicolon with no directive behind it. Five
/// are a source expression a user agent parses as something else or drops --
/// a quote missing or followed by something, two quotes holding nothing, a
/// nonce or hash naming no value or one outside `base64-value` -- and in every
/// case the policy stops doing what its author wrote. Two sit a level below
/// them: a host-source spelled like a nonce or hash, whose value derives and
/// whose finding is a reading of what the sender meant, and a source no
/// alternative derives, whose `keyword-source` list other documents extend.
/// The last two are the list's empty element, which every other `#` field's
/// reader reports, and a `report-uri` carrying a userinfo. One is the list's
/// own: a `'none'` beside an expression that allows something, which the
/// grammar refuses and a user agent ignores, so the directive opens.
static DECLARED: &[&ViolationDef] = &[
    &crate::violations::uri::URI_CHARACTER_FORBIDDEN,
    &crate::violations::uri::PERCENT_ENCODING_DIGITS_MISSING,
    &crate::violations::uri::PERCENT_ENCODING_MALFORMED,
    &crate::violations::uri::URI_BRACKET_FORBIDDEN,
    &crate::violations::uri::URI_FRAGMENT_CHARACTER_FORBIDDEN,
    &CONTENT_SECURITY_POLICY_EMPTY,
    &LIST_MEMBER_EMPTY,
    &CONTENT_SECURITY_POLICY_DIRECTIVE_EMPTY,
    &CONTENT_SECURITY_POLICY_DIRECTIVE_DUPLICATED,
    &CONTENT_SECURITY_POLICY_DIRECTIVE_OBSOLETE,
    &CONTENT_SECURITY_POLICY_DIRECTIVE_NAME_CHARACTER_FORBIDDEN,
    &CONTENT_SECURITY_POLICY_SOURCE_DELIMITER_MISSING,
    &CONTENT_SECURITY_POLICY_SOURCE_TRAILING_CHARACTER_FORBIDDEN,
    &CONTENT_SECURITY_POLICY_SOURCE_MALFORMED,
    &CONTENT_SECURITY_POLICY_NONE_IGNORED,
    &CONTENT_SECURITY_POLICY_SOURCE_EMPTY,
    &CONTENT_SECURITY_POLICY_BASE64_VALUE_EMPTY,
    &CONTENT_SECURITY_POLICY_BASE64_VALUE_MALFORMED,
    &CONTENT_SECURITY_POLICY_HOST_SOURCE_AMBIGUOUS,
    &URI_HOST_EMPTY,
    &crate::violations::uri::URI_AUTHORITY_MISSING,
    &URI_USERINFO_FORBIDDEN,
];

/// Content-Security-Policy validation: the policy's structure (empty header,
/// empty directive, non-utf8), directive name syntax, and the source
/// expressions of every directive whose value is a source list.
///
/// The value grammars of directives that take no source list are not read.
pub struct ContentSecurityPolicyValid;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const CSP3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "CSP3",
    section: None,
    url: "https://www.w3.org/TR/CSP3/",
    note: "W3C Content Security Policy Level 3 — directive and source-list syntax",
};
const MDN_CONTENT_SECURITY_POLICY: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "MDN Content-Security-Policy",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy",
    note: "Mozilla MDN overview and directive examples",
};

/// The three hash algorithms a `hash-source` may name. They were written out
/// three times, in two places each, with a message per algorithm — which is why
/// they are one list now: the check does not vary by algorithm, only the
/// example in the wording does.
// cite(CSP3 § 2.3): "hash-algorithm = "sha256" / "sha384" / "sha512""
const HASH_PREFIXES: [&str; 3] = ["sha256-", "sha384-", "sha512-"];

/// The directives whose value is a `serialized-source-list`: the fetch
/// directives, `base-uri` and `form-action`, and `frame-ancestors`, whose
/// `ancestor-source` is a subset of `source-expression`. The others take
/// values of their own grammars, and a word this rule would call malformed in a
/// source list is a conforming value there: `report-uri` takes URI references,
/// `sandbox` tokens, `require-trusted-types-for 'script'` a quoted word.
// cite(CSP3 § 6.1.1): "directive-name = "child-src" directive-value = serialized-source-list"
const SOURCE_LIST_DIRECTIVES: [&str; 19] = [
    "child-src",
    "connect-src",
    "default-src",
    "font-src",
    "frame-src",
    "img-src",
    "manifest-src",
    "media-src",
    "object-src",
    "script-src",
    "script-src-elem",
    "script-src-attr",
    "style-src",
    "style-src-elem",
    "style-src-attr",
    "worker-src",
    "base-uri",
    "form-action",
    "frame-ancestors",
];

/// The quoted sources `frame-ancestors` takes: `ancestor-source`'s one, and
/// the `'none'` an `ancestor-source-list` may be.
// cite(CSP3 § 6.4.2): "ancestor-source-list = ( ancestor-source *( required-ascii-whitespace ancestor-source) ) / "'none'" ancestor-source = scheme-source / host-source / "'self'""
const ANCESTOR_KEYWORDS: [&str; 2] = ["'self'", "'none'"];

/// Whether `directive` takes a source list, its name matched as § 2.2.1
/// matches every one, without regard to case.
fn takes_source_list(directive: &str) -> bool {
    SOURCE_LIST_DIRECTIVES
        .iter()
        .any(|name| name.eq_ignore_ascii_case(directive))
}

/// Every quoted word a source list may hold other than a nonce or a hash:
/// CSP3's `keyword-source`, the `'none'` a `serialized-source-list` may be,
/// and `'inline-speculation-rules'`, which the Speculation Rules draft adds to
/// `keyword-source` for the inline rules it defines.
// cite(CSP3 § 2.3.1, label: keyword-source): "keyword-source = "'self'" / "'unsafe-inline'" / "'unsafe-eval'""
// cite(CSP3 § 2.3.1): "serialized-source-list = ( source-expression *( required-ascii-whitespace source-expression ) ) / "'none'""
const KEYWORD_SOURCES: [&str; 15] = [
    "'self'",
    "'unsafe-inline'",
    "'unsafe-eval'",
    "'strict-dynamic'",
    "'unsafe-hashes'",
    "'report-sample'",
    "'unsafe-allow-redirects'",
    "'wasm-unsafe-eval'",
    "'trusted-types-eval'",
    "'report-sha256'",
    "'report-sha384'",
    "'report-sha512'",
    "'unsafe-webtransport-hashes'",
    "'none'",
    "'inline-speculation-rules'",
];

/// `value` without `prefix`, matched without regard to ASCII case: ABNF's
/// quoted strings are case-insensitive, so `'NONCE-abc'` is a `nonce-source`.
// cite(RFC 5234 § 2.3): "ABNF strings are case insensitive and the character set for these strings is US-ASCII."
fn strip_prefix_ignore_ascii_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    value
        .get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &value[prefix.len()..])
}

/// The two response fields § 3 delivers a policy in, each with the name a
/// finding about it has to say.
///
/// § 3.1 and § 3.2 write the same `1#serialized-policy` and differ only in
/// whether the user agent enforces what it parses. This list is not shared with
/// `content_security_policy_and_frame_options_consistent`, which reads the
/// enforced field alone and is right to: that rule asks what a policy *does*,
/// and a report-only one does nothing.
pub(crate) const POLICY_FIELDS: [(&str, &str); 2] = [
    ("Content-Security-Policy", "content-security-policy"),
    (
        "Content-Security-Policy-Report-Only",
        "content-security-policy-report-only",
    ),
];

impl ContentSecurityPolicyValid {
    /// One `;`-separated directive: its name, then each of its source
    /// expressions.
    ///
    /// **Every source expression the directive names is answered.** A
    /// `serialized-source-list` is written one `source-expression` per position
    /// -- each an origin, a scheme, a nonce or a hash the policy permits -- so
    /// `script-src 'nonce-' 'sha256-'` names two the browser cannot resolve and
    /// is two things to correct. The list is separated by whitespace rather
    /// than by commas, which is the only reason this walk is not the same
    /// construct as `1#element`; the sender's obligation is written per
    /// position either way.
    ///
    /// The directive-name defect does not end the reading of the sources: a
    /// name the production does not admit is the operator's to fix, and so is
    /// each unresolvable source beside it.
    fn directive_defects(
        &self,
        shown: &'static str,
        directive: &str,
        position: usize,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        if directive.is_empty() {
            // Only the first position, because only the first is unbracketed.
            // `serialized-policy` puts every directive after the first inside
            // an optional group, so a trailing `;`, a doubled `;;` and a `; ;`
            // are zero-directive repetitions the production generates — the
            // same shape a trailing `;` has in a `media-type`'s parameters.
            // Reporting them was one of the two readings a `;` has and the
            // wrong one.
            if position > 0 {
                return Vec::new();
            }
            // The sentence names no position: this is only ever the first,
            // and "at position 0" read as a character offset into the value.
            return vec![ctx.report_with(
                &CONTENT_SECURITY_POLICY_DIRECTIVE_EMPTY,
                format!("{shown} opens a policy with a ';' and names no directive before it"),
            )];
        }

        // ASCII whitespace, not Unicode: the value is one `char` per octet, so
        // %xA0 is an `obs-text` octet the sender wrote inside a token and not a
        // separator between two of them.
        let mut parts = directive.split_ascii_whitespace();
        let name = parts.next().expect(
            "split_ascii_whitespace yields at least one item since the directive is not empty",
        );

        // A CSP directive-name is narrower than the HTTP `token`: only
        // letters, digits and `-`. Enforcing `token` here let typos like
        // `default_src` (underscore is a legal tchar) pass unflagged.
        // cite(CSP3 § 2.3): "directive-name = 1*( ALPHA / DIGIT / "-" )"
        let mut out = Vec::new();
        if let Some(c) = name
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || *c == '-'))
        {
            out.push(ctx.report_with(
                &CONTENT_SECURITY_POLICY_DIRECTIVE_NAME_CHARACTER_FORBIDDEN,
                // `position` counts directives, not characters, and the
                // sentence used to print it bare -- "at position 2" for the
                // third directive, which a reader counting characters in
                // `b@d` took to be the `d`. Counted from one, as the member
                // numbers other findings print are.
                format!(
                    "Invalid character {} in {shown} directive-name '{}', in directive {} of its policy",
                    crate::helpers::shown::describe_char(c),
                    crate::helpers::shown::shown_in_finding(name),
                    position + 1
                ),
            ));
        }

        let values: Vec<&str> = parts.collect();

        // `report-uri`'s values are URI references and not source expressions,
        // and they are where a violation report is sent: § 4.2.4's userinfo and
        // § 4.2.1's and § 4.2.2's empty host are read of each. The directive
        // name is matched as § 2.2.1 matches every one, without regard to case.
        // cite(CSP3 § 6.5.1): "directive-value = uri-reference *( required-ascii-whitespace uri-reference )"
        // cite(RFC 9110 § 4.2.4): "A sender MUST NOT generate the userinfo subcomponent (and its "@" delimiter) when an "http" or "https" URI reference is generated within a message as a target URI or field value."
        // cite(RFC 9110 § 4.2.1): "A sender MUST NOT generate an "http" URI with an empty host identifier."
        // cite(RFC 9110 § 4.2.2): "A sender MUST NOT generate an "https" URI with an empty host identifier."
        if name.eq_ignore_ascii_case("report-uri") {
            let subject = format!("{shown} report-uri value");
            for value in &values {
                // The octets a URI reference is written with, the readings the
                // reference fields share.
                if let Some(d) = crate::helpers::uri::reference_octet_defect(value) {
                    out.push(ctx.report_with(
                        crate::violations::uri::reference_octet(d),
                        d.message(&subject, value),
                    ));
                }
                if let Some(userinfo) = crate::helpers::authority::http_reference_userinfo(value) {
                    out.push(ctx.report_with(&URI_USERINFO_FORBIDDEN, userinfo.message(&subject)));
                }
                if let Some(empty) = crate::helpers::authority::http_reference_empty_host(value) {
                    out.push(ctx.report_with(&URI_HOST_EMPTY, empty.message(&subject)));
                }
                if let Some(missing) =
                    crate::helpers::authority::http_reference_authority_missing(value)
                {
                    out.push(ctx.report_with(
                        &crate::violations::uri::URI_AUTHORITY_MISSING,
                        missing.message(&subject),
                    ));
                }
            }
        }

        if let Some(v) = none_beside(name, &values) {
            out.push(ctx.report_with(
                &CONTENT_SECURITY_POLICY_NONE_IGNORED,
                v.message(shown, name),
            ));
        }

        out.extend(
            values
                .into_iter()
                .filter_map(|source| self.source_expression_defect(shown, source, name, ctx)),
        );
        out
    }

    /// One source expression, quoted or not.
    ///
    /// The quoted forms are checked for being closed and non-empty, for a
    /// nonce or hash that names no value or one outside `base64-value`, and,
    /// in a source list, for being a keyword at all. The unquoted ones are
    /// checked for being a nonce or hash written without its quotes, which
    /// *must* be quoted, and otherwise, in a source list, for being a
    /// host-source or scheme-source.
    fn source_expression_defect(
        &self,
        shown: &'static str,
        source: &str,
        directive: &str,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        if let Some(opened) = source.strip_prefix('\'') {
            // An opening quote and no closing one: the same defect as writing
            // no quotes at all, since `nonce-source` and `hash-source` print
            // both of them inside the production.
            let Some(close) = opened.find('\'') else {
                return Some(ctx.report_with(
                    &CONTENT_SECURITY_POLICY_SOURCE_DELIMITER_MISSING,
                    format!(
                        "Unterminated single-quoted source expression '{}' in {shown} directive '{}'",
                        source, directive
                    ),
                ));
            };
            // A quote before the end closed it, since no keyword, `nonce-`
            // value or digest holds one: `'self'x` and `'self''unsafe-inline'`
            // are a whole quoted source with something after it, and what
            // follows is the defect rather than a quote that is not there.
            //
            // What it costs: a browser compares each expression whole with
            // the keyword it asks for, so `'unsafe-inline'X` is not
            // `'unsafe-inline'` and WPT's parsing tests require the inline
            // script it meant to allow to be blocked. The whole of what
            // follows is named, since the first character of `'unsafe-inline'`
            // after `'self'` is only its quote.
            // cite(CSP3 § 6.7.3.2): "If expression is an ASCII case-insensitive match for the keyword-source "'unsafe-inline'", set allow all inline to true."
            let rest = &opened[close + 1..];
            if !rest.is_empty() {
                return Some(ctx.report_with(
                    &CONTENT_SECURITY_POLICY_SOURCE_TRAILING_CHARACTER_FORBIDDEN,
                    format!(
                        "Single-quoted source expression '{}' in {shown} directive '{}' closes at its second quote, and '{}' follows it; a browser compares the whole expression with each keyword and source it knows, so it matches none of them and allows nothing it names",
                        source,
                        directive,
                        crate::helpers::shown::shown_in_finding(rest)
                    ),
                ));
            }
            let inner = &opened[..close];
            if inner.is_empty() {
                return Some(ctx.report_with(
                    &CONTENT_SECURITY_POLICY_SOURCE_EMPTY,
                    format!(
                        "Empty single-quoted source expression '{}' in {shown} directive '{}'",
                        source, directive
                    ),
                ));
            }

            if let Some(nonce) = strip_prefix_ignore_ascii_case(inner, "nonce-") {
                if nonce.is_empty() {
                    return Some(ctx.report_with(
                        &CONTENT_SECURITY_POLICY_BASE64_VALUE_EMPTY,
                        format!("Empty nonce value in {shown} directive '{}'", directive),
                    ));
                }
                // The alphabet, not a whitespace test. This asked
                // `char::is_whitespace`, which over a value read one `char` per
                // octet is true of %xA0 and %x85 and of no other octet a source
                // can hold, so `'nonce-ab<%xA0>c'` was called a value with
                // whitespace in it and `'nonce-ab<%xA4>c'` and `'nonce-ab!c'`,
                // as far outside `base64-value`, drew nothing.
                if let Some(stray) = base64_value_stray(nonce) {
                    return Some(ctx.report_with(
                        &CONTENT_SECURITY_POLICY_BASE64_VALUE_MALFORMED,
                        format!(
                            "Invalid nonce value '{}' in {shown} directive '{}': {} is not \
                             base64-value, which is letters, digits, '+', '/', '-' and '_' \
                             and at most two '=' at its end",
                            crate::helpers::shown::shown_in_finding(nonce),
                            directive,
                            stray
                        ),
                    ));
                }
            }

            if let Some(digest) = HASH_PREFIXES
                .iter()
                .find_map(|prefix| strip_prefix_ignore_ascii_case(inner, prefix))
            {
                if digest.is_empty() {
                    return Some(ctx.report_with(
                        &CONTENT_SECURITY_POLICY_BASE64_VALUE_EMPTY,
                        format!("Empty hash value in {shown} directive '{}'", directive),
                    ));
                }
                // The digest is the nonce's `base64-value`, and was read for
                // emptiness alone: `'sha256-ab!c'` drew nothing.
                if let Some(stray) = base64_value_stray(digest) {
                    return Some(ctx.report_with(
                        &CONTENT_SECURITY_POLICY_BASE64_VALUE_MALFORMED,
                        format!(
                            "Invalid hash value '{}' in {shown} directive '{}': {} is not \
                             base64-value, which is letters, digits, '+', '/', '-' and '_' \
                             and at most two '=' at its end",
                            crate::helpers::shown::shown_in_finding(digest),
                            directive,
                            stray
                        ),
                    ));
                }
            }
            if !takes_source_list(directive) {
                return None;
            }
            // `frame-ancestors` takes the narrower `ancestor-source`, whose one
            // quoted source is `'self'`: a nonce, a hash or `'unsafe-inline'`
            // there matches no ancestor.
            if directive.eq_ignore_ascii_case("frame-ancestors") {
                if ANCESTOR_KEYWORDS
                    .iter()
                    .any(|keyword| keyword.eq_ignore_ascii_case(source))
                {
                    return None;
                }
                return Some(ctx.report_with(
                    &CONTENT_SECURITY_POLICY_SOURCE_MALFORMED,
                    format!(
                        "'{}' in {shown} directive '{directive}' is no ancestor-source, whose one \
                         quoted source is 'self', so a user agent matches no ancestor against it",
                        crate::helpers::shown::shown_in_finding(inner)
                    ),
                ));
            }
            if strip_prefix_ignore_ascii_case(inner, "nonce-").is_some()
                || HASH_PREFIXES
                    .iter()
                    .any(|prefix| strip_prefix_ignore_ascii_case(inner, prefix).is_some())
                || KEYWORD_SOURCES
                    .iter()
                    .any(|keyword| keyword.eq_ignore_ascii_case(source))
            {
                return None;
            }
            // A quoted word no quoted alternative derives: `'wasm-eval'` is
            // the resource a violation report names, not a keyword.
            return Some(ctx.report_with(
                &CONTENT_SECURITY_POLICY_SOURCE_MALFORMED,
                format!(
                    "'{}' in {shown} directive '{directive}' is no keyword-source, nonce-source \
                     or hash-source, so a user agent matches nothing against it",
                    crate::helpers::shown::shown_in_finding(inner)
                ),
            ));
        }

        // Unquoted, and spelled like a nonce or hash. Which entry depends on
        // whether some other source expression derives it: `host-char`
        // admits every character of `nonce-abc` and of `nonce-` alone, so
        // those are host-sources a user agent parses as hosts, and only a
        // value no alternative derives is the grammar's.
        let Some(prefix) = std::iter::once("nonce-")
            .chain(HASH_PREFIXES)
            .find(|prefix| source.starts_with(prefix))
        else {
            // Any other unquoted source is a host-source or a scheme-source,
            // or nothing a user agent can match.
            if !takes_source_list(directive) {
                return None;
            }
            // A keyword with its quotes left off is the nonce's reading: `self`
            // is a `host-part`, so the source names a host called `self`, and
            // what the keyword was written to allow is blocked.
            // cite(CSP3 § 2.3.1): "host-char   = ALPHA / DIGIT / "-""
            let quoted = format!("'{source}'");
            if let Some(keyword) = KEYWORD_SOURCES
                .iter()
                .find(|keyword| keyword.eq_ignore_ascii_case(&quoted))
                .filter(|_| is_host_or_scheme_source(source))
            {
                let shown_source = crate::helpers::shown::shown_in_finding(source);
                return Some(ctx.report_with(
                    &CONTENT_SECURITY_POLICY_HOST_SOURCE_AMBIGUOUS,
                    format!(
                        "'{shown_source}' in {shown} directive '{directive}' is a host-source, so a \
                         user agent reads it as a host of that name and matches nothing the \
                         keyword would; spelled like the keyword {keyword}, it is missing the \
                         single quotes a keyword source is written with: write {keyword}"
                    ),
                ));
            }
            if is_host_or_scheme_source(source) {
                return None;
            }
            if let Some(cut) = query_or_fragment_cut(source) {
                return Some(ctx.report_with(
                    &CONTENT_SECURITY_POLICY_SOURCE_MALFORMED,
                    cut.message(shown, directive, source),
                ));
            }
            return Some(ctx.report_with(
                &CONTENT_SECURITY_POLICY_SOURCE_MALFORMED,
                format!(
                    "'{}' in {shown} directive '{directive}' derives from no source expression: \
                     it is neither a host-source nor a scheme-source, so a user agent matches \
                     nothing against it",
                    crate::helpers::shown::shown_in_finding(source)
                ),
            ));
        };
        let kind = if prefix == "nonce-" { "nonce" } else { "hash" };
        let shown_source = crate::helpers::shown::shown_in_finding(source);
        if is_host_or_scheme_source(source) {
            let value = if source.len() == prefix.len() {
                " and its value"
            } else {
                ""
            };
            return Some(ctx.report_with(
                &CONTENT_SECURITY_POLICY_HOST_SOURCE_AMBIGUOUS,
                format!(
                    "'{shown_source}' in {shown} directive '{directive}' is a host-source, so a \
                     user agent reads it as a host of that name; spelled like a {kind} source, \
                     it is missing the single quotes{value} a {kind} source is written with \
                     ('{prefix}...')"
                ),
            ));
        }
        Some(ctx.report_with(
            &CONTENT_SECURITY_POLICY_SOURCE_DELIMITER_MISSING,
            format!(
                "'{shown_source}' in {shown} directive '{directive}' derives from no source \
                 expression: a {kind} source is written inside single quotes ('{prefix}...')"
            ),
        ))
    }
}

/// What stops `value` deriving from `base64-value`, described, or `None`.
///
/// The padding is read apart from the alphabet because the production does:
/// `=` is no member of the repeated set, so one before the end is a character
/// the value may not hold there, and a third at the end is one more than
/// `*2( "=" )` admits.
// cite(CSP3 § 2.3.1, label: base64-value grammar): "base64-value  = 1*( ALPHA / DIGIT / "+" / "/" / "-" / "_" )*2( "=" )"
fn base64_value_stray(value: &str) -> Option<String> {
    let body = value.trim_end_matches('=');
    if let Some(c) = body
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_')))
    {
        return Some(crate::helpers::shown::describe_char(c));
    }
    match value.len() - body.len() {
        _ if body.is_empty() => Some("a value of padding alone".into()),
        0..=2 => None,
        n => Some(format!("{n} '=' at its end")),
    }
}

/// The nonce values one field line of a policy field names, in order: each
/// `'nonce-…'` source in a directive that takes a source list, whose value
/// derives from `base64-value`.
///
/// Read as this rule reads the line: comma-separated policies, `;`-separated
/// directives, whitespace-separated sources. A nonce whose value does not
/// derive is this rule's finding and is not handed out, so a reader of the
/// values never judges one twice.
// cite(CSP3 § 2.3.1): "nonce-source  = "'nonce-" base64-value "'""
pub(crate) fn nonces(line: &str) -> Vec<&str> {
    crate::helpers::list::sender_list_members(line)
        .flat_map(crate::helpers::list::parse_semicolon_list)
        .filter_map(|directive| {
            let mut words = directive.split_ascii_whitespace();
            words
                .next()
                .filter(|name| takes_source_list(name))
                .map(|_| words)
        })
        .flatten()
        .filter_map(|source| {
            let inner = source.strip_prefix('\'')?.strip_suffix('\'')?;
            strip_prefix_ignore_ascii_case(inner, "nonce-")
        })
        .filter(|value| base64_value_stray(value).is_none())
        .collect()
}

/// A source list holding `'none'` and an expression that allows something.
struct NoneBeside<'a> {
    first: &'a str,
    others: usize,
}

impl NoneBeside<'_> {
    fn message(&self, shown: &str, directive: &str) -> String {
        let first = crate::helpers::shown::shown_in_finding(self.first);
        let beside = match self.others {
            1 => format!("'{first}'"),
            n => format!("{n} other source expressions, the first '{first}'"),
        };
        format!(
            "{shown} directive '{directive}' writes 'none' beside {beside}: a source list is \
             'none' alone or a list of source expressions, and 'none' has no effect beside \
             another, so the directive allows what {they} name{s} rather than nothing",
            they = if self.others == 1 { "it" } else { "they" },
            s = if self.others == 1 { "s" } else { "" },
        )
    }
}

/// The `'none'` a source list holds beside an expression that allows
/// something, in a directive whose value is a source list (`frame-ancestors`'
/// list has the same two alternatives).
///
/// The keywords that only shape a violation report allow nothing, so a list
/// of `'none'` and those still matches nothing, and a repeated `'none'` is
/// still `'none'`.
// cite(CSP3 § 6.4.2): "ancestor-source-list = ( ancestor-source *( required-ascii-whitespace ancestor-source) ) / "'none'""
// cite(CSP3 § 1.3): "Reports generated for inline violations will contain a sample attribute if the relevant directive contains the 'report-sample' expression."
// cite(CSP3 § 4.1.4): "If directive’s value contains the expression "'report-sha256'", set algorithm to "sha256"."
fn none_beside<'a>(directive: &str, values: &[&'a str]) -> Option<NoneBeside<'a>> {
    const REPORT_ONLY: [&str; 4] = [
        "'report-sample'",
        "'report-sha256'",
        "'report-sha384'",
        "'report-sha512'",
    ];
    if !takes_source_list(directive) || !values.iter().any(|v| v.eq_ignore_ascii_case("'none'")) {
        return None;
    }
    let mut others = values.iter().copied().filter(|v| {
        !v.eq_ignore_ascii_case("'none'") && !REPORT_ONLY.iter().any(|k| k.eq_ignore_ascii_case(v))
    });
    let first = others.next()?;
    Some(NoneBeside {
        first,
        others: 1 + others.count(),
    })
}

/// A host-source with a query or a fragment written after it.
///
/// `path-part` is `path-absolute`, which holds no `?` and no `#`, so the
/// expression derives from nothing and CSP3's matching algorithm, whose last
/// step answers "Does Not Match", matches nothing against it. Browsers do not
/// all agree: Firefox drops everything from the `?` or `#` on and keeps the
/// rest, and Chromium does so only when a path comes before it, reading
/// `example.com?x` as a host holding a `?`. The finding says which reading is
/// whose, because "matches nothing" was false in both for
/// `https://example.com/app.js?v=2`.
struct QueryOrFragmentCut<'a> {
    kept: &'a str,
    delimiter: char,
    after_path: bool,
}

impl QueryOrFragmentCut<'_> {
    fn message(&self, shown: &str, directive: &str, source: &str) -> String {
        let source = crate::helpers::shown::shown_in_finding(source);
        let kept = crate::helpers::shown::shown_in_finding(self.kept);
        let c = crate::helpers::shown::describe_char(self.delimiter);
        if self.after_path {
            format!(
                "'{source}' in {shown} directive '{directive}' derives from no source \
                 expression: a path-part admits no {c}, so CSP3's matching algorithm \
                 matches nothing against it, while Firefox and Chromium drop everything from \
                 the {c} on and match '{kept}', which what followed the {c} does not narrow"
            )
        } else {
            format!(
                "'{source}' in {shown} directive '{directive}' derives from no source \
                 expression: a host-source admits no {c}, so CSP3's matching algorithm and \
                 Chromium match nothing against it, while Firefox drops everything from the \
                 {c} on and matches '{kept}'"
            )
        }
    }
}

fn query_or_fragment_cut(source: &str) -> Option<QueryOrFragmentCut<'_>> {
    let at = source.find(['?', '#'])?;
    let (kept, rest) = source.split_at(at);
    // A scheme-source with a `?` after it is no host-source anyone keeps.
    if kept.ends_with(':') || !is_host_or_scheme_source(kept) {
        return None;
    }
    let after_scheme = kept.split_once("://").map_or(kept, |(_, rest)| rest);
    Some(QueryOrFragmentCut {
        kept,
        delimiter: rest.chars().next()?,
        after_path: after_scheme.contains('/'),
    })
}

/// Whether `source` derives as a `host-source` or a `scheme-source`, the two
/// alternatives an unquoted source can be.
///
/// Asked of every unquoted source in a source list, so the `host-part`'s
/// `"*"` and `"*."` openings are read as well as its labels, and a path is
/// read for the characters `path-absolute` admits.
// cite(CSP3 § 2.3.1): "scheme-source = scheme-part ":""
// cite(CSP3 § 2.3.1): "host-source = [ scheme-part "://" ] host-part [ ":" port-part ] [ path-part ]"
// cite(CSP3 § 2.3.1): "host-part   = "*" / [ "*." ] 1*host-char *( "." 1*host-char ) [ "." ]"
// cite(CSP3 § 2.3.1): "port-part   = 1*DIGIT / "*""
// cite(CSP3 § 2.3.1): "path-part   = path-absolute (but not including ";" or ",")"
fn is_host_or_scheme_source(source: &str) -> bool {
    // cite(RFC 3986 § 3.1): "scheme      = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )"
    let is_scheme = |s: &str| {
        let mut chars = s.chars();
        chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    };
    if source.strip_suffix(':').is_some_and(is_scheme) {
        return true;
    }
    let rest = match source.split_once("://") {
        Some((scheme, rest)) if is_scheme(scheme) => rest,
        _ => source,
    };
    let end = rest.find([':', '/']).unwrap_or(rest.len());
    let (host, mut rest) = rest.split_at(end);
    // `"*"` alone, or labels after an optional `"*."`.
    // Not `helpers::domain`: RFC 1035's labels refuse an edge hyphen and a
    // length past 63, and `host-char` asks neither, so `nonce-` is a label.
    // The bare `"*"` is asked of the host as written: asked after the `"*."`
    // was taken off, `*.*` was the wildcard alone and passed, though the
    // label after the `"*."` is `1*host-char` and `*` is none.
    // cite(CSP3 § 2.3.1): "host-part = "*" / [ "*." ] 1*host-char *( "." 1*host-char ) [ "." ]"
    let bare_wildcard = host == "*";
    let host = host.strip_prefix("*.").unwrap_or(host);
    let labels = host.strip_suffix('.').unwrap_or(host);
    if !bare_wildcard
        && labels.split('.').any(|label| {
            label.is_empty() || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
    {
        return false;
    }
    if let Some(after) = rest.strip_prefix(':') {
        let end = after.find('/').unwrap_or(after.len());
        let port = &after[..end];
        if port != "*" && (port.is_empty() || !port.chars().all(|c| c.is_ascii_digit())) {
            return false;
        }
        rest = &after[end..];
    }
    // cite(RFC 3986 § 3.3): "path-absolute = "/" [ segment-nz *( "/" segment ) ]"
    // cite(RFC 3986 § 3.3): "pchar         = unreserved / pct-encoded / sub-delims / ":" / "@""
    rest.is_empty()
        || (rest.starts_with('/')
            && !rest.starts_with("//")
            && crate::helpers::percent_encoding::percent_encoding_defect(rest).is_none()
            && rest.chars().all(|c| {
                c != ';'
                    && c != ','
                    && (crate::helpers::uri::is_unreserved(c)
                        || crate::helpers::uri::is_sub_delim(c)
                        || matches!(c, ':' | '@' | '/' | '%'))
            }))
}

impl RuleMeta for ContentSecurityPolicyValid {
    fn id(&self) -> &'static str {
        "content_security_policy_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Validate basic policy syntax in responses, in both fields § 3 delivers a policy in — `Content-Security-Policy` and `Content-Security-Policy-Report-Only`, whose § 3.1 and § 3.2 write the identical `1#serialized-policy`. The report-only field is the one it matters most to read: § 3.2 exists so a developer can watch a policy while *monitoring (but not enforcing)* its effects, so a directive the user agent cannot parse breaks nothing and is never noticed. Each finding names the field it read. This rule checks that the header value is UTF-8, not empty, directives are present and well-formed (directive names follow CSP's `directive-name = 1*( ALPHA / DIGIT / \"-\" )` grammar — narrower than the HTTP `token`), and common structural issues are flagged (unterminated single-quoted keywords, empty directives due to trailing semicolons, empty nonces/hashes). A nonce or hash written without its single quotes is read for what it is: `nonce-abc123` and `sha256-abc` are a `host-source` (CSP3 § 2.3.1's `host-char` is `ALPHA / DIGIT / \"-\"`) that a user agent matches against hosts, reported at `warn` as a source spelled like a nonce or hash, since no grammar is broken; one no source expression derives, such as `sha256-abc+def=`, is the grammar's finding. In a directive whose value is a source list, every source is read against CSP3's `source-expression`: a quoted word that is no keyword, nonce or hash (`'wasm-eval'` is the name a violation report gives, not a keyword) and an unquoted one that is no host-source or scheme-source (`exa'mple.com`) match nothing in a user agent, and are reported at `warn`, since `keyword-source` is a list other documents extend. A hash's digest is read against `base64-value`, as a nonce's is. A `'none'` beside a source expression that allows something (`script-src 'none' https://cdn.example`) is reported: CSP3 § 2.3.1's source list is `'none'` alone or a list of source expressions, and § 6.7.2.7 gives `'none'` no effect beside another, so the directive allows what the others name. Beside only the keywords that shape a violation report (`'report-sample'`, `'report-sha256'`), the list still matches nothing and is not reported.\n\nA `report-uri` value is a URI reference rather than a source expression, and it is where a violation report is sent, so an `http` or `https` one carrying a userinfo is reported: RFC 9110 §4.2.4 forbids a sender to generate the subcomponent and its `@` in such a reference sent as a field value. The finding withholds whatever follows the userinfo's first colon (RFC 3986 §3.2.1). One naming no host — `https:///csp` — is reported too, since RFC 9110 §4.2.1 and §4.2.2 forbid a sender to generate an `http` or `https` URI with an empty host identifier, and one naming no authority at all (`https:/csp`) fails the two schemes' own grammars. Each value is also read in the URI alphabet, as every other reference field's is: a character RFC 3986 §2 gives no place (`{`, `|`), a `%` not followed by two hex digits (§2.1), a square bracket anywhere but around an IP-literal host (§3.2.2), and a second `#` inside the fragment (§3.5).\n\nA `block-all-mixed-content` directive is reported at `info`: Mixed Content §6.1 retires it, since a user agent now blocks all mixed content it cannot upgrade, so the line changes nothing. `upgrade-insecure-requests`, which the same section keeps, is not.\n\nThe value grammars of the directives that take no source list (`sandbox`, `trusted-types`, `require-trusted-types-for`, `webrtc`) are not read."
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            CSP3,
            CSP3_2_2,
            CSP3_2_2_1,
            CSP3_2_3,
            CSP3_2_3_1,
            CSP3_3_2,
            MIXED_CONTENT_6_1,
            RFC_9110_5_6_1_1,
            RFC_9110_4_2_1,
            RFC_9110_4_2_2,
            RFC_9110_4_2_4,
            crate::violations::uri::RFC_3986_2,
            crate::violations::uri::RFC_3986_2_1,
            crate::violations::uri::RFC_3986_3_2_2,
            crate::violations::request_target::RFC_3986_3_5,
            MDN_CONTENT_SECURITY_POLICY,
        ]
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy: default-src 'self'; script-src 'nonce-abc123' https://example.com; upgrade-insecure-requests",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy:",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a directive Mixed Content retired: all mixed content is now blocked unless it can be upgraded"),
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy: default-src 'self'; block-all-mixed-content",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy: def@ult-src 'self'",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a nonce without its quotes is a host-source naming a host called nonce-abc123)"),
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy: script-src nonce-abc123",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("('wasm-eval' is no keyword; compilation is allowed by 'wasm-unsafe-eval')"),
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy: script-src 'self' 'wasm-eval'",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a trailing `;` is a zero-directive repetition the production generates)"),
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy: default-src 'self';",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(two policies on one line, each enforced: the form two field lines take once a recipient joins them)"),
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy: default-src 'self', script-src 'none'",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy: default-src 'self",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(something after a source's closing quote)"),
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy: script-src 'self''unsafe-inline'",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the other field § 3 delivers a policy in, where nothing breaking is the point)"),
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy-Report-Only: def@ult-src 'self'",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("('none' beside a source has no effect, so the CDN is allowed)"),
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy: script-src 'none' https://cdn.example",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the second script-src is ignored, so the CDN is never allowed)"),
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy: script-src 'self'; script-src https://cdn.example",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a report-uri is a URI reference, and a brace is no character one is written with)"),
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy: default-src 'self'; report-uri /csp{1}",
            },
        ]
    }
}

impl Rule for ContentSecurityPolicyValid {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // One finding per defective directive, in every policy the response
        // carries. A server may send several `Content-Security-Policy` field
        // lines and each is a policy enforced in its own right -- which is why
        // the walk below reads them all rather than stopping at the first that
        // has something wrong with it.
        let findings = || -> Vec<Violation> {
            let mut out = Vec::new();
            let Some(resp) = tx.response.as_ref() else {
                return out;
            };

            // Read as the octets the sender wrote. A `directive-name` is
            // `1*( ALPHA / DIGIT / "-" )`, so an octet outside visible US-ASCII is
            // a character the name cannot hold and the check in
            // `directive_defect` names it — where the deleted branch could only
            // say the whole policy was unreadable.
            //
            // Both fields § 3 delivers a policy in. § 3.1 and § 3.2 write the
            // identical `1#serialized-policy`, and the reason the report-only
            // field is the *worse* one to leave unread is § 3.2's own purpose:
            // it exists so a developer can deploy a policy while "monitoring
            // (but not enforcing) their effects", so a directive a browser
            // cannot parse breaks nothing, reports nothing, and is never
            // noticed. The consistency rule next door skips this field on
            // purpose — a policy that enforces nothing cannot conflict with
            // `X-Frame-Options` — but that is an argument about enforcement,
            // and nothing about enforcement bears on whether the value parses.
            // cite(CSP3 § 3.2): "Content-Security-Policy-Report-Only = 1#serialized-policy"
            for (shown, key) in POLICY_FIELDS {
                let lines = crate::helpers::headers::field_lines_as_written(&resp.headers, key);
                if lines.is_empty() {
                    continue;
                }
                // The field names no policy on any line, so there are no
                // directives in it to read: this is the whole of what is wrong
                // with it. Asked of the field and not of a line, because a line
                // holding nothing beside one holding a policy is a list of no
                // policies beside a list of one -- the comma § 5.2 would put
                // between them is the recipient's -- and that field enforces the
                // policy it names.
                if lines.iter().all(|line| {
                    crate::helpers::list::sender_list_members(line).all(|p| p.is_empty())
                }) {
                    out.push(ctx.report_with(
                        &CONTENT_SECURITY_POLICY_EMPTY,
                        // The grammar's, and not a keyword no document writes:
                        // `1#serialized-policy` is at least one policy.
                        format!(
                            "{shown} names no policy on any of its lines, and the field is `1#serialized-policy`: at least one"
                        ),
                    ));
                    continue;
                }
                for policy in lines {
                    // Policies before directives. A field line is a comma-delimited
                    // series of serialized policies, each enforced on its own, and
                    // RFC 9110 § 5.3 lets any recipient join two lines into one
                    // with a comma -- so a `;` split alone read `default-src
                    // 'self', script-src 'none'` as one directive holding an
                    // unclosed `'self',`. The cut is naive and exact: a
                    // `directive-value` admits every visible octet but `;` and
                    // `,`, so no comma is ever data inside a policy.
                    //
                    // cite(CSP3 § 2.2): "a comma-delimited series of serialized CSPs"
                    // cite(CSP3 § 2.2.2): "For each token returned by extracting header list values given Content-Security-Policy and response’s header list"
                    // cite(CSP3 § 2.3): "Directive values may contain whitespace and VCHAR characters, ; excluding ";" and ","."
                    if crate::helpers::headers::trim_ows(&policy).is_empty() {
                        continue;
                    }
                    let policies: Vec<&str> =
                        crate::helpers::list::sender_list_members(&policy).collect();

                    // A user agent skips a policy with no directives, which is the
                    // recipient's half; the sender's is § 5.6.1.1's, and the empty
                    // member is the evidence the skip erases. Once per line, since
                    // the line is where the sender put the stray comma.
                    // cite(RFC 9110 § 5.6.1.1): "In any production that uses the list construct, a sender MUST NOT generate empty list elements."
                    if policies.iter().any(|p| p.is_empty()) {
                        out.push(ctx.report_with(
                            &LIST_MEMBER_EMPTY,
                            format!(
                                "{shown} '{}' holds an empty policy, a comma with nothing on \
                             one side of it, and a sender must not generate an empty list element",
                                crate::helpers::shown::shown_in_finding(&policy)
                            ),
                        ));
                    }

                    for policy in policies.into_iter().filter(|p| !p.is_empty()) {
                        // The name each directive was first written under, lower-cased as
                        // § 2.2.1 lower-cases it before asking whether the policy already
                        // holds one. Per policy: a second policy is enforced in its own
                        // right and repeats nothing.
                        let mut first_at: Vec<(String, usize)> = Vec::new();
                        for (position, directive) in policy.split(';').enumerate() {
                            let directive = crate::helpers::headers::trim_ows(directive);
                            out.extend(self.directive_defects(shown, directive, position, ctx));
                            // A token that is not ASCII is skipped before its name is
                            // recorded, so it neither repeats nor is repeated.
                            // cite(CSP3 § 2.2.1): "If token is an empty string, or if token is not an ASCII string, continue."
                            let Some(name) = directive
                                .split_ascii_whitespace()
                                .next()
                                .filter(|_| directive.is_ascii())
                                .map(str::to_ascii_lowercase)
                            else {
                                continue;
                            };
                            match first_at.iter().find(|(seen, _)| *seen == name) {
                                Some((_, first)) => out.push(ctx.report_with(
                                    &CONTENT_SECURITY_POLICY_DIRECTIVE_DUPLICATED,
                                    format!(
                                        "{shown} names the directive '{name}' twice in one policy, \
                                         in directive {} and again in directive {}; a user agent \
                                         keeps the first and ignores the second",
                                        first + 1,
                                        position + 1
                                    ),
                                )),
                                None => {
                                    // A repeat is `_duplicated`'s, and ignored; the
                                    // first is the one a user agent would read.
                                    // cite(Mixed Content § 6.1): "It is now obsolete, because all mixed content is now blocked if it can’t be autoupgraded."
                                    if name == "block-all-mixed-content" {
                                        out.push(ctx.report_with(
                                            &CONTENT_SECURITY_POLICY_DIRECTIVE_OBSOLETE,
                                            format!(
                                                "{shown} carries block-all-mixed-content in \
                                                 directive {}, which Mixed Content retired: a \
                                                 user agent now blocks all mixed content it \
                                                 cannot upgrade, so the directive changes \
                                                 nothing and the line can be deleted",
                                                position + 1
                                            ),
                                        ));
                                    }
                                    first_at.push((name, position));
                                }
                            }
                        }
                    }
                }
            }

            out
        };
        findings()
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ContentSecurityPolicyValid;

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;
    use rstest::rstest;

    fn make_cfg() -> crate::config::Config {
        crate::test_helpers::make_test_config_with_enabled_rules(&["content_security_policy_valid"])
    }

    /// `block-all-mixed-content` is reported once per policy, in either field
    /// and in any case, and `upgrade-insecure-requests` beside it is not.
    #[rstest]
    #[case::alone(
        "content-security-policy",
        "default-src 'self'; block-all-mixed-content",
        1
    )]
    #[case::report_only("content-security-policy-report-only", "Block-All-Mixed-Content", 1)]
    #[case::repeated(
        "content-security-policy",
        "block-all-mixed-content; block-all-mixed-content",
        1
    )]
    #[case::two_policies(
        "content-security-policy",
        "block-all-mixed-content, block-all-mixed-content",
        2
    )]
    #[case::kept("content-security-policy", "upgrade-insecure-requests", 0)]
    fn a_retired_directive_is_reported_once_per_policy(
        #[case] key: &str,
        #[case] policy: &str,
        #[case] expected: usize,
    ) {
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &[(key, policy)]);
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &ContentSecurityPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
        .into_iter()
        .filter(|v| v.violation == "content_security_policy_directive_obsolete")
        .collect();
        assert_eq!(found.len(), expected, "{policy}: {found:?}");
        if let Some(v) = found.first() {
            assert!(
                v.message.contains("directive 1") || v.message.contains("directive 2"),
                "{}",
                v.message
            );
            assert!(v.message.contains("Mixed Content retired"), "{}", v.message);
        }
    }

    /// § 4.2.4 on each `report-uri` value, in both fields, and on no other
    /// directive: a source expression is no URI reference.
    #[rstest]
    #[case::password(
        "content-security-policy",
        "default-src 'self'; report-uri https://u:pw@r.example/csp",
        1
    )]
    #[case::report_only(
        "content-security-policy-report-only",
        "default-src 'self'; Report-URI //u@r.example/csp",
        1
    )]
    #[case::second_value(
        "content-security-policy",
        "report-uri /csp https://u@r.example/csp",
        1
    )]
    #[case::at_in_path(
        "content-security-policy",
        "default-src 'self'; report-uri /csp/u@x",
        0
    )]
    #[case::other_scheme("content-security-policy", "report-uri ftp://u@r.example/csp", 0)]
    #[case::other_directive("content-security-policy", "img-src https://u@img.example", 0)]
    fn a_userinfo_in_a_report_uri_is_reported(
        #[case] key: &str,
        #[case] policy: &str,
        #[case] expected: usize,
    ) {
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &[(key, policy)]);
        let v: Vec<_> = crate::test_helpers::run_rule_all(
            &ContentSecurityPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
        .into_iter()
        .filter(|v| v.violation == "uri_userinfo_forbidden")
        .collect();
        assert_eq!(v.len(), expected, "{policy}: {v:?}");
        assert!(v.iter().all(|f| !f.message.contains(":pw@")), "{v:?}");
    }

    /// The octets of each `report-uri` value, read as every other URI
    /// reference field's are: a character no URI is written with, a broken
    /// percent-encoding, a bracket outside the host, a second `#`. A source
    /// list is not read this way, since its expressions are no references.
    #[rstest]
    #[case::brace("report-uri /csp{1}", &["uri_character_forbidden"])]
    #[case::bad_percent("report-uri /csp%zz", &["percent_encoding_malformed"])]
    #[case::bracket("report-uri https://r.example/csp[1]", &["uri_bracket_forbidden"])]
    #[case::second_hash("report-uri /csp#a#b", &["uri_fragment_character_forbidden"])]
    #[case::second_value("report-uri /csp /c|sp", &["uri_character_forbidden"])]
    #[case::ip_literal("report-uri https://[::1]/csp", &[])]
    #[case::encoded("report-uri /csp%7B1%7D", &[])]
    #[case::other_directive("img-src https://img.example/{1}", &["content_security_policy_source_malformed"])]
    fn the_octets_of_a_report_uri_are_read(#[case] policy: &str, #[case] ids: &[&str]) {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-security-policy", policy)],
        );
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &ContentSecurityPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, ids, "{policy}");
    }

    /// A finding about the octets shows the reference, and a password in it
    /// is withheld there as the userinfo finding withholds it.
    #[test]
    fn an_octet_finding_withholds_the_password() {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[(
                "content-security-policy",
                "report-uri https://u:pw@r.example/c{1}",
            )],
        );
        let v = crate::test_helpers::run_rule_all(
            &ContentSecurityPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        );
        assert_eq!(v.len(), 2, "{v:?}");
        assert!(v.iter().all(|f| !f.message.contains(":pw@")), "{v:?}");
        assert!(
            v[0].message.contains("report-uri value"),
            "{}",
            v[0].message
        );
    }

    /// **Both fields § 3 delivers a policy in, and each finding names the one
    /// it read.**
    ///
    /// `Content-Security-Policy-Report-Only: def@ult-src 'self'` drew nothing,
    /// where the identical value in the enforced field is a finding — § 3.1 and
    /// § 3.2 write the same `1#serialized-policy`. The message is asserted
    /// because every arm of this rule named the enforced field or said "CSP",
    /// so a second reader through them would have named the wrong field on a
    /// true finding.
    #[rstest]
    #[case("content-security-policy", "Content-Security-Policy")]
    #[case(
        "content-security-policy-report-only",
        "Content-Security-Policy-Report-Only"
    )]
    fn a_policy_is_read_in_both_fields_that_deliver_it(#[case] key: &str, #[case] shown: &str) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[(key, "def@ult-src 'self'")]);
        let found = crate::test_helpers::run_rule(
            &ContentSecurityPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
        .unwrap_or_else(|| panic!("nothing reported for {key}"));
        assert_eq!(
            found.violation,
            "content_security_policy_directive_name_character_forbidden"
        );
        assert!(
            found.message.contains(shown),
            "a finding about {key} says {:?}, which does not name the field it read",
            found.message
        );
    }

    #[rstest]
    #[case(None, false)]
    #[case(Some("default-src 'self'"), false)]
    #[case(
        Some("script-src 'nonce-abc123' https://example.com; default-src 'none'"),
        false
    )]
    #[case(Some("upgrade-insecure-requests; default-src 'self'"), false)]
    #[case(Some(""), true)]
    fn csp_basic_cases(#[case] header: Option<&str>, #[case] expect_violation: bool) {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        if let Some(h) = header {
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&[("content-security-policy", h)]);
        }

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(v.is_some(), "expected violation for header '{:?}'", header);
        } else {
            assert!(
                v.is_none(),
                "unexpected violation for header '{:?}': {:?}",
                header,
                v
            );
        }
    }

    #[test]
    fn invalid_directive_name_reports_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "def@ult-src 'self'",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert!(v.message.contains("Invalid character"));
    }

    #[test]
    fn underscore_in_directive_name_is_violation() {
        // CSP3 `directive-name = 1*( ALPHA / DIGIT / "-" )` forbids `_`; the HTTP
        // token grammar the rule used to apply accepted it, so `default_src` (a
        // plausible typo of `default-src`) slipped through unflagged.
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "default_src 'self'",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert!(v.message.contains("Invalid character") && v.message.contains('_'));
    }

    /// `serialized-policy` brackets every directive after the first, so these
    /// three are zero-directive repetitions the grammar produces. All three
    /// were reported as an empty directive, which is one of the two readings a
    /// `;` has and the wrong one.
    #[rstest]
    #[case::trailing("default-src \'self\'; ")]
    #[case::doubled("default-src \'self\';;;script-src \'self\'")]
    #[case::spaced("default-src \'self\'; ; script-src \'self\'")]
    fn a_semicolon_the_grammar_brackets_is_not_a_finding(#[case] policy: &str) {
        let rule = ContentSecurityPolicyValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-security-policy", policy)]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        );
        assert!(v.is_none(), "{policy:?}: {v:?}");
    }

    /// **A line is a comma-delimited series of policies, and a recipient may
    /// have made it one.** RFC 9110 § 5.3 lets any recipient join two field
    /// lines with a comma, so the two policies an origin sent on two lines
    /// arrive as one. Read as one policy, the first of these drew
    /// "Unterminated single-quoted source expression ''self','". The third
    /// opens its second policy with a `;`, which is that policy's first
    /// position and not a bracketed repetition of the first policy's.
    #[rstest]
    #[case::keyword_before_comma("default-src 'self', script-src 'none'", None)]
    #[case::no_space("default-src 'self',script-src 'none'", None)]
    #[case::three("default-src 'self', img-src *, frame-ancestors 'none'", None)]
    #[case::second_opens_with_semicolon(
        "default-src 'self', ; script-src 'none'",
        Some("content_security_policy_directive_empty")
    )]
    #[case::defect_in_second(
        "default-src 'self', def@ult-src 'self'",
        Some("content_security_policy_directive_name_character_forbidden")
    )]
    fn a_line_is_read_one_policy_at_a_time(#[case] line: &str, #[case] expected: Option<&str>) {
        for key in [
            "content-security-policy",
            "content-security-policy-report-only",
        ] {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&[(key, line)]);
            let found: Vec<_> = crate::test_helpers::run_rule_all(
                &ContentSecurityPolicyValid,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &make_cfg(),
            )
            .into_iter()
            .map(|v| v.violation)
            .collect();
            assert_eq!(found, Vec::from_iter(expected), "{key}: {line:?}");
        }
    }

    /// A quoted source that closed before it ended carries both quotes, so
    /// what follows the second is the finding; one that never closed is still
    /// the delimiter's.
    #[rstest]
    #[case::closed_then_text(
        "script-src 'nonce-abc'x",
        "content_security_policy_source_trailing_character_forbidden"
    )]
    #[case::two_sources_unseparated(
        "script-src 'self''unsafe-inline'",
        "content_security_policy_source_trailing_character_forbidden"
    )]
    #[case::never_closed("script-src 'self", "content_security_policy_source_delimiter_missing")]
    fn a_quoted_source_closed_before_it_ends_is_not_unterminated(
        #[case] policy: &str,
        #[case] expected: &str,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-security-policy", policy)]);
        let found = crate::test_helpers::run_rule_all(
            &ContentSecurityPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        );
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, [expected], "{policy:?}");
    }

    /// The finding names everything after the closing quote and what a
    /// browser makes of it: the whole expression matches no keyword, so it
    /// allows nothing (WPT's CSP parsing tests: `'unsafe-inline'X` blocks the
    /// inline script it meant to allow).
    #[rstest]
    #[case::text("script-src 'unsafe-inline'X", "and 'X' follows it")]
    #[case::second_keyword("script-src 'self''unsafe-inline'", "and ''unsafe-inline'' follows it")]
    #[case::path("script-src 'self'/foo/", "and '/foo/' follows it")]
    fn the_trailing_text_and_its_cost_are_named(#[case] policy: &str, #[case] expected: &str) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-security-policy", policy)]);
        let v = crate::test_helpers::run_rule(
            &ContentSecurityPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_security_policy_valid",
            ]),
        )
        .expect("a finding");
        assert!(v.message.contains(expected), "{}", v.message);
        assert!(
            v.message.contains("allows nothing it names"),
            "{}",
            v.message
        );
    }

    fn findings_for(policy: &str) -> Vec<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-security-policy", policy)]);
        crate::test_helpers::run_rule_all(
            &ContentSecurityPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
    }

    /// The label after a `"*."` is `1*host-char`, and `*` is none: `*.*`
    /// passed as the bare wildcard (Firefox's CSP parser tests refuse
    /// `*.*:*`, and so does Chromium's host reader). The bare `*`, the
    /// wildcard before labels and a port wildcard still derive.
    #[rstest]
    #[case::two_wildcards("script-src *.*:*", true)]
    #[case::two_wildcards_bare("img-src *.*", true)]
    #[case::wildcard_inside("img-src https://*.*.example.com", true)]
    #[case::bare("img-src *", false)]
    #[case::bare_with_port("img-src *:*", false)]
    #[case::wildcard_label("img-src https://*.example.com:*", false)]
    fn a_wildcard_is_a_label_only_before_the_others(#[case] policy: &str, #[case] fires: bool) {
        let ids: Vec<_> = findings_for(policy)
            .iter()
            .map(|v| v.violation.as_str().to_string())
            .collect();
        assert_eq!(
            ids.iter()
                .any(|id| id == "content_security_policy_source_malformed"),
            fires,
            "{policy:?}: {ids:?}"
        );
    }

    /// `'none'` beside an expression that allows something has no effect, so
    /// the directive allows what the others name (CSP3 § 6.7.2.7; Firefox's
    /// CSP parser tests read `script-src 'none' test.com` as `test.com`).
    /// Beside a report-only keyword, or repeated, it still matches nothing.
    #[rstest]
    #[case::host("script-src 'none' test.com", Some("writes 'none' beside 'test.com'"))]
    #[case::after(
        "default-src * https://bar.com 'none'",
        Some("beside 2 other source expressions, the first '*'")
    )]
    #[case::inline(
        "script-src 'NONE' 'unsafe-inline'",
        Some("allows what it names rather than nothing")
    )]
    #[case::ancestors("frame-ancestors 'none' 'self'", Some("directive 'frame-ancestors'"))]
    #[case::alone("script-src 'none'", None)]
    #[case::repeated("script-src 'none' 'none' 'none'", None)]
    #[case::report_sample("script-src 'report-sample' 'none'", None)]
    #[case::report_hash("script-src-attr 'none' 'report-sha256'", None)]
    #[case::not_a_source_list("sandbox 'none' allow-scripts", None)]
    fn none_beside_a_source_that_allows_something(
        #[case] policy: &str,
        #[case] expected: Option<&str>,
    ) {
        let found = findings_for(policy);
        let hit = found
            .iter()
            .find(|v| v.violation == "content_security_policy_none_ignored");
        match expected {
            Some(text) => {
                let v = hit.unwrap_or_else(|| panic!("{policy:?}: {found:?}"));
                assert!(v.message.contains(text), "{}", v.message);
            }
            None => assert!(hit.is_none(), "{policy:?}: {found:?}"),
        }
    }

    /// A host-source with a query or fragment after it: the grammar has no
    /// place for either, but "matches nothing" was false where a path comes
    /// first, since Firefox and Chromium both drop what follows and match the
    /// rest (Firefox's CSP parser tests keep `http://www.example.com/?foo` as
    /// `http://www.example.com/`). Without a path only Firefox keeps it.
    #[rstest]
    #[case::query_after_path(
        "script-src https://example.com/app.js?v=2",
        "a path-part admits no '?', so CSP3's matching algorithm matches nothing against it, while Firefox and Chromium drop everything from the '?' on and match 'https://example.com/app.js'"
    )]
    #[case::fragment_after_root(
        "script-src http://www.example.com/#foo",
        "admits no '#', so CSP3's matching algorithm matches nothing against it, while Firefox and Chromium drop everything from the '#' on and match 'http://www.example.com/'"
    )]
    #[case::query_after_host(
        "script-src http://www.example.com?foo=bar",
        "a host-source admits no '?', so CSP3's matching algorithm and Chromium match nothing against it, while Firefox drops everything from the '?' on and matches 'http://www.example.com'"
    )]
    #[case::query_after_port(
        "script-src http://www.example.com:8888?foo",
        "and matches 'http://www.example.com:8888'"
    )]
    #[case::not_a_host_before_it(
        "script-src exa'mple.com?x",
        "it is neither a host-source nor a scheme-source, so a user agent matches nothing against it"
    )]
    fn a_query_or_fragment_says_whose_reading_drops_it(
        #[case] policy: &str,
        #[case] expected: &str,
    ) {
        let found = findings_for(policy);
        let v = found
            .iter()
            .find(|v| v.violation == "content_security_policy_source_malformed")
            .unwrap_or_else(|| panic!("{policy:?}: {found:?}"));
        assert!(v.message.contains(expected), "{}", v.message);
    }

    /// A stray comma is an empty element of `1#serialized-policy`, which a
    /// user agent skips and a sender must not write. A line of nothing but
    /// commas names no policy, which is the entry for an empty field.
    #[rstest]
    #[case::trailing("default-src 'self',", "list_member_empty")]
    #[case::leading(", default-src 'self'", "list_member_empty")]
    #[case::doubled("default-src 'self',, script-src 'none'", "list_member_empty")]
    #[case::only_commas(" , ,", "content_security_policy_empty")]
    fn an_empty_policy_in_the_list(#[case] line: &str, #[case] expected: &str) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-security-policy", line)]);
        let found = crate::test_helpers::run_rule_all(
            &ContentSecurityPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        );
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            [expected],
            "{line:?}"
        );
        if expected == "list_member_empty" {
            assert_eq!(
                found[0].message,
                format!(
                    "Content-Security-Policy '{line}' holds an empty policy, a comma with \
                     nothing on one side of it, and a sender must not generate an empty list element"
                )
            );
        }
    }

    /// The one position the production does not bracket.
    #[test]
    fn a_policy_that_opens_with_a_semicolon_names_no_first_directive() {
        let rule = ContentSecurityPolicyValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "; default-src 'self'",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
        .expect("a finding");
        assert_eq!(v.violation, "content_security_policy_directive_empty");
    }

    #[test]
    fn unterminated_single_quote_is_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "default-src 'self",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert!(v.message.contains("Unterminated"));
    }

    #[test]
    fn empty_single_quoted_keyword_is_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "default-src ''",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert!(v.message.contains("Empty single-quoted"));
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "content_security_policy_valid");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    #[test]
    fn an_obs_text_octet_in_a_directive_name_is_named() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let bad = HeaderValue::from_bytes(&[0xff]).unwrap();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut headers = crate::test_helpers::make_headers_from_pairs(&[]);
        headers.insert("content-security-policy", bad);
        tx.response.as_mut().unwrap().headers = headers;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert_eq!(
            v.message,
            "Invalid character 0xFF in Content-Security-Policy directive-name '\u{ff}', in directive 1 of its policy"
        );
    }

    #[test]
    fn empty_nonce_reports_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src nonce-",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert_eq!(v.violation, "content_security_policy_host_source_ambiguous");
        assert!(v.message.contains("and its value"), "{}", v.message);
    }

    #[test]
    fn empty_hash_reports_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src sha256-",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert_eq!(v.violation, "content_security_policy_host_source_ambiguous");
        assert!(v.message.contains("and its value"), "{}", v.message);
    }

    /// **Every source expression the policy names is answered, in every
    /// directive, on every line.** A `serialized-source-list` is written one
    /// `source-expression` per position and a policy one directive per `;`, so
    /// a response carrying four unresolvable sources across two directives and
    /// two lines is four things to correct — and a walk that returned at the
    /// first of them named one.
    #[test]
    fn every_defective_source_is_reported_across_directives_and_lines() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src 'nonce-' 'sha256-'; img-src nonce-abc",
        )]);
        headers.append(
            "content-security-policy",
            HeaderValue::from_static("def@ult-src 'unterminated"),
        );
        tx.response.as_mut().unwrap().headers = headers;

        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        // Two empty values in one directive: the walk did not end at the first.
        assert_eq!(
            ids.iter()
                .filter(|i| **i == "content_security_policy_base64_value_empty")
                .count(),
            2,
            "{ids:?}"
        );
        // A second directive, behind the first, and a second field line behind
        // the whole policy.
        assert!(
            ids.contains(&"content_security_policy_host_source_ambiguous"),
            "{ids:?}"
        );
        assert!(
            ids.contains(&"content_security_policy_directive_name_character_forbidden"),
            "the second field line is read too: {ids:?}"
        );
    }

    #[test]
    fn multiple_header_fields_with_one_invalid_reports_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "default-src 'self'",
        )]);
        headers.append(
            "content-security-policy",
            HeaderValue::from_static("def@ult-src 'self'"),
        );
        tx.response.as_mut().unwrap().headers = headers;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert!(v.message.contains("Invalid character"));
    }

    #[test]
    fn scope_and_id_are_expected() {
        let rule = ContentSecurityPolicyValid;
        assert_eq!(rule.id(), "content_security_policy_valid");
        assert!(rule.needs_response());
    }

    #[test]
    fn whitespace_only_header_is_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-security-policy", "   ")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert!(
            v.message.contains("names no policy on any of its lines"),
            "{}",
            v.message
        );
    }

    /// An unquoted keyword is told the keyword it spells and to quote it; a
    /// host that merely contains a keyword's letters is a host.
    #[rstest]
    #[case("script-src self", Some("spelled like the keyword 'self', it is missing the single quotes a keyword source is written with: write 'self'"))]
    #[case("script-src UNSAFE-INLINE", Some("write 'unsafe-inline'"))]
    #[case("img-src self.example.com", None)]
    #[case("img-src https://self", None)]
    fn an_unquoted_keyword_is_told_to_quote_it(#[case] policy: &str, #[case] said: Option<&str>) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-security-policy", policy)],
        );
        tx.request.uri = "https://example.com/".into();
        let found = crate::test_helpers::run_rule_all(
            &ContentSecurityPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_security_policy_valid",
            ]),
        );
        match said {
            Some(said) => {
                assert_eq!(found.len(), 1, "{policy}: {found:?}");
                assert!(found[0].message.ends_with(said), "{}", found[0].message);
            }
            None => assert!(found.is_empty(), "{policy}: {found:?}"),
        }
    }

    /// The source-expression half, each shape pinned to the entry it draws. The
    /// quoted nonce and hash rows are the point: one `base64-value` production
    /// is carried by both, so a nonce with no nonce in it and a `sha384-` with
    /// no digest after it are one defect and one id.
    #[rstest]
    #[case(
        "script-src 'nonce-abc",
        "content_security_policy_source_delimiter_missing"
    )]
    // Unquoted and spelled like a nonce or hash: a host-source where
    // `host-char` derives it, the grammar's where nothing does.
    #[case(
        "script-src nonce-abc",
        "content_security_policy_host_source_ambiguous"
    )]
    #[case(
        "script-src sha256-abc",
        "content_security_policy_host_source_ambiguous"
    )]
    #[case(
        "img-src nonce-cdn.example.com:443/a",
        "content_security_policy_host_source_ambiguous"
    )]
    #[case(
        "script-src nonce-abc:",
        "content_security_policy_host_source_ambiguous"
    )]
    #[case(
        "script-src sha256-abc+def=",
        "content_security_policy_source_delimiter_missing"
    )]
    #[case(
        "script-src nonce-ab_c",
        "content_security_policy_source_delimiter_missing"
    )]
    #[case(
        "script-src nonce-a..b",
        "content_security_policy_source_delimiter_missing"
    )]
    #[case("script-src ''", "content_security_policy_source_empty")]
    #[case("script-src 'nonce-'", "content_security_policy_base64_value_empty")]
    #[case("script-src 'sha384-'", "content_security_policy_base64_value_empty")]
    #[case("script-src nonce-", "content_security_policy_host_source_ambiguous")]
    #[case("script-src sha512-", "content_security_policy_host_source_ambiguous")]
    // A keyword with its quotes left off is the same reading: a host-source
    // naming a host called `self`, whatever the case it is written in.
    #[case("script-src self", "content_security_policy_host_source_ambiguous")]
    #[case(
        "script-src 'self' unsafe-inline",
        "content_security_policy_host_source_ambiguous"
    )]
    #[case("object-src none", "content_security_policy_host_source_ambiguous")]
    #[case(
        "frame-ancestors Self",
        "content_security_policy_host_source_ambiguous"
    )]
    #[case(
        "script-src 'nonce-a\u{a0}b'",
        "content_security_policy_base64_value_malformed"
    )]
    // ABNF's quoted strings fold case, so this is a nonce-source naming no
    // value; and a digest is the nonce's `base64-value`.
    #[case("script-src 'NONCE-'", "content_security_policy_base64_value_empty")]
    #[case(
        "script-src 'sha256-ab!c'",
        "content_security_policy_base64_value_malformed"
    )]
    // No alternative derives these, so a user agent matches nothing.
    #[case(
        "script-src 'self' 'unsafe-eval' 'wasm-eval'",
        "content_security_policy_source_malformed"
    )]
    #[case("default-src 'slef'", "content_security_policy_source_malformed")]
    #[case("script-src x'self'", "content_security_policy_source_malformed")]
    #[case("img-src exa'mple.com", "content_security_policy_source_malformed")]
    #[case("img-src a!b.example", "content_security_policy_source_malformed")]
    #[case("img-src *example.com", "content_security_policy_source_malformed")]
    #[case("img-src https://", "content_security_policy_source_malformed")]
    #[case("img-src /images", "content_security_policy_source_malformed")]
    #[case("frame-ancestors 'any'", "content_security_policy_source_malformed")]
    // `ancestor-source`'s one quoted source is `'self'`.
    #[case(
        "frame-ancestors 'unsafe-inline'",
        "content_security_policy_source_malformed"
    )]
    #[case(
        "frame-ancestors 'nonce-abc'",
        "content_security_policy_source_malformed"
    )]
    fn the_source_expression_findings_name_their_entries(#[case] policy: &str, #[case] id: &str) {
        let rule = ContentSecurityPolicyValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_octet_pairs(
            &[("content-security-policy", policy.as_bytes())],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
        .expect("a finding");
        assert_eq!(v.violation, id, "{policy:?}");
    }

    /// A nonce is read against `base64-value`, so every octet outside the
    /// alphabet is refused alike and named. `char::is_whitespace` stood here
    /// and answered for %xA0 and %x85 only, calling them whitespace.
    #[rstest]
    #[case::nbsp(b"script-src 'nonce-ab\xa0c'", Some("0xA0"))]
    #[case::nel(b"script-src 'nonce-ab\x85c'", Some("0x85"))]
    #[case::currency(b"script-src 'nonce-ab\xa4c'", Some("0xA4"))]
    #[case::ascii(b"script-src 'nonce-ab!c'", Some("'!'"))]
    #[case::inner_padding(b"script-src 'nonce-ab=c'", Some("'='"))]
    #[case::three_pads(b"script-src 'nonce-abc==='", Some("3 '='"))]
    #[case::padding_alone(b"script-src 'nonce-=='", Some("padding alone"))]
    #[case::conforming(b"script-src 'nonce-YWJj+/-_=='", None)]
    fn a_nonce_is_read_against_base64_value(#[case] policy: &[u8], #[case] named: Option<&str>) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_octet_pairs(
            &[("content-security-policy", policy)],
        );
        let found = crate::test_helpers::run_rule_all(
            &ContentSecurityPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        );
        match named {
            Some(named) => {
                let [v] = found.as_slice() else {
                    panic!("{policy:?} -> {found:?}")
                };
                assert_eq!(
                    v.violation,
                    "content_security_policy_base64_value_malformed"
                );
                assert!(v.message.contains(named), "{}", v.message);
            }
            None => assert!(found.is_empty(), "{policy:?} -> {found:?}"),
        }
    }

    /// A field naming no policy is asked of the field, not of a line: an empty
    /// line beside a policy is a list of no policies beside a list of one, and
    /// the field enforces the one. A line of commas beside it wrote its empty
    /// policies itself; a field empty on every line is one finding.
    #[rstest]
    #[case::empty_line_after(&["default-src 'self'", ""], &[])]
    #[case::empty_line_before(&["", "default-src 'self'"], &[])]
    #[case::commas_beside_a_policy(&["default-src 'self'", ","], &["list_member_empty"])]
    #[case::every_line_empty(&["", " "], &["content_security_policy_empty"])]
    fn the_empty_field_is_asked_of_every_line(#[case] lines: &[&str], #[case] expected: &[&str]) {
        let rule = ContentSecurityPolicyValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(
            &lines
                .iter()
                .map(|l| ("content-security-policy", *l))
                .collect::<Vec<_>>(),
        );
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, expected, "{lines:?}");
    }

    /// § 2.2.1 skips a directive whose lower-cased name the policy already
    /// holds, one policy at a time: a repeat on a second line or past a comma
    /// is a second policy, and a token that is not ASCII is skipped before its
    /// name is recorded, so it neither repeats nor is repeated.
    #[rstest]
    #[case::twice(&["script-src 'self'; script-src https://cdn.example"], &["in directive 1 and again in directive 2"])]
    #[case::case_folded(&["Script-Src 'self'; img-src *; SCRIPT-SRC 'none'"], &["'script-src' twice"])]
    #[case::three_times(&["img-src a; img-src b; img-src c"], &["directive 1 and again in directive 2", "directive 1 and again in directive 3"])]
    #[case::bare_names(&["upgrade-insecure-requests; upgrade-insecure-requests"], &["'upgrade-insecure-requests'"])]
    #[case::after_an_empty_directive(&["img-src a;; img-src b"], &["directive 1 and again in directive 3"])]
    #[case::two_lines(&["script-src 'self'", "script-src https://cdn.example"], &[])]
    #[case::two_comma_policies(&["script-src 'self', script-src https://cdn.example"], &[])]
    #[case::prefix_is_another_name(&["script-src a; script-src-elem b"], &[])]
    #[case::first_not_ascii(&["script-src 'nonce-ab\u{a4}c'; script-src 'self'"], &[])]
    #[case::second_not_ascii(&["script-src 'self'; script-src 'nonce-ab\u{a4}c'"], &[])]
    fn a_directive_written_twice_in_one_policy(#[case] lines: &[&str], #[case] named: &[&str]) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_octet_pairs(
            &lines
                .iter()
                .map(|l| ("content-security-policy", l.as_bytes()))
                .collect::<Vec<_>>(),
        );
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &ContentSecurityPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
        .into_iter()
        .filter(|v| v.violation == "content_security_policy_directive_duplicated")
        .collect();
        assert_eq!(found.len(), named.len(), "{lines:?} -> {found:?}");
        for (v, named) in found.iter().zip(named) {
            assert!(v.message.contains(named), "{}", v.message);
        }
    }

    /// The three entries this half of the rule reports, each pinned to its id.
    #[rstest]
    #[case::blank("", "content_security_policy_empty")]
    #[case::leading_semicolon("; default-src 'self'", "content_security_policy_directive_empty")]
    #[case::underscore(
        "default_src 'self'",
        "content_security_policy_directive_name_character_forbidden"
    )]
    fn the_policy_level_findings_name_their_entries(#[case] policy: &str, #[case] id: &str) {
        let rule = ContentSecurityPolicyValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-security-policy", policy)]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
        .expect("a finding");
        assert_eq!(v.violation, id, "{policy:?}");
    }

    #[test]
    fn nonce_with_whitespace_is_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src nonce-abc def",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert_eq!(v.violation, "content_security_policy_host_source_ambiguous");
    }

    #[test]
    fn quoted_nonce_with_whitespace_is_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src 'nonce-abc def'",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert!(v.message.contains("Invalid nonce value") || v.message.contains("Unterminated"));
    }

    #[test]
    fn quoted_empty_nonce_reports_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src 'nonce-'",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert!(v.message.contains("Empty nonce value"));
    }

    #[test]
    fn unquoted_hash_reports_single_quoted_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src sha256-abc",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert_eq!(v.violation, "content_security_policy_host_source_ambiguous");
    }

    #[test]
    fn quoted_empty_hash_reports_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src 'sha256-'",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert!(v.message.contains("Empty hash value"));
    }

    #[test]
    fn unquoted_sha384_reports_single_quoted_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src sha384-abc",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert_eq!(v.violation, "content_security_policy_host_source_ambiguous");
    }

    #[test]
    fn quoted_sha512_empty_hash_reports_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src 'sha512-'",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert!(v.message.contains("Empty hash value"));
    }

    #[test]
    fn unquoted_sha512_reports_single_quoted_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src sha512-abc",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert_eq!(v.violation, "content_security_policy_host_source_ambiguous");
    }

    #[test]
    fn quoted_hash_is_accepted() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src 'sha256-abc' https://example.com",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none(), "unexpected violation: {:?}", v);
    }

    #[test]
    fn quoted_sha384_is_accepted() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src 'sha384-abc' https://example.com",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none(), "unexpected violation: {:?}", v);
    }

    #[test]
    fn quoted_sha512_is_accepted() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src 'sha512-abc' https://example.com",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none(), "unexpected violation: {:?}", v);
    }

    #[test]
    fn quoted_nonce_and_hashes_accepted() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src 'nonce-abc' 'sha256-abc' 'sha384-abc' 'sha512-abc' default-src 'self'",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none(), "unexpected violation: {:?}", v);
    }

    #[test]
    fn quoted_sha384_empty_hash_reports_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src 'sha384-'",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert!(v.message.contains("Empty hash value"));
    }

    #[test]
    fn unquoted_sha384_empty_hash_reports_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src sha384-",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert_eq!(v.violation, "content_security_policy_host_source_ambiguous");
        assert!(v.message.contains("and its value"), "{}", v.message);
    }

    #[test]
    fn unquoted_sha512_empty_hash_reports_violation() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src sha512-",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap();
        assert_eq!(v.violation, "content_security_policy_host_source_ambiguous");
        assert!(v.message.contains("and its value"), "{}", v.message);
    }

    #[test]
    fn response_absent_returns_none() {
        let rule = ContentSecurityPolicyValid;
        let cfg = make_cfg();
        let tx = crate::test_helpers::make_test_transaction();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    /// The number a directive-name finding prints is the directive's, counted
    /// from one: `b@d` in the third directive used to read "at position 2",
    /// and a reader counting characters took that to be the `d`.
    #[test]
    fn a_directive_name_finding_counts_directives_from_one() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-security-policy",
            "script-src 'self'; img-src 'self'; b@d 'self'",
        )]);
        let all = crate::test_helpers::run_rule_all(
            &ContentSecurityPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        );
        let messages: Vec<&str> = all.iter().map(|v| v.message.as_str()).collect();
        assert_eq!(
            messages,
            ["Invalid character '@' in Content-Security-Policy directive-name 'b@d', in directive 3 of its policy"]
        );
    }

    /// **Every alternative `source-expression` has, read as one.** Each of
    /// these derives (the keywords and the nonce and hash prefixes in any
    /// case, since ABNF's quoted strings fold it), and the last five are
    /// values of directives that take no source list, where a quoted word or a
    /// bare path is that directive's own grammar.
    #[rstest]
    #[case("default-src 'none'")]
    #[case("default-src *")]
    #[case("img-src *.example.com example.com. https: data: blob:")]
    #[case("connect-src https://*.example.com:* wss://ws.example.com:443/a/b%20c")]
    #[case("connect-src localhost:8080 127.0.0.1")]
    #[case("script-src 'NONCE-abc' 'SHA256-abc=' 'Wasm-Unsafe-Eval' 'inline-speculation-rules'")]
    #[case("script-src 'strict-dynamic' 'report-sample' 'unsafe-hashes' 'report-sha256'")]
    #[case("frame-ancestors 'self' https://a.example")]
    #[case("require-trusted-types-for 'script'")]
    #[case("trusted-types one 'allow-duplicates'")]
    #[case("report-uri /csp-report")]
    #[case("sandbox allow-scripts")]
    #[case("webrtc 'allow'")]
    fn a_source_every_alternative_derives_draws_nothing(#[case] policy: &str) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-security-policy", policy)]);
        let found = crate::test_helpers::run_rule_all(
            &ContentSecurityPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        );
        assert!(found.is_empty(), "{policy:?}: {found:?}");
    }

    /// § 4.2.1 and § 4.2.2 on each `report-uri` value, beside § 4.2.4: an
    /// `http` or `https` reference naming no host is reported, in whichever
    /// position of the list it stands; a network-path reference with a host,
    /// another scheme and a source expression in another directive are not.
    #[rstest]
    #[case::https("default-src 'self'; report-uri https:///csp", 1)]
    #[case::second_value("report-uri /csp http:///csp", 1)]
    #[case::network_path("report-uri //r.example/csp", 0)]
    #[case::network_path_no_host("report-uri ///csp", 1)]
    #[case::other_scheme("report-uri ftp:///csp", 0)]
    #[case::other_directive("img-src https:///x", 0)]
    fn an_empty_host_in_a_report_uri_is_reported(#[case] policy: &str, #[case] expected: usize) {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-security-policy", policy)],
        );
        let v: Vec<_> = crate::test_helpers::run_rule_all(
            &ContentSecurityPolicyValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
        .into_iter()
        .filter(|v| v.violation == "uri_host_empty")
        .collect();
        assert_eq!(v.len(), expected, "{policy}: {v:?}");
    }
}
