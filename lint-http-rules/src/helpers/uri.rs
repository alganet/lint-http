// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! The characters a URI is composed from — the alphabet question, asked of a
//! whole value rather than of any one component.
//!
//! **§ 2.2 is why this is a module of its own and not a clause inside each
//! component's validator.** A component rule never names `reserved` or
//! `gen-delims` directly: it lists the characters it admits, one at a time, so
//! `pchar` takes `:` and `@` and `IPvFuture` takes `:` and no production but a
//! question asked of the *whole* URI takes all seven. The two sets those
//! component alphabets are built from — [`is_unreserved`] and [`is_sub_delim`]
//! — live here for the same reason and are read by five sites between them,
//! each adding its own line to the pair. Count what a caller shares, not what
//! it wraps: these two were written out character for character at four sites
//! while the function one of them was wrapped in had a single caller.
//!
//! **Nothing here trims, and the modules that do never use `str::trim`.** A
//! value reaching a URI reader carries one `char` per octet, so `%xA0` is in
//! hand where a UTF-8 decode would have had U+00A0 — and `str::trim` removes
//! the second. A `Location`, an `Origin` or a request-target with an `obs-text`
//! octet at its edge would then arrive *shorter than the sender wrote it* and
//! be pronounced valid, when the octet is exactly what no character in this
//! alphabet admits. `SP` and `HTAB` are the only whitespace a field value may
//! carry beside its content, and `headers::trim_ows` is exactly them.
//!
//! The productions built on this alphabet each have their own module:
//! [`super::scheme`], [`super::authority`], [`super::origin`],
//! [`super::request_target`], [`super::reference`] and
//! [`super::percent_encoding`].

/// The first character of `s` that no `URI-reference` admits, or `None` when
/// every character is one a URI may be written with.
///
/// The set is the union of `unreserved`, `gen-delims` and `sub-delims` plus the
/// `"%"` that opens a `pct-encoded` triplet — every terminal reachable from
/// `URI-reference`, since each component rule of the generic syntax lists a
/// subset of those characters and nothing outside them. So this answers only the
/// *alphabet* question; whether a character sits where its component allows it,
/// and whether a `%` is followed by two `HEXDIG`, are
/// [`super::percent_encoding::check_percent_encoding`]'s and the component rules' questions.
///
/// Deliberately narrower than "is this visible US-ASCII": `<`, `>`, `"`, `{`,
/// `}`, `|`, `\`, `^`, `` ` `` and SP are all VCHAR or SP and none of them is a
/// URI character. Every octet outside the set has to be percent-encoded before
/// the URI is formed, which is what makes the finding actionable.
// cite(RFC 3986 § 2): "A URI is composed from a limited set of characters consisting of digits, letters, and a few graphic symbols."
// cite(RFC 3986 § 2.1): "A percent-encoding mechanism is used to represent a data octet in a component when that octet's corresponding character is outside the allowed set or is being used as a delimiter of, or within, the component."
// cite(RFC 3986 § 2.2): "A component's ABNF syntax rule will not use the reserved or gen-delims rule names directly; instead, each syntax rule lists the characters allowed within that component (i.e., not delimiting it), and any of those characters that are also in the reserved set are "reserved" for use as subcomponent delimiters within the component."
pub fn find_non_uri_char(s: &str) -> Option<char> {
    s.chars().find(|&c| !is_uri_char(c))
}

/// The first `[` or `]` a `URI-reference` writes past its authority, where no
/// component admits either.
///
/// The one question [`find_non_uri_char`]'s union cannot answer for these two:
/// both are `gen-delims`, so they pass the alphabet, and the host is the one
/// component that takes them. Everything after the authority — or the whole
/// reference, when it has none — is a path, a query or a fragment, and
/// `pchar`, `query` and `fragment` list neither. What sits inside the authority
/// is the host readers' to judge, a bracket outside an IP literal included.
///
/// A scheme is recognised only where it is one: a first segment holding a colon
/// is not a relative-path reference either, but that is the scheme's finding,
/// and reading it as no scheme keeps the brackets after it in view.
///
/// A request target is not a `URI-reference`: its authority-form is all host,
/// so a caller reading one asks [`find_bracket`] of the path and query its
/// form carries instead.
// cite(RFC 3986 § 3.2.2): "This is the only place where square bracket characters are allowed in the URI syntax."
// cite(RFC 3986 § 3.3, label: pchar): "pchar         = unreserved / pct-encoded / sub-delims / ":" / "@""
// cite(RFC 3986 § 3.4, label: query): "query       = *( pchar / "/" / "?" )"
// cite(RFC 3986 § 3.5, label: fragment): "fragment    = *( pchar / "/" / "?" )"
// cite(RFC 3986 § 3.2): "The authority component is preceded by a double slash ("//") and is terminated by the next slash ("/"), question mark ("?"), or number sign ("#") character, or by the end of the URI."
pub fn find_bracket_outside_authority(reference: &str) -> Option<char> {
    let authority = authority_span(reference).unwrap_or(0..0);
    reference
        .char_indices()
        .find(|&(i, c)| matches!(c, '[' | ']') && !authority.contains(&i))
        .map(|(_, c)| c)
}

/// Whether a reference's fragment holds a `#` of its own.
///
/// The first `#` begins the fragment wherever it stands, since the authority,
/// the path and the query each end at one, and `fragment` lists `pchar`, `/`
/// and `?` and no `#`. So a second `#` is data its component does not list,
/// written `%23`. The URL Standard leaves it unencoded in a fragment, so a
/// browser following the reference keeps it; what is reported is the writing.
// cite(RFC 3986 § 3.5, label: fragment): "fragment    = *( pchar / "/" / "?" )"
// cite(RFC 3986 § 3.5): "A fragment identifier component is indicated by the presence of a number sign ("#") character and terminated by the end of the URI."
pub fn fragment_holds_hash(reference: &str) -> bool {
    reference
        .split_once('#')
        .is_some_and(|(_, fragment)| fragment.contains('#'))
}

/// What a URI reference written in a field value holds that its octets
/// refuse: a character no URI is written with, a `%` that opens no triplet, a
/// square bracket past the authority, or a `#` inside the fragment.
///
/// **The four readings the reference fields share, in the order they ask.**
/// `Location`, `Link`, `Referer`, `Content-Location` and the request target
/// each ask them inline with sentences of their own; a reader that splits URLs
/// out of a field of another kind (a CSP `report-uri`, a `Reporting-Endpoints`
/// member) asks them here, so the readings are not copied a fifth time.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ReferenceOctetDefect<'a> {
    /// A character outside `unreserved`, `gen-delims`, `sub-delims` and `%`.
    Character(char),
    /// A `%` that opens no `pct-encoded` triplet.
    PercentEncoding(super::percent_encoding::PercentEncodingDefect<'a>),
    /// `[` or `]` past the authority.
    Bracket(char),
    /// A second `#`, inside the fragment.
    FragmentHash,
}

/// The first [`ReferenceOctetDefect`] a reference holds, asked in that order,
/// since each later question reads octets an earlier one may have condemned.
pub fn reference_octet_defect(reference: &str) -> Option<ReferenceOctetDefect<'_>> {
    if let Some(c) = find_non_uri_char(reference) {
        return Some(ReferenceOctetDefect::Character(c));
    }
    if let Some(d) = super::percent_encoding::percent_encoding_defect(reference) {
        return Some(ReferenceOctetDefect::PercentEncoding(d));
    }
    if let Some(c) = find_bracket_outside_authority(reference) {
        return Some(ReferenceOctetDefect::Bracket(c));
    }
    fragment_holds_hash(reference).then_some(ReferenceOctetDefect::FragmentHash)
}

impl ReferenceOctetDefect<'_> {
    /// The sentence, naming what the reader calls the reference, with the
    /// password half of any userinfo withheld.
    pub fn message(&self, subject: &str, reference: &str) -> String {
        let withheld = super::authority::reference_password_withheld(reference);
        let shown = super::shown::shown_in_finding(withheld.as_deref().unwrap_or(reference));
        match self {
            Self::Character(c) => format!(
                "{subject} '{shown}' holds {}, which is no character a URI is written with: percent-encode it",
                super::shown::describe_char(*c)
            ),
            Self::PercentEncoding(d) => format!("{subject} '{shown}': {}", d.message()),
            Self::Bracket(c) => format!(
                "{subject} '{shown}' holds {} in its path, query or fragment, where a square bracket is data: the URI syntax allows one only around an IP-literal host, so anywhere else it is percent-encoded, as '%{:02X}'",
                super::shown::describe_char(*c),
                *c as u32
            ),
            Self::FragmentHash => format!(
                "{subject} '{shown}' holds a second '#' inside its fragment: the fragment begins at the first '#', and `fragment = *( pchar / \"/\" / \"?\" )` lists no '#', so one meant as data is percent-encoded, as '%23'"
            ),
        }
    }
}

/// The byte range of the authority a reference writes after its `//`, or
/// `None` when it writes none.
///
/// The span [`find_bracket_outside_authority`] reads the brackets around, and
/// public because the WHATWG URL Standard draws the same line for a URL string:
/// its host is the one place it admits them too, and its path, query and
/// fragment strings are URL units, which neither bracket is.
pub fn authority_span(reference: &str) -> Option<std::ops::Range<usize>> {
    let start = match super::scheme::scheme_prefix(reference) {
        Some(scheme) if super::scheme::validate_scheme_name(scheme).is_ok() => scheme.len() + 1,
        _ => 0,
    };
    let from = start + 2;
    let authority_on = reference[start..].strip_prefix("//")?;
    Some(
        from..from
            + authority_on
                .find(['/', '?', '#'])
                .unwrap_or(authority_on.len()),
    )
}

/// The first `[` or `]` in `s`, which a caller has already cut down to the
/// components after the authority.
pub fn find_bracket(s: &str) -> Option<char> {
    s.chars().find(|c| matches!(c, '[' | ']'))
}

/// The component, `"path"` or `"query"`, in which a browser's URL parser
/// leaves `c` as the page wrote it, where `c`'s first appearance in
/// `path_and_query` sits in one; `None` where the parser percent-encodes it
/// there.
///
/// A request a browser sends carries the URL its page or script wrote, run
/// through the URL Standard's parser, and the parser percent-encodes only the
/// code points its component's set holds. Neither set holds `[`, `]` or `|`,
/// and the query's leaves `^`, `` ` ``, `{`, `}` and `\` too (a `\` in a
/// special URL's path is read as `/`). So a finding about one of those in a
/// browser's request is about the URL as it was written, and its repair is
/// made there.
// cite(URL § 1.3): "The query percent-encode set is a percent-encode set consisting of the C0 control percent-encode set and U+0020 SPACE"
// cite(URL § 1.3): "The path percent-encode set is a percent-encode set consisting of the query percent-encode set and U+003F (?), U+005E (^), U+0060 (`), U+007B ({), and U+007D (})."
pub fn left_raw_by_a_browser(path_and_query: &str, c: char) -> Option<&'static str> {
    let at = path_and_query.find(c)?;
    let in_query = path_and_query.find('?').is_some_and(|q| q < at);
    match (in_query, c) {
        (_, '[' | ']' | '|') => Some(if in_query { "query" } else { "path" }),
        (true, '^' | '`' | '{' | '}' | '\\') => Some("query"),
        _ => None,
    }
}

/// The sentence a finding about `c` in `uri` closes with where a browser sends
/// `c` as its page wrote it: the parser leaves it raw in that component, so a
/// browser's request carries it however the browser behaves, and the encoding
/// belongs to whoever wrote the URL. Empty for a character the parser
/// encodes, or for a URI with no path or query.
pub fn where_a_browser_left_it(uri: &str, c: char) -> String {
    crate::helpers::request_target::extract_path_and_query_from_request_target(uri)
        .as_deref()
        .and_then(|pq| left_raw_by_a_browser(pq, c))
        .map(|component| {
            format!(
                ". A browser's URL parser leaves it raw in a {component}, the URL Standard's \
                 {component} percent-encode set not holding it, so it is encoded where the URL \
                 is written"
            )
        })
        .unwrap_or_default()
}

/// Whether `c` is in RFC 3986's `unreserved` set.
///
/// One of the two character sets RFC 3986 builds its general component
/// alphabets out of. Five of its productions name the pair and then add
/// something different beside it — `userinfo`, `IPvFuture`, `reg-name`,
/// `segment-nz-nc`, `pchar` — which is why this is a predicate and not a
/// transcription per site: the set is the shared answer and the divergence is
/// each caller's own line. Five sites in this crate read it (`reg-name`,
/// `pchar`, `IPvFuture`, the URI-wide alphabet, and [`super::percent_encoding::decode_unreserved`], which
/// asks it of a decoded octet rather than of a written character).
// cite(RFC 3986 § 2.3): "unreserved  = ALPHA / DIGIT / "-" / "." / "_" / "~""
pub fn is_unreserved(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~')
}

/// Whether `c` is in RFC 3986's `sub-delims` set.
///
/// The other of the two, and it never travels alone: every component rule of
/// the generic syntax that names this set names [`is_unreserved`]'s beside it.
/// The one place `sub-delims` appears without it is `reserved = gen-delims /
/// sub-delims`, which is a set definition rather than a component's alphabet —
/// and §2.2 says a component rule never names *that* one at all. Four sites in
/// this crate read it, one fewer than its partner, because a decoder asks which
/// octets it may write out and no `sub-delims` octet is one of them.
// cite(RFC 3986 § 2.2): "sub-delims  = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "=""
pub fn is_sub_delim(c: char) -> bool {
    matches!(
        c,
        '!' | '$' | '&' | '\'' | '(' | ')' | '*' | '+' | ',' | ';' | '='
    )
}

/// Whether `c` is one of the characters a URI is composed from.
///
/// `gen-delims` stays written out here because this is the only reading in the
/// tree that wants it: §2.2 says a component rule never names the set directly,
/// so a *component* alphabet borrows characters from it one at a time — `pchar`
/// takes `:` and `@`, `IPvFuture` takes `:` — and only a question asked of the
/// whole URI takes all seven.
// cite(RFC 3986 § 2.2): "gen-delims  = ":" / "/" / "?" / "#" / "[" / "]" / "@""
// cite(RFC 3986 § 2.2): "A component's ABNF syntax rule will not use the reserved or gen-delims rule names directly; instead, each syntax rule lists the characters allowed within that component (i.e., not delimiting it), and any of those characters that are also in the reserved set are "reserved" for use as subcomponent delimiters within the component."
// cite(RFC 3986 § 2.1): "pct-encoded = "%" HEXDIG HEXDIG"
fn is_uri_char(c: char) -> bool {
    is_unreserved(c)
        || is_sub_delim(c)
        || matches!(c, ':' | '/' | '?' | '#' | '[' | ']' | '@')
        || c == '%'
}

#[cfg(test)]
mod tests {
    use crate::helpers::authority::validate_uri_host;

    /// Both sets, spelled out from the productions rather than composed from the
    /// predicates, and asserted over the whole US-ASCII range — four component
    /// alphabets and one decoder now rest on these two functions, so a character
    /// added or dropped here is added or dropped in all five.
    #[test]
    fn the_two_character_sets_are_what_their_productions_print() {
        // unreserved  = ALPHA / DIGIT / "-" / "." / "_" / "~"
        let unreserved: Vec<char> = ('a'..='z')
            .chain('A'..='Z')
            .chain('0'..='9')
            .chain("-._~".chars())
            .collect();
        // sub-delims  = "!" / "$" / "&" / "'" / "(" / ")" / "*" / "+" / "," / ";" / "="
        let sub_delims: Vec<char> = "!$&'()*+,;=".chars().collect();
        assert_eq!(sub_delims.len(), 11);

        for c in (0u8..=0x7F).map(char::from) {
            assert_eq!(
                is_unreserved(c),
                unreserved.contains(&c),
                "unreserved disagrees about {c:?}"
            );
            assert_eq!(
                is_sub_delim(c),
                sub_delims.contains(&c),
                "sub-delims disagrees about {c:?}"
            );
        }

        // Neither set reaches past US-ASCII: every octet at or above %x80 has to
        // be percent-encoded before the URI is formed.
        for c in (0x80u8..=0xFF).map(char::from) {
            assert!(!is_unreserved(c) && !is_sub_delim(c), "{c:?}");
        }
    }

    /// The four alphabets built on those sets differ exactly where their
    /// productions differ, and nowhere else. This is the property the extraction
    /// was for: the divergence is one line per caller, and it is this one.
    #[test]
    fn the_component_alphabets_differ_only_by_what_their_productions_add() {
        for c in (0u8..=0x7F).map(char::from) {
            let shared = is_unreserved(c) || is_sub_delim(c);

            // reg-name = *( unreserved / pct-encoded / sub-delims ). Asked of a
            // character standing between two others, and with `%` left out of
            // the sweep: a lone `%` is not the alphabet's answer but
            // `pct-encoded`'s, which `validate_uri_host` asks separately and
            // first. The two assertions below the loop are that half.
            let reg_name = c == '%' || validate_uri_host(&format!("a{c}b")).is_ok();
            assert_eq!(reg_name, shared || c == '%', "reg-name: {c:?}");

            // pchar = unreserved / pct-encoded / sub-delims / ":" / "@"
            let pchar = is_unreserved(c) || is_sub_delim(c) || matches!(c, ':' | '@' | '%');
            assert_eq!(pchar, reg_name || matches!(c, ':' | '@'), "pchar: {c:?}");

            // IPvFuture's tail = 1*( unreserved / sub-delims / ":" ) — the one
            // of the four that admits no `pct-encoded`, so no `%`. Asked through
            // the bracketed literal, which is the only way a host reader reaches
            // that production and the only door this module has to it.
            assert_eq!(
                validate_uri_host(&format!("[v1.{c}]")).is_ok(),
                shared || c == ':',
                "IPvFuture: {c:?}"
            );

            // The URI-wide alphabet adds all seven `gen-delims` at once, which
            // §2.2 says no component rule does.
            assert_eq!(
                is_uri_char(c),
                shared || c == '%' || matches!(c, ':' | '/' | '?' | '#' | '[' | ']' | '@'),
                "URI alphabet: {c:?}"
            );
        }

        // `pct-encoded` is the triplet and not the `%`, and it is a separate
        // question from the alphabet at every one of the four sites.
        assert!(validate_uri_host("a%41b").is_ok());
        assert!(validate_uri_host("a%zzb").is_err());
        assert!(validate_uri_host("a%4").is_err());
    }

    use super::*;

    /// What a browser's URL parser leaves raw, by component: brackets and `|`
    /// in both, the five the path set adds only in a query, and nothing the
    /// query set holds.
    #[rstest::rstest]
    #[case("/a/[x]", '[', Some("path"))]
    #[case("/a?ord=[t]", '[', Some("query"))]
    #[case("/a?v=${X}", '{', Some("query"))]
    #[case("/a/{x}", '{', None)]
    #[case("/a/x|y", '|', Some("path"))]
    #[case("/a?x=\"y\"", '"', None)]
    #[case("/a", '[', None)]
    fn what_a_browser_leaves_raw(
        #[case] path_and_query: &str,
        #[case] c: char,
        #[case] want: Option<&str>,
    ) {
        assert_eq!(
            left_raw_by_a_browser(path_and_query, c),
            want,
            "{path_and_query}"
        );
    }

    /// What `contains_whitespace` used to assert, asked of the function that
    /// replaced it — and the five characters beside the space, which that
    /// predicate answered `false` for at every one of its three callers.
    #[test]
    fn whitespace_detection() {
        assert!(find_non_uri_char("hello world").is_some());
        assert!(find_non_uri_char("/path/no-space").is_none());
        for c in [
            '<', '>', '"', '{', '}', '|', '\\', '^', '`', '\u{80}', '\u{ff}',
        ] {
            assert_eq!(
                find_non_uri_char(&format!("/p{c}ath")),
                Some(c),
                "for {c:?}"
            );
        }
    }

    /// A bracket is found in every component but the authority, in every form
    /// a reference takes; inside the authority it is the host readers' finding,
    /// whether it encloses a literal or not.
    #[rstest::rstest]
    #[case("/a[b]c", Some('['))]
    #[case("/a]b", Some(']'))]
    #[case("/x?gpp=[GPP]", Some('['))]
    #[case("/x#a[1]", Some('['))]
    #[case("https://example.com/x?f[x]=1", Some('['))]
    #[case("https://example.com?f]=1", Some(']'))]
    #[case("//example.com/a[b]", Some('['))]
    #[case("a[b]/c", Some('['))]
    #[case("[2001:db8::1]/x", Some('['))]
    #[case("mailto:a[b]@example.com", Some('['))]
    #[case("https://[2001:db8::1]/x", None)]
    #[case("https://[2001:db8::1]:8443/x?y=1#z", None)]
    #[case("//[2001:db8::1]", None)]
    #[case("https://a]b.example/x", None)]
    #[case("https://example.com/%5BGPP%5D", None)]
    #[case("", None)]
    fn a_bracket_is_found_past_the_authority_only(
        #[case] reference: &str,
        #[case] expected: Option<char>,
    ) {
        assert_eq!(
            find_bracket_outside_authority(reference),
            expected,
            "{reference}"
        );
    }
}
