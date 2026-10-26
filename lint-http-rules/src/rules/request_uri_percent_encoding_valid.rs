// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::uri::{
    PERCENT_ENCODING_DIGITS_MISSING, PERCENT_ENCODING_MALFORMED, RFC_3986_2, RFC_3986_2_1,
    RFC_3986_3_2_2, URI_BRACKET_FORBIDDEN, URI_CHARACTER_FORBIDDEN,
};
use crate::violations::ViolationDef;

pub struct RequestUriPercentEncodingValid;

/// The alphabet, the triplet and the brackets, which between them are the whole
/// of what this rule reads out of the request target.
///
/// Both are RFC 3986's and every field carrying a URI reference measures them
/// the same way — a `Referer`, a `Location` and a `Content-Location` draw these
/// same three — so what stays here is § 2.4's reading of *why* a malformed
/// triplet in a request target matters: the target is the one URI a server
/// dereferences.
///
/// The two are kept apart because they answer different questions of the same
/// octet: `%` is a URI character, so it passes the alphabet and fails the
/// triplet, and every other refused octet fails the alphabet before any
/// component rule is reached. The brackets are the third answer: URI
/// characters that pass the alphabet and that only the host admits.
static DECLARED: &[&ViolationDef] = &[
    &URI_CHARACTER_FORBIDDEN,
    &PERCENT_ENCODING_DIGITS_MISSING,
    &PERCENT_ENCODING_MALFORMED,
    &URI_BRACKET_FORBIDDEN,
];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_3986_2_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 3986",
    section: Some("2.4"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-2.4",
    note: "When to Encode or Decode: a URI on the wire is already in its percent-encoded form, a '%' meant as data is written %25, and octets decoded before their components are separated can be taken for delimiters",
};
const RFC_9110_4_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("4.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-4.1",
    note: "URI References: the generic syntax's productions are adopted by name for the HTTP elements that carry a URI",
};
const RFC_9110_2_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-2.2",
    note: "The sender MUST NOT that a value matching no production breaks",
};
const RFC_9110_7_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("7.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-7.1",
    note: "Determining the Target Resource: the components sent are collectively the request target on every major protocol version",
};
const RFC_5234_2_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 5234",
    section: Some("2.3"),
    url: "https://www.rfc-editor.org/rfc/rfc5234.html#section-2.3",
    note: "ABNF strings are case insensitive, which is why a lowercase hexadecimal digit derives from HEXDIG",
};

impl RuleMeta for RequestUriPercentEncodingValid {
    fn id(&self) -> &'static str {
        "request_uri_percent_encoding_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Client Request URI Percent Encoding Valid")
    }

    fn description(&self) -> &'static str {
        "Reads the characters of the request target and asks whether it is properly percent-encoded — percent-encoding being the one mechanism a URI has for carrying an octet whose character is outside the set a URI may be written with (RFC 3986 §2.1).\n\n**Every `%` opens a triplet.** `pct-encoded = \"%\" HEXDIG HEXDIG`, and the percent character has no second role: it is *\"the indicator for percent-encoded octets\"*, so one meant as data is written `%25` (RFC 3986 §2.4). A `%` at the end of the value, or one followed by anything that is not two hexadecimal digits, therefore derives from no production. The two are reported as themselves — a run that stops short and a run with a non-hex character are different mistakes — and both matter to the recipient rather than only to the sender: *\"Once produced, a URI is always in its percent-encoded form\"*, so what follows a `%` is read as an encoding whatever was meant by it, and §2.4 warns that octets decoded before their components are separated can be taken for delimiters.\n\n**Every other character has to be one a URI is composed from.** A URI is written with *\"digits, letters, and a few graphic symbols\"* (RFC 3986 §2), and the notation's terminals are US-ASCII codepoints — so `{`, `}`, `|`, `\\`, `^`, `` ` ``, `<`, `>`, `\"`, a space and every non-ASCII character are outside the alphabet, whatever component they sit in. Each is an octet §2.1 asks to be percent-encoded, and writing it raw is the same defect as a malformed triplet seen from the other side: `/caf\u{e9}/` is reported and `/caf%C3%A9/` is not. Both branches rest on RFC 9110 §2.2's *\"A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules\"*, which reaches a URI production because §4.1 adopts the generic syntax's rules by name for the HTTP elements that carry one.\n\n**The rule is not version-gated.** An HTTP/1.x capture records the request-target from the request-line; HTTP/2 and HTTP/3 send no request-line, and what is recorded is the target URI their transport reassembled from pseudo-header fields, whose `:path` is the path and query parts of that same target URI (RFC 9113 §8.3.1, RFC 9114 §4.3.1). The characters are the same productions' characters either way, and RFC 9110 §7.1's *\"request target\"* is the name that covers all three.\n\n**Hexadecimal case is not part of the check, and that is a decision.** RFC 3986 §2.1 recommends uppercase — *\"For consistency, URI producers and normalizers should use uppercase hexadecimal digits for all percent-encodings\"* — and the sentence immediately before it is why the recommendation is not a finding: the digits are *\"equivalent\"*, and two URIs differing only in that case are the same URI. The notation says it from the other direction, a quoted string in an ABNF rule being case-insensitive (RFC 5234 §2.3), so `%2f` derives from `HEXDIG` exactly as `%2F` does. RFC 3986 states no BCP 14 requirement anywhere in the document; reporting a lowercase digit would be enforcing a preference as a rule.\n\n**What this rule can and cannot see.** A malformed triplet survives the proxy's own capture path intact — the URI parser it builds `tx.request.uri` with accepts `%`, `%2`, `%2G` and `%zz` without complaint — so these findings are reachable on live traffic, unlike a fragment, which that same parser removes before a transaction exists. The character half is reachable in part: `{`, `}`, `|`, `\\`, `^`, `\"` and non-ASCII characters all reach a capture, while `<`, `>`, `` ` `` and a space are refused before one is written and arrive only in a capture recorded elsewhere and read back through the `lint-captures` subcommand. A test pins that boundary.\n\n**A square bracket is read by where it sits.** The alphabet measured is the union of every component's, and `[` and `]` are in it because the host productions use them for an IP-literal — *\"the only place where square bracket characters are allowed in the URI syntax\"* (RFC 3986 §3.2.2). In the path and the query of an origin-form or absolute-form target, which `pchar` and `query` write without either, they are reported as `uri_bracket_forbidden`: `/a[b]c` and `/?gpp=[GPP]` are data that `%5B` and `%5D` carry, and a browser sends them raw because the URL Standard encodes neither. An authority-form target is all host, so `CONNECT [2001:db8::1]:443` is not read for them.\n\n**What this rule does not decide.** Whether any other character sits in a component that admits it. The generic syntax writes several alphabets: `pchar` admits `:` and `@`, `query` adds `/` and `?`, `reg-name` has neither (RFC 3986 §3.3, §3.4, §3.2.2), and this rule does not split the target any further than the brackets need. What it reports is a character that no component admits, which is a finding wherever it sits. Which of the four forms an HTTP/1.x request-target derives from, and whether the method may use that form, is `request_target_form_valid` — which also reports whitespace in a request-line's target on a sentence of its own (RFC 9112 §3.2 excludes whitespace from the request-target by name and asks a recipient not to autocorrect it), so a space in an HTTP/1.x target draws two findings saying two different things about it. Whether the target carries a fragment is `request_target_no_fragment`. Whether an encoded octet *should* have been left decoded — RFC 3986 §6.2.2.2's normalization of a percent-encoded unreserved character — is nobody's finding: the two spellings identify the same resource.\n\n**A target a redirect handed is the server's.** RFC 9110 §15.4 has a user agent redirect to the URI a `Location` references, and a browser's URL parser leaves a `%` that opens no triplet, or a `{`, where it found them, so the target it sends is the server's reference as written. That defect is reported on the `Location`. A target that is the reference a 3xx whose request left before this one did may have handed it is not read here, since a user agent follows a `Location` when the header section arrives and does not wait for the body: resolved against the request it answered, its path and query compared after RFC 3986 §6.2.2's normalization and its authority in RFC 9110 §4.2.3's normal form, since a user agent drops a default port. One that differs in anything else is the client's own."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_3986_2_1,
            RFC_3986_2,
            RFC_3986_2_4,
            RFC_3986_3_2_2,
            RFC_9110_4_1,
            RFC_9110_2_2,
            RFC_9110_7_1,
            RFC_5234_2_3,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The characters measured here were written by the client that resolved a
    /// URI reference into a target URI and sent its components, so the rule has
    /// to run on a capture whose upstream never answered as well as on a
    /// complete exchange: the octets were already on the wire when the request
    /// was sent.
    /// cite(RFC 9110 § 7.1): "To perform an action on a "target resource", the client sends a request message containing enough components of its parsed target URI to enable recipients to identify that same resource."
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("Request"),
                snippet: "GET /path%20with%20spaces HTTP/1.1\nHost: example.com",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(characters outside the URI alphabet, encoded)"),
                snippet: "GET /caf%C3%A9/menu?q=100%25 HTTP/1.1\nHost: example.com",
            },
            // **The `%%` is the server's**: the 302 handed the reference, and
            // the client sent what it was handed. `location_header_uri_valid`
            // reports it on the `Location`.
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a redirect's target, as the Location handed it)"),
                snippet: "> GET https://a.example.com/sync HTTP/1.1\n> Host: a.example.com\n\n< HTTP/1.1 302 Found\n< Location: https://b.example.com/k.gif?ttl=%%TTL%%\n\n> GET https://b.example.com/k.gif?ttl=%%TTL%% HTTP/1.1\n> Host: b.example.com",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a triplet that stops short, or is not two hex digits)"),
                snippet: "GET /path%2 HTTP/1.1\nGET /path%GG HTTP/1.1\nGET /100% HTTP/1.1",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(characters no URI is composed from, written raw)"),
                snippet: "GET /caf\u{e9}/menu HTTP/1.1\nGET /path/{id} HTTP/1.1\nGET /a|b HTTP/1.1",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a square bracket past the host, where it is data)"),
                snippet: "GET /pixel?gpp=[GPP] HTTP/1.1\nGET /a[b]c HTTP/1.1",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a square bracket around an IP-literal host, the one place it belongs)"),
                snippet: "GET http://[2001:db8::1]/pixel?gpp=%5BGPP%5D HTTP/1.1\nHost: [2001:db8::1]",
            },
        ]
    }
}

impl Rule for RequestUriPercentEncodingValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            // A target a redirect handed this client is the server's reference,
            // and its octets are reported on the `Location` that carried them.
            if crate::helpers::reference::handed_by_a_redirect(
                &tx.request.uri,
                &tx.request.headers,
                tx,
                history,
            ) {
                return None;
            }
            // What this field holds is version-specific -- an HTTP/1.x
            // request-target, or the target URI the transport reassembled from
            // pseudo-header fields -- and the one name that covers both is § 7.1's,
            // where the components a message carries are collectively the request
            // target whatever the major version puts them in. Neither reading
            // changes the question asked below: `:path` is the path and query parts
            // of the target URI, so the characters are the same productions'
            // characters on all three versions and the rule is not version-gated.
            // cite(RFC 9110 § 7.1): "For historical reasons, the parsed target URI components, collectively referred to as the "request target", are sent within the message control data and the Host header field"
            // cite(RFC 9113 § 8.3.1): "The ":path" pseudo-header field includes the path and query parts of the target URI"
            // cite(RFC 9114 § 4.3.1): "Contains the path and query parts of the target URI"
            let target = tx.request.uri.as_str();

            // Both findings below are "this derives from no production", and the
            // productions are not HTTP's own: § 4.1 adopts the generic syntax's
            // rules by name for the elements that carry a URI, which is what carries
            // § 2.2's sender MUST NOT onto a percent-encoding.
            // cite(RFC 9110 § 4.1): "The definitions of "URI-reference", "absolute-URI", "relative-part", "authority", "port", "host", "path-abempty", "segment", and "query" are adopted from the URI generic syntax."
            // cite(RFC 9110 § 2.2): "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules."

            // The triplet is three characters and the '%' is the first of them, so
            // the question is asked of the whole target rather than of a component:
            // a '%' means the same thing in a path, a query, a host and a scheme's
            // rootless path, and the helper carries the production. Hexadecimal case
            // is not part of it -- `description()` records which sentence is
            // declined there and why.
            // cite(RFC 3986 § 2.4): "Because the percent ("%") character serves as the indicator for percent-encoded octets, it must be percent-encoded as "%25" for that octet to be used as data within a URI."
            // cite(RFC 3986 § 2.4): "Once produced, a URI is always in its percent-encoded form."
            // cite(RFC 3986 § 2.4): "When a URI is dereferenced, the components and subcomponents significant to the scheme-specific dereferencing process (if any) must be parsed and separated before the percent-encoded octets within those components can be safely decoded, as otherwise the data may be mistaken for component delimiters."
            if let Some(defect) = crate::helpers::percent_encoding::percent_encoding_defect(target)
            {
                // A target read back from a capture can hold characters that print
                // as nothing or, worse, print as something else: an escape sequence
                // in a finding is a finding nobody can read.
                let shown = crate::helpers::shown::shown_in_finding(target);
                let msg = defect.message();

                return Some(ctx.report_with(
                    crate::violations::uri::percent_encoding(defect),
                    format!(
                        "Request target '{shown}': {msg}. The percent character is the indicator for a \
                         percent-encoded octet and opens a triplet -- itself and two hexadecimal \
                         digits -- so one meant as data is written '%25'. Once produced a URI is \
                         always in its percent-encoded form, which is why what follows a '%' is read \
                         as an encoding whatever the sender meant by it, and why a recipient that \
                         decodes before it has separated the components can take the result for a \
                         delimiter"
                    ),
                ));
            }

            // The other half of the same mechanism: percent-encoding is what carries
            // an octet whose character the URI alphabet does not have, so a
            // character outside that alphabet is a percent-encoding that was never
            // written. The helper answers the alphabet question only -- '%' is one
            // of its characters, and the check above is what obliges that '%' to
            // open a triplet -- so the two branches never report one character
            // twice.
            //
            // The alphabet measured is the *union* of every component's, and that is
            // the rule's floor rather than its ceiling: the generic syntax writes
            // several alphabets, and a character can be inside the union and outside
            // the component it was written in. What it reports is a character no
            // component admits, which is a finding whichever component it sits in;
            // the brackets, which only the host admits, are read after it, and
            // `description()` publishes the half that is left.
            // cite(RFC 3986 § 3.3, label: pchar): "pchar         = unreserved / pct-encoded / sub-delims / ":" / "@""
            // cite(RFC 3986 § 3.4, label: query): "query       = *( pchar / "/" / "?" )"
            // cite(RFC 3986 § 3.2.2, label: reg-name): "reg-name    = *( unreserved / pct-encoded / sub-delims )"
            // cite(RFC 3986 § 2.1): "A percent-encoding mechanism is used to represent a data octet in a component when that octet's corresponding character is outside the allowed set or is being used as a delimiter of, or within, the component."
            // cite(RFC 3986 § 2): "A URI is composed from a limited set of characters consisting of digits, letters, and a few graphic symbols."
            // cite(RFC 3986 § 2): "The ABNF notation defines its terminal values to be non-negative integers (codepoints) based on the US-ASCII coded character set [ASCII]."
            // cite(RFC 3986 § 2): "the integer values used by the ABNF must be mapped back to their corresponding characters via US-ASCII in order to complete the syntax rules."
            if let Some(ch) = crate::helpers::uri::find_non_uri_char(target) {
                // The record's heading prints the target whole, so the finding
                // shows the stretch around the character it is about.
                let at = target.find(ch).unwrap_or(0);
                let shown = crate::helpers::shown::shown_around(target, at);
                let shown_char = crate::helpers::shown::shown_in_finding(&ch.to_string());
                let written = crate::helpers::uri::where_a_browser_left_it(target, ch);

                return Some(ctx.report_with(
                    &URI_CHARACTER_FORBIDDEN,
                    format!(
                        "Request target '{shown}' contains '{shown_char}' (U+{:04X}), which is not one \
                         of the characters a URI is composed from -- digits, letters and a few graphic \
                         symbols, the notation's terminals being US-ASCII codepoints. An octet whose \
                         character is outside that set is carried by percent-encoding it, and this one \
                         was written raw, so no component's production derives this target{written}",
                        ch as u32
                    ),
                ));
            }

            // `[` and `]` passed the alphabet because the host is written with
            // them, and the host is the one place they are. Past the authority
            // they are data, and data a component does not list is percent-encoded.
            // The target's form decides where that is: an authority-form target is
            // all host and carries no path, and the helper answers `None` for it
            // and for `*`.
            // cite(RFC 3986 § 3.2.2): "This is the only place where square bracket characters are allowed in the URI syntax."
            // cite(RFC 9112 § 3.2, label: request-target forms): "request-target = origin-form / absolute-form / authority-form / asterisk-form"
            let path_and_query =
                crate::helpers::request_target::extract_path_and_query_from_request_target(target);
            if let Some(ch) = path_and_query
                .as_deref()
                .and_then(crate::helpers::uri::find_bracket)
            {
                // Found in the path and query, which end the target, so the
                // bracket's place in the target is counted from that suffix: a
                // bracketed IP-literal host before it holds the same character.
                let at = path_and_query
                    .as_deref()
                    .filter(|pq| target.ends_with(pq))
                    .and_then(|pq| pq.find(ch).map(|i| target.len() - pq.len() + i))
                    .unwrap_or(0);
                let shown = crate::helpers::shown::shown_around(target, at);
                let written = crate::helpers::uri::where_a_browser_left_it(target, ch);

                return Some(ctx.report_with(
                    &URI_BRACKET_FORBIDDEN,
                    format!(
                        "Request target '{shown}' holds {} in its path or query. A square \
                         bracket is a URI character only around an IP-literal host, which is the \
                         one place the URI syntax allows it; written anywhere after the authority \
                         it is data, and data a component does not list is percent-encoded, as \
                         '%{:02X}'{written}",
                        crate::helpers::shown::describe_char(ch),
                        ch as u32
                    ),
                ));
            }

            None
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &RequestUriPercentEncodingValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn judge(uri: &str, version: &str) -> Option<String> {
        let rule = RequestUriPercentEncodingValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.uri = uri.to_string();
        tx.request.version = version.to_string();

        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);

        crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        )
        .map(|v| {
            assert_eq!(v.rule, "request_uri_percent_encoding_valid");
            v.message
        })
    }

    /// A long target is quoted around the character the finding is about:
    /// the record's heading already prints it whole. A bracket is found in
    /// the path even when a bracketed host comes before it.
    #[rstest]
    #[case::character(format!("http://h/{}?x={{y}}{}", "a".repeat(150), "b".repeat(150)), "…", "x={y")]
    #[case::bracket(format!("http://[::1]/{}[0]{}", "a".repeat(150), "b".repeat(150)), "…", "a[0]b")]
    #[case::short("http://h/a{b}".to_string(), "'http://h/a{b}'", "a{b")]
    fn a_long_target_is_quoted_around_its_character(
        #[case] uri: String,
        #[case] marker: &str,
        #[case] around: &str,
    ) {
        let message = judge(&uri, "HTTP/1.1").expect("a finding");
        assert!(message.contains(marker), "{message}");
        assert!(message.contains(around), "{message}");
        assert!(!message.contains(&"a".repeat(41)), "{message}");
    }

    /// The finding says where the repair is made when a browser would have sent
    /// the character as written: the URL Standard's parser leaves brackets raw
    /// in a path or a query, and `{` raw in a query only.
    #[rstest]
    #[case("/x?gpp=[GPP]", Some("leaves it raw in a query"))]
    #[case("/a[b]c", Some("leaves it raw in a path"))]
    #[case("/x?u=${US_PRIVACY}", Some("leaves it raw in a query"))]
    #[case("/a/{x}", None)]
    fn the_finding_names_where_a_browser_left_it(#[case] uri: &str, #[case] said: Option<&str>) {
        let message = judge(uri, "HTTP/1.1").expect("a finding");
        match said {
            Some(said) => assert!(message.contains(said), "{message}"),
            None => assert!(!message.contains("A browser's URL parser"), "{message}"),
        }
    }

    /// One production, four fields, two ids. The request target, a `Referer`,
    /// a `Location` and a `Content-Location` each read `pct-encoded` through
    /// the same helper and each words its own sentence around the answer; what
    /// the catalogue makes the same is which defect it is.
    #[rstest]
    #[case("/a%2", "percent_encoding_digits_missing")]
    #[case("/a%zz", "percent_encoding_malformed")]
    // The alphabet is the same set for all four, and `<` is one of the
    // characters that looks visible and is not a URI character.
    #[case("/a<b", "uri_character_forbidden")]
    #[case("/a b", "uri_character_forbidden")]
    // A square bracket is inside that set and outside every component past
    // the authority, and all four read it there the same way.
    #[case("/a[b]c", "uri_bracket_forbidden")]
    #[case("/x?gpp=[GPP]", "uri_bracket_forbidden")]
    fn four_fields_carrying_a_uri_report_one_id(#[case] value: &str, #[case] id: &str) {
        let mut request = crate::test_helpers::make_test_transaction();
        request.request.uri = format!("http://example.com{value}");
        let found = crate::test_helpers::run_rule(
            &RequestUriPercentEncodingValid,
            &request,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "request_uri_percent_encoding_valid",
            ]),
        )
        .expect("a finding");
        assert_eq!(found.violation, id, "{value}");

        let referer = crate::test_helpers::make_test_transaction_with_headers(&[(
            "referer",
            &format!("http://example.com{value}"),
        )]);
        let found = crate::test_helpers::run_rule(
            &super::super::referer_uri_valid::RefererUriValid,
            &referer,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["referer_uri_valid"]),
        )
        .expect("a finding");
        assert_eq!(found.violation, id, "{value}");

        for (rule, field) in [
            (
                &super::super::location_header_uri_valid::LocationHeaderUriValid
                    as &dyn crate::rules::Rule,
                "location",
            ),
            (
                &super::super::content_location_and_uri_consistent::ContentLocationAndUriConsistent,
                "content-location",
            ),
        ] {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(302, &[]);
            tx.response.as_mut().expect("a response").headers =
                crate::test_helpers::make_headers_from_pairs(&[(
                    field,
                    &format!("http://example.com{value}"),
                )]);
            let found = crate::test_helpers::run_rule(
                rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
            )
            .expect("a finding");
            assert_eq!(found.violation, id, "{field} {value}");
        }
    }

    #[rstest]
    #[case("/path/to/resource", false)]
    #[case("/path%20with%20spaces", false)]
    #[case("/path%2Fwith%2Fslashes", false)]
    #[case("/%41BC", false)]
    #[case("/mix%2fCase%2F", false)]
    #[case("/incomplete%2", true)]
    #[case("/endswith%", true)]
    #[case("/bad%2Gchar", true)]
    #[case("/bad%zz", true)]
    fn a_percent_opens_a_triplet_or_nothing(#[case] uri: &str, #[case] expect_violation: bool) {
        assert_eq!(judge(uri, "HTTP/1.1").is_some(), expect_violation);
    }

    /// The recommendation to write `A` through `F` in uppercase is declined, and
    /// both spellings derive from `HEXDIG`, so neither is reported.
    #[rstest]
    #[case("/%2f")]
    #[case("/%2F")]
    #[case("/%c3%a9")]
    #[case("/%C3%A9")]
    fn hexadecimal_case_is_not_a_finding(#[case] uri: &str) {
        assert_eq!(judge(uri, "HTTP/1.1"), None);
    }

    /// The three characters a percent meant as data is written with are the one
    /// spelling of it that is not a finding.
    #[test]
    fn a_percent_carried_as_data_is_the_triplet_for_it() {
        assert_eq!(judge("/100%25", "HTTP/1.1"), None);
        assert!(judge("/100%", "HTTP/1.1").is_some());
    }

    #[rstest]
    #[case("/caf\u{e9}/menu", '\u{e9}')]
    #[case("/path/{id}", '{')]
    #[case("/a|b", '|')]
    #[case("/a\\b", '\\')]
    #[case("/a^b", '^')]
    #[case("/a\"b", '"')]
    #[case("/a<b>c", '<')]
    #[case("/a`b", '`')]
    #[case("/pa th", ' ')]
    fn a_character_no_uri_is_composed_from_is_reported(#[case] uri: &str, #[case] ch: char) {
        let msg = judge(uri, "HTTP/1.1").expect("must be reported");
        assert!(
            msg.contains("is not one of the characters a URI is composed from"),
            "{msg}"
        );
        assert!(msg.contains(&format!("(U+{:04X})", ch as u32)), "{msg}");
    }

    /// The reserved and unreserved characters are the alphabet, so a target
    /// built from them is clean however unusual it looks -- and so are the two
    /// method-specific forms, which are `request_target_form_valid`'s
    /// question and not this one's.
    /// The union is the floor and not the ceiling: `[` and `]` are in it for an
    /// IP-literal host, and derive from neither `pchar` nor `query`, so they are
    /// read for where they sit. An authority-form target is all host, and an IP
    /// literal in an absolute-form one is the place they belong.
    #[rstest]
    #[case("/a[b]c", Some('['))]
    #[case("/x?gpp=[GPP]", Some('['))]
    #[case("/x?f]=1", Some(']'))]
    #[case("http://example.com?f[x]=1", Some('['))]
    #[case("https://example.com/x?f[x]=1", Some('['))]
    #[case("http://[2001:db8::1]/x", None)]
    #[case("http://[2001:db8::1]:8080/x?gpp=%5BGPP%5D", None)]
    #[case("[2001:db8::1]:443", None)]
    #[case("*", None)]
    fn a_square_bracket_is_read_for_where_it_sits(
        #[case] uri: &str,
        #[case] bracket: Option<char>,
        #[values("HTTP/1.1", "HTTP/2.0")] version: &str,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.uri = uri.to_string();
        tx.request.version = version.to_string();
        let found = crate::test_helpers::run_rule(
            &RequestUriPercentEncodingValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "request_uri_percent_encoding_valid",
            ]),
        );
        match bracket {
            Some(ch) => {
                let v = found.expect("a finding");
                assert_eq!(v.violation, "uri_bracket_forbidden", "{uri}");
                assert!(v.message.contains(&format!("'{ch}'")), "{}", v.message);
                assert!(
                    v.message.contains(&format!("'%{:02X}'", ch as u32)),
                    "{}",
                    v.message
                );
            }
            None => assert!(found.is_none(), "{uri}: {found:?}"),
        }
    }

    #[rstest]
    #[case("/a:b@c")]
    #[case("/a;b,c=d")]
    #[case("/~user/-._")]
    #[case("http://example.com:8080/a/b?c=d&e=f")]
    #[case("*")]
    #[case("example.com:443")]
    fn the_uri_alphabet_is_not_narrowed(#[case] uri: &str) {
        assert_eq!(judge(uri, "HTTP/1.1"), None);
    }

    /// One rule, three versions: what the field holds differs, what derives from
    /// the productions does not.
    #[rstest]
    #[case("HTTP/1.1")]
    #[case("HTTP/1.0")]
    #[case("HTTP/2.0")]
    #[case("HTTP/3.0")]
    fn no_version_is_exempt(#[case] version: &str) {
        assert!(judge("https://example.com/a%2", version).is_some());
    }

    /// The finding names the request target and not the request-line's
    /// request-target, because two of the three versions have no request-line.
    #[test]
    fn the_finding_names_the_construct_every_version_has() {
        let msg = judge("https://example.com/a%2", "HTTP/3.0").expect("must be reported");
        assert!(msg.starts_with("Request target "), "{msg}");
        assert!(!msg.contains("request-target"), "{msg}");
    }

    /// A finding has to print the target it is about, and printing it must not
    /// corrupt the message.
    #[test]
    fn the_target_is_shown_and_escaped() {
        let msg = judge("/a\rb%", "HTTP/1.1").expect("must be reported");
        assert!(msg.contains("/a\\rb%"), "{msg}");
        assert!(!msg.contains('\r'), "{msg}");
    }

    /// A target with both defects reports the percent-encoding: a character the
    /// alphabet lacks is the same finding one step further out, and the triplet
    /// is the more specific reading of the value.
    #[test]
    fn the_triplet_is_read_before_the_alphabet() {
        let msg = judge("/a{b}%2", "HTTP/1.1").expect("must be reported");
        assert!(msg.contains("Percent-encoding incomplete"), "{msg}");
    }

    /// The dependency on the capture path, pinned: `http::Uri` is what the proxy
    /// builds `tx.request.uri` from, and a malformed triplet passes through it
    /// unchanged -- which is why these findings are reachable on live traffic
    /// and not only in a capture file read back through `lint-captures`. The characters
    /// it refuses are the ones `description()` lists as reachable only that way;
    /// when this test fails, that paragraph is what has gone stale.
    #[test]
    fn the_capture_path_does_not_normalise_the_value_away() {
        for reaches_a_capture in [
            "/incomplete%2",
            "/endswith%",
            "/bad%2Gchar",
            "/bad%zz",
            "/path/{id}",
            "/a|b",
            "/a\\b",
            "/a^b",
            "/a\"b",
            "/caf\u{e9}/x",
        ] {
            let parsed: hyper::Uri = reaches_a_capture
                .parse()
                .expect("the parser on the capture path admits this");
            assert_eq!(parsed.to_string(), reaches_a_capture);
        }
        for refused_before_a_capture in ["/a<b>c", "/a`b", "/pa th"] {
            assert!(refused_before_a_capture.parse::<hyper::Uri>().is_err());
        }
    }

    #[test]
    fn needs_no_response() {
        let rule = RequestUriPercentEncodingValid;
        assert!(!rule.needs_response());
    }

    /// **A target a redirect handed is the server's octets.** A `302` from
    /// `a.example` hands a `Location`, and the request that follows sends the
    /// reference it resolves to; the `%` and the `{` are the server's, reported
    /// on its `Location`. A target the redirect did not hand, or the handed
    /// path and query on another host, is the client's and is reported. So is
    /// one sent before the `302`'s own request left; one sent while its body
    /// was still streaming may have been handed it, since a user agent follows
    /// a `Location` when the header section arrives.
    #[rstest]
    #[case::absolute("https://b.example/x?t=%%T", "https://b.example/x?t=%%T", 0, false)]
    #[case::relative("/x?t=%%T", "https://a.example/x?t=%%T", 0, false)]
    #[case::a_brace("https://b.example/x?u=${U}", "https://b.example/x?u=${U}", 0, false)]
    #[case::not_the_handed_one("https://b.example/x?t=60", "https://b.example/x?t=%%T", 0, true)]
    #[case::another_host("https://b.example/x?t=%%T", "https://c.example/x?t=%%T", 0, true)]
    #[case::default_port_dropped(
        "https://B.example:443/x?t=%%T",
        "https://b.example/x?t=%%T",
        0,
        false
    )]
    #[case::another_scheme("http://b.example/x?t=%%T", "https://b.example/x?t=%%T", 0, true)]
    #[case::followed_mid_stream("https://b.example/x?t=%%T", "https://b.example/x?t=%%T", 5, false)]
    #[case::left_before_it("https://b.example/x?t=%%T", "https://b.example/x?t=%%T", 7, true)]
    fn a_target_a_redirect_handed_is_the_servers(
        #[case] location: &str,
        #[case] then: &str,
        #[case] in_flight_s: u64,
        #[case] reported: bool,
    ) {
        let rule = RequestUriPercentEncodingValid;
        let ts = chrono::Utc::now();
        let mut redirect = crate::test_helpers::make_test_transaction_with_response(
            302,
            &[("location", location)],
        );
        redirect.request.uri = "https://a.example/start".into();
        redirect.timestamp = ts - chrono::Duration::seconds(2);
        redirect.timing.duration_ms = 4000;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.uri = then.into();
        tx.timestamp = ts;
        tx.timing.duration_ms = in_flight_s * 1000;
        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![redirect]);
        assert_eq!(
            crate::test_helpers::run_rule(&rule, &tx, &history, &config).is_some(),
            reported
        );
    }
}
