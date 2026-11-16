// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::headers::{combined_field_value_as_written, trim_ows};
use crate::helpers::shown::{describe_octet, shown_in_finding};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::location::LOCATION_EMPTY;
use crate::violations::request_target::RFC_3986_3_5;
use crate::violations::uri::{
    reference_authority as host_and_port_defect, scheme_name, PERCENT_ENCODING_DIGITS_MISSING,
    PERCENT_ENCODING_MALFORMED, RFC_3986_2, RFC_3986_2_1, RFC_3986_3_1, RFC_3986_3_2_1,
    RFC_3986_3_2_2, RFC_3986_3_2_3, RFC_9110_4_2_1, RFC_9110_4_2_2, RFC_9110_4_2_4,
    URI_BRACKET_FORBIDDEN, URI_CHARACTER_FORBIDDEN, URI_FRAGMENT_CHARACTER_FORBIDDEN,
    URI_HOST_BRACKET_FORBIDDEN, URI_HOST_CHARACTER_FORBIDDEN, URI_HOST_CLOSING_BRACKET_MISSING,
    URI_HOST_EMPTY, URI_HOST_IP_LITERAL_DELIMITER_MISSING, URI_HOST_IP_LITERAL_MALFORMED,
    URI_HOST_TRAILING_CHARACTER_FORBIDDEN, URI_PORT_CHARACTER_FORBIDDEN,
    URI_SCHEME_CHARACTER_FORBIDDEN, URI_SCHEME_EMPTY, URI_SCHEME_LEADING_LETTER_MISSING,
    URI_USERINFO_CHARACTER_FORBIDDEN, URI_USERINFO_FORBIDDEN,
};
use crate::violations::ViolationDef;

pub struct LocationHeaderUriValid;

/// The triplet's two defects, which is what `Location = URI-reference` borrows
/// before anything else.
///
/// § 10.2.2 defines the field as one production of another document and adds a
/// Note about why it cannot be a list; it writes no grammar of its own, so every
/// character question this rule asks belongs to RFC 3986. The percent triplet is
/// the part of it that has a subject today.
///
/// **The empty host is the exception that proves it**, and it is the one entry
/// here whose sentences are RFC 9110's: an `http` or `https` reference names an
/// origin server in its authority, and neither scheme lets a sender leave that
/// identifier empty — where the generic syntax happily generates one. A
/// `Location` naming no host is a redirect to nowhere, which is the same defect
/// an absolute-form request target and a `Referer` have, under the same id.
///
/// **The userinfo is RFC 9110's as well**, § 4.2.4's MUST NOT on an `http`
/// or `https` reference sent as a field value, under the id every field it
/// reaches shares.
///
/// **The last two are not about the reference at all.** A second field line is
/// § 5.3's, about the message; and a value that is *empty* is a perfectly good
/// `URI-reference` that no production refuses, which is why the entry for it
/// lives with the field in [`crate::violations::location`] rather than with the
/// grammar that has nothing to say about it.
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
    &URI_CHARACTER_FORBIDDEN,
    &PERCENT_ENCODING_DIGITS_MISSING,
    &PERCENT_ENCODING_MALFORMED,
    &URI_BRACKET_FORBIDDEN,
    &URI_FRAGMENT_CHARACTER_FORBIDDEN,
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
    &FIELD_LINE_DUPLICATED,
    &LOCATION_EMPTY,
    &crate::violations::uri::URI_PORT_INVALID,
    &crate::violations::uri::URI_HOST_INVALID,
    &crate::violations::uri::URI_HOST_AMBIGUOUS,
];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_10_2_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("10.2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.2",
    note: "Location: the field definition, `Location = URI-reference`, and the Note explaining why the field cannot be a list — the comma list separator is valid data inside a URI-reference",
};
const RFC_9110_2_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-2.2",
    note: "Conformance: a sender MUST NOT generate a protocol element that does not match its ABNF. This is what makes a malformed `Location` value a violation, since §10.2.2 itself forbids nothing",
};
const RFC_9110_5_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("5.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-5.5",
    note: "Field Values: singleton fields, the care a comma needs in a field carrying a URI-reference, and the MUST to exclude leading and trailing whitespace before evaluating a field value",
};
const RFC_3986_4_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 3986",
    section: Some("4.1"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-4.1",
    note: "`URI-reference = URI / relative-ref`. §4.4 is why an empty value is one of them, and so why the empty-value finding here is advisory",
};

impl RuleMeta for LocationHeaderUriValid {
    fn id(&self) -> &'static str {
        "location_header_uri_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Server Location Header URI Valid")
    }

    fn description(&self) -> &'static str {
        "Validates the `Location` response header field's value against its own production, `Location = URI-reference` (RFC 9110 §10.2.2), which is RFC 3986 §4.1's `URI-reference` — a URI or a relative reference, and nothing else.\n\nEvery finding here except one is a violation rather than advice, and the sentence that makes it so is RFC 9110 §2.2's — *\"A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules\"* — not anything in §10.2.2, which defines the field and forbids nothing about it. That is why *where* a `Location` may appear is advisory (`redirect_status_and_location_valid`) while *what it may say* is not.\n\nThe field is a **singleton**: its grammar has no comma-separated-list form, so a message carries at most one `Location` field line (RFC 9110 §5.3), and two lines are reported as that. The detection is a count of the lines rather than the join used for every other singleton, and the reason is in §10.2.2's own Note: the comma a recipient recombines field lines with is a valid data character inside a URI-reference, so joining two `Location` lines yields a *well-formed* reference — to neither of the resources the sender named. Recovering the intended value from that is, in the RFC's words, difficult and not interoperable.\n\nEvery octet is measured rather than skipped, and the finding names the octet. This is not a UTF-8 question: a URI is composed from `unreserved`, `gen-delims` and `sub-delims` characters plus `pct-encoded` triplets (RFC 3986 §2), so `obs-text` is reported for not being a URI character, which is what is wrong with it. So are `SP`, `\"`, `<`, `>`, `\\`, `^`, `` ` ``, `{`, `|`, `}` and every control character — each has to be percent-encoded before the URI is formed. Leading and trailing whitespace is excluded before the value is evaluated (RFC 9110 §5.5), and only `SP`/`HTAB` count as that.\n\nA `%` must open a well-formed `pct-encoded` triplet, and a value that carries a scheme must carry a `scheme` (RFC 3986 §3.1).\n\n**An `http` or `https` reference may not carry a userinfo.** RFC 9110 §4.2.4 forbids a sender to generate the subcomponent and its `@` in an `http` or `https` reference sent as a target URI or a field value, and tells a recipient to treat one as an error, since it is likely there to obscure the authority a redirect sends the client to. A network-path reference (`//user@host/p`) takes the target URI's scheme and is read the same way; a reference under another scheme is outside the sentence. Each field line is read, and the finding withholds whatever follows the userinfo's first colon (RFC 3986 §3.2.1).\n\n**One finding here is advice rather than a violation, and is labelled as such in its own message: an empty value.** An empty `URI-reference` is legal — `relative-part` admits `path-empty`, making it a same-document reference that resolves to the target URI (RFC 3986 §4.4) — so no sentence forbids `Location:` with nothing after it. It is reported because a sender writing the field means to name a resource and has named the one the client already had.\n\n**Scope: this rule reads the field's syntax and nothing else.** Whether a given status code may carry a `Location` at all is `redirect_status_and_location_valid`'s finding, and whether a redirect status arrived without one is `location_on_redirect_present`'s; both are asked of every status, so no status gate is applied here. §10.2.2's requirement that a 3xx `Location` with no fragment component inherit the fragment of the reference that generated the target URI is addressed to the *user agent* processing the redirect, not to the sender, so no captured message can be measured against it. Only the header section is read: whether any field at all may be sent in a *trailer* section is RFC 9110 §6.5.1's deny-by-default question and `trailer_fields_valid`'s finding."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_10_2_2,
            RFC_9110_2_2,
            RFC_9110_5_3,
            RFC_9110_5_5,
            RFC_3986_2,
            RFC_3986_4_1,
            RFC_3986_2_1,
            RFC_3986_3_1,
            RFC_9110_4_2_1,
            RFC_9110_4_2_2,
            RFC_9110_4_2_4,
            RFC_3986_3_2_2,
            RFC_3986_3_2_1,
            RFC_3986_3_2_3,
            RFC_3986_3_5,
            crate::violations::origin::URL_4_1,
            crate::violations::uri::URL_3_5,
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
                label: Some("(absolute URI)"),
                snippet: "HTTP/1.1 302 Found\nLocation: https://example.com/new-location",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(relative URI-reference)"),
                snippet: "HTTP/1.1 302 Found\nLocation: /new-location?ref=1",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a comma is a sub-delim, so it is ordinary data here)"),
                snippet: "HTTP/1.1 302 Found\nLocation: /archive/1996,1997",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(an https URI with no `//`: one parser reads no host, another reads `a.example/next`)"),
                snippet: "HTTP/1.1 302 Found\nLocation: https:a.example/next",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(two `@` in the authority: a parser taking the first reads part of the userinfo as the host, and a browser takes the last)"),
                snippet: "HTTP/1.1 302 Found\nLocation: ftp://user@mail@files.example/pub/",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(two field lines — `Location` is a singleton, and joining them yields a valid reference to neither)"),
                snippet: "HTTP/1.1 302 Found\nLocation: /first\nLocation: /second",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(empty value — advice, not a violation: it resolves to the target URI)"),
                snippet: "HTTP/1.1 302 Found\nLocation:",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(invalid percent-encoding)"),
                snippet: "HTTP/1.1 302 Found\nLocation: /bad%2Gencoding",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(SP is not a URI character; it has to be written `%20`)"),
                snippet: "HTTP/1.1 302 Found\nLocation: https://example.com/ bad",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(text after the bracket that closes an IP literal)"),
                snippet: "HTTP/1.1 302 Found\nLocation: http://[::1]x/new-location",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a number sign inside the fragment, which is data written %23)"),
                snippet: "HTTP/1.1 302 Found\nLocation: /next#section#2",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an `https` reference may not carry a userinfo, and a redirect to one may hide where it leads"),
                snippet: "HTTP/1.1 302 Found\nLocation: https://www.example.com@attacker.example/login",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a port past sixteen bits, which a browser's URL parser refuses"),
                snippet: "HTTP/1.1 302 Found\nLocation: https://www.example.com:65536/",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a host ending in a number no IPv4 parser accepts"),
                snippet: "HTTP/1.1 302 Found\nLocation: https://256.1.1.1/",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an octal IPv4 part, which a browser reads as 8.0.0.1"),
                snippet: "HTTP/1.1 302 Found\nLocation: https://010.0.0.1/",
            },
        ]
    }
}

impl Rule for LocationHeaderUriValid {
    /// `Location` is defined in § 10.2, *Response Context Fields* — there is no
    /// request half of it to read, which is the sentence behind the scope rather
    /// than the dispatch convenience of skipping transactions with no response.
    ///
    /// cite(RFC 9110 § 10.2): "The response header fields below provide additional information about the response, beyond what is implied by the status code, including information about the server, about the target resource, or about related resources."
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
        let Some(resp) = &tx.response else {
            return Vec::new();
        };

        // The field, and the one production its value is measured against. No
        // status gate: which statuses may carry the field at all is
        // `redirect_status_and_location_valid`'s question, and the
        // grammar is the same whatever status line preceded it.
        //
        // The value is read as the sender wrote it, every octet decoded to the
        // `char` of the same value. `to_str` admits only visible US-ASCII, so a
        // `Location` carrying %xFF would otherwise become "this response has no
        // `Location` field" — a claim about the message, where the defect belongs
        // to one octet. A URI *is* written in a subset of US-ASCII, which is why
        // the old guard produced the right verdict; it announced the wrong reason
        // ("not valid UTF-8" of a value that may be perfectly good UTF-8) and the
        // octet check below states the real one.
        //
        // The header section only. Whether *any* field may appear in a trailer
        // section is § 6.5.1's deny-by-default question and
        // `trailer_fields_valid`'s finding, and a `Location` arriving
        // after the content could not have redirected anything.
        //
        // And the sentence that makes every finding below a violation rather than
        // advice, which is § 2.2's and not § 10.2.2's: § 10.2.2 defines the field
        // and forbids nothing about it, so a `Location` on a status that has no use
        // for one is advice (`redirect_status_and_location_valid` says so
        // on its own page). A value that is not a `URI-reference` is a different
        // matter — the field has an ABNF rule, and a sender is forbidden from
        // generating a protocol element that does not match it.
        //
        // cite(RFC 9110 § 10.2.2): "The "Location" header field is used in some responses to refer to a specific resource in relation to the response."
        // cite(RFC 9110 § 10.2.2, label: Location grammar): "Location = URI-reference"
        // cite(RFC 3986 § 4.1): "URI-reference = URI / relative-ref"
        // cite(RFC 9110 § 2.2): "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules."
        let joined = combined_field_value_as_written(&resp.headers, "location");
        let lines = resp.headers.get_all("location").iter().count();

        // The lines that carry a reference. An empty line beside one is still
        // a second field line, but it joins nothing: the combine leaves it
        // out, so what a recipient joining the lines reads is the other line
        // whole, and the comma that makes the join a reference to neither
        // resource is not there.
        let filled: Vec<String> = {
            let mut seen: Vec<String> = Vec::new();
            for line in crate::helpers::headers::field_lines_as_written(&resp.headers, "location") {
                if !trim_ows(&line).is_empty() && !seen.contains(&line) {
                    seen.push(line);
                }
            }
            seen
        };
        let repeated = joined.as_ref().filter(|_| lines > 1).map(|value| {
                // `Location = URI-reference` has no `#(...)` alternative, so § 5.3's
                // exception does not apply and one message carries at most one field
                // line.
                //
                // The detection has to be this count, and cannot be the join that
                // works for every other singleton in the tree: § 5.2 recombines the
                // lines with a comma, and "," is a `sub-delim` — a valid data
                // character anywhere in a URI. So the combined value is still a
                // well-formed `URI-reference`, identifying neither of the resources
                // the sender named. § 5.5 says as much about fields carrying a
                // URI-reference, and § 10.2.2's Note says it about this field by
                // name, including what a recipient downstream is left with. § 16.3.2.2
                // names this very field as the counter-example new field definitions
                // should not emulate.
                //
                // cite(RFC 9110 § 5.5): "Fields that expect to contain a comma within a member, such as within an HTTP-date or URI-reference element, ought to be defined with delimiters around that element to distinguish any comma within that data from potential list separators."
                // cite(RFC 9110 § 10.2.2): "A Location field value cannot allow a list of members because the comma list separator is a valid data character within a URI-reference."
                // cite(RFC 9110 § 10.2.2): "If an invalid message is sent with multiple Location field lines, a recipient along the path might combine those field lines into one value."
                // cite(RFC 9110 § 16.3.2.2): "because URIs can include commas, it is not possible to reliably distinguish between a single value that includes a comma from two values"
                let consequence = match filled.len() {
                    0 => "Every line is empty, so each is a same-document reference resolving to the target URI itself".to_string(),
                    1 => format!(
                        "Every other line is empty: a recipient joining the lines reads '{}', and one reading a single line as written may meet an empty reference, which resolves to the target URI itself",
                        shown_in_finding(trim_ows(&filled[0]))
                    ),
                    _ => "The comma a recipient joins them with is a valid data character inside a URI-reference, so the combined value is a well-formed reference to neither resource (RFC 9110 \u{a7}10.2.2)".to_string(),
                };
                ctx.report_with(&FIELD_LINE_DUPLICATED, format!(
                    "{}. {consequence}",
                    crate::helpers::headers::singleton_field_preamble(
                        "Location",
                        lines,
                        &shown_in_finding(value),
                        "`Location = URI-reference` has no comma-separated-list alternative",
                    )
                ))
        });

        // Single-finding body behind an Option, over one value: `?` ends it
        // early, and the one finding (or none) becomes the vector.
        let finding = |value: &str| -> Option<Violation> {
            // Trimming `OWS` and only `OWS`: the value carries one `char` per octet, so
            // U+00A0 in it is the octet %xA0, which is `obs-text` and not whitespace of
            // any kind — removing it would report an empty value for a defect that
            // octet has.
            //
            // cite(RFC 9110 § 5.5): "A field value does not include leading or trailing whitespace.  When a specific version of HTTP allows such whitespace to appear in a message, a field parsing implementation MUST exclude such whitespace prior to evaluating the field value."
            let value = trim_ows(value);

            if value.is_empty() {
                // **No honest quote for this one**, and it is the rule's only finding
                // that has none. An empty value is a *legal* `URI-reference`:
                // `relative-part` admits `path-empty`, which makes it a same-document
                // reference resolving to the target URI. Nothing in RFC 9110 or
                // RFC 3986 forbids it, and § 10.2.2 forbids nothing about this field
                // in any case. What is left is the operator's reading — a sender that
                // writes `Location:` with nothing after it means to name a resource
                // and named the one already in hand — so the finding says so in the
                // message rather than claiming a violation. `content_location_and_uri_consistent`
                // reaches the same answer for the same reason on the sibling field.
                //
                // cite(RFC 3986 § 4.4): "The most frequent examples of same-document references are relative references that are empty or include only the number sign ("#") separator followed by a fragment identifier."
                return Some(ctx.report_with(
                    &LOCATION_EMPTY,
                    "Location is present with an empty value, which resolves to the target URI itself. This is advice, not a violation: an empty `URI-reference` is a same-document reference (RFC 3986 §4.4) and no sentence in RFC 9110 or RFC 3986 forbids sending one".to_string(),
                ));
            }

            if let Some(ch) = crate::helpers::uri::find_non_uri_char(value) {
                // The alphabet check, which the whitespace check this replaced was one
                // sixth of: SP is not a URI character, and neither are `"`, `<`, `>`,
                // `\`, `^`, `` ` ``, `{`, `|`, `}`, DEL, any CTL, or any octet above
                // %x7F. Each `char` here came from one octet and goes back to it
                // unchanged, so the finding names the octet that stopped the parse.
                return Some(ctx.report_with(
                    &URI_CHARACTER_FORBIDDEN,
                    format!(
                    "Location '{}' carries the octet {}, which no URI-reference admits; a URI is written from `unreserved`, `gen-delims` and `sub-delims` characters and `pct-encoded` triplets, and RFC 3986 \u{a7}2.1 has every other octet percent-encoded before the URI is formed: write it as %{:02X}",
                    crate::helpers::shown::shown_in_finding(value),
                    describe_octet(ch as u8),
                    ch as u32 as u8
                    ),
                ));
            }

            // `%` passed the alphabet check because it opens a triplet; whether it
            // actually does is the triplet's own production, and the helper carries it.
            if let Some(defect) = crate::helpers::percent_encoding::percent_encoding_defect(value) {
                // The field and the value beside the triplet, as every other
                // finding here names them.
                return Some(ctx.report_with(
                    crate::violations::uri::percent_encoding(defect),
                    format!(
                        "Location value '{}': {}",
                        crate::helpers::shown::shown_in_finding(value),
                        defect.message()
                    ),
                ));
            }

            // `[` and `]` passed the alphabet because a host is written with them,
            // and the host is the only place they are. What sits inside the
            // authority is the host checks' below; past it, a bracket is data the
            // path, query and fragment do not list, and a user agent following
            // this redirect sends it as written.
            // cite(RFC 3986 § 3.2.2): "This is the only place where square bracket characters are allowed in the URI syntax."
            if let Some(ch) = crate::helpers::uri::find_bracket_outside_authority(value) {
                return Some(ctx.report_with(
                    &URI_BRACKET_FORBIDDEN,
                    format!(
                        "Location value '{}' holds {} in its path, query or fragment, where a square bracket is data: the URI syntax allows one only around an IP-literal host, so anywhere else it is percent-encoded, as '%{:02X}'",
                        shown_in_finding(value),
                        crate::helpers::shown::describe_char(ch),
                        ch as u32
                    ),
                ));
            }

            // The first `#` begins the fragment, and `fragment` lists no `#`.
            // cite(RFC 3986 § 3.5, label: fragment): "fragment    = *( pchar / "/" / "?" )"
            if crate::helpers::uri::fragment_holds_hash(value) {
                return Some(ctx.report_with(
                    &URI_FRAGMENT_CHARACTER_FORBIDDEN,
                    format!(
                        "Location value '{}' holds a second '#' inside its fragment: the fragment begins at the first '#', and `fragment = *( pchar / \"/\" / \"?\" )` lists no '#', so one meant as data is percent-encoded, as '%23'",
                        shown_in_finding(value)
                    ),
                ));
            }

            // Only the `URI` alternative has a scheme; the helper is a no-op on a
            // `relative-ref`, which is why nothing here gates on which alternative the
            // value took.
            if let Some(defect) = crate::helpers::scheme::scheme_if_present(value) {
                return Some(ctx.report_with(
                    scheme_name(defect),
                    format!("Location value's scheme is not one: {}", defect.message()),
                ));
            }

            // A scheme that *is* one, naming no host after it. Not a grammar
            // finding — `reg-name` is `*( ... )`, so the generic syntax generates
            // `https:///p` — but each of the two schemes HTTP mints identifiers in
            // says a sender may not, because the authority is what identifies the
            // origin server a redirect would be followed to. The reader carries the
            // condition and the case fold; the entry names both sentences, so the
            // message names the one that governs the value read.
            if let Some(empty) = crate::helpers::authority::http_reference_empty_host(value) {
                return Some(ctx.report_with(&URI_HOST_EMPTY, empty.message("Location value")));
            }
            // And one naming no authority at all: the two schemes' own grammars
            // write `"://" authority`, which the generic syntax does not.
            if let Some(missing) =
                crate::helpers::authority::http_reference_authority_missing(value)
            {
                return Some(ctx.report_with(
                    &crate::violations::uri::URI_AUTHORITY_MISSING,
                    missing.message("Location value"),
                ));
            }

            // `uri-host [ ":" port ]` is one question with one answer, and the
            // shared reader is where it lives: the bracket that distinguishes an
            // IP literal, the address inside it, and a port of digits. Asked
            // after the empty host because that one is not a grammar finding and
            // this one is — the generic syntax generates the empty authority and
            // refuses these — and asked at all because § 10.2.2 borrows the
            // whole of `URI-reference` and § 2.2 forbids a sender to generate a
            // protocol element that does not match its ABNF. `Referer` reaches
            // the same reader from the same production. The userinfo is stepped
            // over here because it is § 4.2.4's finding, read beside this
            // closure below.
            if let Some(defect) = crate::helpers::authority::reference_host_defect(value) {
                return Some(ctx.report_with(
                    host_and_port_defect(defect),
                    format!(
                        "Location value '{}' does not carry a well-formed authority: {}",
                        crate::helpers::shown::shown_in_finding(
                            &crate::helpers::authority::reference_password_withheld(value)
                                .unwrap_or_else(|| value.to_owned())
                        ),
                        defect.message()
                    ),
                ));
            }

            // A well-formed authority a browser reads otherwise: the URL
            // Standard bounds a port to sixteen bits and reads a host that
            // ends in a number as an IPv4 address, where RFC 3986 reads a
            // registered name, so the redirect a browser follows goes nowhere
            // or to an address the value does not spell.
            // cite(URL § 4.1): "A URL’s port is either null or a 16-bit unsigned integer that identifies a networking port."
            // cite(URL § 3.5): "If any but the last item in numbers is greater than 255, then return failure."
            use crate::helpers::authority::UrlAuthorityReading;
            let shown = crate::helpers::shown::shown_in_finding(value);
            match crate::helpers::authority::url_standard_reading(value)? {
                UrlAuthorityReading::PortTooWide(port) => Some(ctx.report_with(
                    &crate::violations::uri::URI_PORT_INVALID,
                    format!(
                        "Location value '{shown}' names port {port}, which RFC 3986 admits and a \
                         browser's URL parser refuses, since a URL's port is a 16-bit unsigned \
                         integer: the redirect goes nowhere"
                    ),
                )),
                UrlAuthorityReading::HostRefused(host) => Some(ctx.report_with(
                    &crate::violations::uri::URI_HOST_INVALID,
                    format!(
                        "Location value '{shown}' has the host '{}', which ends in a number, so a \
                         browser's URL parser reads it as an IPv4 address and refuses it, where \
                         RFC 3986 reads a registered name: the redirect goes nowhere",
                        crate::helpers::shown::shown_in_finding(host)
                    ),
                )),
                UrlAuthorityReading::HostReadAs { host, address } => Some(ctx.report_with(
                    &crate::violations::uri::URI_HOST_AMBIGUOUS,
                    format!(
                        "Location value '{shown}' has the host '{}', which RFC 3986 reads as a \
                         registered name and a browser's URL parser reads as the IPv4 address \
                         {address}, so the redirect goes to an address the value does not spell: \
                         write {address}",
                        crate::helpers::shown::shown_in_finding(host)
                    ),
                )),
            }
        };
        // The repetition is one finding, and each distinct line is still a
        // reference its sender wrote.
        let mut out = Vec::new();
        if let Some(repeated) = repeated {
            out.push(repeated);
            let mut read: Vec<String> = Vec::new();
            for line in crate::helpers::headers::field_lines_as_written(&resp.headers, "location") {
                // An empty line beside a reference is the repetition's to name,
                // which says what it costs; called the field's empty value, it
                // contradicted the value the repetition names.
                if !filled.is_empty() && trim_ows(&line).is_empty() {
                    continue;
                }
                if !read.contains(&line) {
                    out.extend(finding(&line));
                    read.push(line);
                }
            }
        } else if let Some(value) = &joined {
            out.extend(finding(value));
        }

        // A userinfo is no defect of the grammar, so it is not one more
        // `return` in the walk above: a malformed host or a stray octet
        // beside it would hide it, and the credential is out either way. Each
        // line is read on its own, since a second line is a reference the
        // sender generated too, and the join above reads neither.
        // cite(RFC 9110 § 4.2.4): "A sender MUST NOT generate the userinfo subcomponent (and its "@" delimiter) when an "http" or "https" URI reference is generated within a message as a target URI or field value."
        for line in crate::helpers::headers::field_lines_as_written(&resp.headers, "location") {
            if let Some(userinfo) =
                crate::helpers::authority::http_reference_userinfo(trim_ows(&line))
            {
                out.push(
                    ctx.report_with(&URI_USERINFO_FORBIDDEN, userinfo.message("Location value")),
                );
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &LocationHeaderUriValid;

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::{HeaderName, HeaderValue};
    use rstest::rstest;

    /// One constructor for every fixture, taking the field's octets as written and
    /// as many field lines as the case needs. Two of this rule's checks are about
    /// what `to_str` refuses and about how many lines there are, so a fixture that
    /// can only express one line of visible US-ASCII cannot reach them.
    fn make_tx_with_locs(locs: &[&[u8]]) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut headers = crate::test_helpers::make_headers_from_pairs(&[]);
        for loc in locs {
            headers.append(
                HeaderName::from_static("location"),
                HeaderValue::from_bytes(loc).expect("test fixture is a field value"),
            );
        }
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 302,
            version: "HTTP/1.1".into(),
            headers,
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        tx
    }

    /// The value is named, and the octet's percent-encoding is the repair: an
    /// unexpanded `${UID}` template in a redirect is a long value to search.
    #[test]
    fn a_character_no_uri_admits_names_the_value_and_its_encoding() {
        let tx = make_tx_with_locs(&[b"https://a.example/p?u=${UID}"]);
        let found = crate::test_helpers::run_rule_all(
            &LocationHeaderUriValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "location_header_uri_valid",
            ]),
        );
        let m = &found
            .iter()
            .find(|v| v.violation == "uri_character_forbidden")
            .expect("the octet")
            .message;
        assert!(m.contains("'https://a.example/p?u=${UID}'"), "{m}");
        assert!(m.ends_with("write it as %7B"), "{m}");
    }

    /// A redirect to a scheme with no host after it. The generic syntax
    /// generates the value; the two scheme definitions are what refuse it, so a
    /// reference under any other scheme is outside the sentence and is
    /// accepted — the same reading the request target's rule and `Referer` make,
    /// under the same id.
    #[rstest]
    #[case(b"https:///page", "4.2.2")]
    #[case(b"http:///page", "4.2.1")]
    #[case(b"HTTPS://?q=1", "4.2.2")]
    #[case(b"https://user@/page", "4.2.2")]
    // A network-path reference takes the target's scheme, which is one of
    // the two, and keeps its empty authority when it resolves.
    #[case(b"///page", "network-path reference")]
    #[case(b"//user@/page", "network-path reference")]
    fn an_http_redirect_to_no_host_is_reported(#[case] value: &[u8], #[case] section: &str) {
        let v = judge(&make_tx_with_locs(&[value])).expect("a finding");
        assert_eq!(v.violation, "uri_host_empty");
        assert!(v.message.contains(section), "{}", v.message);
    }

    #[rstest]
    #[case(b"file:///etc/hosts")]
    #[case(b"ftp:///pub")]
    #[case(b"/page")]
    #[case(b"//example.com/page")]
    #[case(b"https://example.com/page")]
    fn a_reference_outside_the_two_schemes_keeps_its_empty_host(#[case] value: &[u8]) {
        assert!(
            judge(&make_tx_with_locs(&[value])).is_none(),
            "{}",
            String::from_utf8_lossy(value)
        );
    }

    /// The repetition is one finding and each distinct line is still read: a
    /// malformed first line beside a good one draws its own finding.
    /// An empty line beside a reference joins nothing, so the repetition
    /// names the reference a combining recipient reads and the empty line it
    /// left out, and no second finding calls the field empty.
    #[rstest::rstest]
    #[case::empty_first(&["", "http://bar/"], "Every other line is empty: a recipient joining the lines reads 'http://bar/'")]
    #[case::empty_last(&["http://bar/", " "], "Every other line is empty: a recipient joining the lines reads 'http://bar/'")]
    #[case::all_empty(&["", ""], "Every line is empty")]
    fn an_empty_line_beside_a_reference_joins_nothing(#[case] lines: &[&str], #[case] said: &str) {
        let pairs: Vec<(&str, &str)> = lines.iter().map(|l| ("location", *l)).collect();
        let tx = crate::test_helpers::make_test_transaction_with_response(301, &pairs);
        let found = crate::test_helpers::run_rule_all(
            &LocationHeaderUriValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "location_header_uri_valid",
            ]),
        );
        let dup: Vec<_> = found
            .iter()
            .filter(|v| v.violation == "field_line_duplicated")
            .collect();
        assert_eq!(dup.len(), 1, "{lines:?}: {found:?}");
        assert!(
            dup[0].message.contains(said),
            "{lines:?}: {}",
            dup[0].message
        );
        assert!(
            !dup[0].message.contains("neither resource"),
            "{}",
            dup[0].message
        );
        let empty = found
            .iter()
            .filter(|v| v.violation == "location_empty")
            .count();
        assert_eq!(
            empty,
            usize::from(lines.iter().all(|l| l.trim().is_empty())),
            "{lines:?}: {found:?}"
        );
    }

    #[test]
    fn a_repeated_field_is_still_read_line_by_line() {
        let ids = |lines: &[&str]| -> Vec<String> {
            let pairs: Vec<(&str, &str)> = lines.iter().map(|l| ("location", *l)).collect();
            let tx = crate::test_helpers::make_test_transaction_with_response(302, &pairs);
            crate::test_helpers::run_rule_all(
                &LocationHeaderUriValid,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "location_header_uri_valid",
                ]),
            )
            .into_iter()
            .map(|v| v.violation)
            .collect()
        };
        let bad = ids(&["/a b", "/c"]);
        assert!(bad.iter().any(|v| v == "field_line_duplicated"), "{bad:?}");
        assert!(
            bad.iter().any(|v| v == "uri_character_forbidden"),
            "{bad:?}"
        );
        let good = ids(&["/c", "/c"]);
        assert_eq!(good, ["field_line_duplicated"], "{good:?}");
    }

    /// The empty-host finding shows the reference with its password withheld,
    /// as the userinfo finding beside it does.
    #[test]
    fn a_redirect_to_no_host_withholds_the_password() {
        let v = judge(&make_tx_with_locs(&[b"https://u:s3cret@/page"])).expect("a finding");
        assert_eq!(v.violation, "uri_host_empty");
        assert!(!v.message.contains("s3cret"), "{}", v.message);
    }

    /// An authority with a second `@` is reported, under any scheme, and
    /// neither the sentence nor the value it shows prints what follows the
    /// userinfo's first colon.
    #[rstest]
    #[case::other_scheme(b"ftp://user:s3cret@mail@files.example/pub/")]
    #[case::no_host(b"sc://te@s:s3cret@/")]
    fn a_second_at_sign_is_reported_without_the_password(#[case] value: &[u8]) {
        let v = judge(&make_tx_with_locs(&[value])).expect("a finding");
        assert_eq!(v.violation, "uri_userinfo_character_forbidden");
        assert!(!v.message.contains("s3cret"), "{}", v.message);
    }

    fn judge(tx: &crate::http_transaction::HttpTransaction) -> Option<Violation> {
        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "location_header_uri_valid",
        ]);
        crate::test_helpers::run_rule(
            &LocationHeaderUriValid,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        )
    }

    #[rstest]
    #[case(b"https://example.com/path")]
    #[case(b"/relative/path")]
    #[case(b"/path%20with%20spaces")]
    // Every `sub-delim` and `gen-delim` is a URI character wherever it appears;
    // the comma in particular is what makes this field impossible to recombine.
    #[case(b"/archive/1996,1997")]
    #[case(b"//example.com/network-path")]
    #[case(b"?query-only=1")]
    #[case(b"#fragment-only")]
    #[case(b"/a!$&'()*+;=:@~-._")]
    fn a_uri_reference_is_not_reported(#[case] loc: &[u8]) {
        let v = judge(&make_tx_with_locs(&[loc]));
        assert!(v.is_none(), "{:?}: {v:?}", loc);
    }

    #[rstest]
    // Not "not valid UTF-8": %xFF is `obs-text`, a legal field-value octet that no
    // URI-reference admits, and the finding names it.
    #[case(b"/caf\xff", "0xFF")]
    // Valid UTF-8 and still not a URI: the old guard called this one a UTF-8 error
    // too, which was wrong about the value as well as about the field.
    #[case("/caf\u{e9}".as_bytes(), "0xC3")]
    #[case(b"https://example.com/ bad", "' '")]
    #[case(b"/tab\there", "0x09")]
    #[case(b"/angle<brackets>", "'<'")]
    #[case(b"/back\\slash", "'\\'")]
    #[case(b"/brace{s}", "'{'")]
    #[case(b"/quote\"x", "'\"'")]
    fn an_octet_no_uri_reference_admits_is_reported_as_that(
        #[case] loc: &[u8],
        #[case] octet: &str,
    ) {
        let v = judge(&make_tx_with_locs(&[loc])).expect("expected a finding");
        assert!(
            v.message.contains("no URI-reference admits") && v.message.contains(octet),
            "{}",
            v.message
        );
        assert!(!v.message.contains("UTF-8"), "{}", v.message);
    }

    #[test]
    fn two_field_lines_are_reported_as_the_singleton_they_break() {
        // Both lines are perfectly good URI-references, and their §5.2 recombination
        // "/first,/second" is a third one — which is the whole point of the check
        // and the reason it cannot be the join every other singleton in the tree
        // uses.
        let v = judge(&make_tx_with_locs(&[b"/first", b"/second"])).expect("expected a finding");
        // Pinned whole, because the finding is written in two functions now and
        // the second one carries § 10.2.2's reason -- the half that distinguishes
        // this field from a singleton whose join is merely malformed.
        assert_eq!(
            v.message,
            "Location is written on 2 header lines, which recombine into the one value \
             '/first,/second'; the field is a singleton — `Location = URI-reference` has no \
             comma-separated-list alternative — so a sender must not generate more than one field \
             line for it (RFC 9110 §5.3). The comma a recipient joins them with is a valid data \
             character inside a URI-reference, so the combined value is a well-formed reference \
             to neither resource (RFC 9110 §10.2.2)"
        );
        assert!(judge(&make_tx_with_locs(&[b"/first"])).is_none());
        // The message is this field's and the id is not: a second field line is
        // § 5.3's defect about the message, whichever field carried it.
        assert_eq!(v.violation, "field_line_duplicated");
    }

    #[test]
    fn an_empty_value_is_reported_as_advice_and_says_so() {
        // `relative-part` admits `path-empty`, so this is a same-document reference
        // and no sentence forbids it. The message carries that, and the test pins
        // the wording so a later "tidying" commit cannot quietly upgrade the claim.
        let v = judge(&make_tx_with_locs(&[b""])).expect("expected a finding");
        assert!(
            v.message.contains("advice, not a violation"),
            "{}",
            v.message
        );
        assert!(
            v.message.contains("same-document reference"),
            "{}",
            v.message
        );
        // `info`, with the same empty reference in the two sibling fields: the
        // entry is the field's because the reference has no defect to report.
        assert_eq!(v.violation, "location_empty");
        assert_eq!(v.severity, crate::lint::Severity::Info);
    }

    #[test]
    fn a_value_of_only_ows_is_the_empty_value_and_not_a_character_finding() {
        // §5.5 excludes leading and trailing whitespace *before* the value is
        // evaluated, so this is not a message carrying two spaces — it is a message
        // carrying nothing.
        let v = judge(&make_tx_with_locs(&[b"  "])).expect("expected a finding");
        assert!(
            v.message.contains("advice, not a violation"),
            "{}",
            v.message
        );
    }

    #[test]
    fn obs_text_is_not_whitespace_and_is_not_trimmed_away() {
        // %xA0 is NO-BREAK SPACE in Latin-1 and `str::trim` removes it. It is an
        // octet, so the finding has to be about the octet and not about an empty
        // value.
        let v = judge(&make_tx_with_locs(&[b"\xa0"])).expect("expected a finding");
        assert!(v.message.contains("0xA0"), "{}", v.message);
    }

    #[rstest]
    #[case(b"/bad%2Gchar", "Invalid percent-encoding")]
    #[case(b"/truncated%2", "Percent-encoding incomplete")]
    fn a_malformed_triplet_is_reported(#[case] loc: &[u8], #[case] expected: &str) {
        let v = judge(&make_tx_with_locs(&[loc])).expect("expected a finding");
        assert!(v.message.contains(expected), "{}", v.message);
    }

    /// `uri-host [ ":" port ]` is one production and four fields read it, so a
    /// case here is a case about the composition rather than about this field:
    /// each defect the shared reader can answer with reaches its own id, and a
    /// conforming authority reaches none. Written in both directions because
    /// the reading is a `return` inside a funnel — a guard that engaged on
    /// every value would pass a one-directional test just as well.
    #[rstest]
    #[case(b"http://[::1/p", "uri_host_closing_bracket_missing")]
    #[case(b"http://[not:an:addr:!]/p", "uri_host_ip_literal_malformed")]
    #[case(b"http://ex[ample.test/p", "uri_host_bracket_forbidden")]
    #[case(b"http://example.test:80a/p", "uri_port_character_forbidden")]
    fn an_authority_that_derives_from_no_host_production_is_reported(
        #[case] loc: &[u8],
        #[case] id: &str,
    ) {
        let v = judge(&make_tx_with_locs(&[loc])).expect("expected a finding");
        assert_eq!(v.violation, id, "{}", v.message);
        assert!(
            v.message.contains("does not carry a well-formed authority"),
            "{}",
            v.message
        );
    }

    /// The other direction, and the two things that make it worth its own case.
    /// An IPv6 literal and a port are exactly what the reader is written to
    /// take apart, so a value carrying both is where an over-eager guard shows;
    /// and a reference with no authority at all must reach the reader and come
    /// back with nothing to say rather than being skipped by the caller. A
    /// userinfo is stepped over by the host reader: it is § 4.2.4's finding,
    /// and the only one such a value draws.
    #[rstest]
    #[case(b"https://[2001:db8::1]:8443/p")]
    #[case(b"https://example.test:8443/p")]
    #[case(b"https://user:pw@example.test/p")]
    #[case(b"/no-authority-at-all")]
    #[case(b"https://[v7.abc]/p")]
    fn a_well_formed_authority_is_not_reported(#[case] loc: &[u8]) {
        let v: Vec<_> = judge_all(&make_tx_with_locs(&[loc]))
            .into_iter()
            .filter(|v| v.violation != "uri_userinfo_forbidden")
            .collect();
        assert!(v.is_empty(), "{:?}: {v:?}", loc);
    }

    /// A square bracket is read by which side of the authority it is on: past
    /// it, in a path, a query or a fragment, it is data; inside it, outside a
    /// literal, it is the host's finding and stays the host's.
    #[rstest]
    #[case(b"/a]b", "uri_bracket_forbidden")]
    #[case(b"/next#a[1]", "uri_bracket_forbidden")]
    #[case(b"https://example.com/next?coppa=[COPPA]", "uri_bracket_forbidden")]
    #[case(b"https://a]b.example/next", "uri_host_bracket_forbidden")]
    fn a_square_bracket_is_read_by_its_side_of_the_authority(#[case] loc: &[u8], #[case] id: &str) {
        let ids: Vec<_> = judge_all(&make_tx_with_locs(&[loc]))
            .into_iter()
            .map(|v| v.violation)
            .collect();
        assert_eq!(ids, [id], "{:?}", String::from_utf8_lossy(loc));
    }

    /// The first `#` begins the fragment, and `fragment = *( pchar / "/" /
    /// "?" )` lists no `#`: a second one is reported, one written `%23` is
    /// data, and `/` and `?` are the fragment's own.
    #[rstest]
    #[case(b"/next#a#b", true)]
    #[case(b"https://example.com/next#x#", true)]
    #[case(b"/next#a%23b", false)]
    #[case(b"/next?q=1#a/b?c", false)]
    #[case(b"/next#", false)]
    fn a_fragment_holds_no_number_sign_of_its_own(#[case] loc: &[u8], #[case] reported: bool) {
        let ids: Vec<_> = judge_all(&make_tx_with_locs(&[loc]))
            .into_iter()
            .map(|v| v.violation)
            .collect();
        let want: &[&str] = if reported {
            &["uri_fragment_character_forbidden"]
        } else {
            &[]
        };
        assert_eq!(ids, want, "{:?}", String::from_utf8_lossy(loc));
    }

    /// The scheme's three defects are RFC 3986 § 3.1's, so the id is the
    /// production's and the field is named in the sentence around it — where
    /// the wrapper used to prepend "Invalid scheme in value" to a message that
    /// already said which value.
    #[test]
    fn invalid_scheme_start_is_violation() {
        let v = judge(&make_tx_with_locs(&[b"1http://ex"])).expect("expected a finding");
        assert_eq!(v.violation, "uri_scheme_leading_letter_missing");
        assert!(
            v.message.contains("Location value's scheme"),
            "{}",
            v.message
        );
    }

    #[test]
    fn invalid_scheme_char_is_violation() {
        // "!" is a `sub-delim`, so the alphabet check passes it and the `scheme`
        // production is what rejects it — two questions, two checks.
        let v = judge(&make_tx_with_locs(&[b"ht!tp://ex"])).expect("expected a finding");
        assert_eq!(v.violation, "uri_scheme_character_forbidden");
        assert!(v.message.contains("invalid character"), "{}", v.message);
    }

    #[test]
    fn no_location_field_is_not_a_finding() {
        assert!(judge(&make_tx_with_locs(&[])).is_none());
    }

    fn judge_all(tx: &crate::http_transaction::HttpTransaction) -> Vec<Violation> {
        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "location_header_uri_valid",
        ]);
        crate::test_helpers::run_rule_all(
            &LocationHeaderUriValid,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        )
    }

    fn userinfo_findings(locs: &[&[u8]]) -> Vec<Violation> {
        judge_all(&make_tx_with_locs(locs))
            .into_iter()
            .filter(|v| v.violation == "uri_userinfo_forbidden")
            .collect()
    }

    /// § 4.2.4 forbids the subcomponent in an `http` or `https` reference, and
    /// the `@` it reads is the authority's: one in a path, a query or a fragment
    /// is data, and one under another scheme is outside the sentence. A
    /// network-path reference takes the target URI's scheme.
    #[rstest]
    #[case::password(b"https://user:s3cret@example.com/next", 1)]
    #[case::user_only(b"http://admin@example.com/p", 1)]
    #[case::empty_userinfo(b"https://@example.com/p", 1)]
    #[case::scheme_in_capitals(b"HTTPS://user@example.com/", 1)]
    #[case::network_path(b"//user@example.com/p", 1)]
    #[case::host_that_looks_like_another(b"https://www.example.com@attacker.example/", 1)]
    #[case::other_scheme(b"ftp://user@files.example.com/f", 0)]
    #[case::at_in_path(b"https://example.com/~u@x/p", 0)]
    #[case::at_in_query(b"/p?mail=a@example.com", 0)]
    #[case::at_in_fragment(b"https://example.com/p#a@b", 0)]
    #[case::no_authority(b"http:/p@x", 0)]
    fn a_userinfo_in_an_http_reference_is_reported(#[case] value: &[u8], #[case] expected: usize) {
        let v = userinfo_findings(&[value]);
        assert_eq!(
            v.len(),
            expected,
            "{}: {v:?}",
            String::from_utf8_lossy(value)
        );
    }

    /// The credential is out once sent, and a report printing it would be one
    /// more place it is written down in clear.
    #[test]
    fn the_password_is_withheld_from_the_finding() {
        let v = userinfo_findings(&[b"https://user:s3cret@example.com/next"]);
        assert!(
            v[0].message.contains("'https://user:...@example.com/next'"),
            "{}",
            v[0].message
        );
        assert!(!v[0].message.contains("s3cret"), "{}", v[0].message);
        assert!(v[0].message.contains("RFC 3986 §3.2.1"), "{}", v[0].message);

        let user_only = userinfo_findings(&[b"http://admin@example.com/p"]);
        assert!(
            !user_only[0].message.contains("withheld"),
            "{}",
            user_only[0].message
        );
    }

    /// The userinfo is read beside the grammar walk, so a defect the walk
    /// returns on does not hide it, and each line is read on its own.
    #[rstest]
    #[case::host_defect(&[b"https://user@[::1/p".as_slice()], "uri_host_closing_bracket_missing")]
    #[case::second_line(&[b"/a".as_slice(), b"https://user@example.com/b"], "field_line_duplicated")]
    fn a_userinfo_is_reported_beside_the_walks_finding(
        #[case] locs: &[&[u8]],
        #[case] beside: &str,
    ) {
        let ids: Vec<String> = judge_all(&make_tx_with_locs(locs))
            .into_iter()
            .map(|v| v.violation)
            .collect();
        assert!(ids.iter().any(|id| id == beside), "{ids:?}");
        assert!(
            ids.iter().any(|id| id == "uri_userinfo_forbidden"),
            "{ids:?}"
        );
    }

    #[test]
    fn published_examples_are_judged_by_this_rule() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = LocationHeaderUriValid;

        for ex in rule.examples() {
            let mut locs: Vec<&[u8]> = Vec::new();
            for (i, line) in ex.snippet.lines().enumerate() {
                if line.is_empty() {
                    break;
                }
                if i == 0 {
                    assert!(
                        line.starts_with("HTTP/1.1 "),
                        "the first line of an example is its status line: {line:?}"
                    );
                    continue;
                }
                let (name, value) = line.split_once(':').unwrap_or_else(|| {
                    panic!("example header line is not `Name: value`: {line:?}")
                });
                assert_eq!(name.to_ascii_lowercase(), "location", "{line:?}");
                locs.push(value.trim().as_bytes());
            }

            let v = judge(&make_tx_with_locs(&locs));
            match ex.compliance {
                Compliance::Compliant => assert!(v.is_none(), "{}: {v:?}", ex.snippet),
                Compliance::NonCompliant => assert!(v.is_some(), "{}", ex.snippet),
            }
        }
    }

    #[test]
    fn needs_a_response() {
        let rule = LocationHeaderUriValid;
        assert!(rule.needs_response());
    }

    /// An http or https reference whose scheme no `//` follows names no
    /// authority, which the two schemes' grammars require; a relative reference
    /// and another scheme are not this.
    #[rstest]
    #[case(b"http:/a.example/x", Some("4.2.1"))]
    #[case(b"https:a.example", Some("4.2.2"))]
    #[case(b"HTTPS:/x", Some("4.2.2"))]
    #[case(b"https://a.example/x", None)]
    #[case(b"/x", None)]
    #[case(b"mailto:a@b.example", None)]
    #[case(b"ftp:/x", None)]
    fn a_reference_naming_no_authority_is_reported(
        #[case] value: &[u8],
        #[case] section: Option<&str>,
    ) {
        let v = judge(&make_tx_with_locs(&[value]));
        match section {
            Some(section) => {
                let v = v.expect("a finding");
                assert_eq!(
                    v.violation,
                    "uri_authority_missing",
                    "{}",
                    String::from_utf8_lossy(value)
                );
                assert!(v.message.contains(section), "{}", v.message);
            }
            // Each of these is a reference the rule has nothing to say about.
            None => assert!(v.is_none(), "{}: {v:?}", String::from_utf8_lossy(value)),
        }
    }

    /// A well-formed authority a browser's URL parser refuses or reads as
    /// another address, on an `http` or `https` reference or a network-path
    /// one; under another scheme the host is opaque to it, and a dotted quad
    /// written as itself is no difference.
    #[rstest]
    #[case("https://a.example:65536/", Some("uri_port_invalid"), "port 65536")]
    #[case("https://a.example:065536/", Some("uri_port_invalid"), "port 065536")]
    #[case("https://256.1.1.1/", Some("uri_host_invalid"), "'256.1.1.1'")]
    #[case("http://1.2.3.4.5/", Some("uri_host_invalid"), "'1.2.3.4.5'")]
    #[case("https://a.256/", Some("uri_host_invalid"), "'a.256'")]
    #[case(
        "https://010.0.0.1/x",
        Some("uri_host_ambiguous"),
        "IPv4 address 8.0.0.1"
    )]
    #[case(
        "https://0x7f.1/",
        Some("uri_host_ambiguous"),
        "IPv4 address 127.0.0.1"
    )]
    #[case("//127.1/", Some("uri_host_ambiguous"), "IPv4 address 127.0.0.1")]
    #[case("https://a.example:443/", None, "")]
    #[case("https://192.0.2.1/", None, "")]
    #[case("https://a.example/", None, "")]
    #[case("https://a1/", None, "")]
    #[case("ftp://256.1.1.1/", None, "")]
    #[case("/relative", None, "")]
    fn a_browser_reads_the_authority_its_own_way(
        #[case] loc: &str,
        #[case] expected: Option<&str>,
        #[case] said: &str,
    ) {
        let tx =
            crate::test_helpers::make_test_transaction_with_response(302, &[("location", loc)]);
        let found = crate::test_helpers::run_rule_all(
            &LocationHeaderUriValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "location_header_uri_valid",
            ]),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, Vec::from_iter(expected), "{loc}: {found:?}");
        if expected.is_some() {
            assert!(found[0].message.contains(said), "{}", found[0].message);
        }
    }
}
