// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! The `Forwarded` field's syntax, read as the grammar that defines it.
//!
//! Three productions meet in one field value and only one of them is HTTP's.
//! The list and its members are RFC 7239 §4's, a node identifier is §6's, and
//! `host` and `proto` are handed to RFC 3986's by §5.3 and §5.4 — which is where
//! a check reaching for `token` because the value looked token-shaped goes
//! wrong, since `token` admits characters none of those three productions do.

use crate::helpers::forwarded_node::NodeForm;
use crate::helpers::list::{split_commas_respecting_quotes, split_semicolons_respecting_quotes};
use crate::helpers::quoted_string::unescape_quoted_string;
use crate::helpers::token::find_invalid_token_char;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::forwarded::{
    FORWARDED_ELEMENT_WHITESPACE_FORBIDDEN, FORWARDED_PAIR_EQUALS_MISSING,
    FORWARDED_PAIR_VALUE_EMPTY, FORWARDED_PARAMETER_DUPLICATED, FORWARDED_RESPONSE_FORBIDDEN,
    RFC_7239_4,
};
use crate::violations::list::{
    LIST_MEMBER_EMPTY, LIST_MEMBER_MISSING, RFC_9110_5_6_1_1, RFC_9110_5_6_1_2,
};
use crate::violations::node::{
    node_defect, NODE_IPV4_ADDRESS_MALFORMED, NODE_IPV6_ADDRESS_MALFORMED,
    NODE_IPV6_BRACKETS_MISSING, NODE_IPV6_CLOSING_BRACKET_MISSING,
    NODE_IPV6_REPRESENTATION_INVALID, NODE_MALFORMED, NODE_PORT_MALFORMED, RFC_7239_6,
    RFC_7239_6_1,
};
use crate::violations::quoted_pair::QUOTED_PAIR_MALFORMED;
use crate::violations::quoted_string::{
    quoted_string_defect, QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    QUOTED_STRING_DELIMITER_MISSING, QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN, RFC_9110_5_6_4,
};
use crate::violations::token::{
    token_character, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN, TOKEN_EMPTY,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::uri::{
    host_and_port, scheme_name, PERCENT_ENCODING_DIGITS_MISSING, PERCENT_ENCODING_MALFORMED,
    RFC_3986_2_1, RFC_3986_3_1, RFC_3986_3_2_2, RFC_3986_3_2_3, URI_HOST_BRACKET_FORBIDDEN,
    URI_HOST_CHARACTER_FORBIDDEN, URI_HOST_CLOSING_BRACKET_MISSING,
    URI_HOST_IP_LITERAL_DELIMITER_MISSING, URI_HOST_IP_LITERAL_MALFORMED,
    URI_HOST_TRAILING_CHARACTER_FORBIDDEN, URI_PORT_CHARACTER_FORBIDDEN,
    URI_SCHEME_CHARACTER_FORBIDDEN, URI_SCHEME_EMPTY, URI_SCHEME_LEADING_LETTER_MISSING,
};
use crate::violations::ViolationDef;

/// The defects the four registered parameters report, and not one of them is
/// this field's. `for` and `by` are §6's node identifier, `host` is the `Host`
/// field's ABNF and `proto` is a URI scheme name — the same three productions
/// `x_forwarded_consistent` measures its members against, because §7.4 says the
/// legacy fields convert into these very parameters. **Every id here is the same
/// id that rule reports**, which is the whole premise of the campaign holding at
/// a pair of rules rather than in the abstract, and it is why the two node
/// defects that spelling makes unreachable there are reachable here.
///
/// The `quoted_string_*` four are here for the same reason: `value = token /
/// quoted-string` borrows RFC 9110's production whole, so a parameter value that
/// opens with a DQUOTE and then fails is failing at *that* grammar and reports
/// its id. The control-character one is declared and unreachable from any rule
/// reading a field value — a `HeaderValue` admits no octet below SP but HTAB,
/// and no DEL — which is a fact about the transport rather than about this
/// field's grammar.
///
/// **The field's own grammar is the last block, and it is five entries and three
/// borrows.** The element and the pair are §4's, so
/// [`crate::violations::forwarded`] holds them; the empty parameter *name* is
/// not, because §4 writes that half as `token` unmodified and
/// `token = 1*tchar` has a floor of its own; and the two list defects are
/// HTTP's, because §3 says the field borrows the list rule extension rather
/// than defining one.
static DECLARED: &[&ViolationDef] = &[
    &NODE_IPV6_BRACKETS_MISSING,
    &NODE_IPV6_CLOSING_BRACKET_MISSING,
    &NODE_IPV6_ADDRESS_MALFORMED,
    &NODE_IPV4_ADDRESS_MALFORMED,
    &NODE_MALFORMED,
    &NODE_IPV6_REPRESENTATION_INVALID,
    &NODE_PORT_MALFORMED,
    &URI_SCHEME_EMPTY,
    &URI_SCHEME_LEADING_LETTER_MISSING,
    &URI_SCHEME_CHARACTER_FORBIDDEN,
    &URI_HOST_CLOSING_BRACKET_MISSING,
    &URI_HOST_TRAILING_CHARACTER_FORBIDDEN,
    &URI_HOST_IP_LITERAL_DELIMITER_MISSING,
    &URI_HOST_IP_LITERAL_MALFORMED,
    &URI_HOST_BRACKET_FORBIDDEN,
    &URI_HOST_CHARACTER_FORBIDDEN,
    &URI_PORT_CHARACTER_FORBIDDEN,
    &PERCENT_ENCODING_DIGITS_MISSING,
    &PERCENT_ENCODING_MALFORMED,
    &QUOTED_STRING_DELIMITER_MISSING,
    &QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN,
    &QUOTED_PAIR_MALFORMED,
    &QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    &QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &TOKEN_CHARACTER_FORBIDDEN,
    &TOKEN_EMPTY,
    &FORWARDED_ELEMENT_WHITESPACE_FORBIDDEN,
    &FORWARDED_PAIR_EQUALS_MISSING,
    &FORWARDED_PAIR_VALUE_EMPTY,
    &FORWARDED_PARAMETER_DUPLICATED,
    &LIST_MEMBER_MISSING,
    &LIST_MEMBER_EMPTY,
    &FORWARDED_RESPONSE_FORBIDDEN,
];

/// Every octet of a field line as the `char` of the same value.
///
/// `to_str` refuses every octet outside visible US-ASCII and this field's value
/// production does not: `qdtext` admits `obs-text`, so `foo="Ünix"` is a
/// conforming extension parameter that the old reader announced as a value "not
/// valid UTF-8" — a claim about an encoding, on a field where no encoding was
/// ever applied, standing in for the check that had something to say.
///
/// The mapping is a bijection. Every character the grammar is built from is
/// ASCII and crosses it unchanged, and every octet no production admits arrives
/// as a `char` no production admits either, at the check that owns it.
///
// cite(RFC 9110 § 5.6.4): "qdtext         = HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text"
fn field_line(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

/// A `for=` / `by=` value, after quoted-string unescaping: RFC 7239 §6's `node`.
///
/// The production is shared with the legacy `X-Forwarded-For` / `X-Forwarded-By`
/// family, which §7.4 converts into these very parameters, so it lives in
/// [`crate::helpers::forwarded_node`] and this function supplies the subject its
/// findings name. Returns the defect and its text, or `None` when the value is
/// a node.
// cite(RFC 7239 § 5.2): "The syntax of a "for" value, after potential quoted-string unescaping, conforms to the "node" ABNF described in Section 6."
// cite(RFC 7239 § 5.1): "The syntax of a "by" value, after potential quoted-string unescaping, conforms to the "node" ABNF described in Section 6."
fn validate_node(param: &str, value: &str) -> Option<(&'static ViolationDef, String)> {
    crate::helpers::forwarded_node::validate_node(value, NodeForm::Forwarded)
        .err()
        .map(|defect| {
            (
                node_defect(defect),
                format!("Forwarded '{}' {}", param, defect.message()),
            )
        })
}

/// A `host=` value, after unescaping: the `Host` field's own ABNF.
// cite(RFC 7239 § 5.3): "The syntax for a "host" value, after potential quoted-string unescaping, MUST conform to the Host ABNF described in Section 5.4 of [RFC7230]."
// cite(RFC 9110 § 7.2, label: Host grammar): "Host = uri-host [ ":" port ]"
fn validate_host(value: &str) -> Option<(&'static ViolationDef, String)> {
    crate::helpers::authority::validate_host_and_optional_port(value)
        .err()
        .map(|defect| {
            (
                host_and_port(defect),
                format!(
                    "Forwarded 'host' is not a Host field value: {}",
                    defect.message()
                ),
            )
        })
}

/// A `proto=` value, after unescaping: a URI scheme name.
///
/// The MUST has two halves and this is the first. A scheme is also required to
/// be registered with IANA, and the registry is open — anyone may register one
/// through the procedures RFC 7595 sets out — so an unregistered name is not a
/// finding a fixed list in this file could reach. `http` and `https` are what
/// §5.4 calls typical, not what it permits.
///
// cite(RFC 7239 § 5.4): "The syntax of a "proto" value, after potential quoted-string unescaping, MUST conform to the URI scheme name as defined in Section 3.1 in [RFC3986] and registered with IANA according to [RFC4395]."
fn validate_proto(value: &str) -> Option<(&'static ViolationDef, String)> {
    crate::helpers::scheme::validate_scheme_name(value)
        .err()
        .map(|defect| {
            (
                scheme_name(defect),
                format!(
                    "Forwarded 'proto' is not a URI scheme name: {}",
                    defect.message()
                ),
            )
        })
}

pub struct ForwardedHeaderValid;

impl ForwardedHeaderValid {
    /// One `forwarded-element`: the semicolon-separated sublist of pairs.
    ///
    /// The element arrives trimmed of the whitespace the *list* allows around
    /// its commas. Everything inside it is the element's own production, which
    /// has no `OWS` in it anywhere.
    ///
    /// **The pairs of one element are a repetition and answer one apiece.**
    /// `forwarded-element = [ forwarded-pair ] *( ";" [ forwarded-pair ] )`
    /// writes them beside each other, so an element whose `by` names no node
    /// and whose `proto` names no scheme is two corrections on one hop — and
    /// the walk over the elements above was closed while this walk, one level
    /// down inside an element, still answered once.
    fn check_element(&self, elem: &str, ctx: &crate::rules::RuleContext<'_>) -> Vec<Violation> {
        // §7.1's whitespace is the list's, between elements; the element itself
        // is `[ forwarded-pair ] *( ";" [ forwarded-pair ] )` and generates none
        // — not around a semicolon, not around the `=`. Asked here, quote-aware,
        // because SP and HTAB are `qdtext` and a value that quotes them is
        // conforming.
        //
        // cite(RFC 7239 § 7.1): "Note that an HTTP list allows white spaces to occur between the identifiers, and the list may be split over multiple header fields."
        if let Some(c) = whitespace_outside_quotes(elem) {
            // Ends the element. Whitespace the production never prints makes
            // every boundary below a guess -- which of `for= 1;by=2`'s halves
            // the space belongs to is exactly what the grammar was going to
            // decide -- so a claim about the pairs would be a claim about a
            // reading that did not happen.
            return vec![ctx.by_client().report_with(
                &FORWARDED_ELEMENT_WHITESPACE_FORBIDDEN,
                format!(
                    "Forwarded element holds whitespace its grammar does not admit ({:?} in '{}')",
                    c, elem
                ),
            )];
        }

        // Each parameter at most once, in this element. Two elements naming the
        // same parameter are the ordinary case — a chain of proxies is a list of
        // elements each holding its own `for` — which is why the sentence says
        // "per field-value" and this set is per element.
        //
        // cite(RFC 7239 § 4): "Each parameter MUST NOT occur more than once per field-value."
        let mut seen: Vec<String> = Vec::new();

        let mut out = Vec::new();
        for param in split_semicolons_respecting_quotes(elem) {
            // `[ forwarded-pair ]` — the pair is optional at every position, so
            // `for=192.0.2.1;;proto=https` names two parameters and nothing else.
            if param.is_empty() {
                continue;
            }

            let Some((name, raw_value)) = param.split_once('=') else {
                out.push(ctx.by_client().report_with(
                    &FORWARDED_PAIR_EQUALS_MISSING,
                    format!(
                        "Forwarded element '{}' has a parameter '{}' with no '=' and no value",
                        elem, param
                    ),
                ));
                continue;
            };

            // `token` is `1*tchar`: a name is never empty, and `find_invalid_token_char`
            // says nothing about a string that has no characters to be wrong.
            // The floor belongs to the production and not to this field, which
            // is the same reading that sends the character below to `token`.
            if name.is_empty() {
                out.push(ctx.by_client().report_with(
                    &TOKEN_EMPTY,
                    format!(
                        "Forwarded element '{}' has a parameter '{}' with no name",
                        elem, param
                    ),
                ));
                continue;
            }
            // The name production is `token`, whole and unmodified, so the
            // character that fails it is the `token` subject's defect and not
            // this field's — the same id a media type's parameter name, a
            // cache directive and seventy-six other sites report.
            if let Some(c) = find_invalid_token_char(name) {
                out.push(ctx.by_client().report_with(
                    token_character(c),
                    format!(
                        "Forwarded element '{}' has a parameter name '{}' that is not a token ({:?} is not a tchar)",
                        elem, name, c
                    ),
                ));
                continue;
            }

            // cite(RFC 7239 § 4): "The parameter names are case-insensitive."
            let name_lc = name.to_ascii_lowercase();
            if seen.contains(&name_lc) {
                out.push(ctx.by_client().report_with(
                    &FORWARDED_PARAMETER_DUPLICATED,
                    format!(
                        "Forwarded element names the '{}' parameter more than once: '{}'",
                        name_lc, elem
                    ),
                ));
                continue;
            }
            seen.push(name_lc.clone());

            // The two alternatives of `value`. A quoted-string is checked as
            // one and then unescaped, because every sentence naming a
            // parameter's syntax below measures the value *after* unescaping; a
            // bare value has to be a token, which is what makes an address with
            // a port or a bracketed IPv6 literal a violation when it is written
            // unquoted, ':' and '[' being no part of `tchar`.
            //
            // cite(RFC 7239 § 4): "Note that as ":" and "[]" are not valid characters in "token", IPv6 addresses are written as "quoted-string"."
            // cite(RFC 7239 § 6): "It is important to note that an IPv6 address and any nodename with node-port specified MUST be quoted, since ":" is not an allowed character in "token"."
            let value = if raw_value.starts_with('"') {
                match unescape_quoted_string(raw_value) {
                    Ok(unescaped) => unescaped,
                    // The production is RFC 9110's and so is the defect: a
                    // parameter value that opens with a DQUOTE and then fails is
                    // failing at `quoted-string`, which this field borrows whole.
                    // The message still names the parameter, because that is what
                    // this rule knows and the catalogue does not.
                    Err(defect) => {
                        out.push(ctx.by_client().report_with(
                            quoted_string_defect(defect),
                            format!(
                                "Forwarded element '{}' has a '{}' that is not a well-formed quoted-string: {}",
                                elem,
                                name,
                                defect.message(raw_value)
                            ),
                        ));
                        continue;
                    }
                }
            } else {
                // The unquoted half of `value = token / quoted-string`, with
                // nothing in it: it derives from neither alternative, where the
                // `""` below derives from the second and unescapes to the same
                // nothing. One entry, and the parameter named in the message is
                // what tells the two apart.
                if raw_value.is_empty() {
                    out.push(ctx.by_client().report_with(
                        &FORWARDED_PAIR_VALUE_EMPTY,
                        format!(
                            "Forwarded element '{}' has a parameter '{}' with no value",
                            elem, param
                        ),
                    ));
                    continue;
                }
                if let Some(c) = find_invalid_token_char(raw_value) {
                    out.push(ctx.by_client().report_with(
                        token_character(c),
                        format!(
                            "Forwarded element '{}' has a '{}' whose value '{}' is neither a token ({} is not a tchar) nor a quoted-string",
                            crate::helpers::shown::shown_in_finding(elem),
                            crate::helpers::shown::shown_in_finding(name),
                            crate::helpers::shown::shown_in_finding(raw_value),
                            crate::helpers::shown::describe_char(c)
                        ),
                    ));
                    continue;
                }
                raw_value.to_string()
            };

            // `""` derives from `value`, so its emptiness is a finding only
            // where § 5 measures the unescaped value against a production that
            // is never empty: `node` for `for` and `by`, a scheme name for
            // `proto`. An extension parameter is asked to be a `forwarded-pair`
            // and nothing more, and that was measured above.
            // cite(RFC 7239 § 9): "New parameters and their values MUST conform with the forwarded-pair as defined in ABNF in Section 4."
            //
            // **`host` is not among them.** Its production is the `Host`
            // field's, whose `reg-name` is `*( … )`, and an empty `Host` is
            // what a client is required to send for a target with no
            // authority. `host=""` forwards that value as it arrived, so it
            // goes to the `Host` reader below, which accepts it.
            // cite(RFC 7239 § 5.3): "The "host" parameter is used to forward the original value of the "Host" header field."
            // cite(RFC 9112 § 3.2): "If the authority component is missing or undefined for the target URI, then a client MUST send a Host header field with an empty field value."
            let defined = matches!(name_lc.as_str(), "for" | "by" | "proto");
            if value.is_empty() && defined {
                out.push(ctx.by_client().report_with(
                    &FORWARDED_PAIR_VALUE_EMPTY,
                    format!(
                        "Forwarded element '{}' has a parameter '{}' with no value",
                        elem, param
                    ),
                ));
                continue;
            }

            let finding = match name_lc.as_str() {
                "for" | "by" => validate_node(&name_lc, &value),
                "host" => validate_host(&value),
                "proto" => validate_proto(&value),
                // An extension parameter, and there is no list of them to check
                // against: the registry is IANA's, adding to it takes IETF
                // Review, and what this rule can measure — that the pair is a
                // `forwarded-pair` — has already been measured above.
                //
                // cite(RFC 7239 § 5.5): "All extension parameters SHOULD be registered in the "HTTP Forwarded Parameter" registry."
                // cite(RFC 7239 § 9): "New parameters and their values MUST conform with the forwarded-pair as defined in ABNF in Section 4."
                _ => None,
            };
            // The three judges answer with a def as well as a message, so this
            // site chooses nothing: the id comes from the subject that owns the
            // production the value was measured against, and the severity from
            // that def rather than from this rule.
            if let Some((def, message)) = finding {
                out.push(ctx.by_client().report_with(def, message));
            }
        }

        out
    }

    /// One `Forwarded` field line: its elements' findings, and whether it carried
    /// an element at all. The `1#` floor is the field value's and not the line's,
    /// so the caller decides it over every line.
    fn check_field_line(
        &self,
        line: &str,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> (Vec<Violation>, bool) {
        // Quote-aware, because a comma inside a quoted-string is `qdtext` and
        // not a member separator: the recipient's list reader used here before
        // cut `foo="a,b"` in two and reported both halves of a conforming value.
        // It also dropped every empty element, which is the recipient's
        // requirement standing in for the sender's — and the sender's is the one
        // a syntax rule measures, so the element that contributes nothing to the
        // list is reported here rather than silently discarded.
        //
        // The `#` in the field's own production is the bridge to the two
        // requirements below: RFC 7239 does not define what a list is, it
        // borrows HTTP's, so what HTTP asks of a sender using the construct is
        // asked of a sender of this field.
        //
        // cite(RFC 7239 § 3): "This specification uses the Augmented Backus-Naur Form (ABNF) notation of [RFC5234] with the list rule extension defined in Section 7 of [RFC7230]."
        // cite(RFC 7239 § 4, label: Forwarded grammar): "Forwarded   = 1#forwarded-element"
        // cite(RFC 9110 § 5.6.1.1): "In any production that uses the list construct, a sender MUST NOT generate empty list elements."
        // One finding per element. `1#forwarded-element` names one proxy per
        // position -- each hop stating its own `for`, `by`, `host` and `proto`
        // -- so a line naming three elements that derive from no
        // `forwarded-element` is three hops the operator has to correct, and a
        // walk that returned at the first named one.
        let mut out = Vec::new();
        let mut carried_an_element = false;
        let mut saw_an_empty_element = false;
        // A line holding nothing is the list with no element, not one empty one.
        if crate::helpers::headers::trim_ows(line).is_empty() {
            return (out, carried_an_element);
        }

        for elem in split_commas_respecting_quotes(line) {
            if elem.is_empty() {
                // `1#` is unsatisfied by a line of these, and the count is what
                // says so: an empty element is not one of the elements present.
                //
                // What is reported is the *list's* defect and not the element's.
                // `forwarded-element` is `[ forwarded-pair ] *( ";" [ forwarded-pair ] )`,
                // so an element holding no pair at all is a string the element
                // production generates; what no expansion of `1#` generates is a
                // member that contributes nothing to the list, which is the
                // sender requirement cited above and the mistake — merged values
                // — that the recipient one exists to absorb.
                //
                // cite(RFC 9110 § 5.6.1.2): "Empty elements do not contribute to the count of elements present."
                saw_an_empty_element = true;
                continue;
            }
            carried_an_element = true;
            out.extend(self.check_element(elem, ctx));
        }

        if saw_an_empty_element {
            out.push(ctx.by_client().report_with(
                &LIST_MEMBER_EMPTY,
                format!("Forwarded field line holds an empty element: '{}'", line),
            ));
        }

        (out, carried_an_element)
    }
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_7239_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 7239",
    section: Some("5"),
    url: "https://www.rfc-editor.org/rfc/rfc7239.html#section-5",
    note: "The four registered parameters. `host` MUST conform to the Host ABNF and `proto` to a URI scheme name; extension parameters SHOULD be registered, in a registry this rule does not hold",
};
const RFC_7239_8_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 7239",
    section: Some("8.2"),
    url: "https://www.rfc-editor.org/rfc/rfc7239.html#section-8.2",
    note: "Why a response must not carry the field: it reveals the whole proxy chain to the client",
};
const RFC_9110_7_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("7.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-7.2",
    note: "`Host = uri-host [ \":\" port ]`, which §5.3 makes the syntax of a `host` parameter",
};

impl RuleMeta for ForwardedHeaderValid {
    fn id(&self) -> &'static str {
        "forwarded_header_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Validates `Forwarded` (RFC 7239 §4) against the grammar that defines it: the field is a list of elements, each a semicolon-separated sublist of `name=value` pairs whose names are tokens and whose values are tokens or quoted-strings, with no whitespace inside an element and no parameter named twice in one element.\n\nThe four registered parameters are checked against the sentences that define them. `for` and `by` must be a node identifier (RFC 7239 §6): an IPv4 address, a bracketed IPv6 address, `unknown`, or an obfuscated identifier — which **must begin with an underscore** and hold only letters, digits, `.`, `_` and `-` — each optionally followed by `:` and a port of one to five digits or an obfuscated port. An IPv6 address, and any node identifier carrying a port, must be written as a quoted-string, since `:` and `[]` are not token characters. `host` must conform to the `Host` field ABNF (RFC 9110 §7.2) and `proto` to a URI scheme name (RFC 3986 §3.1).\n\nA `Forwarded` field in a **response** is reported: RFC 7239 §4 restricts the field to requests, and §8.2 explains that copying it into a response reveals the whole proxy chain to the client.\n\nWhat this rule does not check: an extension parameter's name against the IANA \"HTTP Forwarded Parameters\" registry, or a `proto` value against the URI scheme registry — both registries are open and live elsewhere. A `Forwarded` field in a trailer section is reported by the trailer-fields rule, not here. The IPv6 recommendation of RFC 7239 §6.1 (RFC 5952 form: lowercase, zeroes compressed) is a SHOULD, and a value that parses but is written differently is reported as one."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_7239_4,
            RFC_7239_6,
            RFC_7239_6_1,
            RFC_7239_5,
            RFC_7239_8_2,
            RFC_9110_7_2,
            RFC_3986_3_1,
            RFC_3986_3_2_2,
            RFC_3986_3_2_3,
            RFC_3986_2_1,
            RFC_9110_5_6_4,
            RFC_9110_5_6_2,
            RFC_9110_5_6_1_1,
            RFC_9110_5_6_1_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **Twelve findings about a request's `Forwarded` and one about a response
    /// carrying the field at all.** The field is for requests, so every reading
    /// of its members and parameters is about what reached the origin through
    /// the client's side of the path; the thirteenth finding is that a response
    /// carried one back, and only a server sends that.
    ///
    /// The response half is not a second place to look for the field: it is
    /// where finding the field at all is the finding.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "Forwarded: for=192.0.2.43;proto=https;by=203.0.113.5\nForwarded: for=\"[2001:db8::1]\";host=example.com\nForwarded: for=\"192.0.2.43:47011\", for=_gazonk\nForwarded: for=unknown;by=_SEVKISEK\nForwarded: for=\"[64:ff9b::192.0.2.33]\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "Forwarded: for=999.999.999.999\n# not an IPv4 address, and not a node identifier of any other kind\nForwarded: for=x-foo\n# an obfuscated identifier must begin with an underscore\nForwarded: for=192.0.2.43:4711\n# a node identifier with a port must be quoted: ':' is not a token character\nForwarded: for=\"192.0.2.43:123456\"\n# a numeric node-port is one to five digits\nForwarded: for=192.0.2.43;for=198.51.100.17\n# a parameter may be named only once per element\nForwarded: proto=ht_tp\n# a URI scheme name holds no underscore\nForwarded: for=\"[::ffff:0:c000:201]\"\n# an address the translated prefix marks as embedding IPv4 is written ::ffff:0:192.0.2.1",
            },
        ]
    }
}

impl Rule for ForwardedHeaderValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // One finding per element, and every field line read. A list may be
        // split over several lines, so a defective element on the first no
        // longer ends the reading of the rest.
        let findings = || -> Vec<Violation> {
            let mut out = Vec::new();
            // Every field line of the request's header section. A list may be split
            // over several of them and each holds whole elements — a comma is what
            // separates members, and joining the lines would put one there — so each
            // line is read on its own and the elements are the same elements.
            //
            // The request's *trailer* section is not read here. A `Forwarded` in one
            // is a finding, and it belongs to the sentence that says a sender may
            // not put a field in a trailer unless that field's definition permits it
            // — which is the trailer rule's, over the shared table of field names
            // this one now appears in.
            //
            // cite(RFC 7239 § 7.1): "Note that an HTTP list allows white spaces to occur between the identifiers, and the list may be split over multiple header fields."
            //
            // The `1#` floor is the field value's. A line holding nothing beside
            // one carrying an element is a list of no elements beside a list of
            // one, and the field carries an element; only a field whose every line
            // carries none is below the floor. That finding stands alone, and the
            // empty elements a line of commas wrote are not reported beside it: a
            // field holding nothing else has not written an element badly, it has
            // written none, and reporting both told an operator with one empty
            // field that two things were wrong with it.
            let lines: Vec<(Vec<Violation>, bool)> = tx
                .request
                .headers
                .get_all("forwarded")
                .iter()
                .map(|hv| self.check_field_line(&field_line(hv.as_bytes()), ctx))
                .collect();
            if !lines.is_empty() && lines.iter().all(|(_, carried)| !carried) {
                out.push(ctx.by_client().report_with(
                    &LIST_MEMBER_MISSING,
                    "Forwarded carries no forwarded-element on any field line, and the field is a list of at least one".into(),
                ));
            } else {
                out.extend(lines.into_iter().flat_map(|(found, _)| found));
            }

            // The field is a request field, and this is not a scope note: §4 says so
            // in a sentence, and §8.2 says why — the value names every proxy between
            // the client and the origin, and a response carries it back to the party
            // it was hidden from. This rule used to walk the response to validate
            // the syntax of what it found there, under a comment saying the field
            // "can appear in responses per RFC 7239", with a test pinning that a
            // well-formed one was no finding at all.
            //
            // Both of the response's field sections, because §8.2's copy is a copy
            // wherever it lands.
            if let Some(resp) = &tx.response {
                let in_trailers = resp
                    .trailers
                    .as_ref()
                    .is_some_and(|t| t.contains_key("forwarded"));
                if resp.headers.contains_key("forwarded") || in_trailers {
                    out.push(ctx.by_server().report_with(
                        &FORWARDED_RESPONSE_FORBIDDEN,
                        format!(
                            "Response carries a Forwarded field in its {} section: the field is only for use in HTTP requests, and copying it into a response reveals the proxy chain to the client",
                            match in_trailers && !resp.headers.contains_key("forwarded") {
                                true => "trailer",
                                false => "header",
                            }
                        ),
                    ));
                }
            }

            out
        };
        findings()
    }
}

/// The first whitespace character outside a quoted-string, if any.
///
/// Written here rather than reached for from the splitters because it is the
/// same walk they make: a DQUOTE opens and closes a string, a backslash inside
/// one escapes the octet after it, and neither means anything outside one.
// cite(RFC 9110 § 5.6.4): "quoted-pair    = "\" ( HTAB / SP / VCHAR / obs-text )"
fn whitespace_outside_quotes(s: &str) -> Option<char> {
    let mut in_quote = false;
    let mut escaped = false;
    for c in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if in_quote => escaped = true,
            '"' => in_quote = !in_quote,
            c if c.is_ascii_whitespace() && !in_quote => return Some(c),
            _ => {}
        }
    }
    None
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ForwardedHeaderValid;

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;
    use rstest::rstest;

    /// The rule's verdict on one request carrying these `Forwarded` field lines.
    fn judge(values: &[&str]) -> Option<String> {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        for value in values {
            tx.request.headers.append(
                "forwarded",
                HeaderValue::from_bytes(value.as_bytes()).expect("a field value"),
            );
        }
        crate::test_helpers::run_rule(
            &ForwardedHeaderValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["forwarded_header_valid"]),
        )
        .map(|v| v.message)
    }

    /// One field line, which is what all but a couple of the cases below need.
    fn judge_one(value: &str) -> Option<String> {
        judge(&[value])
    }

    /// Every finding on one request's `Forwarded` field lines, not the first.
    fn judge_all(values: &[&str]) -> Vec<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        for value in values {
            tx.request.headers.append(
                "forwarded",
                HeaderValue::from_bytes(value.as_bytes()).expect("a field value"),
            );
        }
        crate::test_helpers::run_rule_all(
            &ForwardedHeaderValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["forwarded_header_valid"]),
        )
    }

    /// **Every element the sender wrote is answered, on every line.**
    /// `1#forwarded-element` names one proxy per position, each stating its own
    /// pairs, so three defective elements are three hops to correct — and a walk
    /// that returned at the first element of the first line named one.
    #[test]
    fn every_defective_element_is_reported_on_every_line() {
        let found = judge_all(&["for=, by=@", "host=\"unterminated"]);
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert!(ids.contains(&"forwarded_pair_value_empty"), "{ids:?}");
        assert!(ids.contains(&"token_character_forbidden"), "{ids:?}");
        assert!(
            found.len() >= 3,
            "the second field line is read too: {ids:?}"
        );
    }

    /// **A line carrying no element has one defect, not two.** An empty element
    /// is a position the sender wrote a delimiter for and left blank, so it
    /// needs a neighbour to be a gap between; a line holding nothing else has
    /// written no element rather than a blank one, which is the `1#` floor.
    #[rstest]
    #[case("")]
    #[case("   ")]
    #[case(",")]
    #[case(", ,")]
    fn a_line_carrying_no_element_is_one_finding(#[case] value: &str) {
        let found = judge_all(&[value]);
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert!(ids.contains(&"list_member_missing"), "{ids:?}");
        assert!(
            !ids.contains(&"list_member_empty"),
            "the floor already said it: {ids:?}"
        );
    }

    /// The `1#` floor is the field value's: a line holding nothing beside one
    /// carrying an element is a field carrying one, and the comma § 5.2 puts
    /// between them is the recipient's. A line of commas beside an element
    /// wrote its empty elements itself.
    #[test]
    fn an_empty_line_beside_an_element_is_no_finding() {
        let ids = |lines: &[&str]| -> Vec<String> {
            judge_all(lines).into_iter().map(|v| v.violation).collect()
        };
        assert!(ids(&["for=192.0.2.1", ""]).is_empty());
        assert!(ids(&["", "for=192.0.2.1"]).is_empty());
        assert_eq!(ids(&["for=192.0.2.1", ","]), ["list_member_empty"]);
        assert_eq!(ids(&["", " "]), ["list_member_missing"]);
    }

    /// The same field line, judged for the defect it reports rather than for
    /// what the message says.
    fn judge_defect(value: &str) -> Option<(String, crate::lint::Severity)> {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        tx.request.headers.append(
            "forwarded",
            HeaderValue::from_bytes(value.as_bytes()).expect("a field value"),
        );
        crate::test_helpers::run_rule(
            &ForwardedHeaderValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["forwarded_header_valid"]),
        )
        .map(|v| (v.violation, v.severity))
    }

    /// Every one of these ids is `x_forwarded_consistent`'s too, and that is
    /// the point of the commit that wrote them: §7.4 says an `X-Forwarded-For`
    /// element becomes a `for=` value, so the two fields do not merely fail in
    /// similar ways — they fail at the same production, and an operator who
    /// tunes `node_malformed` has tuned both fields at once.
    ///
    /// The last two rows are reachable from this rule and from no other. The
    /// brackets and the RFC 5952 spelling are asked of the `Forwarded` node
    /// alone, so the two defs the mirror rule could only declare are now
    /// exercised.
    #[test]
    fn a_parameter_reports_the_defect_of_the_production_it_is_measured_against() {
        for (value, id) in [
            ("for=x-foo", "node_malformed"),
            ("for=010.1.2.3", "node_ipv4_address_malformed"),
            ("for=\"[::1\"", "node_ipv6_closing_bracket_missing"),
            ("for=\"[::1]x\"", "node_malformed"),
            ("for=\"[nope]\"", "node_ipv6_address_malformed"),
            ("for=\"192.0.2.1:123456\"", "node_port_malformed"),
            ("proto=9https", "uri_scheme_leading_letter_missing"),
            ("proto=ht_tp", "uri_scheme_character_forbidden"),
            ("host=\"user@host\"", "uri_host_character_forbidden"),
            ("host=\"[::1\"", "uri_host_closing_bracket_missing"),
            ("host=\"[::zz]\"", "uri_host_ip_literal_malformed"),
            ("host=\"a]b\"", "uri_host_bracket_forbidden"),
            ("host=\"example.com:8o8\"", "uri_port_character_forbidden"),
            ("host=\"%zz.example\"", "percent_encoding_malformed"),
            ("host=\"example.com%4\"", "percent_encoding_digits_missing"),
            ("for=\"2001:db8::1\"", "node_ipv6_brackets_missing"),
            ("for=\"[2001:DB8::1]\"", "node_ipv6_representation_invalid"),
        ] {
            let (violation, _) = judge_defect(value).unwrap_or_else(|| panic!("{value}"));
            assert_eq!(violation, id, "{value}");
        }
    }

    /// `value = token / quoted-string` borrows RFC 9110's production whole, so
    /// a value that opens with a DQUOTE and then fails is failing at that
    /// grammar — and the ways it can are ids of that production, where one rule
    /// severity and one message shape used to be all this field could say.
    ///
    /// Two of the ids are reachable through a field value, and the other two
    /// are not a gap in the reading. `quoted_string_control_character_forbidden`
    /// and `quoted_pair_malformed` both name an octet `HeaderValue` refuses
    /// (every octet below SP but HTAB, and DEL), so neither survives to this
    /// reader. A backslash before the final DQUOTE escapes it — `foo="ab\"` is
    /// an unterminated string, `quoted_string_delimiter_missing`, not a dangling
    /// escape. All four are declared because the mapping is exhaustive.
    #[test]
    fn a_quoted_value_reports_the_quoted_string_defect() {
        for (value, id) in [
            ("foo=\"abc", "quoted_string_delimiter_missing"),
            ("foo=\"a\"b\"", "quoted_string_quote_escape_missing"),
            ("foo=\"ab\\\"", "quoted_string_delimiter_missing"),
        ] {
            let (violation, severity) = judge_defect(value).unwrap_or_else(|| panic!("{value:?}"));
            assert_eq!(violation, id, "{value:?}");
            assert_eq!(severity, crate::lint::Severity::Error, "{value:?}");
        }
    }

    /// A parameter name and a bare parameter value are both `token`, so the
    /// character that fails one fails the other under the same id — and the
    /// split inside it is by what the character is. `@` is a delimiter a sender
    /// typed; the space in `for=a b` never reaches here, because the element's
    /// own no-whitespace check answers first, which is a fact about this field
    /// and not about the production.
    #[test]
    fn a_name_and_a_bare_value_are_the_token_production() {
        for value in ["@=1", "foo=bad@value"] {
            let (violation, severity) = judge_defect(value).unwrap_or_else(|| panic!("{value}"));
            assert_eq!(violation, "token_character_forbidden", "{value}");
            assert_eq!(severity, crate::lint::Severity::Error, "{value}");
        }
    }

    /// What is left after the five borrowed productions have taken their share:
    /// §4's element and pair, the `token` floor a parameter name has because
    /// §4 writes that half unmodified, and the two list ids §3 says this field
    /// takes from HTTP rather than defines — so an operator who silenced the
    /// stray comma in a `Vary` has silenced it here too.
    ///
    /// All eight are values no production generates and report at `error`,
    /// the lone comma among them: it lists no member, and the `1#` syntax
    /// RFC 9110 § 5.6.1.1 gives a sender generates no value without one.
    #[test]
    fn the_fields_own_grammar_reports_the_subjects_it_is_written_from() {
        for (value, id) in [
            (
                "for=192.0.2.1; proto=https",
                "forwarded_element_whitespace_forbidden",
            ),
            ("for=192.0.2.1;proto", "forwarded_pair_equals_missing"),
            ("=192.0.2.1", "token_empty"),
            ("for=", "forwarded_pair_value_empty"),
            ("for=\"\"", "forwarded_pair_value_empty"),
            (
                "for=192.0.2.1;FOR=192.0.2.2",
                "forwarded_parameter_duplicated",
            ),
            ("for=192.0.2.1,,for=192.0.2.2", "list_member_empty"),
            (",", "list_member_missing"),
        ] {
            let (violation, severity) = judge_defect(value).unwrap_or_else(|| panic!("{value}"));
            assert_eq!(violation, id, "{value}");
            assert_eq!(severity, crate::lint::Severity::Error, "{value}");
        }
    }

    /// `""` is a `quoted-string`, so `value` derives it, and its emptiness is
    /// a defect only for the three parameters § 5 measures after unescaping
    /// against a production that is never empty (`host`'s may be). An
    /// extension parameter is asked to be a `forwarded-pair` (§ 9), and
    /// `ext=""` is one. The unquoted spelling derives from neither alternative
    /// of `value` and keeps the entry whatever the name.
    #[rstest]
    #[case(r#"for=192.0.2.1;ext="""#, None)]
    #[case(r#"for=192.0.2.1;by="""#, Some("forwarded_pair_value_empty"))]
    #[case(r#"for=192.0.2.1;proto="""#, Some("forwarded_pair_value_empty"))]
    #[case("for=192.0.2.1;ext=", Some("forwarded_pair_value_empty"))]
    // An empty `Host` is a `Host` field value, so `host=""` forwards one.
    #[case(r#"for=192.0.2.1;host="""#, None)]
    #[case("for=192.0.2.1;host=", Some("forwarded_pair_value_empty"))]
    fn an_extension_parameter_may_be_an_empty_quoted_string(
        #[case] value: &str,
        #[case] expected: Option<&str>,
    ) {
        assert_eq!(judge_defect(value).map(|(id, _)| id).as_deref(), expected);
    }

    /// The spelling recommendation is the only thing this rule says at `info`,
    /// and it is the only thing it says about a value that parses. One
    /// `ctx.severity` reported it beside a node identifier nothing generates.
    #[test]
    fn the_recommended_spelling_reports_below_the_grammar() {
        let (violation, severity) = judge_defect("for=\"[2001:DB8::1]\"").expect("a finding");
        assert_eq!(violation, "node_ipv6_representation_invalid");
        assert_eq!(severity, crate::lint::Severity::Warn);

        let (violation, severity) = judge_defect("for=x-foo").expect("a finding");
        assert_eq!(violation, "node_malformed");
        assert_eq!(severity, crate::lint::Severity::Error);
    }

    #[test]
    fn the_field_values_the_rfc_prints_are_all_accepted() {
        // §4's examples, §6's, §6.3's, §7.1's three equivalent forms, §7.4's and
        // §7.5's. Running a specification's own examples through the rule that
        // reads the field is worth more than any test written from the same
        // reading of the spec as the code.
        for value in [
            "for=\"_gazonk\"",
            "For=\"[2001:db8:cafe::17]:4711\"",
            "for=192.0.2.60;proto=http;by=203.0.113.43",
            "for=192.0.2.43, for=198.51.100.17",
            "for=\"192.0.2.43:47011\"",
            "for=\"[2001:db8:cafe::17]:47011\"",
            "for=_hidden, for=_SEVKISEK",
            "for=192.0.2.43,for=\"[2001:db8:cafe::17]\",for=unknown",
            "for=192.0.2.43, for=\"[2001:db8:cafe::17]\", for=unknown",
            "for=192.0.2.43",
            "for=192.0.2.43, for=198.51.100.17;by=203.0.113.60;proto=http;host=example.com",
        ] {
            assert_eq!(judge_one(value), None, "{value}");
        }
    }

    #[test]
    fn an_obfuscated_identifier_must_begin_with_an_underscore() {
        // Every one of these is a `token`, which is what the rule used to ask.
        // None of them is an `obfnode`.
        for value in ["for=x-foo", "for=hidden", "by=proxy1", "for=\"x-foo:8080\""] {
            let message = judge_one(value).unwrap_or_else(|| panic!("{value}"));
            assert!(message.contains("node identifier"), "{value}: {message}");
        }
        for value in ["for=_foo", "by=_SEVKISEK", "for=_a.b-c_d"] {
            assert_eq!(judge_one(value), None, "{value}");
        }
        // The characters after the underscore are not `tchar`'s either: `~` is
        // one and is no part of an obfuscated identifier.
        assert!(judge_one("for=_a~b").is_some());
    }

    #[test]
    fn a_node_port_is_five_digits_or_an_obfuscated_port() {
        // `port = 1*5DIGIT` has no range in it. The shared TCP-port reader this
        // rule used to call reports everything over 65535 and knows nothing of
        // an obfuscated port at all; `99999` is where the two part, and it is
        // five digits.
        for value in [
            "for=\"192.0.2.1:0\"",
            "for=\"192.0.2.1:99999\"",
            "for=\"192.0.2.1:080\"",
            "for=\"192.0.2.1:_obf\"",
            "for=\"[2001:db8::1]:_obf\"",
            "for=\"unknown:8080\"",
        ] {
            assert_eq!(judge_one(value), None, "{value}");
        }
        for value in [
            "for=\"192.0.2.1:123456\"",
            "for=\"192.0.2.1:\"",
            "for=\"192.0.2.1:8o8\"",
            "for=\"[2001:db8::1]:x\"",
        ] {
            let message = judge_one(value).unwrap_or_else(|| panic!("{value}"));
            assert!(message.contains("node-port"), "{value}: {message}");
        }
    }

    #[test]
    fn an_address_with_a_port_and_an_ipv6_literal_must_be_quoted() {
        // `:` and `[` are no part of `tchar`, so an unquoted value holding one
        // is not a `value` at all — which is the sentence §6 spells out for
        // exactly this field.
        // The sentence §6 spells out is about a node identifier, and the
        // production behind it is `value = token / quoted-string`, which every
        // parameter is measured against — so a `host` with a port is quoted for
        // the same reason a `for` with one is.
        for value in [
            "for=192.0.2.1:8080",
            "for=[2001:db8::1]",
            "for=[2001:db8::1]:8080",
            "host=example.com:8080",
            "host=[2001:db8::1]:8080",
        ] {
            let message = judge_one(value).unwrap_or_else(|| panic!("{value}"));
            assert!(
                message.contains("neither a token") && message.contains("quoted-string"),
                "{value}: {message}"
            );
        }
    }

    #[test]
    fn an_unbracketed_ipv6_address_is_reported_as_one() {
        let message = judge_one("for=\"2001:db8::1\"").expect("a finding");
        assert!(message.contains("unbracketed IPv6"), "{message}");
    }

    #[test]
    fn a_parameter_may_be_named_once_per_element() {
        // Two elements naming `for` is the ordinary case: that is what a chain
        // of proxies looks like. Twice inside one element is the MUST NOT.
        assert_eq!(judge_one("for=192.0.2.1, for=192.0.2.2"), None);
        for value in [
            "for=192.0.2.1;for=192.0.2.2",
            "for=192.0.2.1;FOR=192.0.2.2",
            "host=a.example;proto=https;host=b.example",
        ] {
            let message = judge_one(value).unwrap_or_else(|| panic!("{value}"));
            assert!(message.contains("more than once"), "{value}: {message}");
        }
    }

    #[test]
    fn an_element_admits_no_whitespace_of_its_own() {
        for value in [
            "for=192.0.2.1; proto=https",
            "for=192.0.2.1 ;proto=https",
            "for = 192.0.2.1",
            "for=192.0.2.1; ;proto=https",
        ] {
            let message = judge_one(value).unwrap_or_else(|| panic!("{value}"));
            assert!(message.contains("whitespace"), "{value}: {message}");
        }
        // The list's own whitespace, around its commas, is §7.1's and is fine —
        // and whitespace inside a quoted-string is `qdtext`.
        assert_eq!(judge_one("for=192.0.2.1,  for=192.0.2.2"), None);
        assert_eq!(judge_one("foo=\"a b\""), None);
    }

    #[test]
    fn an_empty_element_is_the_senders_defect_and_not_dropped() {
        // The recipient's list reader drops these, which is what §5.6.1.2 asks
        // of a recipient and the opposite of what a syntax rule measures.
        for value in [
            "for=192.0.2.1,,for=192.0.2.2",
            ", for=192.0.2.1",
            "for=192.0.2.1,",
        ] {
            let message = judge_one(value).unwrap_or_else(|| panic!("{value}"));
            assert!(message.contains("empty element"), "{value}: {message}");
        }
        for value in ["", " ", ","] {
            let message = judge_one(value).unwrap_or_else(|| panic!("{value:?}"));
            assert!(
                message.contains("no forwarded-element"),
                "{value:?}: {message}"
            );
        }
    }

    #[test]
    fn a_comma_inside_a_quoted_string_is_not_a_member_separator() {
        // Split blindly on commas, this conforming value became two elements
        // and both halves were reported.
        assert_eq!(judge_one("foo=\"a,b\""), None);
        assert_eq!(judge_one("foo=\"a;b\""), None);
        assert_eq!(judge_one("foo=\"a\\\"b\""), None);
    }

    #[test]
    fn a_host_parameter_is_measured_against_the_host_abnf() {
        for value in [
            "host=example.com",
            "host=\"example.com:8080\"",
            "host=\"example.com:\"",
            "host=\"example.com:99999\"",
            "host=\"[2001:db8::1]:8080\"",
            // `uri-host` is wider than `token`, so a registered name holding a
            // sub-delimiter is a `value` only in its quoted form.
            "host=\"a(b).example\"",
            // A `reg-name` is not RFC 1035's preferred name syntax, and this
            // parameter is measured against the first. Each of the three below
            // is a `domain_label_*` finding where a rule reads a domain name —
            // a `From` mailbox's domain half, a `Set-Cookie` `Domain` — and
            // none of them is one here, because every unreserved octet is a
            // `reg-name` octet and an empty label is nothing that production
            // forbids. Asking the narrower grammar of a `host=` would report a
            // name the URI it came out of generates.
            "host=ex_ample.com",
            "host=-example.com",
            "host=ex..ample.com",
        ] {
            assert_eq!(judge_one(value), None, "{value}");
        }
        for value in ["host=\"user@host\"", "host=\"exa mple\"", "host=\"a^b\""] {
            let message = judge_one(value).unwrap_or_else(|| panic!("{value}"));
            assert!(message.contains("Host field value"), "{value}: {message}");
        }
    }

    #[test]
    fn a_proto_parameter_is_a_uri_scheme_name() {
        for value in ["proto=http", "proto=https", "proto=coap+ws"] {
            assert_eq!(judge_one(value), None, "{value}");
        }
        // All three are tokens, and none is a scheme name.
        for value in ["proto=ht_tp", "proto=9https", "proto=ht%tp"] {
            let message = judge_one(value).unwrap_or_else(|| panic!("{value}"));
            assert!(message.contains("URI scheme name"), "{value}: {message}");
        }
    }

    #[test]
    fn an_ipv6_address_is_asked_for_the_recommended_textual_form() {
        for value in [
            "for=\"[2001:DB8::1]\"",
            "for=\"[2001:db8:0:0:0:0:0:1]\"",
            "for=\"[2001:db8::0:1]\"",
        ] {
            let message = judge_one(value).unwrap_or_else(|| panic!("{value}"));
            assert!(
                message.contains("recommended textual representation"),
                "{value}: {message}"
            );
        }
        // Lowercase, the longest run of zeroes compressed, and dotted decimal
        // at the end where a well-known prefix recommends it (mapped,
        // translated) or the sender chose it (RFC 6052's NAT64 prefix).
        for value in [
            "for=\"[2001:db8::1]\"",
            "for=\"[::1]\"",
            "for=\"[::ffff:192.0.2.1]\"",
            "for=\"[::ffff:0:192.0.2.1]\"",
            "for=\"[64:ff9b::192.0.2.33]\"",
        ] {
            assert_eq!(judge_one(value), None, "{value}");
        }
    }

    /// **Every defective pair of one element is answered.**
    /// `forwarded-element = [ forwarded-pair ] *( ";" [ forwarded-pair ] )`
    /// writes the pairs beside each other, so one hop naming its node badly
    /// and its protocol badly is two corrections. The walk over the elements
    /// was closed already; this is the repetition inside an element.
    #[test]
    fn every_defective_pair_of_one_element_is_reported() {
        let found = judge_all(&["for=1.2.3.4;b@y=x;proto=@"]);
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec!["token_character_forbidden", "token_character_forbidden"],
            "{found:?}"
        );
        assert_ne!(found[0].message, found[1].message);
    }

    /// Two elements writing the same defective pair are two sentences that can
    /// be told apart, because each names the element it is about — which is
    /// the hop an operator has to go and look at.
    #[test]
    fn two_elements_with_the_same_bad_pair_name_their_own() {
        let found = judge_all(&["for=@;by=1.2.3.4, for=@;by=5.6.7.8"]);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_ne!(found[0].message, found[1].message);
    }

    /// Whitespace the element's grammar never prints ends the element. Which
    /// half of `for= 1;by=2` the space belongs to is what the grammar was
    /// going to decide, so a claim about the pairs would be a claim about a
    /// reading that did not happen.
    #[test]
    fn whitespace_in_an_element_ends_it() {
        let found = judge_all(&["for= 1;b@y=2"]);
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec!["forwarded_element_whitespace_forbidden"],
            "{found:?}"
        );
    }

    /// The other direction: an element carrying four well-formed pairs draws
    /// nothing at all.
    #[test]
    fn a_conforming_element_with_four_pairs_is_silent() {
        assert!(judge_all(&["for=1.2.3.4;by=5.6.7.8;host=example.com;proto=https"]).is_empty());
    }

    #[test]
    fn a_pair_needs_a_token_name_and_a_value() {
        for (value, expected) in [
            ("for", "no '=' and no value"),
            ("=192.0.2.1", "with no name"),
            ("foo=", "with no value"),
            ("for=\"\"", "with no value"),
            ("@=1", "is not a token"),
            ("foo=\"bar\"x", "well-formed quoted-string"),
            ("foo=bad@value", "neither a token"),
        ] {
            let message = judge_one(value).unwrap_or_else(|| panic!("{value}"));
            assert!(message.contains(expected), "{value}: {message}");
        }
        // An extension parameter is not checked beyond the pair: there is no
        // list of registered names in this rule to check it against.
        assert_eq!(judge_one("foo=bar"), None);
        assert_eq!(judge_one("foo=\"bar baz\""), None);
    }

    #[test]
    fn obs_text_in_a_quoted_string_is_not_a_finding_about_utf_8() {
        // `qdtext` admits `obs-text`, so this extension parameter conforms. The
        // reader that refused it announced a value "not valid UTF-8" — which is
        // neither what it checked nor true of the octets on the wire.
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        tx.request.headers.append(
            "forwarded",
            HeaderValue::from_bytes(b"foo=\"\xdcnix\"").expect("a field value"),
        );
        let rule = ForwardedHeaderValid;
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .is_none());

        // The same octet outside a quoted-string is a finding, and about the
        // thing that is actually wrong with it.
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        tx.request.headers.append(
            "forwarded",
            HeaderValue::from_bytes(b"for=\xff").expect("a field value"),
        );
        let message = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding")
        .message;
        assert!(message.contains("neither a token"), "{message}");
    }

    #[test]
    fn every_field_line_is_read() {
        assert_eq!(judge(&["for=192.0.2.1", "for=192.0.2.2"]), None);
        assert!(judge(&["for=192.0.2.1", "for=999.999.999.999"]).is_some());
    }

    #[test]
    fn a_response_carrying_the_field_is_the_finding() {
        // The field is only for use in requests. This rule used to validate the
        // syntax of a response's `Forwarded` and pass a well-formed one.
        let rule = ForwardedHeaderValid;
        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);

        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("forwarded", "for=192.0.2.1")],
        );
        let finding = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        )
        .expect("a finding");
        assert!(
            finding.message.contains("only for use in HTTP requests"),
            "{}",
            finding.message
        );
        // Its own entry and not the field subject's `_misdirected`: §4
        // prohibits the arrival rather than leaving the direction unremarked.
        assert_eq!(finding.violation, "forwarded_response_forbidden");

        // Including in the trailer section: a copy is a copy wherever it lands,
        // and the message names the section it was found in.
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").trailers = Some(
            crate::test_helpers::make_headers_from_pairs(&[("forwarded", "for=192.0.2.1")]),
        );
        let message = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        )
        .expect("a finding")
        .message;
        assert!(message.contains("its trailer section"), "{message}");

        // A response with no `Forwarded` of its own is not a finding, whatever
        // the request carried.
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        )
        .is_none());
    }

    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::Compliance;

        let mut saw_a_finding = false;
        for ex in ForwardedHeaderValid.examples() {
            for block in ex.snippet.split("\n\n") {
                let values: Vec<&str> = block
                    .lines()
                    .filter(|l| !l.starts_with('#'))
                    .map(|l| {
                        l.split_once(": ")
                            .unwrap_or_else(|| panic!("not a field line: {l:?}"))
                            .1
                    })
                    .collect();
                let found = judge(&values);
                match ex.compliance {
                    Compliance::Compliant => assert!(
                        found.is_none(),
                        "rule reports its Compliant example {block:?}: {found:?}"
                    ),
                    Compliance::NonCompliant => {
                        assert!(
                            found.is_some(),
                            "rule accepts its NonCompliant example {block:?}"
                        );
                        saw_a_finding = true;
                    }
                }
            }
        }
        assert!(saw_a_finding, "the guard ran without exercising a finding");
    }

    #[test]
    fn an_obs_text_octet_outside_a_quoted_string_is_not_called_whitespace() {
        // The octet arrives as the `char` of the same value, and `U+00A0` is
        // whitespace to Unicode and `obs-text` to HTTP. The finding is about the
        // production the octet is standing outside of, not about spacing.
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        tx.request.headers.append(
            "forwarded",
            HeaderValue::from_bytes(b"foo=a\xa0b").expect("a field value"),
        );
        let rule = ForwardedHeaderValid;
        let message = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding")
        .message;
        assert!(message.contains("neither a token"), "{message}");
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "forwarded_header_valid");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// **A bare IPv6 where a host goes is a missing pair of brackets**, and
    /// until the reading moved into the shared `uri-host [ ":" port ]` reader
    /// this site answered `uri_port_character_forbidden` instead: nothing marks
    /// where the address stopped, so the split took the first colon and the
    /// rest read as a port. The operator was told to fix a port they had not
    /// written. Only the two rules that kept a private copy of the test got it
    /// right; this was one of the seven that did not.
    ///
    /// The value is quoted because RFC 7239 leaves it no choice: `:` is not a
    /// `tchar`, so an address written bare is refused as neither a token nor a
    /// quoted-string long before the host reader sees it. The quoted form is
    /// how the document writes an IPv6 `host` and is the only spelling that
    /// reaches § 5.3's MUST at all.
    #[rstest]
    #[case(r#"host="fe80::1""#)]
    #[case(r#"host="2001:db8::1""#)]
    #[case(r#"host="fe80::abcd:8080""#)]
    fn a_bare_ipv6_host_names_its_brackets_and_not_a_port(#[case] value: &str) {
        let found = judge_all(&[value]);
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec!["uri_host_ip_literal_delimiter_missing"],
            "{value} drew {:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
    }

    /// The same address inside its brackets is a `host`, quoted the same way.
    #[rstest]
    #[case(r#"host="[fe80::1]""#)]
    #[case(r#"host="[2001:db8::1]:8080""#)]
    fn a_bracketed_ipv6_host_is_a_host(#[case] value: &str) {
        let found = judge_all(&[value]);
        assert!(
            found.is_empty(),
            "{value} drew {:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
    }
}
