// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::shown::shown_in_finding;
use crate::helpers::structured_fields::{
    bare_item_type, find_char_outside_quotes, is_byte_sequence, is_integer, is_quoted_string,
    is_valid_token_like, split_commas_outside_quotes, split_item, split_semicolons_outside_quotes,
};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cache_status::RFC_9651_2_2;
use crate::violations::proxy_status::{
    PROXY_STATUS_ERROR_STATUS_CONFLICTING, PROXY_STATUS_MEMBER_INVALID,
    PROXY_STATUS_NEXT_PROTOCOL_INVALID, PROXY_STATUS_PARAMETER_INVALID,
    PROXY_STATUS_RECEIVED_STATUS_INVALID, RFC_9209_2,
};
use crate::violations::ViolationDef;

/// Five entries: the type of a member's identifier and of the two parameters
/// RFC 9209 types with a MUST, and the three it types without one with the
/// parameters § 2.3 gives each proxy error type; and the status an error
/// response carries. Whether the field parses as a List is `structured_headers_valid`'s.
static DECLARED: &[&ViolationDef] = &[
    &PROXY_STATUS_MEMBER_INVALID,
    &PROXY_STATUS_RECEIVED_STATUS_INVALID,
    &PROXY_STATUS_NEXT_PROTOCOL_INVALID,
    &PROXY_STATUS_PARAMETER_INVALID,
    &PROXY_STATUS_ERROR_STATUS_CONFLICTING,
];

/// The members of a `Proxy-Status` field, each read against the types RFC 9209
/// gives its identifier and its parameters.
pub struct ProxyStatusValid;

/// Each parameter an item writes, in order, as `(key, value, bare)`; a bare
/// key's value is the Boolean true's text, `?1`.
fn parameters(item: &str) -> Vec<(&str, &str, bool)> {
    let Some(at) = find_char_outside_quotes(item, ';') else {
        return Vec::new();
    };
    split_semicolons_outside_quotes(&item[at..])
        .into_iter()
        .skip(1)
        .map(|p| match find_char_outside_quotes(p, '=') {
            Some(eq) => (
                crate::helpers::headers::trim_ows(&p[..eq]),
                crate::helpers::headers::trim_ows(&p[eq + 1..]),
                false,
            ),
            None => (crate::helpers::headers::trim_ows(p), "?1", true),
        })
        .collect()
}

/// The proxy error types § 2.3 marks as answered only by the intermediary's
/// own response, with the status it recommends; `None` is
/// `http_request_error`'s, the applicable 4xx. `proxy_internal_response`
/// recommends no status and is not listed.
// cite(RFC 9209 § 2.3.1): "Recommended HTTP Status Code: 504"
const RECOMMENDED: &[(&str, Option<u16>)] = &[
    ("connection_limit_reached", Some(503)),
    ("connection_refused", Some(502)),
    ("connection_timeout", Some(504)),
    ("destination_ip_prohibited", Some(502)),
    ("destination_ip_unroutable", Some(502)),
    ("destination_not_found", Some(500)),
    ("destination_unavailable", Some(503)),
    ("dns_error", Some(502)),
    ("dns_timeout", Some(504)),
    ("http_request_denied", Some(403)),
    ("http_request_error", None),
    ("http_upgrade_failed", Some(502)),
    ("proxy_configuration_error", Some(500)),
    ("proxy_internal_error", Some(500)),
    ("proxy_loop_detected", Some(502)),
    ("tls_certificate_error", Some(502)),
];

/// The type § 2.3 gives one of a proxy error type's own parameters.
#[derive(Clone, Copy)]
enum Typed {
    Integer,
    String,
    Token,
    TokenOrString,
}

/// The parameters § 2.3 defines for one proxy error type, beside the five
/// § 2.1 defines for every member: `(type, key, section, kind, example)`. Each
/// is typed in its entry with no keyword, as `details` is, and means nothing
/// on a member whose `error` names another type, where it is a parameter the
/// recipient does not recognise.
// cite(RFC 9209 § 2.3.2): "A String conveying the DNS RCODE that indicates the error type."
// cite(RFC 9209 § 2.3.2): "An Integer conveying the Extended DNS Error Code INFO-CODE."
// cite(RFC 9209 § 2.3.15): "An Integer containing the applicable value from the "TLS Alerts" registry."
// cite(RFC 9209 § 2.3.15): "A Token or String containing the applicable description string from the "TLS Alerts" registry."
// cite(RFC 9209 § 2.3.16): "An Integer containing the generated status code."
// cite(RFC 9209 § 2.3.16): "A String containing the generated status phrase."
// cite(RFC 9209 § 2.3.19): "An Integer indicating how large the received headers were."
// cite(RFC 9209 § 2.3.20): "A String indicating the name of the header field that triggered the error."
// cite(RFC 9209 § 2.3.20): "An Integer indicating the size of the header field that triggered the error."
// cite(RFC 9209 § 2.3.21): "An Integer indicating how large the received body was."
// cite(RFC 9209 § 2.3.22): "An Integer indicating how large the received trailers were."
// cite(RFC 9209 § 2.3.23): "A String indicating the name of the trailer field that triggered the error."
// cite(RFC 9209 § 2.3.23): "An Integer indicating the size of the trailer field that triggered the error."
// cite(RFC 9209 § 2.3.24): "A Token containing the specific coding (from the "HTTP Transfer Coding Registry") that caused the error."
// cite(RFC 9209 § 2.3.25): "A Token containing the specific coding (from the "HTTP Content Coding Registry") that caused the error."
const EXTRA: &[(&str, &str, &str, Typed, &str)] = &[
    (
        "dns_error",
        "rcode",
        "2.3.2",
        Typed::String,
        "rcode=\"NXDOMAIN\"",
    ),
    (
        "dns_error",
        "info-code",
        "2.3.2",
        Typed::Integer,
        "info-code=22",
    ),
    (
        "tls_alert_received",
        "alert-id",
        "2.3.15",
        Typed::Integer,
        "alert-id=40",
    ),
    (
        "tls_alert_received",
        "alert-message",
        "2.3.15",
        Typed::TokenOrString,
        "alert-message=handshake_failure",
    ),
    (
        "http_request_error",
        "status-code",
        "2.3.16",
        Typed::Integer,
        "status-code=403",
    ),
    (
        "http_request_error",
        "status-phrase",
        "2.3.16",
        Typed::String,
        "status-phrase=\"Forbidden\"",
    ),
    (
        "http_response_header_section_size",
        "header-section-size",
        "2.3.19",
        Typed::Integer,
        "header-section-size=65536",
    ),
    (
        "http_response_header_size",
        "header-name",
        "2.3.20",
        Typed::String,
        "header-name=\"cookie\"",
    ),
    (
        "http_response_header_size",
        "header-size",
        "2.3.20",
        Typed::Integer,
        "header-size=16384",
    ),
    (
        "http_response_body_size",
        "body-size",
        "2.3.21",
        Typed::Integer,
        "body-size=1048576",
    ),
    (
        "http_response_trailer_section_size",
        "trailer-section-size",
        "2.3.22",
        Typed::Integer,
        "trailer-section-size=65536",
    ),
    (
        "http_response_trailer_size",
        "trailer-name",
        "2.3.23",
        Typed::String,
        "trailer-name=\"server-timing\"",
    ),
    (
        "http_response_trailer_size",
        "trailer-size",
        "2.3.23",
        Typed::Integer,
        "trailer-size=16384",
    ),
    (
        "http_response_transfer_coding",
        "coding",
        "2.3.24",
        Typed::Token,
        "coding=gzip",
    ),
    (
        "http_response_content_coding",
        "coding",
        "2.3.25",
        Typed::Token,
        "coding=br",
    ),
];

/// Whether a parameter value has the type § 2.3 gives it.
fn has_type(kind: Typed, value: &str, bare: bool) -> bool {
    match kind {
        Typed::Integer => !bare && is_integer(value),
        Typed::String => !bare && is_quoted_string(value),
        Typed::Token => token(value, bare),
        Typed::TokenOrString => token(value, bare) || (!bare && is_quoted_string(value)),
    }
}

/// The type's name, for the sentence.
fn type_name(kind: Typed) -> &'static str {
    match kind {
        Typed::Integer => "an Integer",
        Typed::String => "a String",
        Typed::Token => "a Token",
        Typed::TokenOrString => "a Token or a String",
    }
}

/// The parameter rewritten in the type its section gives it, where the text
/// written carries over: a Token quoted into a String, since every character
/// a Token holds is one a String holds unescaped, and a String's text
/// unquoted where it is the Integer or the Token wanted. `example` otherwise,
/// since the text written is not the value meant.
fn repair(kind: Typed, key: &str, value: &str, bare: bool, example: &str) -> String {
    let text = (!bare && is_quoted_string(value) && !value.contains('\\'))
        .then(|| &value[1..value.len() - 1]);
    let respelled = match kind {
        Typed::Integer => text.filter(|t| is_integer(t)).map(str::to_string),
        Typed::String => token(value, bare).then(|| format!("\"{value}\"")),
        Typed::Token | Typed::TokenOrString => text.filter(|t| token(t, false)).map(str::to_string),
    };
    respelled.map_or_else(|| example.to_string(), |r| format!("{key}={r}"))
}

/// A Token, as a parameter value is one: not a Boolean, which a bare key is.
fn token(value: &str, bare: bool) -> bool {
    !bare && !value.starts_with('?') && is_valid_token_like(value)
}

/// The identifier a Byte Sequence decodes to, when a Token can spell it.
fn token_spelled_as_bytes(value: &str, bare: bool) -> Option<String> {
    use base64::Engine;
    if bare || !is_byte_sequence(value) {
        return None;
    }
    let inner = value.strip_prefix(':')?.strip_suffix(':')?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(inner)
        .ok()?;
    let text = String::from_utf8(decoded).ok()?;
    (!text.is_empty() && token(&text, false)).then_some(text)
}

/// What a parameter was written as, for the sentence.
fn written(value: &str, bare: bool) -> String {
    if bare {
        return "with no value, the Boolean true".to_string();
    }
    match bare_item_type(value) {
        Some(kind) => format!("as the {kind} {}", shown_in_finding(value)),
        None => format!("as {}", shown_in_finding(value)),
    }
}

/// The definition a parameter breaks by its type, with the section that types
/// it and what the section wants; `None` for a parameter in its type, and for
/// one neither § 2.1 nor the member's proxy error type `error` defines.
fn mistyped(
    key: &str,
    value: &str,
    bare_key: bool,
    error: Option<&str>,
) -> Option<(&'static ViolationDef, &'static str, String)> {
    let found = match key {
        // cite(RFC 9209 § 2.1.4): "The value MUST be an Integer."
        "received-status" if bare_key || !is_integer(value) => (
            &PROXY_STATUS_RECEIVED_STATUS_INVALID,
            "2.1.4",
            format!(
                "an Integer, the status the next hop answered with: {}",
                repair(Typed::Integer, key, value, bare_key, "received-status=503")
            ),
        ),
        // cite(RFC 9209 § 2.1.3): "The value MUST be either a Token or Byte Sequence representing a TLS ALPN Protocol ID"
        "next-protocol" if !(token(value, bare_key) || (!bare_key && is_byte_sequence(value))) => (
            &PROXY_STATUS_NEXT_PROTOCOL_INVALID,
            "2.1.3",
            "a Token or a Byte Sequence naming an ALPN protocol: next-protocol=h2".to_string(),
        ),
        // cite(RFC 9209 § 2.1.1): "The error parameter's value is a Token that is a proxy error type."
        "error" if !token(value, bare_key) => (
            &PROXY_STATUS_PARAMETER_INVALID,
            "2.1.1",
            format!(
                "a Token naming a proxy error type: {}",
                repair(Typed::Token, key, value, bare_key, "error=dns_timeout")
            ),
        ),
        // cite(RFC 9209 § 2.1.2): "The next-hop parameter's value is a String or Token that identifies the intermediary or origin server selected (and used, if contacted) to obtain this response."
        "next-hop" if !(token(value, bare_key) || (!bare_key && is_quoted_string(value))) => (
            &PROXY_STATUS_PARAMETER_INVALID,
            "2.1.2",
            format!(
                "a String or a Token naming the next hop: {}",
                repair(
                    Typed::TokenOrString,
                    key,
                    value,
                    bare_key,
                    "next-hop=backend.example"
                )
            ),
        ),
        // cite(RFC 9209 § 2.1.5): "The details parameter's value is a String containing additional information not captured anywhere else."
        "details" if bare_key || !is_quoted_string(value) => (
            &PROXY_STATUS_PARAMETER_INVALID,
            "2.1.5",
            format!(
                "a String: {}",
                repair(Typed::String, key, value, bare_key, "details=\"...\"")
            ),
        ),
        // A parameter the named error type defines, in another type.
        _ => match EXTRA
            .iter()
            .find(|(name, extra, ..)| error == Some(*name) && *extra == key)
        {
            Some((name, _, section, kind, example)) if !has_type(*kind, value, bare_key) => (
                &PROXY_STATUS_PARAMETER_INVALID,
                *section,
                format!(
                    "{} for error={name}: {}",
                    type_name(*kind),
                    repair(*kind, key, value, bare_key, example)
                ),
            ),
            _ => return None,
        },
    };
    Some(found)
}

impl RuleMeta for ProxyStatusValid {
    fn id(&self) -> &'static str {
        "proxy_status_valid"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("Proxy-Status Members and Parameters Have Their Types")
    }

    fn description(&self) -> &'static str {
        "Reads each member of a `Proxy-Status` field against the types RFC 9209 gives it.\n\n**The identifier.** §2 has each List member identify the intermediary that inserted it, and the member \"MUST have a type of either String or Token\". A member that is a number, a Boolean, a Byte Sequence or an Inner List is `proxy_status_member_invalid`.\n\n**The parameters.** Two are typed with a MUST: `received-status` \"MUST be an Integer\" (§2.1.4) and `next-protocol` \"MUST be either a Token or Byte Sequence\" (§2.1.3), each its own entry at `error`. A Byte Sequence `next-protocol` that decodes to an identifier a Token can spell is reported under the same entry, since §2.1.3 has that form \"MUST be used\". Three are typed without one: `error` a Token (§2.1.1), `next-hop` a String or a Token (§2.1.2) and `details` a String (§2.1.5), reported as `proxy_status_parameter_invalid` at `warn`. §2.1.5's own example writes `error` as a String; the sentence defining the parameter is what is read. A parameter written with no `=` is the Boolean true, which none of the five is.\n\n**A proxy error type's own parameters.** §2.3 defines further parameters for some types, each typed in its entry with no keyword: `rcode` a String and `info-code` an Integer for `dns_error`, `alert-id` an Integer and `alert-message` a Token or String for `tls_alert_received`, `status-code` an Integer and `status-phrase` a String for `http_request_error`, the sizes Integers and the field names Strings for the `http_response_*_size` types, and `coding` a Token for the two coding types. They are read as `error`, `next-hop` and `details` are, under `proxy_status_parameter_invalid`, and only on a member whose `error` names the type that defines them; on any other member they are parameters the recipient does not recognise.\n\n**Why it matters though the field parses.** RFC 9651 §2.2 has a recipient ignore the entire field when a constraint its definition sets is violated, so every intermediary's report in it is lost.\n\n**What this rule does not decide.** Whether the field parses as a List is `structured_headers_valid`'s; a parameter neither §2.1 nor the named error type's entry defines is an extension, which §2.1 has a recipient ignore, and is not judged, nor is which proxy error type `error` names."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9209_2, RFC_9651_2_2]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The intermediary that appended its member, presumed the server's side.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 504 Gateway Timeout\nProxy-Status: ExampleCDN; error=connection_timeout",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a received status written as a String, where § 2.1.4 requires an Integer"),
                snippet: "HTTP/1.1 502 Bad Gateway\nProxy-Status: ExampleCDN; received-status=\"503\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an intermediary identified by an Integer"),
                snippet: "HTTP/1.1 502 Bad Gateway\nProxy-Status: 1; error=dns_timeout",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an ALPN identifier written as a String"),
                snippet: "HTTP/1.1 200 OK\nProxy-Status: ExampleCDN; next-protocol=\"h2\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a TLS alert's number written as a String, where § 2.3.15 has an Integer"),
                snippet: "HTTP/1.1 502 Bad Gateway\nProxy-Status: ExampleCDN; error=tls_alert_received; alert-id=\"40\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a proxy error type written as a String, where § 2.1.1 has a Token"),
                snippet: "HTTP/1.1 502 Bad Gateway\nProxy-Status: ExampleCDN; error=\"dns_timeout\"",
            },
        ]
    }
}

impl Rule for ProxyStatusValid {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let Some(resp) = tx.response.as_ref() else {
            return Vec::new();
        };
        // A List is a structure over the whole field, so the lines are joined
        // before it is parsed, as RFC 9651 § 4.2 has a parser do.
        // cite(RFC 9651 § 4.2): "When generating input_bytes, parsers MUST combine all field lines in the same section (header or trailer) that case-insensitively match the field name into one comma-separated field-value, as per Section 5.2 of [HTTP]; this assures that the entire field value is processed correctly."
        let Some(value) =
            crate::helpers::structured_fields::joined_input_string(&resp.headers, "proxy-status")
        else {
            return Vec::new();
        };
        // cite(RFC 9209 § 2): "Its value is a List (see Section 3.1 of [STRUCTURED-FIELDS])."
        if crate::helpers::structured_fields::parse_list(&value).is_some()
            || crate::helpers::headers::trim_ows(&value).is_empty()
        {
            return Vec::new();
        }
        let mut out = Vec::new();
        for member in split_commas_outside_quotes(&value) {
            let member = crate::helpers::headers::trim_ows(member);
            let (bare, inner_list) = if member.starts_with('(') {
                (member.find(')').map_or(member, |at| &member[..=at]), true)
            } else {
                (split_item(member).0, false)
            };
            let kind = if inner_list {
                Some("Inner List")
            } else {
                bare_item_type(bare)
            };
            let shown = shown_in_finding(bare);
            // cite(RFC 9209 § 2): "Each member of the List identifies the intermediary that inserted the value and MUST have a type of either String or Token."
            if !matches!(kind, Some("String" | "Token")) {
                out.push(ctx.report_with(
                    &PROXY_STATUS_MEMBER_INVALID,
                    format!(
                        "Proxy-Status member '{shown}' identifies its intermediary with the {}, and RFC 9209 \u{a7}2 requires that identifier to be a String or a Token",
                        kind.map_or("an item no type derives".to_string(), |k| format!("{k} {shown}")),
                    ),
                ));
            }
            if inner_list {
                continue;
            }
            // The proxy error type the member names; a repeated key keeps its
            // last value.
            // cite(RFC 9651 § 4.2.3.2): "If parameters already contains a key param_key (comparing character for character), overwrite its value with param_value."
            let error = parameters(member)
                .into_iter()
                .rev()
                .find(|(key, _, bare)| *key == "error" && !bare)
                .map(|(_, value, _)| value);
            // The status a response generated for the error carries.
            // cite(RFC 9209 § 2.1.1): "When generating an HTTP response containing the error, its HTTP status code SHOULD be set to the recommended HTTP status code."
            if let Some((name, recommended)) =
                error.and_then(|value| RECOMMENDED.iter().find(|(n, _)| *n == value))
            {
                let status = resp.status;
                let off = match recommended {
                    Some(code) => status != *code,
                    None => !(400..500).contains(&status),
                };
                if off {
                    let wanted = recommended
                        .map_or("the applicable 4xx".to_string(), |code| code.to_string());
                    out.push(ctx.report_with(
                        &PROXY_STATUS_ERROR_STATUS_CONFLICTING,
                        format!(
                            "Proxy-Status member '{shown}' reports error={name}, a proxy error type only the intermediary's own response carries, on a {status} response, where RFC 9209 \u{a7}2.3 recommends {wanted} for it and \u{a7}2.1.1 has a response generated for the error carry that status"
                        ),
                    ));
                }
            }
            for (key, value, bare_key) in parameters(member) {
                // An identifier a Token can spell is written as one.
                // cite(RFC 9209 § 2.1.3): "If the protocol identifier is able to be expressed as a Token using ASCII encoding, that form MUST be used."
                if let Some(spelled) = (key == "next-protocol")
                    .then(|| token_spelled_as_bytes(value, bare_key))
                    .flatten()
                {
                    out.push(ctx.report_with(
                        &PROXY_STATUS_NEXT_PROTOCOL_INVALID,
                        format!(
                            "Proxy-Status member '{shown}' writes 'next-protocol' as the Byte Sequence {}, which decodes to '{}', an identifier a Token can spell, and RFC 9209 \u{a7}2.1.3 has that form be used: next-protocol={}",
                            shown_in_finding(value),
                            shown_in_finding(&spelled),
                            shown_in_finding(&spelled),
                        ),
                    ));
                    continue;
                }
                let Some((def, section, wanted)) = mistyped(key, value, bare_key, error) else {
                    continue;
                };
                out.push(ctx.report_with(
                    def,
                    format!(
                        "Proxy-Status member '{shown}' writes '{key}' {}, where RFC 9209 \u{a7}{section} defines {wanted}; RFC 9651 \u{a7}2.2 has a recipient ignore the entire field when a constraint its definition sets is violated",
                        written(value, bare_key),
                    ),
                ));
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ProxyStatusValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn run(value: &str) -> Vec<String> {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            502,
            &[("proxy-status", value)],
        );
        crate::test_helpers::run_rule_all(
            &ProxyStatusValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&ProxyStatusValid),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect()
    }

    const M: &str = "proxy_status_member_invalid";
    const R: &str = "proxy_status_received_status_invalid";
    const N: &str = "proxy_status_next_protocol_invalid";
    const P: &str = "proxy_status_parameter_invalid";

    /// RFC 9209's own examples, and each member and parameter against its type.
    #[rstest]
    #[case::two("revproxy1.example.net, ExampleCDN", &[])]
    #[case::read_timeout("ThisProxy; error=read_timeout", &[])]
    #[case::next_hop_token("cdn.example.org; next-hop=backend.example.org:8001", &[])]
    #[case::next_protocol("\"proxy.example.org\"; next-protocol=h2", &[])]
    #[case::received_status("ExampleCDN; received-status=200", &[])]
    #[case::details("proxy.example.net; error=http_protocol_error; details=\"Malformed response header\"", &[])]
    #[case::next_hop_string("ExampleCDN; next-hop=\"10.0.0.1\"", &[])]
    // § 2.1.3 has an identifier a Token can spell be written as one, so a
    // Byte Sequence is for the ALPN ids that hold other octets.
    #[case::next_protocol_bytes_spelling_a_token("ExampleCDN; next-protocol=:aDI=:", &[N])]
    #[case::next_protocol_bytes_of_other_octets("ExampleCDN; next-protocol=:/w==:", &[])]
    #[case::extension("ExampleCDN; e_proxy=\"x\"", &[])]
    #[case::member_integer("1; error=dns_error", &[M])]
    #[case::member_inner_list("(a b)", &[M])]
    #[case::received_string("ExampleCDN; received-status=\"503\"", &[R])]
    #[case::received_bare("ExampleCDN; received-status", &[R])]
    #[case::next_protocol_string("ExampleCDN; next-protocol=\"h2\"", &[N])]
    #[case::error_string("ExampleCDN; error=\"dns_timeout\"", &[P])]
    #[case::next_hop_integer("ExampleCDN; next-hop=1", &[P])]
    #[case::details_token("ExampleCDN; details=x", &[P])]
    #[case::error_bare("ExampleCDN; error", &[P])]
    fn each_member_is_read_against_its_types(#[case] value: &str, #[case] ids: &[&str]) {
        assert_eq!(run(value), ids, "{value}");
    }

    /// An intermediary's own error response carries the status § 2.3
    /// recommends for its error type; a type an origin's response may carry
    /// is not read.
    #[rstest]
    #[case(504, "ExampleCDN; error=dns_timeout", false)]
    #[case(502, "ExampleCDN; error=dns_timeout", true)]
    #[case(429, "ExampleCDN; error=http_request_error", false)]
    #[case(503, "ExampleCDN; error=http_request_error", true)]
    #[case(200, "ExampleCDN; error=http_response_incomplete", false)]
    #[case(500, "ExampleCDN; error=proxy_internal_response", false)]
    #[case(502, "ExampleCDN; error=some_extension", false)]
    fn an_intermediarys_error_response_carries_its_recommended_status(
        #[case] status: u16,
        #[case] value: &str,
        #[case] reported: bool,
    ) {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            status,
            &[("proxy-status", value)],
        );
        let found: Vec<String> = crate::test_helpers::run_rule_all(
            &ProxyStatusValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&ProxyStatusValid),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        let expected = if reported {
            vec!["proxy_status_error_status_conflicting".to_string()]
        } else {
            Vec::new()
        };
        assert_eq!(found, expected, "{status} {value}");
    }

    /// A proxy error type's own parameters are read against the types § 2.3
    /// gives them, and only on a member naming that type.
    #[rstest]
    #[case(
        502,
        "ExampleCDN; error=tls_alert_received; alert-id=40; alert-message=\"handshake_failure\"",
        false
    )]
    #[case(
        502,
        "ExampleCDN; error=tls_alert_received; alert-message=handshake_failure",
        false
    )]
    #[case(502, "ExampleCDN; error=tls_alert_received; alert-id=\"40\"", true)]
    #[case(502, "ExampleCDN; error=tls_alert_received; alert-message=7", true)]
    #[case(
        502,
        "ExampleCDN; error=dns_error; rcode=\"NXDOMAIN\"; info-code=22",
        false
    )]
    #[case(502, "ExampleCDN; error=dns_error; rcode=3", true)]
    #[case(502, "ExampleCDN; error=dns_error; info-code=\"22\"", true)]
    #[case(
        403,
        "ExampleCDN; error=http_request_error; status-code=403; status-phrase=\"Forbidden\"",
        false
    )]
    #[case(403, "ExampleCDN; error=http_request_error; status-code=\"403\"", true)]
    #[case(
        403,
        "ExampleCDN; error=http_request_error; status-phrase=Forbidden",
        true
    )]
    #[case(502, "ExampleCDN; error=http_response_body_size; body-size=1.5", true)]
    #[case(
        502,
        "ExampleCDN; error=http_response_header_size; header-name=cookie; header-size=9000",
        true
    )]
    #[case(
        502,
        "ExampleCDN; error=http_response_trailer_size; trailer-size",
        true
    )]
    #[case(
        502,
        "ExampleCDN; error=http_response_content_coding; coding=\"gzip\"",
        true
    )]
    #[case(
        502,
        "ExampleCDN; error=http_response_transfer_coding; coding=chunked",
        false
    )]
    // Another type's parameter is one the recipient does not recognise.
    #[case(504, "ExampleCDN; error=dns_timeout; alert-id=\"x\"", false)]
    #[case(502, "ExampleCDN; alert-id=\"x\"", false)]
    // A repeated `error` keeps its last value.
    #[case(
        502,
        "ExampleCDN; error=dns_error; error=tls_alert_received; rcode=3",
        false
    )]
    fn an_error_types_own_parameters_have_their_types(
        #[case] status: u16,
        #[case] value: &str,
        #[case] reported: bool,
    ) {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            status,
            &[("proxy-status", value)],
        );
        let found: Vec<String> = crate::test_helpers::run_rule_all(
            &ProxyStatusValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&ProxyStatusValid),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        let expected = if reported {
            vec![P.to_string()]
        } else {
            Vec::new()
        };
        assert_eq!(found, expected, "{status} {value}");
    }

    /// The repair carries the text written over where it is the value meant,
    /// and gives the type's example where it is not.
    #[rstest]
    #[case("ExampleCDN; error=tls_alert_received; alert-id=\"40\"", "alert-id=40")]
    #[case(
        "ExampleCDN; error=http_response_content_coding; coding=\"gzip\"",
        "coding=gzip"
    )]
    #[case(
        "ExampleCDN; error=http_response_header_size; header-name=cookie",
        "header-name=\"cookie\""
    )]
    #[case("ExampleCDN; error=dns_error; rcode=3", "rcode=\"NXDOMAIN\"")]
    #[case(
        "ExampleCDN; error=tls_alert_received; alert-id=\"forty\"",
        "alert-id=40"
    )]
    #[case("ExampleCDN; details=x", "details=\"x\"")]
    #[case("ExampleCDN; received-status=\"503\"", "received-status=503")]
    #[case("ExampleCDN; error=\"dns_timeout\"", "error=dns_timeout")]
    fn the_repair_carries_the_written_text_over(#[case] value: &str, #[case] repair: &str) {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            502,
            &[("proxy-status", value)],
        );
        let found = crate::test_helpers::run_rule_all(
            &ProxyStatusValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&ProxyStatusValid),
        );
        assert_eq!(found.len(), 1, "{value}");
        assert!(
            found[0].message.contains(&format!(": {repair};")),
            "{value}: {}",
            found[0].message
        );
    }

    /// A field that does not parse as a List is `structured_headers_valid`'s.
    #[rstest]
    #[case("ExampleCDN; details=\"unterminated")]
    #[case("ExampleCDN;")]
    #[case("")]
    fn a_field_that_does_not_parse_is_not_read(#[case] value: &str) {
        assert!(run(value).is_empty(), "{value}");
    }
}
