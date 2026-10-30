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

/// Four entries: the type of a member's identifier and of the two parameters
/// RFC 9209 types with a MUST, and the three it types without one. Whether the
/// field parses as a List is `structured_headers_valid`'s.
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
        "Reads each member of a `Proxy-Status` field against the types RFC 9209 gives it.\n\n**The identifier.** §2 has each List member identify the intermediary that inserted it, and the member \"MUST have a type of either String or Token\". A member that is a number, a Boolean, a Byte Sequence or an Inner List is `proxy_status_member_invalid`.\n\n**The parameters.** Two are typed with a MUST: `received-status` \"MUST be an Integer\" (§2.1.4) and `next-protocol` \"MUST be either a Token or Byte Sequence\" (§2.1.3), each its own entry at `error`. A Byte Sequence `next-protocol` that decodes to an identifier a Token can spell is reported under the same entry, since §2.1.3 has that form \"MUST be used\". Three are typed without one: `error` a Token (§2.1.1), `next-hop` a String or a Token (§2.1.2) and `details` a String (§2.1.5), reported as `proxy_status_parameter_invalid` at `warn`. §2.1.5's own example writes `error` as a String; the sentence defining the parameter is what is read. A parameter written with no `=` is the Boolean true, which none of the five is.\n\n**Why it matters though the field parses.** RFC 9651 §2.2 has a recipient ignore the entire field when a constraint its definition sets is violated, so every intermediary's report in it is lost.\n\n**What this rule does not decide.** Whether the field parses as a List is `structured_headers_valid`'s; a parameter §2.1 does not define is an extension, which §2.1 has a recipient ignore, and is not judged, nor is which proxy error type `error` names."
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
            // The status a response generated for the error carries.
            // cite(RFC 9209 § 2.1.1): "When generating an HTTP response containing the error, its HTTP status code SHOULD be set to the recommended HTTP status code."
            if let Some((name, recommended)) = parameters(member)
                .into_iter()
                .rev()
                .find(|(key, _, bare)| *key == "error" && !bare)
                .and_then(|(_, value, _)| RECOMMENDED.iter().find(|(n, _)| *n == value))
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
                let (def, section, wanted) = match key {
                    // cite(RFC 9209 § 2.1.4): "The value MUST be an Integer."
                    "received-status" if bare_key || !is_integer(value) => (
                        &PROXY_STATUS_RECEIVED_STATUS_INVALID,
                        "2.1.4",
                        "an Integer, the status the next hop answered with: received-status=503",
                    ),
                    // cite(RFC 9209 § 2.1.3): "The value MUST be either a Token or Byte Sequence representing a TLS ALPN Protocol ID"
                    "next-protocol"
                        if !(token(value, bare_key) || (!bare_key && is_byte_sequence(value))) =>
                    {
                        (
                            &PROXY_STATUS_NEXT_PROTOCOL_INVALID,
                            "2.1.3",
                            "a Token or a Byte Sequence naming an ALPN protocol: next-protocol=h2",
                        )
                    }
                    // cite(RFC 9209 § 2.1.1): "The error parameter's value is a Token that is a proxy error type."
                    "error" if !token(value, bare_key) => (
                        &PROXY_STATUS_PARAMETER_INVALID,
                        "2.1.1",
                        "a Token naming a proxy error type: error=dns_timeout",
                    ),
                    // cite(RFC 9209 § 2.1.2): "The next-hop parameter's value is a String or Token that identifies the intermediary or origin server selected (and used, if contacted) to obtain this response."
                    "next-hop"
                        if !(token(value, bare_key) || (!bare_key && is_quoted_string(value))) =>
                    {
                        (
                            &PROXY_STATUS_PARAMETER_INVALID,
                            "2.1.2",
                            "a String or a Token naming the next hop",
                        )
                    }
                    // cite(RFC 9209 § 2.1.5): "The details parameter's value is a String containing additional information not captured anywhere else."
                    "details" if bare_key || !is_quoted_string(value) => (
                        &PROXY_STATUS_PARAMETER_INVALID,
                        "2.1.5",
                        "a String: details=\"...\"",
                    ),
                    _ => continue,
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

    /// A field that does not parse as a List is `structured_headers_valid`'s.
    #[rstest]
    #[case("ExampleCDN; details=\"unterminated")]
    #[case("ExampleCDN;")]
    #[case("")]
    fn a_field_that_does_not_parse_is_not_read(#[case] value: &str) {
        assert!(run(value).is_empty(), "{value}");
    }
}
