// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::access_control_allow_origin::{
    ACCESS_CONTROL_ALLOW_ORIGIN_CONFLICTING, ACCESS_CONTROL_ALLOW_ORIGIN_EMPTY,
    ACCESS_CONTROL_ALLOW_ORIGIN_MALFORMED, ACCESS_CONTROL_ALLOW_ORIGIN_NULL_INVALID, FETCH_3_3_3,
    FETCH_3_3_4, FETCH_4_10, MDN_ACCESS_CONTROL_ALLOW_ORIGIN,
};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::origin::{ORIGIN_PORT_INVALID, URL_4_1};
use crate::violations::ViolationDef;

/// The field's two findings, plus the one a field with no list form always has
/// available: its own repetition, and the one a serialized origin carries
/// wherever it is written: a port no sixteen-bit integer holds. And the
/// spelling `origin_matching_for_cors` reports beside the `Origin` it
/// respells, on every exchange that rule does not read: a value no user agent
/// serializes equals no request's origin, whoever asked.
static DECLARED: &[&ViolationDef] = &[
    &ACCESS_CONTROL_ALLOW_ORIGIN_CONFLICTING,
    &ACCESS_CONTROL_ALLOW_ORIGIN_EMPTY,
    &ACCESS_CONTROL_ALLOW_ORIGIN_MALFORMED,
    &ACCESS_CONTROL_ALLOW_ORIGIN_NULL_INVALID,
    &FIELD_LINE_DUPLICATED,
    &ORIGIN_PORT_INVALID,
];

pub struct AccessControlAllowOriginValid;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const FETCH_3_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "Fetch",
    section: Some("3.2"),
    url: "https://fetch.spec.whatwg.org/#origin-header",
    note: "Governing origin syntax: `serialized-origin` ends at its authority, so a path (not even a trailing slash), a query or a fragment all disqualify it; the host inside it is a `reg-name` or a bracketed `IP-literal`, so a character outside those productions or a malformed percent-encoding disqualifies it too; and `origin-or-null`'s `null` is case-sensitive",
};
const RFC_6454_7_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6454",
    section: Some("7.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6454.html#section-7.1",
    note: "Historical origin syntax the non-`*` value is validated against — `serialized-origin = scheme \"://\" host [ \":\" port ]`, and `null` via origin-list-or-null; Fetch §3.2 supplants it",
};

impl RuleMeta for AccessControlAllowOriginValid {
    fn id(&self) -> &'static str {
        "access_control_allow_origin_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Access-Control-Allow-Origin Syntax")
    }

    fn description(&self) -> &'static str {
        "This rule checks that the `Access-Control-Allow-Origin` response header is syntactically valid: it must be a single value and that value must be either `*`, `null`, or a valid serialized-origin (scheme://host[:port]).\n\nThe field has no list form, so a comma-separated value is not a broken list — it is a value the CORS check's byte comparison matches against no origin at all, which is what a bare host such as `example.com` is too. Both are reported as the same defect, and the message names the shape that arrived.\n\nA line written with nothing on it is reported separately: that sender meant to state an origin and stated none. Repeated field lines are the field-order defect twenty other fields report.\n\n**A spelling no user agent serializes.** A value that is a serialized origin by the grammar and that RFC 6454's serializer writes another way -- a capital in the scheme or the host, or a default port written out (`https://A.EXAMPLE`, `https://a.example:443`) -- equals no request's origin, since the CORS check compares the field with the request origin's serialization byte for byte. It is `access_control_allow_origin_conflicting`, naming the origin it spells and how to write it; beside an `Origin` that serializes to that origin it is `origin_matching_for_cors`'s question, which names the origin that asked and declines where the check does not read the response. A `*` inside the host (`https://*.example.com`) serializes to itself and is the same entry, saying it matches only an origin whose host is literally `*.example.com`: the wildcard is the entire value or nothing.\n\n**`null`.** It is grammatical, and it names no single origin: every opaque origin, a sandboxed document's or a `data:` document's, serializes to it, and any site can create one. MDN says the value should be avoided. It is reported as `access_control_allow_origin_null_invalid`, saying whom the response is shared with: every such document where the value answers a real origin, whoever framed one where it echoes `Origin: null`, and with the user's cookies where `Access-Control-Allow-Credentials` is `true`."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            MDN_ACCESS_CONTROL_ALLOW_ORIGIN,
            FETCH_3_3_3,
            FETCH_3_3_4,
            FETCH_3_2,
            FETCH_4_10,
            RFC_6454_7_1,
            URL_4_1,
            RFC_9110_5_3,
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
                snippet: "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: *",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("null, which every sandboxed or data: document's origin serializes to"),
                snippet: "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: null",
            },
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://example.com",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://a, https://b",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://a\nAccess-Control-Allow-Origin: https://b",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: example.com",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a serialized origin has no path, not even a trailing slash"),
                snippet: "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://example.com/",
            },
        ]
    }
}

impl Rule for AccessControlAllowOriginValid {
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
            let resp = tx.response.as_ref()?;

            let headers = &resp.headers;

            let acao_count = headers
                .get_all("access-control-allow-origin")
                .iter()
                .count();
            if acao_count == 0 {
                return None;
            }

            // Multiple header fields are not allowed for Access-Control-Allow-Origin: the
            // header carries one value — an echoed origin, `null`, or `*` — not a list.
            // cite(Fetch § 3.3.3): "Indicates whether the response can be shared, via returning the literal value of the `Origin` request header (which can be `null`) or `*` in a response."
            //
            // What the lines cost is the CORS check's: it gets the field, which
            // joins the lines, and the join is neither `*` nor any origin.
            // cite(Fetch § 4.10, label: the CORS check gets the field): "Let origin be the result of getting `Access-Control-Allow-Origin` from response’s header list."
            // cite(Fetch § 4.10): "If the result of byte-serializing a request origin with request is not origin, then return failure."
            if acao_count > 1 {
                return Some(ctx.report_with(
                    &FIELD_LINE_DUPLICATED,
                    format!(
                        "{}. The CORS check gets the lines joined, a value that is neither '*' nor \
                         any origin, so it fails and no cross-origin request may read the response: \
                         write the one line",
                        crate::helpers::headers::singleton_field_preamble(
                            "Access-Control-Allow-Origin",
                            acao_count,
                            &crate::helpers::headers::joined_field_lines_shown(
                                headers,
                                "access-control-allow-origin",
                            ),
                            "the value is '*', 'null' or one origin, not a list",
                        )
                    ),
                ));
            }

            // There is a single header field; validate its single value semantics and origin syntax.
            let hv = headers
                .get_all("access-control-allow-origin")
                .iter()
                .next()
                .unwrap();
            // Read as the octets the sender wrote. The value derives from one of
            // three alternatives — `*`, the case-sensitive `null`, or a
            // serialized origin — and every one of them is inside visible
            // US-ASCII, so an octet above it is a value deriving from none of
            // them and the finding below says exactly that. Naming the octet
            // class instead was a fourth verdict for a value that had already
            // failed all three.
            let line = crate::helpers::headers::field_line_as_written(hv);
            let s = crate::helpers::headers::trim_ows(&line);

            // Must be a single value (not a comma-separated list). The two
            // arms are one defect and two senders: a line with nothing on it
            // (or nothing but commas) is a server that meant to state an origin
            // and stated none, and a line with two members is a server that
            // stated one the byte comparison below will match against nothing.
            let members: Vec<String> = crate::helpers::list::list_members(s)
                .map(|m| m.to_string())
                .collect();
            if members.is_empty() {
                // The repair depends on the credentials field beside it: the
                // CORS check refuses `*` to a credentialed request, so a
                // response that turns credentialed sharing on has one value
                // left that works, and offering `*` there names one that
                // fails.
                // cite(Fetch § 4.10): "If request’s credentials mode is not "include" and origin is `*`, then return success."
                let credentialed = crate::helpers::headers::trim_ows(
                    &crate::helpers::headers::field_lines_as_written(
                        headers,
                        "access-control-allow-credentials",
                    )
                    .join(", "),
                ) == "true";
                return Some(if credentialed {
                    ctx.report_with(
                        &ACCESS_CONTROL_ALLOW_ORIGIN_EMPTY,
                        "Access-Control-Allow-Origin is written with no value, which matches no origin, so the CORS check shares the response with nobody: write the requesting origin, since Access-Control-Allow-Credentials is 'true' and the check refuses '*' to a request that carries credentials".into(),
                    )
                } else {
                    ctx.report_with(
                        &ACCESS_CONTROL_ALLOW_ORIGIN_EMPTY,
                        "Access-Control-Allow-Origin is written with no value, which matches no origin, so the CORS check shares the response with nobody: write the requesting origin, or *".into(),
                    )
                });
            }
            if members.len() > 1 {
                return Some(ctx.report_with(
                    &ACCESS_CONTROL_ALLOW_ORIGIN_MALFORMED,
                    format!(
                        "Access-Control-Allow-Origin is '{}', which holds {} comma-separated members: the field carries a single value ('*', 'null', or a serialized origin) and has no list form",
                        crate::helpers::shown::shown_in_finding(s),
                        members.len(),
                    ),
                ));
            }

            let member = members.into_iter().next().unwrap();
            if member == "*" {
                return None;
            }
            // `null` is the serialization of every opaque origin, and any page
            // can make one, so the value never names one origin: written as a
            // deny it grants them all, and echoing `Origin: null` it grants
            // whoever framed a sandboxed document.
            // cite(MDN Access-Control-Allow-Origin): "Many browsers will grant such documents access to a response with an Access-Control-Allow-Origin: null header, and any origin can create a hostile document with a null origin."
            if member == "null" {
                let credentialed = crate::helpers::headers::trim_ows(
                    &crate::helpers::headers::field_lines_as_written(
                        headers,
                        "access-control-allow-credentials",
                    )
                    .join(", "),
                ) == "true";
                let asked =
                    crate::helpers::headers::field_lines_as_written(&tx.request.headers, "origin")
                        .into_iter()
                        .next();
                let asked = asked.as_deref().map(crate::helpers::headers::trim_ows);
                let whom = match asked {
                    Some("null") => "it echoes the request's Origin: null, which every sandboxed \
                                     document and every data: document sends, and any site can \
                                     frame one"
                        .to_string(),
                    Some(o) => format!(
                        "it refuses the requesting origin '{}', and grants every sandboxed \
                         document and every data: document, which all serialize their origin as \
                         null and which any site can create",
                        crate::helpers::shown::shown_in_finding(o)
                    ),
                    None => "every sandboxed document and every data: document serializes its \
                             origin as null, and any site can create one"
                        .to_string(),
                };
                let reach = if credentialed {
                    "so the response, with the user's cookies, since \
                     Access-Control-Allow-Credentials is 'true', is readable by any page"
                } else {
                    "so the response is readable by any page"
                };
                return Some(ctx.report_with(
                    &ACCESS_CONTROL_ALLOW_ORIGIN_NULL_INVALID,
                    format!(
                        "Access-Control-Allow-Origin is 'null': {whom}, {reach}; MDN advises \
                         against the value: name the origins to share with, and leave the field \
                         out to share with none"
                    ),
                ));
            }

            // A port too wide for sixteen bits derives from the field's grammar
            // (`serialized-port = 1*5DIGIT`), so it is named as the number it
            // is rather than as a value deriving from no alternative.
            if let Some(port) = crate::helpers::origin::port_beyond_sixteen_bits(&member) {
                return Some(ctx.report_with(
                    &ORIGIN_PORT_INVALID,
                    format!(
                        "Access-Control-Allow-Origin names port {port} in '{}', which no origin has: a URL's port is a 16-bit unsigned integer",
                        crate::helpers::shown::shown_in_finding(&member)
                    ),
                ));
            }
            if !crate::helpers::origin::is_valid_serialized_origin(&member) {
                let shown = crate::helpers::shown::shown_in_finding(&member);
                // A pattern is the one refusal whose sender expected the value
                // to match more, not less, so the sentence says why it matches
                // nothing.
                let message = if crate::helpers::origin::writes_the_wildcard_inside(&member) {
                    format!(
                        "Access-Control-Allow-Origin is '{shown}', which writes the wildcard `*` inside a value: the CORS check compares the whole value with `*` and then with the requesting origin, so `*` stands for every origin only as the entire value, and a pattern such as this matches no origin at all"
                    )
                } else {
                    // The reason, where the sentence named none: gnu.org's
                    // `(null)` (12 counted) is a wrapped `null`, and the field
                    // has three alternatives a reader can be told it missed.
                    let reason = if member
                        .trim_matches(|c: char| matches!(c, '(' | ')' | '"' | '\'' | '[' | ']'))
                        == "null"
                        && member != "null"
                    {
                        // What the value writes around the word, and what the
                        // field admits: the sentence used to say `null` "is
                        // written bare", the repair, as though it described
                        // this value, which is the one thing it is not.
                        let (head, tail) = member.split_once("null").unwrap_or_default();
                        let around = match (head.is_empty(), tail.is_empty()) {
                            (false, false) => format!("'{head}' before and '{tail}' after"),
                            (false, true) => format!("'{head}' before"),
                            (true, _) => format!("'{tail}' after"),
                        };
                        format!(
                            "it writes {around} the literal `null`, which the field admits only \
                             bare, with nothing around it"
                        )
                    } else if !member.contains("://") {
                        "it is neither `*`, the literal `null`, nor an origin, having no `scheme://`"
                            .to_string()
                    } else {
                        // The typed reader says which part refused it: a
                        // trailing `/` is a path, which `https://a.example/`
                        // carries and no serialized origin does.
                        use crate::helpers::origin::OriginDefect;
                        match crate::helpers::origin::validate_origin_value(&member) {
                            Err(OriginDefect::PathPresent) => {
                                "it carries a path after its authority, which a serialized origin never does"
                                    .to_string()
                            }
                            Err(OriginDefect::Character(c)) => format!(
                                "it holds {}, which no part of a URI is composed from",
                                crate::helpers::shown::describe_char(c)
                            ),
                            Err(OriginDefect::Scheme(defect)) => {
                                format!("its scheme is no scheme name: {}", defect.message())
                            }
                            _ => "its authority is no host and port a serialized origin names"
                                .to_string(),
                        }
                    };
                    // What it costs is the check's own comparison: a value
                    // that is no origin equals no request's serialized one.
                    // cite(Fetch § 4.10): "If the result of byte-serializing a request origin with request is not origin, then return failure."
                    format!(
                        "Access-Control-Allow-Origin contains invalid origin: '{shown}': {reason}, so \
                         it equals no requesting origin and the CORS check shares the response with \
                         none"
                    )
                };
                return Some(ctx.report_with(&ACCESS_CONTROL_ALLOW_ORIGIN_MALFORMED, message));
            }

            // A value deriving from the production in a spelling no user agent
            // serializes an origin in -- a capital in the scheme or host, a
            // default port written out -- equals no request's serialization,
            // since the check compares the two byte for byte and serializing
            // lowercases both parts and elides that port. The serializer run
            // over the value says which origin it names and how to write it.
            // Beside an `Origin` that serializes to the same origin the
            // question is the pairing rule's: it names the origin that asked,
            // and it knows whether the check reads this response at all, which
            // on a same-origin `POST` or a navigation it does not.
            // cite(Fetch § 4.10): "If the result of byte-serializing a request origin with request is not origin, then return failure."
            // cite(RFC 6454 § 4): "Let uri-host be the host component of the URI, converted to lower case (using the i;ascii-casemap collation defined in [RFC4790])."
            let serialized = crate::helpers::origin::ascii_serialized_origin(&member)?;
            if serialized == member {
                // A `*` inside the host survives serializing, so the value
                // equals only the serialization of an origin whose host is
                // literally that: a pattern matches no origin it was written
                // for, which the grammar's refusal above says of one without a
                // scheme and nothing said of one with it.
                let host = serialized.split_once("://").map_or("", |(_, h)| h);
                if !host.contains('*') {
                    return None;
                }
                let host = host
                    .rsplit_once(':')
                    .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
                    .map_or(host, |(h, _)| h);
                return Some(ctx.report_with(
                    &ACCESS_CONTROL_ALLOW_ORIGIN_CONFLICTING,
                    format!(
                        "Access-Control-Allow-Origin '{}' writes the wildcard `*` inside its host, \
                         and the CORS check compares the whole value with `*` and then with the \
                         requesting origin's serialization byte for byte, so it matches only an \
                         origin whose host is literally '{}' and no pattern of origins: answer each \
                         origin with its own serialization, or write `*` alone",
                        crate::helpers::shown::shown_in_finding(&member),
                        crate::helpers::shown::shown_in_finding(host),
                    ),
                ));
            }
            let asked =
                crate::helpers::headers::field_lines_as_written(&tx.request.headers, "origin")
                    .first()
                    .and_then(|o| crate::helpers::origin::ascii_serialized_origin(o));
            if asked.as_deref() == Some(serialized.as_str()) {
                return None;
            }
            Some(ctx.report_with(
                &ACCESS_CONTROL_ALLOW_ORIGIN_CONFLICTING,
                format!(
                    "Access-Control-Allow-Origin '{}' names the origin '{}' in a spelling no user \
                     agent serializes an origin in, and the CORS check compares the field with the \
                     requesting origin's serialization byte for byte, so the response is shared \
                     with no origin; write '{}'",
                    crate::helpers::shown::shown_in_finding(&member),
                    crate::helpers::shown::shown_in_finding(&serialized),
                    crate::helpers::shown::shown_in_finding(&serialized),
                ),
            ))
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &AccessControlAllowOriginValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    use crate::test_helpers::make_test_transaction;

    #[test]
    fn no_response_no_violation() {
        let rule = AccessControlAllowOriginValid;
        let tx = make_test_transaction();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn response_without_acao_header_returns_none() {
        let rule = AccessControlAllowOriginValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-type", "text/plain")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    /// `null` names every opaque origin, and the sentence says whom the
    /// response is shared with: the echo, the deny, and the credentials.
    #[rstest]
    #[case(Some("null"), true, &["it echoes the request's Origin: null", "with the user's cookies"])]
    #[case(Some("https://a.example"), false, &["it refuses the requesting origin 'https://a.example'", "so the response is readable by any page;"])]
    #[case(None, false, &["serializes its origin as null", "leave the field out to share with none"])]
    fn null_names_every_opaque_origin(
        #[case] origin: Option<&str>,
        #[case] credentials: bool,
        #[case] said: &[&str],
    ) {
        let mut headers = vec![("access-control-allow-origin", "null")];
        if credentials {
            headers.push(("access-control-allow-credentials", "true"));
        }
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &headers);
        if let Some(o) = origin {
            tx.request.headers.insert("origin", o.parse().unwrap());
        }
        let found = crate::test_helpers::run_rule_all(
            &AccessControlAllowOriginValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "access_control_allow_origin_valid",
            ]),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            ["access_control_allow_origin_null_invalid"],
            "{found:?}"
        );
        for s in said {
            assert!(found[0].message.contains(s), "{s}: {}", found[0].message);
        }
    }

    #[rstest]
    #[case("*")]
    #[case("https://example.com")]
    #[case("  https://example.com  ")]
    // A port is a 16-bit unsigned integer and `0` is one of them — reserved at
    // the edge of a range rather than invalid. The shared origin reader rejected
    // it until the port reading was shared with the two rules that had audited
    // the bound, so this value drew a finding naming an origin that is one.
    #[case("https://example.com:0")]
    #[case("https://example.com:65535")]
    fn valid_single_values(#[case] val: &str) {
        let rule = AccessControlAllowOriginValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("access-control-allow-origin", val)],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(
            v.is_none(),
            "expected no violation for '{}': got {:?}",
            val,
            v
        );
    }

    /// A port of digits too wide for sixteen bits derives from the field's
    /// grammar (`serialized-port = 1*5DIGIT`), so it is named as the number it
    /// is; a port the grammar refuses stays the value deriving from nothing.
    #[rstest]
    #[case("https://example.com:65536", "origin_port_invalid", "port 65536")]
    #[case("https://example.com:99999", "origin_port_invalid", "port 99999")]
    #[case(
        "https://example.com:",
        "access_control_allow_origin_malformed",
        "invalid origin"
    )]
    #[case(
        "https://example.com:9x",
        "access_control_allow_origin_malformed",
        "invalid origin"
    )]
    fn a_port_too_wide_is_named(#[case] val: &str, #[case] id: &str, #[case] said: &str) {
        let rule = AccessControlAllowOriginValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("access-control-allow-origin", val)],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .unwrap_or_else(|| panic!("expected a finding for '{val}'"));
        assert_eq!(v.violation, id, "{val}");
        assert!(v.message.contains(said), "{}", v.message);
    }

    /// A value written as a pattern is compared, not matched: the CORS check
    /// asks whether the value is `*` or the requesting origin, so
    /// `*.example.com` matches no origin, its subdomains included, and the
    /// sentence says why rather than "invalid origin". A refusal with no `*`
    /// keeps the old sentence.
    #[rstest]
    #[case::subdomain("*.example.com", true)]
    #[case::no_dot("*example.com", true)]
    #[case::quoted("\"*\"", true)]
    #[case::doubled("**", true)]
    #[case::no_star("example.com", false)]
    fn a_value_written_as_a_pattern_is_named_as_one(#[case] val: &str, #[case] pattern: bool) {
        let rule = AccessControlAllowOriginValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("access-control-allow-origin", val)],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .unwrap_or_else(|| panic!("expected a finding for '{val}'"));
        assert_eq!(
            v.violation, "access_control_allow_origin_malformed",
            "{val}"
        );
        assert_eq!(
            v.message.contains("writes the wildcard `*` inside a value"),
            pattern,
            "{val}: {}",
            v.message
        );
    }

    // § 3.2 terminates an authority at "/", "?" or "#", and a serialized origin
    // ends where its authority does. Only the first of the three reached this
    // rule until the shared validator stopped enumerating them by hand.
    #[rstest]
    #[case("https://example.com/")]
    #[case("https://example.com/path")]
    #[case("https://example.com?x=1")]
    #[case("https://example.com#frag")]
    // The authority's *contents*, which the check measured nothing of: none of
    // these characters is in any `reg-name`, and a `%zz` is no `pct-encoded`.
    #[case("https://exa|mple.com")]
    #[case("https://a<b>c")]
    #[case("https://a^b")]
    #[case("https://a%zzb")]
    #[case("https://[foo]")]
    fn origin_with_anything_after_the_authority_is_violation(#[case] val: &str) {
        let rule = AccessControlAllowOriginValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("access-control-allow-origin", val)],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let v = v.unwrap_or_else(|| panic!("expected violation for '{}'", val));
        assert!(v.message.contains("invalid origin"));
    }

    #[test]
    fn uppercase_null_is_violation() {
        let rule = AccessControlAllowOriginValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("access-control-allow-origin", "NULL")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("invalid origin"));
    }

    /// The two findings the field's own subject holds, and the line between
    /// them: a value was written, or it was not. Everything on the wrong side
    /// of that line is one id however it is wrong — the field has no list form,
    /// so a comma produces a value the CORS check matches against nothing,
    /// exactly as a bare host does.
    #[rstest]
    #[case::blank("", "access_control_allow_origin_empty")]
    #[case::only_commas(",,", "access_control_allow_origin_empty")]
    #[case::two_members("https://a, https://b", "access_control_allow_origin_malformed")]
    #[case::no_scheme("example.com", "access_control_allow_origin_malformed")]
    #[case::uppercase_null("NULL", "access_control_allow_origin_malformed")]
    fn each_finding_of_the_field_names_its_entry(#[case] value: &str, #[case] id: &str) {
        let rule = AccessControlAllowOriginValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("access-control-allow-origin", value)],
        );
        let found = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .unwrap_or_else(|| panic!("a finding for {value:?}"));
        assert_eq!(found.violation, id, "{value:?}");
    }

    /// An empty value's repair is a value the CORS check will accept, and
    /// which one that is depends on the credentials field beside it: `*` is
    /// refused to a credentialed request, so it is offered only where
    /// credentialed sharing is not turned on. Anything but the literal `true`
    /// turns nothing on.
    #[rstest]
    #[case::no_credentials_field(None, true)]
    #[case::the_literal(Some("true"), false)]
    #[case::padded(Some(" true "), false)]
    #[case::upper_case(Some("TRUE"), true)]
    #[case::false_is_not_a_value_but_turns_nothing_on(Some("false"), true)]
    fn an_empty_value_offers_the_wildcard_only_without_credentials(
        #[case] credentials: Option<&str>,
        #[case] offers_wildcard: bool,
    ) {
        let rule = AccessControlAllowOriginValid;
        let mut headers = vec![("access-control-allow-origin", "")];
        headers.extend(credentials.map(|c| ("access-control-allow-credentials", c)));
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &headers);
        let found = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("an empty value is a finding");
        assert_eq!(found.violation, "access_control_allow_origin_empty");
        assert_eq!(
            found.message.ends_with("or *"),
            offers_wildcard,
            "{credentials:?}: {}",
            found.message
        );
        assert!(found.message.contains("write the requesting origin"));
    }

    /// The id is shared with the bare host above, so the message is what tells
    /// the two apart: it names the whole value and how many members were cut
    /// out of it, which is the fact a sender needs and the one the id cannot
    /// carry.
    #[test]
    fn a_comma_separated_value_says_how_many_members_arrived() {
        let rule = AccessControlAllowOriginValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("access-control-allow-origin", "https://a, https://b")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let message = v.expect("a finding").message;
        assert!(message.contains("'https://a, https://b'"), "{message}");
        assert!(message.contains("2 comma-separated members"), "{message}");
        assert!(message.contains("single value"), "{message}");
    }

    #[test]
    fn multiple_header_fields_are_violation() {
        use crate::test_helpers::make_headers_from_pairs;
        use hyper::header::HeaderValue;

        let rule = AccessControlAllowOriginValid;
        let mut tx = make_test_transaction();
        let mut hdrs = make_headers_from_pairs(&[("access-control-allow-origin", "https://a")]);
        hdrs.append(
            "access-control-allow-origin",
            HeaderValue::from_static("https://b"),
        );
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hdrs,

            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let v = v.expect("a finding");
        assert_eq!(v.violation, "field_line_duplicated");
        assert!(
            v.message.contains("written on 2 header lines")
                && v.message.contains("neither '*' nor any origin"),
            "{}",
            v.message
        );
    }

    #[test]
    fn invalid_origin_is_violation() {
        let rule = AccessControlAllowOriginValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("access-control-allow-origin", "example.com")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("invalid origin"));
    }

    /// A value that is no origin says why: a wrapped `null`, no `scheme://`,
    /// or an authority no serialized origin names.
    #[rstest::rstest]
    #[case(
        "(null)",
        "it writes '(' before and ')' after the literal `null`, which the field admits only bare"
    )]
    #[case("\"null\"", "it writes '\"' before and '\"' after the literal `null`")]
    #[case("null)", "it writes ')' after the literal `null`")]
    #[case("example.com", "having no `scheme://`")]
    #[case("https://exa mple.com", "")]
    #[case("https://a.example/", "it carries a path after its authority")]
    fn a_value_that_is_no_origin_says_why(#[case] value: &str, #[case] reason: &str) {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("access-control-allow-origin", value)],
        );
        let v = crate::test_helpers::run_rule(
            &AccessControlAllowOriginValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "access_control_allow_origin_valid",
            ]),
        )
        .expect("a finding");
        assert!(v.message.contains(reason), "{}", v.message);
        assert!(
            v.message.ends_with("shares the response with none"),
            "the finding says what the CORS check does with it: {}",
            v.message
        );
    }

    /// The octet is a value deriving from none of the three alternatives, and
    /// that is what the finding says. It used to be a fourth verdict — the octet
    /// class, named before the value had been measured against `*`, `null` or an
    /// origin — and the three-way alternation had already refused it.
    #[test]
    fn an_octet_is_a_value_deriving_from_none_of_the_alternatives() {
        use crate::test_helpers::make_headers_from_pairs;
        use hyper::header::HeaderValue;

        let rule = AccessControlAllowOriginValid;
        let mut tx = make_test_transaction();
        let mut hdrs = make_headers_from_pairs(&[("access-control-allow-origin", "https://a")]);
        hdrs.insert(
            "access-control-allow-origin",
            HeaderValue::from_bytes(&[0xff]).unwrap(),
        );
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hdrs,

            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let v = v.expect("a finding");
        assert!(v.message.contains("invalid origin"), "{}", v.message);
    }

    /// A `*` inside the host serializes to itself, so it is no respelling,
    /// and it equals only an origin whose host is literally that, whoever
    /// asked.
    #[rstest]
    #[case("https://*.example.com", None)]
    #[case("https://*.example.com:8443", Some("https://a.example.com:8443"))]
    fn a_wildcard_inside_the_host_matches_no_pattern(
        #[case] value: &str,
        #[case] origin: Option<&str>,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("access-control-allow-origin", value)],
        );
        if let Some(origin) = origin {
            tx.request.headers.insert("origin", origin.parse().unwrap());
            tx.request
                .headers
                .insert("sec-fetch-mode", "cors".parse().unwrap());
        }
        let found = crate::test_helpers::run_rule(
            &AccessControlAllowOriginValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "access_control_allow_origin_valid",
            ]),
        )
        .expect("a finding");
        assert_eq!(found.violation, "access_control_allow_origin_conflicting");
        assert_eq!(
            found.message,
            format!(
                "Access-Control-Allow-Origin '{value}' writes the wildcard `*` inside its host, and \
                 the CORS check compares the whole value with `*` and then with the requesting \
                 origin's serialization byte for byte, so it matches only an origin whose host is \
                 literally '*.example.com' and no pattern of origins: answer each origin with its \
                 own serialization, or write `*` alone"
            )
        );
    }

    /// A value the serializer writes another way equals no request's
    /// origin, whoever asked; beside an `Origin` it respells it is the pairing
    /// rule's question, whether or not the check reads this response.
    #[rstest]
    #[case("https://A.EXAMPLE", None, Some("'https://a.example'"))]
    #[case(
        "HTTPS://a.example",
        Some("https://b.example"),
        Some("'https://a.example'")
    )]
    #[case("https://a.example:443", None, Some("'https://a.example'"))]
    #[case("http://a.example:80", None, Some("'http://a.example'"))]
    #[case("https://a.example:8443", None, None)]
    #[case("https://a.example", None, None)]
    #[case("https://A.EXAMPLE", Some("https://a.example"), None)]
    #[case("HTTPS://a.example", Some("HTTPS://A.example"), None)]
    fn a_spelling_no_user_agent_serializes_is_shared_with_nobody(
        #[case] value: &str,
        #[case] origin: Option<&str>,
        #[case] write: Option<&str>,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("access-control-allow-origin", value)],
        );
        if let Some(origin) = origin {
            tx.request.headers.insert("origin", origin.parse().unwrap());
            tx.request
                .headers
                .insert("sec-fetch-mode", "cors".parse().unwrap());
        }
        let found = crate::test_helpers::run_rule(
            &AccessControlAllowOriginValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "access_control_allow_origin_valid",
            ]),
        );
        match write {
            Some(w) => {
                let v = found.expect("a finding");
                assert_eq!(v.violation, "access_control_allow_origin_conflicting");
                assert!(v.message.ends_with(&format!("write {w}")), "{}", v.message);
            }
            None => assert!(found.is_none(), "{value} / {origin:?}: {found:?}"),
        }
    }

    #[test]
    fn needs_a_response() {
        let rule = AccessControlAllowOriginValid;
        assert!(rule.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let rule = AccessControlAllowOriginValid;
        let mut cfg = crate::config::Config::default();
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(true));
        cfg.rules.insert(
            "access_control_allow_origin_valid".into(),
            toml::Value::Table(table),
        );

        // validate should succeed without error
        rule.prepare(&cfg)?;
        Ok(())
    }
}
