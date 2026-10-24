// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::uri::{
    RFC_9110_4_2_1, RFC_9110_4_2_2, RFC_9110_4_2_4, URI_HOST_EMPTY, URI_USERINFO_FORBIDDEN,
};
use crate::violations::ViolationDef;

/// The Reporting API's two requirements on a member, and three that are not
/// this field's: § 4.2.4's userinfo and § 4.2.1/§ 4.2.2's empty host and
/// missing authority are the same defects on every reference a field value
/// carries, so the ids are the ones `Location`, `Content-Location`, `Link`,
/// `Refresh`, a CSP `report-uri` and a `Report-To` endpoint answer with.
static DECLARED: &[&ViolationDef] = &[
    &crate::violations::uri::URI_CHARACTER_FORBIDDEN,
    &crate::violations::uri::PERCENT_ENCODING_DIGITS_MISSING,
    &crate::violations::uri::PERCENT_ENCODING_MALFORMED,
    &crate::violations::uri::URI_BRACKET_FORBIDDEN,
    &crate::violations::uri::URI_FRAGMENT_CHARACTER_FORBIDDEN,
    &REPORTING_ENDPOINTS_MEMBER_INVALID,
    &REPORTING_ENDPOINTS_URL_FORBIDDEN,
    &URI_HOST_EMPTY,
    &crate::violations::uri::URI_AUTHORITY_MISSING,
    &URI_USERINFO_FORBIDDEN,
];

/// The URLs `Reporting-Endpoints` declares, read for what § 4.2.4 forbids in
/// them. Whether the field parses as a Dictionary is `structured_headers_valid`'s
/// question, and the reading here starts from the members that rule's parser
/// hands back.
pub struct ReportingEndpointsUrlValid;

use crate::violations::reporting_endpoints::{
    REPORTING_3_2, REPORTING_ENDPOINTS_MEMBER_INVALID, REPORTING_ENDPOINTS_URL_FORBIDDEN,
};

impl RuleMeta for ReportingEndpointsUrlValid {
    fn id(&self) -> &'static str {
        "reporting_endpoints_url_valid"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("Reporting-Endpoints URL Valid")
    }

    fn description(&self) -> &'static str {
        "Reads the URL each `Reporting-Endpoints` member declares, which is where a user agent sends the origin's reports.\n\n**Each member is a String naming a potentially trustworthy URL.** The Reporting API §3.2: \"The entry value MUST be a string\", and \"the URL that the member's value represents MUST be potentially trustworthy\" — \"Non-secure endpoints will be ignored.\" A member that is a Token, a bare key or an Inner List, and one naming an `http` URL to a host other than the user agent's own machine (which Secure Contexts trusts over any scheme), are each reported: the user agent skips the endpoint, and the reports naming it go nowhere. A relative reference resolves against the response, whose own trustworthiness §3.3 asks before any member is read.\n\n**An `http` or `https` endpoint may not carry a userinfo.** The Reporting API defines each endpoint as \"a String Item, which is interpreted as a URI-reference\", so the member's string is a reference generated in a field value, and RFC 9110 §4.2.4 forbids a sender to generate the userinfo subcomponent and its `@` in one. A network-path reference (`//user@host/r`) takes the response's scheme and is read the same way; a reference under another scheme is outside the sentence. The finding names the member's key and withholds whatever follows the userinfo's first colon (RFC 3986 §3.2.1). A member naming no host — `https:///r` — is reported too, under RFC 9110 §4.2.1 and §4.2.2, which forbid a sender to generate an `http` or `https` URI with an empty host identifier; one URL may draw both findings. A member naming no authority at all (`https:/r`) fails the two schemes' own grammars and is reported as that.\n\n**Each endpoint is written in the URI alphabet.** The string is a `URI-reference`, so it is read as every other reference field's value is: a character RFC 3986 §2 gives no place (`{`, `|`, a space), a `%` not followed by two hex digits (§2.1), a square bracket anywhere but around an IP-literal host (§3.2.2), and a second `#` inside the fragment (§3.5) are each reported, with any password withheld from the finding.\n\n**What this rule does not decide.** Whether the field parses as a Dictionary is `structured_headers_valid`'s finding, and a field that does not parse declares no endpoint here either. "
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            REPORTING_3_2,
            RFC_9110_4_2_1,
            RFC_9110_4_2_2,
            RFC_9110_4_2_4,
            crate::violations::uri::RFC_3986_2,
            crate::violations::uri::RFC_3986_2_1,
            crate::violations::uri::RFC_3986_3_2_2,
            crate::violations::request_target::RFC_3986_3_5,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The Reporting API defines the field on a response: an origin declares
    /// where its own reports go.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nReporting-Endpoints: csp=\"https://reports.example/csp\", default=\"/reports\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an `https` endpoint may not carry a userinfo, and every report sent there carries the credential"),
                snippet: "HTTP/1.1 200 OK\nReporting-Endpoints: default=\"https://collector:s3cret@reports.example/r\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an endpoint written as a Token, which a user agent skips"),
                snippet: "HTTP/1.1 200 OK\nReporting-Endpoints: default=reports",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an endpoint over plain http, which a user agent ignores"),
                snippet: "HTTP/1.1 200 OK\nReporting-Endpoints: default=\"http://reports.example/r\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a brace is no character a URI is written with, so the endpoint names no URL until it is percent-encoded"),
                snippet: "HTTP/1.1 200 OK\nReporting-Endpoints: default=\"https://reports.example/r?x={1}\"",
            },
        ]
    }
}

/// The String a Dictionary member's value holds, unescaped, or `None` for a
/// member that holds something else.
///
/// The member's parameters are cut first: the Reporting API defines none and
/// says they are ignored, and a parameter is no part of the URL.
// cite(Reporting API § 3.2): "No parameters are defined for endpoints, and any parameters which are specified will be silently ignored."
fn member_string(value: &str) -> Option<String> {
    let item = crate::helpers::structured_fields::split_semicolons_outside_quotes(value)
        .into_iter()
        .next()?;
    let item = crate::helpers::headers::trim_ows(item);
    if !crate::helpers::structured_fields::is_quoted_string(item) {
        return None;
    }
    crate::helpers::quoted_string::unescape_quoted_string(item).ok()
}

impl Rule for ReportingEndpointsUrlValid {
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
        // A Dictionary is a structure over the whole field, so the lines are
        // joined before it is parsed, as RFC 9651 § 4.2 has a parser do.
        // cite(RFC 9651 § 4.2): "When generating input_bytes, parsers MUST combine all field lines in the same section (header or trailer) that case-insensitively match the field name into one comma-separated field-value, as per Section 5.2 of [HTTP]; this assures that the entire field value is processed correctly."
        let Some(value) = crate::helpers::structured_fields::joined_input_string(
            &resp.headers,
            "reporting-endpoints",
        ) else {
            return Vec::new();
        };
        let Ok(members) = crate::helpers::structured_fields::parse_dictionary(&value) else {
            return Vec::new();
        };

        // Two questions of each URL, and a URL may answer both: `https://u@/r`
        // carries a userinfo and names no host.
        // cite(Reporting API § 3.2): "Each endpoint is defined by a String Item, which is interpreted as a URI-reference."
        // cite(RFC 9110 § 4.2.4): "A sender MUST NOT generate the userinfo subcomponent (and its "@" delimiter) when an "http" or "https" URI reference is generated within a message as a target URI or field value."
        // cite(RFC 9110 § 4.2.1): "A sender MUST NOT generate an "http" URI with an empty host identifier."
        // cite(RFC 9110 § 4.2.2): "A sender MUST NOT generate an "https" URI with an empty host identifier."
        let mut out = Vec::new();
        for member in &members {
            let key = crate::helpers::shown::shown_in_finding(member.key);
            // cite(Reporting API § 3.2): "The entry value MUST be a string."
            let Some(url) = member.value.and_then(member_string) else {
                let written = match member.value {
                    None => "the Boolean true, written with no value".to_string(),
                    Some(v) => match crate::helpers::structured_fields::bare_item_type(v) {
                        Some(kind) => {
                            format!("the {kind} {}", crate::helpers::shown::shown_in_finding(v))
                        }
                        None => crate::helpers::shown::shown_in_finding(v),
                    },
                };
                out.push(ctx.report_with(
                    &REPORTING_ENDPOINTS_MEMBER_INVALID,
                    format!(
                        "Reporting-Endpoints endpoint '{key}' is {written}, where the Reporting API \u{a7}3.2 has every endpoint be a String naming its URL, and a user agent skips any other, so no report reaches it"
                    ),
                ));
                continue;
            };
            // cite(Reporting API § 3.2): "Moreover, the URL that the member’s value represents MUST be potentially trustworthy [SECURE-CONTEXTS]."
            if crate::helpers::request_target::target_is_known_insecure(
                &url,
                &hyper::HeaderMap::new(),
            ) {
                out.push(ctx.report_with(
                    &REPORTING_ENDPOINTS_URL_FORBIDDEN,
                    format!(
                        "Reporting-Endpoints endpoint '{key}' names '{}', an http URL to a host other than the user agent's own, and the Reporting API \u{a7}3.2 requires a potentially trustworthy one: \"Non-secure endpoints will be ignored\", so serve the endpoint over https",
                        crate::helpers::shown::shown_in_finding(&url)
                    ),
                ));
            }
            let subject = format!("Reporting-Endpoints endpoint '{key}' URL");
            // The octets a URI reference is written with, the readings the
            // reference fields share.
            if let Some(d) = crate::helpers::uri::reference_octet_defect(&url) {
                out.push(ctx.report_with(
                    crate::violations::uri::reference_octet(d),
                    d.message(&subject, &url),
                ));
            }
            if let Some(userinfo) = crate::helpers::authority::http_reference_userinfo(&url) {
                out.push(ctx.report_with(&URI_USERINFO_FORBIDDEN, userinfo.message(&subject)));
            }
            if let Some(empty) = crate::helpers::authority::http_reference_empty_host(&url) {
                out.push(ctx.report_with(&URI_HOST_EMPTY, empty.message(&subject)));
            }
            if let Some(missing) = crate::helpers::authority::http_reference_authority_missing(&url)
            {
                out.push(ctx.report_with(
                    &crate::violations::uri::URI_AUTHORITY_MISSING,
                    missing.message(&subject),
                ));
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ReportingEndpointsUrlValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn run(lines: &[&str]) -> Vec<Violation> {
        let rule = ReportingEndpointsUrlValid;
        let pairs: Vec<(&str, &str)> = lines.iter().map(|l| ("reporting-endpoints", *l)).collect();
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &pairs);
        crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
    }

    /// § 4.2.4 on each endpoint: one finding per member carrying a userinfo,
    /// and nothing for an `@` outside the authority, another scheme, or a
    /// field that is no Dictionary.
    #[rstest]
    #[case::password(&[r#"default="https://u:s3cret@r.example/r""#], 1)]
    #[case::user_only(&[r#"csp="https://u@r.example/csp", default="/r""#], 1)]
    #[case::network_path(&[r#"default="//u@r.example/r""#], 1)]
    #[case::two_members(&[r#"a="https://u@r.example/a", b="https://v@r.example/b""#], 2)]
    #[case::across_lines(&[r#"a="https://r.example/a""#, r#"b="https://v@r.example/b""#], 1)]
    #[case::with_a_parameter(&[r#"default="https://u@r.example/r";x=1"#], 1)]
    #[case::at_in_path(&[r#"default="https://r.example/u@x""#], 0)]
    #[case::other_scheme(&[r#"default="ftp://u@r.example/r""#], 0)]
    #[case::not_a_dictionary(&[r#""https://u@r.example/r""#], 0)]
    fn a_userinfo_in_an_endpoint_is_reported(#[case] lines: &[&str], #[case] expected: usize) {
        let v = run(lines);
        assert_eq!(v.len(), expected, "{lines:?}: {v:?}");
        assert!(
            v.iter().all(|f| f.violation == "uri_userinfo_forbidden"),
            "{v:?}"
        );
    }

    /// The Reporting API § 3.2: every member a String, naming a potentially
    /// trustworthy URL. A plain `http` URL to the user agent's own machine is
    /// one, and so is a relative reference, which the response's own
    /// trustworthiness decides.
    #[rstest]
    #[case::token(&["default=token"], &["reporting_endpoints_member_invalid"])]
    #[case::bare(&["default"], &["reporting_endpoints_member_invalid"])]
    #[case::inner_list(&[r#"e=("https://a.example/r")"#], &["reporting_endpoints_member_invalid"])]
    #[case::http(&[r#"default="http://r.example/r""#], &["reporting_endpoints_url_forbidden"])]
    #[case::http_localhost(&[r#"default="http://localhost:8080/r""#], &[])]
    #[case::https(&[r#"default="https://r.example/r""#], &[])]
    #[case::relative(&[r#"default="/r""#], &[])]
    #[case::beside_an_empty_line(&[r#"default="http://r.example/r""#, ""], &[])]
    fn each_endpoint_is_a_trustworthy_string(#[case] lines: &[&str], #[case] ids: &[&str]) {
        let found: Vec<_> = run(lines).into_iter().map(|v| v.violation).collect();
        assert_eq!(found, ids, "{lines:?}");
    }

    /// The octets of each endpoint's URL, read as every other URI reference
    /// field's are, beside the trustworthiness of the URL.
    #[rstest]
    #[case::brace(&[r#"default="https://r.example/r?x={1}""#], &["uri_character_forbidden"])]
    #[case::bad_percent(&[r#"default="/r%zz""#], &["percent_encoding_malformed"])]
    #[case::bracket(&[r#"default="/r[1]""#], &["uri_bracket_forbidden"])]
    #[case::second_hash(&[r#"default="/r#a#b""#], &["uri_fragment_character_forbidden"])]
    #[case::over_http(
        &[r#"default="http://r.example/r{1}""#],
        &["reporting_endpoints_url_forbidden", "uri_character_forbidden"]
    )]
    #[case::ip_literal(&[r#"default="https://[::1]/r""#], &[])]
    #[case::encoded(&[r#"default="/r%7B1%7D""#], &[])]
    fn the_octets_of_an_endpoint_are_read(#[case] lines: &[&str], #[case] ids: &[&str]) {
        let found: Vec<_> = run(lines).into_iter().map(|v| v.violation).collect();
        assert_eq!(found, ids, "{lines:?}");
    }

    /// The member's key is how an operator finds the endpoint, and the
    /// password is not printed.
    #[test]
    fn the_finding_names_the_member_and_withholds_the_password() {
        let v = run(&[r#"csp="https://u:s3cret@r.example/csp""#]);
        assert!(v[0].message.contains("endpoint 'csp'"), "{}", v[0].message);
        assert!(
            v[0].message.contains("'https://u:...@r.example/csp'"),
            "{}",
            v[0].message
        );
        assert!(!v[0].message.contains("s3cret"), "{}", v[0].message);
    }

    #[test]
    fn needs_a_response() {
        assert!(ReportingEndpointsUrlValid.needs_response());
    }

    /// § 4.2.1 and § 4.2.2 on each endpoint, beside § 4.2.4, and one URL may
    /// answer both: `https://u@/r` carries a userinfo and names no host.
    #[rstest]
    #[case::https(&[r#"default="https:///r""#], 1, 0)]
    #[case::two_members(&[r#"a="https:///a", b="http:///b""#], 2, 0)]
    #[case::beside_a_userinfo(&[r#"default="https://u@/r""#], 1, 1)]
    #[case::other_scheme(&[r#"default="file:///r""#], 0, 0)]
    #[case::relative(&[r#"default="/r""#], 0, 0)]
    #[case::network_path(&[r#"default="///r""#], 1, 0)]
    fn an_empty_host_in_an_endpoint_is_reported(
        #[case] lines: &[&str],
        #[case] empty: usize,
        #[case] userinfo: usize,
    ) {
        let v = run(lines);
        let count = |id: &str| v.iter().filter(|f| f.violation == id).count();
        assert_eq!(count("uri_host_empty"), empty, "{lines:?}: {v:?}");
        assert_eq!(
            count("uri_userinfo_forbidden"),
            userinfo,
            "{lines:?}: {v:?}"
        );
    }
}
