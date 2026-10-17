// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::uri::{
    RFC_9110_4_2_1, RFC_9110_4_2_2, RFC_9110_4_2_4, URI_HOST_EMPTY, URI_USERINFO_FORBIDDEN,
};
use crate::violations::ViolationDef;

/// One entry, and it is not this field's: § 4.2.4's userinfo is the same
/// defect on every reference a field value carries, so the id is the one
/// `Location`, `Content-Location`, `Link`, `Refresh`, a CSP `report-uri` and a
/// `Report-To` endpoint already answer with.
static DECLARED: &[&ViolationDef] = &[
    &URI_HOST_EMPTY,
    &crate::violations::uri::URI_AUTHORITY_MISSING,
    &URI_USERINFO_FORBIDDEN,
];

/// The URLs `Reporting-Endpoints` declares, read for what § 4.2.4 forbids in
/// them. Whether the field parses as a Dictionary is `structured_headers_valid`'s
/// question, and the reading here starts from the members that rule's parser
/// hands back.
pub struct ReportingEndpointsUrlValid;

const REPORTING_3_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "Reporting API",
    section: Some("3.2"),
    url: "https://www.w3.org/TR/reporting-1/#header",
    note: "`Reporting-Endpoints` — a Dictionary whose every member is an endpoint, defined by a String Item interpreted as a URI-reference",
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
        "Reads the URL each `Reporting-Endpoints` member declares, which is where a user agent sends the origin's reports.\n\n**An `http` or `https` endpoint may not carry a userinfo.** The Reporting API defines each endpoint as \"a String Item, which is interpreted as a URI-reference\", so the member's string is a reference generated in a field value, and RFC 9110 §4.2.4 forbids a sender to generate the userinfo subcomponent and its `@` in one. A network-path reference (`//user@host/r`) takes the response's scheme and is read the same way; a reference under another scheme is outside the sentence. The finding names the member's key and withholds whatever follows the userinfo's first colon (RFC 3986 §3.2.1). A member naming no host — `https:///r` — is reported too, under RFC 9110 §4.2.1 and §4.2.2, which forbid a sender to generate an `http` or `https` URI with an empty host identifier; one URL may draw both findings. A member naming no authority at all (`https:/r`) fails the two schemes' own grammars and is reported as that.\n\n**What this rule does not decide.** Whether the field parses as a Dictionary is `structured_headers_valid`'s finding, and a field that does not parse declares no endpoint here either. A member whose value is not a String carries no URL to read, and the Reporting API's requirements that it be one and that the URL be potentially trustworthy are not read yet."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            REPORTING_3_2,
            RFC_9110_4_2_1,
            RFC_9110_4_2_2,
            RFC_9110_4_2_4,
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
        let Some(value) = crate::helpers::headers::combined_field_value_as_written(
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
            let Some(url) = member.value.and_then(member_string) else {
                continue;
            };
            let subject = format!(
                "Reporting-Endpoints endpoint '{}' URL",
                crate::helpers::shown::shown_in_finding(member.key)
            );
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
    /// and nothing for an `@` outside the authority, another scheme, a member
    /// that is no String, or a field that is no Dictionary.
    #[rstest]
    #[case::password(&[r#"default="https://u:s3cret@r.example/r""#], 1)]
    #[case::user_only(&[r#"csp="https://u@r.example/csp", default="/r""#], 1)]
    #[case::network_path(&[r#"default="//u@r.example/r""#], 1)]
    #[case::two_members(&[r#"a="https://u@r.example/a", b="https://v@r.example/b""#], 2)]
    #[case::across_lines(&[r#"a="https://r.example/a""#, r#"b="https://v@r.example/b""#], 1)]
    #[case::with_a_parameter(&[r#"default="https://u@r.example/r";x=1"#], 1)]
    #[case::at_in_path(&[r#"default="https://r.example/u@x""#], 0)]
    #[case::other_scheme(&[r#"default="ftp://u@r.example/r""#], 0)]
    #[case::not_a_string(&["default=token"], 0)]
    #[case::not_a_dictionary(&[r#""https://u@r.example/r""#], 0)]
    fn a_userinfo_in_an_endpoint_is_reported(#[case] lines: &[&str], #[case] expected: usize) {
        let v = run(lines);
        assert_eq!(v.len(), expected, "{lines:?}: {v:?}");
        assert!(
            v.iter().all(|f| f.violation == "uri_userinfo_forbidden"),
            "{v:?}"
        );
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
