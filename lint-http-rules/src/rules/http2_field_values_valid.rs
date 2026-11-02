// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::field::{FIELD_VALUE_WHITESPACE_FORBIDDEN, RFC_9113_8_2_1};
use crate::violations::ViolationDef;

static DECLARED: &[&ViolationDef] = &[&FIELD_VALUE_WHITESPACE_FORBIDDEN];

/// Report an HTTP/2 field value that starts or ends with SP or HTAB.
///
/// **Per section, by the version that section arrived on**, as
/// `no_connection_specific_fields` reads it: a proxy may take the request over
/// HTTP/2 and the response over HTTP/1.1, and only the half carried by HTTP/2
/// kept its value's octets as they were encoded. An HTTP/1.1 parser removes
/// the `OWS` around a value, so a value read from one cannot fail this.
pub struct Http2FieldValuesValid;

impl RuleMeta for Http2FieldValuesValid {
    fn id(&self) -> &'static str {
        "http2_field_values_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Reports an HTTP/2 field value that starts or ends with a space or a tab. RFC 9113 §8.2.1: \"A field value MUST NOT start or end with an ASCII whitespace character (ASCII SP or HTAB, 0x20 or 0x09)\", and a message that does is malformed, which §8.1.1 has an intermediary refuse to forward. Every field line of the request and the response is read, trailers included, each section against the version it arrived on.\n\nHTTP/1.1 is not read: its parser removes the optional whitespace around a value, so none reaches a field value. HTTP/3 is not read either: RFC 9114 has no sentence of its own about whitespace at a value's ends. The characters HTTP/2 refuses everywhere in a value (NUL, CR, LF) never reach a rule, since a capture holding one cannot be read."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9113_8_2_1]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// Each section's sender: the client wrote the request's fields, the
    /// server the response's.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the value written without whitespace at its ends)"),
                snippet: "HTTP/2 200\ncache-control: public, max-age=14400",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the value ends in a tab)"),
                snippet: "HTTP/2 200\ncache-control: public, max-age=14400\t",
            },
        ]
    }
}

impl Rule for Http2FieldValuesValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let over_http2 = |version: &str| crate::http_version::major(version) == Some(2);
        let request_h2 = over_http2(&tx.request.version);
        let response_h2 = tx.response.as_ref().is_some_and(|r| over_http2(&r.version));
        crate::helpers::headers::transaction_field_sections(tx)
            .filter(|(_, party, _)| match party {
                crate::lint::Party::Client => request_h2,
                crate::lint::Party::Server => response_h2,
                crate::lint::Party::Neither => false,
            })
            .flat_map(|(section, party, fields)| {
                fields
                    .iter()
                    .filter_map(move |(name, value)| whitespace_at_an_end(value.as_bytes()).map(|end| (section, party, name, value, end)))
            })
            .map(|(section, party, name, value, end)| {
                // cite(RFC 9113 § 8.2.1): "A field value MUST NOT start or end with an ASCII whitespace character (ASCII SP or HTAB, 0x20 or 0x09)."
                ctx.by(party).report_with(
                    &FIELD_VALUE_WHITESPACE_FORBIDDEN,
                    format!(
                        "HTTP/2 {section} carries {name} '{}', whose value {end}; RFC 9113 §8.2.1 makes the message malformed, so an intermediary that checks it resets the stream rather than forward it: write the value without it",
                        crate::helpers::shown::shown_in_finding(&String::from_utf8_lossy(value.as_bytes())),
                    ),
                )
            })
            .collect()
    }
}

/// Which end of `value` holds SP or HTAB, said for the finding, or `None`.
fn whitespace_at_an_end(value: &[u8]) -> Option<&'static str> {
    match (value.first(), value.last()) {
        (Some(b' '), _) => Some("starts with a space"),
        (Some(b'\t'), _) => Some("starts with a tab"),
        (_, Some(b' ')) => Some("ends with a space"),
        (_, Some(b'\t')) => Some("ends with a tab"),
        _ => None,
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &Http2FieldValuesValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn judge(version: &str, request: &[(&str, &str)], response: &[(&str, &str)]) -> Vec<String> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.version = version.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(request);
        let resp = tx.response.as_mut().expect("a response");
        resp.version = version.to_string();
        resp.headers = crate::test_helpers::make_headers_from_pairs(response);
        crate::test_helpers::run_rule_all(
            &Http2FieldValuesValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "http2_field_values_valid",
            ]),
        )
        .iter()
        .map(|f| f.message.clone())
        .collect()
    }

    /// § 8.2.1: neither end of a value holds SP or HTAB, in either message.
    /// The two values a counted HTTP/2 response carried are the first rows.
    #[rstest]
    #[case(&[], &[("cache-control", "public, must-revalidate, max-age=14400 ")], Some("ends with a space"))]
    #[case(&[], &[("x-nc", " dca 1")], Some("starts with a space"))]
    #[case(&[("x-sp", "\tlead")], &[], Some("starts with a tab"))]
    #[case(&[], &[("x-a", "a\t")], Some("ends with a tab"))]
    #[case(&[], &[("cache-control", "public, max-age=14400")], None)]
    #[case(&[], &[("x-mid", "a  b")], None)]
    fn an_http2_value_has_no_whitespace_at_its_ends(
        #[case] request: &[(&str, &str)],
        #[case] response: &[(&str, &str)],
        #[case] expected: Option<&str>,
    ) {
        let got = judge("HTTP/2.0", request, response);
        match expected {
            Some(end) => {
                assert_eq!(got.len(), 1, "{got:?}");
                assert!(got[0].contains(end), "{got:?}");
            }
            None => assert!(got.is_empty(), "{got:?}"),
        }
    }

    /// HTTP/1.1's parser removes the whitespace, and HTTP/3 states no such
    /// sentence, so a value read over either is not asked.
    #[rstest]
    #[case("HTTP/1.1")]
    #[case("HTTP/3.0")]
    fn only_http2_is_read(#[case] version: &str) {
        assert!(judge(version, &[("x-a", " a")], &[("x-b", "b ")]).is_empty());
    }

    /// The request's sender is the client and the response's the server.
    #[test]
    fn each_section_names_its_sender() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.version = "HTTP/2.0".into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("x-a", " a")]);
        let resp = tx.response.as_mut().expect("a response");
        resp.version = "HTTP/2.0".into();
        resp.headers = crate::test_helpers::make_headers_from_pairs(&[("x-b", "b ")]);
        let got = crate::test_helpers::run_rule_all(
            &Http2FieldValuesValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "http2_field_values_valid",
            ]),
        );
        let parties: Vec<_> = got.iter().map(|f| f.party).collect();
        assert_eq!(
            parties,
            [
                Some(crate::lint::Party::Client),
                Some(crate::lint::Party::Server)
            ]
        );
    }
}
