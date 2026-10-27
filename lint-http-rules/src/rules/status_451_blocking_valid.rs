// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::headers::combined_field_value_as_written;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::status::{
    RFC_7725_3, RFC_7725_4, STATUS_451_BLOCKED_BY_MISSING, STATUS_451_EXPLANATION_MISSING,
};
use crate::violations::ViolationDef;

/// Two entries, one per sentence RFC 7725 addresses to the entity answering
/// `451`: name yourself, and explain the demand.
static DECLARED: &[&ViolationDef] = &[
    &STATUS_451_BLOCKED_BY_MISSING,
    &STATUS_451_EXPLANATION_MISSING,
];

/// A `451 (Unavailable For Legal Reasons)` read for who is blocking and why.
pub struct Status451BlockingValid;

impl RuleMeta for Status451BlockingValid {
    fn id(&self) -> &'static str {
        "status_451_blocking_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("451 Names Its Blocker and Explains the Demand")
    }

    fn description(&self) -> &'static str {
        "Reads a `451 (Unavailable For Legal Reasons)` response for the two things RFC 7725 asks it to carry.\n\n**Who is blocking.** The answering server might not be the origin (§3), and §4 names ISPs, cache providers and DNS servers among the entities that block, so it has the entity returning the status name itself in a `Link` whose `rel` is `blocked-by`. A `451` whose `Link` lists no such relation type, or that carries no `Link`, is reported at `warn`, from the SHOULD. The relation types are read as a recipient reads them: each member's first `rel`, split on spaces, compared without regard to case. Whether the `Link` is well formed is `link_header_valid`'s question.\n\n**Why.** §3 has the body explain the legal demand: who made it, under which legislation, and to which people and resources it applies. A capture cannot judge an explanation, so only its absence is read: a response whose content is empty, to anything but `HEAD`, is reported at `warn`. Empty means a count of zero the capture read to the end, or, where it counted nothing, a declared `Content-Length: 0`; a zero the reading stopped at, and a length neither counted nor declared, are not asked.\n\nScope: a response's header section and the length of its content."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_7725_3, RFC_7725_4]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The server**: whatever answered `451`, which for a capture taken at a
    /// proxy is the party that wrote this response, and § 4's subject.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("(§3's own example)"),
                snippet: "HTTP/1.1 451 Unavailable For Legal Reasons\nLink: <https://spqr.example.org/legislatione>; rel=\"blocked-by\"\nContent-Type: text/html\nContent-Length: 120",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(nothing names the entity blocking access, or the demand)"),
                snippet: "HTTP/1.1 451 Unavailable For Legal Reasons\nContent-Length: 0",
            },
        ]
    }
}

impl Rule for Status451BlockingValid {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let Some(resp) = tx.response.as_ref().filter(|r| r.status == 451) else {
            return Vec::new();
        };
        let mut out = Vec::new();

        // cite(RFC 7725 § 4): "When an entity blocks access to a resource and returns status 451, it SHOULD include a "Link" HTTP header field [RFC5988] whose value is a URI reference [RFC3986] identifying itself."
        // cite(RFC 8288 § 2.1.1): "Registered relation type names MUST conform to the reg-rel-type rule (see Section 3.3) and MUST be compared character by character in a case-insensitive fashion."
        let link = combined_field_value_as_written(&resp.headers, "link");
        let types = link
            .as_deref()
            .map(crate::rules::link_header_valid::relation_types)
            .unwrap_or_default();
        if !types.iter().any(|t| t.eq_ignore_ascii_case("blocked-by")) {
            let seen = if link.is_some() {
                format!(
                    " (its Link lists {})",
                    if types.is_empty() {
                        "no relation type".to_string()
                    } else {
                        types
                            .iter()
                            .map(|t| format!("'{}'", crate::helpers::shown::shown_in_finding(t)))
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                )
            } else {
                String::new()
            };
            out.push(ctx.report_with(
                &STATUS_451_BLOCKED_BY_MISSING,
                format!(
                    "451 Unavailable For Legal Reasons carries no Link with rel=\"blocked-by\"{seen}, \
                     so nothing in the response names the entity blocking access, which may be \
                     the origin, a cache or an ISP on the path: RFC 7725 \u{a7}4 has that entity \
                     name itself in a Link whose rel is blocked-by"
                ),
            ));
        }

        // Only an absence something states: a count of zero the reading got
        // to the end of, or, where nothing was counted, the sender's own
        // `Content-Length: 0`. A zero the reading stopped at, or a length
        // nobody recorded and nobody declared, says nothing about what was
        // sent.
        // cite(RFC 7725 § 3): "Responses using this status code SHOULD include an explanation, in the response body, of the details of the legal demand: the party making it, the applicable legislation or regulation, and what classes of person and resource it applies to."
        let empty = match resp.body_length {
            Some(0) if !resp.body_interrupted => true,
            Some(n) if n > 0 => false,
            _ => crate::helpers::content_length::declared_content_length(&resp.headers) == Some(0),
        };
        if empty && tx.request.method != "HEAD" {
            out.push(
                ctx.report_with(
                    &STATUS_451_EXPLANATION_MISSING,
                    "451 Unavailable For Legal Reasons carries no content, so the client is told \
                 nothing of the legal demand: RFC 7725 \u{a7}3 has the body say who made it, under \
                 which legislation or regulation, and to which people and resources it applies"
                        .to_string(),
                ),
            );
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &Status451BlockingValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn ids(method: &str, status: u16, headers: &[(&str, &str)], body: Option<u64>) -> Vec<String> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, headers);
        tx.request.method = method.to_string();
        tx.response.as_mut().expect("a response").body_length = body;
        crate::test_helpers::run_rule_all(
            &Status451BlockingValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_451_blocking_valid",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect()
    }

    /// Each sentence is asked of a 451 alone: the blocker by a `blocked-by`
    /// among the relation types, compared without regard to case; the
    /// explanation by a recorded empty body on anything but HEAD.
    #[rstest]
    #[case::both("GET", 451, &[], Some(0), &["status_451_blocked_by_missing", "status_451_explanation_missing"])]
    #[case::named("GET", 451, &[("link", "<https://isp.example/>; rel=\"blocked-by\"")], Some(120), &[])]
    #[case::named_any_case("GET", 451, &[("link", "<https://isp.example/>; rel=Blocked-By")], Some(120), &[])]
    #[case::among_others("GET", 451, &[("link", "</a>; rel=\"alternate blocked-by\"")], Some(120), &[])]
    #[case::other_relation("GET", 451, &[("link", "</a>; rel=canonical")], Some(120), &["status_451_blocked_by_missing"])]
    #[case::second_rel_is_ignored("GET", 451, &[("link", "</a>; rel=canonical; rel=blocked-by")], Some(120), &["status_451_blocked_by_missing"])]
    #[case::head("HEAD", 451, &[("link", "</a>; rel=blocked-by")], Some(0), &[])]
    #[case::length_unknown("GET", 451, &[("link", "</a>; rel=blocked-by")], None, &[])]
    #[case::declared_zero("GET", 451, &[("link", "</a>; rel=blocked-by"), ("content-length", "0")], None, &["status_451_explanation_missing"])]
    #[case::another_status("GET", 403, &[], Some(0), &[])]
    fn each_sentence_is_asked_of_a_451(
        #[case] method: &str,
        #[case] status: u16,
        #[case] headers: &[(&str, &str)],
        #[case] body: Option<u64>,
        #[case] expected: &[&str],
    ) {
        assert_eq!(ids(method, status, headers, body), expected);
    }

    /// The finding names what the Link listed instead, so the operator sees
    /// whether the field was there at all.
    #[test]
    fn the_finding_names_the_relations_the_link_did_list() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            451,
            &[("link", "</a>; rel=canonical")],
        );
        tx.response.as_mut().expect("a response").body_length = Some(10);
        let found = crate::test_helpers::run_rule_all(
            &Status451BlockingValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_451_blocking_valid",
            ]),
        );
        assert!(
            found[0].message.contains("(its Link lists 'canonical')"),
            "{}",
            found[0].message
        );
    }
}
