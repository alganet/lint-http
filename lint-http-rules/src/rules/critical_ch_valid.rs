// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::headers::combined_field_value_as_written;
use crate::helpers::shown::shown_in_finding;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::critical_ch::{
    CLIENT_HINT_RELIABILITY_3, CRITICAL_CH_ACCEPT_CH_MISSING, CRITICAL_CH_VARY_MISSING,
};
use crate::violations::ViolationDef;

/// Two entries from one sentence, split by the field the hint is missing
/// from, since the cost and the repair differ.
static DECLARED: &[&ViolationDef] = &[&CRITICAL_CH_ACCEPT_CH_MISSING, &CRITICAL_CH_VARY_MISSING];

/// Reads a response's `Critical-CH` against its own `Accept-CH` and `Vary`.
pub struct CriticalChValid;

impl RuleMeta for CriticalChValid {
    fn id(&self) -> &'static str {
        "critical_ch_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Critical-CH Hints Opted In and Varied On")
    }

    fn description(&self) -> &'static str {
        "Reads a response's `Critical-CH`, the hints its content depends on, against the same response's `Accept-CH` and `Vary`: the draft defining the field asks each hint it names to be in both.\n\n**Missing from `Accept-CH`**, the hint is one a user agent does not send, so the retry `Critical-CH` exists to cause never happens. **Missing from `Vary`**, the response varies on a request field it does not name, and a cache serves the variant chosen for one client's hint to every other; a `Vary: *` names every field, and a response no cache may store (RFC 9111 §3: an OPTIONS answer, a `no-store`, a 403 stating no lifetime) is not asked, since it mixes no variants. Each is one finding per response, naming every hint it concerns. Over a plain `http` target to a host other than the user agent's own machine, RFC 8942 §3.1 has the opt-in ignored as well, so the `Accept-CH` finding's repair also says to serve the response over https.\n\n**Only hints are read.** A member that is neither `save-data` nor a `sec-ch-` name is no client hints token, so no user agent sends it and neither absence costs anything; its `Accept-CH` copy is `accept_ch_member_ignored`'s. Names are compared without regard to case, and whether `Critical-CH` parses as a List is `structured_headers_valid`'s question."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            CLIENT_HINT_RELIABILITY_3,
            crate::violations::accept_ch::RFC_8942_3_1,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The server**, which names the hints its own content depends on.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nAccept-CH: Sec-CH-Prefers-Color-Scheme\nCritical-CH: Sec-CH-Prefers-Color-Scheme\nVary: Sec-CH-Prefers-Color-Scheme",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(caches do not learn the response varies on the hint)"),
                snippet: "HTTP/1.1 200 OK\nAccept-CH: Sec-CH-Prefers-Color-Scheme\nCritical-CH: Sec-CH-Prefers-Color-Scheme\nVary: Accept-Encoding",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a critical hint the response does not opt in to)"),
                snippet: "HTTP/1.1 200 OK\nAccept-CH: Sec-CH-UA-Platform\nCritical-CH: Sec-CH-UA-Model\nVary: Sec-CH-UA-Model",
            },
        ]
    }
}

/// The lowercased Tokens a client-hints List names, a member's parameters
/// left off: both fields are an `sf-list` of Tokens.
fn hint_names(value: &str) -> Vec<String> {
    crate::helpers::list::list_members(value)
        .map(|m| {
            crate::helpers::structured_fields::split_item(m)
                .0
                .to_ascii_lowercase()
        })
        .collect()
}

impl Rule for CriticalChValid {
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
        let Some(critical) = combined_field_value_as_written(&resp.headers, "critical-ch") else {
            return Vec::new();
        };
        let accept_ch = combined_field_value_as_written(&resp.headers, "accept-ch")
            .map(|v| hint_names(&v))
            .unwrap_or_default();
        let vary = crate::helpers::vary::vary_nomination(&resp.headers);

        // Only hints: a member of neither client-hints-token shape is sent by
        // no user agent, so neither absence costs anything for it.
        // cite(Client Hints Infrastructure § 7.1): "A client hints token is a byte-lowercase representation of one of Save-Data"
        let hints: Vec<String> = hint_names(&critical)
            .into_iter()
            .filter(|n| n == "save-data" || n.starts_with("sec-ch-"))
            .collect();
        let listed = |missing: &[&String]| {
            missing
                .iter()
                .map(|h| format!("'{}'", shown_in_finding(h)))
                .collect::<Vec<_>>()
                .join(", ")
        };

        let mut out = Vec::new();
        // cite(draft-davidben-http-client-hint-reliability-03 § 3): "Each token listed in the Critical-CH header SHOULD additionally be present in the Accept-CH and Vary response headers."
        let not_opted: Vec<&String> = hints.iter().filter(|h| !accept_ch.contains(h)).collect();
        if !not_opted.is_empty() {
            // Over a plain `http` target the opt-in is ignored as well, so
            // adding the hint there changes nothing on its own, and the repair
            // says what does.
            // cite(RFC 8942 § 3.1): "The opt-in MUST be ignored if delivered over non-secure transport (using a scheme different from HTTPS)."
            let transport = if crate::helpers::request_target::target_is_known_insecure(
                &tx.request.uri,
                &tx.request.headers,
            ) {
                " and serve the response over https, since RFC 8942 \u{a7}3.1 has a user agent \
                 ignore an Accept-CH answering this http request"
            } else {
                ""
            };
            out.push(ctx.report_with(
                &CRITICAL_CH_ACCEPT_CH_MISSING,
                format!(
                    "Critical-CH names {} and the response's Accept-CH does not, so a user agent \
                     sends no such hint and never retries the request for it: add {} to \
                     Accept-CH{transport}",
                    listed(&not_opted),
                    if not_opted.len() == 1 { "it" } else { "each" },
                ),
            ));
        }
        // A `*` names every field, so nothing is missing from it. And the cost
        // is a cache's: a response no cache may store (a 403 with no stated
        // lifetime, an OPTIONS answer, a `no-store`) mixes no variants, so the
        // question is asked only of a response one could keep.
        let storable = crate::helpers::stored_response::response_is_storable(
            &tx.request.method,
            &tx.request.headers,
            resp.status,
            &resp.headers,
        );
        let unvaried: Vec<&String> = match &vary {
            _ if !storable => Vec::new(),
            crate::helpers::vary::VaryNomination::Wildcard => Vec::new(),
            crate::helpers::vary::VaryNomination::Fields(fields) => {
                hints.iter().filter(|h| !fields.contains(h)).collect()
            }
        };
        if !unvaried.is_empty() {
            out.push(ctx.report_with(
                &CRITICAL_CH_VARY_MISSING,
                format!(
                    "Critical-CH says this response's content depends on {} and its Vary does \
                     not name {}, so a cache storing it serves the variant chosen for one \
                     client's hint to a client whose hint differs: add {} to Vary",
                    listed(&unvaried),
                    if unvaried.len() == 1 { "it" } else { "them" },
                    if unvaried.len() == 1 { "it" } else { "each" },
                ),
            ));
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CriticalChValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn ids(headers: &[(&str, &str)]) -> Vec<String> {
        crate::test_helpers::run_rule_all(
            &CriticalChValid,
            &crate::test_helpers::make_test_transaction_with_response(200, headers),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["critical_ch_valid"]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect()
    }

    /// Each field's absence is its own entry; a `Vary: *` names every field;
    /// a member that is no hint by its shape is not read; names compare
    /// without regard to case.
    #[rstest]
    #[case::both(&[("critical-ch", "Sec-CH-A"), ("accept-ch", "sec-ch-a"), ("vary", "Sec-CH-A")], &[])]
    #[case::no_vary(&[("critical-ch", "Sec-CH-A"), ("accept-ch", "Sec-CH-A"), ("vary", "Accept-Encoding")], &["critical_ch_vary_missing"])]
    #[case::vary_star(&[("critical-ch", "Sec-CH-A"), ("accept-ch", "Sec-CH-A"), ("vary", "*")], &[])]
    #[case::no_accept_ch(&[("critical-ch", "Sec-CH-A"), ("vary", "Sec-CH-A")], &["critical_ch_accept_ch_missing"])]
    #[case::neither(&[("critical-ch", "Sec-CH-A")], &["critical_ch_accept_ch_missing", "critical_ch_vary_missing"])]
    #[case::no_hint(&[("critical-ch", "UA-Arch"), ("accept-ch", "UA-Arch")], &[])]
    #[case::absent(&[("accept-ch", "Sec-CH-A")], &[])]
    #[case::not_storable(&[("critical-ch", "Sec-CH-A"), ("accept-ch", "Sec-CH-A"), ("cache-control", "no-store")], &[])]
    fn each_field_is_asked_for_each_hint(
        #[case] headers: &[(&str, &str)],
        #[case] expected: &[&str],
    ) {
        assert_eq!(ids(headers), expected, "{headers:?}");
    }

    /// Over a plain `http` target an added `Accept-CH` is ignored too, so the
    /// repair names the transport; over `https` it does not.
    #[rstest]
    #[case("http://example.com/", true)]
    #[case("https://example.com/", false)]
    #[case("http://localhost/", false)]
    fn the_repair_names_the_transport_it_needs(#[case] target: &str, #[case] named: bool) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("critical-ch", "Sec-CH-A"), ("vary", "Sec-CH-A")],
        );
        tx.request.uri = target.into();
        let found = crate::test_helpers::run_rule_all(
            &CriticalChValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["critical_ch_valid"]),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            found[0].message.contains("serve the response over https"),
            named,
            "{target}: {}",
            found[0].message
        );
    }

    /// One finding per response, naming every hint it concerns.
    #[test]
    fn a_finding_names_every_hint_it_concerns() {
        let found = crate::test_helpers::run_rule_all(
            &CriticalChValid,
            &crate::test_helpers::make_test_transaction_with_response(
                200,
                &[
                    ("critical-ch", "Sec-CH-A, Sec-CH-B"),
                    ("accept-ch", "Sec-CH-A, Sec-CH-B"),
                ],
            ),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["critical_ch_valid"]),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].message.contains("'sec-ch-a', 'sec-ch-b'"),
            "{}",
            found[0].message
        );
    }
}
