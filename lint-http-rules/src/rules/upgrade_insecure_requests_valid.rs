// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::shown::shown_in_finding;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::upgrade_insecure_requests::{
    UPGRADE_INSECURE_REQUESTS_3_2_1, UPGRADE_INSECURE_REQUESTS_MALFORMED,
};
use crate::violations::ViolationDef;

/// One entry: the value. A second line is `singleton_fields_not_repeated`'s.
static DECLARED: &[&ViolationDef] = &[&UPGRADE_INSECURE_REQUESTS_MALFORMED];

/// An `Upgrade-Insecure-Requests` request header read for its one value.
pub struct UpgradeInsecureRequestsValid;

impl RuleMeta for UpgradeInsecureRequestsValid {
    fn id(&self) -> &'static str {
        "upgrade_insecure_requests_valid"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("Upgrade-Insecure-Requests Is 1")
    }

    fn description(&self) -> &'static str {
        "Reads an `Upgrade-Insecure-Requests` request header for the one value the W3C Upgrade Insecure Requests document's grammar writes: `\"Upgrade-Insecure-Requests:\" *WSP \"1\" *WSP` (§3.2.1). A value other than `1` — `yes`, `0`, `true`, nothing at all — derives from no production, and a server keying its upgrade on the field reads no preference from it. Spaces and tabs beside the `1` are the grammar's own and are not reported.\n\n**What this rule does not decide.** A field written on two lines is `singleton_fields_not_repeated`'s finding, since the grammar has no list and two lines join to `1, 1`; such a field is not read here. Whether a user agent should have sent the field — §3.2.1's requirements on requests for a priori insecure URLs and for HSTS hosts — depends on the user agent's HSTS state, which no message carries."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[UPGRADE_INSECURE_REQUESTS_3_2_1]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// A request header, set by the user agent.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "GET / HTTP/1.1\nUpgrade-Insecure-Requests: 1",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a value the grammar does not write, which states no preference"),
                snippet: "GET / HTTP/1.1\nUpgrade-Insecure-Requests: yes",
            },
        ]
    }
}

impl Rule for UpgradeInsecureRequestsValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // One line: a second is the singleton table's.
        let mut lines = tx
            .request
            .headers
            .get_all("upgrade-insecure-requests")
            .iter();
        let (Some(hv), None) = (lines.next(), lines.next()) else {
            return Vec::new();
        };
        let line = crate::helpers::headers::field_line_as_written(hv);
        // `WSP` is RFC 5234's `SP / HTAB`, the same two octets `OWS` admits.
        // cite(Upgrade Insecure Requests § 3.2.1): ""Upgrade-Insecure-Requests:" *WSP "1" *WSP"
        if line.trim_matches([' ', '\t']) == "1" {
            return Vec::new();
        }
        vec![ctx.report_with(
            &UPGRADE_INSECURE_REQUESTS_MALFORMED,
            format!(
                "Upgrade-Insecure-Requests is '{}', where its grammar writes the one value 1",
                shown_in_finding(&line)
            ),
        )]
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &UpgradeInsecureRequestsValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn run(lines: &[&str]) -> Vec<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(
            &lines
                .iter()
                .map(|l| ("upgrade-insecure-requests", *l))
                .collect::<Vec<_>>(),
        );
        crate::test_helpers::run_rule_all(
            &UpgradeInsecureRequestsValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "upgrade_insecure_requests_valid",
            ]),
        )
    }

    /// The one value, with the whitespace the grammar admits beside it, and
    /// everything else.
    #[rstest]
    #[case::one(&["1"], 0)]
    #[case::tab(&["\t1 "], 0)]
    #[case::yes(&["yes"], 1)]
    #[case::zero(&["0"], 1)]
    #[case::one_point_zero(&["1.0"], 1)]
    #[case::empty(&[""], 1)]
    #[case::two_lines(&["1", "1"], 0)]
    fn only_one_is_a_value(#[case] lines: &[&str], #[case] expected: usize) {
        let v = run(lines);
        assert_eq!(v.len(), expected, "{lines:?}: {v:?}");
        assert!(v
            .iter()
            .all(|f| f.violation == "upgrade_insecure_requests_malformed"));
    }
}
