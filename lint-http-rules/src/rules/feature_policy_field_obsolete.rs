// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::headers::combined_field_value_as_written;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::feature_policy::{
    FEATURE_POLICY_OBSOLETE, PERMISSIONS_POLICY_1, PERMISSIONS_POLICY_6_1,
};
use crate::violations::ViolationDef;

/// One entry, and it claims no prohibition: the specification that defined
/// the field renamed itself and defines another.
static DECLARED: &[&ViolationDef] = &[&FEATURE_POLICY_OBSOLETE];

/// The `Feature-Policy` response field, which Permissions Policy replaced
/// with `Permissions-Policy`. This rule reads the field's presence.
pub struct FeaturePolicyFieldObsolete;

impl RuleMeta for FeaturePolicyFieldObsolete {
    fn id(&self) -> &'static str {
        "feature_policy_field_obsolete"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
# The evidence is a renamed specification rather than a keyword addressed to a
# sender, so the finding is advice and the severity says so.
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Feature-Policy Field Obsolete")
    }

    fn description(&self) -> &'static str {
        "Reports a response carrying a `Feature-Policy` header field.\n\n**Its own specification renamed it.** Feature Policy became Permissions Policy, whose introduction says so, and the renamed document defines one header field, `Permissions-Policy` (§6.1), written as a Structured Field Dictionary — `camera=(), fullscreen=(self)` where `Feature-Policy` wrote `camera 'none'; fullscreen 'self'`. So a policy in the old field is one the current specification does not read, and moving it is a rewrite into the new syntax rather than a rename of the line.\n\n**Nothing is claimed about browsers.** Which engines still read `Feature-Policy`, and whether one does when `Permissions-Policy` is beside it, is a fact about implementations with no citable source here, so the finding says what the specification supports and no more. When the response carries a `Permissions-Policy` too, the finding says that the current field is already there and the old line can go once the two state the same policy.\n\n**The value is printed, not graded.** Its syntax is one no current document defines, so whether a directive in it is well spelled is not a question this rule asks.\n\nScope: a response's header section; several field lines are read as one value (RFC 9110 §5.2)."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[PERMISSIONS_POLICY_1, PERMISSIONS_POLICY_6_1]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The server.** The policy is a statement only the origin makes about
    /// its own documents, and the field is read on the response alone.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the field the current specification defines)"),
                snippet: "HTTP/1.1 200 OK\nPermissions-Policy: camera=(), fullscreen=(self)",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the same policy in the field Permissions Policy renamed)"),
                snippet: "HTTP/1.1 200 OK\nFeature-Policy: camera 'none'; fullscreen 'self'",
            },
        ]
    }
}

impl Rule for FeaturePolicyFieldObsolete {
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

            // cite(RFC 9110 § 5.2): "When a field name is repeated within a section, its combined field value consists of the list of corresponding field line values within that section, concatenated in order, with each field line value separated by a comma."
            let value = combined_field_value_as_written(&resp.headers, "feature-policy")?;

            // Presence is the whole of the evidence, and which repair the
            // sentence names depends on whether the current field is beside it.
            // cite(Permissions Policy § 1): "This specification used to be named Feature Policy."
            // cite(Permissions Policy § 6.1): "The `Permissions-Policy` HTTP header field can be used in the response (server to client) to communicate the permissions policy that should be enforced by the client."
            let repair = if resp.headers.contains_key("permissions-policy") {
                "a Permissions-Policy is already beside it, so this line can go once the two \
                 state the same policy"
            } else {
                "the policy moves to that field, rewritten as its Dictionary \
                 (`camera=()` where this field wrote `camera 'none'`)"
            };
            Some(ctx.report_with(
                &FEATURE_POLICY_OBSOLETE,
                format!(
                    "Response carries a Feature-Policy header field: '{}'. Its specification was \
                     renamed Permissions Policy and defines the Permissions-Policy field \
                     instead, so a user agent implementing it reads the policy from that field; \
                     {repair}",
                    crate::helpers::shown::shown_in_finding(&value)
                ),
            ))
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &FeaturePolicyFieldObsolete;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn findings(headers: &[(&str, &str)]) -> Vec<Violation> {
        crate::test_helpers::run_rule_all(
            &FeaturePolicyFieldObsolete,
            &crate::test_helpers::make_test_transaction_with_response(200, headers),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "feature_policy_field_obsolete",
            ]),
        )
    }

    /// The field's presence is the finding, whatever its value, and the
    /// repair named depends on whether `Permissions-Policy` is beside it.
    #[rstest]
    #[case::alone(&[("feature-policy", "camera 'none'")], "rewritten as its Dictionary")]
    #[case::beside_the_new_one(
        &[("feature-policy", "camera 'none'"), ("permissions-policy", "camera=()")],
        "already beside it"
    )]
    #[case::any_value(&[("feature-policy", "%%%")], "rewritten as its Dictionary")]
    fn the_field_is_reported_with_the_repair_its_response_allows(
        #[case] headers: &[(&str, &str)],
        #[case] repair: &str,
    ) {
        let found = findings(headers);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].violation, "feature_policy_obsolete");
        assert!(found[0].message.contains(repair), "{}", found[0].message);
        assert!(
            found[0].message.contains(headers[0].1),
            "{}",
            found[0].message
        );
    }

    #[test]
    fn a_response_without_the_field_draws_nothing() {
        assert!(findings(&[("permissions-policy", "camera=()")]).is_empty());
    }
}
