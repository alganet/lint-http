// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Feature-Policy` defects — a policy written in the field the specification
//! renamed.
//!
//! **The specification is the one `Permissions-Policy` is read against, and it
//! says it changed its name.** Feature Policy was renamed Permissions Policy,
//! and the renamed document defines one header field, `Permissions-Policy`,
//! with a Structured Field Dictionary where `Feature-Policy` took a
//! semicolon-separated list of `feature origins` pairs. So the field is not
//! deprecated by a third party's account, as `Report-To` is: its own
//! specification no longer defines it, which is what `_obsolete` means here.
//!
//! **One entry, about the field, and the value is not graded.** Whether a
//! `Feature-Policy` directive is well spelled is a question about a syntax no
//! current document defines. What an operator can act on is that the policy is
//! written in a field the specification no longer has, and that its repair is
//! a rewrite into `Permissions-Policy`'s Dictionary, not a rename.

use crate::lint::Severity;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The note in the specification's introduction recording the rename.
pub const PERMISSIONS_POLICY_1: SpecRef = SpecRef {
    spec: "Permissions Policy",
    section: Some("1"),
    url: "https://w3c.github.io/webappsec-permissions-policy/#introduction",
    note: "Introduction, and its note that the document used to be named Feature Policy — the sentence that makes a `Feature-Policy` field one its own specification no longer defines",
};

/// The one header field the renamed specification defines.
pub const PERMISSIONS_POLICY_6_1: SpecRef = SpecRef {
    spec: "Permissions Policy",
    section: Some("6.1"),
    url: "https://w3c.github.io/webappsec-permissions-policy/#permissions-policy-http-header-field",
    note: "The `Permissions-Policy` HTTP header field: the field a response communicates its policy in, and the only one this document defines",
};

defects! {
    /// A response carrying a `Feature-Policy` header field.
    ///
    /// **`_obsolete`, with `expect_ct_obsolete` and `report_to_obsolete`**: a
    /// field the document that defined it no longer defines. Not `_forbidden`:
    /// nothing prohibits sending it.
    ///
    /// **The sentence claims nothing about browsers.** Which engines still
    /// read `Feature-Policy`, and whether one does when `Permissions-Policy`
    /// is beside it, is a fact about implementations this catalogue has no
    /// citable source for. What the cited text supports is that a user agent
    /// implementing the current specification has a different field to read
    /// the policy from, in a different syntax.
    ///
    /// `info`, the level of the obsolete-field family, and `Unstated`: the
    /// note states no requirement, and the one keyword quoted, § 6.1's
    /// lower-case "should", is the client's enforcement of the new field's
    /// policy, which binds no sender of the old one.
    ///
    // cite(Permissions Policy § 1): "This specification used to be named Feature Policy."
    // cite(Permissions Policy § 6.1): "The `Permissions-Policy` HTTP header field can be used in the response (server to client) to communicate the permissions policy that should be enforced by the client."
    FEATURE_POLICY_OBSOLETE = {
        id: "feature_policy_obsolete",
        title: "A response writes its policy in Feature-Policy, a field its specification renamed",
        message: "",
        default_severity: Severity::Info,
        spec: &[PERMISSIONS_POLICY_1, PERMISSIONS_POLICY_6_1],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The entry is the obsolete-field family's: advice, at `info`, under the
    /// family's ending.
    #[test]
    fn the_field_is_obsolete_and_the_finding_is_advice() {
        assert!(FEATURE_POLICY_OBSOLETE.id.ends_with("_obsolete"));
        assert_eq!(FEATURE_POLICY_OBSOLETE.default_severity, Severity::Info);
    }
}
