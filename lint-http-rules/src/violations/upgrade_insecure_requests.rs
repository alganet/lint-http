// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Upgrade-Insecure-Requests` defects — a value other than the one the W3C
//! document's grammar writes.
//!
//! The field signals a client's preference for an encrypted response, and its
//! grammar admits one value, `1`, with whitespace beside it. A second line of
//! the field is the singleton table's finding; what is left is the value.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The field and its one value.
pub const UPGRADE_INSECURE_REQUESTS_3_2_1: SpecRef = SpecRef {
    spec: "Upgrade Insecure Requests",
    section: Some("3.2.1"),
    url: "https://www.w3.org/TR/upgrade-insecure-requests/#preference",
    note: "The Upgrade-Insecure-Requests HTTP Request Header Field — `*WSP \"1\" *WSP`, a client's preference for an encrypted and authenticated response",
};

defects! {
    /// An `Upgrade-Insecure-Requests` whose value is not `1`:
    /// `Upgrade-Insecure-Requests: yes`, `0`, `true`, an empty value.
    ///
    /// The grammar writes the value as the one character `1`, with
    /// whitespace on either side, so nothing else derives from it, and a
    /// server keying its upgrade on the field reads no preference from it.
    ///
    // cite(Upgrade Insecure Requests § 3.2.1): ""Upgrade-Insecure-Requests:" *WSP "1" *WSP"
    UPGRADE_INSECURE_REQUESTS_MALFORMED = {
        id: "upgrade_insecure_requests_malformed",
        title: "Upgrade-Insecure-Requests carries a value other than 1",
        message: "",
        default_severity: Severity::Error,
        spec: &[UPGRADE_INSECURE_REQUESTS_3_2_1],
        strength: Strength::Grammar,
    }
}
