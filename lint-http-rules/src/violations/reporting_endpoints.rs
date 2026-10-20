// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Reporting-Endpoints` defects — a member the Reporting API's § 3.2 does not
//! let the field carry.
//!
//! The field is a Dictionary, so whether it parses is the Structured Fields
//! subject's. What a member's URL may not hold (a userinfo, an empty host) is
//! the `uri` subject's, read through the same entries every field carrying a
//! reference answers with. What is here is § 3.2's own two MUSTs about a
//! member: its value is a String, and the URL it names is potentially
//! trustworthy. A user agent ignores a member that breaks either, so the
//! reports meant for it go nowhere.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The field: a Dictionary whose members are endpoints, each a String naming a
/// URL that is potentially trustworthy.
pub const REPORTING_3_2: SpecRef = SpecRef {
    spec: "Reporting API",
    section: Some("3.2"),
    url: "https://www.w3.org/TR/reporting-1/#header",
    note: "`Reporting-Endpoints` — a Dictionary whose every member is an endpoint, defined by a String Item interpreted as a URI-reference; the entry value MUST be a string, and the URL it represents MUST be potentially trustworthy",
};

defects! {
    /// A member whose value is not a String: `default=token`, a bare
    /// `default`, `e=("https://a.example/r")`.
    ///
    /// § 3.2 binds the value's type, and § 3.3's processing skips a member
    /// whose value is not a string, so the endpoint is never declared and
    /// the reports naming it are not sent.
    ///
    /// `error`, from the MUST.
    ///
    // cite(Reporting API § 3.2): "The entry value MUST be a string."
    REPORTING_ENDPOINTS_MEMBER_INVALID = {
        id: "reporting_endpoints_member_invalid",
        title: "A Reporting-Endpoints member is not a String",
        message: "",
        default_severity: Severity::Error,
        spec: &[REPORTING_3_2],
        strength: Strength::Must,
    }

    /// An endpoint whose URL is not potentially trustworthy:
    /// `default="http://r.example/reports"`.
    ///
    /// § 3.2 binds the URL to Secure Contexts' potentially trustworthy URLs,
    /// and says what happens otherwise: "Non-secure endpoints will be
    /// ignored." Read only where the member names an `http` URL to a host
    /// other than the user agent's own machine, which Secure Contexts § 3.1
    /// trusts over any scheme; a relative reference resolves against the
    /// response, whose own trustworthiness § 3.3 asks first.
    ///
    /// `error`, from the MUST.
    ///
    // cite(Reporting API § 3.2): "Moreover, the URL that the member’s value represents MUST be potentially trustworthy [SECURE-CONTEXTS]."
    // cite(Reporting API § 3.2): "Non-secure endpoints will be ignored."
    REPORTING_ENDPOINTS_URL_FORBIDDEN = {
        id: "reporting_endpoints_url_forbidden",
        title: "A Reporting-Endpoints endpoint names a URL that is not potentially trustworthy",
        message: "",
        default_severity: Severity::Error,
        spec: &[REPORTING_3_2],
        strength: Strength::Must,
    }
}
