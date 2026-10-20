// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Clear-Site-Data` defects — a field nothing asks for, on a request nothing
//! identifies, and a member the field's grammar does not write.
//!
//! The first entry is the catalogue's furthest-out heuristic and the subject
//! says so: the specification's own sign-out example is what it encodes, and
//! both halves of the guess — that the request is a sign-out, and that a
//! sign-out ought to clear storage — are this crate's. The second is the
//! grammar, which is the document's: every member a `quoted-string`.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The field: what signal it sends, and the sign-out example the finding is
/// modelled on.
pub const CLEAR_SITE_DATA_3_1: SpecRef = SpecRef {
    spec: "Clear-Site-Data",
    section: Some("3.1"),
    url: "https://www.w3.org/TR/clear-site-data/#header",
    note: "The `Clear-Site-Data` HTTP response header field (its purpose; §1.1.1 is the sign-out example this finding encodes)",
};

/// The parser: which types a user agent matches, compared as written.
pub const CLEAR_SITE_DATA_4_1: SpecRef = SpecRef {
    spec: "Clear-Site-Data",
    section: Some("4.1"),
    url: "https://www.w3.org/TR/clear-site-data/#parsing",
    note: "Parsing — each member switched on as written, quotes and all: \"cache\", \"cookies\", \"storage\", \"executionContexts\" and \"*\"",
};

defects! {
    /// A response to what looks like a sign-out, carrying no
    /// `Clear-Site-Data`.
    ///
    /// **Two guesses, and the entry owns both.** The first is that the request
    /// was a sign-out at all — read off the path, which no document gives any
    /// meaning to. The second is that a sign-out ought to clear client-side
    /// storage, which is the specification's *example* rather than a
    /// requirement: nothing anywhere asks for this field.
    ///
    /// `info`, and it would be hard to argue for more: an operator who has
    /// decided their sign-out leaves storage in place is not doing anything
    /// wrong, and this rule cannot tell that decision from an oversight.
    ///
    // cite(Clear-Site-Data § 3.1): "The Clear-Site-Data HTTP response header field sends a signal to the user agent that it ought to remove all data of a certain set of types."
    CLEAR_SITE_DATA_MISSING = {
        id: "clear_site_data_missing",
        title: "A sign-out response does not ask the client to clear its storage",
        message: "",
        default_severity: Severity::Info,
        spec: &[CLEAR_SITE_DATA_3_1],
    }

    /// A member that is no `quoted-string`: `Clear-Site-Data: cache`, a type
    /// written bare, or `("cache")`.
    ///
    /// § 3.1 writes the field as a list of `quoted-string`s, and § 4.1's
    /// parser compares each member with its quotes, `"cache"` and not `cache`,
    /// so a bare type matches nothing and the user agent clears nothing for
    /// it, while the field reads to the operator as though it asked.
    ///
    /// `error`, from the production.
    ///
    // cite(Clear-Site-Data § 3.1): "Clear-Site-Data = 1#( quoted-string )"
    CLEAR_SITE_DATA_MEMBER_MALFORMED = {
        id: "clear_site_data_member_malformed",
        title: "A Clear-Site-Data member is no quoted-string",
        message: "",
        default_severity: Severity::Error,
        spec: &[CLEAR_SITE_DATA_3_1],
        strength: Strength::Grammar,
    }

    /// A type § 4.1 knows, written in another case: `"Cache"`,
    /// `"executioncontexts"`.
    ///
    /// § 4.1 switches on the member as written, quotes and all, so `"Cache"`
    /// is no type it knows and the user agent clears nothing for it, while
    /// the field reads to the operator as though it asked. An unknown type
    /// is not reported, since future versions may define more; one that
    /// differs from a known type only in case is not that.
    ///
    /// `warn`, and `Unstated`: no keyword asks for the case, and what is lost
    /// is the clearing the member asked for.
    ///
    // cite(Clear-Site-Data § 4.1): "For each type in header, execute the first matching statement, if any, switching on type:"
    CLEAR_SITE_DATA_TYPE_CASE_INVALID = {
        id: "clear_site_data_type_case_invalid",
        title: "A Clear-Site-Data type is written in another case than the one a user agent matches",
        message: "",
        default_severity: Severity::Warn,
        spec: &[CLEAR_SITE_DATA_4_1],
        strength: Strength::Unstated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The entry rests on two guesses and no requirement, which is as far out
    /// as this catalogue goes — and it is ranked accordingly.
    #[test]
    fn the_furthest_out_heuristic_is_ranked_lowest() {
        assert_eq!(CLEAR_SITE_DATA_MISSING.default_severity, Severity::Info);
    }
}
