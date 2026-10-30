// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Link-Template` defects — a member or a parameter written in a type RFC
//! 9652 § 2 does not give it.
//!
//! The field is a List, so whether it parses is the Structured Fields
//! subject's, reported by the rule that parses every Structured Field. What is
//! left is what § 2 says of the members: each is a String holding a URI
//! Template, the `anchor` and `rel` parameters are Strings, and every other
//! parameter is a String, or a Display String when its value is not ASCII.
//! The member's type is stated without a keyword and the parameters' with two
//! MUSTs, which is why the two are separate entries.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The field: a List of Strings, each a URI Template, and the types of its
/// parameters.
pub const RFC_9652_2: SpecRef = SpecRef {
    spec: "RFC 9652",
    section: Some("2"),
    url: "https://www.rfc-editor.org/rfc/rfc9652.html#section-2",
    note: "The Link-Template Header Field — a List of Strings, each a URI Template; the 'anchor' and 'rel' Parameters MUST be Strings, and the target attributes MUST be Strings unless non-ASCII, when they MUST be Display Strings",
};

defects! {
    /// A member that is not a String: `Link-Template: books/author`, written
    /// as a Token, or an Integer, a Boolean, an Inner List.
    ///
    /// § 2 makes the field "a List of Strings", each holding a URI Template,
    /// and a member of another type is one the List admits and the field does
    /// not. The usual cause is a template written unquoted, which parses as a
    /// Token only while it starts with a letter and holds no `{`
    /// (`books/author`); any other unquoted template fails the parse, which
    /// is the Structured Fields entry's.
    ///
    /// `warn`, and `Unstated`: the type is stated with no keyword, and the
    /// cost is the field's, since RFC 9651 § 2.2 has a recipient ignore the
    /// entire field when a constraint its definition sets is violated. The
    /// level of `cache_status_parameter_invalid`, for that reason.
    ///
    // cite(RFC 9652 § 2): "The Link-template header field's value is a List of Strings (see [STRUCTURED-FIELDS])."
    LINK_TEMPLATE_MEMBER_INVALID = {
        id: "link_template_member_invalid",
        title: "A Link-Template member is not a String",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9652_2],
        strength: Strength::Unstated,
    }

    /// A parameter written in a type § 2 refuses it: `rel=item`, an `anchor`
    /// that is not a String, `title=1`, or `title=%"plain"`, a Display String
    /// holding nothing outside ASCII.
    ///
    /// § 2 binds two lists in two MUSTs: `anchor` and `rel` are Strings, and
    /// the link's other parameters, its target attributes, are Strings unless
    /// their values hold non-ASCII characters, in which case they are Display
    /// Strings. A parameter written bare is the Boolean true (RFC 9651
    /// § 4.2.3.2), which neither list admits.
    ///
    /// `error`, from the MUSTs, which bind the sender of the field.
    ///
    // cite(RFC 9652 § 2): "The link context and link relation type for the link (as defined in Section 2 of [WEB-LINKING]) are conveyed using the 'anchor' and 'rel' Parameters, as they are for the Link header field in Section 3 of [WEB-LINKING]. Their values MUST be Strings."
    // cite(RFC 9652 § 2): "These Parameter values MUST be Strings, unless they contain non-ASCII characters, in which case they MUST be Display Strings."
    LINK_TEMPLATE_PARAMETER_INVALID = {
        id: "link_template_parameter_invalid",
        title: "A Link-Template parameter is written in a type RFC 9652 refuses it",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9652_2],
        strength: Strength::Must,
    }

    /// A member whose String is no URI Template: `"/{x"`, an expression no
    /// brace closes, `"/{!x}"`, an operator RFC 6570 reserves, `"/{x-y}"`, a
    /// variable name holding a character no `varchar` is.
    ///
    /// § 2 has each String contain a URI Template, and a recipient expands it
    /// with the template's variables to get the link's target; one that is no
    /// template has no expansion, so the link is unusable.
    ///
    /// `warn`, with `link_template_member_invalid`: the sentence carries no
    /// keyword, and what is lost is the one link.
    ///
    // cite(RFC 9652 § 2): "Each String contains a URI Template and can have Parameters that carry metadata associated with that template."
    LINK_TEMPLATE_URI_TEMPLATE_MALFORMED = {
        id: "link_template_uri_template_malformed",
        title: "A Link-Template String is no URI Template",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9652_2],
        strength: Strength::Unstated,
    }

    /// A member with no `rel`: `Link-Template: "/{x}"`.
    ///
    /// § 2 conveys the link's relation type in `rel` "as they are for the Link
    /// header field", where RFC 8288 § 3.3 has the parameter be present. The
    /// MUST is the Link field's, and reaches this one by that equivalence,
    /// which is why the entry is not `link_rel_missing`: a link with no
    /// relation type is one no recipient knows what to do with, in either
    /// field.
    ///
    /// `warn`, with `link_template_member_invalid`: no sentence of RFC 9652
    /// states the requirement in its own words.
    ///
    // cite(RFC 8288 § 3.3): "The rel parameter MUST be present but MUST NOT appear more than once in a given link-value; occurrences after the first MUST be ignored by parsers."
    LINK_TEMPLATE_REL_MISSING = {
        id: "link_template_rel_missing",
        title: "A Link-Template member carries no rel",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9652_2],
        strength: Strength::Unstated,
    }
}
