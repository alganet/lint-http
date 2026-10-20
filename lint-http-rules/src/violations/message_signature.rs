// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! HTTP Message Signatures defects — what RFC 9421 says of the members of
//! `Signature-Input`, `Signature` and `Accept-Signature`.
//!
//! The three fields are Dictionaries, so whether each parses is the Structured
//! Fields subject's, reported by the rule that parses every Structured Field.
//! What is left is what RFC 9421 gives each member: a signature's covered
//! components as an Inner List of Strings with typed parameters, in
//! `Signature-Input` and in `Accept-Signature`, and a Byte Sequence in
//! `Signature`. Those types are stated with no keyword, and a member written
//! in another one breaks a constraint the field's definition sets, which RFC
//! 9651 § 2.2 has a recipient answer by ignoring the field. Two sentences about
//! the covered components themselves do carry one: a component identifier
//! occurs once in a list, and a field name used as one is lowercased.
//!
//! **The four type entries are `warn` and `Unstated`**: each type is stated
//! with no keyword, and what a member of another type costs is the field, which
//! is the cost the Structured Fields entries rank at `warn` for. The two MUSTs
//! are `error`, and so is the third, which § 2.3 states about `@signature-params`.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The component identifier, and that it occurs once in a list.
pub const RFC_9421_2: SpecRef = SpecRef {
    spec: "RFC 9421",
    section: Some("2"),
    url: "https://www.rfc-editor.org/rfc/rfc9421.html#section-2",
    note: "HTTP Message Components — a component identifier is a component name and its parameters, and within a single list of covered components each MUST occur only once",
};

/// An HTTP field as a component: its name, lowercased.
pub const RFC_9421_2_1: SpecRef = SpecRef {
    spec: "RFC 9421",
    section: Some("2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9421.html#section-2.1",
    note: "HTTP Fields — the component name for a field is its field name lowercased, which implementations MUST use",
};

/// The signature parameters: the covered components as an Inner List of
/// Strings, and the type of each parameter.
pub const RFC_9421_2_3: SpecRef = SpecRef {
    spec: "RFC 9421",
    section: Some("2.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9421.html#section-2.3",
    note: "Signature Parameters — the covered components serialized as an ordered Inner List of String values, with created and expires Integers and nonce, alg, keyid and tag Strings",
};

/// The `Signature-Input` field.
pub const RFC_9421_4_1: SpecRef = SpecRef {
    spec: "RFC 9421",
    section: Some("4.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9421.html#section-4.1",
    note: "The Signature-Input HTTP Field — a Dictionary whose member values are the covered components serialized as an Inner List, with the signature parameters",
};

/// The `Signature` field.
pub const RFC_9421_4_2: SpecRef = SpecRef {
    spec: "RFC 9421",
    section: Some("4.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9421.html#section-4.2",
    note: "The Signature HTTP Field — a Dictionary whose member values are Byte Sequences holding the signature values",
};

/// The `Accept-Signature` field.
pub const RFC_9421_5_1: SpecRef = SpecRef {
    spec: "RFC 9421",
    section: Some("5.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9421.html#section-5.1",
    note: "The Accept-Signature Field — a Dictionary whose member values are the requested covered components, serialized as Section 2.3 serializes them",
};

defects! {
    /// A `Signature-Input` member whose value is not an Inner List of
    /// Strings: `sig1="@method"`, a bare `sig1`, `sig1=("@method" date)`.
    ///
    /// § 4.1 has the value be the covered components serialized as an Inner
    /// List, and § 2.3 serializes them "as an ordered Inner List of String
    /// values". A verifier reading the member finds no list of components,
    /// or one holding an item that names none.
    ///
    /// `warn`, and `Unstated`, for the reason the module doc gives.
    ///
    // cite(RFC 9421 § 4.1): "The member's value is the covered components ordered set serialized as an Inner List, including all signature metadata parameters identified by the label:"
    // cite(RFC 9421 § 2.3): "Serialize the component identifiers of the covered components, including all parameters, as an ordered Inner List of String values according to Section 4.1.1.1 of [STRUCTURED-FIELDS]; then, append this to the output."
    SIGNATURE_INPUT_MEMBER_INVALID = {
        id: "signature_input_member_invalid",
        title: "A Signature-Input member is not an Inner List of Strings",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9421_4_1],
        strength: Strength::Unstated,
    }

    /// An `Accept-Signature` member whose value is not an Inner List of
    /// Strings: `sig1="@method"`, a bare `sig1`.
    ///
    /// § 5.1 has the value be the requested covered components serialized as
    /// § 2.3 serializes them, an Inner List of Strings, so a signer asked for
    /// one finds no components to sign.
    ///
    /// `warn`, and `Unstated`, for the reason the module doc gives.
    ///
    // cite(RFC 9421 § 5.1): "The member's value is the serialization of the desired covered components of the target message, including any allowed component metadata parameters, using the serialization process defined in Section 2.3:"
    ACCEPT_SIGNATURE_MEMBER_INVALID = {
        id: "accept_signature_member_invalid",
        title: "An Accept-Signature member is not an Inner List of Strings",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9421_5_1],
        strength: Strength::Unstated,
    }

    /// A `Signature` member whose value is not a Byte Sequence: a String, a
    /// Token holding base64, a bare label.
    ///
    /// § 4.2 has the value be a Byte Sequence containing the signature, and a
    /// signature written as base64 in a String or a Token is another type: a
    /// verifier looking for the bytes finds none.
    ///
    /// `warn`, and `Unstated`, for the reason the module doc gives.
    ///
    // cite(RFC 9421 § 4.2): "The member's value is a Byte Sequence containing the signature value for the message signature identified by the label:"
    SIGNATURE_MEMBER_INVALID = {
        id: "signature_member_invalid",
        title: "A Signature member is not a Byte Sequence",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9421_4_2],
        strength: Strength::Unstated,
    }

    /// A signature parameter written in a type § 2.3 does not give it:
    /// `created="1618884475"`, `keyid=test`, `alg=1`.
    ///
    /// § 2.3 types each one: `created` and `expires` Integers, `nonce`,
    /// `alg`, `keyid` and `tag` Strings. In an `Accept-Signature`, § 5.1 has
    /// `created` and `expires` carry no value — a request for one is the bare
    /// parameter, the Boolean true — so there either spelling is read as
    /// asking, and only a third type is reported. A parameter a registry adds
    /// is not judged.
    ///
    /// `warn`, and `Unstated`, for the reason the module doc gives.
    ///
    // cite(RFC 9421 § 2.3): "created: Creation time as a UNIX timestamp value of type Integer."
    // cite(RFC 9421 § 2.3): "keyid: The identifier for the key material as a String value."
    // cite(RFC 9421 § 5.1): "created: The signer is requested to generate and include a creation time. This parameter has no associated value when sent as a signature request."
    SIGNATURE_PARAMETER_INVALID = {
        id: "signature_parameter_invalid",
        title: "A signature parameter is written in a type RFC 9421 does not give it",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9421_2_3],
        strength: Strength::Unstated,
    }

    /// One component identifier written twice in one list of covered
    /// components: `("@method" "date" "date")`.
    ///
    /// Two identifiers are one when their names are the same and their
    /// parameters too, so `"content-digest"` beside `"content-digest";req` is
    /// two components and not this.
    ///
    /// `error`, from the MUST.
    ///
    // cite(RFC 9421 § 2): "Within a single list of covered components, each component identifier MUST occur only once."
    SIGNATURE_COMPONENT_DUPLICATED = {
        id: "signature_component_duplicated",
        title: "A list of covered components names one component twice",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9421_2],
        strength: Strength::Must,
    }

    /// `@signature-params` listed among the covered components:
    /// `("@method" "@signature-params")`.
    ///
    /// The signature parameters are the signature base's last line, always,
    /// and § 2.3 forbids naming them as a component of any signature, its own
    /// included; a verifier building the base from such a list builds a
    /// different one than the signer could have.
    ///
    /// `error`, from the MUST NOT.
    ///
    // cite(RFC 9421 § 2.3): "Specifically, the signature parameters message component is REQUIRED as the last line of the signature base (Section 2.5), and the component identifier MUST NOT be enumerated within the set of covered components for any signature, including itself."
    SIGNATURE_PARAMS_COMPONENT_FORBIDDEN = {
        id: "signature_params_component_forbidden",
        title: "A list of covered components names @signature-params",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9421_2_3],
        strength: Strength::Must,
    }

    /// A field named as a component in anything but lower case:
    /// `("Content-Type")`.
    ///
    /// Field names are case-insensitive, and § 2.1 still has the component
    /// name be the lowercased form, since a verifier builds the signature
    /// base from the identifier as written. A derived component, `@method`,
    /// is not a field name and is not read here.
    ///
    /// `error`, from the MUST.
    ///
    // cite(RFC 9421 § 2.1): "While HTTP field names are case insensitive, implementations MUST use lowercased field names (e.g., content-type, date, etag) when using them as component names."
    SIGNATURE_COMPONENT_CASE_INVALID = {
        id: "signature_component_case_invalid",
        title: "A field is named as a covered component in upper case",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9421_2_1],
        strength: Strength::Must,
    }
}
