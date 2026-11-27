// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `media-type` defects — what a type/subtype pair can be wrong about once it
//! is well formed.
//!
//! Most of the grammar is spoken for elsewhere and deliberately not here: the
//! halves of `type "/" subtype parameters` are built from `token`, `parameter`
//! and `quoted-string`, so a mangled octet or a parameter with no `=` answers
//! under those subjects wherever the value is read — `Content-Type`, `Accept`,
//! `Accept-Patch`, a multipart body's part. **What is here is the pair
//! itself**: the `/` that separates it, the two halves that must not be empty,
//! and what the pair can be wrong about once both are well formed.
//!
//! Two entries are about the pair failing to exist — nothing written, or
//! nothing on one side of the `/`. Two are about a well-formed pair saying
//! something it may not: a *range* where one type belongs, and a name the
//! deployment does not expect. Three read the subtype's `+suffix` (empty, the
//! whole of the name, or unregistered), and one the parameters, which RFC 6838
//! § 4.3 forbids naming twice. The unexpected name is the second registry
//! entry of the catalogue, after
//! [`auth_scheme_unregistered`](crate::violations::auth_scheme::AUTH_SCHEME_UNREGISTERED):
//! an `ought to` addressed to whoever defines the name, measured against a list
//! the operator wrote, with the id naming the sentence rather than the list so
//! that an operator's configuration survives the list changing.

use crate::helpers::media_type::MediaTypeError;
use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::{defects, ViolationDef};

/// The production, the case-insensitivity of its two tokens, and the
/// registration guidance the entry below carries.
pub const RFC_9110_8_3_1: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("8.3.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3.1",
    note: "Media Type: `media-type = type \"/\" subtype parameters`, both halves `token` and both case-insensitive, and the \"ought to be registered with IANA\" guidance — guidance rather than a requirement, and not something this crate verifies",
};

/// The wider `media-range` the request side uses, where the asterisk means
/// what it means.
pub const RFC_9110_12_5_1: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("12.5.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.1",
    note: "Accept and its `media-range` — where the asterisk groups media types into ranges, which is the reason it names nothing in a Content-Type",
};

/// Naming requirements: `restricted-name`, where a suffix starts, and what a
/// name must begin with.
pub const RFC_6838_4_2: SpecRef = SpecRef {
    spec: "RFC 6838",
    section: Some("4.2"),
    url: "https://www.rfc-editor.org/rfc/rfc6838.html#section-4.2",
    note: "Naming Requirements: `restricted-name`, which decides where a suffix starts (\"characters after last plus\") and that a name must begin with ALPHA or DIGIT — so a subtype that is only a suffix has no base name",
};

/// Structured syntax name suffixes: what a `+suffix` claims about the payload,
/// and the caution about using one nobody has registered.
pub const RFC_6838_4_2_8: SpecRef = SpecRef {
    spec: "RFC 6838",
    section: Some("4.2.8"),
    url: "https://www.rfc-editor.org/rfc/rfc6838.html#section-4.2.8",
    note: "Structured Syntax Name Suffixes: that an unregistered `+suffix` SHOULD NOT be used, and — the sharper half — that a suffix MUST NOT name a syntax the type does not employ",
};

/// Parameter Requirements: parameter names are case-insensitive, unordered,
/// and named once.
pub const RFC_6838_4_3: SpecRef = SpecRef {
    spec: "RFC 6838",
    section: Some("4.3"),
    url: "https://www.rfc-editor.org/rfc/rfc6838.html#section-4.3",
    note: "Parameter Requirements: parameter names are case-insensitive, their order carries no meaning, and it is an error for a specific parameter to be specified more than once",
};

/// Scripting languages: the one sentence in HTML that tells a server which
/// media type a JavaScript resource goes by.
pub const HTML_SCRIPTING_4_12_1_2: SpecRef = SpecRef {
    spec: "HTML Scripting",
    section: Some("4.12.1.2"),
    url: "https://html.spec.whatwg.org/multipage/scripting.html#scriptingLanguages",
    note: "Scripting languages: servers should use text/javascript for JavaScript resources, should not use other JavaScript MIME types, and must not use non-JavaScript MIME types",
};

defects! {
    /// A field written with no media type on it at all, once the `OWS` its own
    /// production prints comes off. The field states the media type of the
    /// representation, so an empty one states none — and a recipient that has
    /// to guess is exactly what the field exists to prevent.
    ///
    // cite(RFC 9110 § 8.3.1, label: media-type grammar): "media-type = type "/" subtype parameters"
    MEDIA_TYPE_EMPTY = {
        id: "media_type_empty",
        title: "Media type is written with nothing in it",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_8_3_1],
        strength: Strength::Grammar,
    }

    /// A value that is not a `type "/" subtype` pair: no `/` anywhere, or a `/`
    /// with nothing on one side of it. One id for both, because the two are the
    /// same failure seen from either side of the separator — `text` names no
    /// subtype and `text/` names no subtype either — and the message says which
    /// was written.
    ///
    /// This is the entry every other reader of a media type *gates* on: a
    /// dozen rules call the shared reader and return `None` here, because a
    /// value that is not a media type cannot be asked whether it is registered,
    /// whether its suffix is known, or what its charset says.
    ///
    // cite(RFC 9110 § 8.3.1, label: media-type grammar): "media-type = type "/" subtype parameters"
    MEDIA_TYPE_MALFORMED = {
        id: "media_type_malformed",
        title: "Media type is not a type/subtype pair",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_8_3_1],
        strength: Strength::Grammar,
    }

    /// An asterisk in either half of a `Content-Type`. `*` is a `tchar`, so
    /// `*/plain` derives from the production and nothing about the grammar
    /// refuses it — what refuses it is that the field states *the* media type
    /// of a representation while the asterisk exists to name a *range* of them.
    ///
    /// The same shape as
    /// [`content_coding_wildcard_forbidden`](crate::violations::content_coding::CONTENT_CODING_WILDCARD_FORBIDDEN),
    /// and for the same reason: a word that belongs to the field expressing
    /// preferences, written in the field stating what was done. Both entries
    /// quote the field that gives the word its meaning, because the field that
    /// forbids it says nothing about it at all.
    ///
    /// `warn`, with
    /// [`CONTENT_CODING_WILDCARD_FORBIDDEN`](crate::violations::content_coding::CONTENT_CODING_WILDCARD_FORBIDDEN),
    /// and no strength, for its reason: the sentence quoted gives the word its
    /// meaning in another field, and what is lost is the type of a
    /// representation that is still delivered.
    ///
    // cite(RFC 9110 § 12.5.1): "The asterisk "*" character is used to group media types into ranges, with "*/*" indicating all media types and "type/*" indicating all subtypes of that type."
    MEDIA_TYPE_WILDCARD_FORBIDDEN = {
        id: "media_type_wildcard_forbidden",
        title: "A media range is written where one media type belongs",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_12_5_1],
    }

    /// A well-formed `type/subtype` that the IANA Media Types registry does not
    /// hold. The tokens parse, the pair is comparable, and a recipient has no
    /// registration telling it what the bytes are -- save for the four types
    /// HTML writes a registration template for and the registry has not
    /// entered (`text/event-stream` among them), whose finding names the
    /// template instead.
    ///
    /// **Measured against the registry**, as the snapshot in
    /// [`crate::registries`] carries it, with what the operator's `allowed`
    /// list adds. That list stood in for the registry before, sixteen entries
    /// long, and every registered type it left out drew this entry:
    /// `application/pdf`, `text/markdown`, `multipart/mixed`. An `allowed`
    /// entry may be an exact pair, a `type/*`, `*/*`, or a `+suffix`, and
    /// those three wildcard forms are configuration conveniences with no basis
    /// in any document; they only ever silence.
    ///
    /// `warn`: registration is an *ought to* addressed to whoever defines the
    /// type, and an unregistered type between two parties that agree on it
    /// breaks nothing on the wire.
    ///
    // cite(RFC 9110 § 8.3.1): "Media types ought to be registered with IANA according to the procedures defined in [BCP13]."
    MEDIA_TYPE_UNREGISTERED = {
        id: "media_type_unregistered",
        title: "A media type is not in the IANA registry",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_8_3_1],
    }

    /// A response labelling JavaScript with a JavaScript MIME type other than
    /// `text/javascript`: `application/javascript`, `application/x-javascript`,
    /// `text/x-javascript`.
    ///
    /// **Registered or not, the name is the finding.** `application/javascript`
    /// is in the IANA registry, marked obsoleted in favour of `text/javascript`
    /// since RFC 9239, and `application/x-javascript` is in it under no name of
    /// its own; HTML asks the server for the one and against every other, so
    /// both are this entry and neither is
    /// [`MEDIA_TYPE_UNREGISTERED`]'s, whose sentence about a recipient with no
    /// registration to look the name up in is false of a type every browser
    /// knows.
    ///
    /// **Nothing a browser does changes**, and the sentence says so: each of
    /// these is a JavaScript MIME type to MIME Sniffing, so a script load runs
    /// the response and `nosniff` lets it through. What the finding buys is
    /// the name HTML and RFC 9239 have every other one stand for.
    ///
    /// `warn`: HTML's lowercase "should not" is a requirement keyword (Infra
    /// § 2), and it binds the server that wrote the label. Read on responses
    /// only, since the sentence is addressed to servers.
    ///
    // cite(HTML Scripting § 4.12.1.2): "Servers should use text/javascript for JavaScript resources, in accordance with Updates to ECMAScript Media Types. Servers should not use other JavaScript MIME types for JavaScript resources, and must not use non-JavaScript MIME types."
    JAVASCRIPT_MEDIA_TYPE_OBSOLETE = {
        id: "javascript_media_type_obsolete",
        title: "A response labels JavaScript with a type other than text/javascript",
        message: "",
        default_severity: Severity::Warn,
        spec: &[HTML_SCRIPTING_4_12_1_2],
        strength: Strength::Should,
    }

    /// A subtype ending in a bare `+`: `application/vnd.example+`.
    ///
    /// **The `+` is not the suffix, what follows it is** — § 4.2's own comment
    /// on the production says the characters after the last plus specify the
    /// structured syntax — so a subtype ending on one appends nothing and names
    /// no syntax at all. The grammar permits the shape, since
    /// `restricted-name-chars` admits `+` anywhere past the first character;
    /// what refuses it is what the construct is *for*.
    ///
    /// `_empty` and not `_malformed` for that reason: the name derives, and the
    /// slot the `+` opened was left with nothing in it.
    ///
    /// **Not of a registered name.** RFC 4352 registered `audio/amr-wb+`, the
    /// AMR-WB+ codec's type, seven years before RFC 6838 gave a trailing plus
    /// this meaning, and it is the only registered subtype ending in one. Its
    /// sender has no other name to write, so a pair the Media Types registry
    /// lists is read as the name it was registered as.
    ///
    // cite(RFC 6838 § 4.2): "restricted-name-chars =/ "+" ; Characters after last plus always ; specify a structured syntax suffix"
    MEDIA_TYPE_SUFFIX_EMPTY = {
        id: "media_type_suffix_empty",
        title: "A media type subtype ends in a bare plus",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_6838_4_2],
        strength: Strength::Grammar,
    }

    /// A subtype that is *only* a suffix: `application/+json`.
    ///
    /// **[`MEDIA_TYPE_SUFFIX_EMPTY`]'s mirror**, and the two are two entries
    /// because they are two senders: one wrote a name and forgot the syntax it
    /// is written in, the other named a syntax and forgot what is written in
    /// it. A `+suffix` qualifies a base name, and here there is none to
    /// qualify.
    ///
    /// **The grammar refuses this one outright**, which the mirror's does not:
    /// `restricted-name-first` is `ALPHA / DIGIT`, so a subtype opening on `+`
    /// derives from nothing. It is still `_empty` rather than `_malformed`,
    /// because what the sender left out is the part before the `+` and the
    /// message can say so — where `media_type_malformed` would say only that
    /// the pair did not parse.
    ///
    // cite(RFC 6838 § 4.2): "restricted-name = restricted-name-first *126restricted-name-chars restricted-name-first  = ALPHA / DIGIT"
    MEDIA_TYPE_NAME_EMPTY = {
        id: "media_type_name_empty",
        title: "A media type subtype is a suffix with no base name",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_6838_4_2],
        strength: Strength::Grammar,
    }

    /// A `+suffix` the deployment does not recognise: `application/foo+xmls`.
    ///
    /// **A claim about the payload's structure, which is why it is worth
    /// reporting at all.** § 4.2.8's sharper sentence forbids a media type from
    /// incorporating a suffix for a structured syntax it does not actually
    /// employ, so a recipient that reads `+json` and finds something else has
    /// been told a falsehood about the bytes — and the entry stands on the
    /// milder sentence beside it, which is the one about registration and
    /// therefore the one a *linter* can measure.
    ///
    /// **Measured against the operator's list, like
    /// [`MEDIA_TYPE_UNREGISTERED`]**, and with the same caution: this crate
    /// carries no IANA table, so a finding means "not on the list".
    ///
    /// **The comparison folds case**, because the subtype the suffix lives in
    /// is case-insensitive: `+JSON` is `+json`.
    ///
    /// `warn`, with the type-level entry above it: two parties that agree on a
    /// suffix break nothing on the wire.
    ///
    // cite(RFC 6838 § 4.2.8): ""+suffix" constructs for as-yet unregistered structured syntaxes SHOULD NOT be used, given the possibility of conflicts with future suffix definitions."
    MEDIA_TYPE_SUFFIX_UNREGISTERED = {
        id: "media_type_suffix_unregistered",
        title: "A structured syntax suffix is not one the deployment recognises",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6838_4_2_8],
        strength: Strength::Should,
    }

    /// A media type naming one parameter twice: `text/html; charset=utf-8;
    /// charset=iso-8859-1`, or `Charset` beside `charset`, since names fold
    /// case.
    ///
    /// **The grammar does not forbid it and a sentence does**, the shape
    /// [`content_disposition_parameter_duplicated`](crate::violations::content_disposition::CONTENT_DISPOSITION_PARAMETER_DUPLICATED)
    /// has: `parameters = *( OWS ";" OWS [ parameter ] )` repeats freely, and
    /// RFC 6838 § 4.3 calls a parameter specified more than once an error.
    /// The sentence sits in the registration procedures and names no
    /// addressee; what it describes is a media type, and the sender that
    /// wrote one twice is the one this reports.
    ///
    /// `warn`, with that sibling and for its reason: a recipient given two
    /// `charset`s reads the content two ways depending on which it keeps. A
    /// user agent keeps the first (MIME Sniffing's parser sets a parameter
    /// only while it does not exist), and a reader filling a map keeps the
    /// last.
    ///
    // cite(RFC 6838 § 4.3): "Parameter names are case-insensitive and no meaning is attached to the order in which they appear."
    // cite(RFC 6838 § 4.3): "It is an error for a specific parameter to be specified more than once."
    MEDIA_TYPE_PARAMETER_DUPLICATED = {
        id: "media_type_parameter_duplicated",
        title: "A media type names one parameter twice",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6838_4_3],
        strength: Strength::Unstated,
    }
}

/// The defect a [`MediaTypeError`] reports as.
///
/// Exhaustive, so a new way for the pair to fail does not compile until the
/// catalogue names it — and two of the three collapse deliberately, which is
/// the kind of decision that belongs on the page rather than in a `match` arm
/// nobody re-read.
pub fn media_type_error(defect: MediaTypeError) -> &'static ViolationDef {
    match defect {
        MediaTypeError::Empty => &MEDIA_TYPE_EMPTY,
        MediaTypeError::SlashMissing | MediaTypeError::PartEmpty => &MEDIA_TYPE_MALFORMED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two of the reader's three verdicts share an id and the third does not,
    /// which is the split written down: an empty field says nothing, and a
    /// value with a `/` in the wrong place or missing says the wrong thing.
    #[test]
    fn the_readers_verdicts_collapse_where_the_defect_is_one() {
        assert_eq!(
            media_type_error(MediaTypeError::Empty).id,
            "media_type_empty"
        );
        assert_eq!(
            media_type_error(MediaTypeError::SlashMissing).id,
            "media_type_malformed"
        );
        assert_eq!(
            media_type_error(MediaTypeError::PartEmpty).id,
            "media_type_malformed"
        );
    }

    /// The registry entry carries the registration sentence and not the suffix
    /// one. Before it existed, the finding cited RFC 6838 § 4.2.8 — the
    /// sentence defining `+json` as a structured syntax suffix, which is how
    /// one *allowlist entry* is matched and says nothing about whether a type
    /// is registered.
    #[test]
    fn the_entry_quotes_the_registration_sentence() {
        assert_eq!(MEDIA_TYPE_UNREGISTERED.spec, [RFC_9110_8_3_1]);
        let [only] = MEDIA_TYPE_UNREGISTERED.spec else {
            panic!("one sentence")
        };
        assert_eq!(only.spec, "RFC 9110");
    }
}
