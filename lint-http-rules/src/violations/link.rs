// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Link` defects — how a `link-value` is put together, and what its
//! parameters say.
//!
//! `link-value = "<" URI-Reference ">" *( OWS ";" OWS link-param )` names four
//! things and defines two of them. The list around the members is
//! [`list`](crate::violations::list)'s, a parameter's name is a
//! [`token`](crate::violations::token) and its value a `token` or a
//! [`quoted_string`](crate::violations::quoted_string), the whitespace beside
//! the `=` is [`bws`](crate::violations::bws)'s, and what goes between the
//! angle brackets is a [`uri`](crate::violations::uri). **What is RFC 8288's
//! own is the brackets, the repetition, and everything the parameters mean.**
//!
//! **The brackets are one entry for two delimiters**, which is the answer
//! [`quoted_string`](crate::violations::quoted_string) gives for its DQUOTEs: a
//! production written as a delimiter, a value and a delimiter is broken the
//! same way whichever end is missing, and the message says which.
//!
//! **The repetition is not the list**, and the distinction is the one this
//! field is most likely to be read wrong on. § 5.6.1.1's sentence about empty
//! elements is about the `#` construct and its commas; the parameters hang off
//! `*( OWS ";" OWS link-param )`, which RFC 8288 writes itself with no bracket
//! around the `link-param` inside it. So a comma with nothing beside it is
//! `list_member_empty` and a semicolon with nothing beside it is this
//! subject's — two sentences from two documents about two separators.
//!
//! **Not flat, and the split is the two kinds of sentence behind it.** Five
//! entries are [`Strength::Grammar`](crate::lint::Strength) — a member, a
//! target, a parameter or a relation type that does not derive — and rank at
//! `error` off RFC 9110 § 2.2. Three more are `error` on a MUST of RFC 8288's
//! own: the two repetitions, and a member carrying no `rel` at all. The
//! remaining five are `warn` and share a reason: no sentence binds the sender
//! about them, so what the finding names is a link a recipient would have
//! followed and cannot. Nothing here is `info`.
//!
//! **This paragraph used to say the subject was flat at `warn`**, on the
//! argument that a `Link` is metadata and no exchange turns on it. That reads
//! the consequence, which is how an `Unstated` entry ranks and not how a
//! member deriving from nothing does.
//
// cite(RFC 8288 § 3, label: link-value assembly): "link-value = "<" URI-Reference ">" *( OWS ";" OWS link-param )"

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The serialisation: the member, its brackets, and the parameter repetition.
pub const RFC_8288_3: SpecRef = SpecRef {
    spec: "RFC 8288",
    section: Some("3"),
    url: "https://www.rfc-editor.org/rfc/rfc8288.html#section-3",
    note: "The serialisation: `Link = #link-value`, the angle-bracketed \
           `URI-Reference`, and `link-param = token BWS [ \"=\" BWS ( token / \
           quoted-string ) ]` — whose optional group is what makes a valueless \
           parameter conforming. Also the sentence equating the token and \
           quoted-string forms, which is why a value is judged after unquoting",
};

/// The `rel` parameter: that a member has one, and what its value derives from.
pub const RFC_8288_3_3: SpecRef = SpecRef {
    spec: "RFC 8288",
    section: Some("3.3"),
    url: "https://www.rfc-editor.org/rfc/rfc8288.html#section-3.3",
    note: "`rel` MUST be present and MUST NOT appear more than once; its value is \
           `relation-type *( 1*SP relation-type )`; `relation-type = reg-rel-type / \
           ext-rel-type` with `ext-rel-type = URI`, required to be absolute. The \
           section that makes a URI-shaped relation type conforming and a capital \
           letter in a registered one not",
};

/// The attributes § 3.4.1 defines for this serialisation: how many times each
/// may appear, and what two of their values derive from.
pub const RFC_8288_3_4_1: SpecRef = SpecRef {
    spec: "RFC 8288",
    section: Some("3.4.1"),
    url: "https://www.rfc-editor.org/rfc/rfc8288.html#section-3.4.1",
    note: "The four serialisation-defined attributes this document bounds to one \
           occurrence — `media`, `title`, `title*`, `type` — each in its own MUST \
           NOT. `hreflang` is the one it deliberately leaves unbounded, saying that \
           repeating it means several languages are available. Also the per-attribute \
           value ABNFs: `Language-Tag` for `hreflang`, `type-name \"/\" \
           subtype-name` for `type`, and `media-query-list` for `media` — the first \
           two measured here, the third declined for the reasons the description \
           gives",
};

/// HTML's algorithm for reading this field out of a response, which is the only
/// published sentence pairing `rel=preload` with `as`.
pub const HTML_SEMANTICS_4_2_4_4: SpecRef = SpecRef {
    spec: "HTML Semantics",
    section: Some("4.2.4.4"),
    url: "https://html.spec.whatwg.org/multipage/semantics.html#processing-link-headers",
    note: "*Processing `Link` headers* — the algorithm that reads this field out of a \
           **response** and, for `rel=preload`, returns early when `as` does not \
           exist or names no preload destination. The only published sentences \
           pairing the two, and the reason both findings are worded as a member being \
           discarded rather than as a MUST",
};

defects! {
    /// A `rel` written twice in one member: `</a>; rel=next; rel=prev`.
    ///
    /// § 3.3 states it in the same breath as the presence requirement, and the
    /// consequence is the one that makes it worth reporting: occurrences after
    /// the first MUST be ignored, so the second relation type is not an
    /// addition a recipient will merge — it is text nobody reads. A member
    /// meaning to say two things says one and looks like it said two.
    ///
    /// **Separate from [`LINK_ATTRIBUTE_DUPLICATED`], which is the same defect
    /// under § 3.4.1's four sentences.** One entry naming both sections would
    /// carry a citation onto no finding at all, and the site always knows which
    /// parameter it read — so the split costs an id and buys every finding its
    /// reference.
    ///
    // cite(RFC 8288 § 3.3, label: rel at most once): "The rel parameter MUST be present but MUST NOT appear more than once in a given link-value; occurrences after the first MUST be ignored by parsers."
    LINK_REL_DUPLICATED = {
        id: "link_rel_duplicated",
        title: "Link member writes rel more than once",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_8288_3_3],
        strength: Strength::Must,
    }

    /// A `media`, `title`, `title*` or `type` written twice in one member.
    ///
    /// Four sentences, one for each attribute, each saying the same two things:
    /// it may not appear more than once, and occurrences after the first are
    /// ignored. **One entry for the four**, because a sender that repeated
    /// `title` and one that repeated `type` made the same mistake and a
    /// recipient does the same thing with both — and the message names which.
    ///
    /// `hreflang` is deliberately not among them: § 3.4.1 gives *repeating* it
    /// a meaning, so bounding it would report a conforming member for saying
    /// something true.
    ///
    // cite(RFC 8288 § 3.4.1, label: attribute at most once): "There MUST NOT be more than one media attribute in a link-value; occurrences after the first MUST be ignored by parsers."
    LINK_ATTRIBUTE_DUPLICATED = {
        id: "link_attribute_duplicated",
        title: "Link member writes one of the bounded attributes more than once",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_8288_3_4_1],
        strength: Strength::Must,
    }

    /// A `type` whose value is not `type-name "/" subtype-name`: `type=text`,
    /// `type=text/`, `type=/plain`.
    ///
    /// **Not [`media_type`](crate::violations::media_type)'s**, and the reason
    /// is what § 3.4.1 prints: an ABNF of exactly two names and a slash, with
    /// no parameters after it — where a `Content-Type` carries `media-type =
    /// type "/" subtype parameters`. A `type="text/plain; charset=utf-8"` in a
    /// `Link` derives from the field's own production not at all, and reporting
    /// it as a media type's defect would name a production this attribute does
    /// not use.
    ///
    /// `error`, from the production, with the subject's other grammar entries.
    ///
    // cite(RFC 8288 § 3.4.1, label: type value ABNF): "The ABNF for the type parameter's value is:"
    LINK_TYPE_MALFORMED = {
        id: "link_type_malformed",
        title: "Link type attribute does not derive from type-name \"/\" subtype-name",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_8288_3_4_1],
        strength: Strength::Grammar,
    }

    /// A response's `rel=preload` with no `as` parameter.
    ///
    /// **The only published sentence pairing the two is a step of HTML's
    /// algorithm, and what the step does is stop.** Reading a response's `Link`
    /// headers, HTML looks up `attribs["as"]` and returns false when it does
    /// not exist — so the member never becomes a preload at all, and nothing is
    /// fetched early. That is why the finding says the member was discarded
    /// rather than that a requirement was broken: no RFC states one, and HTML's
    /// own `must` about `as` is authoring conformance for a `link` element
    /// rather than for a field.
    ///
    /// **The direction is part of the entry**, which no other entry in this
    /// subject needs: the algorithm reads a *response*, so the same member in a
    /// request is nobody's finding.
    ///
    /// `warn`, with [`LINK_PRELOAD_AS_INVALID`], and no strength: HTML's step
    /// discards the member and binds no sender of the field. What is lost is
    /// the early fetch the server asked for, and the page still loads the
    /// resource when it needs it.
    ///
    // cite(HTML Semantics § 4.2.4.4, label: preload as existence): "If attribs["as"] does not exist, then return false."
    LINK_PRELOAD_AS_MISSING = {
        id: "link_preload_as_missing",
        title: "A response's preload link carries no as parameter",
        message: "",
        default_severity: Severity::Warn,
        spec: &[HTML_SEMANTICS_4_2_4_4],
    }

    /// A response's `rel=preload` whose `as` names no preload destination:
    /// `as=document`, `as=fonts`.
    ///
    /// The same early return one step later. HTML translates the value and
    /// returns false when the translation is null, and the set it translates
    /// against is HTML's six strings rather than Fetch's twenty-odd
    /// destinations — so `as=document` names a Fetch destination and is
    /// discarded all the same.
    ///
    /// **The comparison ignores case.** The steps beside this one say *an
    /// ASCII case-insensitive match* about `crossorigin` and `fetchpriority` in
    /// as many words and this one does not, and the entry once read that
    /// contrast as a case-sensitive set and reported `as=Font`. Every engine
    /// folds the value on this path, as it does for the element's `as`, which
    /// is an enumerated attribute, so `Font` names the font destination.
    ///
    /// `_invalid` rather than `_malformed`: the value is a perfectly good
    /// `token` and what refuses it is a set one document keeps.
    ///
    /// `warn`, with [`LINK_PRELOAD_AS_MISSING`], for its reason: the member is
    /// discarded and the early fetch is lost.
    ///
    // cite(HTML Semantics § 4.2.4.4, label: preload as translation): "If destination is null, then return false."
    LINK_PRELOAD_AS_INVALID = {
        id: "link_preload_as_invalid",
        title: "A response's preload link names no preload destination in its as",
        message: "",
        default_severity: Severity::Warn,
        spec: &[HTML_SEMANTICS_4_2_4_4],
    }

    /// A `link-value` with no `rel` parameter at all: `</a>; title="Home"`.
    ///
    /// **The one parameter this serialisation requires**, and the reason is
    /// what a link *is*: a target, a context and a relation type. A member
    /// naming a target and no relation says which document is there and
    /// nothing about why, so a recipient has nothing to file it under.
    ///
    /// Reached by two paths that are one defect — a member with no parameters
    /// at all, and a member whose parameters do not include this one — because
    /// what is absent is the same thing and the fix is the same.
    ///
    // cite(RFC 8288 § 3.3, label: rel presence): "The rel parameter MUST be present but MUST NOT appear more than once in a given link-value; occurrences after the first MUST be ignored by parsers."
    LINK_REL_MISSING = {
        id: "link_rel_missing",
        title: "Link member carries no rel parameter",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_8288_3_3],
        strength: Strength::Must,
    }

    /// A `rel` that is present and says nothing: a bare `rel`, or `rel=""`.
    ///
    /// **Distinct from a parameter with an open `=` and nothing after it**,
    /// which is [`LINK_PARAM_VALUE_EMPTY`] and is about the *grammar* of any
    /// parameter. This entry is about `rel` in particular: the optional group
    /// makes a valueless parameter derive, and `""` is a `quoted-string` that
    /// derives too, so both spellings are conforming `link-param`s carrying no
    /// relation type — which § 3.3's own value production does not admit,
    /// since it opens on a `relation-type`.
    ///
    /// **Two spellings, one entry**: a sender that wrote `rel` and one that
    /// wrote `rel=""` both named a link with no relation, and a recipient
    /// cannot tell the two apart once the value is unquoted.
    ///
    /// `error`, from the production, level with
    /// [`LINK_RELATION_TYPE_MALFORMED`], which grades from the same section's
    /// rule for one of the types.
    ///
    // cite(RFC 8288 § 3.3, label: rel value production): "relation-type *( 1*SP relation-type )"
    LINK_REL_EMPTY = {
        id: "link_rel_empty",
        title: "Link member writes a rel with no relation type in it",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_8288_3_3],
        strength: Strength::Grammar,
    }

    /// A `rel` value that opens or closes on a space: `rel=" next"`.
    ///
    /// The value is `relation-type *( 1*SP relation-type )` — it opens on a
    /// type, closes on a type, and prints the separator only between two of
    /// them. A leading or trailing space is admitted nowhere, and a recipient
    /// splitting on `1*SP` finds an element that is not a relation type at all.
    ///
    /// **The value's shape rather than a value's**: what fails here is how the
    /// types are arranged, where
    /// [`LINK_RELATION_TYPE_MALFORMED`] is one of them failing on its own.
    ///
    /// `error`, from the production, level with that entry.
    ///
    // cite(RFC 8288 § 3.3, label: rel value separator): "relation-type *( 1*SP relation-type )"
    LINK_REL_MALFORMED = {
        id: "link_rel_malformed",
        title: "Link rel value opens or closes on a space",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_8288_3_3],
        strength: Strength::Grammar,
    }

    /// A relation type deriving from neither alternative: `Next`, `foo bar` —
    /// anything that is not a `reg-rel-type` and has no scheme to be a URI
    /// with.
    ///
    /// **The alternation is the whole of the check, and each half is stricter
    /// and looser than a `token` at once.** `reg-rel-type` admits less — a
    /// leading lowercase letter, then lowercase letters, digits, `.` and `-`,
    /// so no capital and no `_` — and `ext-rel-type` admits far more, since a
    /// URI holds `:` and `/`. A scan against `tchar` would pass `Next` and
    /// report `http://example.net/foo`, which the section prints as a
    /// conforming example.
    ///
    /// **A scheme and its `:` are what commit a value to one half**, which is
    /// why this entry is reached only where the value opens with none: once a
    /// value begins `scheme:`, it can only have been meant as a URI, and every
    /// octet of it is [`uri`](crate::violations::uri)'s to judge — the scheme's
    /// spelling and the alphabet both. **A value that does not open so is
    /// neither production's, and that is this entry**, a colon later in it
    /// included (`/x:y`): the verdict belongs to `relation-type` itself, which
    /// is what an alternation can own when the reading cannot commit.
    ///
    // cite(RFC 8288 § 3.3, label: relation-type alternation): "relation-type  = reg-rel-type / ext-rel-type"
    LINK_RELATION_TYPE_MALFORMED = {
        id: "link_relation_type_malformed",
        title: "Link names a relation type that is neither registered-shaped nor a URI",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_8288_3_3],
        strength: Strength::Grammar,
    }

    /// A link member carrying a `rev` parameter: `<…>; rel=next; rev=prev`.
    ///
    /// **`_obsolete`, for what § 3.3 says of it**: the parameter that names a
    /// relationship in the reverse direction is deprecated by the document
    /// defining it, because it often confuses authors and readers, and a
    /// separate relation type is in most cases preferable. Its value keeps
    /// `rel`'s grammar (the section prints one ABNF for both), so a value that
    /// fails it is [`LINK_RELATION_TYPE_MALFORMED`] as well, judged by the same
    /// reader.
    ///
    /// `info`, with `accept_charset_obsolete` and for its reason: no keyword,
    /// nothing a recipient is told to do with the parameter, and the link it
    /// rides in still has its `rel`. What the finding buys is that the sender learns the parameter
    /// says what a forward relation type says more plainly.
    ///
    // cite(RFC 8288 § 3.3): "rev is deprecated by this specification because it often confuses authors and readers; in most cases, using a separate relation type is preferable."
    LINK_REV_OBSOLETE = {
        id: "link_rev_obsolete",
        title: "A Link member carries the rev parameter its specification deprecates",
        message: "",
        default_severity: Severity::Info,
        spec: &[RFC_8288_3_3],
    }

    /// A member whose target is not between angle brackets: `http://x>`, or
    /// `<http://x` with nothing closing it.
    ///
    /// **One entry for both delimiters.** The production writes `"<"
    /// URI-Reference ">"`, and a member missing either one is the same member:
    /// a recipient has no way to tell where the target begins or ends, so the
    /// whole `link-value` is unreadable rather than partly wrong. That is the
    /// answer `quoted_string_delimiter_missing` gives for its DQUOTEs, and the
    /// message says which bracket was the missing one.
    ///
    /// `error`, with the grammar entries beside it: the member is dropped and
    /// the exchange is untouched, and each of them takes its level from the
    /// production it quotes.
    ///
    // cite(RFC 8288 § 3.1): "Each link-value conveys one target IRI as a URI-Reference (after conversion to one, if necessary; see [RFC3987], Section 3.1) inside angle brackets ("<>")."
    // cite(RFC 8288 § 3, label: link-value assembly): "link-value = "<" URI-Reference ">" *( OWS ";" OWS link-param )"
    LINK_TARGET_DELIMITER_MISSING = {
        id: "link_target_delimiter_missing",
        title: "Link member's target is not inside angle brackets",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_8288_3],
        strength: Strength::Grammar,
    }

    /// A member that goes on past its target with something other than the
    /// parameters' `;`: `<http://x> rel=next`, where the semicolon was never
    /// written.
    ///
    /// After the closing bracket the production admits exactly one thing, and
    /// it is a repetition that opens on a `;`. Anything else derives from
    /// nothing — and, as with a `Via` member that does not end where the
    /// production ends it, the catalogue cannot say whether the sender lost a
    /// delimiter or ran two members together. **What the finding claims is the
    /// only thing both readings share**: from here on the member is not
    /// derivable.
    ///
    // cite(RFC 8288 § 3, label: link-param repetition): "link-value = "<" URI-Reference ">" *( OWS ";" OWS link-param )"
    LINK_MEMBER_MALFORMED = {
        id: "link_member_malformed",
        title: "Link member carries content the production does not continue with",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_8288_3],
        strength: Strength::Grammar,
    }

    /// A semicolon with no parameter behind it: `<http://x>; rel=next;;`.
    ///
    /// `*( OWS ";" OWS link-param )` repeats a group holding one parameter and
    /// brackets nothing inside it, so every semicolon the repetition generates
    /// owes a `link-param`. **Not
    /// [`list_member_empty`](crate::violations::list)**: that entry carries RFC
    /// 9110 § 5.6.1.1's requirement about a `#rule`'s commas, and this
    /// repetition is RFC 8288's own — the same distinction `Prefer` draws from
    /// the other side, where `*( OWS ";" [ OWS parameter ] )` brackets the
    /// parameter and a bare `;` conforms.
    ///
    /// `_empty` rather than `_missing`: the semicolon is the repetition's
    /// delimiter, so a sender that wrote one knew a parameter was due.
    ///
    // cite(RFC 8288 § 3, label: link-param repetition group): "link-value = "<" URI-Reference ">" *( OWS ";" OWS link-param )"
    LINK_PARAM_EMPTY = {
        id: "link_param_empty",
        title: "Link member writes a semicolon with no link-param behind it",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_8288_3],
        strength: Strength::Grammar,
    }

    /// A parameter whose `=` is written with nothing after it: `rel=`.
    ///
    /// **The optional group is what makes this a finding rather than the
    /// opposite.** `link-param = token BWS [ "=" BWS ( token / quoted-string )
    /// ]` brackets the `=` *and* the value together, so a bare `rel` derives
    /// perfectly well — it is a parameter with no value, which this field
    /// admits. A member that writes the `=` has entered the group and owes a
    /// `token` or a `quoted-string`, neither of which derives the empty string.
    ///
    /// **This entry is the field's answer to a `None` in a mapping.** The
    /// shared reader of `token BWS [ "=" BWS word ]` returns no id for an empty
    /// value, because what one means is the field's to say and its readers
    /// answered differently; here it means a parameter that opened its value
    /// and wrote none.
    ///
    // cite(RFC 8288 § 3, label: link-param optional group): "link-param = token BWS [ "=" BWS ( token / quoted-string ) ]"
    LINK_PARAM_VALUE_EMPTY = {
        id: "link_param_value_empty",
        title: "Link parameter writes an '=' with no value after it",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_8288_3],
        strength: Strength::Grammar,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::violations::list::LIST_MEMBER_EMPTY;

    /// The subject is flat and every entry names the section that prints the
    /// production it fails.
    #[test]
    fn every_entry_ranks_with_its_siblings() {
        for def in [
            &LINK_TARGET_DELIMITER_MISSING,
            &LINK_MEMBER_MALFORMED,
            &LINK_PARAM_EMPTY,
            &LINK_PARAM_VALUE_EMPTY,
        ] {
            assert_eq!(def.default_severity, Severity::Error, "{}", def.id);
            assert_eq!(def.spec.len(), 1, "{}", def.id);
        }
    }

    /// The two separators a `Link` writes answer to two documents: the comma to
    /// the list construct's sentence, the semicolon to this field's own
    /// repetition. They look alike on the wire and are not one entry.
    #[test]
    fn the_semicolon_is_not_the_lists_comma() {
        assert_ne!(LINK_PARAM_EMPTY.id, LIST_MEMBER_EMPTY.id);
        assert_ne!(
            LINK_PARAM_EMPTY.spec[0].spec,
            LIST_MEMBER_EMPTY.spec[0].spec
        );
    }
}
