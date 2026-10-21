// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Problem details defects — an error format offered, and an error format
//! promised and not delivered.
//!
//! The subject is RFC 9457's format rather than any field: two rules read it
//! from opposite ends, one asking whether an error response would be better off
//! carrying problem details and the other whether content labelled as problem
//! details is any.
//!
//! **One entry here is advice and the other four are contradictions, and the
//! ranking says which is which.** Nothing requires problem details — the
//! document twice says an application with an error format of its own should
//! keep it — so the entry for an error response carrying a generic media type
//! is `info`: no sentence is broken and nothing in the message disagrees with
//! anything else in it. The others are `warn` or above, because there the
//! message contradicts itself: it names a format its content is not, or a
//! status it was not sent with.
//!
//! **Three are one question answered by three different pieces of
//! evidence.** A recipient asking for `type`, `title` and `status` gets none of
//! them from an empty body, from octets that are not JSON, and from a JSON
//! array alike — but the repairs are three (send content, fix the serializer,
//! wrap the value in an object), so they are three entries and not one.
//!
//! **And emptiness is one entry found three ways**, which is the opposite
//! judgment reached by the same test: captured bytes of length zero, a capture
//! that counted zero content octets, and a declared `Content-Length: 0` are
//! three readings of one message with nothing in it. Same sender, same repair,
//! one id — the evidence path is not the defect.
//!
//! **The last six are about the object's members**, once there is an
//! object: § 3.1 gives each of the five a JSON type, § 3.1.2 ties the one that
//! names a status to the status the response carries, § 4.2.1 ties the title
//! of a problem with no type of its own to that status's phrase, § 3.1.1 and
//! § 3.1.5 ask a relative `type` or `instance` to carry its full path, § 4
//! names what an extension member's name is made of, and § 3.1.3 keeps a
//! type's title the same from one occurrence to the next.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// What the format is for, and which status codes it fits — between them, the
/// reason the first entry below is advice rather than a defect.
pub const RFC_9457_1: SpecRef = SpecRef {
    spec: "RFC 9457",
    section: Some("1"),
    url: "https://www.rfc-editor.org/rfc/rfc9457.html#section-1",
    note: "Which status codes problem details suit, and the two sentences saying an application-specific format is often the better answer — between them the reason this finding is advice and not a defect",
};

/// The problem details JSON object, and the media type that identifies it.
pub const RFC_9457_3: SpecRef = SpecRef {
    spec: "RFC 9457",
    section: Some("3"),
    url: "https://www.rfc-editor.org/rfc/rfc9457.html#section-3",
    note: "The problem details JSON object and the media type that identifies it; §3.1 and §3.1.1 are where every member is made optional and `type` is given a value for its own absence",
};

/// What a JSON text is — the measure for content that is empty or does not
/// parse.
pub const RFC_8259_2: SpecRef = SpecRef {
    spec: "RFC 8259",
    section: Some("2"),
    url: "https://www.rfc-editor.org/rfc/rfc8259.html#section-2",
    note: "What a JSON text is — the measure for content that is empty or does not parse; §8.1 adds the UTF-8 requirement the parser also enforces",
};

/// The members of a problem details object, and the JSON type each one is.
pub const RFC_9457_3_1: SpecRef = SpecRef {
    spec: "RFC 9457",
    section: Some("3.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9457.html#section-3.1",
    note: "Members of a Problem Details Object — the five members, the JSON type each is defined as, and the sentence that has a recipient ignore a member whose value is not that type",
};

/// The `status` member, and the status code the response has to carry beside it.
pub const RFC_9457_3_1_2: SpecRef = SpecRef {
    spec: "RFC 9457",
    section: Some("3.1.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9457.html#section-3.1.2",
    note: "The \"status\" member — a JSON number indicating the status code, which the generator MUST also use in the actual HTTP response",
};

/// `about:blank`, the registered problem type for a problem with nothing to say
/// beyond its status code, and what its title should be.
pub const RFC_9457_4_2_1: SpecRef = SpecRef {
    spec: "RFC 9457",
    section: Some("4.2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9457.html#section-4.2.1",
    note: "`about:blank`, the registered problem type for a problem with no semantics beyond the status code — the sentence saying an object carrying no explicit `type` implicitly uses it, which is why an empty object is conforming, and the SHOULD that its title be the status code's recommended phrase",
};

/// Defining a problem type, and the names its extension members should have.
pub const RFC_9457_4: SpecRef = SpecRef {
    spec: "RFC 9457",
    section: Some("4"),
    url: "https://www.rfc-editor.org/rfc/rfc9457.html#section-4",
    note: "Defining New Problem Types — what a definition documents, and the three SHOULDs on the name of an extension member it adds: a letter first, then letters, digits and \"_\", three characters or more",
};

/// The `instance` member, and the full path a relative one should carry.
pub const RFC_9457_3_1_5: SpecRef = SpecRef {
    spec: "RFC 9457",
    section: Some("3.1.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9457.html#section-3.1.5",
    note: "The \"instance\" member — a URI reference, resolved against the document's base URI when relative, and RECOMMENDED absolute or, when relative, carrying the full path; § 3.1.1 says the same of \"type\"",
};

/// The `title` member, and the sentence keeping it one per problem type.
pub const RFC_9457_3_1_3: SpecRef = SpecRef {
    spec: "RFC 9457",
    section: Some("3.1.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9457.html#section-3.1.3",
    note: "The \"title\" member — a short summary of the problem type, which SHOULD NOT change from occurrence to occurrence of the problem except for localization",
};

defects! {
    /// A `4xx` or `5xx` whose `Content-Type` is one of the three generic JSON
    /// or XML media types, where problem details would say something machine
    /// readable about the error.
    ///
    /// **`info`, and it is the whole shape of this entry.** No document
    /// requires the format; RFC 9457 says twice that a sender with an error
    /// format of its own should keep it, so a subtype ending in `+json` or
    /// `+xml` is never this finding. What is left once those exemptions are
    /// honoured is the case the document was written for — an application with
    /// no error format at all — and saying so is advice.
    ///
    /// `_missing` rather than `_empty`: nothing was written badly, something
    /// was never written.
    ///
    // cite(RFC 9457 § 1): "This specification's aim is to define common error formats for applications that need one so that they aren't required to define their own or, worse, tempted to redefine the semantics of existing HTTP status codes."
    PROBLEM_DETAILS_MISSING = {
        id: "problem_details_missing",
        title: "An error response carries a generic media type and no error format",
        message: "",
        default_severity: Severity::Info,
        spec: &[RFC_9457_1],
    }

    /// A response declaring `application/problem+json` and carrying no content.
    ///
    /// **One entry, three pieces of evidence**: captured bytes of length zero,
    /// a capture that counted zero content octets, and a declared
    /// `Content-Length: 0` with nothing overriding it. Which of them answered
    /// is a fact about the record, not about the message — same sender, same
    /// repair — so the id is one and the message names the evidence.
    ///
    /// A content coding does not except it: a coded representation of nothing
    /// is still nothing.
    ///
    /// `warn`, and no strength, on the subject paragraph's line: the message
    /// names a format its content is not, a contradiction where the `info`
    /// entry beside these is advice. No sentence states the sender's half as a
    /// requirement.
    ///
    // cite(RFC 8259 § 2): "A JSON text is a serialized value."
    PROBLEM_DETAILS_EMPTY = {
        id: "problem_details_empty",
        title: "A response labelled as problem details carries no content",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_8259_2],
    }

    /// Content labelled `application/problem+json` that does not parse as JSON
    /// at all — including octets that are not UTF-8, which the same document
    /// requires of any JSON text exchanged outside a closed ecosystem.
    ///
    /// Separate from the entry below because the recipient fails at a different
    /// step and the sender fixes a different thing: here a serializer emitted
    /// something that is not a JSON document, there it emitted the wrong JSON
    /// value.
    ///
    /// `warn`, and no strength, on the subject paragraph's line: the message
    /// names a format its content is not, a contradiction where the `info`
    /// entry beside these is advice. No sentence states the sender's half as a
    /// requirement.
    ///
    // cite(RFC 8259 § 2): "A JSON text is a serialized value."
    PROBLEM_DETAILS_MALFORMED = {
        id: "problem_details_malformed",
        title: "Content labelled as problem details is not a JSON document",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_8259_2],
    }

    /// Well-formed JSON that is not an object: an array, a string, a number, a
    /// boolean, `null`.
    ///
    /// `_invalid` and not `_malformed`, on this catalogue's usual line: the
    /// content derives perfectly well from JSON's grammar, and what refuses it
    /// is the format the media type names on top of that grammar.
    ///
    /// **An object of no members is not this finding.** Every member is
    /// optional and an absent `type` is defined to mean `about:blank`, so `{}`
    /// is a conforming problem details object saying the problem has no
    /// semantics beyond the status code.
    ///
    /// `warn`, and no strength, on the subject paragraph's line: the message
    /// names a format its content is not, a contradiction where the `info`
    /// entry beside these is advice. No sentence states the sender's half as a
    /// requirement.
    ///
    // cite(RFC 9457 § 3): "The canonical model for problem details is a JSON [JSON] object."
    PROBLEM_DETAILS_INVALID = {
        id: "problem_details_invalid",
        title: "Content labelled as problem details is a JSON value other than an object",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9457_3],
    }

    /// A problem details object whose `status` member is a number other than
    /// the status code of the response carrying it.
    ///
    /// **Two statements of one status, and they disagree.** The member is
    /// advisory, and § 3.1.2 says why the response's own code must be the same
    /// one: generic HTTP software acts on the status line and never reads the
    /// object, so a `200` carrying `"status": 500` is a success to every cache,
    /// retry policy and monitor on the path, and an error only to the client
    /// that parses the body. Which of the two the sender meant is not in the
    /// message, so the finding names both.
    ///
    /// **A number only.** A `status` that is a string, a boolean or anything
    /// else is a member § 3.1 has the recipient ignore, so it states no status
    /// to disagree with, and it is `problem_details_member_invalid`'s instead.
    /// A number equal to the code with a zero fraction part, `404.0`, is the
    /// same number in RFC 8259's one number grammar, and is not reported.
    ///
    /// **The member records the generator's code even where an intermediary
    /// later changed the status**, which the section names as its use, and § 5
    /// names that as the other way the two can part. The response is still
    /// one whose two statements disagree, and the entry is the server's, the
    /// peer that sent it; the message says where else to look.
    ///
    // cite(RFC 9457 § 5): "Their relative precedence is not clear, since a disagreement might indicate that (for example) an intermediary has changed the HTTP status code in transit (e.g., by a proxy or cache)."
    // cite(RFC 9457 § 3.1.2): "Generators MUST use the same status code in the actual HTTP response, to assure that generic HTTP software that does not understand this format still behaves correctly."
    PROBLEM_DETAILS_STATUS_CONFLICTING = {
        id: "problem_details_status_conflicting",
        title: "A problem details status member names another status than the response's",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9457_3_1_2],
        strength: Strength::Must,
    }

    /// A member of a problem details object whose value is not the JSON type
    /// § 3.1 defines it as: `type`, `title`, `detail` or `instance` that is not
    /// a string, or `status` that is not a number.
    ///
    /// **A member every recipient is told to throw away.** § 3.1's MUST binds
    /// the recipient, which processes the object "as if the member had not
    /// been present"; what the sender wrote is a `title` or a `status` that
    /// reaches nobody. `warn` with the three entries above for the reason they
    /// are `warn`: the content contradicts the format its media type names,
    /// and no sentence states the sender's half as a requirement.
    ///
    /// **One entry for five members**: the definition is one sentence per
    /// member naming a type, the repair is the same, and the message names the
    /// member and the type it was written as. Extension members are the
    /// sender's own and have no type here to break.
    ///
    // cite(RFC 9457 § 3.1): "If a member's value type does not match the specified type, the member MUST be ignored -- i.e., processing will continue as if the member had not been present."
    // cite(RFC 9457 § 3.1.1): "The "type" member is a JSON string containing a URI reference [URI] that identifies the problem type."
    // cite(RFC 9457 § 3.1.2): "The "status" member is a JSON number indicating the HTTP status code ([HTTP], Section 15) generated by the origin server for this occurrence of the problem."
    // cite(RFC 9457 § 3.1.3): "The "title" member is a JSON string containing a short, human-readable summary of the problem type."
    // cite(RFC 9457 § 3.1.4): "The "detail" member is a JSON string containing a human-readable explanation specific to this occurrence of the problem."
    // cite(RFC 9457 § 3.1.5): "The "instance" member is a JSON string containing a URI reference that identifies the specific occurrence of the problem."
    PROBLEM_DETAILS_MEMBER_INVALID = {
        id: "problem_details_member_invalid",
        title: "A problem details member is not the JSON type its definition names",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9457_3_1],
    }

    /// A problem of type `about:blank` — written, implied by a missing `type`,
    /// or implied by one § 3.1 has the recipient ignore — whose `title` is not
    /// the phrase recommended for the response's status code.
    ///
    /// **The type says there is nothing to say beyond the status, and the
    /// title says something.** `about:blank` means the problem "has no
    /// additional semantics beyond that of the HTTP status code", and an object
    /// with no `type` is that type. A title of its own — `"Validation
    /// failed"` on a `422` — names a kind of problem the object never
    /// identifies, so a client keying on the type cannot tell it from any
    /// other `422`. The repair is either: title it with the phrase, or name the
    /// problem type the title describes.
    ///
    /// **The phrase is the status code registry's, or one an earlier
    /// specification recommended for the same code** — `Unprocessable Entity`
    /// for `422`, `Payload Too Large` for `413` — compared without regard to
    /// case. A code the registry gives no phrase (unassigned, or `(Unused)`) is
    /// not read.
    ///
    /// **A localized title is allowed, and a translation cannot be told from
    /// a title of the sender's own**, so a response whose `Content-Language`
    /// names no English language is not read. One that names English, or none
    /// at all, is.
    ///
    // cite(RFC 9457 § 4.2.1): "When "about:blank" is used, the title SHOULD be the same as the recommended HTTP status phrase for that code (e.g., "Not Found" for 404, and so on), although it MAY be localized to suit client preferences (expressed with the Accept-Language request header)."
    // cite(RFC 9457 § 4.2.1): "Consequently, any problem details object not carrying an explicit "type" member implicitly uses this URI."
    PROBLEM_DETAILS_TITLE_CONFLICTING = {
        id: "problem_details_title_conflicting",
        title: "An about:blank problem is titled with something other than its status code's phrase",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9457_4_2_1],
        strength: Strength::Should,
    }

    /// A `type` or `instance` member written as a relative reference that does
    /// not carry the full path: `"out-of-credit"`, `"msgs/abc"`,
    /// `"../probs/x"`.
    ///
    /// **One string, a different identifier at every resource.** A relative
    /// reference is resolved against the document's base URI, so the same
    /// `"example-problem"` sent by `/foo/bar/123` and by `/widget/456` names two
    /// problem types, and a client keying on the type sees two problems where
    /// the API meant one. The section's own example is that case. A reference
    /// with a scheme (`https:`, `tag:`, `urn:`), one starting with `/`, or a
    /// network-path reference (`//host/...`) carries its path whatever the base.
    ///
    // cite(RFC 9457 § 3.1.1): "As a result, it is RECOMMENDED that absolute URIs be used in "type" when possible and that when relative URIs are used, they include the full path (e.g., "/types/123")."
    // cite(RFC 9457 § 3.1.5): "As a result, it is RECOMMENDED that absolute URIs be used in "instance" when possible, and that when relative URIs are used, they include the full path (e.g., "/instances/123")."
    PROBLEM_DETAILS_RELATIVE_REFERENCE_INVALID = {
        id: "problem_details_relative_reference_invalid",
        title: "A problem details type or instance is a relative reference without its full path",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9457_3_1_5],
        strength: Strength::Should,
    }

    /// An extension member whose name does not start with a letter, holds a
    /// character other than a letter, a digit or `_`, or is shorter than three
    /// characters: `"trace-id"`, `"id"`, `"_links"`, `"@context"`.
    ///
    /// **Named so it can be written in a format other than JSON.** The
    /// section gives the reason with the rule: RFC 9457's XML serialization
    /// writes each member as an element, and the format's other
    /// serializations are expected to do the same, so a name an element
    /// cannot carry is one the problem type cannot be sent in either. The
    /// sentence binds the problem type's definition, and the name on the wire
    /// is what that definition wrote; the server sending it is the one that can
    /// rename it.
    ///
    /// **One finding per name**, naming each condition it breaks. The five
    /// members § 3.1 defines are not extensions and are not read here.
    ///
    // cite(RFC 9457 § 4): "If such additional members are defined, their names SHOULD start with a letter (ALPHA, as per [ABNF], Appendix B.1) and SHOULD comprise characters from ALPHA, DIGIT ([ABNF], Appendix B.1), and "_" (so that it can be serialized in formats other than JSON), and they SHOULD be three characters or longer."
    PROBLEM_DETAILS_EXTENSION_NAME_INVALID = {
        id: "problem_details_extension_name_invalid",
        title: "A problem details extension member's name is not letters, digits and \"_\", from a letter, three or more long",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9457_4],
        strength: Strength::Should,
    }

    /// A problem type titled one way in this response and another way in an
    /// earlier response on the same origin, in the same language.
    ///
    /// **The title summarizes the type, and the detail the occurrence.** A
    /// title carrying the occurrence — `"User 12 not found"`, then `"User 13
    /// not found"` — is the `detail` member written in the wrong place: the
    /// title is what a reader who cannot resolve the type sees as its name,
    /// and a name that changes with every occurrence names nothing.
    ///
    /// **Only a type both responses identify the same way is compared**: one
    /// with a scheme, or a path from the root, which two resources on one
    /// origin resolve alike. `about:blank` is left out, because its title is
    /// its status's phrase and changes with the status, which is
    /// `problem_details_title_conflicting`'s. Two responses whose
    /// `Content-Language` differs may be one title localized, and are not
    /// compared.
    ///
    // cite(RFC 9457 § 3.1.3): "It SHOULD NOT change from occurrence to occurrence of the problem, except for localization (e.g., using proactive content negotiation; see [HTTP], Section 12.1)."
    PROBLEM_DETAILS_TYPE_TITLE_CONFLICTING = {
        id: "problem_details_type_title_conflicting",
        title: "A problem type is titled differently from one occurrence to the next",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9457_3_1_3],
        strength: Strength::Should,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The advisory entry sits below the four that report a message
    /// contradicting itself, and the one a MUST states sits above the rest —
    /// the only ranking this subject makes, and the document is what makes it.
    #[test]
    fn the_entry_no_sentence_supports_ranks_below_the_contradictions() {
        for def in [
            &PROBLEM_DETAILS_EMPTY,
            &PROBLEM_DETAILS_MALFORMED,
            &PROBLEM_DETAILS_INVALID,
            &PROBLEM_DETAILS_MEMBER_INVALID,
            &PROBLEM_DETAILS_TITLE_CONFLICTING,
            &PROBLEM_DETAILS_RELATIVE_REFERENCE_INVALID,
            &PROBLEM_DETAILS_EXTENSION_NAME_INVALID,
            &PROBLEM_DETAILS_TYPE_TITLE_CONFLICTING,
        ] {
            assert!(
                PROBLEM_DETAILS_MISSING.default_severity < def.default_severity,
                "{}",
                def.id
            );
            assert!(
                def.default_severity < PROBLEM_DETAILS_STATUS_CONFLICTING.default_severity,
                "{}",
                def.id
            );
        }
    }

    /// Every entry names the media type that arrived, the shape the content
    /// turned out to be, or the member and its value, so none carries its own
    /// message.
    #[test]
    fn every_entry_leaves_its_message_to_the_site() {
        for def in [
            &PROBLEM_DETAILS_MISSING,
            &PROBLEM_DETAILS_EMPTY,
            &PROBLEM_DETAILS_MALFORMED,
            &PROBLEM_DETAILS_INVALID,
            &PROBLEM_DETAILS_STATUS_CONFLICTING,
            &PROBLEM_DETAILS_MEMBER_INVALID,
            &PROBLEM_DETAILS_TITLE_CONFLICTING,
            &PROBLEM_DETAILS_RELATIVE_REFERENCE_INVALID,
            &PROBLEM_DETAILS_EXTENSION_NAME_INVALID,
            &PROBLEM_DETAILS_TYPE_TITLE_CONFLICTING,
        ] {
            assert!(def.message.is_empty(), "{}", def.id);
        }
    }
}
