// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Content-Type` defects — the field that says what the content is, and the
//! parameter that says how to read it.
//!
//! The subject is the *field*, not the production: what a value derives from
//! is [`media_type`](crate::violations::media_type)'s and what a `charset`
//! names is [`charset`](crate::violations::charset)'s. Both entries here are
//! about something not being written at all.
//!
//! **They rank apart because the documents do.** § 8.3 asks for the field with
//! a SHOULD and then spends two sentences on what a recipient does without it
//! — assume `application/octet-stream`, or sniff, which the same section calls
//! a security risk. § 8.3.2 says what a `charset` is *for* and asks for
//! nothing, so the parameter's absence is this crate's policy and is ranked as
//! one.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// Content-Type: the SHOULD, the exception that excuses a sender who does not
/// know the type, and what a recipient does when the field is not there.
/// The `text/markdown` registration: its required `charset`.
pub const RFC_7763_2: SpecRef = SpecRef {
    spec: "RFC 7763",
    section: Some("2"),
    url: "https://www.rfc-editor.org/rfc/rfc7763.html#section-2",
    note: "Markdown Media Type Registration Application — charset is REQUIRED, with no default",
};

/// iCalendar's character set: the `charset` a MIME transport must carry.
/// Where a `security.txt` file lives and how it is served: over `https`, as
/// `text/plain` with `charset=utf-8`.
pub const RFC_9116_3: SpecRef = SpecRef {
    spec: "RFC 9116",
    section: Some("3"),
    url: "https://www.rfc-editor.org/rfc/rfc9116.html#section-3",
    note: "Location of the security.txt File — under `/.well-known/`, accessed over `https`, with a Content-Type of `text/plain` and the charset parameter set to `utf-8`",
};

pub const RFC_5545_3_1_4: SpecRef = SpecRef {
    spec: "RFC 5545",
    section: Some("3.1.4"),
    url: "https://www.rfc-editor.org/rfc/rfc5545.html#section-3.1.4",
    note: "Character Set — the charset Content-Type parameter MUST be used in MIME transports",
};

pub const RFC_9110_8_3: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("8.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3",
    note: "Content-Type — the SHOULD, the exception that excuses a sender who does not know the type, the recipient's two fallbacks, and what sniffing costs",
};

/// Charset: what the parameter is for, and the fact that no sentence asks for
/// it.
pub const RFC_9110_8_3_2: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("8.3.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3.2",
    note: "What `charset` is for. Note it mandates nothing: no requirement to send the parameter exists, so reporting its absence is this crate's policy",
};

/// The step that refuses a script or stylesheet load a type under `nosniff`.
pub const FETCH_3_6_1: SpecRef = SpecRef {
    spec: "Fetch",
    section: Some("3.6.1"),
    url: "https://fetch.spec.whatwg.org/#should-response-to-request-be-blocked-due-to-nosniff?",
    note: "Should response to request be blocked due to nosniff? — a script-like destination refused anything but a JavaScript MIME type, a style destination anything but `text/css`",
};

/// The step that refuses a script load an audio, image, video or CSV type.
pub const FETCH_2_10: SpecRef = SpecRef {
    spec: "Fetch",
    section: Some("2.10"),
    url: "https://fetch.spec.whatwg.org/#should-response-to-request-be-blocked-due-to-mime-type?",
    note: "Should response to request be blocked due to its MIME type? — a script-like destination refused `audio/*`, `image/*`, `video/*` and `text/csv`",
};

defects! {
    /// A message carrying content and no `Content-Type`.
    ///
    /// **The exception is in the sentence and this entry cannot see it**: the
    /// SHOULD excuses a sender whose intended media type is unknown to it,
    /// which nothing on the wire records. So the finding is made anyway and
    /// the sender is the one who knows whether the excuse applies.
    ///
    /// **Either sender.** The sentence says "a sender", so a client enclosing
    /// content owes the field as a server does, and each finding names the
    /// one that sent the message.
    ///
    /// `warn`, and the same section is the argument: a recipient with no field
    /// to read may assume `application/octet-stream` or examine the data, and
    /// § 8.3 calls that second option a risk of drawing incorrect conclusions
    /// that can expose a user to privilege escalation. What is left out is not
    /// a label, it is the decision about how the bytes are read.
    ///
    // cite(RFC 9110 § 8.3): "A sender that generates a message containing content SHOULD generate a Content-Type header field in that message unless the intended media type of the enclosed representation is unknown to the sender."
    CONTENT_TYPE_MISSING = {
        id: "content_type_missing",
        title: "A message carries content and does not say what it is",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_8_3],
        strength: Strength::Should,
    }

    /// A `text/*` media type written with no `charset` parameter.
    ///
    /// **No sentence asks for it, and the entry says so.** § 8.3.2 explains
    /// what `charset` is for and requires nothing, so this is a policy of this
    /// crate's — the same footing `problem_details_missing` is on, and ranked
    /// the same way. The nearest thing to a requirement is HTML's, and it is a
    /// disjunction this field is one arm of: a page may declare its encoding
    /// with a byte order mark or a `<meta charset>` instead, and a header reader
    /// sees neither, so the finding names both rather than claiming the page
    /// declares nothing. The JavaScript types are left out, since RFC 9239 §4
    /// makes the parameter optional on them in as many words.
    ///
    /// `info`.
    ///
    /// The sentence is formatted at the site, naming the `Content-Type` value
    /// that drew it.
    ///
    // cite(RFC 9110 § 8.3.2): "HTTP uses "charset" names to indicate or negotiate the character encoding scheme"
    CONTENT_TYPE_CHARSET_MISSING = {
        id: "content_type_charset_missing",
        title: "A text media type does not say which character encoding it used",
        message: "",
        default_severity: Severity::Info,
        spec: &[RFC_9110_8_3_2],
    }

    /// A `text/markdown` with no `charset`.
    ///
    /// Most `text/*` registrations leave the parameter optional, and
    /// `content_type_charset_missing` is this crate's policy for them. This
    /// registration requires it, with no default, so a recipient has nothing
    /// to decode by but a guess.
    ///
    /// `error`, from the registration's REQUIRED.
    ///
    // cite(RFC 7763 § 2): "Per Section 4.2.1 of [RFC6838], charset is REQUIRED."
    CONTENT_TYPE_MARKDOWN_CHARSET_MISSING = {
        id: "content_type_markdown_charset_missing",
        title: "A text/markdown response names no charset, which its registration requires",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_7763_2],
        strength: Strength::Must,
    }

    /// A `text/calendar` with no `charset`.
    ///
    /// iCalendar's default is UTF-8, and its § 3.1.4 still has the parameter
    /// carried in every MIME transport, which an HTTP response is.
    ///
    /// `error`, from the MUST.
    ///
    // cite(RFC 5545 § 3.1.4): "The "charset" Content-Type parameter MUST be used in MIME transports to specify the charset being used."
    CONTENT_TYPE_CALENDAR_CHARSET_MISSING = {
        id: "content_type_calendar_charset_missing",
        title: "A text/calendar response names no charset, which iCalendar requires in MIME transports",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_5545_3_1_4],
        strength: Strength::Must,
    }

    /// A `security.txt` served as `text/plain` with no `charset`.
    ///
    /// The type's registration leaves the parameter optional and
    /// `content_type_charset_missing` is this crate's policy for it; RFC 9116
    /// requires it of this one file, so the response at the path the document
    /// fixes (and the legacy top-level one it mentions) is asked under an
    /// entry of its own. Only a 2xx is a served file: a 404 at the path is the
    /// absence of one, and its page is the general policy's.
    ///
    /// **Only the absence.** § 3 also asks for the type to be `text/plain`
    /// and the value to be `utf-8`; a file served as another type, or with
    /// another charset, is a different reading this entry does not make.
    ///
    /// `error`, from the MUST. The cost is the general entry's: a recipient
    /// with no parameter decodes `text/plain` by a default of its own, and
    /// RFC 2046's is US-ASCII, so a contact or policy line holding a non-ASCII
    /// name is misread.
    ///
    // cite(RFC 9116 § 3): "It MUST have a Content-Type of "text/plain" with the default charset parameter set to "utf-8" (as per Section 4.1.3 of [RFC2046])."
    CONTENT_TYPE_SECURITY_TXT_CHARSET_MISSING = {
        id: "content_type_security_txt_charset_missing",
        title: "A security.txt is served as text/plain with no charset, which RFC 9116 requires to be utf-8",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9116_3],
        strength: Strength::Must,
    }

    /// A response to a script or stylesheet load from its own site, whose type
    /// Fetch refuses to that load: under `nosniff`, a script-like destination
    /// anything but a JavaScript MIME type and a stylesheet anything but
    /// `text/css`; with or without it, a script-like destination an audio,
    /// image or video type or `text/csv`. Main fetch turns the response into a
    /// network error, so the script never runs and the stylesheet never
    /// applies.
    ///
    /// **Same-origin and same-site loads only.** Refusing another site's page
    /// the response as script is what `nosniff` exists for: an API's JSON or a
    /// page's HTML loaded by a `<script>` elsewhere is refused by design, and
    /// nothing in the exchange tells that load from a third party's broken
    /// embed. A page of the response's own site loading it is not that attack,
    /// so the refusal there is the site's own load failing.
    ///
    /// **`_conflicting`**: the type and the destination disagree, and neither
    /// is wrong alone.
    ///
    /// `error`, with `cookie_domain_conflicting`'s reason: a response a user
    /// agent discards. The sentences bind the user agent, so the strength is
    /// unstated.
    ///
    // cite(Fetch § 3.6.1): "If destination is script-like and mimeType is failure or is not a JavaScript MIME type, then return blocked."
    // cite(Fetch § 2.10): "If destination is script-like and one of the following is true, then return blocked:"
    // cite(Fetch § 4.1): "If response is not a network error and any of the following returns blocked"
    CONTENT_TYPE_DESTINATION_CONFLICTING = {
        id: "content_type_destination_conflicting",
        title: "A script or stylesheet load is answered with a type it refuses",
        message: "",
        default_severity: Severity::Error,
        spec: &[FETCH_3_6_1, FETCH_2_10],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One absence is asked for by a SHOULD whose section then says what it
    /// costs a recipient; the other is asked for by nothing. That is the whole
    /// of the ranking.
    #[test]
    fn the_absence_a_sentence_asks_about_outranks_the_one_it_does_not() {
        assert!(
            CONTENT_TYPE_CHARSET_MISSING.default_severity < CONTENT_TYPE_MISSING.default_severity
        );
    }
}
