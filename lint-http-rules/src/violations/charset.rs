// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `charset` defects — the name that says which character encoding scheme a
//! textual representation was written in.
//!
//! A charset name is not a production of its own in RFC 9110: § 8.3.2 says it
//! appears *"either in parameters (Content-Type), or, for Accept-Encoding, in
//! the form of a plain token"*, so the carrier's grammar has already been
//! measured by the time these entries are reached — a `parameter` that is
//! missing its `=`, a `quoted-string` that never closes, an octet no `token`
//! admits, all answer under those subjects. **What is left is the name.**
//!
//! Which is exactly the distinction the empty entry below exists for, and it
//! was written down in `charset_registered` before there was anywhere to put
//! it: `charset=""` is a *well-formed* `parameter` whose value is a
//! *well-formed* `quoted-string`, and the thing that is empty is the charset
//! name inside it. Under § 5.6.6 nothing is wrong; under § 8.3.2 the
//! representation states no encoding at all.
//!
//! The third registry entry of the catalogue, after
//! [`auth_scheme_unregistered`](crate::violations::auth_scheme::AUTH_SCHEME_UNREGISTERED)
//! and
//! [`media_type_unregistered`](crate::violations::media_type::MEDIA_TYPE_UNREGISTERED),
//! and the same shape as both: an *ought to* addressed to whoever defines the
//! name, measured against the registry it names, as [`crate::registries`]
//! carries it.

use crate::lint::{Severity, Strength};
use crate::rules::SpecRef;
use crate::violations::defects;

/// Where a charset name appears, how it is matched, and the registry it ought
/// to be in.
pub const RFC_9110_8_3_2: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("8.3.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3.2",
    note: "Charset: what the parameter means, that names are matched case-insensitively, and the \"ought to be registered\" guidance that motivates this rule — guidance, not a requirement, and not something this rule verifies",
};

/// The table a user agent decodes a charset label by: every encoding, and the
/// labels that get it.
pub const ENCODING_4_2: SpecRef = SpecRef {
    spec: "Encoding",
    section: Some("4.2"),
    url: "https://encoding.spec.whatwg.org/#names-and-labels",
    note: "Names and labels — the table of encodings and the labels user agents must support, and the algorithm that gets an encoding from a label",
};

/// The JavaScript types' own rule for the parameter: a registered name, and
/// only a classic script reads it.
pub const RFC_9239_4_1: SpecRef = SpecRef {
    spec: "RFC 9239",
    section: Some("4.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9239.html#section-4.1",
    note: "Charset Parameter: on a JavaScript type the value MUST be a registered charset, and it is read only for a Script goal source, a Module goal source being UTF-8 whatever it says",
};

/// The JavaScript types' encoding: UTF-8 asked of a classic script and
/// required of a module.
pub const RFC_9239_4: SpecRef = SpecRef {
    spec: "RFC 9239",
    section: Some("4"),
    url: "https://www.rfc-editor.org/rfc/rfc9239.html#section-4",
    note: "Encoding: a Source goal source SHOULD be UTF-8 and other schemes are discouraged, a Module goal source MUST be, and the charset parameter is optional",
};

/// An HTML page's encoding declaration, of which `Content-Type` is one.
pub const HTML_SEMANTICS_4_2_5_4: SpecRef = SpecRef {
    spec: "HTML Semantics",
    section: Some("4.2.5.4"),
    url: "https://html.spec.whatwg.org/multipage/semantics.html#charset",
    note: "Specifying the document's character encoding: a declaration, where there is one, names \"utf-8\", and the page is UTF-8 whether or not there is one",
};

/// HTML's definition of `text/event-stream`, written as a registration
/// template IANA has not entered.
pub const HTML_IANA_17_7: SpecRef = SpecRef {
    spec: "HTML IANA",
    section: Some("17.7"),
    url: "https://html.spec.whatwg.org/multipage/iana.html#text/event-stream",
    note: "text/event-stream: the charset parameter may be provided, its value must be \"utf-8\", and it serves no purpose",
};

/// vCard's charset.
pub const RFC_6350_3_1: SpecRef = SpecRef {
    spec: "RFC 6350",
    section: Some("3.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6350.html#section-3.1",
    note: "Charset: a vCard is UTF-8, there is no way to override this, and any other value of the charset parameter is invalid",
};

defects! {
    /// A charset parameter carrying no name: `charset=""`. The parameter is
    /// there, the quoting is closed, and the representation still says nothing
    /// about how its characters are encoded — which is worse than omitting the
    /// parameter, because a recipient reading the field sees an answer.
    ///
    /// `warn`, and no strength: § 8.3.2 says where charset names appear and
    /// states no keyword. The representation is still delivered, and what is
    /// lost is the one fact the parameter exists to give.
    ///
    // cite(RFC 9110 § 8.3.2): "In the fields defined by this document, charset names appear either in parameters (Content-Type), or, for Accept-Encoding, in the form of a plain token."
    CHARSET_EMPTY = {
        id: "charset_empty",
        title: "Charset parameter carries no name",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_8_3_2],
    }

    /// A charset name the IANA Character Sets registry does not hold, under any
    /// of its names or aliases. Matched case-insensitively, because that is how
    /// § 8.3.2 says charset names are matched.
    ///
    /// **Measured against the registry**, as the snapshot in
    /// [`crate::registries`] carries it, with what the operator's `allowed`
    /// list adds. A three-name list stood in for it before, on the argument
    /// that a snapshot is stale the day it is written; a stale snapshot misses
    /// the names registered since, and the list missed `Shift_JIS`,
    /// `windows-1252` and every other name the registry held.
    ///
    /// `warn`. The consequence of an unknown name is a recipient guessing at
    /// the encoding, which is a decoding risk rather than a malformed message.
    /// That holds for a name no table a recipient decodes by knows, and for
    /// any name a server reads; a name the Encoding Standard labels, in a
    /// response a user agent decodes, is [`CHARSET_LABEL_UNREGISTERED`]; and
    /// a name on a JavaScript type, whose registration binds it harder, is
    /// [`JAVASCRIPT_CHARSET_UNREGISTERED`].
    ///
    // cite(RFC 9110 § 8.3.2): "Charset names ought to be registered in the IANA "Character Sets" registry (<https://www.iana.org/assignments/character-sets>) according to the procedures defined in Section 2 of [RFC2978]."
    CHARSET_UNREGISTERED = {
        id: "charset_unregistered",
        title: "A charset name is not in the IANA registry",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_8_3_2],
    }

    /// A response's charset name the IANA registry does not hold, which the
    /// Encoding Standard labels: `charset=utf8`. Still a name § 8.3.2 says
    /// ought to be registered, and still the one the operator corrects, to
    /// the encoding's registered name.
    ///
    /// **`info`, because the recipient does not guess.** A user agent gets
    /// the encoding from its label by the Encoding Standard's table, which
    /// every browser implements, so `utf8` is decoded as UTF-8 and `ascii` as
    /// windows-1252 with no guessing at all; the harm
    /// [`CHARSET_UNREGISTERED`] argues its `warn` from does not happen.
    /// Only a response: a request's `Content-Type` and an `Accept-Charset`
    /// are read by a server, which the table does not bind. A label that gets
    /// the replacement encoding is not here either, since a user agent
    /// decodes none of the content behind it. Nor is a JavaScript type's,
    /// which is [`JAVASCRIPT_CHARSET_UNREGISTERED`].
    ///
    /// Stating no strength, though the Encoding Standard's sentence below
    /// carries a keyword: its "must" binds the user agent, which is the reason
    /// the label does no harm, and § 8.3.2's "ought to", the one sentence
    /// binding the sender, is no keyword.
    ///
    // cite(RFC 9110 § 8.3.2): "Charset names ought to be registered in the IANA "Character Sets" registry (<https://www.iana.org/assignments/character-sets>) according to the procedures defined in Section 2 of [RFC2978]."
    // cite(Encoding § 4.2): "The table below lists all encodings and their labels user agents must support."
    CHARSET_LABEL_UNREGISTERED = {
        id: "charset_label_unregistered",
        title: "A charset label the Encoding Standard reads is not in the IANA registry",
        message: "",
        default_severity: Severity::Info,
        spec: &[RFC_9110_8_3_2, ENCODING_4_2],
    }

    /// A JavaScript response's charset name the IANA registry does not hold:
    /// `text/javascript; charset=utf8`.
    ///
    /// **RFC 9239 says more than § 8.3.2 does**, and says it of exactly these
    /// types: where HTTP has a name that *ought to* be registered, the
    /// JavaScript registrations make a registered name the only one the
    /// parameter may carry. So on these types this entry stands where
    /// [`CHARSET_UNREGISTERED`] and [`CHARSET_LABEL_UNREGISTERED`] stand on
    /// every other, in either direction, and the one name is reported once.
    /// The registry is read as those two read it, aliases included and the
    /// operator's `allowed` list added to it.
    ///
    /// `error`, off the keyword. A label the Encoding Standard reads is still
    /// decoded without guessing — `utf8` as UTF-8 — and the sentence says so;
    /// what it does not do is soften the MUST, which binds whoever labelled
    /// the script and holds whether or not a browser copes.
    ///
    // cite(RFC 9239 § 4.1): "If present, the value of the charset parameter MUST be a registered charset [CHARSETS] and is considered valid if it matches the mime-charset production defined in Section 2.3 of [RFC2978]."
    JAVASCRIPT_CHARSET_UNREGISTERED = {
        id: "javascript_charset_unregistered",
        title: "A JavaScript type's charset is not a registered charset",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9239_4_1],
        strength: Strength::Must,
    }

    /// A JavaScript type labelled with a charset naming an encoding other than
    /// UTF-8: `text/javascript; charset=ISO-8859-1`.
    ///
    /// **The label is what a header reader has, and it is what a user agent
    /// decodes a classic script by.** RFC 9239 § 4.2 reads the parameter
    /// before it assumes UTF-8, so a script labelled ISO-8859-1 is decoded as
    /// the encoding the label names unless it opens with a byte order mark. The
    /// entry claims the label and not the octets, which a header reader cannot
    /// see: a script that is pure ASCII decodes the same either way, and still
    /// says it is not UTF-8. A module script is decoded as UTF-8 whatever the
    /// label says, and nothing in the header says which of the two this is, so
    /// the sentence the label breaks for certain is the one about a classic
    /// script.
    ///
    /// **Only a name that names an encoding.** `utf8` is UTF-8 by the Encoding
    /// Standard's table, and a name no table knows says nothing about which
    /// encoding it is; both are § 4.1's registry finding,
    /// [`JAVASCRIPT_CHARSET_UNREGISTERED`], and not this one.
    ///
    /// `warn`: the SHOULD is the sender's, and it is the label's own claim
    /// that the sender did not follow it.
    ///
    // cite(RFC 9239 § 4): "Source goal sources SHOULD be encoded as UTF-8; other character encoding schemes MAY be supported but are discouraged."
    JAVASCRIPT_CHARSET_FORBIDDEN = {
        id: "javascript_charset_forbidden",
        title: "A JavaScript type is labelled with an encoding other than UTF-8",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9239_4],
        strength: Strength::Should,
    }

    /// An HTML page labelled with any charset but `utf-8`:
    /// `text/html; charset=iso-8859-1`.
    ///
    /// HTML has a page's encoding declaration, where it has one, name
    /// `utf-8`, and has the page be UTF-8 whether it has one or not.
    /// `Content-Type` is one of the three places the declaration may be made,
    /// and the only one a header reader sees, so a label naming anything else
    /// is a declaration HTML refuses. The match is against "utf-8" alone,
    /// without regard to case, so `utf8` is refused too: it is a label the
    /// Encoding Standard reads as UTF-8, and the sentence says so, but it is
    /// not the label HTML names.
    ///
    /// `error`, off the keyword: HTML binds the page, and a page served under
    /// this label is decoded by it, ahead of anything the markup says, unless
    /// it opens with a byte order mark.
    ///
    // cite(HTML Semantics § 4.2.5.4): "Those requirements necessitate that the document's character encoding declaration, if it exists, specifies an encoding label using an ASCII case-insensitive match for "utf-8"."
    // cite(HTML Semantics § 4.2.5.4): "Regardless of whether a character encoding declaration is present or not, the actual character encoding used to encode the document must be UTF-8."
    HTML_CHARSET_FORBIDDEN = {
        id: "html_charset_forbidden",
        title: "An HTML page is labelled with a charset other than utf-8",
        message: "",
        default_severity: Severity::Error,
        spec: &[HTML_SEMANTICS_4_2_5_4],
        strength: Strength::Must,
    }

    /// An event stream labelled with any charset but `utf-8`:
    /// `text/event-stream; charset=iso-8859-1`.
    ///
    /// HTML's definition of the type admits the parameter only for legacy
    /// servers and fixes its one value, and every stream is decoded as UTF-8 whatever it says.
    /// So a label naming anything else describes the stream wrongly to every
    /// reader of the field that is not an `EventSource`, and changes nothing
    /// for the one that is. Matched as charset names are, without regard to
    /// case, so `UTF-8` is the value and `utf8` is not.
    ///
    /// `error`, off the keyword: HTML's definition binds whoever labels the
    /// stream.
    ///
    /// **A definition, not a registration.** HTML writes the type as a
    /// registration template that IANA has not entered, so
    /// [`media_type_unregistered`](crate::violations::media_type) reports the
    /// type beside this entry, and the sentence names HTML's definition so the
    /// two do not disagree about the registry.
    ///
    // cite(HTML IANA § 17.7): "The parameter's value must be "utf-8"."
    // cite(HTML Server-Sent Events § 9.2.6): "Streams must be decoded using the UTF-8 decode algorithm."
    EVENT_STREAM_CHARSET_FORBIDDEN = {
        id: "event_stream_charset_forbidden",
        title: "An event stream is labelled with a charset other than utf-8",
        message: "",
        default_severity: Severity::Error,
        spec: &[HTML_IANA_17_7],
        strength: Strength::Must,
    }

    /// A vCard labelled with any charset but UTF-8:
    /// `text/vcard; charset=iso-8859-1`.
    ///
    /// RFC 6350 makes the charset UTF-8 with no way to override it, and calls
    /// any other value of the parameter invalid. Matched as charset names are,
    /// without regard to case.
    ///
    /// `error`: the sentence condemns the value rather than describing what a
    /// recipient does with it, and binds whoever writes the label. It states
    /// no keyword, so the strength is unstated and the level is this
    /// paragraph's.
    ///
    // cite(RFC 6350 § 3.1): "It is invalid to specify a value other than "UTF-8" in the "charset" MIME parameter (see Section 10.1)."
    VCARD_CHARSET_FORBIDDEN = {
        id: "vcard_charset_forbidden",
        title: "A vCard is labelled with a charset other than UTF-8",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_6350_3_1],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two entries that look like one finding. The empty name reaches its own
    /// id rather than `parameter_value_empty`, because `charset=""` has a
    /// perfectly good parameter value — the emptiness is one level in.
    #[test]
    fn the_empty_name_is_not_the_empty_parameter_value() {
        assert_eq!(CHARSET_EMPTY.id, "charset_empty");
        assert_ne!(CHARSET_EMPTY.id, "parameter_value_empty");
        assert_eq!(CHARSET_EMPTY.spec, [RFC_9110_8_3_2]);
        assert_eq!(CHARSET_UNREGISTERED.spec, [RFC_9110_8_3_2]);
    }
}
