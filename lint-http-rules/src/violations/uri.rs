// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! URI defects — the escapes, the scheme name and the host, wherever a field
//! carries a reference.
//!
//! A `%` obliges two hexadecimal digits wherever it is written, and this crate
//! reads escapes in a request target, a `Location`, a cookie `Path`, an
//! `Alt-Svc` parameter and a dozen other places. The sentence answering all of
//! them is the same one, so the defect is too: naming it after the field that
//! happened to carry it would give an operator one name per field for one
//! mistake.
//!
//! That is a correction to this campaign's first subject, made while the
//! catalogue was small enough for corrections to be free. `cookie_path` shipped
//! a `cookie_path_percent_encoding_malformed` of its own, which was the same
//! reasoning error the rule-shaped catalogue is being split to fix.
//!
//! The `uri_host_*` and `uri_port_*` entries are the same argument at the scale
//! it matters most. Seven rules in this tree measure a host and an optional
//! port through one helper — a `Host` field, an HTTP/2 `:authority`, a
//! `Forwarded` `host`, a `Warning` `warn-agent`, a `Referer` authority, a
//! request target and `X-Forwarded-Host` — and the fix an operator makes
//! for `user@host` is the same fix whichever of them reported it. The port owns
//! exactly one entry, because `port = *DIGIT` has exactly one way to fail; a
//! number too large for a socket is a different sentence and belongs to the
//! rule that can name the transport.

use crate::helpers::authority::{HostAndPortDefect, ReferenceAuthorityDefect, UriHostDefect};
use crate::helpers::origin::OriginDefect;
use crate::helpers::percent_encoding::PercentEncodingDefect;
use crate::helpers::scheme::SchemeNameDefect;
use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::origin::URL_4_1;
use crate::violations::request_target::RFC_3986_3_5;

/// Where a browser's URL parser reads a host that ends in a number: as an
/// IPv4 address, in decimal, octal or hexadecimal parts.
pub const URL_3_5: SpecRef = SpecRef {
    spec: "URL",
    section: Some("3.5"),
    url: "https://url.spec.whatwg.org/#host-parsing",
    note: "Host parsing — a host that ends in a number is parsed as an IPv4 address, whose parts may be octal or hexadecimal and fewer than four, and which fails past 255 per part or past four parts",
};
use crate::violations::{defects, ViolationDef};

/// The scheme name: one production, and the three ways a value is not it.
/// Read out of a `Referer`, a `Forwarded` `proto`, a `Link` target, an
/// `Alt-Svc` and an absolute-form request target, all through one helper.
pub const RFC_3986_3_1: SpecRef = SpecRef {
    spec: "RFC 3986",
    section: Some("3.1"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-3.1",
    note: "Scheme — `scheme = ALPHA *( ALPHA / DIGIT / \"+\" / \"-\" / \".\" )`, the name before the first colon",
};

/// The host, whose three alternatives are told apart by their brackets: an IP
/// literal wears them, and nothing else in the URI syntax does. Read out of a
/// `Host` field, a `:authority`, a `Forwarded` `host`, a `Via` `received-by`
/// and every authority this crate parses, all through one helper.
pub const RFC_3986_3_2_2: SpecRef = SpecRef {
    spec: "RFC 3986",
    section: Some("3.2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.2",
    note: "Host — `host = IP-literal / IPv4address / reg-name`, where the square brackets of the IP literal are the only ones the URI syntax admits anywhere",
};

/// The port, and the whole of what its production says: digits, any number of
/// them, none of them required.
pub const RFC_3986_3_2_1: SpecRef = SpecRef {
    spec: "RFC 3986",
    section: Some("3.2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.1",
    note: "User Information — `userinfo = *( unreserved / pct-encoded / sub-delims / \":\" )`, followed by the one `@` that delimits it from the host",
};

pub const RFC_3986_3_2_3: SpecRef = SpecRef {
    spec: "RFC 3986",
    section: Some("3.2.3"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.3",
    note: "Port — `port = *DIGIT`, which has no lower bound, no upper bound, and admits the empty string",
};

/// The `http` scheme's definition, and the one requirement it puts on a host
/// that the generic syntax does not: the identifier may not be empty. Shared
/// with its `https` twin below, which states the same sentence for the other
/// scheme HTTP mints identifiers in, and imported by every rule that declares
/// the entry — the two sections are the entry's, so they live here rather than
/// once per reader.
pub const RFC_9110_4_2_1: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("4.2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.1",
    note: "http URI Scheme — a TCP connection and no more, `http-URI = \"http\" \"://\" authority path-abempty [ \"?\" query ]`, the default port, and the MUST NOT against an empty host identifier with the recipient's MUST to reject one",
};

/// The userinfo subcomponent's place in the two schemes: deprecated, forbidden
/// to a sender in a target URI or a field value, and an error to a recipient.
pub const RFC_9110_4_2_4: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("4.2.4"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.4",
    note: "Deprecation of userinfo in http(s) URIs — a sender MUST NOT generate the subcomponent and its \"@\" in an http or https reference sent as a target URI or a field value, and a recipient SHOULD treat its presence as an error, since it is likely there to obscure the authority",
};

/// The `https` scheme's, differing from the above in the scheme name, the
/// default port and the security requirement — and stating the empty-host MUST
/// NOT in the same words. Its other half is read by `referer_uri_valid`, which
/// asks what a resource named by one was accessed over.
pub const RFC_9110_4_2_2: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("4.2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.2",
    note: "https URI Scheme — what \"secured\" means for a resource named by one and the client's MUST to secure its requests for it, the same shape as the http scheme with TLS and port 443, and the MUST NOT against an empty host identifier",
};

/// The alphabet, which is one set for the whole of a URI reference: a
/// `Referer`, a `Location`, a `Content-Location`, a `Link` target and a request
/// target all measure a character against it before any component rule sees
/// one.
pub const RFC_3986_2: SpecRef = SpecRef {
    spec: "RFC 3986",
    section: Some("2"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-2",
    note: "Characters — the limited set a URI is composed from, every other octet being percent-encoded before the reference is formed",
};

/// The triplet a `%` obliges, and the only sentence either percent defect here
/// needs.
pub const RFC_3986_2_1: SpecRef = SpecRef {
    spec: "RFC 3986",
    section: Some("2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc3986.html#section-2.1",
    note: "Percent-Encoding — `pct-encoded = \"%\" HEXDIG HEXDIG`, the two digits every `%` still owes",
};

defects! {
    /// A character no `URI-reference` is written with, wherever in the value it
    /// sits.
    ///
    /// The alphabet question is one question: every component rule of the
    /// generic syntax lists a subset of `unreserved` / `gen-delims` /
    /// `sub-delims` plus the `%` that opens a triplet, and nothing outside
    /// them, so a character outside the union is refused by every component at
    /// once and there is nothing for a per-component id to say. Whether a
    /// character sits where *its* component allows it is the component's
    /// question and a different defect — a square bracket past the authority
    /// is `uri_bracket_forbidden`, a bracket inside it the host's own.
    ///
    /// One entry, not a whitespace/control pair. The other subjects that split
    /// that way have two sentences doing the refusing; here § 2 draws one line
    /// and the fix is the same on either side of it — an octet whose character
    /// is outside the set is percent-encoded before the URI is formed, whether
    /// it was a SPACE, a `<` or a control octet.
    ///
    /// `error`, and `Grammar`, with `uri_host_character_forbidden`. It
    /// stood at `warn` while it was read as shared by fields that take the
    /// URI grammar on different terms. Read declarer by declarer, every field
    /// it is reported for holds a value its document hands to RFC 3986: by a
    /// production in its own ABNF, by naming a URI reference as RFC 3986
    /// defines it (a Reporting-Endpoints member, a Digest `domain`, a
    /// problem's `type`), or, for `X-Forwarded-Host`, through RFC 7239
    /// § 5.3's hand-off to `Host`'s ABNF. Each declarer already reports this subject's `Grammar` entries
    /// on that footing, so RFC 9110 § 2.2's sender MUST NOT reaches this one
    /// as it reaches them.
    ///
    // cite(RFC 3986 § 2): "A URI is composed from a limited set of characters consisting of digits, letters, and a few graphic symbols."
    // cite(RFC 3986 § 2, label: the unreserved characters): "unreserved  = ALPHA / DIGIT / "-" / "." / "_" / "~""
    URI_CHARACTER_FORBIDDEN = {
        id: "uri_character_forbidden",
        title: "Value holds a character no URI is written with",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_3986_2],
        strength: Strength::Grammar,
    }

    /// A `%` with fewer than two characters after it, because the value ended.
    /// Kept apart from the malformed triplet because the fix differs: this one
    /// is a value that was cut, most often by something that truncated it.
    ///
    // cite(RFC 3986 § 2.1): "pct-encoded = "%" HEXDIG HEXDIG"
    PERCENT_ENCODING_DIGITS_MISSING = {
        id: "percent_encoding_digits_missing",
        title: "Percent-encoding stops before its two hexadecimal digits",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_3986_2_1],
        strength: Strength::Grammar,
    }

    /// Two characters after the `%` that are not both `HEXDIG` — a literal
    /// percent that was never escaped, most often.
    ///
    // cite(RFC 3986 § 2.1): "pct-encoded = "%" HEXDIG HEXDIG"
    PERCENT_ENCODING_MALFORMED = {
        id: "percent_encoding_malformed",
        title: "Percent-encoding is not two hexadecimal digits",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_3986_2_1],
        strength: Strength::Grammar,
    }
    /// A value whose scheme candidate is empty — the colon with nothing before
    /// it. `ALPHA *( … )` generates nothing empty, so this derives from no
    /// alternative of the production.
    ///
    // cite(RFC 3986 § 3.1): "scheme      = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )"
    URI_SCHEME_EMPTY = {
        id: "uri_scheme_empty",
        title: "URI scheme is empty",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_3986_3_1],
        strength: Strength::Grammar,
    }

    /// A scheme opening on something that is not a letter — a digit, most
    /// often, in a value whose first path segment happens to hold a colon.
    ///
    // cite(RFC 3986 § 3.1): "scheme      = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )"
    URI_SCHEME_LEADING_LETTER_MISSING = {
        id: "uri_scheme_leading_letter_missing",
        title: "URI scheme does not begin with a letter",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_3986_3_1],
        strength: Strength::Grammar,
    }

    /// A character after the first that the production does not admit: only
    /// letters, digits, `+`, `-` and `.` follow the opening letter.
    ///
    // cite(RFC 3986 § 3.1): "scheme      = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )"
    URI_SCHEME_CHARACTER_FORBIDDEN = {
        id: "uri_scheme_character_forbidden",
        title: "URI scheme holds a character outside letters, digits, '+', '-' and '.'",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_3986_3_1],
        strength: Strength::Grammar,
    }
    /// A host that opens an IP literal and never closes it. The `[` is what
    /// chooses that alternative, so there is no reading of the value in which
    /// the bracket was meant as something else.
    ///
    // cite(RFC 3986 § 3.2.2): "IP-literal = "[" ( IPv6address / IPvFuture  ) "]""
    URI_HOST_CLOSING_BRACKET_MISSING = {
        id: "uri_host_closing_bracket_missing",
        title: "Host opens an IP literal and never closes it",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_3986_3_2_2],
        strength: Strength::Grammar,
    }

    /// An IP literal whose `]` closed it before the host ends: `[::1]x`.
    ///
    /// **Both brackets are there**, so the defect is not
    /// [`URI_HOST_CLOSING_BRACKET_MISSING`], which was reported here and said
    /// the literal was missing the `]` it carries. The finding names the first
    /// character after the close, as `etag_trailing_character_forbidden` and
    /// `quoted_string_trailing_character_forbidden` do for their productions'
    /// closing delimiters.
    ///
    /// `error` with the IP literal's other two entries: the `[` chose that
    /// alternative, and a value it does not generate is no host.
    ///
    // cite(RFC 3986 § 3.2.2, label: the closing bracket ends the literal): "IP-literal = "[" ( IPv6address / IPvFuture  ) "]""
    URI_HOST_TRAILING_CHARACTER_FORBIDDEN = {
        id: "uri_host_trailing_character_forbidden",
        title: "Host carries something after the bracket that closes its IP literal",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_3986_3_2_2],
        strength: Strength::Grammar,
    }

    /// Brackets around something that is neither an `IPv6address` nor an
    /// `IPvFuture`. Both alternatives are read, unlikely as the second is: the
    /// production generates it, and a finding against what a grammar admits is
    /// wrong however rare the value.
    ///
    /// **Or no brackets, and a value written as an IPv6 address that is not
    /// one** -- `2001:db8::zz`, `fe80::1%eth0`. A `reg-name` holds no colon and
    /// a `port` holds none, so a second colon makes the value an address
    /// whatever else is wrong with it. Split at its first colon instead, it was
    /// a host `2001` with a port holding a 'd'.
    ///
    // cite(RFC 3986 § 3.2.2): "IP-literal = "[" ( IPv6address / IPvFuture  ) "]""
    URI_HOST_IP_LITERAL_MALFORMED = {
        id: "uri_host_ip_literal_malformed",
        title: "Host is written as an IP literal and is not one",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_3986_3_2_2],
        strength: Strength::Grammar,
    }

    /// An IPv6 address written with no brackets at all: `fe80::1`,
    /// `fe80::1:8080`.
    ///
    /// **Told apart from [`URI_HOST_CLOSING_BRACKET_MISSING`] by what a reader
    /// can see.** There an opening bracket says a literal was intended and only
    /// its end is missing; here nothing marks the value as one, so a generic
    /// host reader splits at the first colon and reports a port full of colons
    /// — or, for an address with no colon it could take as a delimiter, finds
    /// nothing wrong at all. The finding has to be made before the grammar runs
    /// for the answer to name what is actually wrong.
    ///
    /// The brackets are not decoration: § 3.2.2 makes them the thing that
    /// *distinguishes* an IP literal, and they are the only place in the URI
    /// syntax where a square bracket is allowed.
    ///
    /// `error`, and `Grammar`, with `uri_host_character_forbidden`. It
    /// stood at `warn` while it was read as shared by fields that take the
    /// URI grammar on different terms. Read declarer by declarer, every field
    /// it is reported for holds a value its document hands to RFC 3986: by a
    /// production in its own ABNF, by naming a URI reference as RFC 3986
    /// defines it (a Reporting-Endpoints member, a Digest `domain`, a
    /// problem's `type`), or, for `X-Forwarded-Host`, through RFC 7239
    /// § 5.3's hand-off to `Host`'s ABNF. Each declarer already reports this subject's `Grammar` entries
    /// on that footing, so RFC 9110 § 2.2's sender MUST NOT reaches this one
    /// as it reaches them.
    ///
    // cite(RFC 3986 § 3.2.2): "A host identified by an Internet Protocol literal address, version 6 [RFC3513] or later, is distinguished by enclosing the IP literal within square brackets ("[" and "]")."
    // cite(RFC 3986 § 3.2.2, label: the brackets mark the literal): "IP-literal = "[" ( IPv6address / IPvFuture  ) "]""
    URI_HOST_IP_LITERAL_DELIMITER_MISSING = {
        id: "uri_host_ip_literal_delimiter_missing",
        title: "An IPv6 address is written without the brackets that mark it",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_3986_3_2_2],
        strength: Strength::Grammar,
    }

    /// A bracket somewhere other than around an IP literal — a closing one with
    /// nothing that opened it, most often, in a value assembled from an address
    /// and a port by string concatenation. Told apart from the two above
    /// because this value is not trying to be a literal at all.
    ///
    /// `error`, and `Grammar`, with `uri_host_character_forbidden`. It
    /// stood at `warn` while it was read as shared by fields that take the
    /// URI grammar on different terms. Read declarer by declarer, every field
    /// it is reported for holds a value its document hands to RFC 3986: by a
    /// production in its own ABNF, by naming a URI reference as RFC 3986
    /// defines it (a Reporting-Endpoints member, a Digest `domain`, a
    /// problem's `type`), or, for `X-Forwarded-Host`, through RFC 7239
    /// § 5.3's hand-off to `Host`'s ABNF. Each declarer already reports this subject's `Grammar` entries
    /// on that footing, so RFC 9110 § 2.2's sender MUST NOT reaches this one
    /// as it reaches them.
    ///
    // cite(RFC 3986 § 3.2.2): "This is the only place where square bracket characters are allowed in the URI syntax."
    // cite(RFC 3986 § 3.2.2, label: brackets enclose only a literal): "IP-literal = "[" ( IPv6address / IPvFuture  ) "]""
    URI_HOST_BRACKET_FORBIDDEN = {
        id: "uri_host_bracket_forbidden",
        title: "Host holds a square bracket outside an IP literal",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_3986_3_2_2],
        strength: Strength::Grammar,
    }

    /// A bracket past the authority — in the path, the query or the fragment,
    /// where none of `pchar`, `query` and `fragment` lists either. The host's
    /// sibling above is a bracket inside the authority; this one is a bracket
    /// that never was in it, and both are the same sentence read from either
    /// side.
    ///
    /// Kept apart from `uri_character_forbidden` because the octet is a URI
    /// character: `[` and `]` are `gen-delims`, inside the alphabet that entry
    /// measures, so a sentence saying no URI is composed from them would be
    /// untrue. What is wrong is where they sit, and the fix is the same as for
    /// any reserved character used as data — `%5B` and `%5D`. The usual source
    /// is a template whose macro was never filled (`?gpp=[GPP]`), which a
    /// browser sends as written because the URL Standard encodes neither
    /// bracket.
    ///
    /// `error`, and `Grammar`, at its siblings' level for their reason. The
    /// requirement is RFC 9110 § 2.2's sender MUST NOT, which § 4.1 carries
    /// onto the generic syntax's productions, and it reaches a raw `{`
    /// (`uri_character_forbidden`) and a bracket inside the host
    /// (`uri_host_bracket_forbidden`) by exactly the same route. A bracket
    /// past the authority is no more broken than a brace in the same place,
    /// so the three move together; the productions it is read against are
    /// quoted where they are read, in `helpers::uri`.
    ///
    // cite(RFC 3986 § 3.2.2): "This is the only place where square bracket characters are allowed in the URI syntax."
    // cite(RFC 3986 § 3.2.2, label: a bracket belongs to the host literal): "IP-literal = "[" ( IPv6address / IPvFuture  ) "]""
    URI_BRACKET_FORBIDDEN = {
        id: "uri_bracket_forbidden",
        title: "Path, query or fragment holds a square bracket",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_3986_3_2_2],
        strength: Strength::Grammar,
    }

    /// A `#` inside a fragment: `/next#a#b`, `<https://e.example/a#x#y>`.
    ///
    /// The first `#` begins the fragment, and `fragment = *( pchar / "/" /
    /// "?" )` lists no `#`, so a second one is data its component does not
    /// list. **It is the only character this can be**: `:` and `@` are
    /// `pchar`, `/` and `?` are listed by name, a bracket is
    /// `uri_bracket_forbidden`'s, and a character outside the URI alphabet is
    /// `uri_character_forbidden`'s. The fix is the reserved character's as
    /// data, `%23`. A browser is unaffected, since the URL Standard leaves a
    /// `#` in a fragment unencoded; a URI parser built to RFC 3986 refuses
    /// the reference.
    ///
    /// `error`, with `uri_bracket_forbidden` and for its reason: a gen-delim
    /// past the component that takes it, refused by RFC 9110 § 2.2's sender
    /// MUST NOT through § 4.1, as a raw `{` and a bracket in the path are. The
    /// production is quoted where it is read, in `helpers::uri`.
    ///
    // cite(RFC 3986 § 3.5): "A fragment identifier component is indicated by the presence of a number sign ("#") character and terminated by the end of the URI."
    // cite(RFC 3986 § 3.5, label: a fragment lists no number sign): "fragment    = *( pchar / "/" / "?" )"
    URI_FRAGMENT_CHARACTER_FORBIDDEN = {
        id: "uri_fragment_character_forbidden",
        title: "A fragment holds a number sign of its own",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_3986_3_5],
        strength: Strength::Grammar,
    }

    /// A character no `reg-name` admits: not `unreserved`, not the `%` that
    /// opens a triplet, not `sub-delims`. The alphabet is wide — every one of
    /// the delimiters a URI reserves for a *later* component is in it — so what
    /// reaches this defect is usually a component that was never split off: an
    /// `@` left with its userinfo, a `/` left with its path.
    ///
    // cite(RFC 3986 § 3.2.2): "reg-name    = *( unreserved / pct-encoded / sub-delims )"
    URI_HOST_CHARACTER_FORBIDDEN = {
        id: "uri_host_character_forbidden",
        title: "Host holds a character outside the registered-name alphabet",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_3986_3_2_2],
        strength: Strength::Grammar,
    }

    /// An `http` or `https` reference whose host identifier is empty — a `://`
    /// followed straight by the path, the query or the end of the value. It
    /// names no origin server, so there is nothing to open a connection to and
    /// nothing to decide who may answer authoritatively for the resource.
    ///
    /// **The generic syntax permits it and the scheme definitions do not**,
    /// which is why this entry cites RFC 9110 where every other entry in this
    /// subject cites RFC 3986. `reg-name` is `*( … )` and `authority` is
    /// optional in a `hier-part`, so `file:///etc/hosts` derives and is a URI
    /// in daily use; the two sentences here are written for the two schemes
    /// HTTP mints identifiers in, and a value under any other scheme is outside
    /// them. **The scheme is the condition, not the subject** — the same
    /// reading `authority_userinfo_forbidden` makes of its own MUST NOT.
    ///
    /// **One entry for two sentences, and the axis is new.** The catalogue has
    /// split entries by version and by method and refused to split by wording;
    /// this pair differs only in the scheme name, and a sender that wrote
    /// `http:///p` and one that wrote `https:///p` made the same mistake with
    /// the same fix. So the entry names both sections and carries neither onto
    /// a finding — a site knows which scheme it read and says so in its own
    /// words. **A sentence written once per scheme is still one defect.**
    ///
    /// **Read wherever `uri_userinfo_forbidden` is read.** The two sentences
    /// are about every `http` and `https` URI a sender generates, a class at
    /// least as wide as § 4.2.4's target URI or field value, so a reader asking
    /// the userinfo of a URL asks this too. Five of them once asked only the
    /// userinfo, and `GET http:///p` and `Refresh: 0; url=https:///next` drew
    /// nothing. **And with the userinfo reader's network-path reading**: `///p`
    /// resolves against a target URI whose scheme is one of the two and keeps
    /// its empty authority, so `Location: ///p` names the URI the sentences
    /// forbid, where `Location: //u@/p` was already § 4.2.4's.
    ///
    /// `error`, and the only one in this subject: the sentence beside the MUST
    /// NOT tells a recipient to reject such a reference as invalid, so nothing
    /// downstream treats this as a value it can work with. Its neighbours here
    /// are `warn` because a malformed host is still a host somebody may route
    /// on; an empty one is not.
    ///
    // cite(RFC 9110 § 4.2.1): "A sender MUST NOT generate an "http" URI with an empty host identifier."
    // cite(RFC 9110 § 4.2.2): "A sender MUST NOT generate an "https" URI with an empty host identifier."
    URI_HOST_EMPTY = {
        id: "uri_host_empty",
        title: "An http or https reference names no host",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_4_2_1, RFC_9110_4_2_2],
        strength: Strength::Must,
    }

    /// An `http` or `https` reference whose scheme is not followed by `//`:
    /// `http:/a.example/x`, `https:a.example`. It names no authority at all.
    ///
    /// **The generic syntax admits it and the two scheme definitions do not.**
    /// RFC 3986's `hier-part` has `path-absolute` and `path-rootless`
    /// alternatives, so both values are URIs; RFC 9110 writes `http-URI` and
    /// `https-URI` with `"://" authority`, so neither is an http or https URI.
    /// Not [`URI_HOST_EMPTY`]: that sentence is about an authority written with
    /// nothing in its host, and here there is none to be empty.
    ///
    /// **Two parsers read the value two ways**, which is the harm: an RFC 3986
    /// resolver keeps `http:/a.example/x` hostless, and the URL Standard reads
    /// it as `http://a.example/x`; `https:a.example` against an https base is
    /// a relative path to the URL Standard and an absolute URI to RFC 3986.
    ///
    /// `error`: the value fails the grammar the scheme's own definition writes,
    /// and the parsers that read it disagree about which host it names, so a
    /// redirect, a report or a refresh can go to a host the sender never
    /// wrote. Read wherever `uri_host_empty` is read (answered 2026-10-16).
    ///
    // cite(RFC 9110 § 4.2.1): "http-URI = "http" "://" authority path-abempty [ "?" query ]"
    // cite(RFC 9110 § 4.2.2): "https-URI = "https" "://" authority path-abempty [ "?" query ]"
    URI_AUTHORITY_MISSING = {
        id: "uri_authority_missing",
        title: "An http or https reference names no authority",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_4_2_1, RFC_9110_4_2_2],
        strength: Strength::Grammar,
    }

    /// An `http` or `https` URI reference carrying the userinfo subcomponent
    /// and its `@`, written as a target URI or in a field value:
    /// `Location: https://user:pw@example.com/`.
    ///
    /// **One entry for every place § 4.2.4 reaches, and not one per field.**
    /// The sentence names a class — a target URI or a field value — and the
    /// fix is the same wherever the reference was written, which is this
    /// subject's argument for `uri_host_empty`. Eight rules read it: an
    /// HTTP/1.x absolute-form target, `Location`, `Content-Location` in either
    /// message, a `Link` target or anchor, `Refresh`'s URL, a CSP `report-uri`,
    /// a `Report-To` endpoint's `url` and each `Reporting-Endpoints` member. A
    /// URL another field carries is reached by the sentence and read by none of
    /// them. The three userinfo entries
    /// that already exist stay their own because each rests on a sentence of
    /// its own: `host_userinfo_forbidden` on RFC 9112 § 3.2 (a `Host` value is
    /// no URI reference), `referer_userinfo_forbidden` on § 10.1.3's, and
    /// `authority_userinfo_forbidden` on the pseudo-header's. A reader holding
    /// one of those does not report this one beside it.
    ///
    /// **The scheme is the condition, not the subject**, as it is for
    /// `uri_host_empty`: an `ftp` reference is outside the sentence, and a
    /// network-path reference takes the scheme of the target URI it resolves
    /// against.
    ///
    /// `error`, with the three: the recipient's half of the section tells it to
    /// treat the subcomponent as an error, and the credential, once sent, is in
    /// every log on the path.
    ///
    // cite(RFC 9110 § 4.2.4): "A sender MUST NOT generate the userinfo subcomponent (and its "@" delimiter) when an "http" or "https" URI reference is generated within a message as a target URI or field value."
    // cite(RFC 9110 § 4.2.4): "Before making use of an "http" or "https" URI reference received from an untrusted source, a recipient SHOULD parse for userinfo and treat its presence as an error; it is likely being used to obscure the authority for the sake of phishing attacks."
    URI_USERINFO_FORBIDDEN = {
        id: "uri_userinfo_forbidden",
        title: "An http or https reference carries a userinfo",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_4_2_4],
        strength: Strength::Must,
    }

    /// A character in the port that is not a digit. There is no companion
    /// defect for a port outside a transport's range: `port = *DIGIT` bounds
    /// nothing, so a number too large for any socket is this production's and
    /// a finding about it needs a sentence naming the transport.
    ///
    /// `error`, and `Grammar`, with `uri_host_character_forbidden`. It
    /// stood at `warn` while it was read as shared by fields that take the
    /// URI grammar on different terms. Read declarer by declarer, every field
    /// it is reported for holds a value its document hands to RFC 3986: by a
    /// production in its own ABNF, by naming a URI reference as RFC 3986
    /// defines it (a Reporting-Endpoints member, a Digest `domain`, a
    /// problem's `type`), or, for `X-Forwarded-Host`, through RFC 7239
    /// § 5.3's hand-off to `Host`'s ABNF. Each declarer already reports this subject's `Grammar` entries
    /// on that footing, so RFC 9110 § 2.2's sender MUST NOT reaches this one
    /// as it reaches them.
    ///
    // cite(RFC 3986 § 3.2.3): "The port subcomponent of authority is designated by an optional port number in decimal following the host and delimited from it by a single colon (":") character."
    // cite(RFC 3986 § 3.2, label: a port follows the host's colon): "authority   = [ userinfo "@" ] host [ ":" port ]"
    URI_PORT_CHARACTER_FORBIDDEN = {
        id: "uri_port_character_forbidden",
        title: "Port holds a character that is not a digit",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_3986_3_2_3],
        strength: Strength::Grammar,
    }

    /// An authority holding more than one `@`: `a@b@c`. `userinfo` admits no
    /// at-sign and `reg-name` none either, so the grammar generates at most
    /// one, and where the host begins is then each parser's own choice. A
    /// browser's URL parser takes the last and percent-encodes the others into
    /// the username (WPT's URL tests: `https://@test@test@example:800/` has
    /// the host `example:800`); a parser taking the first reads part of the
    /// userinfo as the host.
    ///
    /// `error`, and `Grammar`, with `uri_port_character_forbidden`, for the
    /// same reason: every field reporting it writes RFC 3986's `authority`
    /// into its own ABNF, and RFC 9110 § 2.2's sender MUST NOT reaches it.
    ///
    // cite(RFC 3986 § 3.2.1): "The user information, if present, is followed by a commercial at-sign ("@") that delimits it from the host."
    // cite(RFC 3986 § 3.2.1, label: userinfo admits no at-sign): "userinfo    = *( unreserved / pct-encoded / sub-delims / ":" )"
    URI_USERINFO_CHARACTER_FORBIDDEN = {
        id: "uri_userinfo_character_forbidden",
        title: "An authority holds an '@' its userinfo does not admit",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_3986_3_2_1],
        strength: Strength::Grammar,
    }

    /// An `http` or `https` reference whose port RFC 3986 admits and a
    /// browser's URL parser refuses: `https://a.example:65536/`.
    ///
    /// `port = *DIGIT` bounds nothing, and the URL Standard makes a URL's
    /// port a 16-bit unsigned integer, so its parser fails on a wider one and
    /// a redirect to it goes nowhere. The bound is from outside the
    /// production, as `origin_port_invalid`'s is for the same number in an
    /// origin.
    ///
    /// `warn`, with `origin_port_invalid`: no keyword binds the sender to the
    /// width, and the reference the sender meant is followed by no browser.
    ///
    // cite(URL § 4.1): "A URL’s port is either null or a 16-bit unsigned integer that identifies a networking port."
    URI_PORT_INVALID = {
        id: "uri_port_invalid",
        title: "A reference's port is past the sixteen bits a URL's port holds",
        message: "",
        default_severity: Severity::Warn,
        spec: &[URL_4_1],
        strength: Strength::Unstated,
    }

    /// An `http` or `https` reference whose host RFC 3986 reads as a
    /// registered name and a browser's URL parser refuses as an IPv4 address:
    /// `https://256.1.1.1/`, `https://1.2.3.4.5/`.
    ///
    /// The URL Standard's host parser reads a host that ends in a number as an
    /// IPv4 address, and fails on one whose parts are out of range or too
    /// many, so a redirect to it goes nowhere. RFC 3986's `reg-name` generates
    /// every one of them, which is why no grammar entry is drawn.
    ///
    /// `warn`, with `origin_port_invalid`: a bound the URL Standard sets
    /// outside the production, stated by no keyword, and the reference is
    /// followed by no browser.
    ///
    // cite(URL § 3.5): "If parts’s size is greater than 4, IPv4-too-many-parts validation error, return failure."
    // cite(URL § 3.5): "If any but the last item in numbers is greater than 255, then return failure."
    URI_HOST_INVALID = {
        id: "uri_host_invalid",
        title: "A reference's host ends in a number a browser's URL parser refuses as an IPv4 address",
        message: "",
        default_severity: Severity::Warn,
        spec: &[URL_3_5],
        strength: Strength::Unstated,
    }

    /// An `http` or `https` reference whose host RFC 3986 reads as a
    /// registered name and a browser's URL parser reads as an IPv4 address
    /// written another way: `https://010.0.0.1/` is 8.0.0.1, `https://0x7f.1/`
    /// is 127.0.0.1.
    ///
    /// The URL Standard's IPv4 number parser reads a leading `0` as octal and
    /// `0x` as hexadecimal, and fewer than four parts as a shorter address, so
    /// the two readers send the client to different places, and the one a
    /// browser takes is an address the value does not spell.
    ///
    /// `warn`, with `origin_port_invalid`: the URL Standard's reading, outside
    /// RFC 3986's production, and no keyword.
    ///
    // cite(URL § 3.5): "If parsing last as an IPv4 number does not return failure, then return true."
    URI_HOST_AMBIGUOUS = {
        id: "uri_host_ambiguous",
        title: "A reference's host is read as a name by RFC 3986 and as another IPv4 address by a browser",
        message: "",
        default_severity: Severity::Warn,
        spec: &[URL_3_5],
        strength: Strength::Unstated,
    }
}

/// The defect a parsed [`SchemeNameDefect`] reports as.
pub fn scheme_name(defect: SchemeNameDefect<'_>) -> &'static ViolationDef {
    match defect {
        SchemeNameDefect::Empty => &URI_SCHEME_EMPTY,
        SchemeNameDefect::DoesNotBeginWithLetter(_) => &URI_SCHEME_LEADING_LETTER_MISSING,
        SchemeNameDefect::BadCharacter { .. } => &URI_SCHEME_CHARACTER_FORBIDDEN,
    }
}

/// The two `Origin` verdicts that belong to *these* productions: the scheme
/// name RFC 3986 § 3.1 writes, and the alphabet § 2 draws.
///
/// The other two are the field's own and live with it —
/// [`origin_defect`](crate::violations::origin::origin_defect) is the total
/// mapping, and it calls this one for the half that is not.
pub fn origin_production_defect(defect: OriginDefect<'_>) -> Option<&'static ViolationDef> {
    match defect {
        OriginDefect::Scheme(defect) => Some(scheme_name(defect)),
        OriginDefect::Character(_) => Some(&URI_CHARACTER_FORBIDDEN),
        OriginDefect::PathPresent
        | OriginDefect::PortInvalid(_)
        | OriginDefect::NotSerialized(_) => None,
    }
}

/// The defect a parsed [`PercentEncodingDefect`] reports as.
pub fn percent_encoding(defect: PercentEncodingDefect<'_>) -> &'static ViolationDef {
    match defect {
        PercentEncodingDefect::Incomplete => &PERCENT_ENCODING_DIGITS_MISSING,
        PercentEncodingDefect::NotHexDigits(_) => &PERCENT_ENCODING_MALFORMED,
    }
}

/// The defect a [`ReferenceOctetDefect`](crate::helpers::uri::ReferenceOctetDefect)
/// reports as: the same ids the reference fields answer with.
pub fn reference_octet(
    defect: crate::helpers::uri::ReferenceOctetDefect<'_>,
) -> &'static ViolationDef {
    use crate::helpers::uri::ReferenceOctetDefect;
    match defect {
        ReferenceOctetDefect::Character(_) => &URI_CHARACTER_FORBIDDEN,
        ReferenceOctetDefect::PercentEncoding(d) => percent_encoding(d),
        ReferenceOctetDefect::Bracket(_) => &URI_BRACKET_FORBIDDEN,
        ReferenceOctetDefect::FragmentHash => &URI_FRAGMENT_CHARACTER_FORBIDDEN,
    }
}

/// The defect a parsed [`UriHostDefect`] reports as.
///
/// The percent arm delegates rather than naming a host-shaped id of its own: a
/// malformed triplet is the same defect wherever it is read, which is what the
/// helper's own nesting already says.
pub fn uri_host(defect: UriHostDefect<'_>) -> &'static ViolationDef {
    match defect {
        UriHostDefect::UnclosedBracket(_) => &URI_HOST_CLOSING_BRACKET_MISSING,
        UriHostDefect::NotAnIpLiteral(_) => &URI_HOST_IP_LITERAL_MALFORMED,
        UriHostDefect::Bracket(_) => &URI_HOST_BRACKET_FORBIDDEN,
        UriHostDefect::PercentEncoding(defect) => percent_encoding(defect),
        UriHostDefect::BadCharacter { .. } => &URI_HOST_CHARACTER_FORBIDDEN,
        UriHostDefect::TrailingCharacter { .. } => &URI_HOST_TRAILING_CHARACTER_FORBIDDEN,
    }
}

/// The defect a parsed [`HostAndPortDefect`] reports as.
///
/// The composition owns exactly one id — the port's — and hands the rest to
/// the host's own mapping, which is the same split the helper makes.
pub fn host_and_port(defect: HostAndPortDefect<'_>) -> &'static ViolationDef {
    match defect {
        HostAndPortDefect::Host(defect) => uri_host(defect),
        HostAndPortDefect::IpLiteralDelimiterMissing(_) => &URI_HOST_IP_LITERAL_DELIMITER_MISSING,
        HostAndPortDefect::PortCharacter { .. } => &URI_PORT_CHARACTER_FORBIDDEN,
    }
}

/// The defect a reference's [`ReferenceAuthorityDefect`] reports as: the
/// userinfo's own id, and [`host_and_port`]'s for the rest. Only the rules
/// reading a whole reference's authority call it, so only they declare the
/// userinfo's id.
pub fn reference_authority(defect: ReferenceAuthorityDefect<'_>) -> &'static ViolationDef {
    match defect {
        ReferenceAuthorityDefect::UserinfoAtSign { .. } => &URI_USERINFO_CHARACTER_FORBIDDEN,
        ReferenceAuthorityDefect::HostAndPort(defect) => host_and_port(defect),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Three variants, three ids: a scheme that is not one fails in exactly
    /// the places the production has — nothing there, the wrong first
    /// character, or the wrong later one.
    #[test]
    fn each_scheme_name_defect_maps_to_its_own_id() {
        for (defect, id) in [
            (SchemeNameDefect::Empty, "uri_scheme_empty"),
            (
                SchemeNameDefect::DoesNotBeginWithLetter("1http"),
                "uri_scheme_leading_letter_missing",
            ),
            (
                SchemeNameDefect::BadCharacter {
                    character: '_',
                    scheme: "ht_tp",
                },
                "uri_scheme_character_forbidden",
            ),
        ] {
            assert_eq!(scheme_name(defect).id, id);
        }
    }

    /// Six variants, five ids of this subject's own and one borrowed: the
    /// malformed triplet inside a host is the percent-encoding's defect and
    /// says so, which is the pair of ids `cookie_path` had to be corrected to.
    #[test]
    fn each_uri_host_defect_maps_to_its_own_id() {
        for (defect, id) in [
            (
                UriHostDefect::UnclosedBracket("[::1"),
                "uri_host_closing_bracket_missing",
            ),
            (
                UriHostDefect::TrailingCharacter {
                    character: 'x',
                    host: "[::1]x",
                },
                "uri_host_trailing_character_forbidden",
            ),
            (
                UriHostDefect::NotAnIpLiteral("nope"),
                "uri_host_ip_literal_malformed",
            ),
            (
                UriHostDefect::Bracket("2001:db8::1]"),
                "uri_host_bracket_forbidden",
            ),
            (
                UriHostDefect::PercentEncoding(PercentEncodingDefect::NotHexDigits("%zz")),
                "percent_encoding_malformed",
            ),
            (
                UriHostDefect::BadCharacter {
                    character: '@',
                    host: "user@host",
                },
                "uri_host_character_forbidden",
            ),
        ] {
            assert_eq!(uri_host(defect).id, id);
        }
    }

    /// The port is the one thing the composition adds, and the host half
    /// answers with exactly what it answers with on its own.
    #[test]
    fn the_composition_owns_only_the_port() {
        assert_eq!(
            host_and_port(HostAndPortDefect::PortCharacter {
                character: 'n',
                port: "notnum",
            })
            .id,
            "uri_port_character_forbidden",
        );
        assert_eq!(
            host_and_port(HostAndPortDefect::Host(UriHostDefect::BadCharacter {
                character: '@',
                host: "user@host",
            }))
            .id,
            "uri_host_character_forbidden",
        );
    }

    #[test]
    fn each_percent_encoding_defect_maps_to_its_own_id() {
        assert_eq!(
            percent_encoding(PercentEncodingDefect::Incomplete).id,
            "percent_encoding_digits_missing",
        );
        assert_eq!(
            percent_encoding(PercentEncodingDefect::NotHexDigits("%ZZ")).id,
            "percent_encoding_malformed",
        );
    }
}
