// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Cookie defects — the ways a `Set-Cookie` attribute is wrong.
//!
//! The subject is the attribute, not the rule that reads it: `cookie_path_*`
//! names what a server wrote, so a second rule that parses `Set-Cookie` reports
//! the same defect under the same name and an operator tunes it once. What is
//! *not* here is the domain syntax underneath `Domain`: a name is a name in
//! every field that carries one, and those defects live in
//! [`crate::violations::domain`] where a rule reading a `From` mailbox can
//! report the same ones.
//!
//! **Two entries are ranked above the rest, and one line separates them from
//! it: whether the *cookie* is lost or an attribute is.** A `Set-Cookie` with
//! no cookie-pair sets nothing, and a `SameSite=None` without `Secure` is
//! thrown away entirely by the user agent — in both cases the server believes
//! it stored state and did not. Everything else here costs an attribute: a
//! discarded `Max-Age`, a `Path` replaced by the default-path, a `SameSite`
//! that falls back. That is the difference between `error` and `warn` in this
//! subject, and it is a property of the processing algorithm rather than a
//! judgment about how much any of it matters.
//!
//! **The `SameSite`, `Max-Age` and `Expires` entries are a third kind, and
//! they are why this subject cannot be filed under "syntax".** Each of those
//! attributes has a processing algorithm that *discards* what it cannot read: a
//! `Max-Age` with a stray character is ignored and the cookie silently becomes
//! a session cookie, an unknown `SameSite` falls back to the default policy,
//! an `Expires` naming no instant expires nothing. The server asked for
//! something and got something else, with no error anywhere in the exchange —
//! which is the whole argument for reporting them at all.
//!
//! Three of the `Path` defects are not syntax errors at all. RFC 6265 § 5.2.4 has the user
//! agent replace an empty or unrooted `Path` with the default-path, so the
//! cookie still works and the server has merely written something that does
//! nothing; the remaining four are the § 4.1.1 grammar and the percent-encoding
//! it admits. That difference is why the defaults below are not one severity
//! repeated: a control character is an `error`, the whitespace this crate
//! refuses past the grammar is `info`, and the rest sit between them. It is the
//! whole reason a defect carries its own severity — the rule reporting these
//! could only ever have said one thing about all seven.

use crate::helpers::cookie::CookiePathDefect;
use crate::helpers::domain::CookieDomainDefect;
use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::domain::preferred_name_defect;
use crate::violations::{defects, ViolationDef};

/// The `Set-Cookie` grammar, which is what the character defects below are
/// answered by. Declared here rather than in the rule file because the
/// sentence belongs to the defect: it is the same sentence whichever rule
/// happens to notice the character.
pub const RFC_6265_4_1_1: SpecRef = SpecRef {
    spec: "RFC 6265",
    section: Some("4.1.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-4.1.1",
    note: "Set-Cookie syntax — servers SHOULD NOT send a non-conforming Set-Cookie; the `cookie-av` list, where each attribute is written with or without a value, and the `path-value` that excludes control characters and `;`",
};

/// RFC 6265's account of the cookie specifications before it, which is where
/// RFC 2109 is recorded as replaced: the document whose attributes a
/// `Set-Cookie` line still carries after RFC 6265 left them out.
pub const RFC_6265_1: SpecRef = SpecRef {
    spec: "RFC 6265",
    section: Some("1"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-1",
    note: "Introduction — RFC 2109, already obsoleted by RFC 2965, moved to Historic along with it; neither describes the field as it is used",
};

/// The algorithm a user agent runs over a whole `set-cookie-string`, which is
/// where the separator between two attributes is read: it discards the `;`
/// and strips whitespace from what follows, so an `SP` the grammar requires
/// there changes nothing a recipient does.
pub const RFC_6265_5_2: SpecRef = SpecRef {
    spec: "RFC 6265",
    section: Some("5.2"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-5.2",
    note: "The Set-Cookie Header — the algorithm a user agent MUST use to parse a set-cookie-string: it discards each attribute's leading `;` and removes leading and trailing WSP from the name and value",
};

/// What a user agent does with a `Path` it cannot use — the sentence behind
/// the three defects that are about a value being discarded rather than about
/// a value being ungrammatical.
pub const RFC_6265_5_2_4: SpecRef = SpecRef {
    spec: "RFC 6265",
    section: Some("5.2.4"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-5.2.4",
    note: "Path attribute — the user agent replaces an empty or non-`/` Path with the default-path (why those forms are flagged)",
};

/// What a user agent does with a `Domain` it is given: an empty value leaves
/// the behaviour undefined, and a leading dot is dropped before anything else
/// happens to it.
pub const RFC_6265_5_2_3: SpecRef = SpecRef {
    spec: "RFC 6265",
    section: Some("5.2.3"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-5.2.3",
    note: "`Domain` attribute processing — an empty value is undefined (the user agent ignores it) and a leading dot is stripped; the value's *format* is § 4.1.1 and RFC 1035",
};

/// Domain matching, which is where an IP address stops being a cookie domain:
/// the algorithm only reaches its host-name arm for a string that is not one.
/// The storage model, for the one sentence about a store holding what it
/// should have emptied.
pub const RFC_6265_5_3: SpecRef = SpecRef {
    spec: "RFC 6265",
    section: Some("5.3"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-5.3",
    note: "Storage Model — what a user agent stores about each cookie, and the MUST to evict every expired cookie from the store as soon as one exists in it",
};

/// The `Cookie` field: the algorithm that decides which stored cookies a
/// request may carry.
pub const RFC_6265_5_4: SpecRef = SpecRef {
    spec: "RFC 6265",
    section: Some("5.4"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-5.4",
    note: "The Cookie Header — the algorithm a user agent MUST use to compute the cookie-string, whose first step excludes a cookie whose path does not path-match and one whose secure-only-flag is set on a scheme that is not secure",
};

/// The parse a user agent performs on an `Expires` value, which is not the one
/// RFC 9110 § 5.6.7 writes. § 4.1.1 states the *sender's* form as
/// `rfc1123-date`; this states the *recipient's* algorithm, and it reads far
/// more than that form.
pub const RFC_6265_5_1_1: SpecRef = SpecRef {
    spec: "RFC 6265",
    section: Some("5.1.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-5.1.1",
    note: "Dates — the algorithm a user agent MUST use to parse a cookie-date: delimiter-separated tokens, `-` among the delimiters, a two-to-four-digit year, and no zone read at all; and the two places it refuses, step 5's bound on each field and step 6's question of whether the fields name a day that exists",
};

pub const RFC_6265_5_1_4: SpecRef = SpecRef {
    spec: "RFC 6265",
    section: Some("5.1.4"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-5.1.4",
    note: "Paths and path-match — a request-path matches a cookie-path it is identical to, or one it extends at a `/`, so a matching request-path holds every octet of the cookie-path",
};

pub const RFC_6265_5_1_3: SpecRef = SpecRef {
    spec: "RFC 6265",
    section: Some("5.1.3"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-5.1.3",
    note: "Domain matching — a cookie-domain that is not a host name matches only the identical string, so an IP address scopes the cookie to nothing it can be sent for",
};

/// The `Cookie` request field's own grammar: `cookie-header` and
/// `cookie-string = cookie-pair *( ";" SP cookie-pair )`. `cookie-pair` itself
/// is not defined here — § 4.2.1 imports it by name from `Set-Cookie`'s
/// § 4.1.1, which is where the two entries below cite `cookie-pair`,
/// `cookie-value` and `cookie-octet` from. `cookie-name = token` is not its
/// own entry either: a name that fails it reports as
/// [`crate::violations::token`]'s shared `token_empty` /
/// `token_character_forbidden`, the same two ids `Set-Cookie`'s cookie-name
/// already reports under.
///
/// **No keyword of this section's own binds an arbitrary sender.** § 4.2.1
/// only describes what a user agent sends *given* that the server (§ 4.1) and
/// the user agent (§ 5) already conform — "the user agent will send a Cookie
/// header that conforms to the following grammar" — so what makes a
/// non-conforming value reportable is RFC 9110 § 2.2's blanket MUST NOT on any
/// sender generating a protocol element outside its grammar, cited on the
/// rule rather than on each entry here.
pub const RFC_6265_4_2_1: SpecRef = SpecRef {
    spec: "RFC 6265",
    section: Some("4.2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-4.2.1",
    note: "Cookie request header syntax — cookie-header and cookie-string; cookie-pair itself is imported from § 4.1.1",
};

/// The wording [`COOKIE_PATH_MISSING`] carries, and [`COOKIE_DOMAIN_MISSING`]'s
/// below it.
///
/// A def holding its own message is reported through `ctx.report`, which emits
/// that message and nothing else. These two cannot be: a response sets many
/// cookies, so a finding about one of them has to say which, and naming the
/// cookie means formatting the message at the site. `cookie_path_valid` and
/// `cookie_domain_valid` report them; a second rule once read the same
/// attributes' presence and wrote the same sentence, which is why the wording
/// lives here, beside the def whose sentence it is, rather than at a site.
pub const COOKIE_PATH_MISSING_WORDING: &str =
    "Set-Cookie attribute 'Path' is written with no value, so a user agent gives the cookie the default path, as though Path were not written";

/// The wording [`COOKIE_DOMAIN_MISSING`] carries. See
/// [`COOKIE_PATH_MISSING_WORDING`] for why it is not on the def.
pub const COOKIE_DOMAIN_MISSING_WORDING: &str = "Set-Cookie attribute 'Domain' is written with no value, and a user agent ignores an empty Domain, which leaves the cookie host-only";

defects! {
    /// `Path` written as a bare attribute, with no `=` and nothing after it.
    ///
    /// Separate from [`COOKIE_PATH_EMPTY`] because the senders differ: this one
    /// never wrote a value, that one wrote an empty one. The user agent treats
    /// them alike — both take the default-path — but the operator's fix does not,
    /// and neither does the message.
    ///
    /// `warn`, on the line this subject draws between losing the cookie and
    /// losing an attribute: § 5.2.4 keeps the cookie and gives it the
    /// default-path, so what is lost is the scope the server asked for. That
    /// sentence is the user agent's algorithm and binds no sender, so the entry
    /// states no strength.
    ///
    // cite(RFC 6265 § 5.2.4): "If the attribute-value is empty or if the first character of the attribute-value is not %x2F ("/"):"
    COOKIE_PATH_MISSING = {
        id: "cookie_path_missing",
        title: "Set-Cookie Path attribute carries no value",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_5_2_4],
    }

    /// `Path=` with nothing after the `=`.
    ///
    /// `warn`, on the line this subject draws between losing the cookie and
    /// losing an attribute: § 5.2.4 keeps the cookie and gives it the
    /// default-path, so what is lost is the scope the server asked for. That
    /// sentence is the user agent's algorithm and binds no sender, so the entry
    /// states no strength.
    ///
    // cite(RFC 6265 § 5.2.4): "If the attribute-value is empty or if the first character of the attribute-value is not %x2F ("/"):"
    COOKIE_PATH_EMPTY = {
        id: "cookie_path_empty",
        title: "Set-Cookie Path attribute is empty",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_5_2_4],
    }

    /// A `Path` that does not start with `/`, which the user agent discards in
    /// favour of the default-path — so the scope the server asked for is not the
    /// scope the cookie gets.
    ///
    /// `warn`, on the line this subject draws between losing the cookie and
    /// losing an attribute: § 5.2.4 keeps the cookie and gives it the
    /// default-path, so what is lost is the scope the server asked for. That
    /// sentence is the user agent's algorithm and binds no sender, so the entry
    /// states no strength.
    ///
    // cite(RFC 6265 § 5.2.4): "If the attribute-value is empty or if the first character of the attribute-value is not %x2F ("/"):"
    COOKIE_PATH_LEADING_SLASH_MISSING = {
        id: "cookie_path_leading_slash_missing",
        title: "Set-Cookie Path attribute is not rooted at `/`",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_5_2_4],
    }

    /// A byte at or above %x80. `path-value` is built on `CHAR` = %x01-7F, so
    /// non-ASCII derives from nothing in the grammar and has to be percent-encoded.
    ///
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    COOKIE_PATH_NON_ASCII_CHARACTER_FORBIDDEN = {
        id: "cookie_path_non_ascii_character_forbidden",
        title: "Set-Cookie Path attribute holds a raw non-ASCII character",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_4_1_1],
        strength: Strength::Should,
    }

    /// A `CTL`, which `path-value` excludes by name.
    ///
    /// **HTAB is the one that arrives.** It is the only control octet a field
    /// value admits, so it is the only one a parser or a capture file hands a
    /// rule; every other is refused before there is a transaction. It splits
    /// nothing, and RFC 6265bis keeps it where it rejects every other control
    /// octet. What it costs is § 5.1.4's path-match: a user agent stores the
    /// path as written, tab included, and the URL parser removes every tab from
    /// a URL before there is a request path to match, so no request
    /// path-matches the cookie and it is never sent.
    ///
    /// `warn`, from § 4.1.1's SHOULD NOT, as
    /// [`COOKIE_PATH_NON_ASCII_CHARACTER_FORBIDDEN`] is: the same production
    /// and the same sentence. The entry once departed to `error` on the
    /// argument that a control octet smuggles a header boundary past a parser
    /// that splits on one, and the one octet that reaches it is not one any
    /// parser splits a header on.
    ///
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    // cite(RFC 9110 § 5.5): "field-content  = field-vchar [ 1*( SP / HTAB / field-vchar ) field-vchar ]"
    // cite(draft-ietf-httpbis-rfc6265bis § 5.6): "Horizontal tab (%x09) is excluded from the CTL characters that lead to set-cookie-string rejection, as it is considered whitespace, which is handled separately."
    // cite(URL § 4.4): "Remove all ASCII tab or newline from input."
    COOKIE_PATH_CONTROL_CHARACTER_FORBIDDEN = {
        id: "cookie_path_control_character_forbidden",
        title: "Set-Cookie Path attribute holds a control character",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_4_1_1],
        strength: Strength::Should,
    }

    /// A space, which `CHAR` admits and this crate refuses anyway — the one defect
    /// here that no sentence requires, which is why it carries no `spec` and
    /// defaults to `info`. An operator who wants the grammar and nothing else
    /// leaves it there and never sees it; one who wants unambiguous cookie scopes
    /// raises it. Neither was expressible while a rule had one severity.
    COOKIE_PATH_WHITESPACE_INVALID = {
        id: "cookie_path_whitespace_invalid",
        title: "Set-Cookie Path attribute holds unencoded whitespace",
        message: "",
        default_severity: Severity::Info,
        spec: &[],
    }

    /// A `%` that two hex digits do not follow. `path-value` is any `CHAR` but
    /// the CTLs and `;`, so the grammar derives `/100%` and `/a%zz/b`, and no
    /// sender requirement is broken: RFC 3986's `pct-encoded` is a URI's, and a
    /// `Path` is not one.
    ///
    /// `info`, on [`COOKIE_PATH_WHITESPACE_INVALID`]'s footing: the rule's own
    /// profile, with what it costs stated by § 5.1.4. A request-path matches a
    /// cookie-path it is identical to, or one it extends at a `/`, so a request
    /// this cookie is sent with holds the same `%` with the same octets after
    /// it — and no URI does. The cookie scopes itself to request paths that are
    /// not URIs.
    ///
    // cite(RFC 6265 § 4.1.1): "path-value        = <any CHAR except CTLs or ";">"
    // cite(RFC 6265 § 5.1.4): "The cookie-path and the request-path are identical."
    // cite(RFC 6265 § 5.1.4): "The cookie-path is a prefix of the request-path, and the first character of the request-path that is not included in the cookie-path is a %x2F ("/") character."
    // cite(RFC 3986 § 2.1): "pct-encoded = "%" HEXDIG HEXDIG"
    COOKIE_PATH_PERCENT_ENCODING_INVALID = {
        id: "cookie_path_percent_encoding_invalid",
        title: "Set-Cookie Path attribute holds a '%' that begins no percent-encoding",
        message: "",
        default_severity: Severity::Info,
        spec: &[RFC_6265_5_1_4, crate::violations::uri::RFC_3986_2_1],
    }

    /// `Domain` written as a bare attribute, with no `=` and nothing after it.
    /// The user agent is left with nothing to scope the cookie by, and the
    /// specification does not say what it should do.
    ///
    /// Separate from [`COOKIE_DOMAIN_EMPTY`] for the reason
    /// [`COOKIE_PATH_MISSING`] is separate from its own: this sender never
    /// wrote a value, and `Domain=` wrote its `=` and an empty one.
    ///
    /// `warn`, on the line this subject draws between losing the cookie and
    /// losing an attribute: what § 5.2.3 leaves undefined is the processing of
    /// the attribute, and the cookie-pair before it is read either way. The
    /// sentence binds no sender, so the entry states no strength.
    ///
    // cite(RFC 6265 § 5.2.3): "If the attribute-value is empty, the behavior is undefined."
    COOKIE_DOMAIN_MISSING = {
        id: "cookie_domain_missing",
        title: "Set-Cookie Domain attribute carries no value",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_5_2_3],
    }

    /// `Domain=` with nothing after the `=`, or a `Domain` that is empty once
    /// the tolerated leading dot comes off — `Domain=.` and nothing more. Not
    /// [`COOKIE_DOMAIN_MISSING`] in either case: the server wrote something,
    /// and it came to nothing. The first is the shape `cookie_path_empty` and
    /// `cookie_expires_empty` name for their attributes; the second is reached
    /// through the domain reader, after § 5.2.3 has taken the dot off.
    ///
    /// `warn`, on the line this subject draws between losing the cookie and
    /// losing an attribute: what § 5.2.3 leaves undefined is the processing of
    /// the attribute, and the cookie-pair before it is read either way. The
    /// sentence binds no sender, so the entry states no strength.
    ///
    // cite(RFC 6265 § 5.2.3): "If the attribute-value is empty, the behavior is undefined."
    // cite(RFC 6265 § 5.2.3): "Let cookie-domain be the attribute-value without the leading %x2E (".") character."
    COOKIE_DOMAIN_EMPTY = {
        id: "cookie_domain_empty",
        title: "Set-Cookie Domain attribute is empty",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_5_2_3],
    }

    /// A leading `.`: `Domain=.example.com`, where § 4.1.1 writes
    /// `Domain=example.com`.
    ///
    /// **It is outside the grammar, and § 4.1.2.3 says so in the sentence that
    /// excuses it.** `domain-value` is a `subdomain`, whose first label cannot be
    /// empty, and the note on the attribute calls the character "not
    /// permitted" in the same breath as it says a user agent ignores it. That
    /// is § 5.2.3's first step, before the value is lower-cased or matched
    /// against anything, so `.example.com` and `example.com` are one
    /// cookie-domain: the cookie goes to that host and every host under it
    /// either way. The dot is RFC 2109's, which required it on an explicit
    /// `Domain`; RFC 6265 kept the tolerance and dropped the meaning.
    ///
    /// `info`, on [`COOKIE_ATTRIBUTE_SEPARATOR_SPACE_MISSING`]'s footing and
    /// for its reason: the SHOULD NOT is the sender's, and a MUST on every
    /// user agent takes the dot off before anything reads the value, so no
    /// conforming recipient scopes the cookie differently for it.
    ///
    // cite(RFC 6265 § 4.1.1, label: domain-value): "domain-value      = <subdomain>"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    // cite(RFC 6265 § 4.1.2.3): "Note that a leading %x2E ("."), if present, is ignored even though that character is not permitted"
    // cite(RFC 6265 § 5.2.3): "If the attribute-name case-insensitively matches the string "Domain", the user agent MUST process the cookie-av as follows."
    // cite(RFC 6265 § 5.2.3): "Let cookie-domain be the attribute-value without the leading %x2E (".") character."
    COOKIE_DOMAIN_LEADING_DOT_OBSOLETE = {
        id: "cookie_domain_leading_dot_obsolete",
        title: "Set-Cookie Domain attribute keeps the obsolete leading dot",
        message: "",
        default_severity: Severity::Info,
        spec: &[RFC_6265_4_1_1, RFC_6265_5_2_3],
        strength: Strength::Should,
        departure: "The SHOULD NOT is § 4.1.1's, and the sibling entries that quote it \
            report at `warn` on the strength of it. This one cannot: § 5.2.3 is a MUST \
            on the recipient, and its first step strips the leading dot, so the \
            cookie-domain is the one the server would have written without it and \
            nothing any conforming user agent does changes. The same bracket as \
            `cookie_attribute_separator_space_missing` and `cookie_expires_malformed`.",
    }

    /// `Version` or `Comment` on a `Set-Cookie` line: the two attributes RFC
    /// 2109 gave the field that RFC 6265 did not keep.
    ///
    /// **Legal, and read by nobody.** Each is an `extension-av` to § 4.1.1,
    /// which admits any attribute, and § 5.2 has a user agent ignore an
    /// attribute-name it does not recognise. None of § 5.2's subsections names
    /// either, so the cookie a user agent stores is the one the line would set
    /// without them. What the attribute says is that the server writes to RFC
    /// 2109, which RFC 6265 § 1 has moved to Historic: `Version=1` was required
    /// there and selects nothing now, and a `Comment` written for the user to
    /// read is shown to nobody.
    ///
    /// **Only RFC 2109's two.** `Domain`, `Path`, `Max-Age` and `Secure` are
    /// RFC 2109's too, and RFC 6265 kept them. RFC 2965 added `CommentURL`,
    /// `Discard` and `Port`, but for `Set-Cookie2`, a field of its own; on
    /// `Set-Cookie` they were never more than an extension, so this entry does
    /// not call them retired.
    ///
    /// `info`, and `Unstated`: neither document attaches a keyword to the
    /// attribute, and nothing a conforming user agent does changes. The level
    /// of [`COOKIE_DOMAIN_LEADING_DOT_OBSOLETE`], the other RFC 2109 form a
    /// server still writes.
    ///
    // cite(RFC 6265 § 1): "Change the status of [RFC2109] to Historic (it has already been obsoleted by [RFC2965])."
    // cite(RFC 6265 § 5.2): "(Notice that attributes with unrecognized attribute-names are ignored.)"
    COOKIE_ATTRIBUTE_OBSOLETE = {
        id: "cookie_attribute_obsolete",
        title: "Set-Cookie carries an attribute only RFC 2109 defined",
        message: "",
        default_severity: Severity::Info,
        spec: &[RFC_6265_1, RFC_6265_5_2],
        strength: Strength::Unstated,
    }

    /// A `Cookie` pair named `$Version`, `$Path` or `$Domain`: the request in
    /// RFC 2109's form, `Cookie: $Version=1; sid=abc; $Path=/`.
    ///
    /// **Legal, and read as cookies.** `$` is a `tchar`, so each derives as a
    /// `cookie-pair` under RFC 6265 § 4.2.1, and a server reading that
    /// document receives cookies called `$Version` and `$Path`. RFC 2109
    /// § 4.3.4 wrote them as the cookie-version and the per-cookie attributes
    /// a user agent returned, and RFC 6265 § 1 moved that document to
    /// Historic; what the pair says is that the client still writes it.
    ///
    /// **The client's half of [`COOKIE_ATTRIBUTE_OBSOLETE`]**, which reads the
    /// same document's attributes on `Set-Cookie`. A name a `Set-Cookie` handed
    /// this client is its echo and is the server's, as every pair is. Matched
    /// in any case, as RFC 2109 reads its attribute names.
    ///
    /// `info`, and `Unstated`, at its sibling's level for its reason: neither
    /// document attaches a keyword to the form, and nothing a server reading
    /// RFC 6265 does with the pair breaks. The production is quoted where it is
    /// read, in `cookie_pair_valid`.
    ///
    // cite(RFC 6265 § 1): "Change the status of [RFC2109] to Historic (it has already been obsoleted by [RFC2965])."
    COOKIE_NAME_OBSOLETE = {
        id: "cookie_name_obsolete",
        title: "A Cookie pair is named as RFC 2109's attributes were",
        message: "",
        default_severity: Severity::Info,
        spec: &[RFC_6265_1],
        strength: Strength::Unstated,
    }

    /// A dotted-quad where a host name goes. The cookie is not thereby
    /// dangerous, it is inert: domain matching reaches its host-name arm only
    /// for a string that is not an address, so nothing but an identical
    /// request host can ever be sent it.
    ///
    /// `warn`, on the line this subject draws between losing the cookie and
    /// losing an attribute: the cookie is kept and reaches its own host, and
    /// what is lost is the wider scope the attribute asked for. § 5.1.3 is the
    /// user agent's domain-match and binds no sender, so the entry states no
    /// strength.
    ///
    // cite(RFC 6265 § 5.1.3): "The string is a host name (i.e., not an IP address)."
    COOKIE_DOMAIN_IPV4_ADDRESS_FORBIDDEN = {
        id: "cookie_domain_ipv4_address_forbidden",
        title: "Set-Cookie Domain attribute is an IPv4 address",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_5_1_3],
    }

    /// A bracketed IPv6 literal, for the same reason as the IPv4 form — kept
    /// apart from it because the two are written differently and an operator
    /// looking at a report is looking for one of them.
    ///
    /// `warn`, on the line this subject draws between losing the cookie and
    /// losing an attribute: the cookie is kept and reaches its own host, and
    /// what is lost is the wider scope the attribute asked for. § 5.1.3 is the
    /// user agent's domain-match and binds no sender, so the entry states no
    /// strength.
    ///
    // cite(RFC 6265 § 5.1.3): "The string is a host name (i.e., not an IP address)."
    COOKIE_DOMAIN_IPV6_LITERAL_FORBIDDEN = {
        id: "cookie_domain_ipv6_literal_forbidden",
        title: "Set-Cookie Domain attribute is an IPv6 literal",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_5_1_3],
    }

    /// `SameSite` written as a bare attribute. The attribute is the whole of
    /// its policy — there is no default it selects by being present — so a
    /// server that wrote it with no value asked for nothing and got the
    /// behaviour it would have had without the attribute at all.
    ///
    // cite(draft-ietf-httpbis-rfc6265bis § 4.1.1): "samesite-value = "Strict" / "Lax" / "None""
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    COOKIE_SAME_SITE_MISSING = {
        id: "cookie_same_site_missing",
        title: "Set-Cookie SameSite attribute carries no value",
        message: "",
        default_severity: Severity::Warn,
        spec: &[DRAFT_IETF_HTTPBIS_RFC6265BIS],
        strength: Strength::Should,
    }

    /// A `SameSite` value that is none of the three the grammar lists. It is
    /// `_invalid` rather than `_malformed` because the value is a perfectly
    /// good token and what it is not is a *member of a closed list* — and the
    /// consequence is the one that makes this worth reporting: an unknown value
    /// does not fail loudly, it falls back to the user agent's default policy,
    /// so a server asking for one thing quietly receives another.
    ///
    /// The comparison folds case, which is the grammar's doing: the three
    /// alternatives are ABNF string literals.
    ///
    // cite(draft-ietf-httpbis-rfc6265bis § 4.1.1): "samesite-value = "Strict" / "Lax" / "None""
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    COOKIE_SAME_SITE_INVALID = {
        id: "cookie_same_site_invalid",
        title: "Set-Cookie SameSite names no policy the grammar defines",
        message: "",
        default_severity: Severity::Warn,
        spec: &[DRAFT_IETF_HTTPBIS_RFC6265BIS],
        strength: Strength::Should,
    }

    /// `Max-Age` written as a bare attribute, with no number after it.
    ///
    // cite(RFC 6265 § 4.1.1, label: cookie-av alternatives): "max-age-av        = "Max-Age=" non-zero-digit *DIGIT"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    COOKIE_MAX_AGE_MISSING = {
        id: "cookie_max_age_missing",
        title: "Set-Cookie Max-Age attribute carries no value",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_4_1_1],
        strength: Strength::Should,
    }

    /// A `Max-Age` a user agent will not read a number out of. § 5.2.2 states
    /// the two gates — a first character that is a DIGIT or `-`, and a
    /// remainder that is all DIGITs — and tells the user agent to ignore the
    /// attribute when either fails, which is why this matters more than a
    /// mistyped number usually would: the cookie does not get a bad lifetime,
    /// it gets *no* lifetime and becomes a session cookie. Neither gate asks
    /// how many DIGITs there are, so a numeral of any width is a lifetime and
    /// not this defect, and a `+` fails the first gate.
    ///
    /// A leading `-` is not this defect. The ABNF summary writes
    /// `non-zero-digit *DIGIT` and the processing algorithm admits the sign,
    /// and a negative `Max-Age` is how a cookie is deleted — the algorithm is
    /// what a user agent runs, so it is what the entry measures. The sender's
    /// grammar it leaves out is [`COOKIE_MAX_AGE_NUMERAL_MALFORMED`]'s.
    ///
    /// `warn`, on the line this subject draws between losing the cookie and
    /// losing an attribute: the cookie is stored, as a session cookie, and the
    /// lifetime is what is lost. § 5.2.2 is the user agent's algorithm and binds
    /// no sender, so the entry states no strength.
    ///
    // cite(RFC 6265 § 5.2.2): "If the remainder of attribute-value contains a non-DIGIT character, ignore the cookie-av."
    COOKIE_MAX_AGE_MALFORMED = {
        id: "cookie_max_age_malformed",
        title: "Set-Cookie Max-Age is not a number a user agent will read",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_5_2_2],
    }

    /// A `Max-Age` a user agent reads that is not the numeral § 4.1.1 asks a
    /// sender for: `Max-Age=0`, `Max-Age=-1`, `Max-Age=060`.
    ///
    /// **The other half of [`COOKIE_MAX_AGE_MALFORMED`], and the half that entry
    /// leaves out on purpose.** That one measures § 5.2.2's algorithm, which
    /// admits a sign and any DIGITs, because what a user agent cannot read is
    /// what costs a cookie its lifetime. The sender's grammar is narrower —
    /// `non-zero-digit *DIGIT` — and refuses a zero, a sign and a leading zero
    /// alike, so a value can pass the algorithm and fail the grammar, and
    /// nothing read the grammar. `Max-Age=0` is how most of the web deletes a
    /// cookie, and it works: § 5.2.2 expires a cookie at zero or less. The
    /// spelling the grammar has for it is an `Expires` in the past.
    ///
    /// `info`, for [`COOKIE_EXPIRES_MALFORMED`]'s reason, which is the same
    /// shape on the attribute beside this one: the SHOULD NOT is real, the
    /// recipient's MUST reads the value, and no conforming user agent does
    /// anything with it other than what the sender meant.
    ///
    // cite(RFC 6265 § 4.1.1, label: cookie-av alternatives): "max-age-av        = "Max-Age=" non-zero-digit *DIGIT"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    // cite(RFC 6265 § 5.2.2): "If delta-seconds is less than or equal to zero (0), let expiry-time be the earliest representable date and time."
    COOKIE_MAX_AGE_NUMERAL_MALFORMED = {
        id: "cookie_max_age_numeral_malformed",
        title: "Set-Cookie Max-Age is readable but is not non-zero-digit *DIGIT",
        message: "",
        default_severity: Severity::Info,
        spec: &[RFC_6265_4_1_1, RFC_6265_5_2_2],
        strength: Strength::Should,
        departure: "The SHOULD NOT is § 4.1.1's, and the sibling entries that quote it \
            report at `warn` on the strength of it. This one cannot, for the reason \
            `cookie_expires_malformed` cannot: § 5.2.2 is a MUST on the recipient, and it \
            reads every value this entry names, a zero or a negative one as the deletion \
            the sender meant. The sender departed from the grammar and no conforming \
            reader is affected, and `warn` on the web's ordinary way of deleting a cookie \
            is how an operator learns to turn a whole id off.",
    }

    /// A `Set-Cookie` field line with no cookie-pair on it: nothing before the
    /// first `;`, or a line that is attributes from the start. The line sets no
    /// cookie — the pair is the cookie, and the attributes only describe one —
    /// so a server that wrote this believes it stored state and stored none.
    /// A line with nothing on it at all describes no cookie, and is
    /// [`SET_COOKIE_EMPTY`].
    ///
    /// `error`, with the pairing entry below and for the same reason: what is
    /// lost is the whole cookie rather than one of its attributes.
    ///
    // cite(RFC 6265 § 4.1.1, label: set-cookie-string): "set-cookie-header = "Set-Cookie:" SP set-cookie-string set-cookie-string = cookie-pair *( ";" SP cookie-av )"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    COOKIE_PAIR_MISSING = {
        id: "cookie_pair_missing",
        title: "Set-Cookie carries no cookie-pair",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_6265_4_1_1],
        strength: Strength::Should,
        departure: "RFC 6265 writes its whole grammar as a SHOULD NOT, so every defect in a \
            `Set-Cookie` inherits `warn` from one sentence. What is lost here is \
            not an attribute but the cookie: a server that wrote this believes \
            it stored state and stored none, and no reading of the line \
            recovers what the pair would have said.",
    }

    /// A `Set-Cookie` field line with nothing on it: no cookie-pair and no
    /// attribute. A user agent's parse finds an empty name and ignores the
    /// line, so it sets nothing, and nothing on it says a cookie was meant.
    ///
    /// Separated from [`COOKIE_PAIR_MISSING`] because that entry's departure
    /// does not reach it. A line of attributes describes a cookie its server
    /// believed it set, and losing that cookie is what puts the entry at
    /// `error`; an empty line describes none, and what it costs is a field
    /// line every recipient reads and discards.
    ///
    /// `warn`, from § 4.1.1's SHOULD NOT: `set-cookie-string` begins with a
    /// `cookie-pair`, which no empty value derives.
    ///
    // cite(RFC 6265 § 4.1.1, label: set-cookie-string): "set-cookie-header = "Set-Cookie:" SP set-cookie-string set-cookie-string = cookie-pair *( ";" SP cookie-av )"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    // cite(RFC 6265 § 5.2): "If the name string is empty, ignore the set-cookie-string entirely."
    SET_COOKIE_EMPTY = {
        id: "set_cookie_empty",
        title: "Set-Cookie is written with no value on it",
        message: "Set-Cookie is written with no value: the line sets no cookie, and every recipient discards it",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_4_1_1],
        strength: Strength::Should,
    }

    /// A `Cookie` field line whose pairs are not separated by `;` and one
    /// space: `a=1;b=2`, `a=1;  b=2`, `a=1 ; b=2`, and an empty pair,
    /// `a=1;; b=2` or a trailing `a=1; b=2;`.
    ///
    /// § 4.2.1 writes the separator and the pair together, so a `;` with no
    /// pair after it is a separator no pair follows. The field is the user
    /// agent's, and § 4.2.1 states no keyword about it, so what makes it
    /// reportable is RFC 9110 § 2.2's MUST NOT on generating a protocol element
    /// outside its grammar, as for `cookie_pair_equals_missing` in this field;
    /// § 5.4's algorithm, which writes the field, outputs the two characters
    /// between every pair.
    ///
    /// **`error`, and `Unstated`**: the argument is § 2.2's, as above, and
    /// the strength is not stated as `Grammar` because a cookie entry
    /// answers in this crate to § 4.1.1's weaker sentence too; this one is
    /// read in `Cookie` alone.
    ///
    // cite(RFC 6265 § 4.2.1): "cookie-string = cookie-pair *( ";" SP cookie-pair )"
    // cite(RFC 6265 § 5.4): "If there is an unprocessed cookie in the cookie-list, output the characters %x3B and %x20 ("; ")."
    COOKIE_SEPARATOR_MALFORMED = {
        id: "cookie_separator_malformed",
        title: "Cookie pairs are not separated by a semicolon and one space",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_6265_4_2_1],
        strength: Strength::Unstated,
    }

    /// An attribute no step of § 5.2 recognises, holding a byte at or above
    /// %x80: `a=1; Path=/; X=caf<%xE9>`, `a=1; caf<%xE9>`, and
    /// `a=1; HttpOnly<%xE9>`, which is no longer `HttpOnly` and so is an
    /// extension too.
    ///
    /// Such an attribute derives only as an `extension-av`, which is built on
    /// `CHAR` = %x01-7F, as `path-value` is: the same SHOULD NOT reaches it,
    /// at the level `cookie_path_non_ascii_character_forbidden` has.
    ///
    // cite(RFC 6265 § 4.1.1): "extension-av      = <any CHAR except CTLs or ";">"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    COOKIE_EXTENSION_NON_ASCII_CHARACTER_FORBIDDEN = {
        id: "cookie_extension_non_ascii_character_forbidden",
        title: "A Set-Cookie extension attribute holds a raw non-ASCII character",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_4_1_1],
        strength: Strength::Should,
    }

    /// A `cookie-pair` with no `=` anywhere in it, in either field that
    /// carries one: a segment of a `Cookie` request field between its `;`s,
    /// or the start of a `Set-Cookie` line (`Set-Cookie: SID`).
    ///
    /// **Two sentences, and both land at `error`.** In `Cookie`, the pair is
    /// § 4.1.1's production imported by name into § 4.2.1, which states no
    /// keyword about the value a sender constructs, so what makes it
    /// reportable is RFC 9110 § 2.2's MUST NOT on generating a protocol
    /// element outside its grammar. In `Set-Cookie`, § 4.1.1 states its own
    /// keyword, a SHOULD NOT, and § 2.2 does not overrule it; but § 5.2 has a
    /// user agent ignore such a line entirely, so what is lost is the cookie,
    /// which is `cookie_pair_missing`'s reason for the same level. No one
    /// strength governs both sites, so the entry states none.
    ///
    // cite(RFC 6265 § 4.1.1): "cookie-pair       = cookie-name "=" cookie-value cookie-name       = token"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    // cite(RFC 6265 § 5.2): "If the name-value-pair string lacks a %x3D ("=") character, ignore the set-cookie-string entirely."
    COOKIE_PAIR_EQUALS_MISSING = {
        id: "cookie_pair_equals_missing",
        title: "A cookie-pair is written without its '='",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_6265_4_1_1],
        strength: Strength::Unstated,
    }

    /// A `Cookie` field line with nothing on it: `Cookie:` and no
    /// `cookie-pair`.
    ///
    /// § 4.2.1's `cookie-string` opens with a `cookie-pair`, which no empty
    /// value derives, and a user agent with no cookie to send has § 5.4's
    /// other course, which is to omit the field. `Cookie: ;` and
    /// `Cookie: =1` are each another entry's, a separator and a name; this is
    /// the line that writes neither. What it costs is a line a server reads as
    /// no cookie, as it reads an absent field.
    ///
    /// **`error`, with `cookie_name_empty`**, on that entry's `Cookie`
    /// argument: § 4.2.1 states no keyword, and RFC 9110 § 2.2's MUST NOT
    /// binds a sender generating a value the field's ABNF does not derive.
    /// § 5.4's MAY is quoted for the course the repair names; it is a user
    /// agent's permission and obliges nothing, so the entry states no
    /// strength.
    ///
    // cite(RFC 6265 § 4.2.1): "cookie-string = cookie-pair *( ";" SP cookie-pair )"
    // cite(RFC 6265 § 5.4): "A user agent MAY omit the Cookie header in its entirety."
    COOKIE_EMPTY = {
        id: "cookie_empty",
        title: "A Cookie field line carries no cookie-pair",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_6265_4_2_1],
        strength: Strength::Unstated,
    }

    /// A `cookie-pair` whose name has no characters before its `=`: `=v` in
    /// either field, or `Set-Cookie: =v; Path=/`.
    ///
    /// `cookie-name = token` is § 4.1.1's import, so the value is the one
    /// `token_empty` describes, and this entry exists because the document
    /// weakened the import: § 4.1.1 writes its grammar as a SHOULD NOT, and
    /// an entry reported for a `Set-Cookie` that states § 2.2's MUST NOT is the
    /// claim `no_cookie_entry_claims_the_grammar_rfc_6265_weakened` refuses.
    ///
    /// **`error`, by `cookie_pair_equals_missing`'s two sentences.** In
    /// `Set-Cookie`, § 5.2 has a user agent ignore a line whose name string is
    /// empty, so what is lost is the cookie, which is the level
    /// `cookie_pair_missing` departs to. In `Cookie`, § 4.2.1 states no keyword
    /// and RFC 9110 § 2.2's MUST NOT is the argument. Both land at `error`, and
    /// no one strength governs both sites, so the entry states none.
    ///
    // cite(RFC 6265 § 4.1.1): "cookie-pair       = cookie-name "=" cookie-value cookie-name       = token"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    // cite(RFC 6265 § 5.2): "If the name string is empty, ignore the set-cookie-string entirely."
    COOKIE_NAME_EMPTY = {
        id: "cookie_name_empty",
        title: "A cookie-pair is written with an empty cookie-name",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_6265_4_1_1],
        strength: Strength::Unstated,
    }

    /// A `cookie-name` octet outside `tchar`: a delimiter like `@` or `:`,
    /// whitespace, a control character, or anything above %x7E. A `;` ends
    /// the pair and an `=` ends the name before either reader reaches this
    /// check, so neither is reported here.
    ///
    /// **One entry, where `token` has two.** The shared pair splits an octet
    /// nobody typed from one a sender chose and ranks both from § 2.2's
    /// MUST NOT. Here § 4.1.1's SHOULD NOT is the sentence over a
    /// `Set-Cookie`, and it says the same thing about both octets, so the
    /// name is read the way `cookie_value_character_forbidden` reads the
    /// value: one entry for every octet the production refuses.
    ///
    /// **`warn`, the weaker of the two sentences over its two sites,** as for
    /// the value. § 5.2 takes the name string whatever its octets, so a user
    /// agent stores the cookie the server wrote and what is at stake is the
    /// compatibility the keyword names. In a `Cookie` the client built
    /// itself, RFC 9110 § 2.2's MUST NOT is the argument. One id answers for
    /// both, so the weaker level stands.
    ///
    // cite(RFC 6265 § 4.1.1): "cookie-pair       = cookie-name "=" cookie-value cookie-name       = token"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    // cite(RFC 6265 § 5.2): "The (possibly empty) name string consists of the characters up to, but not including, the first %x3D ("=") character"
    COOKIE_NAME_CHARACTER_FORBIDDEN = {
        id: "cookie_name_character_forbidden",
        title: "Cookie name holds a character outside tchar",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_4_1_1],
        strength: Strength::Unstated,
    }

    /// A `cookie-value` octet outside `cookie-octet`: a comma, a backslash, a
    /// bare double-quote, whitespace, a control character, or anything above
    /// %x7E. A semicolon is `cookie-pair`'s own delimiter and is read as one
    /// before either reader reaches this check, so it reports as
    /// `cookie_pair_equals_missing` on the segment it starts rather than as
    /// this entry. `cookie-octet` is the same alphabet `Set-Cookie` writes and
    /// `Cookie` echoes back — both fields import it from § 4.1.1 — and a
    /// value a `Set-Cookie` handed the client is the server's defect, not the
    /// client's for sending it back.
    ///
    /// **`warn`, the weaker of the two sentences over its two sites.** In
    /// `Set-Cookie`, § 4.1.1's grammar is a SHOULD NOT, and § 5.2 takes the
    /// value whatever its octets, so the user agent stores the cookie the
    /// server wrote and what is at stake is the compatibility the keyword
    /// names — the level of every sibling that quotes it. In a `Cookie` the
    /// client built itself, § 4.2.1 states no keyword and RFC 9110 § 2.2's
    /// MUST NOT is the argument. One id answers for both, and an operator
    /// raising it raises both, so no one strength governs it and the weaker
    /// level stands, as it does for `content_range_missing`.
    ///
    // cite(RFC 6265 § 4.1.1): "cookie-value      = *cookie-octet / ( DQUOTE *cookie-octet DQUOTE )"
    // cite(RFC 6265 § 4.1.1): "cookie-octet      = %x21 / %x23-2B / %x2D-3A / %x3C-5B / %x5D-7E"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    // cite(RFC 6265 § 5.2): "the (possibly empty) value string consists of the characters after the first %x3D ("=") character"
    COOKIE_VALUE_CHARACTER_FORBIDDEN = {
        id: "cookie_value_character_forbidden",
        title: "Cookie value holds a character outside cookie-octet",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_4_1_1],
        strength: Strength::Unstated,
    }

    /// A value written on `Secure` or `HttpOnly`. Both attributes are their own
    /// presence — the grammar is the bare word, with no `=` in it — so
    /// `Secure=true` and `Secure=false` are the same attribute, and a server
    /// writing the second has switched nothing off.
    ///
    /// `warn`: a user agent reads the attribute by name and the cookie keeps
    /// the protection either way, so what is wrong is the sender's belief about
    /// what it wrote rather than the state it stored.
    ///
    // cite(RFC 6265 § 4.1.1, label: the flag attributes): "secure-av         = "Secure" httponly-av       = "HttpOnly""
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    COOKIE_FLAG_VALUE_FORBIDDEN = {
        id: "cookie_flag_value_forbidden",
        title: "Set-Cookie writes a value on a flag attribute",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_4_1_1],
        strength: Strength::Should,
    }

    /// One `Set-Cookie` line writing the same attribute name twice:
    /// `Max-Age=0; Max-Age=3600`, or `Path=/; path=/`.
    ///
    /// **The names are folded before they are compared.** A user agent matches
    /// every attribute name case-insensitively (§ 5.2), and the ABNF literals
    /// the grammar spells them with are case-insensitive too, so `Path=/` and
    /// `path=/` are two `path-av`s; 6265bis puts a note saying so beside the
    /// same sentence. That is also the form this takes on real traffic: one
    /// spelling written by the application and another appended further along
    /// the line by something that did not look.
    ///
    /// **A user agent keeps one of them, and the sentence exists because they
    /// did not all keep the same one.** § 5.3 now has the last `Expires`,
    /// `Max-Age`, `Domain` and `Path` win, and 6265bis the last `SameSite`; a
    /// server that meant the first has written a cookie that lives, or is
    /// scoped, differently from what it reads in its own code. The finding
    /// quotes every occurrence so the operator sees whether they agree.
    ///
    /// **Any attribute name, `extension-av` included.** § 5.2 splits every
    /// `cookie-av` at its first `=` into a name and a value whether or not the
    /// name is one it knows, and the sentence counts attributes rather than the
    /// six it defines.
    ///
    /// `warn`, from the keyword. 6265bis raises it to MUST NOT, and the
    /// catalogue reads § 4.1.1 from RFC 6265 as every sibling here does.
    ///
    // cite(RFC 6265 § 4.1.1): "To maximize compatibility with user agents, servers SHOULD NOT produce two attributes with the same name in the same set-cookie-string."
    // cite(draft-ietf-httpbis-rfc6265bis § 4.1.1, label: attribute names fold): "Note: The name of an attribute-value pair is not case-sensitive."
    COOKIE_ATTRIBUTE_DUPLICATED = {
        id: "cookie_attribute_duplicated",
        title: "Set-Cookie writes one attribute name more than once",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_4_1_1],
        strength: Strength::Should,
    }

    /// One response setting the same cookie-name on more than one `Set-Cookie`
    /// line.
    ///
    /// **The name is compared exactly.** A cookie-name is a `token` a user
    /// agent stores and matches as written — § 5.3 replaces a stored cookie
    /// only when name, domain and path are all the same — so `a` and `A` are
    /// two cookies and not one written twice.
    ///
    /// **Whatever the lines' `Path` or `Domain`.** Two lines naming `a` under
    /// different paths do store two cookies, and the sentence still counts
    /// them: it is about the response, and a later request that carries both
    /// gives the server two values under one name to choose between. Under the
    /// same scope the second line simply replaces the first, and the finding
    /// quotes each line's value so the operator sees which one survived.
    ///
    /// `warn`, from the keyword; 6265bis raises this one to MUST NOT as well.
    ///
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT include more than one Set-Cookie header field in the same response with the same cookie-name."
    COOKIE_NAME_DUPLICATED = {
        id: "cookie_name_duplicated",
        title: "One response sets the same cookie-name on more than one Set-Cookie line",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_4_1_1],
        strength: Strength::Should,
    }

    /// `SameSite=None` on a cookie that is not `Secure`. The two attributes are
    /// each unremarkable and the pairing is what fails: a user agent asked to
    /// send a cookie cross-site over an insecure connection ignores the cookie
    /// entirely.
    ///
    /// **The id names the missing attribute rather than the pair**, because
    /// that is what a server fixes: `Secure` is what is absent, and
    /// `SameSite=None` is the condition that makes its absence fatal. An id
    /// spelled for the pairing would have to be read backwards to act on.
    ///
    /// `error`, with [`COOKIE_PAIR_MISSING`]: the cookie is discarded, not
    /// weakened.
    ///
    // cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If the cookie's "same-site-flag" is "None", abort this algorithm and ignore the cookie entirely unless the cookie's secure-only-flag is true."
    COOKIE_SECURE_MISSING = {
        id: "cookie_secure_missing",
        title: "A SameSite=None cookie is not Secure",
        message: "",
        default_severity: Severity::Error,
        spec: &[DRAFT_IETF_HTTPBIS_RFC6265BIS],
    }

    /// A cookie whose name begins `__Secure-` or `__Host-` and whose
    /// attributes do not carry what the prefix promises: `Secure` for both, and
    /// for `__Host-` no `Domain` and a `Path` of `/` besides. A user agent holds
    /// the server to the promise by ignoring the cookie entirely, so the line
    /// sets nothing, and a cookie the server meant to replace stays as it was.
    ///
    /// **`_conflicting`, because the line says two things that cannot both
    /// stand**: the name claims a scope the attributes do not give it. Which
    /// half the server meant is not something the line says, so the message
    /// names every requirement that is unmet and either repair is in view.
    ///
    /// The prefix is matched case-insensitively, as § 5.4 has a user agent
    /// match it, so `__HOST-` meets the same refusal. A cookie the storage model
    /// refuses for its transport first is [`COOKIE_SECURE_CONFLICTING`]'s, and
    /// one whose `SameSite=None` lacks `Secure` is [`COOKIE_SECURE_MISSING`]'s
    /// as well as this one's where its name carries a prefix: one missing
    /// attribute, two requirements that each name it.
    ///
    /// `warn`, from § 4.1.3's SHOULD, which is addressed to the server. The
    /// refusal is what makes the defect more than a spelling, and it is the
    /// user agent's.
    ///
    // cite(draft-ietf-httpbis-rfc6265bis § 4.1.3): "To maximize compatibility with user agents servers SHOULD use prefixes as described below."
    // cite(draft-ietf-httpbis-rfc6265bis § 4.1.3.1): "If a cookie's name begins with a case-sensitive match for the string __Secure-, then the cookie will have been set with a Secure attribute."
    // cite(draft-ietf-httpbis-rfc6265bis § 4.1.3.2): "If a cookie's name begins with a case-sensitive match for the string __Host-, then the cookie will have been set with a Secure attribute, a Path attribute with a value of /, and no Domain attribute."
    COOKIE_PREFIX_CONFLICTING = {
        id: "cookie_prefix_conflicting",
        title: "A cookie name prefix asks for attributes the cookie does not carry",
        message: "",
        default_severity: Severity::Warn,
        spec: &[DRAFT_IETF_HTTPBIS_RFC6265BIS],
        strength: Strength::Should,
    }

    /// `Partitioned` on a cookie that is not `Secure`:
    /// `Set-Cookie: a=1; Path=/; Partitioned`.
    ///
    /// The attribute asks for a cookie keyed to the top-level site, and the
    /// document defining it took the occasion to require `Secure` of it: its
    /// storage step has a user agent that sees `Partitioned` with the
    /// secure-only-flag false abort and ignore the cookie entirely. So the
    /// line sets nothing in a user agent implementing partitioned cookies,
    /// and a cookie the server meant to replace stays as it was.
    ///
    /// **`_conflicting`, as [`COOKIE_PREFIX_CONFLICTING`] is**: the line asks
    /// for a scope its attributes do not let it have, and either half is the
    /// repair — add `Secure`, or drop `Partitioned`. Not
    /// [`COOKIE_SECURE_MISSING`], whose condition is `SameSite=None` and whose
    /// sentence is 6265bis's.
    ///
    /// **The document is an expired individual Internet-Draft**, the only one
    /// that defines the attribute; it is read as what user agents implementing
    /// it do, never as a requirement in force, and the entry states no
    /// strength.
    ///
    /// `error`, with [`COOKIE_SECURE_MISSING`]: the cookie is discarded, not
    /// weakened.
    ///
    // cite(draft-cutler-httpbis-partitioned-cookies-01 § 2.3): "If the cookie-attribute-list does contain an attribute with an attribute-name of "Partitioned" and the secure-only-flag is false, abort these steps and ignore the cookie entirely."
    // cite(draft-cutler-httpbis-partitioned-cookies-01 § 3.1): "This proposal takes the opportunity of defining the semantics of a new cookie attribute in order to require the Secure attribute, restricting this feature to secure protocols."
    COOKIE_PARTITIONED_CONFLICTING = {
        id: "cookie_partitioned_conflicting",
        title: "A Partitioned cookie is not Secure",
        message: "",
        default_severity: Severity::Error,
        spec: &[DRAFT_CUTLER_HTTPBIS_PARTITIONED_COOKIES_01],
    }

    /// `Secure` on a cookie set in answer to a request the target says
    /// travelled over a connection that is not secure. A user agent ignores
    /// such a cookie entirely, so a server setting it on an `http` response
    /// sets nothing there: the attribute meant to keep the value off clear
    /// text keeps the cookie out of the store instead.
    ///
    /// **Read only where the target says so**, as [`COOKIE_SECURE_IGNORED`]
    /// is: an origin-form request states no scheme, and a request to the user
    /// agent's own machine is one it counts secure (§ 5.8.3).
    ///
    /// **`_conflicting`**: the attribute and the transport the response
    /// answered disagree, and neither is wrong on its own.
    ///
    /// `error`, the level of a cookie a user agent discards rather than one it
    /// stores with a weaker policy. The sentence binds the user agent, so the
    /// strength is unstated.
    ///
    // cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If the request-uri does not denote a "secure" connection (as defined by the user agent), and the cookie's secure-only-flag is true, then abort these steps and ignore the cookie entirely."
    COOKIE_SECURE_CONFLICTING = {
        id: "cookie_secure_conflicting",
        title: "A Secure cookie is set over a connection that is not secure",
        message: "",
        default_severity: Severity::Error,
        spec: &[DRAFT_IETF_HTTPBIS_RFC6265BIS],
    }

    /// A `Domain` the request host does not domain-match: a server naming a
    /// scope that does not include itself, whether another site or a name
    /// below its own host — or, from a host that is an IP address, anything
    /// but that address, since an address has no parent domain. A user agent
    /// ignores the cookie entirely, so the line sets nothing; the scope it
    /// names would have let one host set cookies for another.
    ///
    /// **`_conflicting`**: the attribute and the host the response answered
    /// disagree. Read only where the request names its host, and only as
    /// § 5.1.3's comparison: the public-suffix refusal beside it in § 5.7 is
    /// [`COOKIE_DOMAIN_INVALID`]'s, read for the single label it needs no list
    /// for.
    ///
    /// `error`, the level of a cookie a user agent discards rather than one it
    /// stores with a weaker policy. The sentence binds the user agent, so the
    /// strength is unstated.
    ///
    // cite(draft-ietf-httpbis-rfc6265bis § 4.1.2.3): "The user agent will reject cookies unless the Domain attribute specifies a scope for the cookie that would include the origin server."
    // cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If request-host-canonical does not domain-match (see Section 5.1.3) the domain-attribute:"
    // cite(draft-ietf-httpbis-rfc6265bis § 5.1.3): "The string is a host name (i.e., not an IP address)."
    COOKIE_DOMAIN_CONFLICTING = {
        id: "cookie_domain_conflicting",
        title: "A cookie's Domain does not include the host that set it",
        message: "",
        default_severity: Severity::Error,
        spec: &[DRAFT_IETF_HTTPBIS_RFC6265BIS],
    }

    /// A `Domain` that is a public suffix: `Domain=com`. Grammatical — `com` is
    /// a `subdomain` — and refused past the grammar, so `_invalid`.
    ///
    /// **Every major user agent ignores the cookie entirely.** § 5.7 has one
    /// "configured to reject public suffixes" do so, and the note beside the
    /// attribute names `com` as the example. A single label needs no list to
    /// be one: the Public Suffix List's implicit `*` rule makes every
    /// top-level label a public suffix. Longer suffixes (`co.uk`) are in the
    /// list alone, which this tool does not carry, so they are not read. A
    /// `Domain` equal to the request host makes the cookie host-only instead.
    ///
    /// `error`, with `cookie_domain_conflicting`'s reason: a cookie a user agent
    /// discards (answered 2026-10-17).
    ///
    // cite(draft-ietf-httpbis-rfc6265bis § 5.7): "If the user agent is configured to reject "public suffixes" and the domain-attribute is a public suffix:"
    // cite(draft-ietf-httpbis-rfc6265bis § 4.1.2.3): "For example, some user agents will reject Domain attributes of "com" or "co.uk"."
    COOKIE_DOMAIN_INVALID = {
        id: "cookie_domain_invalid",
        title: "A cookie's Domain is a public suffix",
        message: "",
        default_severity: Severity::Error,
        spec: &[DRAFT_IETF_HTTPBIS_RFC6265BIS],
    }

    /// A `Set-Cookie` whose name and value together run past 4096 octets.
    /// The parsing algorithm ignores the whole line before it reads a single
    /// attribute, so the cookie is never stored and nothing on the line takes
    /// effect.
    ///
    /// **`_invalid`**: the grammar sets no length, so the pair derives; it is
    /// refused past the grammar, by the recipient's algorithm.
    ///
    /// `error`, with `cookie_domain_conflicting`'s reason: a cookie a user
    /// agent discards. The sentence binds the user agent, so the strength is
    /// unstated.
    ///
    // cite(draft-ietf-httpbis-rfc6265bis § 5.6): "If the sum of the lengths of the name string and the value string is more than 4096 octets, abort this algorithm and ignore the set-cookie-string entirely."
    COOKIE_PAIR_INVALID = {
        id: "cookie_pair_invalid",
        title: "A cookie's name and value run past 4096 octets",
        message: "",
        default_severity: Severity::Error,
        spec: &[DRAFT_IETF_HTTPBIS_RFC6265BIS],
    }

    /// A `Set-Cookie` attribute whose value is longer than 1024 octets. The
    /// parsing algorithm drops that attribute and keeps the cookie, so the
    /// cookie is stored as if the attribute had not been written: a `Path` or
    /// `Domain` of that length leaves the cookie at its default scope, and an
    /// earlier attribute of the same name decides in its place.
    ///
    /// **`_ignored`**: what the sender wrote, a recipient drops, as
    /// `accept_ch_member_ignored` names a member no user agent acts on.
    ///
    /// `warn`, below [`COOKIE_PAIR_INVALID`]: the cookie is stored, with
    /// whatever the dropped attribute would have changed left at its default.
    ///
    // cite(draft-ietf-httpbis-rfc6265bis § 5.6): "If the attribute-value is longer than 1024 octets, ignore the cookie-av string and return to Step 1 of this algorithm."
    COOKIE_ATTRIBUTE_IGNORED = {
        id: "cookie_attribute_ignored",
        title: "A cookie attribute's value runs past 1024 octets",
        message: "",
        default_severity: Severity::Warn,
        spec: &[DRAFT_IETF_HTTPBIS_RFC6265BIS],
    }

    /// `Expires` written as a bare attribute. The timestamp itself is
    /// [`http_date`](crate::violations::http_date)'s — `sane-cookie-date` is
    /// RFC 6265's name for the same production — so what is left here is the
    /// attribute having no value for that production to read.
    ///
    // cite(RFC 6265 § 4.1.1, label: expires-av): "expires-av        = "Expires=" sane-cookie-date"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    COOKIE_EXPIRES_MISSING = {
        id: "cookie_expires_missing",
        title: "Set-Cookie Expires attribute carries no value",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_4_1_1],
        strength: Strength::Should,
    }

    /// A `Set-Cookie` line whose attributes are separated by a `;` with no `SP`
    /// after it: `a=b;Path=/;Secure`, where § 4.1.1 writes `a=b; Path=/;
    /// Secure`.
    ///
    /// **The `SP` is in the grammar, not beside it.** `set-cookie-string =
    /// cookie-pair *( ";" SP cookie-av )` prints exactly one space, where
    /// RFC 9110's lists print `OWS`, so a line without it derives from nothing
    /// § 4.1.1 generates.
    ///
    /// `info`, on [`COOKIE_EXPIRES_MALFORMED`]'s footing and for its reason:
    /// the SHOULD NOT is the sender's, and § 5.2's algorithm, a MUST on every
    /// user agent, discards the `;` and strips whitespace from what follows,
    /// so no conforming recipient reads the line differently. It is reported
    /// once per line, naming each attribute written without the space, because
    /// the sender made one decision per line and not one per attribute.
    ///
    /// A `;` with nothing after it, or a second `;` straight after it, is an
    /// empty `cookie-av` and not this defect: adding a space would not make it
    /// derive, and [`COOKIE_ATTRIBUTE_EMPTY`] says what would. Two spaces are
    /// not this defect either; the one it requires is there.
    ///
    // cite(RFC 6265 § 4.1.1, label: set-cookie-string): "set-cookie-header = "Set-Cookie:" SP set-cookie-string set-cookie-string = cookie-pair *( ";" SP cookie-av )"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    // cite(RFC 6265 § 5.2): "A user agent MUST use an algorithm equivalent to the following algorithm to parse a "set-cookie-string":"
    // cite(RFC 6265 § 5.2): "Discard the first character of the unparsed-attributes (which will be a %x3B (";") character)."
    // cite(RFC 6265 § 5.2): "Remove any leading or trailing WSP characters from the attribute-name string and the attribute-value string."
    COOKIE_ATTRIBUTE_SEPARATOR_SPACE_MISSING = {
        id: "cookie_attribute_separator_space_missing",
        title: "Set-Cookie separates an attribute with ';' and no space",
        message: "",
        default_severity: Severity::Info,
        spec: &[RFC_6265_4_1_1, RFC_6265_5_2],
        strength: Strength::Should,
        departure: "The SHOULD NOT is § 4.1.1's, and the sibling entries that quote it \
            report at `warn` on the strength of it. This one cannot: § 5.2 is a MUST on \
            the recipient, and it discards the `;` and strips whitespace from what \
            follows, so the missing space changes nothing any conforming user agent \
            does. The same bracket as `cookie_expires_malformed`: the sender departed \
            from the grammar, and no reader can be affected by it.",
    }

    /// Whitespace beside an attribute that § 4.1.1's grammar does not print:
    /// before a `;`, past the one `SP` after it, or on either side of an
    /// attribute's `=` or the `cookie-pair`'s. `SameSite=None ; Secure` and `Partitioned;  Max-Age=60`
    /// are two an origin sends.
    ///
    /// **Read by the production each attribute is.** The grammar prints the
    /// `cookie-pair` and every attribute of a fixed form — `Expires=`,
    /// `Max-Age=`, `Domain=`, `SameSite=`, `Secure`, `HttpOnly` — with nothing
    /// between their parts, and an attribute is read as the one its name
    /// says, as § 5.2 reads it and as `Max-Age=abc` is read as a malformed
    /// `Max-Age` and not as an `extension-av`. A `Path` value and an attribute
    /// no production names are any `CHAR` but the CTLs, so an `SP` there is
    /// theirs and only a tab is outside them.
    ///
    /// **Beside [`COOKIE_ATTRIBUTE_SEPARATOR_SPACE_MISSING`], not inside it.**
    /// That entry is the `SP` the separator prints and the line left out, and
    /// a tab standing where it belongs is still its finding; this one is
    /// whitespace the line put where the grammar has none.
    ///
    /// `info`, on that entry's footing: the SHOULD NOT is the sender's, and
    /// § 5.2 strips the whitespace around every part, so no user agent reads
    /// the line differently. Reported once per line, naming each place.
    ///
    // cite(RFC 6265 § 4.1.1, label: set-cookie-string): "set-cookie-header = "Set-Cookie:" SP set-cookie-string set-cookie-string = cookie-pair *( ";" SP cookie-av )"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    // cite(RFC 6265 § 4.1.1): "extension-av      = <any CHAR except CTLs or ";">"
    // cite(RFC 6265 § 5.2): "Remove any leading or trailing WSP characters from the attribute-name string and the attribute-value string."
    COOKIE_ATTRIBUTE_WHITESPACE_FORBIDDEN = {
        id: "cookie_attribute_whitespace_forbidden",
        title: "Set-Cookie writes whitespace beside an attribute where its grammar has none",
        message: "",
        default_severity: Severity::Info,
        spec: &[RFC_6265_4_1_1, RFC_6265_5_2],
        strength: Strength::Should,
        departure: "The SHOULD NOT is § 4.1.1's, and the sibling entries that quote it \
            report at `warn` on the strength of it. This one cannot: § 5.2 is a MUST on \
            the recipient, and it strips whitespace from around every name and value, so \
            the whitespace changes nothing any conforming user agent does. The bracket \
            `cookie_attribute_separator_space_missing` stands in, for the same separator.",
    }

    /// A `;` in a `Set-Cookie` line with no attribute after it: one ending the
    /// line, `a=b; Path=/;`, or one straight before another, `a=b;; Path=/`.
    ///
    /// **Every `cookie-av` writes something.** Each fixed form opens on its
    /// name, and `extension-av` is the characters of an attribute nothing else
    /// names, which the draft that revises § 4.1.1 writes as `1*av-octet`. So
    /// the `;` promises an attribute the line never writes, and the line
    /// derives from neither document's grammar. It is not
    /// [`COOKIE_ATTRIBUTE_SEPARATOR_SPACE_MISSING`]'s finding: at the end of
    /// the line no space can follow the `;`, since a field value ends without
    /// whitespace, and between two `;` the space that would follow is the
    /// segment the next paragraph reads, which is a different line.
    ///
    /// **A segment holding only whitespace is not this.** `a=b; ; Path=/`
    /// writes an `SP` where the attribute goes, and `av-octet` admits the
    /// `SP`, so the segment derives as an `extension-av` of one space; what
    /// stands there is the sender's, and whether it was meant is no reading
    /// the grammar makes.
    ///
    /// `info`, on [`COOKIE_ATTRIBUTE_SEPARATOR_SPACE_MISSING`]'s footing and
    /// for its reason: the SHOULD NOT is the sender's, and § 5.2's algorithm,
    /// a MUST on every user agent, reads the empty segment as an attribute
    /// with an empty name and ignores it, so no conforming recipient reads the
    /// line differently. Reported once per line, naming each `;`, because the
    /// sender made one decision per line.
    ///
    // cite(RFC 6265 § 4.1.1, label: set-cookie-string): "set-cookie-header = "Set-Cookie:" SP set-cookie-string set-cookie-string = cookie-pair *( ";" SP cookie-av )"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    // cite(draft-ietf-httpbis-rfc6265bis § 4.1.1): "extension-av      = 1*av-octet"
    // cite(RFC 6265 § 5.2): "Process the attribute-name and attribute-value according to the requirements in the following subsections.  (Notice that attributes with unrecognized attribute-names are ignored.)"
    COOKIE_ATTRIBUTE_EMPTY = {
        id: "cookie_attribute_empty",
        title: "Set-Cookie writes a ';' with no attribute after it",
        message: "",
        default_severity: Severity::Info,
        spec: &[RFC_6265_4_1_1, RFC_6265_5_2],
        strength: Strength::Should,
        departure: "The SHOULD NOT is § 4.1.1's, and the sibling entries that quote it \
            report at `warn` on the strength of it. This one cannot: § 5.2 is a MUST on \
            the recipient, and it reads a `;` with nothing after it as an attribute with \
            an empty name and ignores it, so the empty attribute changes nothing any \
            conforming user agent does. The bracket \
            `cookie_attribute_separator_space_missing` stands in, for the same separator.",
    }

    /// An `Expires` a user agent reads without difficulty and § 4.1.1's
    /// grammar does not admit.
    ///
    /// **Distinct from [`COOKIE_EXPIRES_DATE_MALFORMED`] below it, and what the
    /// recipient can do is why.** That entry says no user agent reads the
    /// value, so the attribute is ignored. This one
    /// cannot say that: RFC 6265 § 5.2.1 sends the user agent to § 5.1.1 for
    /// this attribute and nowhere else, and § 5.1.1's algorithm — a MUST — is
    /// far wider than `rfc1123-date`. It tokenizes on delimiters, and `-` is
    /// one, so `Sun, 30-Aug-2026 02:23:34 GMT` reads as the same instant the
    /// space-separated spelling does. It accepts a two-digit year. It never
    /// looks at the zone, so `UTC` where `GMT` was meant changes nothing. Every
    /// value this entry names therefore expires when the server intended —
    /// which is why a zone that is *not* Universal Time is not here: step 6
    /// takes the time as UTC, so `EST` or JavaScript's `GMT+0100` expires the
    /// cookie hours from the instant written, and that is
    /// [`COOKIE_EXPIRES_ZONE_IGNORED`]'s subject, unless the line's `Max-Age`
    /// sets the expiry instead and the zone costs nothing.
    ///
    /// **That last sentence is a claim about the whole algorithm, and the
    /// algorithm aborts in two places rather than one.** Step 5 bounds each
    /// field on its own — a day-of-month over 31, a year under 1601, an hour
    /// over 23 — and step 6 then asks whether the six values name a day at all,
    /// failing to parse when no such date exists. A `31-Feb` clears every bound
    /// in step 5 and denotes nothing, so a user agent ignores the attribute and
    /// the cookie becomes a session cookie: that is
    /// [`COOKIE_EXPIRES_DATE_MALFORMED`]'s subject, and an entry whose argument
    /// for `info` is that the recipient reads the value must not be the one
    /// that claims it.
    ///
    /// **RFC 850's and asctime's spellings are here too**, though both derive
    /// from `HTTP-date`. RFC 9110 § 5.6.7 refuses them to a sender of
    /// "timestamps defined as HTTP-date", which is what
    /// [`HTTP_DATE_OBSOLETE`](crate::violations::http_date) says at `error`;
    /// `expires-av` is defined as `sane-cookie-date` instead, so the sentence
    /// its sender departs from is § 4.1.1's, and § 5.1.1 reads both. Under
    /// that entry `Sunday, 06-Nov-94 08:49:37 GMT` ranked above a value that
    /// derives from no format at all.
    ///
    /// What is left is real and small: § 4.1.1 asks senders for `rfc1123-date`
    /// and these are not that, so the message travels on the tolerance of its
    /// recipients rather than on the grammar. `info`, because that is the whole
    /// of it — no user agent mis-handles these, and reporting them at a level
    /// that implies otherwise is how a true finding gets configured off along
    /// with the rest of its id.
    ///
    // cite(RFC 6265 § 4.1.1, label: expires-av): "expires-av        = "Expires=" sane-cookie-date"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    // cite(RFC 6265 § 5.1.1): "The user agent MUST use an algorithm equivalent to"
    // cite(RFC 6265 § 5.1.1, label: no-such-date): "If no such date exists, abort these steps and fail to parse the cookie-date."
    COOKIE_EXPIRES_MALFORMED = {
        id: "cookie_expires_malformed",
        title: "Set-Cookie Expires is readable but is not an rfc1123-date",
        message: "",
        default_severity: Severity::Info,
        spec: &[RFC_6265_4_1_1, RFC_6265_5_1_1],
        strength: Strength::Should,
        departure: "The SHOULD NOT is § 4.1.1's, and the sibling entries that quote it \
            report at `warn` on the strength of it. This one cannot: § 5.1.1 is a MUST \
            on the recipient, and it reads every value this entry names. So the two \
            sentences bracket the defect from both sides — the sender did depart from \
            the grammar, and no conforming reader can be affected by it. There is no \
            interoperability failure here to warn anybody about, and `warn` on traffic \
            from most of the web's largest origins is how an operator learns to turn a \
            whole id off.",
    }

    /// An `Expires` value no user agent reads: one that derives from no date
    /// format, names a day that does not exist (`31-Feb`), carries the leap
    /// second `rfc1123-date` stops short of, or names a year before 1601.
    /// § 5.1.1 fails to parse each, and § 5.2.1 then ignores the attribute, so
    /// the cookie lasts for the session where the server wrote a lifetime —
    /// unless the line also carries a `Max-Age` § 5.2.2 reads, which § 5.3
    /// takes the expiry from whatever `Expires` says. The finding then says
    /// so: what is lost is the lifetime a user agent reading `Expires` alone
    /// would have got, and the departure from § 4.1.1 is the same.
    ///
    /// **`_date_malformed`, beside a `_malformed` that names the other half.**
    /// [`COOKIE_EXPIRES_MALFORMED`] is a value outside `sane-cookie-date` that
    /// § 5.1.1 still reads; this one is read by nothing. Nearly all of it
    /// derives from no `rfc1123-date`, which is what the ending says, and the
    /// part says which question failed here: whether the value is a date.
    ///
    /// **One value here is the form § 4.1.1 asked for.** `rfc1123-date` takes
    /// any four-digit year — the floor at 1900 is RFC 5322's, which RFC 2616
    /// does not import — so `Sat, 01 Jan 1600 00:00:00 GMT` departs from no
    /// sentence a sender is held to, and § 5.1.1's floor at 1601 still refuses
    /// it. It is reported here for what it loses, which is this entry's
    /// subject, and its finding says the form is right and the year is what
    /// the algorithm refuses.
    ///
    /// **`warn`, from § 4.1.1's SHOULD NOT, level with `cookie_max_age_malformed`.**
    /// `sane-cookie-date` is a production of the grammar that sentence weakens,
    /// so RFC 9110 § 2.2's MUST NOT is not the argument, though
    /// `http_date_malformed` states it for the same octets in `Date` or
    /// `Last-Modified`. What is lost is the attribute and not the cookie, which
    /// is exactly what `Max-Age=soon` loses under § 5.2.2.
    ///
    // cite(RFC 6265 § 4.1.1, label: expires-av): "expires-av        = "Expires=" sane-cookie-date"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    // cite(RFC 6265 § 5.2.1): "If the attribute-value failed to parse as a cookie date, ignore the cookie-av."
    COOKIE_EXPIRES_DATE_MALFORMED = {
        id: "cookie_expires_date_malformed",
        title: "Set-Cookie Expires is not a date a user agent will read",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_4_1_1, RFC_6265_5_1_1],
        strength: Strength::Should,
    }

    /// An `Expires` § 5.1.1 reads, at an instant other than the one written:
    /// the value names a zone that is not Universal Time — an offset such as
    /// `-0500`, JavaScript's `Date` spelling `GMT+0100 (Central European
    /// Standard Time)`, or one of RFC 5322's North American names — and the
    /// algorithm has no date-token for a zone. Step 6 takes the time as UTC,
    /// so the cookie expires as many hours from the intended instant as the
    /// zone is from GMT.
    ///
    /// **Split from [`COOKIE_EXPIRES_MALFORMED`], whose level is argued from
    /// the recipient reading the value as meant.** That entry is `info`
    /// because no conforming reader is affected; here every conforming reader
    /// is, so the argument is not available, and the finding names the GMT
    /// instant a user agent computes beside the zone it discarded. A line
    /// whose `Max-Age` § 5.2.2 reads stays with that entry: § 5.3 then takes
    /// the expiry from `Max-Age`, and the zone changes nothing.
    ///
    /// **`warn`, from § 4.1.1's SHOULD NOT**, level with
    /// [`COOKIE_EXPIRES_DATE_MALFORMED`]: `rfc1123-date` writes only `GMT`,
    /// and what the departure costs is the expiry the server wrote.
    ///
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    // cite(RFC 6265 § 5.1.1): "year, hour, minute, and second (in UTC) are the day-of-month-"
    // cite(RFC 5322 § 4.3): "EST is semantically equivalent to -0500"
    COOKIE_EXPIRES_ZONE_IGNORED = {
        id: "cookie_expires_zone_ignored",
        title: "Set-Cookie Expires names a zone a user agent discards",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_4_1_1, RFC_6265_5_1_1],
        strength: Strength::Should,
    }

    /// `Expires=` with nothing after the `=`. The bare attribute is
    /// [`COOKIE_EXPIRES_MISSING`]: § 4.1.1 prints the `=` between the name and
    /// the date, so writing neither and writing only the first are different
    /// things a sender did.
    ///
    /// `warn`, from § 4.1.1's SHOULD NOT, as for the unreadable date above:
    /// an empty value is no cookie-date, § 5.2.1 ignores the attribute, and
    /// the cookie lasts for the session. `cookie_path_empty` and
    /// `cookie_domain_empty` are the same shape for their attributes.
    ///
    // cite(RFC 6265 § 4.1.1, label: expires-av): "expires-av        = "Expires=" sane-cookie-date"
    // cite(RFC 6265 § 4.1.1): "Servers SHOULD NOT send Set-Cookie headers that fail to conform to the following grammar:"
    // cite(RFC 6265 § 5.2.1): "If the attribute-value failed to parse as a cookie date, ignore the cookie-av."
    COOKIE_EXPIRES_EMPTY = {
        id: "cookie_expires_empty",
        title: "Set-Cookie Expires is written with no date after its '='",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_4_1_1],
        strength: Strength::Should,
    }

    /// A cookie carrying the `Secure` attribute, sent on a request whose scheme
    /// is not a secure one.
    ///
    /// **The first entry in this subject about the `Cookie` field rather than
    /// the `Set-Cookie` one**, and the sender is the other party: everything
    /// above is a server writing an attribute wrong, and this is a user agent
    /// not honouring one it was written correctly. `_ignored` is the ending for
    /// exactly that.
    ///
    /// § 5.4's algorithm is a MUST and its first step excludes such a cookie
    /// outright, so a request carrying one was not built by that algorithm.
    /// What it costs is the whole point of the attribute: the value the server
    /// marked as too sensitive for clear text is on the wire in clear text, and
    /// by the time this is reported it has already been sent.
    ///
    /// **"As defined by the user agent" is read the way user agents define
    /// it.** A request to the machine the user agent runs on — `localhost`, a
    /// name under it, a loopback address — is a secure channel to them, and a
    /// `Secure` cookie sent there over `http` is not this entry: RFC 6265bis
    /// § 5.8.3 names "localhost" as the host most user agents trust.
    ///
    /// **`Must`, held at `warn`: below the MUST that opens § 5.4, which binds
    /// the user agent sending this field, and one level above
    /// [`COOKIE_SCOPE_IGNORED`]'s `info`.** Both read a store the proxy rebuilt
    /// from the `Set-Cookie` lines it saw, and § 5.3 step 11 lets a later line
    /// replace a cookie of the same name, domain and path. A replacement
    /// without `Secure`, on an exchange that did not pass through here, would
    /// make this request right, and that doubt argues the keyword down for
    /// both. What separates them is what is lost: here it is the value the
    /// server marked too sensitive for clear text, already on the wire.
    ///
    // cite(RFC 6265 § 5.4): "The user agent MUST use an algorithm equivalent to the following algorithm to compute the "cookie-string" from a cookie store and a request-uri:"
    // cite(RFC 6265 § 5.3): "If the cookie store contains a cookie with the same name, domain, and path as the newly created cookie:"
    // cite(RFC 6265 § 5.4): "If the cookie's secure-only-flag is true, then the request-uri's scheme must denote a "secure" protocol (as defined by the user agent)."
    COOKIE_SECURE_IGNORED = {
        id: "cookie_secure_ignored",
        title: "A Secure cookie is sent over a scheme that is not secure",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6265_5_4],
        strength: Strength::Must,
        departure: "The MUST is § 5.4's and binds the user agent that sent the field. \
            The store it is judged against is the proxy's rebuilding of the Set-Cookie \
            lines it saw, and a replacement without Secure on an exchange that did not \
            pass through here would make the request right, the doubt that holds \
            `cookie_scope_ignored` at info. What is lost here is the value itself, in \
            clear text, so it stops one level above that sibling.",
    }

    /// A cookie sent where the store's own rules exclude it: one whose expiry
    /// has passed, one whose `Path` does not path-match the request, or one
    /// whose `Domain` does not domain-match its host.
    ///
    /// **One entry over two sections and three requirements, because the repair
    /// is one and the evidence is the same store.** § 5.3 has a user agent evict
    /// every expired cookie as soon as one exists in the store, and § 5.4's
    /// cookie-list excludes a cookie whose path or domain does not match — so in
    /// every case the request carries a cookie the algorithm that builds a
    /// `Cookie` field would not have included. The message names which and
    /// quotes the section.
    ///
    /// **Two rules declare this entry and they do not overlap**, which is what
    /// a shared entry is for: one reads the store for an expiry or a path the
    /// request is outside of, the other for a host the cookie was never set
    /// for. A third reading — the path, from the other rule — *was* a duplicate
    /// and was deleted rather than declared.
    ///
    /// **`_ignored` and not `_forbidden`**, for the same reason as the entry
    /// above: what was not honoured is an instruction the *server* wrote and
    /// the user agent stored. Nothing prohibits the octets; an algorithm was
    /// not followed.
    ///
    /// `info` rather than `warn`, and the reason is what this rule can see. The
    /// store is the proxy's reconstruction from `Set-Cookie` fields it happened
    /// to observe, so a cookie it believes expired may have been re-set on an
    /// exchange that did not pass through here.
    ///
    // cite(RFC 6265 § 5.3): "The user agent MUST evict all expired cookies from the cookie store if, at any time, an expired cookie exists in the cookie store."
    // cite(RFC 6265 § 5.4): "The request-uri's path path-matches the cookie's path."
    COOKIE_SCOPE_IGNORED = {
        id: "cookie_scope_ignored",
        title: "A cookie is sent where the store's own rules exclude it",
        message: "",
        default_severity: Severity::Info,
        spec: &[RFC_6265_5_3, RFC_6265_5_4],
        strength: Strength::Unstated,
    }

    /// A cookie whose value is none of the ones the applicable `Set-Cookie`
    /// fields established.
    ///
    /// **Uncited, and it is the third entry of this shape in the catalogue.**
    /// Nothing requires a user agent to send back the value a server set — a
    /// script may have written it, another exchange may have re-set it, and the
    /// store this is measured against is the proxy's reconstruction from the
    /// `Set-Cookie` fields it observed. Like
    /// [`conditional_validator_missing`](crate::violations::conditional::CONDITIONAL_VALIDATOR_MISSING)
    /// and
    /// [`digest_credentials_challenge_missing`](crate::violations::digest_credentials::DIGEST_CREDENTIALS_CHALLENGE_MISSING),
    /// what it reports is a state this exchange cannot account for, and a
    /// reference on it would dress a stateful guess as a requirement.
    ///
    /// **Every applicable cookie of the name is compared, not the most specific
    /// one.** § 5.4 sends each stored cookie whose domain and path match, so a
    /// name stored at two paths, or at a host and its parent domain, is on the
    /// line twice with two values, and both are values the exchange set. The
    /// section's order, longer paths first, is only the order the finding
    /// names the stored values in.
    ///
    /// `info`.
    COOKIE_VALUE_CONFLICTING = {
        id: "cookie_value_conflicting",
        title: "A cookie carries a value the observed exchange did not set",
        message: "",
        default_severity: Severity::Info,
        spec: &[],
    }

    /// A cookie sent in a context its `SameSite` attribute excludes.
    ///
    /// **One entry for both values**, because the sender is one and so is the
    /// repair: a user agent attached a cookie the attribute told it to hold
    /// back, and the fix is to hold it back. `Strict` and `Lax` differ in
    /// *which* contexts they exclude — `Lax` keeps its carve-out for top-level
    /// navigations — and the message names which value was in front of the
    /// rule, because that is what the operator reads next.
    ///
    /// **`_ignored` with the two entries above**: the attribute is an
    /// instruction the server wrote and the user agent stored, and nothing here
    /// prohibits the octets.
    ///
    /// `info`, and for one reason more than those entries have. The store is a
    /// reconstruction; and so is the *context* — whether a request is
    /// cross-site is read from `Sec-Fetch-Site`, a field the client chooses to
    /// send, so a request with none is never this finding and a request with
    /// one is trusted to have described itself.
    ///
    // cite(draft-ietf-httpbis-rfc6265bis § 4.1.2.7): "If the "SameSite" attribute's value is "Strict", the cookie will only be sent along with "same-site" requests."
    COOKIE_SAME_SITE_IGNORED = {
        id: "cookie_same_site_ignored",
        title: "A cookie is sent in a context its SameSite excludes",
        message: "",
        default_severity: Severity::Info,
        spec: &[DRAFT_IETF_HTTPBIS_RFC6265BIS],
    }
}

/// The `Max-Age` processing algorithm: the two gates a value passes before a
/// user agent reads a number out of it, and the instruction to drop the
/// attribute when it does not.
pub const RFC_6265_5_2_2: SpecRef = SpecRef {
    spec: "RFC 6265",
    section: Some("5.2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-5.2.2",
    note: "The Max-Age attribute — ignored unless it is a `-`-or-DIGIT first character with an all-DIGIT remainder",
};

/// The `SameSite` attribute, in the draft that defines it. No section: a draft
/// renumbers between revisions, and the value list has moved once already.
/// CHIPS: the `Partitioned` attribute, and the storage step that ignores a
/// partitioned cookie that is not `Secure`.
pub const DRAFT_CUTLER_HTTPBIS_PARTITIONED_COOKIES_01: SpecRef = SpecRef {
    spec: "draft-cutler-httpbis-partitioned-cookies-01",
    section: Some("2.3"),
    url: "https://datatracker.ietf.org/doc/html/draft-cutler-httpbis-partitioned-cookies-01#section-2.3",
    note: "Cookies Having Independent Partitioned State — an expired individual Internet-Draft (revision -01, 2022), the only published definition of the `Partitioned` attribute, whose storage step has a user agent ignore a partitioned cookie whose secure-only-flag is false",
};

pub const DRAFT_IETF_HTTPBIS_RFC6265BIS: SpecRef = SpecRef {
    spec: "draft-ietf-httpbis-rfc6265bis",
    section: None,
    url: "https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis",
    note: "`SameSite` value grammar, the `SameSite=None` requires `Secure` rule, the `__Secure-` and `__Host-` name prefixes, and the storage model's other refusals. No section: a draft renumbers between revisions",
};

/// The defect a parsed [`CookiePathDefect`] reports as.
///
/// The helper answers *what is wrong* and this answers *what it is called*, so
/// the two vocabularies are matched in one place instead of at every rule that
/// validates a cookie path. The match is exhaustive on purpose: a new variant
/// there does not compile until it is named here, which is the only way a
/// defect can fail to reach the catalogue.
pub fn path_defect(defect: &CookiePathDefect<'_>) -> &'static ViolationDef {
    match defect {
        CookiePathDefect::Empty => &COOKIE_PATH_EMPTY,
        CookiePathDefect::NotAbsolute(_) => &COOKIE_PATH_LEADING_SLASH_MISSING,
        CookiePathDefect::PercentEncoding(_) => &COOKIE_PATH_PERCENT_ENCODING_INVALID,
        CookiePathDefect::NonAscii(..) => &COOKIE_PATH_NON_ASCII_CHARACTER_FORBIDDEN,
        CookiePathDefect::ControlCharacter(..) => &COOKIE_PATH_CONTROL_CHARACTER_FORBIDDEN,
        CookiePathDefect::Whitespace(_) => &COOKIE_PATH_WHITESPACE_INVALID,
    }
}

/// The defect a parsed [`CookieDomainDefect`] reports as.
///
/// Both empty forms answer with [`COOKIE_DOMAIN_EMPTY`]: the reader trims
/// before it strips the dot, so `Domain=` and `Domain=.` arrive here as two
/// variants of one thing an operator fixes one way. The last arm hands the
/// question to [`crate::violations::domain`], which is the point of that
/// module — the name syntax under a `Domain` is the same syntax as under any
/// other field, and reports under the same names.
pub fn domain_defect(defect: &CookieDomainDefect) -> &'static ViolationDef {
    match defect {
        CookieDomainDefect::Empty | CookieDomainDefect::EmptyAfterLeadingDot => {
            &COOKIE_DOMAIN_EMPTY
        }
        CookieDomainDefect::WhitespaceOrControl => {
            &crate::violations::domain::DOMAIN_NAME_WHITESPACE_OR_CONTROL_FORBIDDEN
        }
        CookieDomainDefect::Ipv6Literal => &COOKIE_DOMAIN_IPV6_LITERAL_FORBIDDEN,
        CookieDomainDefect::Ipv4Address => &COOKIE_DOMAIN_IPV4_ADDRESS_FORBIDDEN,
        CookieDomainDefect::PreferredName(defect) => preferred_name_defect(defect),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every variant maps to a def, and no two share one: a mapping that
    /// collapsed two variants would silence one defect under the other's
    /// severity, which nothing downstream could notice.
    #[test]
    fn each_path_defect_names_a_defect_of_its_own() {
        let defects = [
            CookiePathDefect::Empty,
            CookiePathDefect::NotAbsolute("login"),
            CookiePathDefect::PercentEncoding(
                crate::helpers::percent_encoding::PercentEncodingDefect::NotHexDigits("%ZZ"),
            ),
            CookiePathDefect::NonAscii("/caf\u{e9}", '\u{e9}'),
            CookiePathDefect::ControlCharacter("/a\tb", '\t'),
            CookiePathDefect::Whitespace("/a b"),
        ];
        let mut ids: Vec<&str> = defects.iter().map(|d| path_defect(d).id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), defects.len(), "two variants share one def");
    }

    /// The `Domain` mapping, spelled out — including the one place two
    /// variants answer with one def, which is a decision and not an oversight.
    #[test]
    fn each_domain_defect_maps_to_its_own_id() {
        for (defect, id) in [
            (CookieDomainDefect::Empty, "cookie_domain_empty"),
            (
                CookieDomainDefect::EmptyAfterLeadingDot,
                "cookie_domain_empty",
            ),
            (
                CookieDomainDefect::WhitespaceOrControl,
                "domain_name_whitespace_or_control_forbidden",
            ),
            (
                CookieDomainDefect::Ipv6Literal,
                "cookie_domain_ipv6_literal_forbidden",
            ),
            (
                CookieDomainDefect::Ipv4Address,
                "cookie_domain_ipv4_address_forbidden",
            ),
            (
                CookieDomainDefect::PreferredName(
                    crate::helpers::domain::PreferredNameDefect::EmptyLabel,
                ),
                "domain_label_empty",
            ),
        ] {
            assert_eq!(domain_defect(&defect).id, id);
        }
    }

    /// Every `Path` defect formats its message at the site, `COOKIE_PATH_MISSING`
    /// now included — the invariant `report_with` asserts.
    ///
    /// It used to hold its own message, and this test pinned that. A response
    /// sets many cookies and this rule answers for each, so a finding has to
    /// name the cookie it is about; a def holding its whole message cannot say
    /// that, because `report` emits it and nothing else. The wording did not
    /// move to the site — two rules report this id and would have kept two
    /// copies of one sentence — it moved to [`COOKIE_PATH_MISSING_WORDING`],
    /// beside the def, which is what the second assertion holds.
    #[test]
    fn every_path_defect_formats_its_message_at_the_site() {
        assert!(COOKIE_PATH_MISSING.message.is_empty());
        assert!(!COOKIE_PATH_MISSING_WORDING.is_empty());
        assert!(!COOKIE_DOMAIN_MISSING_WORDING.is_empty());
        for defect in [
            CookiePathDefect::Empty,
            CookiePathDefect::NotAbsolute("login"),
            CookiePathDefect::PercentEncoding(
                crate::helpers::percent_encoding::PercentEncodingDefect::NotHexDigits("%ZZ"),
            ),
            CookiePathDefect::NonAscii("/caf\u{e9}", '\u{e9}'),
            CookiePathDefect::ControlCharacter("/a\tb", '\t'),
            CookiePathDefect::Whitespace("/a b"),
        ] {
            let def = path_defect(&defect);
            assert!(def.message.is_empty(), "{} holds a message", def.id);
        }
    }

    /// **No cookie entry states `Grammar`.** That strength is RFC 9110 § 2.2's
    /// `MUST NOT`, inherited by a production whose own document says nothing
    /// of its keyword, and RFC 6265 says something: § 4.1.1 writes the whole
    /// `Set-Cookie` grammar as a `SHOULD NOT`, which § 2.2 does not overrule.
    /// The `Cookie` request field's `cookie-pair` is the same section's
    /// production, imported by name, so an entry reporting it in both fields
    /// answers to two sentences at once, and states `Unstated` with the level
    /// argued on the entry, as `content_range_missing` does for its two.
    ///
    /// Two entries stated `Grammar` because they were written for the `Cookie`
    /// reader, where § 2.2 is the argument, and the `Set-Cookie` reader
    /// reported them later without reading the level again: a comma in a
    /// cookie value was an `error` there, beside siblings at `warn` for the
    /// same sentence.
    ///
    /// **An entry is a cookie entry by who reports it, not by its name.** The
    /// test once asked only ids starting `cookie_`, and the cookie-name and an
    /// unreadable `Expires` reported shared ids — `token_*` and
    /// `http_date_*` — that state `Grammar` for every other field reaching
    /// their production. They passed here because their names did not match,
    /// and drew `error` under the sentence this test exists for. So the
    /// second half asks every entry a cookie rule declares.
    #[test]
    fn no_cookie_entry_claims_the_grammar_rfc_6265_weakened() {
        let named = crate::violations::VIOLATIONS
            .iter()
            .filter(|def| def.id.starts_with("cookie_"))
            .copied();
        let declared = crate::rules::REGISTERED_RULES
            .iter()
            .filter(|rule| rule.id().starts_with("cookie_"))
            .flat_map(|rule| rule.violations().iter().copied());
        let mut claiming: Vec<&str> = named
            .chain(declared)
            .filter(|def| def.strength == Strength::Grammar)
            .map(|def| def.id)
            .collect();
        claiming.sort_unstable();
        claiming.dedup();
        assert!(
            claiming.is_empty(),
            "cookie entries stating § 2.2's MUST where § 4.1.1 states a SHOULD NOT: {claiming:?}"
        );
    }
}
