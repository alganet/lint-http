// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::ViolationDef;

/// The one entry, and this rule is the widest declarer of it there will be.
///
/// The fields in its table have no rule of their own counting their lines;
/// every other declarer reads one field and reports the same sentence about it.
/// What stays this rule's own is the *table* — which field definitions have no
/// comma-separated-list alternative — because that is a reading of each
/// field's document rather than of § 5.3.
static DECLARED: &[&ViolationDef] = &[&FIELD_LINE_DUPLICATED];

pub struct SingletonFieldsNotRepeated;

/// The singleton fields this rule counts, each with the reason it is one —
/// the field's own grammar, which is what § 5.3's exception turns on.
///
/// **A field absent from this table draws nothing.** The exception clause asks
/// whether *"at least one alternative of the field's definition allows a
/// comma-separated list"*, which is a fact about the definition and not about
/// the message — so a field this catalogue has not read is not assumed to be a
/// singleton, and the table is the set whose grammars the campaign has read
/// and cited, minus the thirteen whose repetition another rule already reports
/// (named in `description()`).
///
/// **The exclusion is the invariant, and it used to be broken five ways.**
/// `Content-Type`, `ETag`, `Retry-After`, `If-Modified-Since` and
/// `If-Unmodified-Since` sat in this table *and* were counted by the rule that
/// reads each one's value, so one repetition drew this entry twice — two
/// findings a reader has to reconcile before discovering they are one claim.
/// The field's own rule keeps the report, because it says more: that recipients
/// differ over which `Content-Type` member wins, that a combined
/// `If-Modified-Since` is a list of dates the recipient must ignore. **What that
/// costs is the cross-section count, for four of the five.** This rule counts
/// headers plus trailers, and so does `content_type_valid`; `etag_syntax`,
/// `retry_after_date_or_delay` and `conditional_headers_consistent` count header
/// lines only, so one line of those four in each section no longer draws this
/// entry — `trailer_fields_valid` reports the trailer line itself, and § 6.5.1
/// forbids them there outright, which is why the cost is worth the single
/// report.
///
/// Three productions here are too short to quote: `Date = HTTP-date`,
/// `Age = delta-seconds` and `Expires = HTTP-date` all fall under the
/// extractor's floor, stand alone between two paragraphs in their own sections,
/// *and* are separated from their neighbours by blank lines in the collected
/// grammars — the `From = mailbox` shape, where the drag-a-neighbour trick
/// fails too. Each is carried by its section's definitional prose instead, and
/// `Age` by the sentence that says the word *singleton* outright.
//
// cite(RFC 9110 § 10.2.4): "Server = product *( RWS ( product / comment ) )"
// cite(RFC 9110 § 10.1.5): "User-Agent = product *( RWS ( product / comment ) )"
// cite(RFC 9110 § 6.6.1): "The "Date" header field represents the date and time at which the message was originated, having the same semantics as the Origination Date Field (orig-date) defined in Section 3.6.1 of [RFC5322]."
// cite(RFC 9110 § 8.8.2): "The "Last-Modified" header field in a response provides a timestamp indicating the date and time at which the origin server believes the selected representation was last modified"
// cite(RFC 9110 § 14.4): "Content-Range = range-unit SP ( range-resp / unsatisfied-range )"
// cite(RFC 9110 § 14.2): "Range = ranges-specifier"
// cite(RFC 9110 § 13.1.5): "If-Range = entity-tag / HTTP-date"
// cite(RFC 9110 § 11.6.2): "Authorization = credentials"
// cite(RFC 9110 § 11.7.2): "Proxy-Authorization = credentials"
// cite(RFC 9111 § 5.1): "The "Age" response header field conveys the sender's estimate of the time since the response was generated or successfully validated at the origin server."
// cite(RFC 9111 § 5.1): "Although it is defined as a singleton header field, a cache encountering a message with a list-based Age field value SHOULD use the first member of the field value, discarding subsequent ones."
// cite(RFC 9111 § 5.3): "The "Expires" response header field gives the date/time after which the response is considered stale."
//
// The handshake fields of RFC 6455 are counted here because no rule reading
// their values counts their lines. Those rules judge each line as the value it
// is, and leave the count to this table: when they read the joined value
// instead, two key lines were one malformed key, and a key beside an empty line
// one key. RFC 6455 states each repetition in a sentence of its own, and the
// server's version is the one of the three whose definition is a list.
// cite(RFC 6455 § 4.3, label: Sec-WebSocket-Key grammar): "Sec-WebSocket-Key = base64-value-non-empty"
// cite(RFC 6455 § 4.3, label: Sec-WebSocket-Version): "Sec-WebSocket-Version-Client = version"
// cite(RFC 6455 § 4.3, label: Sec-WebSocket-Version-Server): "Sec-WebSocket-Version-Server = 1#version"
// cite(RFC 6455 § 11.3.1): "The |Sec-WebSocket-Key| header field MUST NOT appear more than once in an HTTP request."
// cite(RFC 6455 § 11.3.3): "The |Sec-WebSocket-Accept| header MUST NOT appear more than once in an HTTP response."
// cite(RFC 6455 § 11.3.5): "However, the |Sec-WebSocket-Version| header field MUST NOT appear more than once in an HTTP request."
//
// `Sec-WebSocket-Protocol` is the version's mirror: the client's field is a list
// and the server's one name, and § 11.3.4 forbids the server's repetition in
// those words. Its reader judged two `chat` lines as a token holding a comma.
// cite(RFC 6455 § 4.3, label: Sec-WebSocket-Protocol-Server): "Sec-WebSocket-Protocol-Server = token"
// cite(RFC 6455 § 11.3.4): "However, the |Sec-WebSocket-Protocol| header field MUST NOT appear more than once in an HTTP response."
//
// `Origin` and `Sunset` each have a reader of their own value that reads every
// line or the first, and neither counted them, so a second line with one value
// drew nothing anywhere. `Origin`'s list is space-separated, so a comma join is
// no value of it, and RFC 6454 states the repetition in a sentence of its own;
// `Sunset = HTTP-date` is too short to quote, as `Date` is, and its section's
// definitional sentence carries it.
// cite(RFC 6454 § 7.1): "origin-list         = serialized-origin *( SP serialized-origin )"
// cite(RFC 6454 § 7.3): "The user agent MUST NOT include more than one Origin header field in any HTTP request."
// cite(RFC 8594 § 3): "The Sunset value is an HTTP-date timestamp, as defined in Section 7.1.1.1 of [RFC7231], and SHOULD be a timestamp in the future."
//
// `Upgrade-Insecure-Requests` is one `1`, with no list in its grammar, so two
// lines join to `1, 1`, a value the production does not derive.
// cite(Upgrade Insecure Requests § 3.2.1): ""Upgrade-Insecure-Requests:" *WSP "1" *WSP"
//
// `Content-Transfer-Encoding` names one mechanism, MIME's, and no list of
// them, so two lines join to `binary, 8bit`, which no mechanism derives; its
// own reader took the first line and judged that alone.
// cite(RFC 2045 § 6.1, label: Content-Transfer-Encoding grammar): "encoding := "Content-Transfer-Encoding" ":" mechanism"
const SINGLETON_FIELDS: &[(&str, &str, Split)] = &[
    (
        "content-transfer-encoding",
        "`encoding := \"Content-Transfer-Encoding\" \":\" mechanism` (RFC 2045 §6.1)",
        Split::Forbidden,
    ),
    (
        "server",
        "`Server = product *( RWS ( product / comment ) )` (RFC 9110 §10.2.4)",
        Split::Forbidden,
    ),
    (
        "user-agent",
        "`User-Agent = product *( RWS ( product / comment ) )` (RFC 9110 §10.1.5)",
        Split::Forbidden,
    ),
    (
        "date",
        "`Date = HTTP-date` (RFC 9110 §6.6.1)",
        Split::Forbidden,
    ),
    (
        "last-modified",
        "`Last-Modified = HTTP-date` (RFC 9110 §8.8.2)",
        Split::Forbidden,
    ),
    (
        "content-range",
        "`Content-Range = range-unit SP ( range-resp / unsatisfied-range )` (RFC 9110 §14.4)",
        Split::Forbidden,
    ),
    (
        "range",
        "`Range = ranges-specifier` (RFC 9110 §14.2)",
        Split::Forbidden,
    ),
    (
        "if-range",
        "`If-Range = entity-tag / HTTP-date` (RFC 9110 §13.1.5)",
        Split::Forbidden,
    ),
    (
        "authorization",
        "`Authorization = credentials` (RFC 9110 §11.6.2)",
        Split::Forbidden,
    ),
    (
        "proxy-authorization",
        "`Proxy-Authorization = credentials` (RFC 9110 §11.7.2)",
        Split::Forbidden,
    ),
    (
        "age",
        "`Age = delta-seconds` (RFC 9111 §5.1)",
        Split::Forbidden,
    ),
    (
        "expires",
        "`Expires = HTTP-date` (RFC 9111 §5.3)",
        Split::Forbidden,
    ),
    (
        "cookie",
        "`Cookie = cookie-string` where `cookie-string = cookie-pair *( \";\" SP cookie-pair )` \
         (RFC 6265 §4.2.1)",
        Split::PermittedOverHttp2And3,
    ),
    (
        "sec-websocket-key",
        "`Sec-WebSocket-Key = base64-value-non-empty` (RFC 6455 §4.3)",
        Split::Forbidden,
    ),
    (
        "sec-websocket-accept",
        "`Sec-WebSocket-Accept = base64-value-non-empty` (RFC 6455 §4.3)",
        Split::Forbidden,
    ),
    (
        "sec-websocket-version",
        "`Sec-WebSocket-Version-Client = version` (RFC 6455 §4.3)",
        Split::PermittedInAResponse,
    ),
    (
        "sec-websocket-protocol",
        "`Sec-WebSocket-Protocol-Server = token` (RFC 6455 §4.3)",
        Split::PermittedInARequest,
    ),
    (
        "origin",
        "`origin-list = serialized-origin *( SP serialized-origin )` (RFC 6454 §7.1)",
        Split::Forbidden,
    ),
    (
        "sunset",
        "`Sunset = HTTP-date` (RFC 8594 §3)",
        Split::Forbidden,
    ),
    (
        "upgrade-insecure-requests",
        "`\"Upgrade-Insecure-Requests:\" *WSP \"1\" *WSP` (Upgrade Insecure Requests §3.2.1)",
        Split::Forbidden,
    ),
];

/// Whether a version's own document restores the split this rule reports.
///
/// **Every row but three can only be [`Forbidden`](Self::Forbidden)**, and that
/// is not an accident of which fields have been read: § 5.3's exception turns
/// on the field's *definition*, and no version rewrites a definition. A
/// protocol document that wanted the split back would have to say so about the
/// field by name, and for one field two of them do. The other exception is a
/// definition that differs by direction, which `Sec-WebSocket-Version`'s and
/// `Sec-WebSocket-Protocol`'s do, in opposite directions.
///
/// **`Cookie` is that field, and the licence is not a curiosity.** Its pairs
/// are delimited by a semicolon, so § 5.2's comma cannot recombine them — which
/// RFC 9113 § 8.2.3 states as the reason the field is stuck on one line, in the
/// paragraph before it hands HPACK the exception. Splitting a cookie across
/// field lines is what a compressing sender *should* do, and the concatenation
/// both documents then require is what makes the two spellings the same value.
/// A reading of this field that does not read the version is wrong in one
/// direction or the other: it either reports every HTTP/2 browser request that
/// carries more than one cookie, or it reports no split at all.
///
// cite(RFC 9113 § 8.2.3): "This header field contains multiple values, but does not use a COMMA (",") as a separator, thereby preventing cookie-pairs from being sent on multiple field lines (see Section 5.2 of [HTTP])."
// cite(RFC 9113 § 8.2.3): "To allow for better compression efficiency, the Cookie header field MAY be split into separate header fields, each with one or more cookie-pairs."
// cite(RFC 9114 § 4.2.1): "To allow for better compression efficiency, the Cookie header field ([COOKIES]) MAY be split into separate field lines, each with one or more cookie-pairs, before compression."
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Split {
    /// No document restores it, which is every row but one.
    Forbidden,
    /// RFC 9113 § 8.2.3 and RFC 9114 § 4.2.1 permit it for compression, and
    /// require the lines rejoined with `"; "` before the message is passed
    /// anywhere else.
    PermittedOverHttp2And3,
    /// The field's definition is a list in a response and a singleton in a
    /// request: RFC 6455 writes `Sec-WebSocket-Version` twice, once per
    /// direction, and only the server's is `1#version`.
    PermittedInAResponse,
    /// The mirror: `Sec-WebSocket-Protocol` is `1#token` from the client and
    /// one `token` from the server.
    PermittedInARequest,
}

impl Split {
    /// Whether the version *this field section* arrived on restores the split.
    ///
    /// Per section rather than per transaction, for the reason
    /// `no_connection_specific_fields` states at greater length: a proxy may
    /// have received the request over one version and the response over
    /// another, so the request's version decides nothing about the response's
    /// field lines. A value naming no messaging syntax restores nothing —
    /// that is `http_version_syntax`'s finding, not this rule's.
    ///
    // cite(RFC 9110 § 2.5): "The first digit (major version) indicates the messaging syntax"
    fn permitted_on(self, version: &str, side: &str) -> bool {
        match self {
            Self::Forbidden => false,
            Self::PermittedOverHttp2And3 => {
                matches!(crate::http_version::major(version), Some(2 | 3))
            }
            Self::PermittedInAResponse => side == "Response",
            Self::PermittedInARequest => side == "Request",
        }
    }

    /// What a finding adds when the version was the half that decided it.
    ///
    /// Written on every finding about such a field rather than only where a
    /// reader might doubt it, because the operator's repair is in it: the
    /// delimiter to join the pairs with is the one the exception's own
    /// documents rejoin them with, and an operator told only that the field is
    /// a singleton would reach for § 5.2's comma, which is the octet that
    /// cannot appear here.
    ///
    // cite(RFC 6265 § 5.4): "When the user agent generates an HTTP request, the user agent MUST NOT attach more than one Cookie header field."
    fn caveat(self) -> &'static str {
        match self {
            Self::Forbidden | Self::PermittedInAResponse | Self::PermittedInARequest => "",
            Self::PermittedOverHttp2And3 => {
                ". RFC 6265 §5.4 says it of this field in its own words — a user agent must not \
                 attach more than one Cookie header field — and the split RFC 9113 §8.2.3 and \
                 RFC 9114 §4.2.1 permit for compression belongs to HTTP/2 and HTTP/3 alone: on \
                 this version the pairs belong on one line, joined by the '; ' those documents \
                 rejoin them with"
            }
        }
    }
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_5_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("5.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-5.5",
    note: "Field Values: what a singleton field is, and the sentence saying that \
           detecting an erroneously repeated one improves interoperability",
};
const RFC_9110_5_6_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("5.6.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1",
    note: "Lists: the `#rule` extension — the shape a field's definition has when \
           §5.3's exception applies to it, and the shape no grammar in this rule's \
           table has in the direction it is counted",
};
/// The prohibition stated for `Cookie` in its own document, addressed to the
/// user agent that writes the field.
const RFC_6265_5_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6265",
    section: Some("5.4"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-5.4",
    note: "The Cookie Header — a user agent MUST NOT attach more than one Cookie \
           header field to a request it generates",
};
/// HTTP/2's licence to split that field anyway, and the paragraph before it
/// saying why the field is otherwise stuck on one line.
const RFC_9113_8_2_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9113",
    section: Some("8.2.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.3",
    note: "Compressing the Cookie Header Field — the semicolon that keeps §5.2 from \
           recombining the field, and the compression exception that permits the split \
           anyway, rejoined with \"; \"",
};
/// The same licence in HTTP/3's own words, which is why this is two references
/// and not one.
const RFC_9114_4_2_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9114",
    section: Some("4.2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.1",
    note: "Field Compression — HTTP/3's statement of the same exception, before \
           compression rather than after it",
};
const RFC_9111_5_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("5.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-5.1",
    note: "Age — defined as a singleton header field in as many words, with the \
           recipient's first-member recovery beside it, which is a recipient's \
           SHOULD and not a sender's licence",
};

impl RuleMeta for SingletonFieldsNotRepeated {
    fn id(&self) -> &'static str {
        "singleton_fields_not_repeated"
    }

    fn config_example(&self) -> &'static str {
        r#"# RFC 9110 §5.3's MUST NOT is unconditional, so the shipped severity is error:
# a second field line of a singleton is a defect of the message however a
# recipient recovers from it.
enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Reports a message writing more than one field line of a singleton field. RFC 9110 §5.3: \
         a sender MUST NOT generate multiple field lines with the same name in a message — \
         *whether in the headers or trailers* — unless at least one alternative of the field's \
         definition allows a comma-separated list, and no definition this rule counts has one in \
         the direction it is counted. §5.5 is why the check is worth making at all: it asks senders to \
         anticipate recombination *\"since a singleton field might be erroneously sent with \
         multiple members and detecting such errors improves interoperability\"*.\
         \n\n\
         **The count is per message, not per section.** §5.3's MUST NOT names the headers and \
         trailers together — its second clause forbids *appending* a field line where one \
         already exists — so a `Date` in the header section and another in the trailer section \
         are two field lines of one message and are reported. (Most of these fields are also \
         forbidden in trailers outright by other sentences; that is \
         `trailer_fields_valid`'s question and does not change this one.)\
         \n\n\
         **A field absent from the table draws nothing.** The exception clause turns on the \
         field's *definition*, which a linter cannot read off the wire — so only fields whose \
         grammars this catalogue has read and cited are counted, and an unknown field name is \
         never assumed to be a singleton. They are: `Server`, `User-Agent`, `Date`, \
         `Last-Modified`, `Content-Range`, `Range`, `If-Range`, `Authorization`, \
         `Proxy-Authorization`, `Age`, `Expires`, `Cookie`, `Origin`, `Sunset`, and the \
         WebSocket handshake's `Sec-WebSocket-Key`, `Sec-WebSocket-Accept`, in a request \
         `Sec-WebSocket-Version` and in a response `Sec-WebSocket-Protocol` \
         — for `Age`, RFC 9111 §5.1 says the word *singleton* outright; for `Cookie` RFC 6265 \
         §5.4 states the prohibition in as many words, as RFC 6454 §7.3 does for `Origin` and \
         RFC 6455 §11.3 for each handshake field. The server's `Sec-WebSocket-Version` is `1#version`, so a response \
         may repeat it, and the client's `Sec-WebSocket-Protocol` is `1#token`, so a request \
         may repeat that.\
         \n\n\
         **`Cookie` is the one row a protocol version can excuse, and it is excused on two of \
         them.** RFC 6265 §4.2.1 delimits `cookie-pair`s with a semicolon, so §5.2's comma \
         cannot recombine the lines — RFC 9113 §8.2.3 says exactly that — and RFC 9113 §8.2.3 \
         and RFC 9114 §4.2.1 then permit the split anyway, for compression, requiring the lines \
         rejoined with `\"; \"` before the message is passed anywhere else. So a `Cookie` on \
         several field lines is a defect over HTTP/1.1 and the recommended spelling over HTTP/2 \
         and HTTP/3, and this rule reads the version **the field section itself arrived on** — \
         a request received over one version and a response sent over another are judged \
         separately. No other field in the table has such an exception, and both documents \
         grant it by name.\
         \n\n\
         **Many more singleton fields are deliberately not here**, because their repetition is \
         already reported where their values are read, with the joined value in the finding. \
         Nine carry the check in a rule of their own — `Referer`, `Content-Location`, \
         `Location`, `Max-Forwards`, `From`, `Content-Disposition`, `Content-Type`, `ETag` and \
         `Retry-After` — `If-Modified-Since` and `If-Unmodified-Since` are counted in \
         `conditional_headers_consistent`, `Host` in `host_header` (where RFC 9112 §3.2 adds \
         the recipient's 400), and `Content-Length` reports lines that disagree as \
         `content_length_members_conflicting` instead, because RFC 9110 §8.6 gives that field \
         its own arithmetic for duplicate values, and lines that agree are reported from \
         `content_length_valid`, where the helper deciding the framing has already read them. \
         Beyond those, every field whose own document fixes it to one value counts its own \
         repetition where that value is judged: `Strict-Transport-Security`, \
         `X-Frame-Options`, `X-Content-Type-Options`, `X-XSS-Protection`, the three \
         `Cross-Origin-*-Policy` fields, the five `Sec-Fetch-*` fields, \
         `Origin-Agent-Cluster`, `Deprecation`, `Refresh`, \
         `Access-Control-Allow-Origin`, `Access-Control-Max-Age` (in \
         `cors_response_header_syntax`, since Fetch's extraction fails on a repeated \
         single-value field and the preflight then caches for five seconds) and `Alt-Used`, \
         whose `alt_used_valid` counts it for \
         the same reason `host_header` does: RFC 7838 §5 writes the field as `uri-host [ \":\" \
         port ]`, which prints no `#`, so two lines of it are not one value.\n\n\
         **That list is a census and a census goes stale**, which this one had: it said \
         thirteen while seventeen more sites had been added around it, and a reader counting \
         the fields this catalogue watches would have been told less than half of them. \
         `every_other_declarer_of_this_entry_is_named_here` reads the registry rather than \
         this paragraph, so the next site added fails a test instead of quietly making the \
         sentence wrong.\n\n\
         Five of the fields above moved out of the table rather than being kept out of it: \
         they were in both places, so one repetition drew this entry twice, and the rule \
         reading the value is the one that can say what the repetition costs the recipient.\
         \n\n\
         **What a recipient does with the repetition is each field's own hazard**, and this \
         rule does not guess at it: the finding names the field's grammar and §5.3, not a \
         reconstruction of what any particular recipient would read. §5.2's recombination is \
         defined within a section, and for none of these fields does the recombined value \
         derive from the field's grammar."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_5_3,
            RFC_9110_5_5,
            RFC_9110_5_6_1,
            RFC_9111_5_1,
            RFC_6265_5_4,
            RFC_9113_8_2_3,
            RFC_9114_4_2_1,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **Two field lines of a singleton field are two lines one sender wrote**,
    /// and the count is taken per message — the request's two sections together,
    /// then the response's. The party travels with the judgement, since the one
    /// reporting site cannot tell afterwards which call answered.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nDate: Tue, 15 Nov 1994 08:12:31 GMT\nContent-Type: text/plain\n\nHello",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a list field may span field lines — not this rule's subject)"),
                snippet: "HTTP/1.1 200 OK\nCache-Control: max-age=60\nCache-Control: must-revalidate",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(two Date field lines — `Date = HTTP-date` has no list alternative)"),
                snippet: "HTTP/1.1 200 OK\nDate: Tue, 15 Nov 1994 08:12:31 GMT\nDate: Wed, 16 Nov 1994 08:12:31 GMT",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(two Age field lines — RFC 9111 §5.1 calls the field a singleton)"),
                snippet: "HTTP/1.1 200 OK\nAge: 60\nAge: 120",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "(two Cookie field lines over HTTP/1.1 — the pairs belong on one line, \
                     joined with `; `)",
                ),
                snippet: "GET / HTTP/1.1\nHost: example.com\nCookie: a=1\nCookie: b=2",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some(
                    "(the same two lines over HTTP/2 — RFC 9113 §8.2.3 splits Cookie for \
                     compression, and RFC 9114 §4.2.1 says the same of HTTP/3)",
                ),
                snippet: "GET / HTTP/2.0\nHost: example.com\nCookie: a=1\nCookie: b=2",
            },
        ]
    }
}

impl Rule for SingletonFieldsNotRepeated {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // One finding per section. A singleton the client repeated and one the
        // origin repeated are two senders each breaking the same requirement,
        // and the repair is in a different message for each.
        let mut out = Vec::new();
        out.extend(
            judge(
                &tx.request.headers,
                tx.request.trailers.as_ref(),
                "Request",
                &tx.request.version,
            )
            .into_iter()
            .map(|message| ctx.by_client().report_with(&FIELD_LINE_DUPLICATED, message)),
        );
        if let Some(resp) = &tx.response {
            out.extend(
                judge(
                    &resp.headers,
                    resp.trailers.as_ref(),
                    "Response",
                    &resp.version,
                )
                .into_iter()
                .map(|message| ctx.by_server().report_with(&FIELD_LINE_DUPLICATED, message)),
            );
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &SingletonFieldsNotRepeated;

/// Count each table field across one message's two sections and report every
/// one that is written more than once.
///
/// The count is header lines plus trailer lines, because § 5.3's MUST NOT is
/// about the message and says so — *"whether in the headers or trailers"* —
/// and its second clause forbids appending a line where one already exists,
/// which is exactly what a line in each section is. This is the
/// `content_disposition_token_valid` shape, not
/// [`crate::helpers::headers::singleton_field_preamble`]'s: the preamble's
/// recombining clause is § 5.2's, § 5.2 recombines *within* a section, and a
/// rule counting both sections cannot honestly say what § 5.2 recombines.
// cite(RFC 9110 § 5.3): "a sender MUST NOT generate multiple field lines with the same name in a message (whether in the headers or trailers) or append a field line when a field line of the same name already exists in the message, unless that field's definition allows multiple field line values to be recombined as a comma-separated list"
// cite(RFC 9110 § 5.3, label: the exception's shape): "such as an ABNF rule of #(values) defined in Section 5.6.1"
// cite(RFC 9110 § 5.5): "Fields that only anticipate a single member as the field value are referred to as "singleton fields"."
// cite(RFC 9110 § 5.5): "This is true for both list-based and singleton fields, since a singleton field might be erroneously sent with multiple members and detecting such errors improves interoperability."
///
/// **Every row is asked, and the return is a sentence per field.** Each row is
/// a field with a definition of its own; a message repeating two of them
/// has broken § 5.3 twice, and the two repairs are in two places. The sentence
/// names the field it counted lines of, so answering with the first left the
/// second field with no sentence at all -- an operator who deletes the extra
/// `User-Agent` this named still has a message with two `Date` lines and
/// nothing in the report that says so.
fn judge(
    headers: &hyper::HeaderMap,
    trailers: Option<&hyper::HeaderMap>,
    side: &str,
    version: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    for (name, grammar, split) in SINGLETON_FIELDS {
        // The version is read before the lines are counted, because for the one
        // row it can answer, a permitted split is not a defect a recipient
        // recovers from — it is the spelling the sender was asked for.
        if split.permitted_on(version, side) {
            continue;
        }
        let header_lines = headers.get_all(*name).iter().count();
        let trailer_lines = trailers.map_or(0, |t| t.get_all(*name).iter().count());
        let lines = header_lines + trailer_lines;
        if lines > 1 {
            let where_written = if header_lines > 0 && trailer_lines > 0 {
                " across the header and trailer sections"
            } else if trailer_lines > 0 {
                " in the trailer section"
            } else {
                ""
            };
            let caveat = split.caveat();
            out.push(format!(
                "{side} writes {lines} field lines of '{name}'{where_written}; the field is a \
                 singleton — {grammar} has no comma-separated-list alternative — so a sender \
                 must not generate more than one in a message, whether in the headers or \
                 trailers (RFC 9110 §5.3){caveat}"
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::{HeaderName, HeaderValue};
    use rstest::rstest;

    /// Every other rule that can draw this entry is named in `description()`.
    ///
    /// The paragraph there is a census of where a singleton field's repetition
    /// is reported when it is not reported here, and a census is a claim about
    /// code that keeps being written: it said *thirteen* while seventeen more
    /// declarers had been added around it. What makes the claim checkable is
    /// that it is a claim about the **registry** and not about a spelling — the
    /// rules are asked what they declare, so a site added under any idiom, in
    /// any file, is counted.
    ///
    /// The assertion is on the rule ids rather than on a number, so a failure
    /// says which rule to name rather than that some count moved. Adding a
    /// declarer is meant to fail here: name it in `description()`, then add it
    /// below.
    #[test]
    fn every_other_declarer_of_this_entry_is_named_here() {
        let mut found: Vec<&str> = crate::rules::REGISTERED_RULES
            .iter()
            .filter(|r| {
                r.id() != SingletonFieldsNotRepeated.id()
                    && r.violations()
                        .iter()
                        .any(|v| v.id == FIELD_LINE_DUPLICATED.id)
            })
            .map(|r| r.id())
            .collect();
        found.sort_unstable();

        let mut named = [
            "access_control_allow_origin_valid",
            "alt_used_valid",
            "conditional_headers_consistent",
            "content_disposition_token_valid",
            "content_length_valid",
            "content_location_and_uri_consistent",
            "content_type_valid",
            "cors_response_header_syntax",
            "cross_origin_embedder_policy_valid",
            "cross_origin_opener_policy_valid",
            "cross_origin_resource_policy_valid",
            "deprecation_header_syntax",
            "etag_syntax",
            "from_header_email_syntax",
            "host_header",
            "location_header_uri_valid",
            "max_forwards_numeric",
            "origin_isolated_header_valid",
            "referer_uri_valid",
            "refresh_header_syntax",
            "retry_after_date_or_delay",
            "sec_fetch_dest_value_valid",
            "sec_fetch_mode_value_valid",
            "sec_fetch_site_value_valid",
            "sec_fetch_storage_access_value_valid",
            "sec_fetch_user_value_valid",
            "strict_transport_security_valid",
            "x_content_type_options_present",
            "x_frame_options_value_valid",
            "x_xss_protection_value_valid",
        ];
        named.sort_unstable();

        assert_eq!(
            found,
            named.to_vec(),
            "a rule declaring field_line_duplicated is not named in description()"
        );
    }

    fn cfg() -> crate::config::Config {
        crate::test_helpers::make_test_config_with_enabled_rules(&["singleton_fields_not_repeated"])
    }

    fn run(tx: &crate::http_transaction::HttpTransaction) -> Option<String> {
        crate::test_helpers::run_rule(
            &SingletonFieldsNotRepeated,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg(),
        )
        .map(|v| v.message)
    }

    fn all(tx: &crate::http_transaction::HttpTransaction) -> Vec<String> {
        crate::test_helpers::run_rule_all(
            &SingletonFieldsNotRepeated,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg(),
        )
        .into_iter()
        .map(|v| v.message)
        .collect()
    }

    /// **Each repeated singleton is its own finding.** `judge` walked the
    /// rows and returned at the first field whose lines it had counted, so a
    /// message repeating two of them was told about one. § 5.3 is broken once
    /// per field and repaired once per field, and the sentence names the field
    /// it counted -- so the second one was not merely unstated, it was
    /// unstatable from the report. `run_rule` takes the first of however many,
    /// which is exactly what the masking already satisfied, so this counts.
    #[test]
    fn two_repeated_singletons_are_two_findings() {
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut headers = hyper::HeaderMap::new();
        headers.append(
            "date",
            HeaderValue::from_static("Sun, 30 Aug 2026 10:00:00 GMT"),
        );
        headers.append(
            "date",
            HeaderValue::from_static("Sun, 30 Aug 2026 10:00:00 GMT"),
        );
        headers.append("user-agent", HeaderValue::from_static("a"));
        headers.append("user-agent", HeaderValue::from_static("b"));
        tx.request.headers = headers;
        let found = all(&tx);
        assert_eq!(found.len(), 2, "{found:?}");
        for name in ["'date'", "'user-agent'"] {
            assert!(
                found.iter().any(|m| m.contains(name)),
                "no finding names {name}: {found:?}"
            );
        }
    }

    /// The same, once per section: a request repeating a field and a response
    /// repeating a different one are two senders and two findings. The section
    /// split was already right; what this pins is that widening `judge` did not
    /// make one section's list stand for the other's.
    #[test]
    fn each_section_reports_its_own_repeated_singleton() {
        let mut tx = response_with_lines(&[("server", "a"), ("server", "b")]);
        let mut headers = hyper::HeaderMap::new();
        headers.append("user-agent", HeaderValue::from_static("a"));
        headers.append("user-agent", HeaderValue::from_static("b"));
        tx.request.headers = headers;
        let found = crate::test_helpers::run_rule_all(
            &SingletonFieldsNotRepeated,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg(),
        );
        assert_eq!(
            found.len(),
            2,
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        let parties: Vec<_> = found.iter().filter_map(|v| v.party).collect();
        assert!(parties.contains(&crate::lint::Party::Client), "{parties:?}");
        assert!(parties.contains(&crate::lint::Party::Server), "{parties:?}");
    }

    fn response_with_lines(pairs: &[(&str, &str)]) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let headers = &mut tx.response.as_mut().expect("a response").headers;
        for (name, value) in pairs {
            headers.append(
                HeaderName::from_bytes(name.as_bytes()).expect("a test field name"),
                HeaderValue::from_str(value).expect("a test field value"),
            );
        }
        tx
    }

    /// Two `Cookie` field lines, and the version is the whole verdict.
    ///
    /// RFC 9113 § 8.2.3 and RFC 9114 § 4.2.1 permit the split for compression;
    /// no other version does, and RFC 6265 § 5.4 forbids it in as many words.
    /// **Both directions are asserted from one value**, because a reading that
    /// gets either half alone is the shape this case exists to refuse: silent
    /// everywhere is a false negative on every HTTP/1.1 sender, and loud
    /// everywhere reports the ordinary spelling of a cookie in a browser's
    /// HTTP/2 request.
    #[rstest]
    #[case("HTTP/1.1", true)]
    #[case("HTTP/1.0", true)]
    #[case("HTTP/2.0", false)]
    #[case("HTTP/3.0", false)]
    // A version naming no messaging syntax restores nothing: what it is, is
    // `http_version_syntax`'s finding, and it is not a licence here.
    #[case("nonsense", true)]
    fn a_split_cookie_is_read_against_the_version_that_carried_it(
        #[case] version: &str,
        #[case] reported: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut headers = hyper::HeaderMap::new();
        headers.append("cookie", HeaderValue::from_static("a=1"));
        headers.append("cookie", HeaderValue::from_static("b=2"));
        tx.request.headers = headers;
        tx.request.version = version.to_string();
        assert_eq!(run(&tx).is_some(), reported, "{version}");
    }

    /// The exact sentence, once: the operator is told the delimiter to join the
    /// pairs with, and told that the two versions which permit the split are
    /// not this one.
    #[test]
    fn a_split_cookie_names_the_delimiter_that_rejoins_it() {
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut headers = hyper::HeaderMap::new();
        headers.append("cookie", HeaderValue::from_static("a=1"));
        headers.append("cookie", HeaderValue::from_static("b=2"));
        tx.request.headers = headers;
        assert_eq!(
            run(&tx).expect("reported"),
            "Request writes 2 field lines of 'cookie'; the field is a singleton — `Cookie = \
             cookie-string` where `cookie-string = cookie-pair *( \";\" SP cookie-pair )` (RFC \
             6265 §4.2.1) has no comma-separated-list alternative — so a sender must not \
             generate more than one in a message, whether in the headers or trailers (RFC 9110 \
             §5.3). RFC 6265 §5.4 says it of this field in its own words — a user agent must \
             not attach more than one Cookie header field — and the split RFC 9113 §8.2.3 and \
             RFC 9114 §4.2.1 permit for compression belongs to HTTP/2 and HTTP/3 alone: on this \
             version the pairs belong on one line, joined by the '; ' those documents rejoin \
             them with"
        );
    }

    /// The licence is the field section's own, not the transaction's.
    ///
    /// A proxy may receive a request over HTTP/2 and send its response over
    /// HTTP/1.1 — the corpus this was found in carries exactly that record — so
    /// reading both halves against one version excuses a section no document
    /// excused. Here the request's split is permitted and the response's is
    /// not, and the finding that comes back is the response's.
    #[test]
    fn each_field_section_is_judged_by_the_version_it_arrived_on() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut request_headers = hyper::HeaderMap::new();
        request_headers.append("cookie", HeaderValue::from_static("a=1"));
        request_headers.append("cookie", HeaderValue::from_static("b=2"));
        tx.request.headers = request_headers;
        tx.request.version = "HTTP/2.0".to_string();

        let response = tx.response.as_mut().expect("a response");
        response.version = "HTTP/1.1".to_string();
        response
            .headers
            .append("cookie", HeaderValue::from_static("a=1"));
        response
            .headers
            .append("cookie", HeaderValue::from_static("b=2"));

        let message = run(&tx).expect("the response's split is reported");
        assert!(
            message.starts_with("Response writes 2 field lines of 'cookie'"),
            "{message}"
        );
    }

    /// One line of a singleton draws nothing, and neither does a list field on
    /// however many lines — the exception clause is exactly for it.
    #[test]
    fn single_lines_and_list_fields_draw_nothing() {
        let tx = response_with_lines(&[
            ("date", "Tue, 15 Nov 1994 08:12:31 GMT"),
            ("content-type", "text/plain"),
            ("cache-control", "max-age=60"),
            ("cache-control", "must-revalidate"),
            ("vary", "accept"),
            ("vary", "accept-language"),
        ]);
        assert_eq!(run(&tx), None);
    }

    /// Exact message, pinned once per clause that can vary: the side, the
    /// count, and the field's own grammar parenthetical.
    #[test]
    fn two_date_lines_are_reported_with_the_grammar() {
        let tx = response_with_lines(&[
            ("date", "Tue, 15 Nov 1994 08:12:31 GMT"),
            ("date", "Wed, 16 Nov 1994 08:12:31 GMT"),
        ]);
        assert_eq!(
            run(&tx).expect("reported"),
            "Response writes 2 field lines of 'date'; the field is a singleton — `Date = \
             HTTP-date` (RFC 9110 §6.6.1) has no comma-separated-list alternative — so a sender \
             must not generate more than one in a message, whether in the headers or trailers \
             (RFC 9110 §5.3)"
        );
    }

    /// Every table row reports on its second line, in both directions — the
    /// table is data, and a row that never fired is a row a typo can disable.
    #[rstest]
    #[case("server", "a")]
    #[case("user-agent", "a")]
    #[case("date", "Tue, 15 Nov 1994 08:12:31 GMT")]
    #[case("last-modified", "Tue, 15 Nov 1994 08:12:31 GMT")]
    #[case("content-range", "bytes 0-1/2")]
    #[case("range", "bytes=0-1")]
    #[case("if-range", "\"x\"")]
    #[case("authorization", "Basic dGVzdA==")]
    #[case("proxy-authorization", "Basic dGVzdA==")]
    #[case("age", "60")]
    #[case("expires", "Tue, 15 Nov 1994 08:12:31 GMT")]
    // The twelfth row, on the version its two documents do not excuse. The
    // helpers build HTTP/1.1 messages, which is what makes this an ordinary row
    // here and what the version cases below say out loud.
    #[case("cookie", "a=1")]
    // The two rows whose own readers read each line or the first and counted
    // none, so one value written twice drew nothing anywhere.
    #[case("origin", "https://a.example")]
    #[case("sunset", "Sat, 31 Dec 2050 23:59:59 GMT")]
    #[case("upgrade-insecure-requests", "1")]
    #[case("content-transfer-encoding", "binary")]
    fn every_table_row_fires_on_its_second_line(#[case] name: &str, #[case] value: &str) {
        let tx = response_with_lines(&[(name, value), (name, value)]);
        let msg = run(&tx).unwrap_or_else(|| panic!("{name} not reported in response"));
        assert!(msg.contains(&format!("field lines of '{name}'")), "{msg}");

        // A fresh header map: the shared test request carries a User-Agent of
        // its own, and this test is about exactly two lines.
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut headers = hyper::HeaderMap::new();
        for _ in 0..2 {
            headers.append(
                HeaderName::from_bytes(name.as_bytes()).expect("a test field name"),
                HeaderValue::from_str(value).expect("a test field value"),
            );
        }
        tx.request.headers = headers;
        let msg = run(&tx).unwrap_or_else(|| panic!("{name} not reported in request"));
        assert!(msg.starts_with("Request writes 2 field lines"), "{msg}");
    }

    /// § 5.3's second clause: appending a line where one exists is forbidden
    /// across sections, so one header line plus one trailer line is the
    /// finding — and the message says which sections it counted.
    #[test]
    fn a_header_line_plus_a_trailer_line_is_two_lines_of_one_message() {
        let mut tx = response_with_lines(&[("age", "60")]);
        let mut trailers = hyper::HeaderMap::new();
        trailers.insert("age", HeaderValue::from_static("120"));
        tx.response.as_mut().expect("a response").trailers = Some(trailers);

        let msg = run(&tx).expect("reported");
        assert!(
            msg.contains("2 field lines of 'age' across the header and trailer sections"),
            "{msg}"
        );

        // Two lines wholly inside the trailer section say that instead.
        let mut tx = response_with_lines(&[]);
        let mut trailers = hyper::HeaderMap::new();
        trailers.append("age", HeaderValue::from_static("60"));
        trailers.append("age", HeaderValue::from_static("120"));
        tx.response.as_mut().expect("a response").trailers = Some(trailers);
        let msg = run(&tx).expect("reported");
        assert!(
            msg.contains("2 field lines of 'age' in the trailer section"),
            "{msg}"
        );
    }

    /// What leaving the table costs, said as a test rather than left to the
    /// comment above it. The fields' own rules count header lines only, so one
    /// line in each section is a repetition this rule used to report and no
    /// rule reports now. `trailer_fields_valid` answers for the trailer line
    /// being there at all, which is why the cost is bounded — but it is a cost.
    ///
    /// `ETag` is the exception, and the row stays because the exception is
    /// that field's rule's and not this one's: § 8.8.3 grants `ETag` the
    /// trailer section, so `etag_syntax` reads both and reports a tag in each.
    /// Counting it here as well would be the same repetition drawn twice.
    #[test]
    fn a_field_that_left_the_table_is_not_counted_across_sections_here() {
        let mut tx = response_with_lines(&[("etag", "\"a\"")]);
        let mut trailers = hyper::HeaderMap::new();
        trailers.insert("etag", HeaderValue::from_static("\"b\""));
        tx.response.as_mut().expect("a response").trailers = Some(trailers);
        assert_eq!(run(&tx), None);
    }

    /// Every field whose repetition another rule reports is absent from the
    /// table on purpose — two lines of it draw nothing *here*.
    ///
    /// **The rows are the other half of `description()`'s census**, and the
    /// pair is what keeps one repetition from becoming two findings: the other
    /// test asserts that every declarer is named, this one asserts that no
    /// field a declarer owns is also in the table. Five of the first thirteen
    /// were once in both places and each drew `field_line_duplicated` twice
    /// from one message; the security headers below were never in the table,
    /// and are pinned here so that adding one is a failing test rather than a
    /// double report nobody reads.
    #[rstest]
    #[case("referer", "/a")]
    #[case("content-location", "/a")]
    #[case("location", "/a")]
    #[case("max-forwards", "3")]
    #[case("from", "a@example.com")]
    #[case("content-disposition", "attachment")]
    #[case("host", "example.com")]
    #[case("content-length", "3")]
    #[case("content-type", "text/plain")]
    #[case("etag", "\"x\"")]
    #[case("retry-after", "120")]
    #[case("if-modified-since", "Tue, 15 Nov 1994 08:12:31 GMT")]
    #[case("if-unmodified-since", "Tue, 15 Nov 1994 08:12:31 GMT")]
    #[case("strict-transport-security", "max-age=1")]
    #[case("x-frame-options", "DENY")]
    #[case("x-content-type-options", "nosniff")]
    #[case("x-xss-protection", "0")]
    #[case("cross-origin-opener-policy", "same-origin")]
    #[case("cross-origin-embedder-policy", "require-corp")]
    #[case("cross-origin-resource-policy", "same-origin")]
    #[case("sec-fetch-dest", "document")]
    #[case("sec-fetch-mode", "navigate")]
    #[case("sec-fetch-site", "same-origin")]
    #[case("sec-fetch-user", "?1")]
    #[case("sec-fetch-storage-access", "active")]
    #[case("origin-agent-cluster", "?1")]
    #[case("deprecation", "@1688169599")]
    #[case("refresh", "5")]
    #[case("access-control-allow-origin", "*")]
    fn fields_owned_by_other_rules_draw_nothing_here(#[case] name: &str, #[case] value: &str) {
        let tx = response_with_lines(&[(name, value), (name, value)]);
        assert_eq!(run(&tx), None, "{name}");
    }

    /// RFC 6455 forbids repeating each handshake field in the message it
    /// belongs to, and an empty second line is a second line: a reader of the
    /// joined value sees one key there, and only the count sees two. The
    /// server's `Sec-WebSocket-Version` is `1#version`, so a response may
    /// repeat it and a request may not.
    #[rstest]
    #[case("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==", "")]
    #[case(
        "sec-websocket-key",
        "dGhlIHNhbXBsZSBub25jZQ==",
        "dGhlIHNhbXBsZSBub25jZQ=="
    )]
    #[case("sec-websocket-version", "13", "13")]
    #[case("sec-websocket-version", "13", "")]
    fn a_handshake_request_repeating_a_singleton_is_reported(
        #[case] name: &str,
        #[case] first: &str,
        #[case] second: &str,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction();
        for value in [first, second] {
            tx.request.headers.append(
                HeaderName::from_bytes(name.as_bytes()).expect("a test field name"),
                HeaderValue::from_str(value).expect("a test field value"),
            );
        }
        let message = run(&tx).expect("a finding");
        assert!(message.contains(&format!("'{name}'")), "{message}");
    }

    #[test]
    fn a_response_may_repeat_the_version_and_not_the_accept() {
        let versions = response_with_lines(&[
            ("sec-websocket-version", "13"),
            ("sec-websocket-version", "8"),
        ]);
        assert_eq!(run(&versions), None);
        let accepts = response_with_lines(&[
            ("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
            ("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        ]);
        assert!(run(&accepts).is_some_and(|m| m.contains("'sec-websocket-accept'")));
    }

    /// The mirror of the version: the server's subprotocol is one `token` and
    /// § 11.3.4 forbids a second line of it, while the client's is a list.
    #[test]
    fn a_response_may_not_repeat_the_subprotocol_and_a_request_may() {
        let answered = response_with_lines(&[
            ("sec-websocket-protocol", "chat"),
            ("sec-websocket-protocol", "chat"),
        ]);
        assert!(run(&answered).is_some_and(|m| m.contains("'sec-websocket-protocol'")));
        let mut offered = crate::test_helpers::make_test_transaction();
        for value in ["chat", "superchat"] {
            offered.request.headers.append(
                HeaderName::from_static("sec-websocket-protocol"),
                HeaderValue::from_static(value),
            );
        }
        assert_eq!(run(&offered), None);
    }

    #[test]
    fn needs_no_response() {
        assert!(!SingletonFieldsNotRepeated.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "singleton_fields_not_repeated");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
