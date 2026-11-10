// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Status-code defects — a response whose status describes an exchange that did
//! not happen.
//!
//! **The subject is the status code**, which is neither a field nor a
//! production: it is the response's own control data, and a status code that
//! contradicts its request is wrong in a way no field on either message is.
//! Every entry below is read out of *two* messages — what the server sent and
//! what the client asked for — which is what separates this subject from every
//! other one in this catalogue, where the defect is visible inside one message.
//!
//! **The first two share the word that names them.** A status code whose
//! definition is written in terms of a request field says that field arrived;
//! where it did not, nothing is malformed, nothing is prohibited, and nothing
//! was done twice — the server answered a question nobody asked.
//! `_unsolicited` is the ending for that, and `docs/development.md` carries the
//! argument for it beside the rest of the closed vocabulary.
//!
//! **The third is the same subject and a different word**, which is what keeps
//! the first two honest: a multipart 206 answering a single-range request is a
//! MUST NOT written out, about a response the client did invite. Where a
//! sentence prohibits the message, the entry is `_forbidden`; `_unsolicited` is
//! for the ones no sentence prohibits and the exchange refutes.
//!
//! **The fourth widens what "the other message" can be evidence of.** A `101`
//! is read against the request's *version*, not against a field on it: three
//! documents each say their version has no place for the code, and none of them
//! prohibits it in so many words. So the word is `_unsolicited` for the same
//! reason the first two carry it — what refutes the response is the exchange —
//! and the piece of the exchange doing the refuting is control data on the
//! request line rather than a header field. **A version that withholds the
//! mechanism a client would ask with is a client that could not have asked.**
//!
//! **The fifth is the first entry here after which the exchange has nowhere to
//! go**, and the line it draws is worth having: a `101` that switches to a
//! protocol the client never named is not a status code describing an exchange
//! wrongly — it is a connection that has *left HTTP* for something the client
//! cannot speak. There is no later message to repair it in, which is the loss
//! `upgrade_101_missing` and `upgrade_101_empty` describe too.
//!
//! **The sixth is read out of a third message**, and it is the widest this
//! subject goes: a `101` announces that the connection has stopped speaking
//! HTTP, so HTTP in a *later transaction on the same connection* is evidence the
//! hand-off never took. The other five compare a response with the request it
//! answers; this one compares a connection with a response earlier on it, which
//! is why it needs the history and a connection id to be reported at all.
//!
//! **The seventh is the first here whose sentence is not HTTP's**, and it is
//! the shape the subject was always going to reach: a `101` answering a
//! WebSocket handshake that RFC 6455 § 4.2.1 required the server to refuse. The
//! status code contradicts its request exactly as the others do; what is new is
//! that the contradiction is spelled out by the protocol being upgraded to,
//! which is the only document that says what makes such a request refusable.
//!
//! **The eighth is the second read out of a third message**, and it is the first
//! entry here about a *request*: a `417` says the response chain cannot meet an
//! expectation, and a repeat that keeps the expectation asks again for what was
//! refused. The word is `_ignored` for the reason the `101` entry carries it —
//! nothing is malformed, and what was not acted on is what the status code said.
//! **The subject is why the id reads correctly**: an id built on the field would
//! have named the expectation as the thing ignored, which is a server's
//! behaviour and the opposite of this finding.
//!
//! Five of the eight default to `warn`, which is the severity the rules
//! reporting them had already chosen for themselves: a client handed a
//! response it did not ask for, or cannot parse, has to notice that on its own,
//! and the exchange carries on around it. The three above them each quote a
//! MUST or a MUST NOT addressed to the sender of the response being judged.
//!
//! **This paragraph used to say seven of the eight, and to give the rule as
//! *not how strong the sentence is but whether the exchange can continue*.**
//! That question is still how an entry with no keyword behind it is ranked,
//! and this subject carries more of those than most — but it stopped being
//! what separates these eight when every entry in the catalogue was read
//! against the keyword binding its sender, and two more of them moved above
//! `warn` while the count written here stayed at seven.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
// The sentence a `417` leaves a client with, written in the field's section
// rather than the status code's — defined where the field's entries are, and
// named here for the entry about a request that disregarded it.
use crate::violations::content_range::RFC_9110_15_3_7_2;
use crate::violations::defects;
use crate::violations::expect::RFC_9110_10_1_1;
use crate::violations::method::RFC_9110_9_3_4;
use crate::violations::upgrade::RFC_9110_15_2_2;

/// What a 206 says it is doing, and the field a single-part one has to carry
/// while it does.
pub const RFC_9110_15_3_7: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("15.3.7"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.7",
    note: "206 Partial Content: the status code is a range request being fulfilled, and a single-part 206 MUST carry a `Content-Range` describing the enclosed range",
};

/// What a 416 says it is doing — a rejection of the ranges the request named —
/// and the field a server answering a byte-range request ought to send with it.
pub const RFC_9110_15_5_17: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("15.5.17"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.17",
    note: "416 Range Not Satisfiable: the status code is the rejection of the ranges in the request's `Range` field; a server answering a *byte*-range request SHOULD include `Content-Range: bytes */<complete-length>`",
};

/// The `Upgrade` mechanism, and the one sentence in it about HTTP/1.0: the
/// version that has the field and may not act on it.
pub const RFC_9110_7_8: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("7.8"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-7.8",
    note: "Upgrade — the mechanism a 101 answers, the MUST NOT on switching to a protocol the client did not indicate, and the MUST that a server ignore an `Upgrade` received in an HTTP/1.0 request",
};

/// HTTP/2's account of the field and the status code: neither is part of the
/// version.
pub const RFC_9113_8_6: SpecRef = SpecRef {
    spec: "RFC 9113",
    section: Some("8.6"),
    url: "https://www.rfc-editor.org/rfc/rfc9113.html#section-8.6",
    note: "The Upgrade Header Field — HTTP/2 does not support the 101 status code, and says why: its semantics are not applicable to a multiplexed protocol",
};

/// What a 304 is for, the fields it owes, and the SHOULD NOT that keeps
/// everything else off it. The goal stated in the same sentence is the reason:
/// a response whose whole point is to transfer as little as possible.
/// 412 Precondition Failed: a condition in the request's header fields
/// evaluated to false.
pub const RFC_9110_15_5_13: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("15.5.13"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.13",
    note: "412 Precondition Failed — one or more conditions given in the request header fields evaluated to false when tested on the server",
};

pub const RFC_9110_15_4_5: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("15.4.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4.5",
    note: "304 Not Modified — the fields a 304 MUST send, the SHOULD NOT against any other representation metadata unless it guides cache updates, and the response being terminated by the end of the header section",
};

/// HTTP/3's, which withholds the mechanism and the code in one sentence.
pub const RFC_9114_4_5: SpecRef = SpecRef {
    spec: "RFC 9114",
    section: Some("4.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9114.html#section-4.5",
    note: "HTTP Upgrade — the only place RFC 9114 mentions 101, withholding the upgrade mechanism and the status code together",
};

/// Reading the Client's Opening Handshake: the description a request has to
/// match for a server to accept it, and the sentence saying what a server does
/// with one that does not. The entry it carries is the second half — a `101` is
/// a server having done the opposite.
/// `If-None-Match`: the MUST that answers a false condition with a `304` for
/// `GET` and `HEAD`, and a `412` for everything else.
/// 401 (Unauthorized): the MUST that makes a challenge part of the status, and
/// the SHOULD that tells a client what to do when the same challenge comes
/// back.
pub const RFC_9110_15_5_2: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("15.5.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.2",
    note: "401 (Unauthorized) — the server generating one MUST send a `WWW-Authenticate` containing at least one challenge applicable to the target resource, and a user agent that has already attempted authentication and gets the same challenge back SHOULD show the representation to the user",
};

/// 407 (Proxy Authentication Required): the same MUST, one hop in.
pub const RFC_9110_15_5_8: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("15.5.8"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.8",
    note: "407 (Proxy Authentication Required) — the proxy generating one MUST send a `Proxy-Authenticate` containing a challenge applicable to that proxy for the request",
};

/// `If-Match`: the MUST NOT that keeps an origin server from performing a
/// method whose condition evaluated false, the MAY that answers it with `412`,
/// and the second MAY that answers a change already applied with `2xx`.
pub const RFC_9110_13_1_1: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("13.1.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.1",
    note: "`If-Match`: an origin server MUST NOT perform the method when the condition is false, MAY answer 412, and MAY answer 2xx where the state-changing request appears to have already been applied",
};

pub const RFC_9110_13_1_2: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("13.1.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.2",
    note: "`If-None-Match`: an origin server MUST NOT perform the method when the condition is false and MUST answer with a 304 for GET or HEAD, or a 412 otherwise",
};

pub const RFC_6455_4_2_1: SpecRef = SpecRef {
    spec: "RFC 6455",
    section: Some("4.2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6455.html#section-4.2.1",
    note: "Reading the Client's Opening Handshake — the description a handshake has to match, and the requirement to refuse one that does not, which is what makes a 101 over a malformed key the server's defect",
};

/// 301 Moved Permanently: the permission that lets a user agent change a POST
/// to a GET, and the status named for a server that does not want that.
pub const RFC_9110_15_4_2: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("15.4.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4.2",
    note: "301 Moved Permanently: a user agent MAY change the method from POST to GET, and 308 is the status named for a server that does not want that",
};

/// 302 Found: the same permission, answered by a different status — the
/// alternative is per status, not one shared sentence.
pub const RFC_9110_15_4_3: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("15.4.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4.3",
    note: "302 Found: the same permission, answered by 307 rather than by 308 — the alternative is per status",
};

/// Status Codes: the three-digit code, the range, and what a client does with
/// a value outside it.
pub const RFC_9110_15: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("15"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15",
    note: "Status Codes: the three-digit code, the 100..599 range, the statement that values outside it are invalid, what 600..999 is used for, what a client does with an invalid code, and that a request's interim responses are followed by exactly one final response",
};

/// 405 Method Not Allowed: what the status states, and the field it requires
/// with the clause naming what that field must hold.
/// The status code, and what a response carrying it should say of the legal
/// demand.
pub const RFC_7725_3: SpecRef = SpecRef {
    spec: "RFC 7725",
    section: Some("3"),
    url: "https://www.rfc-editor.org/rfc/rfc7725.html#section-3",
    note: "451 Unavailable For Legal Reasons — the explanation of the legal demand a response SHOULD carry in its body",
};

/// Who is blocking: the `Link` a `451` SHOULD carry, and the `rel` it MUST
/// carry when it does.
pub const RFC_7725_4: SpecRef = SpecRef {
    spec: "RFC 7725",
    section: Some("4"),
    url: "https://www.rfc-editor.org/rfc/rfc7725.html#section-4",
    note: "Identifying Blocking Entities — the entity returning a 451 SHOULD name itself in a Link whose rel is blocked-by",
};

pub const RFC_9110_15_5_6: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("15.5.6"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.6",
    note: "The status code and its MUST — including the clause after \"containing\", which asks the field to hold the methods the target resource supports and so contradicts a list naming the method this response refuses",
};

/// 200 OK: what the status states, the expectation about its content and the
/// exception carved out of it, and the advice naming 204.
pub const RFC_9110_15_3_1: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("15.3.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.1",
    note: "200 (OK): a 200 is expected to contain content \"unless the message framing explicitly indicates that the content has zero length\" — the reported state is that exception, not a breach — and the 204 advice is an \"ought to\" conditioned on the request preferring no content, which is not observable",
};

/// Informational 1xx: the sentence that ends the response at its header
/// section.
pub const RFC_9110_15_2: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("15.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.2",
    note: "Informational 1xx — the class is interim, such a response is terminated by the end of the header section and cannot contain content or trailers, and a server must not send one to an HTTP/1.0 client, which defined no 1xx status codes",
};

/// 204 No Content: the same sentence, written again for this status.
pub const RFC_9110_15_3_5: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("15.3.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.5",
    note: "204 (No Content) — the same sentence, written again for this status",
};

/// 205 Reset Content: the user agent resets the view the request came from,
/// and the server generates no content.
pub const RFC_9110_15_3_6: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("15.3.6"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.6",
    note: "205 Reset Content — the server desires that the user agent reset the document view, and MUST NOT generate content; the framing is ordinary, so a Content-Length of 0 conforms",
};

/// Content Semantics: the one sentence that names all three bodyless statuses
/// together.
pub const RFC_9110_6_4_1: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("6.4.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-6.4.1",
    note: "Content Semantics — the summary that names 1xx, 204 and 304 in one sentence. It is about content, not about header fields; taking it for a rule about fields is what put the 304 in front of two prohibitions that exempt it",
};

/// Content-Length: forbidden outright on two of the three statuses, permitted
/// by name on the third.
pub const RFC_9110_8_6: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("8.6"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6",
    note: "Content-Length — a MUST NOT on 1xx and 204 at any value, and a MAY on a 304 to a conditional GET. That MAY's own MUST NOT (the value must equal the unsent 200's content length) is undecidable from one exchange and is left unenforced",
};

/// Transfer-Encoding: HTTP/1.1's prohibition, with the same 304 carve-out.
pub const RFC_9112_6_1: SpecRef = SpecRef {
    spec: "RFC 9112",
    section: Some("6.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9112.html#section-6.1",
    note: "Transfer-Encoding — a MUST NOT on 1xx and 204, and a MAY on a 304 to a GET. HTTP/1.1's document, so the check does not run on later versions",
};

defects! {
    /// A 206 answering a request that named no range. The status code is
    /// defined as a range request being fulfilled, so a response carrying it
    /// asserts a request that is not there to read — and the client, which
    /// asked for a representation and is being handed a part of one, has no
    /// field of its own to blame.
    ///
    /// **No sentence prohibits this**, and none is needed: the definition says
    /// what the code indicates, and here it indicates something that did not
    /// happen. The finding stands whatever the response's `Content-Range` says,
    /// including when it says nothing — a 206 to a request with no `Range` is
    /// already wrong before its fields are read.
    ///
    /// **A `Range` on another method asks for nothing.** § 14.2 defines range
    /// handling for `GET` alone and has a server ignore the field anywhere
    /// else, so a 206 answering a `POST` or `HEAD` that carried one fulfilled a
    /// range request that, for that method, does not exist. That is a second
    /// sentence, and a MUST where the first is a definition; one entry holds
    /// both for [`STATUS_304_MISSING`]'s reason — one sender, one repair (do
    /// not answer with a part), one loss — so its findings carry no citation
    /// and each message names the section it was read from.
    ///
    /// **Nor does a `Range` in a unit the server answers in another.** A
    /// server that understood `items` would answer in it, so a `206` sending
    /// `bytes 0-9/13060` to `Range: items=0-9` does not, and § 14.2 has an
    /// origin server ignore a `Range` whose unit it does not understand.
    ///
    /// `warn`, and no strength. The definition binds nobody, and § 14.2's MUST
    /// is half the entry, so one entry over both states neither half's
    /// strength. The status and its `Content-Range` say what the client holds,
    /// so it holds a part knowingly and asks again for the whole: a warning's
    /// cost, and not the message a recipient misreads that an `error` names.
    ///
    // cite(RFC 9110 § 15.3.7): "The 206 (Partial Content) status code indicates that the server is successfully fulfilling a range request for the target resource by transferring one or more parts of the selected representation."
    STATUS_206_UNSOLICITED = {
        id: "status_206_unsolicited",
        title: "206 Partial Content answers a request that asked for no range",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_15_3_7, crate::violations::accept_ranges::RFC_9110_14_2],
    }

    /// A `206` that leaves out a header field the `200` it is a part of would
    /// have carried.
    ///
    /// **§ 15.3.7's MUST was quoted four times over and always to say what it
    /// does not require.** The sentence names six fields — `Date`,
    /// `Cache-Control`, `ETag`, `Expires`, `Content-Location` and `Vary` — and
    /// every rule that reached for it reached for the list as an argument that
    /// some *other* field is absent from it: `accept_ranges_and_206_consistent`
    /// cites it to settle that `Accept-Ranges` is not owed on a 206. Nothing
    /// asked whether the six themselves arrived.
    ///
    /// **The same sentence as
    /// [`_304_field_missing`](STATUS_304_FIELD_MISSING), about the other status
    /// code that stands in for a `200`.** § 15.4.5 writes it for a response
    /// that replaces the content and § 15.3.7 for one that encloses part of it,
    /// and the two name the identical six fields. A server dropping a `Vary`
    /// from a `304` is reported at `error` today; the same server dropping the
    /// same `Vary` from a `206` was walked past by the whole catalogue.
    ///
    /// **The requirement is conditional and the condition is not in the
    /// message.** The MUST binds only for a field that *would have been sent in
    /// a 200 (OK) response to the same request* — a `200` that was never sent,
    /// about which the `206` alone says nothing. What answers it is an observed
    /// earlier `200` for the same resource answering the same request, the
    /// `Range` aside. Where no such exchange was seen there is no finding, so
    /// this entry can be silent about a response that plainly violates the
    /// sentence.
    ///
    /// **What the omission costs, for the field real traffic actually drops.**
    /// § 15.3.7's last paragraph makes a 206 heuristically cacheable, so a
    /// cache may store the partial content — and a stored response whose `Vary`
    /// went missing is one the cache will hand to a request whose
    /// `Accept-Encoding` selects a different representation entirely. The other
    /// five are the same shape one step weaker: a client assembling the
    /// representation from its parts is missing a field the whole would have
    /// carried.
    ///
    /// `error`, off the keyword: a MUST binding the server that generated the
    /// response, and the repair is the sender's alone.
    ///
    // cite(RFC 9110 § 15.3.7): "A server that generates a 206 response MUST generate the following header fields, in addition to those required in the subsections below, if the field would have been sent in a 200 (OK) response to the same request: Date, Cache-Control, ETag, Expires, Content-Location, and Vary."
    // cite(RFC 9110 § 15.3.7): "A 206 response is heuristically cacheable; i.e., unless otherwise indicated by explicit cache controls (see Section 4.2.2 of [CACHING])."
    STATUS_206_FIELD_MISSING = {
        id: "status_206_field_missing",
        title: "A 206 omits a header field the 200 it is a part of carried",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_15_3_7],
        strength: Strength::Must,
    }

    /// A 416 answering a request that named no range. The status code is the
    /// rejection of a set of ranges the request wrote, so with no `Range` field
    /// there is no set for it to have rejected.
    ///
    /// The one request that names a range elsewhere is not this defect: a
    /// partial `PUT` writes its range in the request's own `Content-Range`, and
    /// a server refusing *that* has something to be about. § 14.5 leaves the
    /// exchange to private agreement between the two parties, so the rule
    /// reading this entry excludes it at the site — a condition on when the
    /// defect exists, rather than a second defect.
    ///
    /// A `Range` on a method other than `GET` is no range set either: § 14.2
    /// has a server ignore it, so there was nothing for the 416 to reject. Two
    /// sentences, as for the 206 beside it. Nor is a `Range` in a unit the
    /// 416 rejects in another (`items=0-9` answered `bytes */3622`): a server
    /// that understood the unit would answer in it, and § 14.2 has one that
    /// does not ignore the field.
    ///
    /// `warn`, and no strength, as [`STATUS_206_UNSOLICITED`] argues: a
    /// definition and half of § 14.2's MUST, and a status that says plainly
    /// the client received no representation, so it can ask again.
    ///
    // cite(RFC 9110 § 15.5.17): "The 416 (Range Not Satisfiable) status code indicates that the set of ranges in the request's Range header field (Section 14.2) has been rejected either because none of the requested ranges are satisfiable or because the client has requested an excessive number of small or overlapping ranges (a potential denial of service attack)."
    STATUS_416_UNSOLICITED = {
        id: "status_416_unsolicited",
        title: "416 Range Not Satisfiable answers a request that named no range",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_15_5_17, crate::violations::accept_ranges::RFC_9110_14_2],
    }

    /// A `206` answering a range set that is unsatisfiable: every range-spec in
    /// the request's `bytes` ranges-specifier starts at or past the complete
    /// length the `206` states, or is a suffix of zero octets.
    ///
    /// **Read against the 206's own length**, so no history is needed: the
    /// `Content-Range` names the complete length, and § 14.1.2 defines
    /// satisfiability by it. A complete length of `*` states none, and a
    /// multipart `206` carries the lengths in its parts; both are declined,
    /// except for a set of suffixes of zero octets, which no length satisfies
    /// and which is read whatever the `Content-Range` says.
    ///
    /// `_missing`: the `416` the section asks for is not there, and what is
    /// there is a part the client did not ask for.
    ///
    /// `warn`, and the sentence is a SHOULD (answered 2026-10-17, Q136).
    ///
    // cite(RFC 9110 § 14.2): "If all of the preconditions are true, the server supports the Range header field for the target resource, the received Range field-value contains a valid ranges-specifier, and either the range-unit is not supported for that target resource or the ranges-specifier is unsatisfiable with respect to the selected representation, the server SHOULD send a 416 (Range Not Satisfiable) response."
    // cite(RFC 9110 § 14.1.2): "For a GET request, a valid bytes range-spec is satisfiable if it is either:"
    STATUS_416_MISSING = {
        id: "status_416_missing",
        title: "A 206 answers a range set no range of which is satisfiable",
        message: "",
        default_severity: Severity::Warn,
        spec: &[crate::violations::accept_ranges::RFC_9110_14_2],
        strength: Strength::Should,
    }

    /// A 206 in its multipart form, answering a request that asked for one
    /// range. The status is right and the request did ask for something — what
    /// is prohibited is the *form*, and the sentence gives the reason with the
    /// prohibition: a client that did not ask for multiple parts might have no
    /// way to read them, so a response it cannot parse is what it gets for
    /// asking correctly.
    ///
    /// `_forbidden` rather than `_unsolicited`, and the difference is worth
    /// keeping straight beside its neighbours: those two entries are a status
    /// code answering a request that named no range at all, with no sentence
    /// prohibiting them; this one is a MUST NOT, written out, about a message
    /// the client did invite.
    ///
    /// The section is `Content-Range`'s as well — § 15.3.7.2 states two
    /// prohibitions, one about the field in the header section and one about
    /// the response's form — and the [`SpecRef`] sits beside the entry that was
    /// written first.
    ///
    // cite(RFC 9110 § 15.3.7.2): "A server MUST NOT generate a multipart response to a request for a single range, since a client that does not request multiple parts might not support multipart responses."
    STATUS_206_MULTIPART_FORBIDDEN = {
        id: "status_206_multipart_forbidden",
        title: "A multipart 206 answers a request that asked for a single range",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_15_3_7_2],
        strength: Strength::Must,
    }

    /// A `101` carried by a version that has no upgrade mechanism to answer.
    /// The status code announces a connection changing protocol *via the
    /// `Upgrade` field*, and each of the three versions below takes one of the
    /// two halves away: HTTP/1.0 has the field and requires a server to ignore
    /// it, HTTP/2 keeps the mechanism out and says the code's semantics do not
    /// apply to a multiplexed protocol, HTTP/3 withholds both in one sentence.
    /// Whatever such a request wrote, it could not have invited this answer.
    ///
    /// **Three documents, one defect, and this is the entry that argued for
    /// `spec` being a slice.** All three sections are named and no finding
    /// carries any of them: the version is known at the site, which names its
    /// own governing section in the message. Splitting the entry per version
    /// would give one defect three ids for an operator to silence separately,
    /// which is the duplication this catalogue exists to remove — and the ids
    /// would name the versions rather than the defect.
    ///
    /// **`_unsolicited` rather than `_forbidden`, and the sentences are the
    /// reason.** Each of the two states that a version does not support the
    /// code, which is a definition withheld and not a prohibition. That is the
    /// test `status_206_unsolicited` was written against and
    /// `status_206_multipart_forbidden` fails: where a sentence prohibits the
    /// message the entry is `_forbidden`, and here neither does.
    ///
    /// **Two versions, and it used to be three.** The HTTP/1.0 arm was the one
    /// that did not fit: § 7.8 carries a MUST, but addressed to what a server
    /// does with a *field* rather than to the status code — so the ending
    /// argued above was reached by leaving out § 15.2, which prohibits the
    /// response itself for every member of the `1xx` class.
    /// [`STATUS_1XX_FORBIDDEN`](STATUS_1XX_FORBIDDEN) is that MUST NOT, and it
    /// reports the `101` now; `status_101_switching_protocols` declines an
    /// HTTP/1.0 request rather than drawing a second, weaker finding on one
    /// message with one repair. What is left here is the two arms the reasoning
    /// was always right about.
    ///
    /// `warn`, with the subject's other `_unsolicited` and `_ignored` entries. A
    /// `101` is an interim response, and a recipient of a 1xx it does not
    /// expect is entitled to read past it and wait for the final one — so an
    /// exchange carrying this defect is confused rather than stuck, which is
    /// the line the `upgrade_*` entries sit on the other side of.
    ///
    // cite(RFC 9113 § 8.6): "HTTP/2 does not support the 101 (Switching Protocols) informational status code (Section 15.2.2 of [HTTP])."
    // cite(RFC 9114 § 4.5): "HTTP/3 does not support the HTTP Upgrade mechanism (Section 7.8 of [HTTP]) or the 101 (Switching Protocols) informational status code (Section 15.2.2 of [HTTP])."
    STATUS_101_UNSOLICITED = {
        id: "status_101_unsolicited",
        title: "101 Switching Protocols is sent on a version with no upgrade mechanism",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9113_8_6, RFC_9114_4_5],
        strength: Strength::Unstated,
    }

    /// A `101` switching to a protocol the client did not name. The version has
    /// the mechanism and the exchange used it; what is wrong is *which* protocol
    /// the connection now speaks.
    ///
    /// **One entry for three faces of one sentence**, which is how the rule
    /// reporting it already described them: the request carried no `Upgrade`
    /// field at all, or carried one with no protocol on it, or named protocols
    /// and the response chose a different one. In all three the response's
    /// protocol is one the request did not indicate, which is the whole of the
    /// MUST NOT — and an operator silencing this is silencing a server that
    /// switches to protocols of its own choosing, not three separate policies.
    ///
    /// `_forbidden`, because § 7.8 states it as a MUST NOT addressed to the
    /// server. That is the line
    /// [`STATUS_101_UNSOLICITED`] sits on the other side of: there, three
    /// documents withhold a definition and none prohibits the message.
    ///
    /// **`error`, off § 7.8's MUST NOT**, which binds the server that sent the
    /// `101`. What it costs is why the sentence was written: a `101` hands the
    /// connection over — everything after the response's empty line is spoken
    /// in the new protocol, so a client that never named it has nothing to say
    /// and nothing to wait for, the loss
    /// [`upgrade_101_missing`](crate::violations::upgrade::UPGRADE_101_MISSING)
    /// describes too. The `_unsolicited` and `_ignored` entries beside it state
    /// no keyword and rank on whether the exchange survives, which here it does
    /// not.
    ///
    /// **The HTTP already in use, on top of a stack, is not switched to.** A
    /// `101` names its protocols bottom-up, and RFC 2817 answers `Upgrade:
    /// TLS/1.0` with `TLS/1.0, HTTP/1.1`: the client's own HTTP/1.1, carried over
    /// the TLS it asked for. That top member is not compared; the version in use
    /// named alone, or beneath another member, or another version on top, is.
    ///
    // cite(RFC 9110 § 7.8): "A server MUST NOT switch to a protocol that was not indicated by the client in the corresponding request's Upgrade header field."
    STATUS_101_PROTOCOL_FORBIDDEN = {
        id: "status_101_protocol_forbidden",
        title: "A 101 switches to a protocol the client did not indicate",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_7_8],
        strength: Strength::Must,
    }

    /// HTTP spoken on a connection a `101` already handed over. The status code
    /// is defined as a change in the application protocol *being used on this
    /// connection*, so a later HTTP transaction on the same connection is
    /// evidence the change never happened — the response announced a hand-off
    /// and both endpoints carried on as before.
    ///
    /// **`_ignored`, and it is the first entry in this catalogue to use the
    /// word.** No sentence says "MUST NOT send HTTP after a 101": the defect is
    /// derived from what the code indicates, which is why it is neither
    /// `_forbidden` nor a value being measured. And it is not `_conflicting`
    /// either — that word is for two claims about one thing, and here there is
    /// one claim that nothing acted on.
    ///
    /// **The evidence is a third message, which is new for this subject.** Every
    /// other entry here is read out of a response and the request it answers;
    /// this one is read out of a response in *an earlier transaction on the same
    /// connection*, which is why the rule reporting it needs the history and the
    /// connection id. A capture with no connection id cannot produce it, and
    /// that is a limit of the capture rather than a verdict.
    ///
    /// **Which endpoint is at fault is not decidable from here**, and the
    /// message says so by describing the connection rather than a sender: a
    /// client that kept speaking HTTP and a server that answered it are both
    /// consistent with what was recorded. `warn`, because everything on the wire
    /// is legible and the exchange works — what is wrong is that a hand-off was
    /// announced and did not take.
    ///
    /// **HTTP the new protocol carries is the hand-off having taken.** A `101`
    /// names the stack it switches to bottom-up, and where the top of it is HTTP
    /// -- `HTTP/2.0`, `h2c` (which is HTTP/2), or `TLS`, whose upgrade finishes the
    /// HTTP/1.1 request it was asked on -- HTTP of that version afterwards is the
    /// new protocol speaking. HTTP of another version, or after `websocket`, is
    /// still the finding.
    ///
    // cite(RFC 9110 § 15.2.2): "The 101 (Switching Protocols) status code indicates that the server understands and is willing to comply with the client's request, via the Upgrade header field (Section 7.8), for a change in the application protocol being used on this connection."
    STATUS_101_IGNORED = {
        id: "status_101_ignored",
        title: "HTTP continues on a connection a 101 handed off",
        message: "HTTP traffic after 101 Switching Protocols on the same connection; the connection should have been handed off to the upgraded protocol",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_15_2_2],
    }

    /// A `101` completing a handshake the server was required to refuse: the
    /// WebSocket opening handshake it answers carries no `Sec-WebSocket-Key`,
    /// or one that is not the sixteen-byte nonce the field is defined as.
    ///
    /// **The request's defect is somebody else's finding and this is not it.**
    /// The value belongs to [`sec_websocket_key`](crate::violations::sec_websocket_key)
    /// and is reported against the client by the rule that reads the request;
    /// what this entry names is the *answer* — § 4.2.1 opens the description a
    /// server matches a handshake against by saying what to do when it does not
    /// match, which is to stop and return an error status. A `101` is that
    /// server having done the opposite, and only a rule holding both messages
    /// can see it.
    ///
    /// `_forbidden` rather than `_unsolicited`: the sentence prohibits the
    /// response in as many words, which is the test the two `_unsolicited`
    /// entries above are on the other side of.
    ///
    /// `error`: § 4.2.1 tells the server to stop processing this handshake and
    /// answer with an error status, and a `101` is that server having done the
    /// opposite.
    ///
    /// **It used to be `warn`**, and unlike [`STATUS_101_PROTOCOL_FORBIDDEN`]
    /// the hand-off is still not what is wrong here — the client asked for
    /// WebSocket and got WebSocket, and both endpoints can speak it. **What is
    /// missing is a guard rather than a statement**, the line
    /// [`te_connection_option_missing`](crate::violations::te) drew: the nonce
    /// is how a server tells a client that meant to open this handshake from
    /// one that was aimed at it, and a server that skips the check is exposed
    /// rather than confused. Exposed is still what it is; the sentence is what
    /// ranks it.
    ///
    // cite(RFC 6455 § 4.2.1): "the server MUST stop processing the client's handshake and return an HTTP response with an appropriate error code (such as 400 Bad Request)"
    STATUS_101_FORBIDDEN = {
        id: "status_101_forbidden",
        title: "A 101 completes a WebSocket handshake the server had to refuse",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_6455_4_2_1],
        strength: Strength::Must,
    }

    /// A request carrying a `100-continue` expectation after a `417
    /// (Expectation Failed)` answered the same request without one being
    /// dropped.
    ///
    /// The status code says the expectation could not be met by at least one of
    /// the inbound servers, which is a fact about the *chain* and not about this
    /// request: an HTTP/1.0 hop in the middle will fail it again tomorrow. So
    /// § 10.1.1 tells a client that receives one to repeat the request without
    /// the expectation, and a repeat that keeps it asks again for something
    /// already refused.
    ///
    /// **`_ignored`, and the sibling that carries the word is the reason it
    /// reads correctly here**: the subject is the status code, so what was not
    /// acted on is the `417` — never the expectation, which is what an id built
    /// on `expect` would have said instead.
    ///
    /// **Read out of a third message**, like [`STATUS_101_IGNORED`] and unlike
    /// everything else in this subject: the evidence is an *earlier* exchange
    /// with the same method on the same resource, so a rule reporting it needs
    /// the history, and a capture holding one request cannot produce it.
    ///
    /// `warn`. Nothing is malformed and the request is answerable; what it
    /// costs is a round trip that was already known to fail.
    ///
    // cite(RFC 9110 § 10.1.1): "A client that receives a 417 (Expectation Failed) status code in response to a request containing a 100-continue expectation SHOULD repeat that request without a 100-continue expectation, since the 417 response merely indicates that the response chain does not support expectations (e.g., it passes through an HTTP/1.0 server)."
    STATUS_417_IGNORED = {
        id: "status_417_ignored",
        title: "A request repeats an expectation a 417 already refused",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_10_1_1],
        strength: Strength::Should,
    }

    /// A 304 carrying representation metadata beyond the fields it is required
    /// to send. The status code exists to move as little as possible — the
    /// client already holds the representation — so § 15.4.5 lists what a 304
    /// MUST carry and asks a sender for nothing else, unless what it adds is
    /// there to guide a cache update.
    ///
    /// **Decided by the response alone**, which makes it the odd one in this
    /// subject: every other entry here compares a response with the request it
    /// answers or with an earlier message on the connection, and this one is
    /// decided by the status code and a field beside it. The subject is still
    /// the status — the field would be unremarkable under any other code — but
    /// the evidence is in one message. What the finding *says* reads the stored
    /// response the 304 validates, since a cache updates that response's fields
    /// from it (RFC 9111 § 3.2).
    ///
    /// `warn`, and the sentence is a SHOULD NOT: the response is readable and
    /// the cache validation it exists for still works. Where the value repeats
    /// the stored one, what is lost is the economy the code was chosen for;
    /// where it differs, a cache updating from it relabels what it holds.
    ///
    // cite(RFC 9110 § 15.4.5): "Since the goal of a 304 response is to minimize information transfer when the recipient already has one or more cached representations, a sender SHOULD NOT generate representation metadata other than the above listed fields unless said metadata exists for the purpose of guiding cache updates (e.g., Last-Modified might be useful if the response does not have an ETag field)."
    STATUS_304_METADATA_FORBIDDEN = {
        id: "status_304_metadata_forbidden",
        title: "A 304 sends representation metadata beyond the fields it owes",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_15_4_5],
        strength: Strength::Should,
    }

    /// A `304` that leaves out a header field the `200` it stands in for
    /// carried.
    ///
    /// **§ 15.4.5 states a MUST and a SHOULD NOT about the same response, and
    /// only the second had a reader.** [`STATUS_304_METADATA_FORBIDDEN`] is the
    /// SHOULD NOT — no representation metadata beyond the listed fields — and
    /// this is the MUST two paragraphs above it, which is where the list being
    /// referred to comes from: `Content-Location`, `Date`, `ETag` and `Vary`,
    /// then `Cache-Control` and `Expires` on a second line pointing at RFC
    /// 9111. Six fields, one sentence, and a finding per field, because each is
    /// a separate line to put back.
    ///
    /// **The sentence is conditional, and the condition is why the finding
    /// needs two messages.** The MUST binds only for a field that *would have
    /// been sent in a 200 (OK) response to the same request* — a `200` nobody
    /// sent, about which the `304` alone says nothing at all. What makes it
    /// answerable is an earlier `200` for the same resource answering *the same
    /// request*: same method, same target, and the same header fields but for
    /// the precondition that made this one conditional. Where no such exchange
    /// was observed the antecedent is unreached and there is no finding, which
    /// is why this entry is one of the few here that can be silent about a
    /// response that plainly violates the sentence.
    ///
    /// **What it costs, for the one field the caching document is explicit
    /// about.** RFC 9111 § 4.3.4 has a cache identify the stored responses a
    /// `304` freshens by the validators the `304` carries, and where the new
    /// response carries none and the stored one does, the cache MUST NOT use
    /// the new response to update any stored response at all — so a `304` that
    /// drops the `ETag` the `200` sent spends the round trip and freshens
    /// nothing. The other five are the same shape one step weaker: § 15.4.5's
    /// own first paragraph has the recipient use its stored representation *as
    /// if it were the content of a 200 (OK) response*, and a field that `200`
    /// would have carried is one the recipient is then missing from it.
    ///
    /// `error`, off the keyword: a MUST binding the server that generated the
    /// response, and the repair is the sender's alone.
    ///
    // cite(RFC 9110 § 15.4.5): "The server generating a 304 response MUST generate any of the following header fields that would have been sent in a 200 (OK) response to the same request:"
    // cite(RFC 9110 § 15.4.5): "the server is therefore redirecting the client to make use of that stored representation as if it were the content of a 200 (OK) response"
    STATUS_304_FIELD_MISSING = {
        id: "status_304_field_missing",
        title: "A 304 omits a header field the 200 it stands in for carried",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_15_4_5],
        strength: Strength::Must,
    }

    /// Representation metadata on a response that cannot carry content at all —
    /// a `1xx` or a `204`, each terminated by the end of its header section.
    /// The field describes how content was encoded, and there is no content for
    /// it to have been applied to.
    ///
    /// **Uncited because no sentence asks for this, and one leans the other
    /// way.** § 15.3.5 says of a 204 that "Metadata in the response header
    /// fields refer to the target resource and its selected representation
    /// after the requested action was applied" — so metadata on a bodyless
    /// response is *meaningful*, and a server describing a representation the
    /// client is not being sent has a reading to stand on. What keeps the entry
    /// is frequency rather than conformance: in traffic this is a proxy or a
    /// framework adding a coding header to a response it never encoded.
    ///
    /// **Which is exactly why it is not folded into
    /// [`STATUS_304_METADATA_FORBIDDEN`].** That one quotes a SHOULD NOT and
    /// this one quotes nothing; one id over both would put § 15.4.5 behind an
    /// inference, and an operator who reads this entry as a false positive
    /// could not silence it without losing the finding the document does state.
    /// **Where the evidence differs in kind, the entry differs too, even when
    /// the fix is the same.**
    ///
    /// `info`, which is what `_redundant` means: nothing here is unreadable,
    /// nothing is prohibited, and what the finding says is that the field was
    /// avoidable.
    ///
    STATUS_METADATA_REDUNDANT = {
        id: "status_metadata_redundant",
        title: "A response that cannot carry content sends representation metadata",
        message: "",
        default_severity: Severity::Info,
        spec: &[],
    }

    /// A `GET` or `HEAD` whose precondition evaluated false, answered with a
    /// `2xx` instead of a `304`.
    ///
    /// **Any `2xx`, not a `200`.** Each one says the method was performed,
    /// which is the act § 13.1.2 forbids. § 13.2.2 evaluates both fields
    /// before `Range`, so a `206` answering a matching tag beside a range sent
    /// part of a representation the client already holds; a `203` and a `2xx`
    /// no document defines (§ 15 makes it a `200` to its recipient) sent the
    /// whole of one. The message names the status that was sent.
    ///
    /// **One entry over a MUST and a SHOULD, which is a decision and not an
    /// oversight.** § 13.1.2 says an origin server evaluating a false
    /// `If-None-Match` MUST NOT perform the method and MUST answer `304`;
    /// § 13.1.3 says the same about `If-Modified-Since` with `SHOULD NOT` and
    /// `SHOULD`. Two sentences, two strengths — and one sender, one repair, and
    /// one loss: the client already holds the representation and receives it
    /// again. An operator silencing "a false precondition was answered with
    /// the representation" means both, so the two are one id, and the id takes
    /// the weaker sentence's level.
    ///
    /// The cost is that neither section governs a finding, so none carries a
    /// citation and each message names the one it was read from. That is the
    /// trade the shape always makes, and it is the right way round here:
    /// splitting to keep the references would put two ids in front of an
    /// operator for one thing to fix.
    ///
    /// **Distinct from [`STATUS_METADATA_REDUNDANT`]'s reason for *not*
    /// merging.** That entry stands apart from
    /// [`STATUS_304_METADATA_FORBIDDEN`] because one quotes a sentence and the
    /// other quotes nothing — evidence differing in kind. Here both are stated
    /// sentences about the same act, which is the case where merging is safe.
    ///
    /// `warn`, as [`content_range_missing`](crate::violations::content_range::CONTENT_RANGE_MISSING)
    /// is, and for its reason: an entry over a MUST and a SHOULD defaults to
    /// the weaker, because raising it would raise the `If-Modified-Since` half
    /// with the `If-None-Match` one. What either half costs is the bandwidth
    /// the conditional request existed to save; the exchange is complete and
    /// correct.
    STATUS_304_MISSING = {
        id: "status_304_missing",
        title: "A false precondition is answered with a 2xx rather than 304",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_13_1_2, crate::violations::conditional::RFC_9110_13_1_3],
    }

    /// A `304` answering a request that was not a conditional `GET` or `HEAD`
    /// whose condition was false: another method, a `GET` or `HEAD` that
    /// carried neither `If-None-Match` nor `If-Modified-Since`, or one whose
    /// condition the `304`'s own validator says was true.
    ///
    /// **[`STATUS_206_UNSOLICITED`]'s reading of the other status code defined
    /// by the request it answers.** § 15.4.5 says what a `304` indicates, and
    /// here it indicates an exchange that did not happen. On another method no
    /// precondition can produce it: a false `If-None-Match` there is answered
    /// `412` (§ 13.1.2), a false `If-Match` or `If-Unmodified-Since` is `412`
    /// on every method, and `If-Modified-Since` is ignored. On a `GET` or
    /// `HEAD` with neither field, the status tells the client to reuse a stored
    /// response its request never said it holds, and so it does where the only
    /// one was an `If-Modified-Since` that § 13.1.3 has a recipient ignore (no
    /// `HTTP-date`, or more than one line).
    ///
    /// **A true condition solicits no `304` either**, and the definition says
    /// so in its last clause: the `200` is withheld only "for the fact that the
    /// condition evaluated to false". The `304` carries the selected
    /// representation's current `ETag`, so an `If-None-Match` none of whose
    /// tags weakly matches it was true, as is an `If-Modified-Since` (sent
    /// alone) earlier than the `304`'s `Last-Modified`. This face costs more
    /// than the other: the client reuses a copy the server's own validator
    /// says is not current. It is one entry because the sentence and the
    /// repair are one -- answer the request the client made.
    ///
    /// **Only the methods the cited documents define.** A method this
    /// catalogue has no definition for may define its own conditional
    /// semantics, so it is declined rather than measured against a sentence
    /// written for `GET` and `HEAD`.
    ///
    /// `warn`, with the sibling: no sentence prohibits it and none is needed,
    /// since the definition says what the code indicates.
    ///
    // cite(RFC 9110 § 15.4.5): "The 304 (Not Modified) status code indicates that a conditional GET or HEAD request has been received and would have resulted in a 200 (OK) response if it were not for the fact that the condition evaluated to false."
    STATUS_304_UNSOLICITED = {
        id: "status_304_unsolicited",
        title: "304 Not Modified answers a request that was not a conditional GET or HEAD whose condition was false",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_15_4_5],
    }

    /// A state-changing request whose precondition evaluated false, answered
    /// with success: the method was performed, and the lost update the
    /// precondition existed to prevent went through.
    ///
    /// **Three preconditions, one sentence each, and one entry, for the reason
    /// [`STATUS_304_MISSING`] gives.** § 13.1.2 says an origin server MUST NOT
    /// perform a method whose `If-None-Match` evaluated false and MUST answer
    /// `412` for any method but `GET` and `HEAD`; § 13.1.1 and § 13.1.4 say
    /// the same MUST NOT of `If-Match` and `If-Unmodified-Since`, and make the
    /// `412` a MAY beside a second MAY — a `2xx` where the state-changing
    /// request "appears to have already been applied". One sender, one repair
    /// (evaluate the precondition before acting) and one loss, which is the
    /// overwrite the client conditioned against. The message names the field
    /// it was read from and the sentence that governs it.
    ///
    /// **What is reported is a method performed, and the evidence has to show
    /// it.** For `If-None-Match` the `2xx` is the evidence on its own, since
    /// no sentence permits one. For the other two the response has to carry a
    /// validator that differs from the one the resource was last seen with:
    /// the change went through, and the `2xx` § 13.1.1 allows for a change
    /// already in place would have left the tag where it was. A `2xx` that
    /// carries no validator is [`STATUS_412_AMBIGUOUS`]; one whose validator
    /// is unchanged is the permitted answer and draws nothing.
    ///
    /// **`GET` and `HEAD` are outside it, on two sentences.** A false
    /// `If-None-Match` there owes a `304` and is [`STATUS_304_MISSING`]'s. A
    /// false `If-Match` on a `GET` is a case § 13.1.1 calls "only useful in
    /// range requests" and lets "a cache or intermediary" ignore, so a `200`
    /// gives no way to tell an origin that performed the method from a cache
    /// that answered in its place, and neither may be named. `CONNECT`,
    /// `OPTIONS` and `TRACE` are outside it because § 13.2.1 has a server
    /// ignore every precondition on them.
    ///
    /// **The resource's validators come from the exchange's history**, which
    /// is what the precondition is evaluated against: the newest earlier
    /// response for the resource that carried them. A resource the history
    /// never saw a validator on is one this entry cannot evaluate, and it
    /// declines rather than guess; `If-Match: *` is declined for the same
    /// reason, since existence is not a validator a response hands out.
    ///
    /// **`error`, and the strength is the sentence's.** The MUST NOT binds the
    /// origin server, the evidence here is a method that was performed, and
    /// what it cost is the overwrite the whole mechanism exists to refuse.
    ///
    // cite(RFC 9110 § 13.1.2): "An origin server that evaluates an If-None-Match condition MUST NOT perform the requested method if the condition evaluates to false; instead, the origin server MUST respond with either a) the 304 (Not Modified) status code if the request method is GET or HEAD or b) the 412 (Precondition Failed) status code for all other request methods."
    // cite(RFC 9110 § 13.1.1): "An origin server that evaluates an If-Match condition MUST NOT perform the requested method if the condition evaluates to false."
    // cite(RFC 9110 § 13.1.4): "An origin server that evaluates an If-Unmodified-Since condition MUST NOT perform the requested method if the condition evaluates to false."
    // cite(RFC 9110 § 13.1.1): "Alternatively, if the request is a state-changing operation that appears to have already been applied to the selected representation, the origin server MAY respond with a 2xx (Successful) status code"
    STATUS_412_MISSING = {
        id: "status_412_missing",
        title: "A false precondition on a state-changing request is answered with success rather than 412",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_13_1_1, RFC_9110_13_1_2, crate::violations::conditional::RFC_9110_13_1_4],
        strength: Strength::Must,
    }

    /// A `PUT` that created its target's representation, answered `200` or
    /// `204`, the two statuses § 9.3.4 gives a representation that was
    /// modified.
    ///
    /// **What says it was a creation is the client's own precondition.**
    /// `If-None-Match: *` is false wherever the origin has a current
    /// representation (§ 13.1.2), § 13.2.1 has the origin evaluate it before
    /// it performs the method, and a `2xx` says it performed it. So the
    /// condition held, the target had no representation, and the `PUT` made
    /// one, which § 9.3.4 answers with `201`. Had a representation been
    /// current, the condition was false and the `2xx` is
    /// [`STATUS_412_MISSING`]'s, which answers first wherever the history
    /// shows one. Either way a `200` or `204` is wrong, and this entry is the
    /// half no history is needed for.
    ///
    /// **Only `*` alone, and only beside no `If-Match`.** A list holding a `*`
    /// member is not the wildcard. An `If-Match` that held says a
    /// representation existed, which makes the wildcard false and the answer
    /// `412`, not `201`. A history showing the resource absent is one client's
    /// view of a resource another client may have created, and is not read.
    /// A `202` has created nothing yet.
    ///
    /// **`error`, and the strength is the sentence's.** The MUST binds the
    /// origin server, and a client told `200` or `204` believes it replaced a
    /// representation that was there, with no `201` to say one now exists
    /// where none was.
    ///
    // cite(RFC 9110 § 9.3.4): "If the target resource does not have a current representation and the PUT successfully creates one, then the origin server MUST inform the user agent by sending a 201 (Created) response."
    // cite(RFC 9110 § 13.1.2): "If the field value is "*", the condition is false if the origin server has a current representation for the target resource."
    // cite(RFC 9110 § 13.2.1): "a recipient cache or origin server MUST evaluate received request preconditions after it has successfully performed its normal request checks and just before it would process the request content (if any) or perform the action associated with the request method."
    STATUS_201_MISSING = {
        id: "status_201_missing",
        title: "A PUT whose If-None-Match: * held created its target, and is answered without 201",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_9_3_4],
        strength: Strength::Must,
    }

    /// A `GET` or `HEAD` whose `If-None-Match` evaluated false, answered with
    /// `412` rather than the `304` § 13.1.2 requires of those two methods.
    ///
    /// **The other half of [`STATUS_412_MISSING`]'s sentence.** § 13.1.2 fixes
    /// which status answers a false `If-None-Match` by method: `304` for `GET`
    /// and `HEAD`, `412` for the rest. A `412` on a `GET` is the second answer
    /// given where the first is owed.
    ///
    /// **Read out of the one exchange.** § 15.5.13 defines `412` as a
    /// condition in the request's header fields evaluating false, so where
    /// `If-None-Match` is the only precondition the request carried that could
    /// be, the status says which condition failed and nothing needs to be
    /// recomputed. A request that also carried `If-Match` or
    /// `If-Unmodified-Since` is declined, since § 13.2.2 evaluates those first
    /// and answers either with `412` on every method; so is one carrying an
    /// extension's precondition, whose place in that order its own document
    /// defines.
    ///
    /// **`error`, and a different loss from [`STATUS_304_MISSING`]'s.** A
    /// `200` there resends a representation the client already holds. A `412`
    /// here is a full response to a cache revalidating a stored one, and a
    /// cache handed a full response uses it: its client receives the error in
    /// place of a representation that was still good.
    ///
    // cite(RFC 9110 § 13.1.2): "An origin server that evaluates an If-None-Match condition MUST NOT perform the requested method if the condition evaluates to false; instead, the origin server MUST respond with either a) the 304 (Not Modified) status code if the request method is GET or HEAD or b) the 412 (Precondition Failed) status code for all other request methods."
    STATUS_412_FORBIDDEN = {
        id: "status_412_forbidden",
        title: "A GET or HEAD whose If-None-Match was false is answered 412 rather than 304",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_13_1_2],
        strength: Strength::Must,
    }

    /// A `GET` or `HEAD` answered `412` whose `If-Match` names, by the strong
    /// comparison, the entity tag the resource was last seen with.
    ///
    /// **The definition is the sentence**, as it is for
    /// [`STATUS_304_UNSOLICITED`]: § 15.5.13 has a `412` say a condition
    /// evaluated false, and a tag the server itself sent the client, still
    /// current by everything since, is the true one. The deployed shape is a
    /// server that also read an `If-Unmodified-Since` beside the tag, which
    /// § 13.1.4 has a recipient ignore whenever `If-Match` is present; the
    /// finding says so where the request carried both.
    ///
    /// **And a request whose only precondition was an `If-Unmodified-Since`
    /// that § 13.1.4 has a recipient ignore** (no `HTTP-date`, or more than
    /// one line), on any method: ignored, it evaluated nothing, so no
    /// condition was false. And a `412` to `CONNECT`, `OPTIONS` or `TRACE`, on which
    /// § 13.2.1 has a server ignore every precondition this document defines.
    ///
    /// **Read only where nothing else can have been false.** A request that
    /// also carried `If-None-Match` or an extension's `If`-named field is
    /// declined; so is a `412` that carries an `ETag` of its own the tag does
    /// not match, which says the representation changed; so is a resource
    /// last seen with a weak tag, which the strong comparison never matches,
    /// or with none. `*` is not read.
    ///
    /// **`_unsolicited`**: the status answers a condition the request did not
    /// fail. `warn`, with [`STATUS_304_UNSOLICITED`]: no sentence prohibits it,
    /// since the definition says what the code indicates.
    ///
    // cite(RFC 9110 § 15.5.13): "The 412 (Precondition Failed) status code indicates that one or more conditions given in the request header fields evaluated to false when tested on the server"
    STATUS_412_UNSOLICITED = {
        id: "status_412_unsolicited",
        title: "412 Precondition Failed answers a GET or HEAD whose If-Match the server's own tag makes true",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_15_5_13],
    }

    /// A state-changing request whose `If-Match` or `If-Unmodified-Since`
    /// evaluated false, answered with a `2xx` that carries no validator.
    ///
    /// **`_ambiguous`, because the defect is undetermined rather than
    /// absent.** § 13.1.1 and § 13.1.4 say the origin MUST NOT perform the
    /// method, and in the same breath allow a `2xx` where the change "appears
    /// to have already been applied". A response carrying a validator tells
    /// the two apart — [`STATUS_412_MISSING`] is the one whose validator moved
    /// — and a `204` carrying none leaves nothing to read: either a method was
    /// performed that the sentence forbids, or a change already in place was
    /// acknowledged as the sentence permits.
    ///
    /// **`warn` and [`Strength::Unstated`], for the reason
    /// [`crate::violations::method::METHOD_HEAD_CONTENT_LENGTH_AMBIGUOUS`]
    /// gives.** The MUST NOT is quoted because it is the sentence the exchange
    /// would offend if the method was performed; reporting at `error` would
    /// state as settled the one thing the response withholds. What an
    /// operator is told is that a precondition failed and the answer was not
    /// `412`, which is worth knowing on every resource that hands out
    /// validators for this purpose.
    ///
    /// Not a reading of `If-None-Match`: no sentence permits a `2xx` to a
    /// false one, so a bare `2xx` there has nothing to be ambiguous between.
    // cite(RFC 9110 § 13.1.1): "An origin server that evaluates an If-Match condition MUST NOT perform the requested method if the condition evaluates to false."
    // cite(RFC 9110 § 13.1.1): "Alternatively, if the request is a state-changing operation that appears to have already been applied to the selected representation, the origin server MAY respond with a 2xx (Successful) status code"
    STATUS_412_AMBIGUOUS = {
        id: "status_412_ambiguous",
        title: "A false precondition is answered with success, and nothing shows whether the change was already in place",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_13_1_1, crate::violations::conditional::RFC_9110_13_1_4],
    }

    /// A `401 (Unauthorized)` that presents no challenge: no
    /// `WWW-Authenticate` at all, or one whose value holds none.
    ///
    /// **One entry for the two halves of one sentence.** § 15.5.2 asks for the
    /// field *and* for at least one challenge in it, and a client is left the
    /// same way by either failure — told to authenticate and given nothing to
    /// authenticate with. `_missing` names what is absent, which is the
    /// challenge; the message says whether the field was there.
    ///
    /// **The empty-value half is not a syntax finding, and the field's own
    /// grammar is why.** `WWW-Authenticate = [ challenge *( OWS "," OWS
    /// challenge ) ]` brackets the whole list, so a value with nothing in it is
    /// a conforming field line. What it fails is the status definition, which
    /// is exactly the kind of requirement this subject holds: a status code
    /// whose meaning depends on a field, read against the field it depends on.
    ///
    /// `error`: § 15.5.2 says the server generating a `401` MUST send a
    /// `WWW-Authenticate` carrying at least one applicable challenge. Nothing
    /// about the response is unreadable and a client may still have credentials
    /// to retry with; what is lost is the one branch of the exchange the status
    /// exists to open.
    ///
    // cite(RFC 9110 § 15.5.2): "The server generating a 401 response MUST send a WWW-Authenticate header field (Section 11.6.1) containing at least one challenge applicable to the target resource."
    STATUS_401_CHALLENGE_MISSING = {
        id: "status_401_challenge_missing",
        title: "A 401 presents no challenge to authenticate against",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_15_5_2],
        strength: Strength::Must,
    }

    /// A client answering a `401` with the credentials a `401` has already
    /// refused, over and over, against one origin.
    ///
    /// **`_ignored`, and [`STATUS_417_IGNORED`] is the shape it copies**: a
    /// status code told the client something about what to do next, and the
    /// next request does the thing anyway. § 15.5.2 sanctions one attempt and
    /// then says what a user agent does when the *same* challenge comes back —
    /// show the representation to the user, since it usually carries the
    /// diagnostic — and a client still replaying credentials several rounds
    /// later is no longer retrying.
    ///
    /// **Read out of a run of messages rather than a pair**, which is one step
    /// further than the two entries that read a third: the evidence is every
    /// consecutive `401` this origin answered an attempt with, so a rule
    /// reporting it needs the history scoped by origin and a capture holding
    /// one exchange can never produce it.
    ///
    /// **Both terms of the sentence are the entry's, not the rule's.** § 15.5.2
    /// binds a user agent only where the 401 "contains the same challenge as
    /// the prior response" *and* the agent "has already attempted
    /// authentication at least once" — so a run of 401s answering requests that
    /// carried no credentials is not this finding, and neither is a run whose
    /// challenge changes between rounds. A count of consecutive 401s satisfies
    /// neither term and was what this reported: four bare requests to a
    /// protected resource read as a credential replayed four times.
    ///
    /// **A replay is the same credential, sent after the refusal arrived.**
    /// The entry names a credential replayed, and the sentence asks what a
    /// user agent does once the challenge has come back; four calls already in
    /// flight when the first 401 arrived, and four passwords typed one after
    /// another, are neither.
    ///
    /// **How many is a run is the reporting rule's, not this entry's.** No
    /// sentence fixes a number — § 15.5.2 speaks of "at least once" and stops —
    /// so the threshold is a linter's heuristic and lives with the rule that
    /// chose it. What the entry claims is only that the loop happened.
    ///
    /// `warn`, with the two siblings. Every message in the run is well formed
    /// and the server is answering correctly; what is wrong is that the
    /// exchange has stopped going anywhere, and the cost is a credential
    /// replayed at an origin that keeps rejecting it.
    ///
    // cite(RFC 9110 § 15.5.2): "If the 401 response contains the same challenge as the prior response, and the user agent has already attempted authentication at least once, then the user agent SHOULD present the enclosed representation to the user, since it usually contains relevant diagnostic information."
    STATUS_401_IGNORED = {
        id: "status_401_ignored",
        title: "A client replays credentials a 401 keeps refusing",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_15_5_2],
        strength: Strength::Unstated,
    }

    /// A `407 (Proxy Authentication Required)` that presents no challenge: no
    /// `Proxy-Authenticate`, or one whose value holds none.
    ///
    /// **The 401's mirror, and two entries rather than one because the sender
    /// is a different party.** § 15.5.2 addresses the server generating the
    /// response and § 15.5.8 the proxy generating it; an operator chasing one
    /// looks at an origin's configuration and an operator chasing the other
    /// looks at a proxy's. Two senders, two places to fix, two ids — which is
    /// the only reason this catalogue has ever kept a mirror pair apart.
    ///
    /// **The evidence is weaker here, and the entry does not pretend
    /// otherwise.** § 11.6.1 forbids a proxy from modifying a `WWW-Authenticate`
    /// it forwards, so a 401 arriving without one was generated without one.
    /// Nothing says that about `Proxy-Authenticate`, and § 11.7.1 has the field
    /// address only the next outbound client — so a hop between here and the
    /// generator is entitled to have answered for itself.
    ///
    // cite(RFC 9110 § 15.5.8): "The proxy MUST send a Proxy-Authenticate header field (Section 11.7.1) containing a challenge applicable to that proxy for the request."
    STATUS_407_CHALLENGE_MISSING = {
        id: "status_407_challenge_missing",
        title: "A 407 presents no challenge to authenticate against",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_15_5_8],
        strength: Strength::Must,
    }
    /// A `301` answering a `POST`, with a `Location` for the user agent to
    /// follow.
    ///
    /// **`_ambiguous` because nothing chooses.** § 15.4.2 permits a user agent
    /// to change the method from `POST` to `GET` before following the
    /// redirect, and permits it to keep the method; the response says which
    /// only by the status code it chose, and this one does not say. So two
    /// conforming clients issue two different requests to the same `Location`,
    /// and the server that sent it cannot know which arrived.
    ///
    /// **Separate from the `302` entry beside it, and the repair is why.** The
    /// two sections state the same permission and name *different* answers —
    /// `308` for the permanent redirect, `307` for the temporary one — so one
    /// entry would tell half the servers it reports to change what their
    /// redirect means. Same shape as the two challenge statuses: one sentence,
    /// two senders, two fixes, two ids.
    ///
    /// `warn` rather than the `info` this ending sometimes takes: what a
    /// recipient does depends on the answer, which is the line
    /// `content_location_ambiguous` drew from the other side.
    ///
    // cite(RFC 9110 § 15.4.2): "For historical reasons, a user agent MAY change the request method from POST to GET for the subsequent request. If this behavior is undesired, the 308 (Permanent Redirect) status code can be used instead."
    STATUS_301_AMBIGUOUS = {
        id: "status_301_ambiguous",
        title: "A 301 answers a POST, leaving the redirected method undetermined",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_15_4_2],
        strength: Strength::Unstated,
    }

    /// A `302` answering a `POST`, with a `Location` for the user agent to
    /// follow.
    ///
    /// The same permission as the entry above, one section away, and the
    /// alternative it names is `307` rather than `308` — the temporary
    /// redirect that preserves the method. That difference is the whole reason
    /// the pair is two entries.
    ///
    /// `warn`, as [`STATUS_301_AMBIGUOUS`] argues: what the user agent does
    /// next depends on which of the two answers it takes.
    ///
    // cite(RFC 9110 § 15.4.3): "For historical reasons, a user agent MAY change the request method from POST to GET for the subsequent request. If this behavior is undesired, the 307 (Temporary Redirect) status code can be used instead."
    STATUS_302_AMBIGUOUS = {
        id: "status_302_ambiguous",
        title: "A 302 answers a POST, leaving the redirected method undetermined",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_15_4_3],
        strength: Strength::Unstated,
    }

    /// A status code outside 100..599.
    ///
    /// **One entry over three arms**, and the arms differ only in how the value
    /// got here: below 100 the status parser refuses it, so it arrived from a
    /// capture record; 600..999 is three writable digits and § 15 names what is
    /// usually in them, an internal library status that escaped onto the wire;
    /// above 999 no `status-code` can express it at all. Same sender, same
    /// repair, same loss — the message says which arm was in front of the rule.
    ///
    /// **`_invalid` is the document's own word**, and it is the right one past
    /// the grammar too: `600` is a perfectly good `3DIGIT`, and what refuses it
    /// is the range rather than the production. The one arm the production does
    /// refuse takes the same id, because the operator's fix is the same.
    ///
    /// `warn` rather than `error`: § 15 states the recipient's answer and it is
    /// not the end of anything — a client processes the response as though it
    /// were a `5xx`. What is lost is whatever the sender meant, which arrives as
    /// a server error.
    ///
    // cite(RFC 9110 § 15): "All valid status codes are within the range of 100 to 599, inclusive."
    // cite(RFC 9110 § 15, label: what a recipient does with one): "A client that receives a response with an invalid status code SHOULD process the response as if it had a 5xx (Server Error) status code."
    STATUS_INVALID = {
        id: "status_invalid",
        title: "The status code is outside the range 100..599",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_15],
        strength: Strength::Unstated,
    }

    /// A `405` carrying no `Allow` header field.
    ///
    /// The third entry of the shape the two challenge statuses have: a status
    /// whose own definition asks for a field, answering without it. A client
    /// that got here is told its method is not supported and is told nothing
    /// about what would be.
    ///
    /// **An empty value is not this entry.** § 10.2.1 gives `Allow:` a meaning
    /// — the resource allows no methods — and names this very response as where
    /// it is likeliest to be read, so a blank field answers the requirement.
    /// Only a header section with no such line reaches here. **Nor does a
    /// trailer field answer it**: § 6.5.1 forbids one unless the field's own
    /// definition permits it, and § 10.2.1 does not — the message says so when
    /// the capture kept one, because that sender has a different thing to fix.
    ///
    // cite(RFC 9110 § 15.5.6): "The origin server MUST generate an Allow header field in a 405 response containing a list of the target resource's currently supported methods."
    STATUS_405_ALLOW_MISSING = {
        id: "status_405_allow_missing",
        title: "A 405 answers without the Allow field it must generate",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_15_5_6],
        strength: Strength::Must,
    }

    /// A `405` whose `Allow` names the very method the response refuses.
    ///
    /// **The MUST does not stop at the field's name**, and that is where this
    /// entry comes from: its object clause asks the field to list *the target
    /// resource's currently supported methods*, and the status says the method
    /// in the request-line is not one of them. One message, one target
    /// resource, two statements that cannot both hold — so a recipient has
    /// nothing to act on.
    ///
    /// **The comparison is exact**, because a method token is case-sensitive,
    /// and it is confined to this one exchange: which methods the list *should*
    /// have held is the origin server's answer at the time of each request and
    /// moves under the resource, so no other captured message disagrees with
    /// this one.
    ///
    /// **`warn`, and no strength, because one of two statements is false and
    /// only one of the falsehoods breaks § 15.5.6's MUST.** If the `Allow` is
    /// right, the method is supported and the 405 is the wrong answer, which no
    /// keyword forbids; if the status is right, the `Allow` lists a method the
    /// resource does not support, against the MUST. The message cannot say
    /// which, so the entry reports a contradiction for the operator to resolve.
    ///
    // cite(RFC 9110 § 15.5.6): "The 405 (Method Not Allowed) status code indicates that the method received in the request-line is known by the origin server but not supported by the target resource."
    STATUS_405_ALLOW_CONFLICTING = {
        id: "status_405_allow_conflicting",
        title: "A 405 advertises the method it refuses",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_15_5_6],
    }

    /// A `200` whose framing says the content is empty.
    ///
    /// **`_ambiguous` in its exact sense: two readings, and nothing on the wire
    /// chooses.** § 6.4.1 says of every response that is not a HEAD response, a
    /// CONNECT tunnel, a 1xx, a 204 or a 304 that it does include content
    /// "although that content might be of zero length" — so this message is
    /// either a success returning an empty representation, which is
    /// conforming, or the one § 15.3.1 says ought to have been a `204`. The
    /// sentence that would tell them apart is about *the request*, and no field
    /// records whether a client preferred an empty success.
    ///
    /// **The modal is weaker than a SHOULD** — "ought to" — and the state
    /// reported is the very exception § 15.3.1's preceding sentence carves out
    /// of its own expectation. Nothing here is violated, and the entry exists
    /// so an operator can decide which of the two readings their server meant.
    ///
    /// `info`, on
    /// [`content_location_ambiguous`](crate::violations::content_location::CONTENT_LOCATION_AMBIGUOUS)'s
    /// line: a recipient reads zero octets either way. The one that acts on the
    /// difference is a browser navigating, which keeps the document it has on a
    /// 204 and loads an empty one on this 200; for a frame navigated for the
    /// first time, as the hidden frames that draw this mostly are, both leave a
    /// blank page.
    ///
    // cite(RFC 9110 § 15.3.1): "If some aspect of the request indicates a preference for no content upon success, the origin server ought to send a 204 (No Content) response instead."
    // cite(HTML Browsing the Web): "During navigation, servers can respond with 204 or 205 status codes or with `Content-Disposition: attachment` headers, which cause navigation to abort and the navigable to stay on its original active document."
    STATUS_200_AMBIGUOUS = {
        id: "status_200_ambiguous",
        title: "A 200 carries no content, where a 204 would say so on purpose",
        message: "",
        default_severity: Severity::Info,
        spec: &[RFC_9110_15_3_1],
    }

    /// Content octets on a `1xx`, a `204` or a `304`.
    ///
    /// **One sentence names all three statuses**, which is why this is one
    /// entry with one reference where its trailer sibling below needs three:
    /// § 6.4.1 says of these responses that they do not include content, in one
    /// breath, and each status then repeats it in its own section.
    ///
    /// **`error`, with the four entries of this group, and framing is the
    /// argument.** RFC 9112 § 6.3 has such a response end at the first empty
    /// line *regardless of the header fields present* — so octets written after
    /// it are not content a recipient ignores, they are the beginning of
    /// whatever it reads next on that connection. The rule reporting this had
    /// already chosen `error` for itself, and this is the sentence behind that
    /// choice.
    ///
    // cite(RFC 9110 § 6.4.1): "All 1xx (Informational), 204 (No Content), and 304 (Not Modified) responses do not include content."
    STATUS_CONTENT_FORBIDDEN = {
        id: "status_content_forbidden",
        title: "A status that cannot carry content carries some",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_6_4_1],
    }

    /// A `205 (Reset Content)` carrying content: `HTTP/1.1 205` with ten octets
    /// after its header section.
    ///
    /// **Not [`STATUS_CONTENT_FORBIDDEN`]**, whose statuses end at their header
    /// section whatever their fields say. A 205's framing is ordinary, so a
    /// `Content-Length: 0` on it conforms and only content generated is
    /// reported: octets received, or, where none were captured, a
    /// `Content-Length` above zero on a response that is not to `HEAD`.
    ///
    /// What it costs is the status's purpose: the user agent asked to reset
    /// the view it submitted from is handed something to show instead.
    ///
    /// `error`, from the MUST NOT, which binds the server.
    ///
    // cite(RFC 9110 § 15.3.6): "Since the 205 status code implies that no additional content will be provided, a server MUST NOT generate content in a 205 response."
    STATUS_205_CONTENT_FORBIDDEN = {
        id: "status_205_content_forbidden",
        title: "A 205 Reset Content response carries content",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_15_3_6],
        strength: Strength::Must,
    }

    /// A trailer section on a `1xx`, a `204` or a `304`.
    ///
    /// **Three sections and no citation on the finding**, the shape
    /// [`location_missing`](crate::violations::location::LOCATION_MISSING)
    /// has: § 6.4.1's summary is about content only, and what forbids trailers
    /// is each status's own sentence — § 15.2, § 15.3.5, § 15.4.5 — so no one
    /// of them governs a finding about another status, and the message names
    /// the one in front of the rule.
    ///
    /// **What is forbidden is the section, not its members.** The three
    /// sentences say "content or trailers" and RFC 9112 § 6.3 says "message
    /// body or trailer section", so an empty trailer section is this finding
    /// too — a trailer section exists only inside a message body's framing.
    /// Which fields a trailer section may hold is `trailer_fields_valid`'s.
    ///
    /// **`error`, and no strength, with [`STATUS_CONTENT_FORBIDDEN`]: framing is
    /// the argument.** The three sentences state what these responses are, not
    /// what a sender must do, so they bind nobody by keyword. RFC 9112 § 6.3
    /// ends such a response at its header section, so a trailer section after
    /// it is not something a recipient ignores: it is the start of whatever the
    /// recipient reads next on that connection.
    ///
    // cite(RFC 9110 § 15.2): "A 1xx response is terminated by the end of the header section; it cannot contain content or trailers."
    STATUS_TRAILERS_FORBIDDEN = {
        id: "status_trailers_forbidden",
        title: "A status that ends at its header section carries a trailer section",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_15_2, RFC_9110_15_3_5, RFC_9110_15_4_5],
    }

    /// A `Content-Length` on a `1xx` or a `204`, at any value.
    ///
    /// **Presence is the whole test and `0` is not an exception** — which is
    /// the entry's reason for existing, because `204` with `Content-Length: 0`
    /// is the form a server writes precisely believing it is being explicit
    /// about emptiness. No value is parsed here; the field's syntax is
    /// `content_length_valid`'s.
    ///
    /// **The `304` is deliberately outside this entry.** § 8.6 permits the
    /// field on one by name and gives it a defined meaning, the length of the
    /// `200` that was not sent — and that permission's own MUST NOT compares
    /// against octets no capture holds, so it is left unenforced rather than
    /// reported as though the permission were a defect.
    ///
    // cite(RFC 9110 § 8.6): "A server MUST NOT send a Content-Length header field in any response with a status code of 1xx (Informational) or 204 (No Content)."
    STATUS_CONTENT_LENGTH_FORBIDDEN = {
        id: "status_content_length_forbidden",
        title: "A 1xx or 204 carries a Content-Length field",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_8_6],
        strength: Strength::Must,
    }

    /// A `Transfer-Encoding` on a `1xx` or a `204` over a version that has the
    /// field.
    ///
    /// The same shape as the entry above, one document over and with the same
    /// `304` carve-out. **The version condition is not in the sentence** — it
    /// has none — it is in which document the sentence is in: RFC 9112 is
    /// HTTP/1.1's, and over HTTP/2 and HTTP/3 the field must not appear at all,
    /// whatever the status, which
    /// [`field_connection_specific_forbidden`](crate::violations::field) is
    /// for. Reporting it here as well would be two findings for one field.
    ///
    // cite(RFC 9112 § 6.1): "A server MUST NOT send a Transfer-Encoding header field in any response with a status code of 1xx (Informational) or 204 (No Content)."
    STATUS_TRANSFER_ENCODING_FORBIDDEN = {
        id: "status_transfer_encoding_forbidden",
        title: "A 1xx or 204 carries a Transfer-Encoding field",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9112_6_1],
        strength: Strength::Must,
    }

    /// A `1xx` answering an HTTP/1.0 request.
    ///
    /// **The id names the class because the sentence does.** § 15.2's MUST NOT
    /// is about any 1xx — HTTP/1.0 defined none of them, so a client on that
    /// version cannot place any interim response at all.
    ///
    /// **And the reading is now the class's too.** This entry was reported from
    /// inside `status_103_early_hints_before_final`, whose scope gate is the
    /// status code `103`, so the sentence was applied to one member and a `100
    /// (Continue)` answering an HTTP/1.0 request — the shape it most plainly
    /// covers — drew nothing. `status_1xx_vs_request_version` is scoped to
    /// `100..=199` and is the only rule that declares this entry.
    ///
    /// **The `101` is in it, and the entry beside it is why that had to be
    /// decided rather than assumed.**
    /// [`STATUS_101_UNSOLICITED`](STATUS_101_UNSOLICITED) covered that member on
    /// § 7.8, which binds what a server does with an `Upgrade` *field* rather
    /// than the status code — the reason that entry is `_unsolicited` and
    /// claims no keyword. Two sentences, one sender, one repair: the response
    /// is reported here, on the one that prohibits it, and that entry keeps the
    /// two versions whose sections withhold a definition instead.
    ///
    /// Both digits decide it, not the major one: HTTP/1.1 is the version that
    /// has 1xx, so the minor digit is the whole gate.
    ///
    // cite(RFC 9110 § 15.2): "Since HTTP/1.0 did not define any 1xx status codes, a server MUST NOT send a 1xx response to an HTTP/1.0 client."
    STATUS_1XX_FORBIDDEN = {
        id: "status_1xx_forbidden",
        title: "An interim response answers a client whose version has none",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_15_2],
        strength: Strength::Must,
    }

    /// A `103 (Early Hints)` recorded as *the* response to a request.
    ///
    /// **`_ambiguous` in the table's own sense, and the message says both
    /// readings out loud**: § 15 has a request's interim responses followed by
    /// exactly one final response, and this model records one response per
    /// request — so either the final response never arrived, or a recipient
    /// took the interim one for it. Nothing in the record chooses.
    ///
    /// **The second reading is why the entry is worth having**, and RFC 8297's
    /// Security Considerations are about exactly it: a client that mishandles
    /// an informational response as a final one goes on to read the responses
    /// to later requests on that connection as part of it.
    ///
    /// `warn` rather than the `info` this ending takes where nothing depends on
    /// the answer — here a great deal does.
    ///
    // cite(RFC 9110 § 15): "A single request can have multiple associated responses: zero or more "interim" (non-final) responses with status codes in the "informational" (1xx) range, followed by exactly one "final" response with a status code in one of the other ranges."
    STATUS_103_AMBIGUOUS = {
        id: "status_103_ambiguous",
        title: "A 103 stands where the one final response should be",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_15],
    }

    /// A `451` with no `Link` whose relation types include `blocked-by`.
    ///
    /// **The status says a legal demand is being obeyed and not by whom.** §
    /// 3 notes the server answering might not be the origin, and § 4 lists
    /// ISPs, cache providers and DNS servers as entities that block, so the
    /// field is the one place the response names which of them answered. A
    /// client that cannot tell an ISP's block from the origin's has no one to
    /// ask about it.
    ///
    /// `warn`, from the SHOULD. § 4's MUST (`rel` is `blocked-by`) binds a
    /// `Link` used for this purpose, so a `Link` naming other relations is
    /// read as the purpose not being served, which is this entry, rather
    /// than as a broken MUST: nothing says which member was meant.
    ///
    // cite(RFC 7725 § 4): "When an entity blocks access to a resource and returns status 451, it SHOULD include a "Link" HTTP header field [RFC5988] whose value is a URI reference [RFC3986] identifying itself."
    // cite(RFC 7725 § 4): "When used for this purpose, the "Link" header field MUST have a "rel" parameter whose value is "blocked-by"."
    STATUS_451_BLOCKED_BY_MISSING = {
        id: "status_451_blocked_by_missing",
        title: "A 451 does not name the entity blocking access",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_7725_4],
        strength: Strength::Should,
    }

    /// A `451` whose content is empty.
    ///
    /// § 3 asks the body to explain the legal demand: who made it, under
    /// which legislation, and to which people and resources it applies. A
    /// capture cannot judge an explanation, so only its absence is read: a
    /// framed length of zero, on a response to anything but `HEAD`.
    ///
    /// `warn`, from the SHOULD.
    ///
    // cite(RFC 7725 § 3): "Responses using this status code SHOULD include an explanation, in the response body, of the details of the legal demand: the party making it, the applicable legislation or regulation, and what classes of person and resource it applies to."
    STATUS_451_EXPLANATION_MISSING = {
        id: "status_451_explanation_missing",
        title: "A 451 carries no explanation of the legal demand",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_7725_3],
        strength: Strength::Should,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one entry here whose two references are two *strengths* of the same
    /// instruction, which is the split this catalogue does not make: § 13.1.2's
    /// MUST and § 13.1.3's SHOULD name one sender, one repair and one loss, so
    /// the wording is all that differs and wording is not a defect. The
    /// assertion is on the count, because splitting it would show up here
    /// first.
    #[test]
    fn one_status_over_a_must_and_a_should() {
        assert_eq!(STATUS_304_MISSING.spec.len(), 2);
        assert_eq!(STATUS_304_MISSING.default_severity, Severity::Warn);
    }

    /// The status code is the subject, and neither `Range` nor `Content-Range`
    /// is: both fields are well-formed or absent in these findings, and an
    /// operator silencing `status_206_unsolicited` is silencing a status code
    /// sent where nothing invited it — not anything about a range field.
    #[test]
    fn each_id_names_the_status_and_not_the_field_it_is_read_against() {
        for def in [
            &STATUS_206_UNSOLICITED,
            &STATUS_416_UNSOLICITED,
            &STATUS_206_MULTIPART_FORBIDDEN,
            &STATUS_101_UNSOLICITED,
            &STATUS_101_PROTOCOL_FORBIDDEN,
            &STATUS_101_IGNORED,
        ] {
            assert!(def.id.starts_with("status_"), "{} is not a status", def.id);
            assert!(!def.id.contains("range"), "{} names a field", def.id);
            assert!(!def.id.contains("upgrade"), "{} names a field", def.id);
        }
    }

    /// One defect stated by two documents: the id names neither version,
    /// because the same server sending the same response over either of them
    /// has made one mistake and an operator silencing it silences one thing.
    ///
    /// It was three, and § 7.8 left with the HTTP/1.0 arm. That arm's sentence
    /// binds a server's handling of an `Upgrade` field rather than the status
    /// code, so it was the one section here that could not support the entry's
    /// `_unsolicited` ending on its own terms — and § 15.2 does prohibit that
    /// response, which is `STATUS_1XX_FORBIDDEN` and is reported over the whole
    /// `1xx` class. What is left is two sections that withhold a definition.
    #[test]
    fn the_version_entry_names_two_sections_and_no_version() {
        assert_eq!(STATUS_101_UNSOLICITED.spec, [RFC_9113_8_6, RFC_9114_4_5]);
        assert!(
            !STATUS_101_UNSOLICITED
                .spec
                .iter()
                .any(|s| s.section == Some("7.8")),
            "§ 7.8's arm is status_1xx_forbidden's, on § 15.2's MUST NOT",
        );
        for word in ["http", "1_0", "2", "3"] {
            assert!(
                !STATUS_101_UNSOLICITED.id.contains(word),
                "{} names a version",
                STATUS_101_UNSOLICITED.id,
            );
        }
    }

    /// The two words this subject uses are not interchangeable: a sentence
    /// prohibiting the message makes the entry `_forbidden`, and `_unsolicited`
    /// is for the ones no sentence prohibits — where what refutes the message is
    /// the request it answers.
    #[test]
    fn only_the_entry_a_sentence_prohibits_is_the_forbidden_one() {
        assert!(STATUS_206_MULTIPART_FORBIDDEN.id.ends_with("_forbidden"));
        assert!(STATUS_101_PROTOCOL_FORBIDDEN.id.ends_with("_forbidden"));
        for def in [
            &STATUS_206_UNSOLICITED,
            &STATUS_416_UNSOLICITED,
            &STATUS_101_UNSOLICITED,
        ] {
            assert!(def.id.ends_with("_unsolicited"), "{}", def.id);
        }
    }

    /// An entry naming one sentence carries its whole message, which is the
    /// shape of the defect rather than a convenience: what is wrong there is
    /// the pairing of two messages and never a value one of them wrote, so
    /// there is nothing for a site to interpolate.
    ///
    /// **An entry naming several leaves it to the site, and the reason is the
    /// slice.** Its findings carry no citation, so the message has to say which
    /// sentence governs: for the 101, which version's; for the 206 and 416, the
    /// status code's definition where the request carried no `Range`, and
    /// § 14.2 where it carried one on a method that has no range handling —
    /// the method is a value the request line did write.
    #[test]
    fn only_the_entry_with_several_sentences_leaves_its_message_to_the_site() {
        for def in [&STATUS_206_MULTIPART_FORBIDDEN, &STATUS_101_IGNORED] {
            assert_eq!(def.spec.len(), 1, "{}", def.id);
        }
        assert!(!STATUS_101_IGNORED.message.is_empty());
        // One sentence, written at the site, because it names the `Range` the
        // multipart answered: a fixed message said the same for every request.
        assert!(STATUS_206_MULTIPART_FORBIDDEN.message.is_empty());
        for def in [
            &STATUS_101_UNSOLICITED,
            &STATUS_206_UNSOLICITED,
            &STATUS_416_UNSOLICITED,
        ] {
            assert!(def.spec.len() > 1, "{}", def.id);
            assert!(def.message.is_empty(), "{} holds its own message", def.id);
        }
    }

    /// The level used to be decided by whether the exchange can continue, and
    /// two of these five quote a prohibition while only one was an `error`.
    ///
    /// Both of them are now, and the three that are not are the three whose
    /// sentence says nothing to the sender: an `_unsolicited` status is one
    /// whose *definition* is written in terms of a request that did not
    /// happen — no sentence prohibits the code — and `status_101_ignored`
    /// quotes a server told to ignore an `Upgrade`, which is an instruction to
    /// the recipient and a fault of nobody's.
    #[test]
    fn the_two_entries_quoting_a_prohibition_are_the_two_errors() {
        assert_eq!(
            STATUS_101_PROTOCOL_FORBIDDEN.default_severity,
            Severity::Error
        );
        assert_eq!(
            STATUS_206_MULTIPART_FORBIDDEN.default_severity,
            Severity::Error
        );
        for def in [
            &STATUS_206_UNSOLICITED,
            &STATUS_416_UNSOLICITED,
            &STATUS_101_UNSOLICITED,
            &STATUS_101_IGNORED,
        ] {
            assert_eq!(def.default_severity, Severity::Warn, "{}", def.id);
        }
    }
}
