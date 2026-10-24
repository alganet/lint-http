// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Method-semantics defects — what a method's own definition says a message
//! carrying it may hold.
//!
//! The subject is the method token, which is a protocol element rather than a
//! field: which *characters* a spelling may hold is
//! [`token`](crate::violations::token)'s, and what a message's fields say is
//! each field's own. Here are the requirements a method definition puts on the
//! message around it, and the part in each id is the method they belong to.
//!
//! **One entry is about the spelling after all, and it is the one the `token`
//! production cannot hold.** `get` derives from `1*tchar` exactly as `GET`
//! does; what makes it a finding is that the token is compared case-sensitively
//! against method names, so a value that looks like a method names none. That
//! is a question about the method and not about its characters.
//!
//! **Two methods so far, and they are opposites in a useful way.** `TRACE`
//! loops the request back, so its definition is two prohibitions on what a
//! client may put in one; `OPTIONS` asks for capabilities, so its definition is
//! a requirement on a client that sends content and a recommendation to a
//! server about what to answer with.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// § 9.1: the method token's case-sensitivity, the all-uppercase convention,
/// and what a server does with a method it cannot place.
pub const RFC_9110_9_1: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("9.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-9.1",
    note: "`method = token`, the token's case-sensitivity, the convention that standardized methods are defined in all-uppercase US-ASCII letters, the 501 an origin server gives an unrecognized method, and the MUST that every general-purpose server support GET and HEAD",
};

/// TRACE: the two client MUST NOTs, and the example naming credentials and
/// cookies.
pub const RFC_9110_9_3_8: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("9.3.8"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.8",
    note: "TRACE — the two client `MUST NOT`s, the example naming credentials and cookies, and the `SHOULD` to reflect the message, which is addressed to a recipient no message identifies",
};

/// `Allow`: what the field claims, and the licence that lets any response but a
/// 405 carry it at all.
pub const RFC_9110_10_2_1: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("10.2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.1",
    note: "`Allow` lists the methods advertised as supported by the target resource, is a MAY on any response other than a 405, and an empty value of it says the resource allows no methods",
};

/// OPTIONS: the client MUST about `Content-Type`, and the server SHOULD that
/// names a class of fields rather than a list.
pub const RFC_9110_9_3_7: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("9.3.7"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.7",
    note: "OPTIONS — the client `MUST` about `Content-Type`, and the `SHOULD` to advertise, which names a class ending \"including potential extensions not defined by this specification\" rather than a field",
};

/// POST: what a status says about a resource the request created, and the
/// SHOULD that names the field carrying its identifier.
pub const RFC_9110_9_3_3: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("9.3.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.3",
    note: "POST — the SHOULD asking an origin server that created a resource to answer 201 with a Location naming it, which is the sentence that makes a 201 without one a finding",
};

/// PUT: the status that says the request created the target's representation,
/// and the two that say it modified one.
pub const RFC_9110_9_3_4: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("9.3.4"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.4",
    note: "PUT — the MUST asking an origin server whose PUT created the target's representation to answer 201, and the 200 or 204 it reserves for one that was modified",
};

/// GET: content in one has no defined semantics, and the paragraph saying so
/// is repeated word for word under HEAD and DELETE.
pub const RFC_9110_9_3_1: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("9.3.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.1",
    note: "GET — the client `SHOULD NOT` on content, its `unless` clause, the sentence declining to rely on the private agreement that clause describes, and the statement that framing is independent of the method",
};

/// HEAD: identical to GET but for the content, with the exception that keeps
/// content-derived fields out of the comparison — and the same content
/// paragraph GET carries.
pub const RFC_9110_9_3_2: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("9.3.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2",
    note: "HEAD — the SHOULD to send the same header fields a GET would have carried, the MAY that excuses fields whose value is determined only while generating the content, and GET's content paragraph repeated word for word",
};

/// Content-Length on a HEAD response: the one thing § 9.3.2's SHOULD does not
/// govern. The field may be omitted freely and its *value*, once written, is
/// held to the octet count a `GET` would have delivered — by a MUST NOT, in a
/// section about the field rather than about the method.
pub const RFC_9110_8_6: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("8.6"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6",
    note: "Content-Length is the one requirement about a HEAD response that is not a SHOULD: \"a server MUST NOT send Content-Length in such a response unless its field value equals the decimal number of octets that would have been sent in the content of a response if the same request had used the GET method\". The same sentence opens with the MAY that lets a HEAD response omit it",
};

/// DELETE: GET's content paragraph a third time.
pub const RFC_9110_9_3_5: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("9.3.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.5",
    note: "DELETE — the same content paragraph as GET and HEAD, word for word again",
};

/// CONNECT: a definition rather than a modal, and the sentence that makes what
/// follows the header section tunnel traffic rather than content.
pub const RFC_9110_9_3_6: SpecRef = SpecRef {
    spec: "RFC 9110",
    section: Some("9.3.6"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6",
    note: "CONNECT — the request message does not have content, and the interpretation of anything after its header section is specific to the version of HTTP in use",
};

/// PATCH: the patch document is identified by a media type, and there is no
/// default format to fall back on.
pub const RFC_5789_2: SpecRef = SpecRef {
    spec: "RFC 5789",
    section: Some("2"),
    url: "https://www.rfc-editor.org/rfc/rfc5789.html#section-2",
    note: "PATCH — the set of changes is represented in a format identified by a media type, and no single default patch document format exists for a recipient to assume",
};

defects! {
    /// Content on a `TRACE` request.
    ///
    /// The prohibition is flat and the reason is the method: a `TRACE` is
    /// looped back, so anything a client puts in one is asking for it to be
    /// returned.
    ///
    // cite(RFC 9110 § 9.3.8): "A client MUST NOT send content in a TRACE request."
    METHOD_TRACE_CONTENT_FORBIDDEN = {
        id: "method_trace_content_forbidden",
        title: "A TRACE request carries content",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_9_3_8],
        strength: Strength::Must,
    }

    /// Content on a `GET`, a `HEAD` or a `DELETE`.
    ///
    /// **One entry for three sections, because it is one paragraph printed
    /// three times.** § 9.3.1, § 9.3.2 and § 9.3.5 carry the same words, the
    /// same `unless` clause and the same reason — content received under these
    /// methods has no generally defined semantics — so a client that put a body
    /// on a `GET` and one that put a body on a `DELETE` made one mistake with
    /// one repair. The message names the method and the section.
    ///
    /// **Which is why no finding of it is cited.** The entry names all three,
    /// and a def naming several carries none onto its findings: no one of them
    /// governs a message, and choosing at the site would put § 9.3.1's number
    /// on a `DELETE`.
    ///
    /// **Separate from [`METHOD_TRACE_CONTENT_FORBIDDEN`], which is content on
    /// a method that says no for a different reason.** § 9.3.8's is a flat
    /// `MUST NOT` about a request that is *echoed*, so the body comes back;
    /// these three are a `SHOULD NOT` about a request whose body means nothing.
    /// A sender told to stop echoing secrets and a sender told its body will be
    /// ignored are reading different sentences.
    ///
    /// **The `unless` clause is not a way out, and the same paragraph says
    /// so.** It excuses content sent to an origin server that has previously
    /// indicated support "in or out of band" — a private agreement no observer
    /// can confirm — and the next sentence tells that origin server not to rely
    /// on one, because participants are often unaware of intermediaries along
    /// the request chain.
    ///
    /// `warn`: the request is well formed and will be answered; what is lost is
    /// whatever the client meant by the body.
    ///
    METHOD_CONTENT_FORBIDDEN = {
        id: "method_content_forbidden",
        title: "A GET, HEAD or DELETE request carries content",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_9_3_1, RFC_9110_9_3_2, RFC_9110_9_3_5],
    }

    /// A `CONNECT` request declaring content in its header section.
    ///
    /// **The one entry in this subject standing on a definition rather than a
    /// modal.** § 9.3.6 does not tell a client not to send content; it says a
    /// CONNECT request message does not have any. So the finding is that the
    /// message contradicts the definition of the method it names, and
    /// `_forbidden` is the ending for a message holding what the specification
    /// does not admit — whether the sentence spends a MUST NOT on saying so.
    ///
    /// **The evidence is the header section and never the octets after it**,
    /// which is the same section's doing: what follows a CONNECT's header
    /// section is specific to the version of HTTP in use, and where the tunnel
    /// was established it is the tunnel's own traffic. A reader counting those
    /// bytes as content would report every successful CONNECT there is.
    ///
    /// `warn`, with [`METHOD_CONTENT_FORBIDDEN`] and for its reason.
    ///
    // cite(RFC 9110 § 9.3.6): "A CONNECT request message does not have content."
    METHOD_CONNECT_CONTENT_FORBIDDEN = {
        id: "method_connect_content_forbidden",
        title: "A CONNECT request declares content its definition has no room for",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_9_3_6],
    }

    /// A `2xx` answering a `CONNECT` that carries `Content-Length` or
    /// `Transfer-Encoding`.
    ///
    /// **The response half of the pair the entry above opens, and § 9.3.6
    /// states both.** One sentence says a CONNECT request message does not have
    /// content; four paragraphs down another says a server may not frame the
    /// successful answer to one. The request half had a reader and this did
    /// not, which is the shape of a section quoted for one of its requirements.
    ///
    /// **What the fields would be framing is the tunnel.** A `2xx` to CONNECT
    /// ends at its header section and everything after it belongs to the
    /// tunnelled connection — so a recipient that honours a `Content-Length`
    /// here reads that many octets of somebody else's protocol as content, and
    /// whatever follows as the start of a new message. That is why the
    /// prohibition is on the field's presence and not on a wrong value: there
    /// is no length the number could correctly state.
    ///
    /// **The next sentence is the repair and not a licence.** § 9.3.6 goes on
    /// to have a client ignore either field received in a successful response
    /// to CONNECT, and RFC 9112 § 6.3 says the same in its own list — which is
    /// what makes a length disagreement here unmeasurable and is why
    /// `response_body_length_accuracy` declines on exactly this shape. A
    /// recipient told to ignore something is not a sender permitted to send it,
    /// and the sender's sentence is this entry's.
    ///
    /// **One entry over two fields, where the bodyless statuses get two.**
    /// [`STATUS_CONTENT_LENGTH_FORBIDDEN`](crate::violations::status::STATUS_CONTENT_LENGTH_FORBIDDEN)
    /// and its `Transfer-Encoding` sibling are separate because they rest on
    /// separate sentences, in separate documents; here one MUST NOT names both
    /// fields for one reason, so one entry states it and the message says which
    /// field was seen — the shape
    /// [`METHOD_TRACE_DISCLOSURE_FORBIDDEN`] already has. A response carrying
    /// both is two lines to delete and draws the entry twice, once per field.
    ///
    /// **`2xx` is the whole of the antecedent.** A CONNECT refused with a `4xx`
    /// or a `5xx` establishes no tunnel, so its framing is ordinary and the
    /// content explaining the refusal needs a length like any other. The
    /// sentence says `2xx` and the reading stops there.
    ///
    /// `error`, off the keyword: a MUST NOT binding the server that generated
    /// the response, and the repair is the sender's alone.
    ///
    // cite(RFC 9110 § 9.3.6): "A server MUST NOT send any Transfer-Encoding or Content-Length header fields in a 2xx (Successful) response to CONNECT."
    // cite(RFC 9110 § 9.3.6): "A client MUST ignore any Content-Length or Transfer-Encoding header fields received in a successful response to CONNECT."
    METHOD_CONNECT_FRAMING_FORBIDDEN = {
        id: "method_connect_framing_forbidden",
        title: "A successful response to CONNECT frames a body the tunnel leaves no room for",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_9_3_6],
        strength: Strength::Must,
    }

    /// A field carrying sensitive data on a `TRACE` request — credentials or
    /// cookies, which are the example § 9.3.8 gives.
    ///
    /// **Separate from the entry above although both are § 9.3.8's**, because
    /// the sender's mistake and the repair differ: one put a body on a request
    /// that may not have one, the other put a secret on a request that echoes.
    /// The prohibition is also *not* about a list of field names — it is about
    /// data that might be disclosed by the response — so the entry reports the
    /// two the section names and the message says which was seen.
    ///
    // cite(RFC 9110 § 9.3.8): "A client MUST NOT generate fields in a TRACE request containing sensitive data that might be disclosed by the response."
    METHOD_TRACE_DISCLOSURE_FORBIDDEN = {
        id: "method_trace_disclosure_forbidden",
        title: "A TRACE request carries a field that echoes back a secret",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_9_3_8],
        strength: Strength::Must,
    }

    /// An `OPTIONS` request carrying content with no `Content-Type`.
    ///
    /// The general field entry says a message with content should say what it
    /// is; this one is the method's own MUST, which turns that SHOULD into a
    /// requirement for this method alone — so it is on this subject rather than
    /// [`content_type`](crate::violations::content_type)'s.
    ///
    // cite(RFC 9110 § 9.3.7): "A client that generates an OPTIONS request containing content MUST send a valid Content-Type header field describing the representation media type."
    METHOD_OPTIONS_CONTENT_TYPE_MISSING = {
        id: "method_options_content_type_missing",
        title: "An OPTIONS request carries content without saying what it is",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_9_3_7],
        strength: Strength::Must,
    }

    /// A successful `OPTIONS` response advertising none of the fields a client
    /// asked about.
    ///
    /// **`warn`, and the sentence's own shape is still the argument for
    /// keeping it below the subject's other entries.** The SHOULD names *any
    /// header that might indicate optional features*, ending "including
    /// potential extensions not defined by this specification" — a class, not a
    /// list — so a server may be advertising something this rule does not know
    /// to look for. What the finding reports is that none of the fields it does
    /// know about was there, which is weaker than the sentence and says so.
    /// It is a `SHOULD` addressed to the server, which is what `warn` is.
    ///
    // cite(RFC 9110 § 9.3.7): "A server generating a successful response to OPTIONS SHOULD send any header that might indicate optional features implemented by the server and applicable to the target resource (e.g., Allow), including potential extensions not defined by this specification."
    METHOD_OPTIONS_CAPABILITIES_MISSING = {
        id: "method_options_capabilities_missing",
        title: "A successful OPTIONS answers with none of the capabilities it was asked for",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_9_3_7],
        strength: Strength::Should,
    }

    /// A `2xx` answering an `OPTIONS` whose `Allow` names every method but
    /// `OPTIONS`.
    ///
    /// **The mirror of
    /// [`STATUS_405_ALLOW_CONFLICTING`](crate::violations::status), and it is
    /// inside the same line that entry drew for itself.** `status_405_allow_valid`
    /// declines to say which methods an `Allow` list *should* have held — § 10.2.1
    /// makes the set "the origin server['s] at the time of each request" and § 9.1
    /// adds that it "can change dynamically" — and closes that decline with the
    /// sentence this entry stands on: the disagreement a rule can see is the one
    /// internal to a single exchange. This is one. The method, the `2xx` that
    /// performed it, and the `Allow` that says it is not supported are three parts
    /// of one message pair.
    ///
    /// **`_conflicting` and not `_missing`**, for the same reason the 405 entry
    /// takes it: nothing is absent. A list of methods is present and complete on
    /// its own terms, and what disagrees with it is the status beside it.
    ///
    /// **`info`, where the mirror is `warn`, and the reason is what the
    /// recipient holds.** A client told by a `405` that the method it used is
    /// in `Allow` has two statements that cannot both hold and nothing to act
    /// on. A client whose `OPTIONS` succeeded holds the answer about the one
    /// method the list leaves out, and every method the list names is still
    /// true — so nothing it would do next is misdirected. The reason is not
    /// the CORS preflight, where a layer above the resource answers `OPTIONS`
    /// and Fetch § 3.3.3 calls `Allow` irrelevant: real traffic produces this
    /// as often for a plain `OPTIONS` carrying no `Origin` at all, and the
    /// level has to hold for both.
    ///
    /// **Scoped to `OPTIONS` and not to every method.** The reading generalises —
    /// a `200` answering a `GET` whose `Allow` omits `GET` says the same thing —
    /// and the evidence does not: every such response in real traffic answers
    /// `OPTIONS`, `Allow` is a MAY that deployments send almost only on this
    /// method, and an entry written wider than anything has ever produced is an
    /// entry no instrument can keep honest.
    ///
    // cite(RFC 9110 § 10.2.1): "The "Allow" header field lists the set of methods advertised as supported by the target resource."
    // cite(RFC 9110 § 10.2.1): "The purpose of this field is strictly to inform the recipient of valid request methods associated with the resource."
    METHOD_OPTIONS_ALLOW_CONFLICTING = {
        id: "method_options_allow_conflicting",
        title: "A successful OPTIONS advertises methods and leaves out the one it answered",
        message: "",
        default_severity: Severity::Info,
        spec: &[RFC_9110_10_2_1],
        strength: Strength::Unstated,
    }
    /// A `201 (Created)` answering a `POST`, with no `Location`.
    ///
    /// **This is the sentence `location_missing` deliberately does not
    /// cover.** The five statuses that ask for `Location` ask in their own
    /// definitions; a `201` does not — § 15.3.2 describes it *without* the
    /// field, saying the resource created is then the target URI. The one
    /// sentence asking a `201` for one is § 9.3.3's, and it is about `POST`, so
    /// only a rule holding the request method can report it. The subject is the
    /// method for exactly that reason.
    ///
    // cite(RFC 9110 § 9.3.3): "If one or more resources has been created on the origin server as a result of successfully processing a POST request, the origin server SHOULD send a 201 (Created) response containing a Location header field that provides an identifier for the primary resource created"
    METHOD_POST_LOCATION_MISSING = {
        id: "method_post_location_missing",
        title: "A 201 answering a POST does not say what it created",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_9_3_3],
        strength: Strength::Should,
    }

    /// A `PATCH` request carrying content with no `Content-Type`.
    ///
    /// The same shape as the `OPTIONS` entry and a stronger reason: RFC 5789
    /// says the set of changes is represented in a format *identified by a
    /// media type*, and that **no single default patch document format
    /// exists** — so a recipient has nothing to fall back on and the content
    /// cannot be applied at all.
    ///
    /// `warn`, and no strength: § 2 says no default format exists and states no
    /// keyword about naming one. A server that cannot apply the content answers
    /// with an error status, so the request fails where the client can see it.
    ///
    // cite(RFC 5789 § 2): "Therefore, there is no single default patch document format that implementations are required to support."
    METHOD_PATCH_CONTENT_TYPE_MISSING = {
        id: "method_patch_content_type_missing",
        title: "A PATCH request does not name its patch document format",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_5789_2],
    }

    /// A `HEAD` response whose header fields differ from the `GET` response for
    /// the same resource.
    ///
    /// `_conflicting`, because what is reported is two answers about one
    /// resource that do not agree — and the comparison is narrower than the
    /// SHOULD on purpose, since § 9.3.2's own MAY excuses fields whose value is
    /// determined only while generating the content, which a `HEAD` never
    /// generates.
    ///
    // cite(RFC 9110 § 9.3.2): "The server SHOULD send the same header fields in response to a HEAD request as it would have sent if the request method had been GET."
    METHOD_HEAD_CONFLICTING = {
        id: "method_head_conflicting",
        title: "A HEAD response disagrees with the GET it stands in for",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_9_3_2],
        strength: Strength::Should,
    }

    /// A `405` or `501` answering `HEAD` for a target resource the server
    /// shows it serves `GET` for: the refusal's own `Allow` names `GET`, or
    /// this client's `GET` for the same target was answered with a `2xx` or a
    /// `3xx`.
    ///
    /// `_conflicting`, because two answers about one resource disagree. § 9.3.2
    /// defines `HEAD` as `GET` without the content, and a `405` says the method
    /// is "not supported by the target resource" (§ 15.5.6), so a `405` to
    /// `HEAD` beside a served `GET` says the resource supports one method and
    /// not its content-free twin. Not [`METHOD_HEAD_CONFLICTING`], which
    /// compares the header fields of two answers that report the same result.
    ///
    /// **`Unstated`, and `warn`.** § 9.1's `MUST` names whom it binds,
    /// "general-purpose servers", and no message says a server is one: an object
    /// store's or an API's front end may answer only the methods its application
    /// defines, so the evidence does not establish that this sender is the
    /// obliged party. The level is argued from what the refusal costs. A client
    /// that asks `HEAD` about a resource before fetching it, for its type, its
    /// length or whether it is there at all, as link checkers and `curl -I` do,
    /// is told the resource does not support the request, about a resource a
    /// `GET` is answered for.
    ///
    // cite(RFC 9110 § 9.1): "All general-purpose servers MUST support the methods GET and HEAD."
    // cite(RFC 9110 § 9.3.2): "The HEAD method is identical to GET except that the server MUST NOT send content in the response."
    METHOD_HEAD_STATUS_CONFLICTING = {
        id: "method_head_status_conflicting",
        title: "A HEAD is refused for a resource that answers GET",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_9_1],
    }

    /// A `HEAD` response whose `Content-Length` is not the number of octets a
    /// `GET` would have delivered.
    ///
    /// **Not [`METHOD_HEAD_CONFLICTING`], although the same reader finds
    /// both.** That entry is § 9.3.2's SHOULD, which asks a `HEAD` response to
    /// carry the fields a `GET` would have carried — advice about *which fields
    /// are present*, and advice the same section's MAY then withdraws for
    /// anything computed while generating content. This one is § 8.6's MUST
    /// NOT, and it is about the *value*: the field may be left out with no
    /// finding at all, and a server that writes one is held to the count. Two
    /// sentences, two modals, and a finding that named the SHOULD reported the
    /// MUST NOT as advice the sender was free to decline.
    ///
    /// **`error`, because the recipient's next act depends on the number.**
    /// A `HEAD` exists to be asked what a `GET` would return, and a client
    /// sizing a transfer, deciding whether to fetch at all, or allocating for
    /// what it is about to read has nothing but this value to go on. A
    /// `Content-Length: 0` standing for content that is there is not a
    /// description that is merely inaccurate — it is the one answer the request
    /// was made to obtain, and it is wrong.
    ///
    // cite(RFC 9110 § 8.6): "A server MAY send a Content-Length header field in a response to a HEAD request (Section 9.3.2); a server MUST NOT send Content-Length in such a response unless its field value equals the decimal number of octets that would have been sent in the content of a response if the same request had used the GET method."
    ///
    /// **The comparison is only as good as the sameness behind it.** § 8.6
    /// states a counterfactual — the number a `GET` *would have* delivered for
    /// this same request — and an observer has no such GET, only a neighbouring
    /// one. Where one strong entity tag names both responses' representation,
    /// or where the `HEAD` declares zero octets for a resource a `GET` was seen
    /// to deliver content for, the difference is the server's and this entry
    /// reports it. Where nothing that strong ties them and the counts merely
    /// differ, nothing separates a misstated length from a resource that
    /// changed between the two exchanges, and
    /// [`METHOD_HEAD_CONTENT_LENGTH_AMBIGUOUS`] says so instead.
    ///
    // cite(RFC 9110 § 8.6): "A server MAY send a Content-Length header field in a response to a HEAD request (Section 9.3.2); a server MUST NOT send Content-Length in such a response unless its field value equals the decimal number of octets that would have been sent in the content of a response if the same request had used the GET method."
    METHOD_HEAD_CONTENT_LENGTH_CONFLICTING = {
        id: "method_head_content_length_conflicting",
        title: "A HEAD response states a length the GET would not have sent",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_8_6],
        strength: Strength::Must,
    }

    /// Two counts for one resource, and nothing that says they describe one
    /// representation.
    ///
    /// **`_ambiguous`, because the defect is undetermined rather than
    /// absent.** A `HEAD` said one number and a neighbouring `GET` another.
    /// Either the server misstated the length § 8.6 binds it to, or the
    /// representation changed between the two exchanges — and where no strong
    /// entity tag is on both responses, no evidence available to an observer
    /// chooses between them. The sibling entry treated the absence of a
    /// validator on both sides as though it were agreement; this one is what
    /// that case actually supports.
    ///
    /// **A weak validator agreeing is the same case.** § 8.6 counts octets, and
    /// a weak validator is one that need not change when they do: a `W/` tag by
    /// its prefix, and a `Last-Modified` unless a party § 8.8.2.2 names can
    /// deduce otherwise. A wiki page re-rendered on every request kept one
    /// `Last-Modified` over three lengths, and its `HEAD` declared the one its
    /// cache was serving.
    ///
    // cite(RFC 9110 § 8.8.1): "In contrast, a "weak validator" is representation metadata that might not change for every change to the representation data."
    // cite(RFC 9110 § 8.8.2.2): "A Last-Modified time, when used as a validator in a request, is implicitly weak unless it is possible to deduce that it is strong"
    ///
    /// **`warn` and [`Strength::Unstated`], because § 8.6 binds the sender and
    /// this entry does not claim the sender broke it.** The MUST NOT is quoted
    /// because it is the sentence the discrepancy would offend if the
    /// representation held still; reporting it at `error` would state as
    /// settled the very thing nothing here settles. A news homepage whose
    /// length changes on every request is not a server misdescribing its
    /// content, and it drew an `error` under the sibling id.
    ///
    // cite(RFC 9110 § 8.6): "A server MAY send a Content-Length header field in a response to a HEAD request (Section 9.3.2); a server MUST NOT send Content-Length in such a response unless its field value equals the decimal number of octets that would have been sent in the content of a response if the same request had used the GET method."
    METHOD_HEAD_CONTENT_LENGTH_AMBIGUOUS = {
        id: "method_head_content_length_ambiguous",
        title: "A HEAD and a GET report different lengths for a resource nothing pins",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_8_6],
    }

    /// A response to a `HEAD` request that carries content octets, whatever its
    /// status code.
    ///
    /// **The subject is the method although the octets are the response's**,
    /// which is what this whole subject is for: § 9.3.2 defines `HEAD` as
    /// identical to `GET` *except* that the server MUST NOT send content, so
    /// the requirement is stated by the method's definition and binds a message
    /// the method did not travel in.
    ///
    /// **Not [`crate::violations::status::STATUS_CONTENT_FORBIDDEN`], which is
    /// the sibling one gate over.** That entry reports content on a `1xx`, a
    /// `204` or a `304` — statuses whose own definitions exclude it — and its
    /// gate cannot see this one: a `200 OK` answering a `HEAD` is a perfectly
    /// ordinary status carrying octets that a perfectly ordinary status may
    /// carry, and only the request says otherwise. *Two entries because two
    /// readers, and neither can reach the other's case.*
    ///
    /// **`error`, and RFC 9112 § 6.3 is the argument, exactly as it is for that
    /// sibling.** Such a response is terminated by the first empty line after
    /// the header fields *regardless of the header fields present* — so octets
    /// written after it are not content a recipient ignores, they are the
    /// beginning of whatever it reads next on the connection. A `Content-Length`
    /// beside them is not the defect and must not be read as one: § 8.6 makes
    /// that value the length a `GET` *would* have returned, which is a
    /// conforming thing for a `HEAD` response to say.
    ///
    // cite(RFC 9110 § 9.3.2): "The HEAD method is identical to GET except that the server MUST NOT send content in the response."
    // cite(RFC 9112 § 6.3): "Any response to a HEAD request and any response with a 1xx (Informational), 204 (No Content), or 304 (Not Modified) status code is always terminated by the first empty line after the header fields, regardless of the header fields present in the message, and thus cannot contain a message body or trailer section."
    METHOD_HEAD_CONTENT_FORBIDDEN = {
        id: "method_head_content_forbidden",
        title: "A response to HEAD carries content octets",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9110_9_3_2],
        strength: Strength::Must,
    }

    /// A method token that is a registered method's name written in another
    /// case: `get`, `Post`, `DELETE ` folded to something the deployment
    /// expects to see spelled its own way.
    ///
    /// **`_invalid` because the grammar has no complaint.** `get` derives from
    /// `1*tchar` exactly as `GET` does, and both are `method`s. What refuses it
    /// is one level past the production: § 9.1 says the token is compared
    /// case-sensitively — because it might be a gateway to a system with
    /// case-sensitive method names — so a server matching method names sees an
    /// unrecognized method here, and § 9.1 says what it does about one.
    ///
    /// **The convention is the evidence and not the requirement.** *"By
    /// convention, standardized methods are defined in all-uppercase US-ASCII
    /// letters"* is what makes a lowercase spelling recognisable as a mistake
    /// rather than as somebody's private method; the finding rests on the
    /// case-sensitivity sentence beside it, which is flat.
    ///
    /// **Only the case-variant subset is reported, and the limit is
    /// deliberate.** An uppercase name absent from the deployment's list is very
    /// often a private method somebody defined — `PURGE` is nobody's registry
    /// entry — so reporting every unregistered spelling would report every
    /// extension there is. The rule leans on a configured set of names for
    /// exactly that reason, which is why this entry cannot be spelled
    /// `_unregistered`: it is not asking whether the registry holds the value.
    ///
    /// `warn`. The request parses and is well formed; what it asks for is a
    /// method nobody defined, and the answer it earns is a `501`.
    ///
    // cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
    // cite(RFC 9110 § 9.1): "An origin server that receives a request method that is unrecognized or not implemented SHOULD respond with the 501 (Not Implemented) status code."
    METHOD_CASE_INVALID = {
        id: "method_case_invalid",
        title: "A method is a standardized name written in another case",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_9110_9_1],
        strength: Strength::Unstated,
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two entries that report octets where none may be sent rank
    /// together, because one sentence of RFC 9112 § 6.3 is the argument for
    /// both: such a response ends at the first empty line whatever its fields
    /// say, so what follows is the next message rather than content.
    #[test]
    fn the_two_readings_of_a_bodiless_response_rank_together() {
        assert_eq!(
            METHOD_HEAD_CONTENT_FORBIDDEN.default_severity,
            Severity::Error
        );
        assert_eq!(
            METHOD_HEAD_CONTENT_FORBIDDEN.default_severity,
            crate::violations::status::STATUS_CONTENT_FORBIDDEN.default_severity
        );
    }

    /// The one entry whose sentence names a class rather than a list is still
    /// the one ranked below the rest — and now for the sentence's own reason
    /// rather than for the rule's. § 9.3.7 asks a server to send "any header
    /// that might indicate optional features", which is a `SHOULD` and
    /// deliberately open-ended; the other three are `MUST`s a client or server
    /// broke in one message.
    #[test]
    fn the_open_ended_should_is_the_only_entry_below_the_musts() {
        for def in [
            &METHOD_TRACE_CONTENT_FORBIDDEN,
            &METHOD_TRACE_DISCLOSURE_FORBIDDEN,
            &METHOD_OPTIONS_CONTENT_TYPE_MISSING,
        ] {
            assert_eq!(def.default_severity, Severity::Error, "{}", def.id);
        }
        assert_eq!(
            METHOD_OPTIONS_CAPABILITIES_MISSING.default_severity,
            Severity::Warn
        );
    }

    /// Every id names the method its requirement belongs to, because the
    /// subject is the method token and the requirements are per method.
    #[test]
    fn every_id_names_its_method() {
        assert!(METHOD_TRACE_CONTENT_FORBIDDEN
            .id
            .starts_with("method_trace_"));
        assert!(METHOD_OPTIONS_CONTENT_TYPE_MISSING
            .id
            .starts_with("method_options_"));
    }
}
