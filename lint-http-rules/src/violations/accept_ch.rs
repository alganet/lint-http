// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Accept-CH` defects — a member RFC 8942 § 3.1 does not let the field carry.
//!
//! The field is a List, so whether it parses is the Structured Fields
//! subject's, reported by the rule that parses every Structured Field. What is
//! left is the type of its members, which § 3.1 binds with a MUST: each is a
//! Token, the name of a hint the server asks for. And the response's place:
//! § 3.1 has a user agent ignore the opt-in on a transport that is not secure.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The field: a List whose members are Tokens.
pub const RFC_8942_3_1: SpecRef = SpecRef {
    spec: "RFC 8942",
    section: Some("3.1"),
    url: "https://www.rfc-editor.org/rfc/rfc8942.html#section-3.1",
    note: "The Accept-CH Response Header Field — its value MUST be an sf-list whose members are Tokens, each a hint the server opts in to receive",
};

/// Where a user agent reads `Accept-CH`: a member that is no client hints
/// token is added to no hint set.
pub const CLIENT_HINTS_3_2: SpecRef = SpecRef {
    spec: "Client Hints Infrastructure",
    section: Some("3.2"),
    url: "https://wicg.github.io/client-hints-infrastructure/#accept-ch-cache-definition",
    note: "Integration with HTML: the steps that read each Accept-CH member as a field-name and keep it only if it is a client hints token",
};

/// What a client hints token is: `Save-Data`, or one of the `Sec-CH-` names.
pub const CLIENT_HINTS_7_1: SpecRef = SpecRef {
    spec: "Client Hints Infrastructure",
    section: Some("7.1"),
    url: "https://wicg.github.io/client-hints-infrastructure/#client-hints-token-definition",
    note: "Client hints token: the byte-lowercase form of Save-Data or of a `Sec-CH-` hint name, the list this document and the UA Client Hints one extend, every member of it either `save-data` or prefixed",
};

/// The hints a user agent sends by default: `Save-Data`, `Sec-CH-UA`,
/// `Sec-CH-UA-Mobile` and `Sec-CH-UA-Platform`, with no opt-in.
pub const CLIENT_HINTS_7_3: SpecRef = SpecRef {
    spec: "Client Hints Infrastructure",
    section: Some("7.3"),
    url: "https://wicg.github.io/client-hints-infrastructure/#low-entropy-table",
    note: "Low-entropy hint table: Save-Data, Sec-CH-UA, Sec-CH-UA-Mobile and Sec-CH-UA-Platform, the hints safe to send by default, which the request steps add to every hint set before the opted-in ones",
};

/// The legacy hints, one page each: the name was standardized with the
/// `Sec-CH-` prefix, which is preferred, and the old one is still documented
/// as an opt-in, because Chromium still decodes it and sends the old header.
pub const MDN_DPR: SpecRef = SpecRef {
    spec: "MDN DPR",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/DPR",
    note: "DPR — a request header marked Deprecated and Non-standard, standardized as `Sec-CH-DPR`, the name now preferred; a server opts in to it with `Accept-CH: DPR`",
};

/// See [`MDN_DPR`].
pub const MDN_DEVICE_MEMORY: SpecRef = SpecRef {
    spec: "MDN Device-Memory",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Device-Memory",
    note: "Device-Memory — a request header marked Deprecated, standardized as `Sec-CH-Device-Memory`, the name now preferred; a server opts in to it with `Accept-CH: Device-Memory`",
};

/// See [`MDN_DPR`].
pub const MDN_VIEWPORT_WIDTH: SpecRef = SpecRef {
    spec: "MDN Viewport-Width",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Viewport-Width",
    note: "Viewport-Width — a request header marked Deprecated, standardized as `Sec-CH-Viewport-Width`, the name now preferred; a server opts in to it with `Accept-CH: Viewport-Width`",
};

/// See [`MDN_DPR`].
pub const MDN_WIDTH: SpecRef = SpecRef {
    spec: "MDN Width",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Width",
    note: "Width — a request header marked Deprecated, standardized as `Sec-CH-Width`, the name now preferred; a server opts in to it with `Accept-CH: Width`",
};

defects! {
    /// A member that is not a Token: `Accept-CH: "Sec-CH-UA-Model"`, a hint
    /// written as a String, or `(Sec-CH-UA)`, an Inner List.
    ///
    /// § 3.1 names each hint the server opts in to as a Token; a user agent
    /// matching the members against the hints it knows finds none in a
    /// member of another type, so the hint is not sent.
    ///
    /// `error`, from the MUST, which binds the server sending the field.
    ///
    // cite(RFC 8942 § 3.1): "Its value MUST be an sf-list (Section 3.1 of [RFC8941]) whose members are Tokens (Section 3.3.4 of [RFC8941])."
    ACCEPT_CH_MEMBER_INVALID = {
        id: "accept_ch_member_invalid",
        title: "An Accept-CH member is not a Token",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_8942_3_1],
        strength: Strength::Must,
    }

    /// A Token member that is no client hints token by its shape:
    /// `platform`, `ua-model`, `viewport-height`, the hint names of early
    /// drafts.
    ///
    /// **A user agent keeps only the members that are client hints tokens**,
    /// and every one of those is `save-data` or begins `sec-ch-`: § 7.1 lists
    /// them, and the documents that add hints (UA Client Hints adds
    /// `Sec-CH-UA-Form-Factors`) add `Sec-CH-` names. So a member of neither
    /// shape is dropped, and the hint it meant is not sent. A prefixed name no
    /// document defines is not read here: whether it is a hint is a question
    /// about a list that grows.
    ///
    /// **The legacy unprefixed names are not this.** Chromium, the engine
    /// that sends client hints, still decodes `dpr`, `width`,
    /// `viewport-width` and `device-memory` and sends the old header for
    /// each: those are [`ACCEPT_CH_MEMBER_OBSOLETE`]. And it decodes `rtt`,
    /// `downlink` and `ect` and sends no prefixed form of them at all, so
    /// those three are not reported: the unprefixed name is the one that gets
    /// the hint sent.
    ///
    /// **The early-draft names of the hints sent by default are not this
    /// either**: `ua`, `ua-mobile` and `ua-platform` are dropped as well, but
    /// the hint each reads as is sent with no opt-in, so nothing is lost:
    /// those are [`ACCEPT_CH_MEMBER_REDUNDANT`].
    ///
    /// **`_ignored`**: the member is dropped and the field still opts in to
    /// every other hint it names.
    ///
    /// `warn`, with [`ACCEPT_CH_CONFLICTING`], whose loss is the same, an
    /// opt-in that does nothing; `Unstated`, since the steps bind the user
    /// agent.
    ///
    // cite(Client Hints Infrastructure § 3.2): "If hint is a client hints token add it to hintSet"
    // cite(Client Hints Infrastructure § 7.1): "A client hints token is a byte-lowercase representation of one of Save-Data"
    ACCEPT_CH_MEMBER_IGNORED = {
        id: "accept_ch_member_ignored",
        title: "An Accept-CH member names no client hint, and a user agent drops it",
        message: "",
        default_severity: Severity::Warn,
        spec: &[CLIENT_HINTS_3_2, CLIENT_HINTS_7_1],
        strength: Strength::Unstated,
    }

    /// A Token member that is no client hints token by its shape and reads
    /// as a hint a user agent sends by default: `ua`, `ua-mobile`,
    /// `ua-platform`, the early-draft names of `Sec-CH-UA`,
    /// `Sec-CH-UA-Mobile` and `Sec-CH-UA-Platform`.
    ///
    /// **The member is dropped, and nothing is lost by it.** A user agent
    /// keeps only client hints tokens, as for [`ACCEPT_CH_MEMBER_IGNORED`],
    /// but the hint the member reads as is in § 7.3's low-entropy table, which
    /// the request steps add to every hint set before the opted-in ones: the
    /// hint is sent without the opt-in, and writing the prefixed name would
    /// change nothing either. A bare `mobile` or `platform` is not this: it
    /// could name a hint under another name, and stays
    /// [`ACCEPT_CH_MEMBER_IGNORED`].
    ///
    /// **`_redundant`**: the member does exactly what omitting it does.
    ///
    /// `info`: the field opts in to nothing it does not already get, and the
    /// repair is to delete the member. `Unstated`, since the steps bind the
    /// user agent.
    ///
    // cite(Client Hints Infrastructure § 5): "For each client hints token lowEntropyHint in the registry’s low entropy hint table, append lowEntropyHint to hintSet."
    // cite(Client Hints Infrastructure § 3.2): "If hint is a client hints token add it to hintSet"
    ACCEPT_CH_MEMBER_REDUNDANT = {
        id: "accept_ch_member_redundant",
        title: "An Accept-CH member names no client hint, and the hint it reads as is sent by default",
        message: "",
        default_severity: Severity::Info,
        spec: &[CLIENT_HINTS_7_3, CLIENT_HINTS_3_2],
        strength: Strength::Unstated,
    }

    /// A Token member that is the legacy name of a hint since standardized
    /// under a `Sec-CH-` name: `dpr`, `width`, `viewport-width`,
    /// `device-memory`.
    ///
    /// **The hint is still sent under the old name.** Chromium decodes each of
    /// these members and sends the old header (`DPR: 2`) beside the one it
    /// sends for the prefixed member, and MDN documents both opt-ins, marking
    /// the old name deprecated and the new one preferred. What is left is
    /// that § 7.1 lists only the prefixed token, so a user agent keeping only
    /// client hints tokens drops the member, and the origin reads a header
    /// the specification no longer names.
    ///
    /// **`rtt`, `downlink` and `ect` are not this.** § 7.1 lists prefixed
    /// forms of them too, and no engine sends those: MDN documents the opt-in
    /// by the unprefixed name, the one that gets the hint sent, so renaming
    /// them would turn the hint off. They are not reported.
    ///
    /// **`_obsolete`**, as for the other names a document has replaced: the
    /// member works where client hints are sent today.
    ///
    /// `info`, with those names: nothing is lost today, and the change is a
    /// rename at both ends, the member and the request header the origin
    /// reads. `Unstated`.
    ///
    // cite(MDN DPR): "The DPR header was standardized as Sec-CH-DPR and the new name is now preferred."
    // cite(MDN Device-Memory): "The Device-Memory header was standardized as Sec-CH-Device-Memory and the new name is now preferred."
    // cite(MDN Viewport-Width): "The Viewport-Width header was standardized as Sec-CH-Viewport-Width and the new name is now preferred."
    // cite(MDN Width): "The Width header was standardized as Sec-CH-Width and the new name is now preferred."
    // cite(MDN RTT): "A server first needs to opt in to receive the RTT header by sending the Accept-CH response header containing RTT."
    // cite(MDN Downlink): "A server first needs to opt in to receive the Downlink header by sending the Accept-CH response header containing Downlink."
    // cite(MDN ECT): "A server first needs to opt in to receive the ECT header by sending the Accept-CH response header containing ECT."
    ACCEPT_CH_MEMBER_OBSOLETE = {
        id: "accept_ch_member_obsolete",
        title: "An Accept-CH member is a hint's legacy name, standardized under a Sec-CH- one",
        message: "",
        default_severity: Severity::Info,
        spec: &[MDN_DPR, MDN_DEVICE_MEMORY, MDN_VIEWPORT_WIDTH, MDN_WIDTH, CLIENT_HINTS_7_1],
        strength: Strength::Unstated,
    }

    /// An `Accept-CH` on a response to a request the target says went to a
    /// URL that is not potentially trustworthy: `http://example.com/`.
    ///
    /// § 3.1 has the user agent ignore an opt-in delivered over a transport
    /// that is not secure, so no hint the field names is sent on a later
    /// request, and the field reads to every operator as though it opted in.
    /// **Read only where the target says so**, as
    /// `cookie_secure_conflicting` is: an origin-form request states no
    /// scheme, and a request to the user agent's own machine is a secure
    /// context (Secure Contexts § 3.1), where browsers act on the field.
    ///
    /// **`_conflicting`**: the field and the transport the response answered
    /// disagree, and neither is wrong on its own.
    ///
    /// `warn`, and `Unstated`. The sentence binds the user agent, so it states
    /// nothing about the server reported here, and what is lost is the
    /// opt-in: the hints are not sent, and nothing the user agent stores is
    /// discarded, which is the difference from `cookie_secure_conflicting`'s
    /// `error`.
    ///
    // cite(RFC 8942 § 3.1): "The opt-in MUST be ignored if delivered over non-secure transport (using a scheme different from HTTPS)."
    ACCEPT_CH_CONFLICTING = {
        id: "accept_ch_conflicting",
        title: "Accept-CH is sent on a response a user agent ignores it on",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_8942_3_1],
        strength: Strength::Unstated,
    }
}
