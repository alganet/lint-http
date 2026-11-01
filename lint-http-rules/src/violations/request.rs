// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Request defects no field reader can see — a client's message whose framing
//! broke part-way.
//!
//! The request counterpart of the `response` subject: the field section
//! parsed and was read, and the body that followed stopped deriving from its
//! framing's grammar, so every recipient stops reading at that octet.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;
use crate::violations::transfer_coding::RFC_9112_7;

/// The message format, and what a recipient does with one that does not parse.
pub const RFC_9112_2_2: SpecRef = SpecRef {
    spec: "RFC 9112",
    section: Some("2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9112.html#section-2.2",
    note: "Message Parsing — a request-line or field line no parser reads is answered 400, or the message rejected as invalid",
};

defects! {
    /// A request whose chunked body breaks its framing part-way: a chunk-size
    /// line no grammar derives, a chunk not closed by CRLF.
    ///
    /// **Every recipient stops where the framing breaks**, so the origin
    /// receives the request cut short. This proxy answers it with a 400
    /// rather than forward the remnant as though it were the client's
    /// request, and the record keeps the decoder's reason.
    ///
    // cite(RFC 9112 § 7.1): "chunked-body   = *chunk last-chunk trailer-section CRLF"
    REQUEST_MALFORMED = {
        id: "request_malformed",
        title: "The client's request body breaks its chunked framing",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9112_7],
        strength: Strength::Grammar,
    }

    /// A request head the client sent that no HTTP/1.1 parser here reads: an
    /// invalid method token, whitespace between a field name and its colon,
    /// two differing `Content-Length` lines.
    ///
    /// **There is no request to judge, which is why no other entry sees it.**
    /// The server side of this proxy answers it with a 400 before any request
    /// exists, as RFC 9112 § 2.2 has a server answer a request-line or field
    /// line it cannot parse, and what is left is the parser's reason, recorded
    /// on the connection. A refusal for size alone is not this entry: no HTTP
    /// document bounds a field section, so that limit is this proxy's.
    ///
    /// `error`, and `Unstated`: the cited SHOULD binds the server receiving
    /// the head, not the client that sent it, and the level is the
    /// consequence. The request goes nowhere: every server that parses as
    /// strictly answers it with a 400.
    ///
    // cite(RFC 9112 § 2.2): "When a server listening only for HTTP request messages, or processing what appears from the start-line to be an HTTP request message, receives a sequence of octets that does not match the HTTP-message grammar aside from the robustness exceptions listed above, the server SHOULD respond with a 400 (Bad Request) response and close the connection."
    REQUEST_HEAD_MALFORMED = {
        id: "request_head_malformed",
        title: "The client sent a request head no HTTP/1.1 parser reads",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9112_2_2],
        strength: Strength::Unstated,
    }
}
