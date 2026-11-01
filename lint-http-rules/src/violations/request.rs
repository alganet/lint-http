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
use crate::violations::defects;
use crate::violations::transfer_coding::RFC_9112_7;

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
}
