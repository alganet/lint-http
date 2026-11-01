// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Response defects no field reader can see — an answer the origin sent that
//! no HTTP parser here reads.
//!
//! Every other subject reads a field of a message that parsed. This one is
//! about a message that did not: the proxy received bytes from the origin,
//! its parser refused them, and RFC 9112 § 6.3 then has the proxy discard the
//! response and answer 502 in its place, so the record holds the proxy's 502
//! and the parser's reason, and nothing of the origin's message.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::violations::content_length::RFC_9112_6_3;
use crate::violations::defects;

defects! {
    /// The origin answered with a message no HTTP parser here reads: two
    /// differing `Content-Length` lines, a `Content-Length` that is no
    /// number, an unparseable status line; or a chunked body whose framing
    /// breaks after the head was forwarded, which reaches the client cut short
    /// with no 502 to say so. A message refused only for its
    /// size is not this entry: no HTTP document bounds a field section, so
    /// that limit is the proxy's.
    ///
    /// **The finding is the origin's, and it is invisible everywhere else.**
    /// A recipient that cannot trust a response's framing cannot tell where
    /// it ends, which is the ground request smuggling and response splitting
    /// stand on, and § 6.3 has a proxy receiving one close the connection,
    /// discard it and send a 502 instead. This proxy does, so the record's
    /// response is that 502 and no rule reading a response sees anything of
    /// the origin's; the parser's reason is what is left to report.
    ///
    /// `error`, and `Unstated`: the cited MUST binds the proxy that receives
    /// the message, not the origin that sent it, and the level is the
    /// consequence. A client behind any intermediary that parses as strictly
    /// never receives what the origin sent, and one that parses leniently
    /// reads a length the origin did not commit to.
    ///
    // cite(RFC 9112 § 6.3): "If it is in a response message received by a proxy, the proxy MUST close the connection to the server, discard the received response, and send a 502 (Bad Gateway) response to the client."
    RESPONSE_MALFORMED = {
        id: "response_malformed",
        title: "The origin answered with a response no HTTP parser here reads",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9112_6_3],
        strength: Strength::Unstated,
    }
}
