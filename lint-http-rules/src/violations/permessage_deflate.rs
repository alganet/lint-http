// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `permessage-deflate` defects — what RFC 7692 § 7 says of the parameters a
//! server's `101` accepts the extension with.
//!
//! Whether `Sec-WebSocket-Extensions` derives from RFC 6455 § 9.1's grammar is
//! the field's own subject; § 9.1 leaves which parameters an extension takes,
//! and what values, to the extension's document. RFC 7692 § 7 defines four,
//! gives each its value, and lists what a client fails the connection over:
//! a parameter not defined for a response, an invalid value, and one name
//! written twice. § 7.1.2.2 adds the one parameter a server may not send
//! unless the offer carried it, and the same § 7 has the server decline an
//! offer meeting the offer's half of those conditions.
//!
//! **The two § 7 entries are `error` and `Unstated`.** The sentence binds the
//! client — it "MUST _Fail the WebSocket Connection_" — so it states nothing
//! about the server reported here; what it costs is the connection, which is
//! the cost `transfer_encoding_version_conflicting` ranks at `error` for a
//! message whose framing the recipient must refuse. The § 7.1.2.2 entry and
//! the acceptance of an offer the server had to decline are `error` from
//! their MUST NOT and MUST, which do bind the server.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The extension: its four parameters, and what each peer does with a
/// negotiation that breaks them.
pub const RFC_7692_7: SpecRef = SpecRef {
    spec: "RFC 7692",
    section: Some("7"),
    url: "https://www.rfc-editor.org/rfc/rfc7692.html#section-7",
    note: "The \"permessage-deflate\" Extension — four extension parameters, and the response a client MUST fail the connection over",
};

/// `server_no_context_takeover`: no value, in an offer or a response.
pub const RFC_7692_7_1_1_1: SpecRef = SpecRef {
    spec: "RFC 7692",
    section: Some("7.1.1.1"),
    url: "https://www.rfc-editor.org/rfc/rfc7692.html#section-7.1.1.1",
    note: "The \"server_no_context_takeover\" Extension Parameter — it has no value in a response",
};

/// `client_no_context_takeover`: no value, in an offer or a response.
pub const RFC_7692_7_1_1_2: SpecRef = SpecRef {
    spec: "RFC 7692",
    section: Some("7.1.1.2"),
    url: "https://www.rfc-editor.org/rfc/rfc7692.html#section-7.1.1.2",
    note: "The \"client_no_context_takeover\" Extension Parameter — it has no value in a response",
};

/// `server_max_window_bits`: a decimal from 8 to 15 without leading zeroes.
pub const RFC_7692_7_1_2_1: SpecRef = SpecRef {
    spec: "RFC 7692",
    section: Some("7.1.2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc7692.html#section-7.1.2.1",
    note: "The \"server_max_window_bits\" Extension Parameter — in a response, a decimal integer from 8 to 15 without leading zeroes",
};

/// `client_max_window_bits`: a decimal from 8 to 15 in a response, and only
/// when the offer carried the parameter.
pub const RFC_7692_7_1_2_2: SpecRef = SpecRef {
    spec: "RFC 7692",
    section: Some("7.1.2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc7692.html#section-7.1.2.2",
    note: "The \"client_max_window_bits\" Extension Parameter — in a response, a decimal integer from 8 to 15, and never when the offer lacked it",
};

defects! {
    /// A `permessage-deflate` accepted in a `101` with one extension
    /// parameter written twice: `permessage-deflate;
    /// server_no_context_takeover; server_no_context_takeover`.
    ///
    /// Names are compared without regard to case, so two spellings of one
    /// parameter are one parameter written twice.
    ///
    /// `error`, and `Unstated`, for the reason the module doc gives.
    ///
    // cite(RFC 7692 § 7): "A client MUST _Fail the WebSocket Connection_ if the peer server accepted an extension negotiation offer for this extension with an extension negotiation response meeting any of the following conditions:"
    // cite(RFC 7692 § 7): "The negotiation response contains multiple extension parameters with the same name."
    PERMESSAGE_DEFLATE_PARAMETER_DUPLICATED = {
        id: "permessage_deflate_parameter_duplicated",
        title: "An accepted permessage-deflate names one parameter twice",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_7692_7],
        strength: Strength::Unstated,
    }

    /// A `permessage-deflate` accepted in a `101` with a parameter § 7 does
    /// not define, or a value the parameter does not take:
    /// `permessage-deflate; level=9`, `server_no_context_takeover=1`,
    /// `server_max_window_bits=16`, `client_max_window_bits` with no value.
    ///
    /// § 7 defines four parameters for a response. The two
    /// `no_context_takeover` ones have no value; the two `max_window_bits`
    /// ones have a decimal from 8 to 15 without leading zeroes, and in a
    /// response `client_max_window_bits` has one too, where an offer may write
    /// it bare. A value written as a `quoted-string` is read after unescaping,
    /// as RFC 6455 § 9.1 reads one; a value that does not unescape is the
    /// field grammar's finding and is not read here.
    ///
    /// `error`, and `Unstated`, for the reason the module doc gives.
    ///
    // cite(RFC 7692 § 7): "The negotiation response contains an extension parameter not defined for use in a response."
    // cite(RFC 7692 § 7): "The negotiation response contains an extension parameter with an invalid value."
    // cite(RFC 7692 § 7.1.1.1): "The "server_no_context_takeover" extension parameter in an extension negotiation response has no value."
    // cite(RFC 7692 § 7.1.2.1): "The "server_max_window_bits" extension parameter in an extension negotiation response has a decimal integer value without leading zeroes between 8 to 15, inclusive, indicating the base-2 logarithm of the LZ77 sliding window size, and MUST conform to the ABNF below."
    PERMESSAGE_DEFLATE_PARAMETER_INVALID = {
        id: "permessage_deflate_parameter_invalid",
        title: "An accepted permessage-deflate carries a parameter or value RFC 7692 does not define",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_7692_7],
        strength: Strength::Unstated,
    }

    /// `client_max_window_bits` in a `101` whose request offered
    /// `permessage-deflate` without it: the request offers
    /// `permessage-deflate`, and the response accepts it as
    /// `permessage-deflate; client_max_window_bits=10`.
    ///
    /// Carrying the parameter in an offer is how a client says it supports
    /// the parameter in a response, so a client that did not may not support
    /// limiting its own window. Read only where the request offered the
    /// extension at all: a response accepting an extension nobody offered is
    /// the handshake's own finding.
    ///
    /// `error`, from the MUST NOT.
    ///
    // cite(RFC 7692 § 7.1.2.2): "If a received extension negotiation offer doesn't have the "client_max_window_bits" extension parameter, the corresponding extension negotiation response to the offer MUST NOT include the "client_max_window_bits" extension parameter."
    PERMESSAGE_DEFLATE_CLIENT_MAX_WINDOW_BITS_FORBIDDEN = {
        id: "permessage_deflate_client_max_window_bits_forbidden",
        title: "A permessage-deflate response limits a client window the offer did not let it limit",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_7692_7_1_2_2],
        strength: Strength::Must,
    }

    /// A `101` accepting `permessage-deflate` when every offer of it the
    /// request made was one § 7 has the server decline: the request offers
    /// only `permessage-deflate; server_max_window_bits=16`, and the response
    /// accepts `permessage-deflate`.
    ///
    /// § 7 defines the same four parameters for an offer. The two
    /// `no_context_takeover` ones have no value, `server_max_window_bits` has
    /// a decimal from 8 to 15, and `client_max_window_bits` has one or none;
    /// a parameter the offer names twice is the third condition. The fourth,
    /// a configuration the server does not support, is the server's to know
    /// and is not read. A request offering a second `permessage-deflate` the
    /// server could accept is not reported, since the response may be
    /// accepting that one.
    ///
    /// `error`, from the MUST.
    ///
    // cite(RFC 7692 § 7): "A server MUST decline an extension negotiation offer for this extension if any of the following conditions are met:"
    // cite(RFC 7692 § 7): "The negotiation offer contains an extension parameter not defined for use in an offer."
    // cite(RFC 7692 § 7): "The negotiation offer contains an extension parameter with an invalid value."
    // cite(RFC 7692 § 7): "The negotiation offer contains multiple extension parameters with the same name."
    PERMESSAGE_DEFLATE_ACCEPTANCE_FORBIDDEN = {
        id: "permessage_deflate_acceptance_forbidden",
        title: "A 101 accepts a permessage-deflate offer the server had to decline",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_7692_7],
        strength: Strength::Must,
    }
}
