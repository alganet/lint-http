// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::headers::{combined_field_value_as_written, field_lines_as_written, trim_ows};
use crate::helpers::list::list_members;
use crate::helpers::shown::{describe_octet, shown_in_finding};
use crate::helpers::websocket::{
    compute_accept, opening_handshake_version, sec_websocket_key_defect,
};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::sec_websocket_accept::{
    SEC_WEBSOCKET_ACCEPT_CONFLICTING, SEC_WEBSOCKET_ACCEPT_MISSING,
};
use crate::violations::sec_websocket_extensions::SEC_WEBSOCKET_EXTENSIONS_UNSOLICITED;
use crate::violations::sec_websocket_protocol::{
    RFC_6455_4_2_2, SEC_WEBSOCKET_PROTOCOL_EMPTY, SEC_WEBSOCKET_PROTOCOL_UNSOLICITED,
};
use crate::violations::status::{RFC_6455_4_2_1, STATUS_101_FORBIDDEN};
use crate::violations::token::{
    token_character, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::upgrade::{RFC_9110_7_8, UPGRADE_101_INVALID};
use crate::violations::ViolationDef;

/// The server's half of a WebSocket opening handshake, measured against the
/// request it answers.
///
/// `sec_websocket_headers_consistent` measures the request; this rule
/// measures what came back, and the two share the gate deciding which exchanges
/// are a handshake at all.
///
/// Only a 101 is measured, and that is the whole premise. RFC 6455 § 4.2.2 lists
/// what a server sends *if it chooses to accept the incoming connection*, and the
/// status is how a server states whether it did: the same section has it answering
/// 401, 3xx, 403, 404 and 426 in five named circumstances, and § 4.1 hands any of
/// them back to plain HTTP. So a non-101 answer to a handshake is not a defect in
/// one — it is a refusal, and the rest of the catalogue measures a refusal like
/// any other response.
///
/// The request is read only for what the response has to be derived from: the
/// `Sec-WebSocket-Key` behind `Sec-WebSocket-Accept`, and the subprotocols and
/// extensions the server may choose among. What is wrong with the *request* is the
/// other rule's finding, with one exception that is this rule's alone — a 101
/// completing a handshake the server was required to refuse, which no rule holding
/// one half of the exchange can see.
///
/// The history parameter is unused: both halves of a transaction arrive together,
/// and nothing here spans two of them.
pub struct WebsocketHandshakeValid;

/// The defects this rule declares, and the two directions they are read in.
///
/// The subprotocol is where the server's grammar and the client's differ —
/// `Sec-WebSocket-Protocol-Server = token` against `1#token` — so the response's
/// emptiness is § 4.2.2's own sentence rather than the list's floor, and a name
/// the request never offered is `_unsolicited`, whose evidence sits in the other
/// message this rule holds. What is left of the field is the alphabet it is
/// spelled in, and that is [`token`](crate::violations::token)'s on both sides:
/// the comma that says a server answered with a list is a delimiter § 5.6.2
/// names, and it keeps its own message beside the shared id.
///
/// The extensions half is the same shape once more: the field's grammar is
/// `sec_websocket_extensions_syntax`' in both directions, and what is left here
/// is a name the request never offered — which no reading of one message can
/// see, and which is why the entry sits in a subject otherwise spelled entirely
/// out of § 9.1's ABNF.
///
/// `Sec-WebSocket-Accept` is the subject this rule brought into the catalogue,
/// because it is the only rule that can read it: the value is derived from a
/// field of the *request*, so nothing holding one message alone can say whether
/// it is right.
///
/// The response's `Upgrade` and `Connection` split three ways and only one of
/// them is this document's. A `101` with no `Upgrade`, one naming no protocol,
/// and a `Connection` that does not name the option are what § 15.2.2 and § 7.8
/// ask of *every* message that carries an `Upgrade` — and this rule restated all
/// three, under the neighbours' own ids, on a gate narrower than theirs in every
/// direction. One value reached an operator as two findings with one id on them,
/// which is a defect of the report whichever rule is right about the value.
///
/// What is left is § 4.2.2's ceiling, which HTTP does not set: a field naming
/// anything besides `websocket`. HTTP asks a `101` to name a protocol the client
/// offered, so a client that offered `Upgrade: websocket, h2c` and was answered
/// `h2c` was answered legally by HTTP and must fail the connection by this
/// document. No neighbour makes that claim, and it is the one reading of the
/// response's `Upgrade` no other rule can stand in for.
///
/// The `101` that completed a handshake a server was required to refuse is the
/// [`status`](crate::violations::status) subject's, and it is the last of this
/// rule's readings to land: what is wrong there is the response's control data
/// rather than any field on it, which is exactly what that subject holds.
///
/// **Nothing here is unnamed any more**, so [`Defect`] carries no `Option`.
static DECLARED: &[&ViolationDef] = &[
    &SEC_WEBSOCKET_ACCEPT_CONFLICTING,
    &SEC_WEBSOCKET_ACCEPT_MISSING,
    &SEC_WEBSOCKET_EXTENSIONS_UNSOLICITED,
    &crate::violations::sec_websocket_extensions::SEC_WEBSOCKET_EXTENSIONS_DUPLICATED,
    &SEC_WEBSOCKET_PROTOCOL_EMPTY,
    &SEC_WEBSOCKET_PROTOCOL_UNSOLICITED,
    &STATUS_101_FORBIDDEN,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &TOKEN_CHARACTER_FORBIDDEN,
    &UPGRADE_101_INVALID,
];

/// One finding from the reading, and the entry it reports as.
///
/// The shape `expect_header_valid` settled, carried here while the readings were
/// converting one at a time — **and the `Option` around `def` is gone now that
/// the last one has landed**, which is what a rule does when nothing it reports
/// is nameless.
struct Defect {
    def: &'static ViolationDef,
    message: String,
}

impl Defect {
    /// A defect the catalogue names.
    fn named(def: &'static ViolationDef, message: String) -> Self {
        Self { def, message }
    }
}

impl WebsocketHandshakeValid {
    /// The one finding here that is about the request, and it is about the
    /// response's existence rather than about the request's fields.
    ///
    /// The section describing how a server reads a handshake opens by saying what
    /// a server does with one that does not match the description below it, and a
    /// 101 is the server having done the opposite. Item 5 of that description is
    /// the key, and what a well-formed one is is asked of the production's owner —
    /// the same reading `Sec-WebSocket-Accept` is derived through, so the exchange
    /// is judged from one reading of the key rather than two.
    ///
    /// `sec_websocket_headers_consistent` reports the same value, and the
    /// two findings are not duplicates: there the sender at fault is the client and
    /// the defect is the value; here it is the server, and the defect is that it
    /// completed the handshake anyway.
    ///
    /// The neighbouring item — `Sec-WebSocket-Version: 13` — is not asked, and the
    /// reason is that the same document answers it twice. This section's opening
    /// makes every item of its list a MUST-refuse; § 4.2.2's `/version/` says a
    /// server aborts if the version *"does not match a version understood by the
    /// server"*, which is a fact about the server rather than about the message,
    /// and a 101 is that server saying it understood. The more specific sentence
    /// governs the field it is about, so the disagreement is recorded rather than
    /// resolved by picking the stricter half.
    // cite(RFC 6455 § 4.2.1): "the server MUST stop processing the client's handshake and return an HTTP response with an appropriate error code (such as 400 Bad Request)"
    // cite(RFC 6455 § 4.2.1): "including but not limited to any violations of the ABNF grammar specified for the components of the handshake"
    // cite(RFC 6455 § 4.2.1): "A |Sec-WebSocket-Key| header field with a base64-encoded (see Section 4 of [RFC4648]) value that, when decoded, is 16 bytes in length."
    // cite(RFC 6455 § 4.2.1): "A |Sec-WebSocket-Version| header field, with a value of 13."
    // cite(RFC 6455 § 4.2.2): "If this version does not match a version understood by the server, the server MUST abort the WebSocket handshake described in this section and instead send an appropriate HTTP error code (such as 426 Upgrade Required) and a |Sec-WebSocket-Version| header field indicating the version(s) the server is capable of understanding."
    // cite(RFC 6455 § 11.3.1): "The |Sec-WebSocket-Key| header field MUST NOT appear more than once in an HTTP request."
    fn refusable_handshake(req_headers: &hyper::HeaderMap) -> Option<Defect> {
        let keys = field_lines_as_written(req_headers, "sec-websocket-key");
        let raw = match keys.as_slice() {
            [] => {
                return Some(Defect::named(
                    &STATUS_101_FORBIDDEN,
                    "the request it answers carries no Sec-WebSocket-Key header field, and a \
                     handshake missing one is a handshake the server was required to refuse"
                        .into(),
                ))
            }
            [one] => one,
            // Two keys are not *"a |Sec-WebSocket-Key| header field"*, and the
            // refusal is owed for the repetition itself, which is what the
            // finding says. Joining the lines and reading the result as one key
            // reached the same verdict for a reason the message did not have:
            // two nonces were "not the nonce", and the defect named was the
            // encoding's when every line was one. The client's half of the same
            // repetition is `singleton_fields_not_repeated`'s.
            many => {
                return Some(Defect::named(
                    &STATUS_101_FORBIDDEN,
                    format!(
                        "the request it answers writes Sec-WebSocket-Key on {} field lines, \
                         which RFC 6455 § 11.3.1 says must not appear more than once, so it \
                         is not the handshake § 4.2.1 describes — a handshake the server was \
                         required to refuse rather than complete",
                        many.len()
                    ),
                ))
            }
        };
        let defect = sec_websocket_key_defect(raw)?;
        // The one verdict that is not this sentence's business, and it is the
        // document's own NOTE that makes the point: § 4.1 prints
        // `AQIDBAUGBwgJCgsMDQ4PEC==` as the field value for the octets 0x01 through
        // 0x10, and that spelling's last symbol carries bits a conforming encoder
        // zeroes. § 4.2.1 item 5 asks for a base64-encoded value that decodes to
        // sixteen bytes, which this is; `base64-value-non-empty` derives it; and
        // the sentence that refuses it is addressed to encoders, with the decoder
        // left a choice RFC 6455 does not exercise. A server that answered such a
        // handshake was owed no refusal. The value is still reported — against the
        // client, by the rule that reads the request, which is the party the
        // encoder sentence is about.
        if matches!(
            defect,
            crate::helpers::websocket::SecWebSocketKeyDefect::PadBits
        ) {
            return None;
        }
        Some(Defect::named(
            &STATUS_101_FORBIDDEN,
            format!(
                "the request it answers offers the Sec-WebSocket-Key `{}`, which is not the \
                 nonce that field is defined as ({defect}) — a handshake the server was required \
                 to refuse rather than complete",
                shown_in_finding(trim_ows(raw))
            ),
        ))
    }

    /// Whether the 101 switched to protocols the request offered, none of them
    /// WebSocket.
    ///
    /// § 7.8 lets a client invite a switch to any of several protocols and lets
    /// the server pick, in whatever order it likes, so a request offering
    /// `websocket, IRC/6.9` answered with `Upgrade: IRC/6.9` is a server
    /// accepting the other half of the offer. Every member is matched without
    /// case, as the same section asks of a recipient. A list naming nothing
    /// switched to nothing in particular, and stays the reading below.
    // cite(RFC 9110 § 7.8): "A client MAY send a list of protocol names in the Upgrade header field of a request to invite the server to switch to one or more of the named protocols, in order of descending preference, before sending the final response."
    // cite(RFC 9110 § 7.8): "A server MAY choose to ignore the order of preference indicated by the client and select the new protocol(s) based on other factors, such as the nature of the request or the current load on the server."
    // cite(RFC 9110 § 7.8): "Although protocol names are registered with a preferred case, recipients SHOULD use case-insensitive comparison when matching each protocol-name to supported protocols."
    fn switched_to_another_offered_protocol(
        req_headers: &hyper::HeaderMap,
        resp_headers: &hyper::HeaderMap,
    ) -> bool {
        let (Some(offered), Some(answered)) = (
            combined_field_value_as_written(req_headers, "upgrade"),
            combined_field_value_as_written(resp_headers, "upgrade"),
        ) else {
            return false;
        };
        let offered: Vec<&str> = list_members(&offered).collect();
        let mut answered = list_members(&answered).peekable();
        answered.peek().is_some()
            && answered.all(|protocol| {
                !protocol.eq_ignore_ascii_case("websocket")
                    && offered.iter().any(|o| o.eq_ignore_ascii_case(protocol))
            })
    }

    /// The response's `Upgrade`, and the quantifier is the whole of the question.
    ///
    /// The two directions of this field are one list item apart and they do not ask
    /// the same thing. The request's *"MUST include the "websocket" keyword"* — some
    /// member is `websocket`, which is what `sec_websocket_headers_consistent`
    /// asks. The response's has the client fail the connection when the field
    /// *"contains a value that is not an ASCII case-insensitive match for the value
    /// "websocket""* — **some member is not**, which is the negation of the other
    /// one and not a weaker form of it. The section stating what a server sends
    /// writes the same thing without a list, *"with value "websocket""*.
    ///
    /// So `Upgrade: websocket, h2c` in a response is a value the client must fail,
    /// and the inclusion reading — the reflex, and what this rule did — accepts it.
    /// Reading it as *the field value taken whole* would go one step too far the
    /// other way: `Upgrade` is `#protocol`, two field lines carrying `websocket`
    /// are one list with two members, and a message whose every member is the right
    /// one contains no value that is not a match.
    ///
    /// The general obligation to send an `Upgrade` in any 101 at all, and to name
    /// in it only protocols the client offered, is RFC 9110's and is
    /// `status_101_switching_protocols`'.
    // cite(RFC 6455 § 4.1): "If the response lacks an |Upgrade| header field or the |Upgrade| header field contains a value that is not an ASCII case-insensitive match for the value "websocket", the client MUST _Fail the WebSocket Connection_."
    // cite(RFC 6455 § 4.2.2): "An |Upgrade| header field with value "websocket" as per RFC 2616 [RFC2616]."
    ///
    /// **An absent field and a field naming nothing are not read here**, though
    /// § 4.1's first item names them: RFC 9110 § 15.2.2 asks the same two things
    /// of *every* 101, `status_101_switching_protocols` reports both on a gate
    /// wider than this rule's in every direction, and this rule reported them a
    /// second time under the same two ids. One value, one defect, one entry, and
    /// an operator meeting it twice. What is left here is the half no neighbour
    /// makes: HTTP asks a 101 to name a protocol the client offered, and this
    /// document asks it to name `websocket` and nothing else -- so a client that
    /// offered `Upgrade: websocket, h2c` and was answered `h2c` has been answered
    /// legally by HTTP and must fail the connection by RFC 6455.
    fn upgrade_defect(resp_headers: &hyper::HeaderMap) -> Option<Defect> {
        let raw = combined_field_value_as_written(resp_headers, "upgrade")?;
        let other = list_members(&raw).find(|m| !m.eq_ignore_ascii_case("websocket"))?;
        Some(Defect::named(
            &UPGRADE_101_INVALID,
            format!(
                "its Upgrade header field names `{}`, and the only protocol this response's \
                 Upgrade may name is `websocket`",
                shown_in_finding(other)
            ),
        ))
    }

    /// `Sec-WebSocket-Accept`, the one field of this response that shows the server
    /// read the request rather than merely answering it.
    ///
    /// Nothing checks the value against its own `base64-value-non-empty` grammar,
    /// and nothing needs to: the comparison is against a derived value that is
    /// canonical base64 of twenty octets, so every value that grammar rejects this
    /// comparison rejects too — and with a message naming what the server should
    /// have written instead, which the grammar could not supply.
    ///
    /// Each line is compared on its own. The field is not list-based, so a second
    /// line is § 11.3.3's repetition and `singleton_fields_not_repeated`'s
    /// finding; joining the lines first compared the comma the join wrote, and
    /// told a server that had derived the value right twice that it derived it
    /// wrong. A line holding some other value is still that line's finding.
    ///
    /// Returns `None` when the key is one [`Self::refusable_handshake`] objects to,
    /// or when there is not exactly one. There is no accept value to expect from a
    /// server handed a key that is not a nonce, or two of them, and the finding
    /// about that exchange has already been made.
    // cite(RFC 6455 § 4.1): "If the response lacks a |Sec-WebSocket-Accept| header field or the |Sec-WebSocket-Accept| contains a value other than the base64-encoded SHA-1 of the concatenation of the |Sec-WebSocket-Key| (as a string, not base64-decoded) with the string "258EAFA5-E914-47DA-95CA-C5AB0DC85B11" but ignoring any leading and trailing whitespace, the client MUST _Fail the WebSocket Connection_."
    // cite(RFC 6455 § 4.2.2): "A |Sec-WebSocket-Accept| header field.  The value of this header field is constructed by concatenating /key/, defined above in step 4 in Section 4.2.2, with the string "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", taking the SHA-1 hash of this concatenated value to obtain a 20-byte value and base64-encoding (see Section 4 of [RFC4648]) this 20-byte hash."
    fn accept_defect(
        req_headers: &hyper::HeaderMap,
        resp_headers: &hyper::HeaderMap,
    ) -> Option<Defect> {
        let keys = field_lines_as_written(req_headers, "sec-websocket-key");
        let [key] = keys.as_slice() else {
            return None;
        };
        let expected = compute_accept(key)?;
        let lines = field_lines_as_written(resp_headers, "sec-websocket-accept");
        if lines.is_empty() {
            return Some(Defect::named(
                &SEC_WEBSOCKET_ACCEPT_MISSING,
                "it carries no Sec-WebSocket-Accept header field".into(),
            ));
        }
        lines
            .iter()
            .find_map(|raw| Self::accept_line_defect(raw, &expected))
    }

    /// One `Sec-WebSocket-Accept` line against the value the key derives.
    fn accept_line_defect(raw: &str, expected: &str) -> Option<Defect> {
        // The clause of § 4.1's sentence, quoted on `accept_defect`, that reads "but
        // ignoring any leading and trailing whitespace" — and `OWS` is what
        // whitespace means on a value read one `char` per octet. An %xA0 padding the value is `obs-text` a sender
        // wrote and not a space, so trimming it would compare a value nobody sent;
        // `trim_ows`'s own doc comment carries the two sentences that decide it.
        let value = trim_ows(raw);
        if value == expected {
            return None;
        }
        Some(Defect::named(
            &SEC_WEBSOCKET_ACCEPT_CONFLICTING,
            format!(
                "its Sec-WebSocket-Accept is `{}`, where the value derived from the request's \
                 Sec-WebSocket-Key is `{expected}`",
                shown_in_finding(value)
            ),
        ))
    }

    /// `Sec-WebSocket-Extensions`, where the server's field answers the client's.
    ///
    /// One question, and both sections state it: an extension the client did not
    /// offer. The comparison is on the `extension-token` half of each member,
    /// because that is the name — the parameters after the `;` are the extension's
    /// own business, which § 9.1 says in as many words.
    ///
    /// Splitting the member on `;` without regard for quoting is safe here even
    /// though `extension-param` admits a `quoted-string`, because the same section
    /// requires the unescaped value to conform to `token` and `,` is no `tchar`; so
    /// no comma or semicolon a splitter could trip on survives inside a conforming
    /// value.
    ///
    /// The names are compared as written, the same choice and the same reason as
    /// the subprotocol below: this document says *"treated as an ASCII
    /// case-insensitive value"* at the two fields where it means it, and says
    /// nothing of the kind about an `extension-token`, which is a registered name
    /// rather than a string either side may respell.
    ///
    /// What this leaves unmeasured is the field's own grammar: `extension-list` is
    /// `1#extension`, with `extension-param` productions under it, and an empty
    /// list or a member deriving from no `extension` passes *here*.
    /// `sec_websocket_extensions_syntax` is the rule that reads it, in
    /// both directions and each field section on its own — including the RFC
    /// 2616 notation § 9.1 imports, under which a null list element conforms.
    // cite(RFC 6455 § 4.1): "If the response includes a |Sec-WebSocket-Extensions| header field and this header field indicates the use of an extension that was not present in the client's handshake (the server has indicated an extension not requested by the client), the client MUST _Fail the WebSocket Connection_."
    // cite(RFC 6455 § 9.1): "The extensions listed by the server in response represent the extensions actually in use for the connection."
    // cite(RFC 6455 § 9.1): "any extension parameters, and what constitutes a valid response by a server to a requested set of parameters by a client, will be defined by each such extension."
    // cite(RFC 6455 § 9.1): "Any extension-token used MUST be a registered token (see Section 11.4)."
    fn extensions_defect(
        req_headers: &hyper::HeaderMap,
        resp_headers: &hyper::HeaderMap,
    ) -> Option<Defect> {
        // The field is a list and § 5.3 would admit its lines, but § 11.3.2
        // has it appear once in a response: two lines are two statements of
        // the extensions in use.
        // cite(RFC 6455 § 11.3.2): "However, the |Sec-WebSocket-Extensions| header field MUST NOT appear more than once in an HTTP response."
        let lines = resp_headers
            .get_all("sec-websocket-extensions")
            .iter()
            .count();
        if lines > 1 {
            return Some(Defect::named(
                &crate::violations::sec_websocket_extensions::SEC_WEBSOCKET_EXTENSIONS_DUPLICATED,
                format!(
                    "it writes Sec-WebSocket-Extensions on {lines} field lines; the field \
                     may repeat in a request and must not in a response, where it states the \
                     extensions in use once"
                ),
            ));
        }
        let raw = combined_field_value_as_written(resp_headers, "sec-websocket-extensions")?;
        let offered_raw = combined_field_value_as_written(req_headers, "sec-websocket-extensions")
            .unwrap_or_default();
        let offered: Vec<&str> = list_members(&offered_raw).map(extension_token).collect();
        for member in list_members(&raw) {
            let name = extension_token(member);
            if !offered.contains(&name) {
                return Some(Defect::named(
                    &SEC_WEBSOCKET_EXTENSIONS_UNSOLICITED,
                    format!(
                        "its Sec-WebSocket-Extensions names the extension `{}`, which the request \
                         it answers did not offer",
                        shown_in_finding(name)
                    ),
                ));
            }
        }
        None
    }

    /// `Sec-WebSocket-Protocol`, which is one name in a response and a list of them
    /// in the request. The collected grammar gives the two directions different
    /// productions, and this is the field where that difference is a finding rather
    /// than a note.
    ///
    /// Three sentences, in the order a value fails them: the empty string is named
    /// as not a legal value, the production is one `token`, and the name has to be
    /// one the client offered.
    ///
    /// The first and the third are the field's own entries, because no production
    /// carries either — the emptiness the grammar refuses is a `token`'s floor,
    /// and what § 4.2.2 adds is that this field's empty string is not its absence.
    /// The alphabet in between is `token`'s, on this side of the exchange as on
    /// the other.
    ///
    /// The last comparison is of what was written. This document folds case where
    /// it means to — the two fields above are each *"treated as an ASCII
    /// case-insensitive value"* in so many words — and says nothing of the kind
    /// here, nor in the sentence requiring the client's names to be unique strings,
    /// which the rule reading the request took the same way.
    ///
    /// A server that agrees to no subprotocol sends no field, and that absence is
    /// the null value rather than a defect, so the whole check is behind the
    /// field's presence.
    // cite(RFC 6455 § 4.1): "If the response includes a |Sec-WebSocket-Protocol| header field and this header field indicates the use of a subprotocol that was not present in the client's handshake (the server has indicated a subprotocol not requested by the client), the client MUST _Fail the WebSocket Connection_."
    // cite(RFC 6455 § 4.2.2): "if the server does not wish to agree to one of the suggested subprotocols, it MUST NOT send back a |Sec-WebSocket-Protocol| header field in its response"
    // cite(RFC 6455 § 4.3, label: Sec-WebSocket-Protocol-Server): "Sec-WebSocket-Protocol-Server = token"
    fn subprotocol_defect(
        req_headers: &hyper::HeaderMap,
        resp_headers: &hyper::HeaderMap,
    ) -> Option<Defect> {
        // Each line on its own. The server's field is one `token` and § 11.3.4
        // forbids a second line of it, which `singleton_fields_not_repeated`
        // reports; joined, two `chat` lines were one value holding a comma, and
        // drew the entry below for a list the server never wrote.
        // cite(RFC 6455 § 11.3.4): "However, the |Sec-WebSocket-Protocol| header field MUST NOT appear more than once in an HTTP response."
        let lines = field_lines_as_written(resp_headers, "sec-websocket-protocol");
        if lines.is_empty() {
            return None;
        }
        let offered = combined_field_value_as_written(req_headers, "sec-websocket-protocol")
            .unwrap_or_default();
        lines
            .iter()
            .find_map(|raw| Self::subprotocol_line_defect(trim_ows(raw), &offered))
    }

    /// One response `Sec-WebSocket-Protocol` line, against its production and
    /// the request's offer.
    fn subprotocol_line_defect(value: &str, offered: &str) -> Option<Defect> {
        if value.is_empty() {
            return Some(Defect::named(
                &SEC_WEBSOCKET_PROTOCOL_EMPTY,
                "its Sec-WebSocket-Protocol is empty, and the empty string is named as not a \
                 legal value for this field — a server agreeing to no subprotocol sends no field \
                 at all"
                    .into(),
            ));
        }
        // A comma is not a `tchar`, so the entry is the same one the scan below
        // reports and the message is not: what the server got wrong is not a
        // character it chose, it is that it answered with a list, on one line,
        // where the grammar for its direction writes one name. The delimiter is what says so, which
        // is why the reading survives the id being shared.
        if value.contains(',') {
            return Some(Defect::named(
                &TOKEN_CHARACTER_FORBIDDEN,
                format!(
                    "its Sec-WebSocket-Protocol is `{}`, and the server's field is one subprotocol \
                     name where the client's is a list of them",
                    shown_in_finding(value)
                ),
            ));
        }
        if let Some(c) = crate::helpers::token::find_invalid_token_char(value) {
            return Some(Defect::named(
                token_character(c),
                format!(
                    "its Sec-WebSocket-Protocol is `{}`, which holds {} and so derives from no \
                     `token`",
                    shown_in_finding(value),
                    describe_octet(c as u8)
                ),
            ));
        }
        // Membership is over the request's members as written, and that is total:
        // a member the client should not have sent is still a member it sent, so
        // no reading of the request leaves this comparison unable to answer.
        if list_members(offered).any(|m| m == value) {
            return None;
        }
        Some(Defect::named(
            &SEC_WEBSOCKET_PROTOCOL_UNSOLICITED,
            format!(
                "its Sec-WebSocket-Protocol names the subprotocol `{}`, which the request it \
                 answers did not offer",
                shown_in_finding(value)
            ),
        ))
    }
}

/// The name half of one `Sec-WebSocket-Extensions` member.
///
/// `extension = extension-token *( ";" extension-param )`, so everything from the
/// first semicolon on is parameters and a member carrying none is all name. The
/// member arrives already `OWS`-trimmed by the list walk; what the split leaves is
/// trimmed again because the production prints no whitespace beside the semicolon
/// and a sender may have written some anyway.
// cite(RFC 6455 § 4.3, label: extension): "extension = extension-token *( ";" extension-param )"
fn extension_token(member: &str) -> &str {
    match member.split_once(';') {
        Some((name, _params)) => trim_ows(name),
        None => member,
    }
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
///
/// § 4.2.1 is not written here either, for the same reason: the entry a `101`
/// over a refusable handshake reports is
/// [`status`](crate::violations::status)', and the reference lives beside it.
///
/// § 4.2.2 is not written here and neither is RFC 9110 § 5.6.2: the first is
/// what the two subprotocol entries in
/// [`sec_websocket_protocol`](crate::violations::sec_websocket_protocol)
/// enforce and the second is what
/// [`token`](crate::violations::token)'s pair does, so both references live
/// beside the entries that cite them and are imported back.
const RFC_6455_4_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6455",
    section: Some("4.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6455.html#section-4.1",
    note: "Client Requirements — the numbered list a client validates the server's response against, and the sentence handing every non-101 back to plain HTTP",
};
const RFC_6455_4_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6455",
    section: Some("4.3"),
    url: "https://www.rfc-editor.org/rfc/rfc6455.html#section-4.3",
    note: "Collected ABNF — `Sec-WebSocket-Protocol-Server = token` against the client's `1#token`, and the `extension` production whose first half is the name",
};
const RFC_6455_9_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6455",
    section: Some("9.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6455.html#section-9.1",
    note: "Negotiating Extensions — the server's list is the extensions in use, each extension's own document defines what a valid answer to its parameters is, and an `extension-token` is a registered name",
};
const RFC_8441_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 8441",
    section: Some("5"),
    url: "https://www.rfc-editor.org/rfc/rfc8441.html#section-5",
    note: "Updates RFC 6455: over HTTP/2 the handshake is an extended CONNECT, `Connection` and `Upgrade` MUST NOT be included, and `Sec-WebSocket-Accept` is not processed — the sentences behind this rule's version gate",
};
const RFC_9220_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9220",
    section: Some("3"),
    url: "https://www.rfc-editor.org/rfc/rfc9220.html#section-3",
    note: "Carries RFC 8441's mechanism to HTTP/3 with identical semantics",
};

impl RuleMeta for WebsocketHandshakeValid {
    fn id(&self) -> &'static str {
        "websocket_handshake_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("WebSocket handshake validity")
    }

    fn description(&self) -> &'static str {
        "Measures the server's half of a WebSocket opening handshake against the request it answers, following the list RFC 6455 § 4.1 gives a client for validating that response:\n\n- `Upgrade` names no protocol besides `websocket`. In a response that is one value, not a list: § 4.1 has the client fail the connection when the field *contains a value that is not an ASCII case-insensitive match* for `websocket`, and § 4.2.2 asks for the field *with value \"websocket\"*. The request's `Upgrade`, by contrast, need only *include the \"websocket\" keyword*, and `sec_websocket_headers_consistent` reads it that way. Whether the field is there at all, whether it names any protocol, and whether `Connection` names the `Upgrade` option are asked of every message carrying an `Upgrade` by `status_101_switching_protocols` and `upgrade_and_connection_consistent`, on wider gates — so § 4.1's first two items are reported once, by them, rather than a second time here.\n- `Sec-WebSocket-Accept` is the base64 SHA-1 of the request's `Sec-WebSocket-Key` concatenated with the well-known GUID. The finding names the value the server should have written.\n- `Sec-WebSocket-Extensions`, when present, names only extensions the request offered.\n- `Sec-WebSocket-Protocol`, when present, is a single `token` — the server's production, where the client's is a list — that is not the empty string and that the request offered. A server agreeing to no subprotocol sends no field.\n\nOne finding is about the request rather than the response, and it is one only a rule holding both halves can make: a `101` answering a handshake whose `Sec-WebSocket-Key` is absent or is not a sixteen-octet nonce. RFC 6455 § 4.2.1 requires a server to stop processing such a handshake and answer with an error status, so completing it is the server's defect; the value itself is reported separately, against the client, by `sec_websocket_headers_consistent`.\n\n**Only `101` responses are measured.** RFC 6455 § 4.2.2 lists what a server sends *if the server chooses to accept the incoming connection*, and names five things it does instead — a `401` challenge, a `3xx` redirect, a `403` for an origin it will not serve, a `404` for a resource it does not have, a `426` for a version it does not speak. § 4.1 hands all of them to ordinary HTTP processing, where the rest of this catalogue measures them, so a non-`101` answer is a refusal rather than a malformed handshake. **Nor is a `101` that switched to another protocol the request offered**: RFC 9110 §7.8 lets a client invite a switch to any of several protocols and the server choose among them, so a request offering `websocket, IRC/6.9` answered with `Upgrade: IRC/6.9` completed no WebSocket handshake, and the `Sec-WebSocket-Accept` it leaves out is not owed. A `101` naming a protocol the request did not offer is still read here.\n\nOnly HTTP/1.x exchanges are measured: over HTTP/2 and HTTP/3 the handshake is an extended CONNECT carrying `:protocol` (RFC 8441, RFC 9220), where `Connection` and `Upgrade` are forbidden and `Sec-WebSocket-Accept` is not sent at all.\n\nThree neighbours own the sentences this rule does not. The obligation to send an `Upgrade` in *any* `101`, to name a protocol in it, and to name in it only protocols the client offered, is RFC 9110's and belongs to `status_101_switching_protocols`; the `Connection` option a sender of `Upgrade` owes is § 7.8's and belongs to `upgrade_and_connection_consistent`. Both report on any message carrying an `Upgrade`, so a WebSocket handshake reaches them like any other and needed no second answer from here. `Sec-WebSocket-Version: 13` is asked of the request by `sec_websocket_headers_consistent` and is deliberately not asked of the server here: RFC 6455 § 4.2.1's list makes every one of its items a MUST-refuse, while § 4.2.2 aborts a handshake only for a version *that does not match a version understood by the server* — a fact about the server, which a `101` is that server asserting. `Sec-WebSocket-Extensions` is measured here only against what the request offered; its own grammar (`extension-list`, `extension-param`) is `sec_websocket_extensions_syntax`'s, in both directions."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_6455_4_1,
            RFC_6455_4_2_1,
            RFC_6455_4_2_2,
            RFC_6455_4_3,
            RFC_6455_9_1,
            crate::violations::sec_websocket_extensions::RFC_6455_11_3_2,
            RFC_8441_5,
            RFC_9220_3,
            RFC_9110_5_6_2,
            RFC_9110_7_8,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "GET /chat HTTP/1.1\nHost: server.example.com\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\nSec-WebSocket-Version: 13\n\nHTTP/1.1 101 Switching Protocols\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a refusal is not a malformed handshake)"),
                snippet: "GET /chat HTTP/1.1\nHost: server.example.com\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\nSec-WebSocket-Version: 13\n\nHTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic realm=\"chat\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the server lists its extensions on two lines, which §11.3.2 forbids in a response)"),
                snippet: "GET /chat HTTP/1.1\nHost: server.example.com\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\nSec-WebSocket-Version: 13\nSec-WebSocket-Extensions: permessage-deflate, x-webkit-deflate-frame\n\nHTTP/1.1 101 Switching Protocols\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\nSec-WebSocket-Extensions: permessage-deflate\nSec-WebSocket-Extensions: x-webkit-deflate-frame",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(mismatched accept)"),
                snippet: "GET /chat HTTP/1.1\nHost: server.example.com\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\nSec-WebSocket-Version: 13\n\nHTTP/1.1 101 Switching Protocols\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Accept: WRONG==",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the server chose the other protocol the request offered)"),
                snippet: "GET /chat HTTP/1.1\nHost: server.example.com\nUpgrade: websocket, IRC/6.9\nConnection: Upgrade\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\nSec-WebSocket-Version: 13\n\nHTTP/1.1 101 Switching Protocols\nUpgrade: IRC/6.9\nConnection: Upgrade",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a subprotocol the client never offered)"),
                snippet: "GET /chat HTTP/1.1\nHost: server.example.com\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\nSec-WebSocket-Version: 13\nSec-WebSocket-Protocol: chat\n\nHTTP/1.1 101 Switching Protocols\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\nSec-WebSocket-Protocol: superchat",
            },
        ]
    }
}

impl Rule for WebsocketHandshakeValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            let req = &tx.request;

            // Which captured exchanges are this document's opening handshake — the
            // method, the `Upgrade` keyword and the messaging syntax — is asked of the
            // shared gate, so that the rule measuring the request and this one measuring
            // the answer cannot disagree about which exchanges those are.
            opening_handshake_version(req)?;
            let resp = tx.response.as_ref()?;

            // The premise, and the sentence that used to sit on the method test above.
            //
            // A response other than 101 is not a handshake to measure: § 4.2.2's list of
            // what a server sends opens with the server *choosing to accept*, and the
            // same section names five other things a server does instead — client
            // authentication with a 401, a redirect with a 3xx, a 403 for an origin it
            // will not serve, a 404 for a resource it does not have, a 426 for a version
            // it does not speak. § 4.1 sends every one of them back to plain HTTP, where
            // the rest of this catalogue measures it.
            //
            // Demanding a 101 here reported all five as handshake defects, and the two
            // most common of them — an authentication challenge and a redirect — are
            // things the document explicitly says a server may do.
            // cite(RFC 6455 § 4.1): "If the status code received from the server is not 101, the client handles the response per HTTP [RFC2616] procedures."
            // cite(RFC 6455 § 4.1): "In particular, the client might perform authentication if it receives a 401 status code; the server might redirect the client using a 3xx status code (but clients are not required to follow them), etc.  Otherwise, proceed as follows."
            // cite(RFC 6455 § 4.2.2): "If the server chooses to accept the incoming connection, it MUST reply with a valid HTTP response indicating the following."
            // cite(RFC 6455 § 4.2.2): "The server can perform additional client authentication, for example, by returning a 401 status code with the corresponding |WWW-Authenticate| header field as described in [RFC2616]."
            // cite(RFC 6455 § 4.2.2): "The server MAY redirect the client using a 3xx status code [RFC2616]."
            // cite(RFC 6455 § 4.2.2): "If the server does not wish to accept this connection, it MUST return an appropriate HTTP error code (e.g., 403 Forbidden) and abort the WebSocket handshake described in this section."
            // cite(RFC 6455 § 4.2.2): "If the requested service is not available, the server MUST send an appropriate HTTP error code (such as 404 Not Found) and abort the WebSocket handshake."
            // cite(RFC 6455 § 4.2.2): "A Status-Line with a 101 response code as per RFC 2616 [RFC2616]."
            if resp.status != 101 {
                return None;
            }

            // The other premise: a 101 is this document's answer only if it
            // switched to WebSocket. A request whose `Upgrade` offered more than
            // one protocol lets the server choose, and a 101 naming another of
            // them completed no WebSocket handshake — so neither the protocol it
            // names nor the `Sec-WebSocket-Accept` it leaves out is a handshake
            // defect. A 101 naming a protocol nobody offered is still read: that
            // is a server that ignored the offer, and the one it ignored was a
            // WebSocket handshake.
            if Self::switched_to_another_offered_protocol(&req.headers, &resp.headers) {
                return None;
            }

            // Every gate above ends the rule, and reading the configuration is several
            // map probes and a hash of the id — so only an exchange about to be measured
            // pays for it.

            // § 4.1's numbered order, which is the order a client validating this
            // response would reach them, with the question about the handshake's
            // admissibility ahead of the questions about its fields. One message carries
            // one finding, so the first defect is the one reported.
            let defect = [
                Self::refusable_handshake(&req.headers),
                Self::upgrade_defect(&resp.headers),
                Self::accept_defect(&req.headers, &resp.headers),
                Self::extensions_defect(&req.headers, &resp.headers),
                Self::subprotocol_defect(&req.headers, &resp.headers),
            ]
            .into_iter()
            .flatten()
            .next()?;

            Some(ctx.report_with(
                defect.def,
                format!(
                    "This 101 completes a WebSocket opening handshake, but {}",
                    defect.message
                ),
            ))
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &WebsocketHandshakeValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// The key and accept value RFC 6455 carries through its worked handshake, in
    /// § 1.2, § 4.2.2's NOTE and Appendix A.1.
    const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

    fn make_ws_tx(
        req_headers: Vec<(&str, &str)>,
        resp_status: u16,
        resp_headers: Vec<(&str, &str)>,
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(resp_status, &[]);
        tx.request.method = "GET".into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&req_headers);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&resp_headers);
        tx
    }

    /// A well-formed handshake request, for the tests whose subject is the answer.
    fn handshake_request() -> Vec<(&'static str, &'static str)> {
        vec![
            ("upgrade", "websocket"),
            ("connection", "Upgrade"),
            ("sec-websocket-key", KEY),
            ("sec-websocket-version", "13"),
        ]
    }

    /// The answer RFC 6455 § 1.2 prints to that request.
    fn handshake_response() -> Vec<(&'static str, &'static str)> {
        vec![
            ("upgrade", "websocket"),
            ("connection", "Upgrade"),
            ("sec-websocket-accept", ACCEPT),
        ]
    }

    fn run(tx: &crate::http_transaction::HttpTransaction) -> Option<Violation> {
        crate::test_helpers::run_rule(
            &WebsocketHandshakeValid,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "websocket_handshake_valid",
            ]),
        )
    }

    /// The exchange the document itself prints.
    #[rstest]
    fn the_specifications_own_handshake_is_clean() {
        let tx = make_ws_tx(handshake_request(), 101, handshake_response());
        assert!(run(&tx).is_none());
    }

    /// The premise. Every one of these is something RFC 6455 § 4.2.2 names a server
    /// doing instead of accepting, and each was reported as a handshake defect.
    #[rstest]
    #[case(401)] // § 4.2.2 step 2, client authentication
    #[case(302)] // § 4.2.2 step 3, a redirect
    #[case(403)] // § 4.2.2 /origin/, an origin the server will not serve
    #[case(404)] // § 4.2.2 /resource name/, a service it does not provide
    #[case(426)] // § 4.2.2 /version/, a version it does not speak
    #[case(200)] // anything else is still ordinary HTTP, per § 4.1 item 1
    fn a_refusal_is_not_a_malformed_handshake(#[case] status: u16) {
        let tx = make_ws_tx(handshake_request(), status, vec![]);
        assert!(run(&tx).is_none());
    }

    /// A request offering more than one protocol lets the server pick, so a 101
    /// naming another protocol the request offered completed no WebSocket
    /// handshake, accept value or not. One naming a protocol nobody offered is
    /// still this rule's: the server ignored an offer that was a handshake.
    #[rstest]
    #[case("websocket, IRC/6.9", "IRC/6.9", None)]
    #[case("websocket, IRC/6.9", "irc/6.9", None)]
    #[case("websocket, IRC/6.9, RTA/x11", "RTA/x11, IRC/6.9", None)]
    #[case("websocket, IRC/6.9", "h2c", Some("upgrade_101_invalid"))]
    #[case("websocket, IRC/6.9", "IRC/6.9, h2c", Some("upgrade_101_invalid"))]
    #[case("websocket", "IRC/6.9", Some("upgrade_101_invalid"))]
    fn a_switch_to_another_offered_protocol_is_no_handshake(
        #[case] offered: &str,
        #[case] answered: &str,
        #[case] expected: Option<&str>,
    ) {
        let mut request = handshake_request();
        request[0] = ("upgrade", offered);
        let tx = make_ws_tx(
            request,
            101,
            vec![("upgrade", answered), ("connection", "Upgrade")],
        );
        let v = run(&tx);
        assert_eq!(
            v.as_ref().map(|v| v.violation.as_str()),
            expected,
            "{offered} -> {answered}: {:?}",
            v.as_ref().map(|v| &v.message)
        );
    }

    /// The server completed a handshake § 4.2.1 required it to refuse. The value is
    /// the client's mistake and is reported against the client elsewhere; that the
    /// exchange reached a 101 is the server's.
    #[rstest]
    #[case(vec![("upgrade", "websocket"), ("connection", "Upgrade")], "carries no Sec-WebSocket-Key")]
    #[case(vec![("upgrade", "websocket"), ("connection", "Upgrade"), ("sec-websocket-key", "!!notbase64!!")], "not the nonce")]
    #[case(vec![("upgrade", "websocket"), ("connection", "Upgrade"), ("sec-websocket-key", "YQ==")], "not the nonce")]
    fn a_hundred_and_one_over_a_handshake_that_had_to_be_refused(
        #[case] req_headers: Vec<(&str, &str)>,
        #[case] expected: &str,
    ) {
        let tx = make_ws_tx(req_headers, 101, handshake_response());
        let v = run(&tx).unwrap();
        assert!(v.message.contains(expected), "{}", v.message);
        assert!(v.message.contains("required to refuse"), "{}", v.message);
    }

    /// § 4.2.1 makes every item of its description a MUST-refuse and § 4.2.2 aborts
    /// only over a version the server does not understand — so a 101 is that server
    /// saying it did, and this rule does not argue with it. The request's own field
    /// is `sec_websocket_headers_consistent`'s.
    #[rstest]
    fn a_version_other_than_thirteen_is_not_this_rules_finding() {
        let mut req = handshake_request();
        req.retain(|(name, _)| *name != "sec-websocket-version");
        req.push(("sec-websocket-version", "25"));
        let tx = make_ws_tx(req, 101, handshake_response());
        assert!(run(&tx).is_none());
    }

    /// The question is *some member is not `websocket`*, which is the negation of
    /// the request's *some member is*, not a stricter form of it. A member beside
    /// `websocket` is a value the client must fail; a second field line carrying
    /// the same name is one list with two members, all of them the right one.
    #[rstest]
    #[case("websocket", None)]
    #[case("WebSocket", None)]
    #[case("  websocket\t", None)]
    #[case("websocket, websocket", None)]
    #[case("notwebsocket", Some(("names `notwebsocket`", "upgrade_101_invalid")))]
    #[case("websocket, h2c", Some(("names `h2c`", "upgrade_101_invalid")))]
    // A field naming no protocol at all is § 15.2.2's question about every 101
    // and `status_101_switching_protocols` answers it, on a wider gate and with
    // the value in the message. This rule reported the same entry beside it.
    #[case("", None)]
    #[case("  ,  ", None)]
    fn the_response_upgrade_names_websocket_and_nothing_else(
        #[case] value: &str,
        #[case] expected: Option<(&str, &str)>,
    ) {
        let tx = make_ws_tx(
            handshake_request(),
            101,
            vec![
                ("upgrade", value),
                ("connection", "Upgrade"),
                ("sec-websocket-accept", ACCEPT),
            ],
        );
        match expected {
            None => assert!(run(&tx).is_none(), "{value}"),
            Some((text, id)) => {
                let found = run(&tx).unwrap();
                assert!(found.message.contains(text), "{value}");
                // The emptiness is every `101`'s and the wrong name is this
                // handshake's, which is the whole of why they are two entries.
                assert_eq!(found.violation, id, "{value}");
            }
        }
    }

    /// Two field lines are one list, and the finding must not be a message that
    /// contradicts itself by quoting the comma the join wrote.
    #[rstest]
    fn two_upgrade_field_lines_carrying_the_same_name() {
        let tx = make_ws_tx(
            handshake_request(),
            101,
            vec![
                ("upgrade", "websocket"),
                ("upgrade", "websocket"),
                ("connection", "Upgrade"),
                ("sec-websocket-accept", ACCEPT),
            ],
        );
        assert!(run(&tx).is_none());
    }

    /// The two obligations this rule stopped restating, and the one it kept.
    ///
    /// An absent `Upgrade`, a present one naming nothing, and a `Connection`
    /// that does not name the option are each asked of *every* 101 by a
    /// neighbour whose gate is wider than this rule's in every direction --
    /// and each was drawn a second time here, under the same id, so one value
    /// reached an operator as two findings. Silence here is the whole of the
    /// change: `status_101_switching_protocols` and
    /// `upgrade_and_connection_consistent` still report all three.
    ///
    /// The last row is the control. A member that is not `websocket` is RFC
    /// 6455's own ceiling on the value and no neighbour states it, so this is
    /// the one reading of the response's `Upgrade` that had to stay.
    #[rstest]
    #[case(vec![("connection", "Upgrade")], None)]
    #[case(vec![("upgrade", ""), ("connection", "Upgrade")], None)]
    #[case(vec![("upgrade", "websocket")], None)]
    #[case(vec![("upgrade", "websocket"), ("connection", "keep-alive")], None)]
    #[case(vec![("upgrade", "h2c"), ("connection", "Upgrade")], Some("upgrade_101_invalid"))]
    fn the_general_upgrade_obligations_are_not_restated_here(
        #[case] resp: Vec<(&str, &str)>,
        #[case] expected: Option<&str>,
    ) {
        let mut resp = resp;
        resp.push(("sec-websocket-accept", ACCEPT));
        let tx = make_ws_tx(handshake_request(), 101, resp);
        match expected {
            None => assert!(run(&tx).is_none(), "{:?}", run(&tx)),
            Some(id) => assert_eq!(run(&tx).unwrap().violation, id),
        }
    }

    /// `Connection` is a list, and it is one list however many field lines carry
    /// it — the reading `get_header_str` had, which stops at the first line, called
    /// the second of these a response naming no `Upgrade`.
    #[rstest]
    #[case(vec!["Upgrade"], None)]
    #[case(vec!["keep-alive", "Upgrade"], None)]
    // The option's absence is `upgrade_and_connection_consistent`'s, which is
    // where the reading that a second field line is a second member belongs
    // too: it joins the lines the same way.
    #[case(vec!["keep-alive"], None)]
    fn the_response_connection_is_one_list(
        #[case] lines: Vec<&str>,
        #[case] expected: Option<&str>,
    ) {
        let mut resp: Vec<(&str, &str)> =
            vec![("upgrade", "websocket"), ("sec-websocket-accept", ACCEPT)];
        for line in &lines {
            resp.push(("connection", line));
        }
        let tx = make_ws_tx(handshake_request(), 101, resp);
        match expected {
            None => assert!(run(&tx).is_none()),
            Some(text) => assert!(run(&tx).unwrap().message.contains(text)),
        }
    }

    #[rstest]
    fn the_accept_value_is_missing_or_wrong() {
        let tx = make_ws_tx(
            handshake_request(),
            101,
            vec![("upgrade", "websocket"), ("connection", "Upgrade")],
        );
        let found = run(&tx).unwrap();
        assert!(found
            .message
            .contains("carries no Sec-WebSocket-Accept header field"));
        assert_eq!(found.violation, "sec_websocket_accept_missing");

        let tx = make_ws_tx(
            handshake_request(),
            101,
            vec![
                ("upgrade", "websocket"),
                ("connection", "Upgrade"),
                ("sec-websocket-accept", "wrongvalue"),
            ],
        );
        let v = run(&tx).unwrap();
        assert!(v.message.contains(ACCEPT), "{}", v.message);
        assert_eq!(v.violation, "sec_websocket_accept_conflicting");
    }

    /// The whitespace this comparison ignores is `OWS`. An octet that merely looks
    /// like a space is `obs-text` a sender wrote, and the value it pads is not the
    /// derived one.
    #[rstest]
    fn only_ows_is_ignored_beside_the_accept_value() {
        let padded = format!("  {ACCEPT}\t");
        let tx = make_ws_tx(
            handshake_request(),
            101,
            vec![
                ("upgrade", "websocket"),
                ("connection", "Upgrade"),
                ("sec-websocket-accept", &padded),
            ],
        );
        assert!(run(&tx).is_none());

        // One octet, %xA0, and not the two that `"\u{a0}"` becomes when a Rust
        // string is read as bytes. The finding is that the value does not match;
        // if `trim_ows` were `str::trim` there would be no violation to unwrap.
        let mut tx = make_ws_tx(handshake_request(), 101, vec![]);
        let padded = [b"\xa0".as_slice(), ACCEPT.as_bytes()].concat();
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_octet_pairs(&[
                ("upgrade", b"websocket"),
                ("connection", b"Upgrade"),
                ("sec-websocket-accept", &padded),
            ]);
        let v = run(&tx).unwrap();
        assert!(
            v.message.contains("its Sec-WebSocket-Accept is"),
            "{}",
            v.message
        );
    }

    /// § 4.1's NOTE prints `AQIDBAUGBwgJCgsMDQ4PEC==` as the field value for the
    /// octets 0x01 through 0x10, and its last symbol carries bits a conforming
    /// encoder zeroes. § 4.2.1 item 5 asks for a value that decodes to sixteen
    /// bytes, which this does, so the server was owed no refusal — and the accept
    /// value it should have echoed is derived from the string as written, which is
    /// what the server is told it need not decode.
    ///
    /// The value is still a finding against the *client*, in the rule that reads
    /// the request. This rule reporting it against the server would blame one party
    /// for another's spelling on the strength of a sentence addressed to neither.
    #[rstest]
    fn the_notes_own_key_is_not_a_handshake_the_server_owed_a_refusal() {
        let key = "AQIDBAUGBwgJCgsMDQ4PEC==";
        let accept = crate::helpers::websocket::compute_accept(key).expect("derivable");
        let tx = make_ws_tx(
            vec![
                ("upgrade", "websocket"),
                ("connection", "Upgrade"),
                ("sec-websocket-key", key),
                ("sec-websocket-version", "13"),
            ],
            101,
            vec![
                ("upgrade", "websocket"),
                ("connection", "Upgrade"),
                ("sec-websocket-accept", &accept),
            ],
        );
        assert!(run(&tx).is_none());

        // And the server is still measured on it: the derivation happens, so a
        // wrong echo is still reported rather than skipped.
        let tx = make_ws_tx(
            vec![
                ("upgrade", "websocket"),
                ("connection", "Upgrade"),
                ("sec-websocket-key", key),
                ("sec-websocket-version", "13"),
            ],
            101,
            vec![
                ("upgrade", "websocket"),
                ("connection", "Upgrade"),
                ("sec-websocket-accept", ACCEPT),
            ],
        );
        assert!(run(&tx).unwrap().message.contains(&accept));
    }

    /// The server's subprotocol field is one `token` the client offered, and
    /// each way of failing that is reported under the entry that owns it: the
    /// field's own two sentences, and the alphabet's — which the comma reaches
    /// by a reading of its own and the same id.
    #[rstest]
    #[case("chat", None)]
    #[case("superchat", None)]
    #[case(
        "mqtt",
        Some(("did not offer", "sec_websocket_protocol_unsolicited"))
    )]
    #[case(
        "Chat",
        Some(("did not offer", "sec_websocket_protocol_unsolicited"))
    )]
    #[case("", Some(("not a legal value", "sec_websocket_protocol_empty")))]
    #[case("   ", Some(("not a legal value", "sec_websocket_protocol_empty")))]
    #[case(
        "chat, superchat",
        Some(("one subprotocol name", "token_character_forbidden"))
    )]
    #[case(
        "cha t",
        Some((
            "derives from no `token`",
            "token_whitespace_or_control_forbidden"
        ))
    )]
    #[case(
        "cha:t",
        Some(("derives from no `token`", "token_character_forbidden"))
    )]
    fn the_servers_subprotocol(#[case] value: &str, #[case] expected: Option<(&str, &str)>) {
        let mut req = handshake_request();
        req.push(("sec-websocket-protocol", "chat, superchat"));
        let mut resp = handshake_response();
        resp.push(("sec-websocket-protocol", value));
        let tx = make_ws_tx(req, 101, resp);
        match expected {
            None => assert!(run(&tx).is_none()),
            Some((text, id)) => {
                let found = run(&tx).unwrap();
                assert!(found.message.contains(text), "{value}");
                assert_eq!(found.violation, id, "{value}");
            }
        }
    }

    /// No field is the null value, which is what a server agreeing to nothing
    /// sends; a field answering a request that offered none is a name the client
    /// never asked for.
    #[rstest]
    fn a_subprotocol_answering_a_request_that_offered_none() {
        let tx = make_ws_tx(handshake_request(), 101, handshake_response());
        assert!(run(&tx).is_none());

        let mut resp = handshake_response();
        resp.push(("sec-websocket-protocol", "chat"));
        let tx = make_ws_tx(handshake_request(), 101, resp);
        let found = run(&tx).unwrap();
        assert!(found.message.contains("did not offer"));
        assert_eq!(found.violation, "sec_websocket_protocol_unsolicited");
    }

    /// Every finding this rule makes now carries its entry's rank rather than the
    /// rule's: the fixture configures the rule at `warn`, an unoffered subprotocol
    /// comes out at the `error` its entry defaults to, and the handshake a server
    /// had to refuse stays at `warn` because that is what *its* entry says — not
    /// because the rule's severity reached it.
    #[rstest]
    fn every_finding_takes_its_entrys_rank_and_not_the_rules() {
        let mut resp = handshake_response();
        resp.push(("sec-websocket-protocol", "mqtt"));
        let mut req = handshake_request();
        req.push(("sec-websocket-protocol", "chat"));
        let tx = make_ws_tx(req, 101, resp);
        assert_eq!(run(&tx).unwrap().severity, crate::lint::Severity::Error);

        // The reading that lands in the status subject: a `101` completing a
        // handshake whose key is not a nonce, which is about the exchange rather
        // than about any field's value.
        let tx = make_ws_tx(
            vec![
                ("upgrade", "websocket"),
                ("connection", "Upgrade"),
                ("sec-websocket-key", "dG9vLXNob3J0"),
                ("sec-websocket-version", "13"),
            ],
            101,
            vec![("upgrade", "websocket"), ("connection", "Upgrade")],
        );
        let found = run(&tx).unwrap();
        assert_eq!(found.severity, crate::lint::Severity::Error);
        assert_eq!(found.violation, "status_101_forbidden");
    }

    /// Extensions are compared on the name half of each member; the parameters
    /// after the `;` belong to the extension's own document.
    #[rstest]
    #[case("permessage-deflate", None)]
    #[case("permessage-deflate; client_max_window_bits=15", None)]
    #[case("mux", Some("did not offer"))]
    #[case("permessage-deflate, mux", Some("did not offer"))]
    fn the_servers_extensions(#[case] value: &str, #[case] expected: Option<&str>) {
        let mut req = handshake_request();
        req.push((
            "sec-websocket-extensions",
            "permessage-deflate; client_max_window_bits",
        ));
        let mut resp = handshake_response();
        resp.push(("sec-websocket-extensions", value));
        let tx = make_ws_tx(req, 101, resp);
        match expected {
            None => assert!(run(&tx).is_none()),
            Some(text) => {
                let found = run(&tx).unwrap();
                assert!(found.message.contains(text), "{value}");
                assert_eq!(found.violation, "sec_websocket_extensions_unsolicited");
            }
        }
    }

    /// § 9.1 says the field may be split across lines and means the same thing, so
    /// an extension offered on a second request line was offered.
    #[rstest]
    fn a_request_extension_list_split_across_lines() {
        let mut req = handshake_request();
        req.push(("sec-websocket-extensions", "permessage-deflate"));
        req.push(("sec-websocket-extensions", "mux; max-channels=4"));
        let mut resp = handshake_response();
        resp.push(("sec-websocket-extensions", "mux"));
        let tx = make_ws_tx(req, 101, resp);
        assert!(run(&tx).is_none());
    }

    /// The gate is the shared one, so what is not a handshake to the rule reading
    /// the request is not one here either.
    ///
    /// Every exchange below carries a response this rule *would* report if it
    /// measured it — an empty 101 fails four of the six checks — so each assertion
    /// fails if its half of the gate stops working. Asserting silence over an
    /// otherwise clean exchange would pass with no gate at all.
    #[rstest]
    fn exchanges_that_are_not_this_documents_handshake() {
        // Not a GET.
        let mut tx = make_ws_tx(handshake_request(), 101, vec![]);
        tx.request.method = "POST".into();
        assert!(run(&tx).is_none());

        // A GET whose `Upgrade` names some other protocol.
        let mut tx = make_ws_tx(handshake_request(), 101, vec![]);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("upgrade", "h2c")]);
        assert!(run(&tx).is_none());

        // Over HTTP/2 and HTTP/3 the handshake is an extended CONNECT: none of the
        // fields measured here may be sent, and `Sec-WebSocket-Accept` is not
        // processed at all. The version is an `HTTP-version` token — spelling it
        // "2.0" would fail the parse instead, and pass this test for the wrong
        // reason.
        for version in ["HTTP/2.0", "HTTP/3.0"] {
            let mut tx = make_ws_tx(handshake_request(), 101, vec![]);
            tx.request.version = version.into();
            assert!(run(&tx).is_none(), "{version}");
        }

        // A value deriving from no `HTTP-version` names no messaging syntax, so
        // there is no handshake to claim either way.
        let mut tx = make_ws_tx(handshake_request(), 101, vec![]);
        tx.request.version = "HTTP/3".into();
        assert!(run(&tx).is_none());

        let mut tx = make_ws_tx(handshake_request(), 101, handshake_response());
        tx.response = None;
        assert!(run(&tx).is_none());
    }

    /// The exchange each half of the gate above is standing between the rule and:
    /// with the gate removed, every one of those cases reports this.
    #[rstest]
    fn the_response_those_gates_are_keeping_out() {
        let tx = make_ws_tx(handshake_request(), 101, vec![]);
        assert!(run(&tx).is_some());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "websocket_handshake_valid");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// A handshake field written on two lines is judged one line at a time.
    /// The repetition is `singleton_fields_not_repeated`'s; what is measured
    /// here is each value, so two right lines draw nothing this rule owns and a
    /// wrong line is named for itself. Joined, each of these was a comma the
    /// join wrote: two right accepts were a wrong one, two `chat` lines a token
    /// holding a comma.
    #[rstest]
    #[case::the_same_accept_twice(vec![], vec![("sec-websocket-accept", ACCEPT)], None)]
    #[case::a_wrong_second_accept(
        vec![],
        vec![("sec-websocket-accept", "AAAAAAAAAAAAAAAAAAAAAAAAAAA=")],
        Some(("sec_websocket_accept_conflicting", "`AAAAAAAAAAAAAAAAAAAAAAAAAAA=`"))
    )]
    #[case::the_same_subprotocol_twice(
        vec![("sec-websocket-protocol", "chat, superchat")],
        vec![("sec-websocket-protocol", "chat"), ("sec-websocket-protocol", "chat")],
        None
    )]
    #[case::an_unoffered_second_subprotocol(
        vec![("sec-websocket-protocol", "chat")],
        vec![("sec-websocket-protocol", "chat"), ("sec-websocket-protocol", "superchat")],
        Some(("sec_websocket_protocol_unsolicited", "`superchat`"))
    )]
    #[case::a_list_on_one_line(
        vec![("sec-websocket-protocol", "chat, superchat")],
        vec![("sec-websocket-protocol", "chat, superchat")],
        Some(("token_character_forbidden", "one subprotocol name"))
    )]
    fn each_line_of_a_handshake_field_is_judged_as_the_value_it_is(
        #[case] request_extra: Vec<(&str, &str)>,
        #[case] response_extra: Vec<(&str, &str)>,
        #[case] expected: Option<(&str, &str)>,
    ) {
        let mut req = handshake_request();
        req.extend(request_extra);
        let mut resp = handshake_response();
        resp.extend(response_extra);
        let found = run(&make_ws_tx(req, 101, resp));
        match expected {
            None => assert!(found.is_none(), "{found:?}"),
            Some((id, text)) => {
                let v = found.expect("the line's own finding");
                assert_eq!(v.violation, id, "{}", v.message);
                assert!(v.message.contains(text), "{}", v.message);
                assert!(!v.message.contains(",s3p"), "{}", v.message);
            }
        }
    }

    /// Two keys are not "a |Sec-WebSocket-Key| header field", so a 101 answering
    /// them completed a handshake § 4.2.1 has the server refuse -- and the reason
    /// is the repetition, not an encoding defect two nonces do not have.
    #[rstest]
    #[case::the_same_nonce_twice(KEY)]
    #[case::two_different_nonces("AAAAAAAAAAAAAAAAAAAAAA==")]
    fn a_101_answering_two_keys_is_reported_for_the_repetition(#[case] second: &str) {
        let mut req = handshake_request();
        req.push(("sec-websocket-key", second));
        let v = run(&make_ws_tx(req, 101, handshake_response()))
            .expect("a handshake the server was required to refuse");
        assert_eq!(v.violation, "status_101_forbidden");
        assert!(v.message.contains("on 2 field lines"), "{}", v.message);
        assert!(!v.message.contains("not the nonce"), "{}", v.message);
    }

    /// § 11.3.2: the field may repeat in a request and must not in a response,
    /// though its grammar is a list in both; the request's two lines are fine.
    #[test]
    fn a_101_writing_its_extensions_on_two_lines_is_reported() {
        let mut req = handshake_request();
        req.push(("sec-websocket-extensions", "permessage-deflate"));
        req.push(("sec-websocket-extensions", "x-webkit-deflate-frame"));
        let mut resp = handshake_response();
        resp.push(("sec-websocket-extensions", "permessage-deflate"));
        resp.push(("sec-websocket-extensions", "x-webkit-deflate-frame"));
        let found = run(&make_ws_tx(req.clone(), 101, resp)).expect("a finding");
        assert_eq!(found.violation, "sec_websocket_extensions_duplicated");
        // The sentence continues the handshake's own, and does not name the
        // 101 a second time.
        assert!(
            found
                .message
                .contains("handshake, but it writes Sec-WebSocket-Extensions on 2 field lines"),
            "{}",
            found.message
        );
        let mut one = handshake_response();
        one.push(("sec-websocket-extensions", "permessage-deflate"));
        assert!(run(&make_ws_tx(req, 101, one)).is_none());
    }
}
