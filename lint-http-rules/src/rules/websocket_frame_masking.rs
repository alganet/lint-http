// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! WebSocket masking validation (RFC 6455 § 5.1).
//!
//! Two MUSTs about one bit, and which one a frame is measured against is
//! decided entirely by who sent it: a client masks every frame, a server masks
//! none. Both are unconditional — unlike the reserved bits next door, no
//! extension can license either — so the whole of this rule is the MASK bit
//! and the direction, and the only reason a frame goes unmeasured is that the
//! capture did not record the bit.

use crate::lint::Violation;
use crate::protocol_event::{
    MessageDirection, ProtocolEvent, ProtocolEventHistory, ProtocolEventKind,
};
use crate::rules::{ProtocolRule, RuleMeta};
use crate::violations::websocket_frame::{
    RFC_6455_5_1, WEBSOCKET_FRAME_MASK_FORBIDDEN, WEBSOCKET_FRAME_MASK_MISSING,
};
use crate::violations::ViolationDef;

/// The two sentences, one per direction. No frame reaches both, so the pair is
/// the whole of what this rule can report.
static DECLARED: &[&ViolationDef] = &[
    &WEBSOCKET_FRAME_MASK_MISSING,
    &WEBSOCKET_FRAME_MASK_FORBIDDEN,
];

pub struct WebsocketFrameMasking;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_6455_5_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6455",
    section: Some("5.2"),
    url: "https://www.rfc-editor.org/rfc/rfc6455.html#section-5.2",
    note: "Base Framing Protocol — the MASK bit itself: what it means, and that a \
           masking key is present exactly when it is set",
};
const RFC_6455_5_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6455",
    section: Some("5.3"),
    url: "https://www.rfc-editor.org/rfc/rfc6455.html#section-5.3",
    note: "Client-to-Server Masking — the key's own requirements, which a capture \
           holding no key cannot measure",
};
const RFC_6455_10_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6455",
    section: Some("10.3"),
    url: "https://www.rfc-editor.org/rfc/rfc6455.html#section-10.3",
    note: "Attacks On Infrastructure (Masking) — why the client's MUST is there, and \
           why an intercepting proxy is the party it protects",
};

impl RuleMeta for WebsocketFrameMasking {
    fn id(&self) -> &'static str {
        "websocket_frame_masking"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("WebSocket Frame Masking")
    }

    fn description(&self) -> &'static str {
        "Reports a client frame that is not masked, and a server frame that is.\n\n**Two MUSTs about one bit, and the sender decides which applies.** RFC 6455 §5.1: *a client MUST mask all frames that it sends to the server* — for the reason the same sentence gives, that an unmasked payload confuses network intermediaries such as intercepting proxies (§10.3 is the attack) — and, three sentences later, *A server MUST NOT mask any frames that it sends to the client.* They are exact opposites, so no frame is measured against both. Each has a recipient's MUST beside it: a server *MUST close the connection upon receiving a frame that is not masked*, and a client *MUST close a connection if it detects a masked frame*, which is why the findings say what the peer is required to do about it.\n\n**Neither MUST has an escape clause.** The reserved bits next door are zero *unless an extension is negotiated*, and `websocket_frame_rsv_bits` reads the handshake for exactly that reason; §5.8 hands extensions the reserved bits, the reserved opcodes and the Extension data field, and says nothing about the MASK bit. §5.1's own parenthetical — *(These rules might be relaxed in a future specification.)* — is about a future document rather than about anything this one lets two endpoints agree, so this rule does not read the negotiation at all.\n\n**A frame whose MASK bit was not recorded is not measured.** The bit is `None` when the capture carries no frame header to have read it from: every event this proxy wrote before its relay observed raw frames, and any record a message-level tool assembled. Reading that as *not masked* would turn every such record into a finding against a client — a claim about the wire made from a gap in the record, which is the one direction that must not be guessed.\n\n**Where these findings come from.** The relay forwards bytes and records each frame's MASK bit as the wire spelled it, enforcing neither sentence — enforcement is the recipient's MUST, quoted above, and a linting intermediary reports rather than polices. So these findings arrive live off this proxy's own relay, and equally through `lint-captures` over any capture that recorded the bit — a capture is a record of what was on the wire, and this is the rule that reads it.\n\n**Not reported: the masking key itself.** §5.3 has the client pick a *fresh masking key* per frame, derived from a *strong source of entropy*, and unpredictable from the previous one — the key is not recorded, and unpredictability is not a property of one observation anyway. Nor is any payload unmasked and re-checked: the relay never unmasks a data payload, and the record holds header facts rather than payload octets."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_6455_5_1, RFC_6455_5_2, RFC_6455_5_3, RFC_6455_10_3]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **A protocol event has no request half and no response half, but it does
    /// have a sender**: every frame and control-frame record carries the leg it
    /// was observed on. So this rule answers one finding at a time, from the
    /// event in hand, rather than presuming a peer for the file.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("The two directions, each as its own sentence requires"),
                snippet: "client -> server: opcode=1 FIN=1 MASK=1\nserver -> client: opcode=1 FIN=1 MASK=0",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("A client frame with the bit clear — the server must close the connection"),
                snippet: "client -> server: opcode=1 FIN=1 MASK=0",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("A server frame with the bit set — the client must close the connection"),
                snippet: "server -> client: opcode=1 FIN=1 MASK=1",
            },
        ]
    }
}

impl ProtocolRule for WebsocketFrameMasking {
    fn findings(
        &self,
        event: &ProtocolEvent,
        _history: &ProtocolEventHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            let ProtocolEventKind::WebSocketFrame {
                direction, masked, ..
            } = &event.kind
            else {
                return None;
            };

            // `None` is *not recorded*, and it is the whole of what this rule
            // declines. A message-level record carries no frame header for the bit
            // to come from, and every event written before the field existed reads
            // back as this. Treating it as `false` would report every capture that
            // predates the field — and *"the client did not mask"* is a finding
            // about the wire, not about the record.
            let masked = (*masked)?;

            // The two sentences are one sentence apart in the section and they are
            // exact opposites, so the direction picks which one applies and there is
            // no frame both reach. `MessageDirection` is the sender's role on the
            // observed connection, which is the grammatical subject of each.
            //
            // Neither has an escape clause. § 5.8 hands extensions the reserved
            // bits and the reserved opcodes and says nothing about the MASK bit, so
            // unlike its neighbour this rule does not read the handshake — the
            // parenthetical *"(These rules might be relaxed in a future
            // specification.)"* is about a future document, not about a negotiation
            // this one permits.
            //
            // Each entry carries the sentence it enforces; what stays here is the
            // *recipient's* MUST, because the wording below is what states it.
            let (def, defect) = match (direction, masked) {
                (MessageDirection::Client, false) => {
                    // The consequence is the recipient's, and it is a MUST too: an
                    // unmasked frame from a client does not merely violate a
                    // sentence, it ends the connection at a conforming server.
                    //
                    // cite(RFC 6455 § 5.1): "The server MUST close the connection upon receiving a frame that is not masked."
                    (
                        &WEBSOCKET_FRAME_MASK_MISSING,
                        "the client sent an unmasked frame: RFC 6455 §5.1 has a client mask all frames it \
                         sends to the server, whether or not the connection is running over TLS, and a \
                         conforming server must close the connection on receiving one",
                    )
                }
                (MessageDirection::Server, true) => {
                    // cite(RFC 6455 § 5.1): "A client MUST close a connection if it detects a masked frame."
                    (
                        &WEBSOCKET_FRAME_MASK_FORBIDDEN,
                        "the server sent a masked frame: RFC 6455 §5.1 has a server mask none of the \
                         frames it sends to the client, and a conforming client must close the connection \
                         on detecting one",
                    )
                }
                _ => return None,
            };

            Some(
                ctx.by_direction(*direction)
                    .report_with(def, format!("A WebSocket frame where {defect}")),
            )
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected protocol catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_PROTOCOL_RULES)]
static REGISTRATION: &dyn ProtocolRule = &WebsocketFrameMasking;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use uuid::Uuid;

    const RULE: WebsocketFrameMasking = WebsocketFrameMasking;

    fn frame(direction: MessageDirection, masked: Option<bool>) -> ProtocolEvent {
        ProtocolEvent {
            timestamp: jiff::Timestamp::now(),
            connection_id: Uuid::new_v4(),
            kind: ProtocolEventKind::WebSocketFrame {
                session_id: Uuid::new_v4(),
                direction,
                fin: true,
                opcode: 1,
                rsv: 0,
                payload_length: 3,
                extensions: Default::default(),
                masked,
            },
        }
    }

    fn judge(event: &ProtocolEvent) -> Option<Violation> {
        crate::test_helpers::run_protocol_rule(
            &RULE,
            event,
            &ProtocolEventHistory::new(Vec::new()),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[RULE.id()]),
        )
    }

    /// The two sentences, each against the direction it is about.
    #[rstest]
    #[case(MessageDirection::Client, true, false)]
    #[case(MessageDirection::Client, false, true)]
    #[case(MessageDirection::Server, false, false)]
    #[case(MessageDirection::Server, true, true)]
    fn the_sender_decides_which_sentence_applies(
        #[case] direction: MessageDirection,
        #[case] masked: bool,
        #[case] expect_violation: bool,
    ) {
        let v = judge(&frame(direction, Some(masked)));
        assert_eq!(
            v.is_some(),
            expect_violation,
            "{direction:?} {masked}: {v:?}"
        );
    }

    /// Two opposite sentences, two entries, and both are `error` because a
    /// conforming peer closes the connection rather than reporting the frame.
    #[rstest]
    #[case(MessageDirection::Client, false, "websocket_frame_mask_missing")]
    #[case(MessageDirection::Server, true, "websocket_frame_mask_forbidden")]
    fn each_direction_names_its_entry(
        #[case] direction: MessageDirection,
        #[case] masked: bool,
        #[case] id: &str,
    ) {
        let v = judge(&frame(direction, Some(masked))).expect("violation");
        assert_eq!(v.violation, id);
        assert_eq!(v.severity, crate::lint::Severity::Error);
    }

    /// Each finding names the sender and what the *peer* is required to do,
    /// which is the half of §5.1 an operator acts on.
    #[test]
    fn the_client_finding_names_the_servers_obligation() {
        let v = judge(&frame(MessageDirection::Client, Some(false))).expect("violation");
        assert!(
            v.message.contains("the client sent an unmasked frame"),
            "{}",
            v.message
        );
        assert!(
            v.message
                .contains("conforming server must close the connection"),
            "{}",
            v.message
        );
    }

    #[test]
    fn the_server_finding_names_the_clients_obligation() {
        let v = judge(&frame(MessageDirection::Server, Some(true))).expect("violation");
        assert!(
            v.message.contains("the server sent a masked frame"),
            "{}",
            v.message
        );
        assert!(
            v.message
                .contains("conforming client must close the connection"),
            "{}",
            v.message
        );
    }

    /// The bit that was never recorded is not the bit that was clear. Both
    /// directions, because reading `None` as `false` would report one of them
    /// and reading it as `true` would report the other.
    #[rstest]
    #[case(MessageDirection::Client)]
    #[case(MessageDirection::Server)]
    fn a_frame_whose_mask_bit_was_not_recorded_is_not_measured(
        #[case] direction: MessageDirection,
    ) {
        let v = judge(&frame(direction, None));
        assert!(v.is_none(), "{v:?}");
    }

    /// And that is what an event written before the field existed deserializes
    /// to — asserted through serde, because the claim is about the wire format
    /// rather than about `Default`.
    #[test]
    fn an_event_written_without_the_field_reads_back_as_not_recorded() {
        let json = serde_json::json!({
            "timestamp": lint_http_core::time::record_stamp(jiff::Timestamp::now()),
            "connection_id": Uuid::new_v4(),
            "kind": {
                "type": "web_socket_frame",
                "session_id": Uuid::new_v4(),
                "direction": "client",
                "fin": true,
                "opcode": 1,
                "rsv": 0,
                "payload_length": 3,
            }
        })
        .to_string();
        let event: ProtocolEvent = serde_json::from_str(&json).expect("an older frame event");
        let ProtocolEventKind::WebSocketFrame { masked, .. } = &event.kind else {
            panic!("a frame event");
        };
        assert_eq!(*masked, None);
        assert!(judge(&event).is_none());
    }

    /// No extension can license either sentence, so the handshake this rule's
    /// neighbour reads changes nothing here.
    #[rstest]
    #[case(crate::protocol_event::NegotiatedExtensions::NoneAccepted)]
    #[case(crate::protocol_event::NegotiatedExtensions::Unrecorded)]
    #[case(crate::protocol_event::NegotiatedExtensions::Accepted("permessage-deflate".to_string()))]
    fn the_negotiated_extensions_do_not_reach_this_sentence(
        #[case] extensions: crate::protocol_event::NegotiatedExtensions,
    ) {
        let mut event = frame(MessageDirection::Client, Some(false));
        if let ProtocolEventKind::WebSocketFrame { extensions: e, .. } = &mut event.kind {
            *e = extensions;
        }
        assert!(judge(&event).is_some());
    }

    #[test]
    fn another_event_kind_is_not_measured() {
        let event = ProtocolEvent {
            timestamp: jiff::Timestamp::now(),
            connection_id: Uuid::new_v4(),
            kind: ProtocolEventKind::H3StreamOpened { stream_id: 1 },
        };
        assert!(judge(&event).is_none());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "websocket_frame_masking");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
