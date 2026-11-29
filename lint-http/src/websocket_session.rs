// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! WebSocket session capture data model.
//!
//! Represents a WebSocket session as a sequence of messages exchanged after
//! a 101 Switching Protocols upgrade. Each session is linked to the HTTP
//! transaction that initiated the upgrade via `transaction_id`.
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Direction of a WebSocket message relative to the proxy.
///
/// Defined in [`protocol_event`](crate::protocol_event) (core) so the
/// protocol-event model can reference it without depending on this
/// capture-layer module; re-exported here for the proxy/capture call-sites
/// that build [`WebSocketSession`]s.
pub use crate::protocol_event::MessageDirection;

/// A single WebSocket message observed during relay.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct WebSocketMessageInfo {
    pub direction: MessageDirection,
    /// RFC 6455 opcode: 1=Text, 2=Binary, 8=Close, 9=Ping, 10=Pong.
    pub opcode: u8,
    /// Payload length in bytes.
    pub payload_length: u64,
    /// FIN bit.  `true` for assembled messages (tungstenite default);
    /// the raw `Frame` variant exposes the actual bit.
    #[serde(default = "default_fin")]
    pub fin: bool,
    /// RSV bits packed into the low 3 bits (RSV1=bit 2, RSV2=bit 1,
    /// RSV3=bit 0).  Zero when unavailable.
    #[serde(default)]
    pub rsv: u8,
    /// The MASK bit, when it could be read: only the raw `Frame` variant
    /// carries a header, so an assembled message records `None`. **Not
    /// recorded is never *not masked*** — the second is RFC 6455 § 5.1's
    /// finding against a client, and every record written before this field
    /// existed would have become one.
    #[serde(default)]
    pub masked: Option<bool>,
    /// When the frame's header arrived at the relay. `None` in records
    /// written before this field existed — replay then falls back to the
    /// session timestamp, which is all those records ever had.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "lint_http_core::time::optional_stamp"
    )]
    pub timestamp: Option<jiff::Timestamp>,
}

fn default_fin() -> bool {
    true
}

impl WebSocketMessageInfo {
    /// Build the [`ProtocolEvent`](crate::protocol_event::ProtocolEvent) this
    /// message contributes to WebSocket linting. The single source of the
    /// message→frame-event field mapping: the live relay stamps each frame with
    /// its arrival time, offline replay (the `lint-captures` subcommand) with the
    /// session timestamp — everything else must stay identical or replay
    /// results drift from live ones.
    /// `extensions` is the session's, not the message's: what the `101`
    /// accepted is one fact for the whole connection, so it is stored once on
    /// [`WebSocketSession`] and stamped onto each frame here — the frame is
    /// where a rule needs it, and the session record is where it belongs.
    pub fn frame_event(
        &self,
        timestamp: jiff::Timestamp,
        connection_id: Uuid,
        session_id: Uuid,
        extensions: &crate::protocol_event::NegotiatedExtensions,
    ) -> crate::protocol_event::ProtocolEvent {
        crate::protocol_event::ProtocolEvent {
            timestamp,
            connection_id,
            kind: crate::protocol_event::ProtocolEventKind::WebSocketFrame {
                session_id,
                direction: self.direction,
                fin: self.fin,
                opcode: self.opcode,
                rsv: self.rsv,
                payload_length: self.payload_length,
                extensions: extensions.clone(),
                masked: self.masked,
            },
        }
    }
}

/// A captured WebSocket session linking back to the 101 upgrade transaction.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct WebSocketSession {
    pub id: Uuid,
    pub transaction_id: Uuid,
    #[serde(with = "lint_http_core::time::stamp")]
    pub timestamp: jiff::Timestamp,
    pub duration_ms: u64,
    pub messages: Vec<WebSocketMessageInfo>,
    /// Close status code from the first Close frame, if any — kept for
    /// records and readers that predate the per-direction fields below; when
    /// both sides closed, this holds the earlier of the two.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_code: Option<u16>,
    /// Close status code the client sent, if any. Separate from the server's
    /// because a close handshake has two frames and they may not agree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_close_code: Option<u16>,
    /// Close status code the server sent, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_close_code: Option<u16>,
    /// Protocol-level violations detected during the session.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violations: Vec<crate::lint::Violation>,
    /// What the `101` that opened this session accepted in
    /// `Sec-WebSocket-Extensions`. Recorded once per session and stamped onto
    /// every frame event, because the rules that need it read a frame; see
    /// [`NegotiatedExtensions`](crate::protocol_event::NegotiatedExtensions)
    /// for why *"none accepted"* and *"not recorded"* are separate states.
    #[serde(default)]
    pub extensions: crate::protocol_event::NegotiatedExtensions,
}

impl WebSocketSession {
    pub fn new(transaction_id: Uuid) -> Self {
        Self {
            id: Uuid::new_v4(),
            transaction_id,
            timestamp: jiff::Timestamp::now(),
            duration_ms: 0,
            messages: Vec::new(),
            close_code: None,
            client_close_code: None,
            server_close_code: None,
            violations: Vec::new(),
            extensions: crate::protocol_event::NegotiatedExtensions::Unrecorded,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A session record written before the field existed reads back as
    /// `Unrecorded`, and that is what keeps `lint-captures` over an old capture file
    /// from turning noisy: every frame it replays carries "the handshake is
    /// not in evidence" rather than "the server accepted nothing".
    #[test]
    fn a_session_written_without_the_field_replays_as_unrecorded() {
        let json = serde_json::json!({
            "id": Uuid::new_v4(),
            "transaction_id": Uuid::new_v4(),
            "timestamp": lint_http_core::time::record_stamp(jiff::Timestamp::now()),
            "duration_ms": 12,
            "messages": [{
                "direction": "client",
                "opcode": 1,
                "payload_length": 3,
            }],
        })
        .to_string();
        let session: WebSocketSession = serde_json::from_str(&json).expect("an older session");
        assert_eq!(
            session.extensions,
            crate::protocol_event::NegotiatedExtensions::Unrecorded
        );

        let event = session.messages[0].frame_event(
            session.timestamp,
            session.id,
            session.id,
            &session.extensions,
        );
        let crate::protocol_event::ProtocolEventKind::WebSocketFrame { extensions, .. } =
            &event.kind
        else {
            panic!("a frame event");
        };
        assert_eq!(
            *extensions,
            crate::protocol_event::NegotiatedExtensions::Unrecorded
        );
    }

    #[test]
    fn serde_roundtrip() {
        let tx_id = Uuid::new_v4();
        let mut session = WebSocketSession::new(tx_id);
        session.messages.push(WebSocketMessageInfo {
            direction: MessageDirection::Client,
            opcode: 1,
            payload_length: 13,
            fin: true,
            rsv: 0,
            masked: None,
            timestamp: None,
        });
        session.messages.push(WebSocketMessageInfo {
            direction: MessageDirection::Server,
            opcode: 1,
            payload_length: 42,
            fin: true,
            rsv: 0,
            masked: None,
            timestamp: None,
        });
        session.messages.push(WebSocketMessageInfo {
            direction: MessageDirection::Client,
            opcode: 8,
            payload_length: 2,
            fin: true,
            rsv: 0,
            masked: None,
            timestamp: None,
        });
        session.close_code = Some(1000);
        session.duration_ms = 150;

        let json = serde_json::to_string(&session).unwrap();
        let deserialized: WebSocketSession = serde_json::from_str(&json).unwrap();

        assert_eq!(deserialized.id, session.id);
        assert_eq!(deserialized.transaction_id, tx_id);
        assert_eq!(deserialized.messages.len(), 3);
        assert_eq!(deserialized.messages[0].direction, MessageDirection::Client);
        assert_eq!(deserialized.messages[0].opcode, 1);
        assert_eq!(deserialized.close_code, Some(1000));
    }

    /// The per-frame timestamp and per-direction close codes are additive:
    /// an old record reads back without them, and a new record carries them
    /// through a roundtrip.
    #[test]
    fn additive_fields_default_on_old_records_and_roundtrip_on_new_ones() {
        let json = serde_json::json!({
            "id": Uuid::new_v4(),
            "transaction_id": Uuid::new_v4(),
            "timestamp": lint_http_core::time::record_stamp(jiff::Timestamp::now()),
            "duration_ms": 12,
            "messages": [{
                "direction": "client",
                "opcode": 1,
                "payload_length": 3,
            }],
        })
        .to_string();
        let old: WebSocketSession = serde_json::from_str(&json).expect("an older session");
        assert_eq!(old.messages[0].timestamp, None);
        assert_eq!(old.client_close_code, None);
        assert_eq!(old.server_close_code, None);

        let mut session = WebSocketSession::new(Uuid::new_v4());
        let stamp = jiff::Timestamp::now();
        session.messages.push(WebSocketMessageInfo {
            direction: MessageDirection::Client,
            opcode: 8,
            payload_length: 2,
            fin: true,
            rsv: 0,
            masked: Some(true),
            timestamp: Some(stamp),
        });
        session.client_close_code = Some(1000);
        session.server_close_code = Some(1001);
        let round: WebSocketSession =
            serde_json::from_str(&serde_json::to_string(&session).unwrap()).unwrap();
        assert_eq!(round.messages[0].timestamp, Some(stamp));
        assert_eq!(round.client_close_code, Some(1000));
        assert_eq!(round.server_close_code, Some(1001));
    }

    #[test]
    fn close_code_omitted_when_none() {
        let session = WebSocketSession::new(Uuid::new_v4());
        let json = serde_json::to_string(&session).unwrap();
        assert!(!json.contains("close_code"));
    }

    #[test]
    fn direction_serializes_lowercase() {
        let msg = WebSocketMessageInfo {
            direction: MessageDirection::Server,
            opcode: 2,
            payload_length: 100,
            fin: true,
            rsv: 0,
            masked: None,
            timestamp: None,
        };
        let v: serde_json::Value = serde_json::to_value(&msg).unwrap();
        assert_eq!(v["direction"].as_str(), Some("server"));
    }
}
