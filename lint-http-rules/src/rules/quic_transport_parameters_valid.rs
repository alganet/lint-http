// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! QUIC transport parameter validation for HTTP/3 (RFC 9000 §18.2).
//!
//! Checks that the QUIC transport parameters carried by a `QuicTransportParams`
//! event are reasonable for HTTP/3 usage. Each check flags only an outright 0;
//! its spec grounding differs by parameter:
//! - `initial_max_streams_bidi` (request-stream count) and
//!   `initial_max_stream_data_bidi_remote` (the window for those peer-initiated
//!   request streams) — RFC 9114 §6.1's SHOULD.
//! - `initial_max_stream_data_uni` (control/QPACK windows) — RFC 9114 §6.2.
//! - `initial_max_data` (connection flow control) and `max_idle_timeout_ms` —
//!   reasonableness heuristics; RFC 9000 §18.2 permits 0/absent (raisable via
//!   MAX_DATA, and a 0 idle timeout legally disables the timeout).
//!
//! `initial_max_stream_data_bidi_local` is deliberately not checked: it bounds
//! streams the sender of these parameters initiates, and these are always the
//! proxy's own, so it bounds server-initiated bidirectional streams — which
//! §6.1 says HTTP/3 does not use. A zero there is a correct configuration, and
//! the check that reported it quoted that sentence one line above the finding.
//!
//! Everything here is SHOULD-level or softer: the rule flags an explicit 0 — the
//! functional breaker — not an absent (`None`) value, and not the §6.1 floor of
//! 100 request streams. These tolerances are deliberate.
//!
//! Scope: the only `QuicTransportParams` event the proxy currently produces
//! carries the parameters **it advertises** on its own client-facing HTTP/3 leg
//! (tagged `MessageDirection::Client`). The QUIC library (quinn) exposes no
//! API to read a *peer's* transport parameters, so an origin's parameters on the
//! upstream leg are not observable and are therefore not validated here — this
//! rule lints the proxy's own advertised parameters, not a remote endpoint's.
//! Reviving origin-side validation needs a QUIC stack that surfaces the peer's
//! transport parameters.

use crate::lint::Violation;
use crate::protocol_event::{ProtocolEvent, ProtocolEventHistory, ProtocolEventKind};
use crate::rules::{ProtocolRule, RuleMeta};
use crate::violations::quic_transport_parameters::{
    QUIC_CONNECTION_FLOW_CONTROL_INVALID, QUIC_CONTROL_STREAM_LIMIT_INVALID,
    QUIC_IDLE_TIMEOUT_INVALID, QUIC_REQUEST_STREAM_LIMIT_INVALID, RFC_9000_18_2, RFC_9114_6_1,
    RFC_9114_6_2,
};
use crate::violations::ViolationDef;

pub struct QuicTransportParametersValid;

/// Maximum idle timeout (in milliseconds) above which a violation is raised.
/// 10 minutes is generous; RFC 9114 does not mandate a ceiling but very
/// large timeouts waste server resources for idle connections.
const MAX_REASONABLE_IDLE_TIMEOUT_MS: u64 = 600_000;

/// Four entries, all of them about a value RFC 9000 permits.
///
/// § 18.2 defines every one of these limits and says what a zero means — the
/// peer waits for a frame — so nothing here is a prohibition and the ranking is
/// by what an endpoint is stopped from doing. A stalled exchange outranks a
/// connection nobody reclaims, and the idle timeout's own entry names no
/// sentence at all, because § 18.2 permits the disabled case and no section
/// bounds the long one.
static DECLARED: &[&ViolationDef] = &[
    &QUIC_REQUEST_STREAM_LIMIT_INVALID,
    &QUIC_CONNECTION_FLOW_CONTROL_INVALID,
    &QUIC_CONTROL_STREAM_LIMIT_INVALID,
    &QUIC_IDLE_TIMEOUT_INVALID,
];

impl RuleMeta for QuicTransportParametersValid {
    fn id(&self) -> &'static str {
        "quic_transport_parameters_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("QUIC Transport Parameters")
    }

    fn description(&self) -> &'static str {
        "Validates that the QUIC transport parameters advertised for HTTP/3 are reasonable. The proxy emits a `QuicTransportParams` event for the parameters **it advertises on its own client-facing HTTP/3 endpoint**, and this rule checks those. It does **not** validate a remote origin's parameters on the upstream leg: the QUIC stack exposes no way to read a peer's transport parameters, so an origin's are not observable and go unchecked here. The checks:\n\n* **Bidirectional streams allowed** — `initial_max_streams_bidi` should be non-zero (RFC 9114 §6.1) so that at least one HTTP/3 request stream can be opened; only an explicit 0 is flagged, not an absent value or a value below the §6.1 floor of 100.\n* **Connection flow control** — `initial_max_data` should be non-zero so that data can actually be transferred (a reasonableness check; RFC 9000 §18.2 permits 0, raisable via MAX_DATA).\n* **Stream flow control** — the per-stream windows should be non-zero so streams can carry data: `initial_max_stream_data_bidi_remote` for the client's request streams (RFC 9114 §6.1) and `initial_max_stream_data_uni` for the control/QPACK streams, which RFC 9114 §6.2 asks to be at least 1,024 bytes. `initial_max_stream_data_bidi_local` governs server-initiated bidirectional streams, which HTTP/3 does not use, so its non-zero check is a reasonableness heuristic.\n* **Idle timeout** — `max_idle_timeout_ms` should be set (non-zero) to prevent idle connections from consuming server resources indefinitely, and should not be excessively large (>10 minutes); both are reasonableness heuristics, since 0/absent legally disables the timeout (RFC 9000 §18.2)."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9000_18_2, RFC_9114_6_1, RFC_9114_6_2]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **Neither peer, and the rule's own description says why.** The event
    /// this reads is the one the proxy emits for the parameters *it* advertises
    /// on its own client-facing endpoint — the QUIC stack exposes no way to
    /// read a remote peer's, so an origin's are not observable and go unchecked.
    /// So the client did not write these and neither did the origin, which is
    /// exactly what `Neither` says.
    ///
    /// A reader narrowing to one peer therefore keeps these, as they keep every
    /// `Neither` finding: the configuration being reported on is one they can
    /// act on, it is simply not one either end of the exchange sent. The fuller
    /// answer is that the finding exists *because* this proxy is in the path at
    /// all, which is the induced marker's question rather than this one's, and
    /// raising that ceiling wants its own argument.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Neither)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "initial_max_streams_bidi = 256\ninitial_max_data = 4194304       (4 MiB)\nmax_idle_timeout_ms = 30000         (30 seconds)\ninitial_max_stream_data_bidi_local = 1048576   (1 MiB)\ninitial_max_stream_data_bidi_remote = 1048576  (1 MiB)\ninitial_max_stream_data_uni = 1048576          (1 MiB)",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(zero bidirectional streams)"),
                snippet: "initial_max_streams_bidi = 0\n# Violation: an HTTP/3 server should permit request streams (RFC 9114 §6.1)",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(no idle timeout)"),
                snippet: "max_idle_timeout = 0\n# Violation: connections may remain idle indefinitely",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(excessive idle timeout)"),
                snippet: "max_idle_timeout = 3600000  (1 hour)\n# Violation: excessively large idle timeout wastes server resources",
            },
        ]
    }
}

impl ProtocolRule for QuicTransportParametersValid {
    fn findings(
        &self,
        event: &ProtocolEvent,
        _history: &ProtocolEventHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            // The event carries the contents of the quic_transport_parameters TLS
            // extension (this cite was re-homed here from the bidi check below, where
            // it did not belong — it describes the extension, not a stream rule).
            // cite(RFC 9000 § 18): "The extension_data field of the quic_transport_parameters extension defined in [QUIC-TLS] contains the QUIC transport parameters"
            let params = match &event.kind {
                ProtocolEventKind::QuicTransportParams { params, .. } => params,
                _ => return None,
            };

            // "number of permitted streams" half of §6.1's SHOULD. §18.2: a 0 (or
            // absent) grant only defers stream opening until a MAX_STREAMS frame, so
            // this is a SHOULD-level reasonableness check, not a hard requirement; it
            // flags an explicit 0 only (not None, and not the §6.1 floor of 100).
            // cite(RFC 9114 § 6.1): "In order to permit these streams to open, an HTTP/3 server SHOULD configure non-zero minimum values for the number of permitted streams and the initial stream flow-control window."
            if params.initial_max_streams_bidi == Some(0) {
                return Some(
                    ctx.report_with(
                        &QUIC_REQUEST_STREAM_LIMIT_INVALID,
                        "QUIC initial_max_streams_bidi is 0, so a client can open no request stream \
                     until a MAX_STREAMS frame raises the limit; RFC 9114 §6.1 asks an HTTP/3 \
                     server to configure a non-zero number"
                            .into(),
                    ),
                );
            }

            // Connection-level flow control. Unlike the per-stream windows below, this
            // is *not* covered by §6.1's SHOULD (which is about stream windows), so the
            // non-zero check here is a reasonableness heuristic: §18.2 permits 0, with
            // the limit raisable via MAX_DATA. The cite is the definition, not a MUST.
            // cite(RFC 9000 § 18.2): "the initial value for the maximum amount of data that can be sent on the connection"
            if params.initial_max_data == Some(0) {
                return Some(
                    ctx.report_with(
                        &QUIC_CONNECTION_FLOW_CONTROL_INVALID,
                        "QUIC initial_max_data is 0; no data can be transferred on this \
                     connection until a MAX_DATA frame raises the limit"
                            .into(),
                    ),
                );
            }

            // 0x05 is *locally* initiated bidi, and these parameters are always
            // the proxy's own — so this window bounds server-initiated
            // bidirectional streams, which the sentence below says HTTP/3 does
            // not use. A zero there is the right configuration for a protocol
            // that never opens one, and the check that stood here reported it
            // while quoting that sentence: the message even said
            // "bidirectional streams cannot carry data", which is
            // `initial_max_stream_data_bidi_remote`'s job two branches down.
            // cite(RFC 9114 § 6.1): "HTTP/3 does not use server-initiated bidirectional streams"

            // 0x06 is *peer*-initiated bidi — from the server that is the client's
            // request streams, so THIS is the "initial stream flow-control window" of
            // §6.1's SHOULD (the honest request-stream window; the count is above).
            // cite(RFC 9114 § 6.1): "In order to permit these streams to open, an HTTP/3 server SHOULD configure non-zero minimum values for the number of permitted streams and the initial stream flow-control window."
            if params.initial_max_stream_data_bidi_remote == Some(0) {
                return Some(
                    ctx.report_with(
                        &QUIC_REQUEST_STREAM_LIMIT_INVALID,
                        "QUIC initial_max_stream_data_bidi_remote is 0; request streams \
                     cannot carry data"
                            .into(),
                    ),
                );
            }

            // Unidirectional (0x07) windows are §6.2's domain (control, QPACK
            // streams), and §6.2 states their floor: 1,024 bytes, not merely
            // non-zero.
            // cite(RFC 9114 § 6.2): "These transport parameters SHOULD also provide at least 1,024 bytes of flow-control credit to each unidirectional stream."
            if let Some(window) = params.initial_max_stream_data_uni.filter(|w| *w < 1024) {
                return Some(ctx.report_with(
                    &QUIC_CONTROL_STREAM_LIMIT_INVALID,
                    format!(
                        "QUIC initial_max_stream_data_uni is {window}, below the 1,024 bytes of flow-control credit RFC 9114 §6.2 asks for each unidirectional stream (control, QPACK)"
                    ),
                ));
            }

            // Idle timeout: 0/absent legally *disables* the timeout (§18.2), so both
            // this warning and the >10-minute ceiling (see the const) are reasonableness
            // heuristics, not spec requirements — flagging resource waste, not a MUST.
            // cite(RFC 9000 § 18.2): "Idle timeout is disabled when both endpoints omit this transport parameter or specify a value of 0."
            match params.max_idle_timeout_ms {
                // Said apart, because the repair is not the same: a value
                // written as 0 is changed, and an absent one is added.
                Some(0) | None => {
                    let written = if params.max_idle_timeout_ms.is_some() {
                        "is 0"
                    } else {
                        "is not advertised"
                    };
                    return Some(ctx.report_with(
                        &QUIC_IDLE_TIMEOUT_INVALID,
                        format!(
                            "QUIC max_idle_timeout {written}, which disables the idle timeout; \
                             connections may remain idle indefinitely, consuming server \
                             resources (RFC 9000 §18.2)"
                        ),
                    ));
                }
                Some(ms) if ms > MAX_REASONABLE_IDLE_TIMEOUT_MS => {
                    return Some(ctx.report_with(
                        &QUIC_IDLE_TIMEOUT_INVALID,
                        format!(
                            "QUIC max_idle_timeout is {}ms (>{} ms); excessively large idle \
                             timeouts waste server resources, and no section bounds this \
                             parameter — the ceiling is this crate's",
                            ms, MAX_REASONABLE_IDLE_TIMEOUT_MS
                        ),
                    ));
                }
                _ => {}
            }

            None
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_PROTOCOL_RULES)]
static REGISTRATION: &dyn crate::rules::ProtocolRule = &QuicTransportParametersValid;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol_event::{
        MessageDirection, ProtocolEvent, ProtocolEventHistory, ProtocolEventKind,
        QuicTransportParameters,
    };
    use chrono::{DateTime, Utc};
    use uuid::Uuid;

    fn make_config() -> crate::config::Config {
        crate::test_helpers::make_test_config_with_enabled_rules(&[
            "quic_transport_parameters_valid",
        ])
    }

    fn base_ts() -> DateTime<Utc> {
        chrono::DateTime::parse_from_rfc3339("2025-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn make_event(params: QuicTransportParameters) -> ProtocolEvent {
        ProtocolEvent {
            timestamp: base_ts(),
            connection_id: Uuid::new_v4(),
            kind: ProtocolEventKind::QuicTransportParams {
                params,
                direction: MessageDirection::Client,
            },
        }
    }

    fn reasonable_params() -> QuicTransportParameters {
        QuicTransportParameters {
            initial_max_streams_bidi: Some(256),
            initial_max_data: Some(4_194_304),
            max_idle_timeout_ms: Some(30_000),
            initial_max_stream_data_bidi_local: Some(1_048_576),
            initial_max_stream_data_bidi_remote: Some(1_048_576),
            initial_max_stream_data_uni: Some(1_048_576),
        }
    }

    // ── Reasonable parameters pass ──────────────────────────────────────

    #[test]
    fn reasonable_params_pass() {
        let rule = QuicTransportParametersValid;
        let evt = make_event(reasonable_params());
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_none());
    }

    // ── initial_max_streams_bidi ────────────────────────────────────────

    #[test]
    fn zero_bidi_streams_fails() {
        let rule = QuicTransportParametersValid;
        let mut p = reasonable_params();
        p.initial_max_streams_bidi = Some(0);
        let evt = make_event(p);
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_some());
        assert!(result.unwrap().message.contains("initial_max_streams_bidi"));
    }

    #[test]
    fn one_bidi_stream_passes() {
        let rule = QuicTransportParametersValid;
        let mut p = reasonable_params();
        p.initial_max_streams_bidi = Some(1);
        let evt = make_event(p);
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_none());
    }

    #[test]
    fn absent_bidi_streams_passes() {
        let rule = QuicTransportParametersValid;
        let mut p = reasonable_params();
        p.initial_max_streams_bidi = None;
        let evt = make_event(p);
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_none());
    }

    // ── initial_max_data ────────────────────────────────────────────────

    #[test]
    fn zero_max_data_fails() {
        let rule = QuicTransportParametersValid;
        let mut p = reasonable_params();
        p.initial_max_data = Some(0);
        let evt = make_event(p);
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_some());
        assert!(result.unwrap().message.contains("initial_max_data"));
    }

    #[test]
    fn absent_max_data_passes() {
        let rule = QuicTransportParametersValid;
        let mut p = reasonable_params();
        p.initial_max_data = None;
        let evt = make_event(p);
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_none());
    }

    // ── initial_max_stream_data_bidi_local ──────────────────────────────

    /// The window HTTP/3 does not use, and the one this rule stopped
    /// reporting. `initial_max_stream_data_bidi_local` bounds streams the
    /// sender of these parameters initiates; these are always the proxy's own,
    /// so it bounds server-initiated bidirectional streams, which §6.1 says
    /// HTTP/3 does not use. A zero is the right value for a protocol that never
    /// opens one.
    #[test]
    fn zero_stream_data_bidi_local_is_the_right_value_for_a_stream_nobody_opens() {
        let rule = QuicTransportParametersValid;
        let mut p = reasonable_params();
        p.initial_max_stream_data_bidi_local = Some(0);
        let evt = make_event(p);
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_none(), "{result:?}");
    }

    // ── initial_max_stream_data_bidi_remote ─────────────────────────────

    #[test]
    fn zero_stream_data_bidi_remote_fails() {
        let rule = QuicTransportParametersValid;
        let mut p = reasonable_params();
        p.initial_max_stream_data_bidi_remote = Some(0);
        let evt = make_event(p);
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_some());
        assert!(result
            .unwrap()
            .message
            .contains("initial_max_stream_data_bidi_remote"));
    }

    // ── initial_max_stream_data_uni ─────────────────────────────────────

    #[test]
    fn zero_stream_data_uni_fails() {
        let rule = QuicTransportParametersValid;
        let mut p = reasonable_params();
        p.initial_max_stream_data_uni = Some(0);
        let evt = make_event(p);
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_some());
        assert!(result
            .unwrap()
            .message
            .contains("initial_max_stream_data_uni"));
    }

    /// § 6.2's floor is 1,024 bytes, not merely non-zero.
    #[rstest::rstest]
    #[case(1023, true)]
    #[case(1024, false)]
    fn stream_data_uni_below_1024_fails(#[case] window: u64, #[case] reported: bool) {
        let mut p = reasonable_params();
        p.initial_max_stream_data_uni = Some(window);
        let result = crate::test_helpers::run_protocol_rule(
            &QuicTransportParametersValid,
            &make_event(p),
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert_eq!(result.is_some(), reported, "{result:?}");
        if let Some(v) = result {
            assert!(
                v.message
                    .contains(&format!("is {window}, below the 1,024 bytes")),
                "{}",
                v.message
            );
        }
    }

    // ── max_idle_timeout ────────────────────────────────────────────────

    #[test]
    fn zero_idle_timeout_fails() {
        let rule = QuicTransportParametersValid;
        let mut p = reasonable_params();
        p.max_idle_timeout_ms = Some(0);
        let evt = make_event(p);
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_some());
        assert!(result.unwrap().message.contains("max_idle_timeout is 0,"));
    }

    #[test]
    fn absent_idle_timeout_fails() {
        let rule = QuicTransportParametersValid;
        let mut p = reasonable_params();
        p.max_idle_timeout_ms = None;
        let evt = make_event(p);
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_some());
        assert!(result
            .unwrap()
            .message
            .contains("max_idle_timeout is not advertised"));
    }

    #[test]
    fn excessive_idle_timeout_fails() {
        let rule = QuicTransportParametersValid;
        let mut p = reasonable_params();
        p.max_idle_timeout_ms = Some(MAX_REASONABLE_IDLE_TIMEOUT_MS + 1);
        let evt = make_event(p);
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_some());
        let msg = result.unwrap().message;
        assert!(msg.contains("excessively large"));
    }

    #[test]
    fn idle_timeout_at_boundary_passes() {
        let rule = QuicTransportParametersValid;
        let mut p = reasonable_params();
        p.max_idle_timeout_ms = Some(MAX_REASONABLE_IDLE_TIMEOUT_MS);
        let evt = make_event(p);
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_none());
    }

    #[test]
    fn small_idle_timeout_passes() {
        let rule = QuicTransportParametersValid;
        let mut p = reasonable_params();
        p.max_idle_timeout_ms = Some(1);
        let evt = make_event(p);
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_none());
    }

    // ── Unrelated events ignored ────────────────────────────────────────

    #[test]
    fn non_quic_event_ignored() {
        let rule = QuicTransportParametersValid;
        let evt = ProtocolEvent {
            timestamp: base_ts(),
            connection_id: Uuid::new_v4(),
            kind: ProtocolEventKind::H3StreamOpened { stream_id: 0 },
        };
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_none());
    }

    #[test]
    fn websocket_event_ignored() {
        let rule = QuicTransportParametersValid;
        let evt = ProtocolEvent {
            timestamp: base_ts(),
            connection_id: Uuid::new_v4(),
            kind: ProtocolEventKind::WebSocketFrame {
                session_id: Uuid::new_v4(),
                direction: crate::protocol_event::MessageDirection::Client,
                fin: true,
                opcode: 1,
                rsv: 0,
                extensions: Default::default(),
                masked: None,
                payload_length: 10,
            },
        };
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_none());
    }

    // ── Config validation ───────────────────────────────────────────────

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "quic_transport_parameters_valid");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    // ── All-absent parameters pass (no assertions possible) ─────────────

    #[test]
    fn all_absent_params_warn_only_idle_timeout() {
        let rule = QuicTransportParametersValid;
        let p = QuicTransportParameters {
            initial_max_streams_bidi: None,
            initial_max_data: None,
            max_idle_timeout_ms: None,
            initial_max_stream_data_bidi_local: None,
            initial_max_stream_data_bidi_remote: None,
            initial_max_stream_data_uni: None,
        };
        let evt = make_event(p);
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        // Only max_idle_timeout triggers because None means no timeout
        assert!(result.is_some());
        assert!(result.unwrap().message.contains("max_idle_timeout"));
    }

    // ── Priority: first failing check wins ──────────────────────────────

    #[test]
    fn multiple_violations_reports_first() {
        let rule = QuicTransportParametersValid;
        let p = QuicTransportParameters {
            initial_max_streams_bidi: Some(0),
            initial_max_data: Some(0),
            max_idle_timeout_ms: Some(0),
            initial_max_stream_data_bidi_local: Some(0),
            initial_max_stream_data_bidi_remote: Some(0),
            initial_max_stream_data_uni: Some(0),
        };
        let evt = make_event(p);
        let result = crate::test_helpers::run_protocol_rule(
            &rule,
            &evt,
            &ProtocolEventHistory::empty(),
            &make_config(),
        );
        assert!(result.is_some());
        // First check is initial_max_streams_bidi
        assert!(result.unwrap().message.contains("initial_max_streams_bidi"));
    }
}
