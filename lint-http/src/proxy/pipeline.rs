// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Canonical lint → record → capture orchestration for the proxy.
//!
//! The ordering is load-bearing: state must be recorded *after* lint,
//! otherwise the current transaction shows up in its own history. Both
//! pipelines run lint themselves and `TransactionPipeline::commit` consumes
//! the transaction, so callers that go through `commit` cannot reorder the
//! steps, re-commit, or mutate the transaction after capture. Error exchanges
//! route through `commit` too (`record_error_transaction`), so they are linted
//! and recorded like any other traffic. The WebSocket *session* record goes
//! through [`ProtocolEventPipeline::commit_session`] — its violations were
//! already collected frame by frame through `commit`, so the session write is
//! capture routing, and routing it here means no proxy record reaches the
//! capture file except through a pipeline.

use std::sync::Arc;

use tracing::{error, warn};

use crate::capture::CaptureWriter;
use crate::engine::PreparedEngine;
use crate::http_transaction::HttpTransaction;
use crate::lint::Violation;
use crate::protocol_event::ProtocolEvent;
use crate::protocol_event_store::ProtocolEventStore;
use crate::state::StateStore;

use super::Shared;

/// Orchestrates the per-transaction cycle: lint, record to state, write the
/// capture line. No config here: the rules' configuration was resolved into
/// the engine when it was built.
pub(super) struct TransactionPipeline {
    engine: Arc<PreparedEngine>,
    state: Arc<StateStore>,
    captures: CaptureWriter,
}

/// Log each rule the engine contained a panic in. The record is still linted
/// by every other rule and still written, so a panic costs that one rule's
/// findings on that one record, and this line is where that cost is said.
fn report_rule_panics(engine: &PreparedEngine) {
    for panic in engine.take_rule_panics() {
        error!(
            rule = panic.rule,
            record = %panic.record,
            "rule panicked; its findings on this record are missing, the other rules' were kept"
        );
    }
}

impl TransactionPipeline {
    /// Lint `tx` (populating `tx.violations`), record it to state, then write
    /// it to the capture file — in that order. Consumes the transaction so it
    /// cannot be re-committed or mutated after capture.
    ///
    /// Returns nothing, and that is the point. This used to hand back a clone
    /// of `tx.violations`, taken here because the transaction moves into the
    /// writer on the next line — a full `Vec<Violation>` deep-copied on every
    /// transaction the proxy handles. No caller ever read it: all four
    /// production call sites invoke this in statement position, and the two
    /// that wanted the findings were tests, which now read them from the two
    /// places `commit` actually puts them.
    ///
    /// The violations remain available where they belong: on the recorded
    /// transaction in the [`StateStore`], and in the capture line. A caller
    /// needing them for a *response* has the transaction before it commits.
    ///
    /// [`StateStore`]: crate::state::StateStore
    pub(super) async fn commit(&self, mut tx: HttpTransaction) {
        tx.violations = self.engine.lint_transaction(&tx, &self.state);
        report_rule_panics(&self.engine);
        self.state.record_transaction(&tx);
        if let Err(e) = self.captures.write_transaction(tx).await {
            warn!(error = %e, "failed to write transaction capture");
        }
    }
}

/// Orchestrates the per-protocol-event cycle: lint, then record to the event
/// store. Cloneable so concurrent relay tasks can each own one. No config
/// here: the protocol rules' configuration was resolved into the engine when
/// it was built.
#[derive(Clone)]
pub(super) struct ProtocolEventPipeline {
    engine: Arc<PreparedEngine>,
    store: Arc<ProtocolEventStore>,
    captures: CaptureWriter,
}

impl ProtocolEventPipeline {
    pub(super) fn new(
        engine: Arc<PreparedEngine>,
        store: Arc<ProtocolEventStore>,
        captures: CaptureWriter,
    ) -> Self {
        Self {
            engine,
            store,
            captures,
        }
    }

    /// Lint `event`, then record it — in that order. Returns the violations
    /// so callers can log or collect them.
    ///
    /// **No capture line.** This is the path for an event whose findings have
    /// somewhere else to go: a WebSocket frame's ride on the session record
    /// written by [`commit_session`], and writing one here as well would record
    /// the same finding twice and put a line in the capture file for every
    /// frame of a long relay. An event with no such home takes
    /// [`commit_observed`] instead.
    ///
    /// [`commit_session`]: ProtocolEventPipeline::commit_session
    /// [`commit_observed`]: ProtocolEventPipeline::commit_observed
    pub(super) fn commit(&self, event: &ProtocolEvent) -> Vec<Violation> {
        let violations = self.engine.lint_protocol_event(event, &self.store);
        report_rule_panics(&self.engine);
        self.store.record_event(event);
        violations
    }

    /// [`commit`], and write the event and its findings to the capture file.
    ///
    /// For an event that nothing else records — an HTTP/3 control-stream frame,
    /// whose findings previously reached the log and stopped there while the
    /// event itself went nowhere at all. Two things follow from writing it:
    /// a protocol finding becomes readable by everything that reads captures
    /// rather than only by whoever was watching stderr, and — because the
    /// record is written **whether or not there were findings** — a protocol
    /// rule that ran and stayed quiet stops being indistinguishable from one
    /// that never ran.
    ///
    /// **Synchronous, because its caller is.** The frame observer that emits
    /// these is a plain `Fn` inside the h3 connection driver and cannot await;
    /// making it async would push a runtime concern through `h3_instrument` for
    /// the sake of one caller. [`CaptureWriter::queue_protocol_event`] returns
    /// with the record already queued in the ordinary case, which is what
    /// keeps a GOAWAY arriving during shutdown from being lost to a task that
    /// never got polled.
    ///
    /// [`commit`]: ProtocolEventPipeline::commit
    pub(super) fn commit_observed(&self, event: &ProtocolEvent) -> Vec<Violation> {
        let violations = self.commit(event);
        self.captures
            .queue_protocol_event(crate::protocol_event::ProtocolEventRecord::new(
                event.clone(),
                violations.clone(),
            ));
        violations
    }

    /// Write a finished WebSocket session record to the capture file. There is
    /// no session-level lint to run: every frame was linted through [`commit`]
    /// as it was relayed and the collected violations ride on the session —
    /// this is the one place the record reaches the capture, documented as
    /// routing rather than a bypass.
    ///
    /// [`commit`]: ProtocolEventPipeline::commit
    pub(super) async fn commit_session(&self, session: crate::websocket_session::WebSocketSession) {
        if let Err(e) = self.captures.write_websocket_session(session).await {
            warn!(error = %e, "failed to write websocket session capture");
        }
    }
}

impl Shared {
    pub(super) fn pipeline(&self) -> TransactionPipeline {
        TransactionPipeline {
            engine: self.engine.clone(),
            state: self.state.clone(),
            captures: self.captures.clone(),
        }
    }

    pub(super) fn protocol_event_pipeline(&self) -> ProtocolEventPipeline {
        ProtocolEventPipeline::new(
            self.engine.clone(),
            self.protocol_event_store.clone(),
            self.captures.clone(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{make_shared_with_cfg, read_capture};
    use super::*;
    use crate::test_helpers::{
        make_proxy_config_with_enabled_rules, make_test_transaction_with_response,
    };
    use tokio::fs;

    #[tokio::test]
    async fn commit_populates_violations_and_writes_capture() -> anyhow::Result<()> {
        let cfg_inner = make_proxy_config_with_enabled_rules(&[
            "cache_control_present",
            "etag_or_last_modified_present",
        ]);
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, cw) = make_shared_with_cfg(Arc::new(cfg_inner), None, &mut temp).await?;

        let tx = make_test_transaction_with_response(200, &[]);
        shared.pipeline().commit(tx).await;

        // Read the findings from the capture rather than from a return value:
        // the capture line is where `commit` puts them, so asserting on it
        // checks the thing the proxy actually produces. Both enabled rules fire
        // on a 200 carrying neither `Cache-Control` nor a validator.
        cw.flush().await?;
        let entries = read_capture(&tmp).await?;
        assert_eq!(entries.len(), 1);
        let captured = entries[0]["violations"]
            .as_array()
            .expect("violations array in capture");
        assert_eq!(captured.len(), 2);

        let _ = fs::remove_file(&tmp).await;
        Ok(())
    }

    #[tokio::test]
    async fn commit_records_to_state_after_lint() -> anyhow::Result<()> {
        let cfg_inner = make_proxy_config_with_enabled_rules(&[
            "cache_control_present",
            "etag_or_last_modified_present",
        ]);
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, _cw) = make_shared_with_cfg(Arc::new(cfg_inner), None, &mut temp).await?;

        let tx = make_test_transaction_with_response(200, &[]);
        let client = tx.client.clone();
        let uri = tx.request.uri.clone();
        shared.pipeline().commit(tx).await;

        // The recorded copy carries the lint result, proving record ran
        // after lint populated `tx.violations`. A recorded transaction with an
        // empty `violations` would be the ordering bug this test exists for.
        let history = shared.state.get_history(&client, &uri);
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].violations.len(), 2);

        let _ = fs::remove_file(&tmp).await;
        Ok(())
    }

    /// The property the record was added for: a protocol rule that ran and
    /// found nothing still leaves a trace. Before this, an event that drew no
    /// finding wrote nothing anywhere, so "exercised and clean" and "never
    /// observed" were the same empty file.
    #[tokio::test]
    async fn a_quiet_protocol_event_is_still_recorded() -> anyhow::Result<()> {
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, cw) =
            make_shared_with_cfg(Arc::new(crate::config::Config::default()), None, &mut temp)
                .await?;

        let connection_id = uuid::Uuid::new_v4();
        let pe = ProtocolEvent {
            timestamp: jiff::Timestamp::now(),
            connection_id,
            kind: crate::protocol_event::ProtocolEventKind::H3SettingsReceived {
                settings: Default::default(),
                direction: crate::protocol_event::MessageDirection::Server,
            },
        };
        // No protocol rules are enabled in the default config, so this is
        // exactly the quiet case.
        let violations = shared.protocol_event_pipeline().commit_observed(&pe);
        assert!(violations.is_empty());

        cw.flush().await?;
        let records = crate::capture::load_capture_records(&tmp).await?;
        let recorded: Vec<_> = records
            .iter()
            .filter_map(|r| match r {
                crate::capture::CaptureRecord::ProtocolEvent(e) => Some(e),
                _ => None,
            })
            .collect();
        assert_eq!(recorded.len(), 1, "the quiet event was not written");
        assert_eq!(recorded[0].event.connection_id, connection_id);
        assert!(recorded[0].violations.is_empty());
        assert_eq!(recorded[0].event.kind.name(), "h3 SETTINGS");

        let _ = fs::remove_file(&tmp).await;
        Ok(())
    }

    /// A WebSocket frame takes the other path on purpose: its findings ride the
    /// session record, so writing one here too would say the same thing twice
    /// and put a capture line under every frame of a long relay.
    #[tokio::test]
    async fn a_websocket_frame_writes_no_protocol_record() -> anyhow::Result<()> {
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, cw) =
            make_shared_with_cfg(Arc::new(crate::config::Config::default()), None, &mut temp)
                .await?;

        let pe = ProtocolEvent {
            timestamp: jiff::Timestamp::now(),
            connection_id: uuid::Uuid::new_v4(),
            kind: crate::protocol_event::ProtocolEventKind::WebSocketFrame {
                session_id: uuid::Uuid::new_v4(),
                direction: crate::websocket_session::MessageDirection::Client,
                fin: true,
                opcode: 1,
                rsv: 0,
                extensions: Default::default(),
                masked: None,
                payload_length: 2,
            },
        };
        shared.protocol_event_pipeline().commit(&pe);

        cw.flush().await?;
        let records = crate::capture::load_capture_records(&tmp).await?;
        assert!(records
            .iter()
            .all(|r| !matches!(r, crate::capture::CaptureRecord::ProtocolEvent(_))));

        let _ = fs::remove_file(&tmp).await;
        Ok(())
    }

    #[tokio::test]
    async fn protocol_event_pipeline_commit_records_and_returns() -> anyhow::Result<()> {
        let mut temp = crate::temp_files::TempFiles::new();
        let (shared, tmp, _cw) =
            make_shared_with_cfg(Arc::new(crate::config::Config::default()), None, &mut temp)
                .await?;

        let connection_id = uuid::Uuid::new_v4();
        let pe = ProtocolEvent {
            timestamp: jiff::Timestamp::now(),
            connection_id,
            kind: crate::protocol_event::ProtocolEventKind::WebSocketFrame {
                session_id: uuid::Uuid::new_v4(),
                direction: crate::websocket_session::MessageDirection::Client,
                fin: true,
                opcode: 1,
                rsv: 0,
                extensions: Default::default(),
                masked: None,
                payload_length: 2,
            },
        };
        let violations = shared.protocol_event_pipeline().commit(&pe);

        let recorded = shared
            .protocol_event_store
            .get_history_for_connection(connection_id);
        assert_eq!(recorded.len(), 1);

        // No protocol rules are enabled in the default config.
        assert!(violations.is_empty());

        let _ = fs::remove_file(&tmp).await;
        Ok(())
    }
}
