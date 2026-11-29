// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Bounded, TTL-managed store for protocol-level events.
//!
//! Indexed primarily by `connection_id` (and optionally by `session_id` for
//! WebSocket events).  Follows the same `Arc<RwLock<HashMap<K, VecDeque<V>>>>`
//! pattern as [`StateStore`](crate::state::StateStore) but stores
//! [`ProtocolEvent`] instead of `HttpTransaction`.

use crate::protocol_event::{ProtocolEvent, ProtocolEventHistory};
use parking_lot::RwLock;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// One key's events, newest first, and whether any were dropped.
///
/// The bound and the TTL both drop events, and a rule reading the run cannot
/// tell a dropped event from one that never happened unless the run says so.
/// The mark is lost only with the run itself: a key whose every event outlived
/// the TTL is removed, and the next event under it starts a run that does not
/// know the connection was older.
#[derive(Default)]
struct Run {
    events: VecDeque<ProtocolEvent>,
    truncated: bool,
}

impl Run {
    fn push(&mut self, event: &ProtocolEvent, max: usize) {
        self.events.push_front(event.clone());
        if self.events.len() > max {
            self.events.pop_back();
            self.truncated = true;
        }
    }
}

/// Thread-safe store for protocol events with bounded history and TTL expiry.
pub struct ProtocolEventStore {
    by_connection: Arc<RwLock<HashMap<Uuid, Run>>>,
    by_session: Arc<RwLock<HashMap<Uuid, Run>>>,
    ttl: Duration,
    max_events_per_key: usize,
}

impl ProtocolEventStore {
    pub fn new(ttl_seconds: u64, max_events_per_key: usize) -> Self {
        Self {
            by_connection: Arc::new(RwLock::new(HashMap::new())),
            by_session: Arc::new(RwLock::new(HashMap::new())),
            ttl: Duration::from_secs(ttl_seconds),
            max_events_per_key,
        }
    }

    /// Record a protocol event.
    ///
    /// The event is indexed by `connection_id`.  WebSocket frame events are
    /// additionally indexed by `session_id`.
    pub fn record_event(&self, event: &ProtocolEvent) {
        // Index by connection_id. One statement, so the guard drops before we
        // acquire the by_session lock below — the two are never held at once.
        self.by_connection
            .write()
            .entry(event.connection_id)
            .or_default()
            .push(event, self.max_events_per_key);

        // Additionally index WebSocket frame events by session_id
        if let crate::protocol_event::ProtocolEventKind::WebSocketFrame { session_id, .. } =
            &event.kind
        {
            self.by_session
                .write()
                .entry(*session_id)
                .or_default()
                .push(event, self.max_events_per_key);
        }
    }

    /// Retrieve event history for a connection (newest first).
    pub fn get_history_for_connection(&self, connection_id: Uuid) -> Vec<ProtocolEvent> {
        self.by_connection
            .read()
            .get(&connection_id)
            .map(|run| run.events.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// The history a protocol rule reads for a connection: its events newest
    /// first, and whether the store has dropped any earlier ones.
    pub fn history_for_connection(&self, connection_id: Uuid) -> ProtocolEventHistory {
        match self.by_connection.read().get(&connection_id) {
            Some(run) if run.truncated => {
                ProtocolEventHistory::truncated(run.events.iter().cloned().collect())
            }
            Some(run) => ProtocolEventHistory::new(run.events.iter().cloned().collect()),
            None => ProtocolEventHistory::empty(),
        }
    }

    /// Retrieve event history for a WebSocket session (newest first).
    pub fn get_history_for_session(&self, session_id: Uuid) -> Vec<ProtocolEvent> {
        self.by_session
            .read()
            .get(&session_id)
            .map(|run| run.events.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Remove expired events from the store.
    pub fn cleanup_expired(&self) {
        self.cleanup_expired_at(jiff::Timestamp::now());
    }

    /// [`cleanup_expired`](Self::cleanup_expired) with the sweep's instant
    /// supplied. See [`StateStore::cleanup_expired_at`] — same reasoning, same
    /// reason it is not `#[cfg(test)]`.
    ///
    /// [`StateStore::cleanup_expired_at`]: crate::state::StateStore::cleanup_expired_at
    pub fn cleanup_expired_at(&self, now: jiff::Timestamp) {
        let ttl = jiff::SignedDuration::try_from(self.ttl).unwrap_or(jiff::SignedDuration::ZERO);

        // One instant for both maps, because they index the same events. Each
        // `cleanup_map` used to read its own clock, so an event sitting exactly
        // on the TTL boundary could be dropped from `by_connection` and kept in
        // `by_session` — two views of one connection disagreeing about what the
        // store holds, for no reason but the microseconds between two lock
        // acquisitions.
        Self::cleanup_map(&self.by_connection, ttl, now);
        Self::cleanup_map(&self.by_session, ttl, now);
    }

    fn cleanup_map(
        map: &Arc<RwLock<HashMap<Uuid, Run>>>,
        ttl: jiff::SignedDuration,
        now: jiff::Timestamp,
    ) {
        let mut store = map.write();
        for run in store.values_mut() {
            let before = run.events.len();
            run.events.retain(|evt| {
                let age = now.duration_since(evt.timestamp);
                if age < jiff::SignedDuration::ZERO {
                    return false;
                }
                age <= ttl
            });
            run.truncated |= run.events.len() < before;
        }
        store.retain(|_, run| !run.events.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol_event::{MessageDirection, ProtocolEvent, ProtocolEventKind};

    fn make_ws_event(conn: Uuid, session: Uuid) -> ProtocolEvent {
        ProtocolEvent {
            timestamp: jiff::Timestamp::now(),
            connection_id: conn,
            kind: ProtocolEventKind::WebSocketFrame {
                session_id: session,
                direction: MessageDirection::Client,
                fin: true,
                opcode: 1,
                rsv: 0,
                extensions: crate::protocol_event::NegotiatedExtensions::Unrecorded,
                masked: None,
                payload_length: 10,
            },
        }
    }

    fn make_h3_event(conn: Uuid) -> ProtocolEvent {
        ProtocolEvent {
            timestamp: jiff::Timestamp::now(),
            connection_id: conn,
            kind: ProtocolEventKind::H3StreamOpened { stream_id: 0 },
        }
    }

    #[test]
    fn record_and_retrieve_by_connection() {
        let store = ProtocolEventStore::new(300, 100);
        let conn = Uuid::new_v4();
        let evt = make_h3_event(conn);
        store.record_event(&evt);

        let history = store.get_history_for_connection(conn);
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].connection_id, conn);
    }

    #[test]
    fn websocket_events_indexed_by_session() {
        let store = ProtocolEventStore::new(300, 100);
        let conn = Uuid::new_v4();
        let session = Uuid::new_v4();
        let evt = make_ws_event(conn, session);
        store.record_event(&evt);

        let by_conn = store.get_history_for_connection(conn);
        assert_eq!(by_conn.len(), 1);

        let by_session = store.get_history_for_session(session);
        assert_eq!(by_session.len(), 1);
    }

    #[test]
    fn bounded_history_evicts_oldest() {
        let store = ProtocolEventStore::new(300, 3);
        let conn = Uuid::new_v4();
        for _ in 0..5 {
            store.record_event(&make_h3_event(conn));
        }
        let history = store.get_history_for_connection(conn);
        assert_eq!(history.len(), 3);
    }

    /// The bound is reached at its last slot and passed only by the event
    /// after it, so a run holding exactly the bound still reaches its start.
    #[test]
    fn history_says_whether_the_bound_dropped_an_event() {
        let store = ProtocolEventStore::new(300, 3);
        let conn = Uuid::new_v4();
        for _ in 0..3 {
            store.record_event(&make_h3_event(conn));
        }
        assert!(store.history_for_connection(conn).reaches_start());

        store.record_event(&make_h3_event(conn));
        let history = store.history_for_connection(conn);
        assert_eq!(history.len(), 3);
        assert!(!history.reaches_start());
        assert!(store.history_for_connection(Uuid::new_v4()).reaches_start());
    }

    #[test]
    fn history_says_whether_the_ttl_dropped_an_event() {
        let store = ProtocolEventStore::new(10, 100);
        let conn = Uuid::new_v4();
        let mut old = make_h3_event(conn);
        old.timestamp = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(60);
        store.record_event(&old);
        store.record_event(&make_h3_event(conn));
        assert!(store.history_for_connection(conn).reaches_start());

        store.cleanup_expired_at(jiff::Timestamp::now());
        let history = store.history_for_connection(conn);
        assert_eq!(history.len(), 1);
        assert!(!history.reaches_start());
    }

    #[test]
    fn cleanup_removes_expired() {
        let store = ProtocolEventStore::new(1, 100);
        let conn = Uuid::new_v4();
        store.record_event(&make_h3_event(conn));

        store.cleanup_expired_at(jiff::Timestamp::now() + jiff::SignedDuration::from_secs(2));

        assert!(store.get_history_for_connection(conn).is_empty());
    }

    #[test]
    fn empty_history_for_unknown_connection() {
        let store = ProtocolEventStore::new(300, 100);
        assert!(store.get_history_for_connection(Uuid::new_v4()).is_empty());
    }

    #[test]
    fn empty_history_for_unknown_session() {
        let store = ProtocolEventStore::new(300, 100);
        assert!(store.get_history_for_session(Uuid::new_v4()).is_empty());
    }

    #[test]
    fn concurrent_access_is_safe() {
        use std::sync::Arc;
        use std::thread;

        let store = Arc::new(ProtocolEventStore::new(300, 100));
        let conn = Uuid::new_v4();

        let store1 = store.clone();
        let h1 = thread::spawn(move || {
            for _ in 0..100 {
                store1.record_event(&make_h3_event(conn));
            }
        });

        let store2 = store.clone();
        let h2 = thread::spawn(move || {
            for _ in 0..100 {
                let _ = store2.get_history_for_connection(conn);
            }
        });

        h1.join().unwrap();
        h2.join().unwrap();

        assert!(!store.get_history_for_connection(conn).is_empty());
    }
}
