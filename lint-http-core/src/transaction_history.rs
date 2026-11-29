// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Simple, rule-friendly transaction history container.
//!
//! This struct is the boundary between the state management engine and the
//! lint rules. Rules depend only on `TransactionHistory` (and `HttpTransaction`),
//! never on `StateStore` or the query layer, so the rule crate can be extracted
//! independently in the future.

use crate::http_transaction::{HttpTransaction, ResponseInfo};
use std::sync::Arc;

/// Pre-queried transaction history passed to rules.
///
/// Contains zero or more previous transactions for a given query scope,
/// ordered **newest first**.  Rules use the convenience helpers to inspect
/// the history without knowing how it was produced.
///
/// Entries are held as `Arc<HttpTransaction>` so the state/query layer can hand
/// out cheap refcounted clones instead of deep-copying each transaction; rules
/// still observe `&HttpTransaction` through the helpers below.
#[derive(Debug, Clone)]
pub struct TransactionHistory {
    entries: Vec<Arc<HttpTransaction>>,
    /// Exchanges whose answer's header section may have arrived and whose
    /// record is not written yet, newest first. Read by [`Self::handed_to`]
    /// alone: every other reading is of the recorded exchanges.
    in_flight: Vec<Arc<HttpTransaction>>,
}

impl TransactionHistory {
    /// Create an empty history (no prior transactions observed).
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
            in_flight: Vec::new(),
        }
    }

    /// Create a history from a pre-sorted (newest-first) list of transactions.
    pub fn new(entries: Vec<Arc<HttpTransaction>>) -> Self {
        // callers are expected to supply entries newest-first.  in debug
        // builds we check that invariant so regressions are caught early.
        #[cfg(debug_assertions)]
        {
            for pair in entries.windows(2) {
                if let [ref first, ref second] = pair {
                    debug_assert!(
                        first.timestamp >= second.timestamp,
                        "TransactionHistory::new must be given newest-first entries"
                    );
                }
            }
        }
        Self {
            entries,
            in_flight: Vec::new(),
        }
    }

    /// This history, with `in_flight` as the exchanges whose record is not
    /// written yet. Ordered here, newest stamp first and then by id, so a
    /// report does not depend on the order a store handed them out in.
    pub fn with_in_flight(mut self, mut in_flight: Vec<Arc<HttpTransaction>>) -> Self {
        in_flight.sort_by_key(|tx| (std::cmp::Reverse(tx.timestamp), tx.id));
        self.in_flight = in_flight;
        self
    }

    /// Build a history from owned transactions (newest-first), wrapping each in
    /// an `Arc`. Convenience for callers that hold owned transactions (tests,
    /// fixtures); the state/query layer uses [`Self::new`] with already-`Arc`'d
    /// entries so reads never deep-copy.
    pub fn from_transactions(entries: Vec<HttpTransaction>) -> Self {
        Self::new(entries.into_iter().map(Arc::new).collect())
    }

    /// Return the most recent previous transaction, if any.
    ///
    /// This is the direct replacement for the old `previous: Option<&HttpTransaction>`
    /// parameter that rules used to receive.
    pub fn previous(&self) -> Option<&HttpTransaction> {
        self.entries.first().map(|tx| tx.as_ref())
    }

    /// Iterate over all entries, newest first.
    pub fn iter(&self) -> impl Iterator<Item = &HttpTransaction> {
        self.entries.iter().map(|tx| tx.as_ref())
    }

    /// Iterate the entries that carry a response, newest first, pairing each
    /// transaction with the response it carries.
    ///
    /// A rule looking back at what an origin said is never interested in an
    /// entry without a response, so it wrote `if let Some(resp) = &past.response`
    /// and then, having lost the binding at the end of the loop, reached for
    /// `.response.as_ref().unwrap()` again on whichever entry it kept. The pair
    /// is handed out together so the `Option` is opened once and there is no
    /// second reading of it to get wrong.
    pub fn responses(&self) -> impl Iterator<Item = (&HttpTransaction, &ResponseInfo)> {
        self.iter()
            .filter_map(|tx| tx.response.as_ref().map(|resp| (tx, resp)))
    }

    /// The most recent entry whose response satisfies `predicate`.
    pub fn latest_response(
        &self,
        predicate: impl Fn(&ResponseInfo) -> bool,
    ) -> Option<(&HttpTransaction, &ResponseInfo)> {
        self.responses().find(|(_, resp)| predicate(resp))
    }

    /// The entries whose exchange was complete by `at`, newest first.
    ///
    /// A history holds every exchange recorded before the one being linted,
    /// and an exchange is recorded when it completes -- so an answer that
    /// arrived while that one's request was on the wire is in it too. Asked
    /// with the request's [`HttpTransaction::departed_earliest`], this is
    /// what the sender had certainly read before it wrote the request: a
    /// claim about what the request ignored, or should have carried, is a
    /// claim about this. An exchange completing at the very instant counts as
    /// complete.
    pub fn complete_by(&self, at: jiff::Timestamp) -> Self {
        Self {
            entries: self
                .entries
                .iter()
                .filter(|tx| tx.timestamp <= at)
                .cloned()
                .collect(),
            in_flight: Vec::new(),
        }
    }

    /// The entries whose request had left by `at`, newest first: every
    /// recorded answer whose header section may have reached the sender by
    /// then. [`Self::handed_to`] adds the answers whose record is not written
    /// yet.
    ///
    /// A record bounds when its answer's header section arrived and does not
    /// state it: after its request [departed](HttpTransaction::departed), and
    /// by its stamp, the end of the body. [`Self::complete_by`] holds what had
    /// certainly arrived, and this what may have. A user agent acts on a
    /// header section as it arrives -- it stores a `Set-Cookie`, it follows a
    /// `Location` -- so a claim that a request did something nobody handed it
    /// asks this one: an answer still streaming its body when the request
    /// left may already have handed it.
    ///
    /// **Each entry's departure is a millisecond**, the one its record's
    /// whole-millisecond duration states, so an entry whose millisecond began
    /// before `at` may have left by then, though [`HttpTransaction::departed`]
    /// names an instant after it. Read as that instant, an answer whose
    /// request left in the same millisecond as the one asking was left out,
    /// and the value it may have handed was called one nobody had.
    pub fn departed_by(&self, at: jiff::Timestamp) -> Self {
        Self {
            entries: self
                .entries
                .iter()
                .filter(|tx| tx.departed_earliest() < at)
                .cloned()
                .collect(),
            in_flight: Vec::new(),
        }
    }

    /// Every answer whose header section may have reached `request`'s sender
    /// before it left: what [`Self::departed_by`] keeps at its departure, and
    /// each exchange still [in flight](Self::with_in_flight) whose request had
    /// left by then. Newest first; `request` itself is never among them.
    ///
    /// **A record is written when its body ends**, so an answer still
    /// streaming when the judged request's record is written is in no
    /// recorded history at all, and no bound on the recorded ones reaches it.
    /// A document whose body is still arriving has already handed its
    /// `Set-Cookie` and its `ETag` to the user agent, which sends them on the
    /// subresource requests the document names; those complete first, and
    /// read against the recorded answers alone, each value was one nobody had
    /// handed the client.
    ///
    /// **For a reading that excuses a value, and for no other.** A client is
    /// not answerable for a value an answer may have handed it, so an answer
    /// that may not have arrived is still a reason not to report it. A claim
    /// about what the client *had* -- a response it should have reused, or a
    /// lifetime it ignored -- rests on an answer that had finished, and one
    /// still streaming is no evidence for it.
    pub fn handed_to(&self, request: &HttpTransaction) -> Self {
        self.sent_before(request)
    }

    /// Every exchange whose request may have left before `request`'s did,
    /// recorded or still [in flight](Self::with_in_flight): the requests its
    /// sender had made, answered or not. Newest first; `request` itself is
    /// never among them.
    ///
    /// The exchanges [`Self::handed_to`] reads, asked about the other half: a
    /// request is sent before its answer starts, and a claim about what a
    /// client had already sent -- a count it repeats, a `state` a callback
    /// names -- rests on the requests and not on their answers. Read off the
    /// recorded exchanges alone, a request that left first and was answered
    /// last was in no history when the later one was judged, and a client
    /// sending one nonce-count twice on two overlapping requests drew nothing.
    pub fn sent_before(&self, request: &HttpTransaction) -> Self {
        let at = request.departed();
        let mut entries: Vec<_> = self
            .entries
            .iter()
            .chain(&self.in_flight)
            .filter(|tx| tx.id != request.id && tx.departed_earliest() < at)
            .cloned()
            .collect();
        // Stable, so the recorded entries keep their order and an in-flight
        // one stamped at the same instant follows them.
        entries.sort_by_key(|tx| std::cmp::Reverse(tx.timestamp));
        Self {
            entries,
            in_flight: Vec::new(),
        }
    }

    /// The entries, and the exchanges in flight, that satisfy `keep`, in the
    /// order they were held.
    pub fn filtered(&self, keep: impl Fn(&HttpTransaction) -> bool) -> Self {
        let kept = |txs: &[Arc<HttpTransaction>]| {
            txs.iter()
                .filter(|tx| keep(tx))
                .cloned()
                .collect::<Vec<_>>()
        };
        Self {
            entries: kept(&self.entries),
            in_flight: kept(&self.in_flight),
        }
    }

    /// Number of entries in the history.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the history is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_history() {
        let h = TransactionHistory::empty();
        assert!(h.is_empty());
        assert_eq!(h.len(), 0);
        assert!(h.previous().is_none());
        assert_eq!(h.iter().count(), 0);
    }

    #[test]
    fn history_with_entries() {
        let mut tx1 = crate::test_helpers::make_test_transaction();
        let tx2 = crate::test_helpers::make_test_transaction();
        // ensure tx1 is treated as the most recent entry by giving it a later
        // timestamp than tx2.  This avoids debug assertions in debug builds.
        tx1.timestamp = tx2.timestamp + jiff::SignedDuration::from_secs(1);

        let h = TransactionHistory::from_transactions(vec![tx1.clone(), tx2]);

        assert!(!h.is_empty());
        assert_eq!(h.len(), 2);
        assert!(h.previous().is_some());
        assert_eq!(h.previous().unwrap().id, tx1.id);
        assert_eq!(h.iter().count(), 2);
    }

    #[test]
    fn previous_returns_first_entry() {
        let tx = crate::test_helpers::make_test_transaction();
        let h = TransactionHistory::from_transactions(vec![tx.clone()]);
        assert_eq!(h.previous().unwrap().id, tx.id);
    }

    /// An exchange completing after the instant asked about is left out, one
    /// completing at it is kept, and the order of the rest is unchanged.
    #[test]
    fn complete_by_keeps_what_had_completed() {
        let at = jiff::Timestamp::now();
        let stamped = |offset_ms: i64| {
            let mut tx = crate::test_helpers::make_test_transaction();
            tx.timestamp = at + jiff::SignedDuration::from_millis(offset_ms);
            tx
        };
        let (after, exactly, before, earliest) = (stamped(1), stamped(0), stamped(-1), stamped(-2));
        let h = TransactionHistory::from_transactions(vec![
            after,
            exactly.clone(),
            before.clone(),
            earliest.clone(),
        ]);
        let kept: Vec<_> = h.complete_by(at).iter().map(|tx| tx.id).collect();
        assert_eq!(kept, vec![exactly.id, before.id, earliest.id]);
    }

    /// An exchange whose request left after the instant asked about is left
    /// out, one leaving at it is kept, one that left before it is kept though
    /// its answer completed after every other, one whose millisecond began
    /// before it is kept, and the order is unchanged.
    #[test]
    fn departed_by_keeps_what_had_left() {
        let at = jiff::Timestamp::now();
        let left = |offset_ms: i64, duration_ms: u64| {
            let mut tx = crate::test_helpers::make_test_transaction();
            tx.timing.duration_ms = duration_ms;
            tx.timestamp = at
                + jiff::SignedDuration::from_millis(offset_ms)
                + jiff::SignedDuration::from_millis(duration_ms as i64);
            tx
        };
        let (after, exactly, streaming, earliest) =
            (left(1, 0), left(0, 0), left(-1, 9), left(-2, 0));
        // Its record names an instant half a millisecond after `at`, inside
        // a millisecond that began before it.
        let mut same_millisecond = left(0, 0);
        same_millisecond.timestamp += jiff::SignedDuration::from_micros(500);
        let h = TransactionHistory::from_transactions(vec![
            streaming.clone(),
            after,
            same_millisecond.clone(),
            exactly.clone(),
            earliest.clone(),
        ]);
        let kept: Vec<_> = h.departed_by(at).iter().map(|tx| tx.id).collect();
        assert_eq!(
            kept,
            vec![streaming.id, same_millisecond.id, exactly.id, earliest.id]
        );
    }

    /// An exchange whose record is not written yet is handed out by
    /// `handed_to` beside the recorded ones, where its request left before the
    /// asking one did, newest stamp first. One whose request left after is
    /// not, the asking request is never among them though the live proxy
    /// holds it in flight too, and no other reading sees one.
    #[test]
    fn handed_to_adds_what_is_still_in_flight() {
        let at = jiff::Timestamp::now();
        let left = |offset_ms: i64, duration_ms: u64| {
            let mut tx = crate::test_helpers::make_test_transaction();
            tx.timing.duration_ms = duration_ms;
            tx.timestamp = at
                + jiff::SignedDuration::from_millis(offset_ms)
                + jiff::SignedDuration::from_millis(duration_ms as i64);
            tx
        };
        let request = left(0, 5);
        let (recorded, streaming, late) = (left(-2, 0), left(-1, 20), left(1, 20));
        let h = TransactionHistory::from_transactions(vec![recorded.clone()]).with_in_flight(
            [&late, &request, &streaming]
                .into_iter()
                .map(|tx| Arc::new(tx.clone()))
                .collect(),
        );
        let handed: Vec<_> = h.handed_to(&request).iter().map(|tx| tx.id).collect();
        assert_eq!(handed, vec![streaming.id, recorded.id]);
        assert_eq!(h.len(), 1);
        let departed: Vec<_> = h
            .departed_by(request.departed())
            .iter()
            .map(|tx| tx.id)
            .collect();
        assert_eq!(departed, vec![recorded.id]);
        assert!(h
            .complete_by(at + jiff::SignedDuration::from_secs(1))
            .iter()
            .all(|tx| tx.id == recorded.id));
    }
}
