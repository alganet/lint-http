// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! What a client had received when it sent a request, as a record can say it.
//!
//! A record bounds when its answer's header section reached the client: after
//! its own request left, and by its stamp, when the body ended. So a history
//! read for one request has two edges. Everything whose request had left
//! before it ([`departed_by`]) is what the client *may* have had, and every
//! reason not to report it -- a write that invalidated an entry, a newer
//! validator, a value it was handed -- is read there. Everything that had
//! ended before it left ([`complete_by`]) is what it *certainly* had, and the
//! evidence a finding against it rests on is read there.
//!
//! [`departed_by`]: crate::transaction_history::TransactionHistory::departed_by
//! [`complete_by`]: crate::transaction_history::TransactionHistory::complete_by
// cite(RFC 9110 § 10.1.1): "A client that receives a 417 (Expectation Failed) status code in response to a request containing a 100-continue expectation SHOULD repeat that request without a 100-continue expectation, since the 417 response merely indicates that the response chain does not support expectations (e.g., it passes through an HTTP/1.0 server)."

use crate::http_transaction::HttpTransaction;
use crate::lint::Violation;
use crate::transaction_history::TransactionHistory;

/// The finding `reading` makes of `request` against the answers its sender
/// certainly had, where it makes the same one against every answer it may
/// have had.
///
/// **A reading that takes the newest answer as the client's has two newest
/// answers to take.** An answer whose request left first and whose body was
/// still arriving when `request` left may have reached the client or may not,
/// and a finding resting on it alone was read as one the client had. Read
/// only against the answers that had ended, the same reading takes an older
/// answer the client certainly had, and loses every reason a newer one gave
/// not to report. So it is asked of both, and a finding stands only where
/// both make it: a browser re-requesting a script while four parallel fetches
/// of it are still arriving is reported for the validator the one it fetched
/// two minutes before carried, and one revalidating with the tag of the answer
/// it had while a newer tag was on the wire is not reported for that tag.
/// The finding reported is the one about what the client had.
pub fn held_to_what_it_had(
    history: &TransactionHistory,
    request: &HttpTransaction,
    reading: impl Fn(&TransactionHistory) -> Option<Violation>,
) -> Option<Violation> {
    let may = reading(&history.departed_by(request.departed()))?;
    let had = reading(&history.complete_by(request.departed_earliest()))?;
    (had.violation == may.violation).then_some(had)
}
