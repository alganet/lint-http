// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Activate-Storage-Access` defects: the response half of the Storage Access
//! Headers pair, whose request half is `Sec-Fetch-Storage-Access`.
//!
//! The field's syntax is a Structured Field Item, and a line that does not
//! parse is `structured_headers_valid`'s finding. What is left is what the two
//! checks of § 4.2 do with an Item that parsed: the value is a Token naming
//! `load` or `retry`, and a `retry` is honoured only with an `allowed-origin`
//! that is the Token `*` or a String naming the request's origin. Each defect
//! here is a header the user agent reads and then does nothing with.

use crate::lint::Severity;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The response header, its two values, its parameter, and the retry and load
/// checks that read them.
pub const STORAGE_ACCESS_HEADERS_4_2: SpecRef = SpecRef {
    spec: "Storage Access Headers",
    section: Some("4.2"),
    url: "https://privacycg.github.io/storage-access-headers/#activate-storage-access-header",
    note: "Storage Access Headers (Privacy CG) — `Activate-Storage-Access`: an sf-token, `load` or `retry`, with an `allowed-origin` parameter the retry check requires",
};

defects! {
    /// An `Activate-Storage-Access` whose Item is not a Token: `"load"`, a
    /// number, a Boolean.
    ///
    /// Both checks stop at *"If value is not a token, return failure"*, so the
    /// header is read and does nothing. `_malformed` because the field's
    /// definition fixes the bare item's type, and a String derives from no
    /// Token.
    ///
    /// `warn`, and `Unstated`: § 4.2 states the type and no keyword. The level
    /// is the request half's, and the reason is the same: a server that wrote
    /// the field wanted storage access activated and gets nothing.
    ///
    // cite(Storage Access Headers § 4.2): "It is a Structured Field item which is a token."
    // cite(Storage Access Headers § 4.2): "If value is not a token, return failure."
    ACTIVATE_STORAGE_ACCESS_VALUE_MALFORMED = {
        id: "activate_storage_access_value_malformed",
        title: "Activate-Storage-Access is not a Token, so neither check reads it",
        message: "",
        default_severity: Severity::Warn,
        spec: &[STORAGE_ACCESS_HEADERS_4_2],
    }

    /// An `Activate-Storage-Access` Token that is neither `load` nor `retry`:
    /// `Load`, `reload`, `granted`.
    ///
    /// A Structured Field Token keeps its case, and each check compares the
    /// value with its one word, so `Load` activates nothing. `_invalid`: the
    /// value derives from the Token production and is refused by the set
    /// written past it.
    ///
    /// `warn`, with [`ACTIVATE_STORAGE_ACCESS_VALUE_MALFORMED`] and for its
    /// reason.
    ///
    // cite(Storage Access Headers § 4.2): "Valid Activate-Storage-Access values include load and retry."
    // cite(Storage Access Headers § 4.2): "If value’s value is not "retry", return failure."
    // cite(Storage Access Headers § 4.2): "If value’s value is not "load", return failure."
    ACTIVATE_STORAGE_ACCESS_VALUE_INVALID = {
        id: "activate_storage_access_value_invalid",
        title: "Activate-Storage-Access names neither load nor retry",
        message: "",
        default_severity: Severity::Warn,
        spec: &[STORAGE_ACCESS_HEADERS_4_2],
    }

    /// `Activate-Storage-Access: retry` with no `allowed-origin` parameter.
    ///
    /// The retry check returns failure when the parameter does not exist, so
    /// the user agent never retries the request with unpartitioned cookies:
    /// the parameter is how the server says which embedder it trusts, and
    /// without it no embedder is trusted. Every one of § 4.2's own `retry`
    /// examples carries one.
    ///
    /// `warn`, and `Unstated`: nothing states a keyword, and the level is the
    /// value's, since the header is read and does nothing.
    ///
    // cite(Storage Access Headers § 4.2): "If params["allowed-origin"] does not exist, return failure."
    ACTIVATE_STORAGE_ACCESS_ALLOWED_ORIGIN_MISSING = {
        id: "activate_storage_access_allowed_origin_missing",
        title: "Activate-Storage-Access: retry names no allowed-origin, so nothing is retried",
        message: "",
        default_severity: Severity::Warn,
        spec: &[STORAGE_ACCESS_HEADERS_4_2],
    }

    /// An `allowed-origin` that is neither a String nor the Token `*`:
    /// `allowed-origin=example`, an Integer, a bare `allowed-origin` (the
    /// Boolean true).
    ///
    /// The retry check accepts the Token `*` as the wildcard, and otherwise
    /// returns failure for anything that is not a String. `_malformed`: the
    /// parameter's definition fixes its type as a String, and the one Token it
    /// admits is the wildcard the check names.
    ///
    /// `warn`, with the rest of this subject.
    ///
    // cite(Storage Access Headers § 4.2): "A parameter whose key is "allowed-origin", and whose value is a string."
    // cite(Storage Access Headers § 4.2): "If allowedOrigin is a token whose value is "*", return success."
    // cite(Storage Access Headers § 4.2): "If allowedOrigin is not a string, return failure."
    ACTIVATE_STORAGE_ACCESS_ALLOWED_ORIGIN_MALFORMED = {
        id: "activate_storage_access_allowed_origin_malformed",
        title: "An allowed-origin is neither a String nor the Token *, so nothing is retried",
        message: "",
        default_severity: Severity::Warn,
        spec: &[STORAGE_ACCESS_HEADERS_4_2],
    }

    /// An `allowed-origin` String that is not the origin of the request it
    /// answers, or the String `"*"`, which is no request's origin.
    ///
    /// The retry check compares the String with the request's serialized
    /// origin, byte for byte, and returns failure when they differ, so the
    /// request is not retried. Read only where the check runs and the request
    /// states its origin in one `Origin` line: the check fails before it reads
    /// the header unless the request's storage access is "inactive", which a
    /// user agent states in `Sec-Fetch-Storage-Access`. The origin compared is
    /// the `Origin` value's serialization, so a default port written out or a
    /// capital there is not a difference. The String `"*"` is reported
    /// regardless, since the wildcard is the Token `*` and the String matches
    /// nothing.
    ///
    /// `warn`, with the rest of this subject.
    ///
    // cite(Storage Access Headers § 4.2): "If the result of byte-serializing a request origin with request is not allowedOrigin’s value, then return failure."
    ACTIVATE_STORAGE_ACCESS_ALLOWED_ORIGIN_CONFLICTING = {
        id: "activate_storage_access_allowed_origin_conflicting",
        title: "An allowed-origin names another origin than the request's, so nothing is retried",
        message: "",
        default_severity: Severity::Warn,
        spec: &[STORAGE_ACCESS_HEADERS_4_2],
    }
}
