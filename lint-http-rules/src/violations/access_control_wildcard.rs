// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! The `*` member of the three list-valued CORS response fields, and the one
//! request it is not a wildcard for.
//!
//! `Access-Control-Allow-Headers`, `Access-Control-Allow-Methods` and
//! `Access-Control-Expose-Headers` each take `*` as "every name", but only for
//! a request without credentials. For one with credentials, Fetch compares
//! names against the list as written, and `*` is the name of a header or method
//! called `*`.

use crate::lint::Severity;
use crate::rules::SpecRef;
use crate::violations::access_control_allow_credentials::FETCH_3_3_4;
use crate::violations::defects;

/// Main fetch, where `Access-Control-Expose-Headers` is read on a "cors"
/// response.
pub const FETCH_4_1: SpecRef = SpecRef {
    spec: "Fetch",
    section: Some("4.1"),
    url: "https://fetch.spec.whatwg.org/#main-fetch",
    note: "Main fetch — `Access-Control-Expose-Headers: *` exposes every header only when the request's credentials mode is not \"include\"",
};

/// The CORS-preflight fetch, where `Access-Control-Allow-Methods` and
/// `Access-Control-Allow-Headers` are read.
pub const FETCH_4_8: SpecRef = SpecRef {
    spec: "Fetch",
    section: Some("4.8"),
    url: "https://fetch.spec.whatwg.org/#cors-preflight-fetch",
    note: "CORS-preflight fetch — a `*` in the allowed methods or headers matches only when the request's credentials mode is not \"include\"",
};

defects! {
    /// A `*` in `Access-Control-Allow-Headers`, `Access-Control-Allow-Methods`
    /// or `Access-Control-Expose-Headers`, in a response that shares with
    /// credentials: `Access-Control-Allow-Credentials: true` beside an
    /// `Access-Control-Allow-Origin` naming an origin.
    ///
    /// **The `*` is a wildcard for every request but the ones this response
    /// was configured for.** § 3.3.4 makes it one "for requests without
    /// credentials", and the steps that read the three fields drop it when the
    /// request's credentials mode is "include": the preflight then refuses a
    /// method or request header the list does not name, and main fetch
    /// exposes only the headers it names. A `true` beside a named origin is
    /// what a server writes to share with credentialed requests, so for
    /// exactly those the `*` matches a name `*` and nothing else.
    ///
    /// **Each field is asked where it is read.** The two `Allow` fields are
    /// read from the answer to a preflight (an `OPTIONS` carrying
    /// `Access-Control-Request-Method`) with an ok status, and
    /// `Access-Control-Expose-Headers` from every other response a CORS check
    /// may read. A field in the other kind of response is read by nothing.
    ///
    /// **Not a finding: the wildcard origin.** `Access-Control-Allow-Origin: *`
    /// beside `true` shares with no credentialed request at all, which is
    /// [`access_control_allow_credentials_conflicting`](crate::violations::access_control_allow_credentials::ACCESS_CONTROL_ALLOW_CREDENTIALS_CONFLICTING),
    /// and the `*` here costs nothing further.
    ///
    /// `warn`, and `Unstated`: each field and each member derives, and no
    /// sentence obliges a server to leave `*` out. The level is
    /// [`access_control_allow_credentials_conflicting`](crate::violations::access_control_allow_credentials::ACCESS_CONTROL_ALLOW_CREDENTIALS_CONFLICTING)'s,
    /// argued from the same thing: a grant the server believes it makes and
    /// the user agent does not, here to the credentialed requests whose
    /// headers or methods the list does not name.
    ///
    // cite(Fetch § 3.3.4): "For `Access-Control-Expose-Headers`, `Access-Control-Allow-Methods`, and `Access-Control-Allow-Headers` response headers, the value `*` counts as a wildcard for requests without credentials."
    // cite(Fetch § 4.8, label: methods): "If request’s method is not in methods, request’s method is not a CORS-safelisted method, and request’s credentials mode is "include" or methods does not contain `*`, then return a network error."
    // cite(Fetch § 4.8, label: headers): "For each unsafeName of the CORS-unsafe request-header names with request’s header list, if unsafeName is not a byte-case-insensitive match for an item in headerNames and request’s credentials mode is "include" or headerNames does not contain `*`, return a network error."
    // cite(Fetch § 4.1): "If request’s credentials mode is not "include" and headerNames contains `*`, then set response’s CORS-exposed header-name list to all unique header names in response’s header list."
    ACCESS_CONTROL_WILDCARD_IGNORED = {
        id: "access_control_wildcard_ignored",
        title: "A CORS `*` is written beside credentials, for which it is no wildcard",
        message: "",
        default_severity: Severity::Warn,
        spec: &[FETCH_3_3_4, FETCH_4_8, FETCH_4_1],
    }
}
