// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Whether a CORS check reads the response to a request: the request's
//! response tainting, as far as its header fields say.
//!
//! Fetch runs the CORS check on a response only when the request's response
//! tainting is "cors", and an entry stating what the check does — a grant it
//! refuses, a `true` it never reads — states something about no response the
//! check skipped. **`Origin` is not the antecedent, and § 3.3.2 says so of
//! itself**: Fetch appends it to every "cors" request, and also to every
//! request whose method is neither `GET` nor `HEAD`, whatever its tainting. A
//! same-origin `POST`, a form posted to another origin and a beacon each carry
//! it, and main fetch taints the first two "basic" and the third "opaque".
//!
//! Two things in the request tell them apart. `Sec-Fetch-Mode` exposes the
//! request's mode, and every mode but "cors" is answered without the check:
//! "navigate" and "websocket" are "basic", "no-cors" is "opaque", and
//! "same-origin" is either "basic" or a network error. And an `Origin` naming
//! the target's own origin is a same-origin request, which main fetch answers
//! "basic" before its mode is asked. A request redirected across origins on its
//! way back carries `null` instead, because its origin is tainted, so it is not
//! read as same-origin here.
//!
//! **The answer is "may", and the direction is deliberate.** A request with
//! neither signal — a client that sends no `Sec-Fetch-Mode`, a target whose
//! origin the message does not state — is read as one the check may run for,
//! which is what the entries asked before this module existed.
// cite(Fetch § 3.3.2): "It cannot be reliably identified as participating in the CORS protocol as the `Origin` header is also included for all requests whose method is neither `GET` nor `HEAD`."
// cite(Fetch § 3.2): "If request’s response tainting is "cors" or request’s mode is either "websocket" or "webtransport", then append (`Origin`, serializedOrigin) to request’s header list."
// cite(Fetch § 3.2): "Otherwise, if request’s method is neither `GET` nor `HEAD`, then:"
// cite(Fetch § 4.4): "If request’s response tainting is "cors" and a CORS check for request and response returns failure, then return a network error."
// cite(Fetch § 4.1, label: same-origin is answered basic): "request’s current URL’s origin is same origin with request’s origin, and request’s response tainting is "basic""
// cite(Fetch § 4.1, label: navigations and WebSockets are answered basic): "request’s mode is "navigate", "websocket" or "webtransport""
// cite(Fetch § 4.1): "Set request’s response tainting to "basic"."
// cite(Fetch § 4.1): "Set request’s response tainting to "opaque"."
// cite(Fetch Metadata § 2.2): "HTTP request header exposes a request’s mode to a server"

use crate::helpers::headers::{field_lines_as_written, trim_ows};
use crate::helpers::request_target::TargetOrigin;
use crate::helpers::structured_fields::item_bare;
use crate::http_transaction::RequestInfo;

/// Whether the response to `request` may be put through the CORS check.
///
/// `false` when the request carries no `Origin`, when its `Sec-Fetch-Mode`
/// names a mode other than "cors", or when its `Origin` names the target's own
/// origin; `true` otherwise. A `Sec-Fetch-Mode` naming no mode Fetch Metadata
/// lists is read as stating nothing.
// cite(Fetch Metadata § 2.2): "Valid Sec-Fetch-Mode values include "cors", "navigate", "no-cors", "same-origin", and "websocket"."
pub fn cors_check_may_read(request: &RequestInfo) -> bool {
    let Some(origin) = field_lines_as_written(&request.headers, "origin")
        .into_iter()
        .next()
    else {
        return false;
    };
    let mode = field_lines_as_written(&request.headers, "sec-fetch-mode")
        .into_iter()
        .next();
    if mode
        .as_deref()
        .and_then(item_bare)
        .is_some_and(|mode| matches!(mode, "navigate" | "no-cors" | "same-origin" | "websocket"))
    {
        return false;
    }
    !TargetOrigin::of(&request.uri, &request.headers)
        .is_some_and(|target| target.is_serialized_as(trim_ows(&origin)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    use crate::test_helpers::{make_headers_from_pairs, make_test_transaction};

    #[rstest]
    // No `Origin`: no "cors" request lacks one.
    #[case("https://api.example/data", &[], false)]
    // Cross-origin, and nothing says the mode: the check may run.
    #[case("https://api.example/data", &[("origin", "https://app.example")], true)]
    #[case("https://api.example/data", &[("origin", "https://app.example"), ("sec-fetch-mode", "cors")], true)]
    // A tainted origin after a cross-origin redirect is never the target's.
    #[case("https://api.example/data", &[("origin", "null")], true)]
    // The same host on another port or scheme is another origin.
    #[case("https://api.example/data", &[("origin", "https://api.example:8443")], true)]
    #[case("https://api.example/data", &[("origin", "http://api.example")], true)]
    // A mode other than "cors" is answered without the check.
    #[case("https://api.example/data", &[("origin", "https://app.example"), ("sec-fetch-mode", "navigate")], false)]
    #[case("https://api.example/data", &[("origin", "https://app.example"), ("sec-fetch-mode", "no-cors")], false)]
    #[case("https://api.example/data", &[("origin", "https://app.example"), ("sec-fetch-mode", "websocket")], false)]
    #[case("https://api.example/data", &[("origin", "https://app.example"), ("sec-fetch-mode", "same-origin")], false)]
    // The mode is the Item's bare item, and a parameter after it is the
    // Item's (RFC 9651 § 2.3); one that does not parse fails the field.
    #[case("https://api.example/data", &[("origin", "https://app.example"), ("sec-fetch-mode", "navigate;x=1")], false)]
    #[case("https://api.example/data", &[("origin", "https://app.example"), ("sec-fetch-mode", "no-cors;x=\"a, b\"")], false)]
    #[case("https://api.example/data", &[("origin", "https://app.example"), ("sec-fetch-mode", "navigate;X=1")], true)]
    // A value Fetch Metadata does not list states nothing.
    #[case("https://api.example/data", &[("origin", "https://app.example"), ("sec-fetch-mode", "CORS")], true)]
    // Same-origin, in each spelling of the target and of the `Origin`.
    #[case("https://api.example/data", &[("origin", "https://api.example")], false)]
    #[case("https://api.example:443/data", &[("origin", "https://api.example")], false)]
    #[case("https://api.example/data", &[("origin", "https://API.example:443")], false)]
    #[case("https://api.example/data", &[("origin", "https://api.example"), ("sec-fetch-mode", "cors")], false)]
    // Origin-form: the authority decides, its port read against the
    // `Origin`'s scheme.
    #[case("/data", &[("host", "api.example"), ("origin", "https://api.example")], false)]
    #[case("/data", &[("host", "api.example:443"), ("origin", "https://api.example")], false)]
    #[case("/data", &[("host", "api.example:8443"), ("origin", "https://api.example")], true)]
    #[case("/data", &[("host", "api.example"), ("origin", "https://app.example")], true)]
    fn may_the_cors_check_read_the_response(
        #[case] uri: &str,
        #[case] headers: &[(&str, &str)],
        #[case] expected: bool,
    ) {
        let mut tx = make_test_transaction();
        tx.request.uri = uri.into();
        tx.request.headers = make_headers_from_pairs(headers);
        assert_eq!(cors_check_may_read(&tx.request), expected);
    }
}
