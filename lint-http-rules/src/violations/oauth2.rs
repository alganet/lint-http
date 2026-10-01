// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! OAuth 2.0 defects — the authorization code flow's `state` parameter and the
//! binding it exists to make, and the token response's caching fields.
//!
//! **A subject about a query parameter rather than a field**, which is a first
//! for this catalogue: `state` travels in the authorization request's query
//! string and back in the redirect, and no HTTP field carries it. What makes it
//! a subject anyway is what an operator does with the report — the two ends of
//! one flow, configured together.
//!
//! **The basis is RFC 9700 § 2.1, which updates RFC 6749**, and it is worth
//! stating because both older readings mislead. § 4.1.1 lists `state` as
//! RECOMMENDED, and § 10.12 makes CSRF protection on the redirection URI a MUST
//! and names `state` as the SHOULD that meets it. RFC 9700 keeps the MUST and
//! names three ways to meet it: PKCE, an OpenID Connect `nonce`, and
//! "Otherwise" a `state` -- so a request carrying a `code_challenge`, or an
//! OpenID Connect request carrying a `nonce`, owes no `state`, and one carrying
//! neither owes it as a MUST.
//!
//! **A request object holds the parameters the query does not.** RFC 9101
//! passes them in a `request` JWT, RFC 9126 by a `request_uri`, and the
//! authorization server "MUST only use the parameters in the Request Object",
//! so a query beside one says nothing about which `state` was sent.
//!
//! **Every entry here is bounded by what a capture holds.** The correlation
//! entry looks back through this client's history for the request a callback
//! answers, so a capture that begins mid-flow has the callback and not the
//! request — which was a limit of the recording rather than a verdict, and
//! was the reason nothing in this subject outranked `warn`.
//!
//! **That limit was removed rather than tolerated, and the level moved with
//! it.** [`OAUTH2_CALLBACK_STATE_MISSING`] now requires the `response_type=code`
//! request in history before it says anything, so a capture beginning
//! mid-flow draws nothing instead of drawing a guess: the finding is only
//! ever made where the evidence for it is in hand, which is what lets it
//! rank at `error` on § 4.1.2's MUST. The request entry needs no history,
//! and ranks at `error` on RFC 9700's MUST; the correlation entry stays at
//! `warn`, having nothing binding the sender at all.
//!
//! **The token response is the one entry about a field**, and the one whose
//! evidence is a single message: § 5.1 binds the authorization server to what
//! it writes beside a token, and the token is in the same response. So
//! [`OAUTH2_TOKEN_NO_STORE_MISSING`] needs no history and ranks at `error` on
//! that section's MUST.
//
// cite(RFC 9700 § 2.1): "Clients MUST prevent Cross-Site Request Forgery (CSRF)."

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// The authorization request: what `response_type` must be, and the parameter
/// that carries the binding.
pub const RFC_6749_4_1_1: SpecRef = SpecRef {
    spec: "RFC 6749",
    section: Some("4.1.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1.1",
    note:
        "Authorization Request — response_type MUST be \"code\"; the state parameter is RECOMMENDED",
};

/// The authorization response: the code, and the exactness required of the
/// state echoed beside it.
pub const RFC_6749_4_1_2: SpecRef = SpecRef {
    spec: "RFC 6749",
    section: Some("4.1.2"),
    url: "https://www.rfc-editor.org/rfc/rfc6749.html#section-4.1.2",
    note: "Authorization Response — the callback carries the code, and echoes the exact state if the request had one",
};

/// The token response: its content, and the two caching fields the
/// authorization server MUST write beside it.
pub const RFC_6749_5_1: SpecRef = SpecRef {
    spec: "RFC 6749",
    section: Some("5.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6749.html#section-5.1",
    note: "Successful Response — the token parameters at the top level of a JSON object, and the authorization server's MUST to write `Cache-Control: no-store` and `Pragma: no-cache` on any response containing tokens",
};

/// Cross-site request forgery as RFC 6749 wrote it: the MUST, and `state` as
/// the SHOULD that meets it. RFC 9700 § 2.1 is the reading that binds now.
pub const RFC_6749_10_12: SpecRef = SpecRef {
    spec: "RFC 6749",
    section: Some("10.12"),
    url: "https://www.rfc-editor.org/rfc/rfc6749.html#section-10.12",
    note: "Cross-Site Request Forgery — the client MUST implement CSRF protection for its redirection URI and SHOULD use the state parameter for it",
};

/// Protecting redirect-based flows: the CSRF MUST kept, and the three bindings
/// that meet it -- PKCE, an OpenID Connect `nonce`, and otherwise `state`.
pub const RFC_9700_2_1: SpecRef = SpecRef {
    spec: "RFC 9700",
    section: Some("2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1",
    note: "Protecting Redirect-Based Flows — clients MUST prevent CSRF; PKCE or an OpenID Connect nonce may provide it, and otherwise a one-time CSRF token in state MUST be used (the basis for every entry in this subject)",
};

defects! {
    /// An authorization request with `response_type=code` and no usable
    /// `state`, and no other binding beside it: no PKCE `code_challenge`, no
    /// OpenID Connect `nonce`, and no request object holding the parameters
    /// the query does not show.
    ///
    /// **The client has started a flow it cannot later recognise.** Whatever
    /// comes back to the redirection URI will carry no value to match, so the
    /// binding RFC 9700 § 2.1 requires cannot be made afterwards by anyone.
    ///
    /// **Empty counts as absent, and the parameter's purpose is why**: an
    /// opaque value that is the empty string is one every attacker can also
    /// produce, so it distinguishes nothing.
    ///
    /// `_missing` and not `_empty`, which is a deliberate exception to the
    /// split this catalogue usually draws: the two senders are the same client
    /// making the same omission, and there is no separate repair for having
    /// written `state=` rather than nothing.
    ///
    /// `error`, on RFC 9700's "Otherwise": with neither of the other two
    /// bindings, a `state` MUST be used. It was `warn` on RFC 6749 § 10.12's
    /// SHOULD, which RFC 9700 updates.
    ///
    // cite(RFC 9700 § 2.1): "Otherwise, one-time use CSRF tokens carried in the state parameter that are securely bound to the user agent MUST be used for CSRF protection (see Section 4.7.1)."
    OAUTH2_REQUEST_STATE_MISSING = {
        id: "oauth2_request_state_missing",
        title: "An authorization request carries no state to bind against",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_9700_2_1],
        strength: Strength::Must,
    }
    /// A callback carrying an authorization `code` and no usable `state`.
    ///
    /// **The mirror of [`OAUTH2_REQUEST_STATE_MISSING`], and two entries
    /// because the parties are two.** There a client omitted the value at the
    /// start of the flow; here a value arrives at the redirection URI with
    /// nothing to check, which is what an attacker's forged callback looks like
    /// from the outside. An operator chasing the first reads the client's
    /// authorization request builder, and one chasing this reads what the
    /// authorization server sent back.
    ///
    /// **Owed only where the request sent one**, which is § 4.1.2's own
    /// condition: a callback answering a request that relied on PKCE or a
    /// `nonce`, or passed its `state` in a request object, is not reported.
    ///
    // cite(RFC 6749 § 4.1.2): "REQUIRED if the "state" parameter was present in the client authorization request.  The exact value received from the client."
    OAUTH2_CALLBACK_STATE_MISSING = {
        id: "oauth2_callback_state_missing",
        title: "An authorization callback carries a code and no state",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_6749_4_1_2],
        strength: Strength::Must,
    }

    /// A callback whose `state` matches no authorization request this client
    /// was seen to make.
    ///
    /// **`_conflicting` because the sentence is about exactness.** § 4.1.2 asks
    /// for the exact value received from the client, so a callback and the
    /// request it claims to answer are two things that must agree — and here
    /// there is no request they agree on. It is not `_unsolicited`: that ending
    /// is for a message answering a question nobody asked, and the question was
    /// asked, by somebody.
    ///
    /// **Exact is the value, not its spelling.** Both messages carry it
    /// form-encoded, and an authorization server re-encodes what it echoes, so
    /// `%2F` and `%2f`, or `+` and `%20`, are one value and compared decoded.
    ///
    /// **The strongest evidence in this subject and still `warn`**, because the
    /// evidence is a *reconstruction*: the correlation walks this client's
    /// captured history, so a recording that begins after the authorization
    /// request produces this finding about a flow that was entirely correct.
    /// The limit is the capture's and the entry does not pretend otherwise.
    ///
    // cite(RFC 6749 § 4.1.1): "RECOMMENDED.  An opaque value used by the client to maintain state between the request and callback."
    OAUTH2_STATE_CONFLICTING = {
        id: "oauth2_state_conflicting",
        title: "A callback's state matches no request that was seen",
        message: "",
        default_severity: Severity::Warn,
        spec: &[RFC_6749_4_1_1],
        strength: Strength::Unstated,
    }

    /// A response carrying an OAuth 2.0 access token whose `Cache-Control`
    /// holds no `no-store`: the field absent, or present with other directives.
    ///
    /// **The token is a bearer credential, and `no-store` is the one directive
    /// that keeps it out of every cache.** Without it a response that is
    /// otherwise storable -- a `max-age`, a `public` -- can leave the token
    /// with a cache that hands it to the next client asking. § 5.1 asks for the
    /// directive whatever else the response says, so a response that is not
    /// storable today still draws the finding: the MUST is about what the
    /// server writes.
    ///
    /// **One half of the sentence.** The same MUST asks for `Pragma: no-cache`,
    /// which RFC 9111 § 5.4 deprecates and never defined for a response; no
    /// entry reports its absence, and `pragma_obsolete` declines it where it is
    /// written on a token response.
    ///
    /// **What a token response is, is read from the content**: a JSON object
    /// carrying `access_token` and `token_type`, the two members § 5.1 makes
    /// REQUIRED. A body the capture cannot read that way is not reported.
    ///
    /// `error`, on § 5.1's MUST.
    ///
    // cite(RFC 6749 § 5.1): "The authorization server MUST include the HTTP "Cache-Control" response header field [RFC2616] with a value of "no-store" in any response containing tokens, credentials, or other sensitive information, as well as the "Pragma" response header field [RFC2616] with a value of "no-cache"."
    OAUTH2_TOKEN_NO_STORE_MISSING = {
        id: "oauth2_token_no_store_missing",
        title: "A token response does not forbid caches to store it",
        message: "",
        default_severity: Severity::Error,
        spec: &[RFC_6749_5_1],
        strength: Strength::Must,
    }
}
