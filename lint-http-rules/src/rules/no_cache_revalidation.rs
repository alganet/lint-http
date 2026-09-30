// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cache_control::{CACHE_CONTROL_NO_CACHE_IGNORED, RFC_9111_5_2_2_4};
use crate::violations::ViolationDef;

/// One entry: a response the unqualified directive said to revalidate,
/// reused without a conditional request.
static DECLARED: &[&ViolationDef] = &[&CACHE_CONTROL_NO_CACHE_IGNORED];

/// Ensure that responses marked `no-cache` are not reused without performing
/// a conditional revalidation when a validator is available.
///
/// The `no-cache` directive (RFC 9111 §5.2.2.4) permits a cache to store a
/// response but requires the cache to submit a request to the origin server and
/// successfully validate the stored entry before using it to satisfy a
/// subsequent request.  In practical terms this means that if a prior response
/// for the same resource included `Cache-Control: no-cache` and also contained
/// at least one validator (`ETag` or `Last-Modified`), then any later request
/// for that resource **should** include a corresponding conditional header
/// (`If-None-Match` or `If-Modified-Since`).  A bare unconditional request is
/// evidence that the client may have reused the cached entry without
/// revalidation.
///
/// This stateful rule scans the transaction history (which the engine already
/// scopes to the same client+URI) and locates the most recent response that the
/// request now presented could have been served from at all (§4), then asks
/// whether that one carried a `no-cache` directive — § 4 has a cache use the
/// most recent suitable stored response, so an earlier `no-cache` one behind a
/// newer entry is not the entry the request met. Served from means: the same
/// method, or a `HEAD` against a stored `GET`, and only a method with caching
/// semantics leaves a stored response behind in the first place.  A cache
/// satisfies neither an `OPTIONS` nor a `TRACE` from a stored `GET`, and stores
/// no response to either of them to reuse against itself, so on those there is
/// no entry and no reuse to report.  If that response also provided a validator
/// and the current request is unconditional, the rule emits a violation.
///
/// Only the unqualified form is enforced: the qualified `no-cache="field"` form
/// lets a cache reuse the response while revalidating or excluding just the
/// listed fields, so it is not flagged.
///
/// The check is intentionally conservative: it does **not** attempt to
/// distinguish between a cache reuse and a normal fresh fetch, and it does not
/// inspect request-side `Cache-Control: no-cache` clauses.  The presence of a
/// validator is required so that the rule does not warn on responses that
/// could not possibly be revalidated.
pub struct NoCacheRevalidation;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9111_4_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("4.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-4.3",
    note: "Validation (the conditional request that satisfies no-cache)",
};
const RFC_9110_9_2_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("9.2.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.3",
    note: "Methods and Caching (which methods leave a stored response behind at all)",
};
const RFC_9111_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("4"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-4",
    note:
        "Constructing Responses from Caches (which stored response may answer a presented request)",
};

impl RuleMeta for NoCacheRevalidation {
    fn id(&self) -> &'static str {
        "no_cache_revalidation"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Stateful no-cache revalidation")
    }

    fn description(&self) -> &'static str {
        "The `no-cache` cache-control directive (RFC 9111 §5.2.2.4) permits a cache to store a response, but it **must not** use that stored entry to satisfy a subsequent request without first validating it with the origin server.  In practice, caches are expected to issue a conditional request using a validator (usually an `ETag` or `Last-Modified` value) when they have one; if no validator is available the cache may perform an unconditional request, which still contacts the origin server.\n\nThis stateful rule reconstructs a small portion of cache state for the current client+resource by locating the most recent prior response that the request now presented was allowed to be answered from, and asking whether it included `Cache-Control: no-cache`: when more than one stored response suits, §4 has a cache use the most recent, so an earlier `no-cache` response behind a newer entry is not the one the request met. Allowed to be answered from (§4) means the same method, or a `HEAD` against a stored `GET`, presenting the same selecting header fields under the response's `Vary` (§4.1) — an entry stored for one variant could not have answered a request for another, so no validator was declined. A response no cache was allowed to keep at all is no entry either, whatever validator or directive it carries: §3 also asks that the status be final and that the response advertise a freshness lifetime, or be `public` or `private`, or have a status defined as heuristically cacheable — a `412` with an `ETag` satisfies none of those, and the search reads past it.  Only GET, HEAD and POST have caching semantics at all, so a response to an `OPTIONS` or a `TRACE` is no stored entry even against a later request of its own method, and a stored `GET` is no candidate for an `OPTIONS`, a `TRACE`, or an unsafe method — where nothing could have been reused there is no reuse to report. A stored `POST` answers nothing here: RFC 9110 §9.3.3 lets no later `POST` be served from it, and the `GET` or `HEAD` it may answer only where it carried a `Content-Location` equal to the target, which this pairing does not compare.  If that response also carried a validator and the current request is unconditional, the rule emits a warning. Unconditional here means carrying none of `If-None-Match`, `If-Modified-Since` or `If-Range`: the last is a third place to send the very entity tag the entry holds (RFC 9110 §13.1.5 writes `If-Range = entity-tag / HTTP-date`, and a client that has a tag must put that there rather than a date), so a client resuming a download has sent its validator and is not withholding one.  The presence of validators is required to avoid false alarms in cases where the entry could not possibly be revalidated.\n\nThe check deliberately ignores request-side `Cache-Control: no-cache` clauses and makes no attempt to calculate freshness; it simply tracks whether a conditional header was omitted.  Only the unqualified directive is enforced: a qualified `no-cache=\"field\"` response may be reused (revalidating only the named fields) and is not flagged.  **What this rule does not observe is the reuse itself.** §5.2.2.4 bars using a stored `no-cache` response *without forwarding it for validation*, and this implementation reads the seam between a client and an origin — a cache that had answered from its stored entry would have put nothing on that seam. Every request reaching this rule is one the cache declined to answer, so the forwarding the directive requires has happened, and §4.3 says a cache *can* use the conditional mechanism rather than that it must. The finding is therefore the narrower one the wire supports: a validator was held and not sent, costing a body where a `304` would have done. That is why it is a `warn` whose obligation is recorded as unstated — the `MUST NOT` is addressed to the cache, not to the client the finding names. **And the cost has to be one this exchange could have paid.** A `304` stands in for a `200` and for nothing else (RFC 9110 §15.4.5), so a request the origin refused — a `412`, a `400`, anything that never reached the representation — resent no body for a validator to have spared; and a `HEAD` answer carries no content at any status (RFC 9110 §9.3.2), so there too the precondition would have bought nothing. On those shapes the rule is silent, because the sentence would otherwise name a body that never crossed the wire. **And `no-store` beside it is answered first.** The two directives arrive together on more than half the responses that carry either — `no-cache, no-store, must-revalidate` is the line — and they say different things: `no-cache` forbids reuse without validation, while `no-store` (RFC 9111 §3, and §5.2.1.5 for the request's copy of it) forbids the storing that would have given the client something to validate. Where both are present nothing was stored, so the rule skips that response and looks past it for an entry an earlier exchange did leave. This rule complements `max_age_directive_valid` and `must_revalidate_enforced` by focussing on the specific behaviour mandated by the `no-cache` directive."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9111_5_2_2_4, RFC_9111_4_3, RFC_9110_9_2_3, RFC_9111_4]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// examines both the request and prior responses for the same
    /// client+resource (history is filtered by the engine accordingly).
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("— conditional request satisfies no-cache requirement"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: no-cache\n< ETag: \"v1\"\n\n# later:\n> GET /resource HTTP/1.1\n> Host: example.com\n> If-None-Match: \"v1\"    # conditional request used; no violation",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— no validator means unconditional request is acceptable"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: no-cache\n\n# client cannot compose a conditional request; unconditional fetch is fine\n> GET /resource HTTP/1.1\n> Host: example.com",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a method the stored entry could not have answered"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: no-cache\n< ETag: \"v1\"\n\n# later, a different method on the same resource:\n> OPTIONS /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 405 Method Not Allowed\n\n# no cache answers an OPTIONS from a stored GET, so nothing was reused",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— the validator sent, as If-Range"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: no-cache\n< ETag: \"v1\"\n< Accept-Ranges: bytes\n\n# later, the client resumes with the tag it was handed:\n> GET /resource HTTP/1.1\n> Host: example.com\n> Range: bytes=0-9\n> If-Range: \"v1\"\n\n< HTTP/1.1 200 OK\n< ETag: \"v2\"\n\n# If-Range carries the entity tag, so the client sent its validator; that\n# the tag no longer matches is why a whole representation came back",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a request the origin refused, so no body was resent"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: no-cache\n< ETag: \"v1\"\n\n# later, an If-Match the origin declines:\n> GET /resource HTTP/1.1\n> Host: example.com\n> If-Match: \"other\"\n\n< HTTP/1.1 412 Precondition Failed\n\n# the origin never reached the representation, so nothing was resent and\n# no 304 could have replaced what came back",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a HEAD, whose answer carries no content either way"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: no-cache\n< ETag: \"v1\"\n\n# later, the client asks for metadata only:\n> HEAD /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n\n# a HEAD response sends no content, so the validator would have spared\n# no body and there is no saving to report",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a no-cache entry's validator held back"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: no-cache\n< ETag: \"v1\"\n\n# later, client repeats request but omits validator\n> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: no-cache\n< ETag: \"v1\"\n\n# violation: the client held \"v1\" and forwarded without it, so the origin\n# resent the body where a 304 would have done",
            },
        ]
    }
}

impl Rule for NoCacheRevalidation {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            // The most recent past response this request could have been served
            // from; whether it carried no-cache is asked of it below. An entry
            // that was never a candidate was never reused: no cache answers an
            // OPTIONS or a TRACE from a stored GET, and neither leaves a stored
            // response behind to reuse against itself, so on those the origin
            // answered -- as the 405s such requests come back with attest.
            //
            // The method belongs in the search rather than after it, for the
            // reason its sibling found: asked only for the newest no-cache
            // response, this stops at a stored HEAD and calls it the entry a
            // GET reused, while the stored GET actually behind it goes
            // unreported.
            // cite(RFC 9111 § 4): "the request method associated with the stored response allows it to be used for the presented request"
            //
            // And an entry § 3 forbade storing is not one either. `no-cache`
            // and `no-store` arrive together on more than half the responses
            // that carry either — `no-cache, no-store, must-revalidate` is the
            // line — and the two say different things: the first forbids reuse
            // without validation, the second forbids the storing that would
            // give the client something to validate. Where both are present
            // this rule was reporting a client for not revalidating a response
            // it was never allowed to keep.
            // cite(RFC 9111 § 3): "A cache MUST NOT store a response to a request unless:"
            let (_, prev_resp) = history.responses().find(|(prev_tx, resp)| {
                crate::helpers::stored_response::storage_allowed(
                        &prev_tx.request.headers,
                        resp.status,
                        &resp.headers,
                    )
                    && crate::helpers::stored_response::method_allows(
                        &prev_tx.request.method,
                        &tx.request.method,
                    )
                    // And § 4's remaining condition: the request now presented
                    // selects the representation that response stored. An entry
                    // held under `Vary: Accept-Encoding` for a request that
                    // asked for nothing is no entry for one asking for gzip —
                    // its validator names the identity variant, which the gzip
                    // request could not have been answered with, so a client
                    // sending it unconditionally declined nothing.
                    // cite(RFC 9111 § 4): "request header fields nominated by the stored response (if any) match those presented (see Section 4.1)"
                    && crate::helpers::stored_response::selecting_fields_match(
                        &prev_tx.request.headers,
                        &resp.headers,
                        &tx.request.headers,
                    )
            })?;
            // The directive is asked of the entry the search found, and not
            // searched for: § 4 has a cache use the most recent suitable stored
            // response, so an earlier one carrying the directive, behind a
            // newer entry that does not, is not the entry this request met.
            // cite(RFC 9111 § 4): "When more than one suitable response is stored, a cache MUST use the most recent one (as determined by the Date header field)."
            if !header_has_no_cache(&prev_resp.headers) {
                return None;
            }

            // only warn if the original response supplied a validator; without one
            // there is no way to perform a conditional revalidation, so an
            // unconditional request may still be legitimate.
            let has_validator = prev_resp.headers.contains_key("etag")
                || prev_resp.headers.contains_key("last-modified");
            if !has_validator {
                return None;
            }

            // A conditional request (carrying a precondition header field) is the validation §5.2.2.4
            // requires; an unconditional one is evidence the entry may have been reused as-is.
            //
            // `If-Range` is here because the finding is about a validator the
            // client HELD AND DID NOT SEND, and § 13.1.5 is a third place to
            // send the very same one: its value *is* the entity tag, and a
            // client that has one is required to put that rather than a date
            // there. So a client resuming a download sends the tag it was
            // handed, and a reading that knows only the two names § 4.3.1 gives
            // a cache reports it for withholding what it just sent.
            // cite(RFC 9111 § 4.3.1): "It then updates that request with one or more precondition header fields."
            // cite(RFC 9110 § 13.1.5): "If-Range = entity-tag / HTTP-date"
            // cite(RFC 9110 § 13.1.5): "A client MUST NOT generate an If-Range header field containing an HTTP-date unless the client has no entity tag for the corresponding representation and the date is a strong validator in the sense defined by Section 8.8.2.2."
            let has_conditional = tx.request.headers.contains_key("if-none-match")
                || tx.request.headers.contains_key("if-modified-since")
                || tx.request.headers.contains_key("if-range");

            // The saving is the whole of what this entry still claims, so the
            // exchange has to be one that could have made it. A `304` stands in
            // for a `200` and for nothing else -- a request the origin refused
            // never reached the representation, so no body was resent and no
            // `304` could have replaced what came back. And a `HEAD` response
            // carries no content at any status, so there the validator would
            // have bought nothing either. On every other shape the sentence
            // below names a body that never crossed the wire.
            // cite(RFC 9110 § 15.4.5): "The 304 (Not Modified) status code indicates that a conditional GET or HEAD request has been received and would have resulted in a 200 (OK) response if it were not for the fact that the condition evaluated to false."
            // cite(RFC 9110 § 9.3.2): "The HEAD method is identical to GET except that the server MUST NOT send content in the response."
            // `!= "HEAD"` and not a case-folded compare: § 9.1 makes the method
            // token case-sensitive, and the search above already reads it that
            // way. A guard that folded here would answer a question its own
            // search had answered differently.
            // cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
            let a_304_would_have_spared_content =
                tx.response.as_ref().is_some_and(|resp| resp.status == 200)
                    && tx.request.method != "HEAD";

            // cite(RFC 9111 § 5.2.2.4): "The no-cache response directive, in its unqualified form (without an argument), indicates that the response MUST NOT be used to satisfy any other request without forwarding it for validation and receiving a successful response"
            if !has_conditional && a_304_would_have_spared_content {
                return Some(ctx.report_with(&CACHE_CONTROL_NO_CACHE_IGNORED, "An earlier response marked 'no-cache' carried a validator, and this request for it went out with no If-None-Match, If-Modified-Since or If-Range. The response may not be reused without forwarding for validation, and this request is that forwarding; sending the validator with it would have let the origin answer 304 instead of resending the body".into()));
            }

            None
        };
        Vec::from_iter(finding())
    }
}

/// Look for an unqualified `no-cache` directive in any Cache-Control field line.
///
/// Only the bare form forbids reuse without revalidation; the qualified form
/// lets a cache reuse the response, revalidating or excluding only the listed
/// fields, so it is not what this rule enforces.
// cite(RFC 9111 § 5.2.2.4): "The qualified form of the no-cache response directive, with an argument that lists one or more field names, indicates that a cache MAY use the response to satisfy a subsequent request"
fn header_has_no_cache(headers: &hyper::HeaderMap) -> bool {
    crate::helpers::cache_control::has_unqualified(headers, "no-cache")
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &NoCacheRevalidation;

#[cfg(test)]
mod tests {
    use super::*;

    /// The request now presented, together with the answer the entry's sentence
    /// assumes: a `200` that carried the representation a `304` would have
    /// spared. [`crate::test_helpers::make_test_transaction`] leaves the
    /// response `None`, and an exchange nothing answered resent no body, so a
    /// case expecting a finding has to say what came back. The cases expecting
    /// none say it too, so that the answer is never what makes them pass.
    fn presented_exchange() -> crate::http_transaction::HttpTransaction {
        crate::test_helpers::make_test_transaction_with_response(200, &[])
    }

    fn make_prev(headers: &[(&str, &str)]) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, headers);
        tx.request.method = "GET".to_string();
        tx
    }

    /// RFC 9111 § 4: a cache uses the most recent suitable stored response, so
    /// a newer entry carrying neither the directive nor a validator is the one
    /// the request met, and it held nothing to send. A response that stores
    /// nothing in between (an `OPTIONS`, a `412` with no lifetime) leaves the
    /// directive's entry the newest, and the finding stands.
    #[rstest::rstest]
    #[case::a_newer_entry_with_no_validator("GET", 200, &[("cache-control", "private")], false)]
    #[case::a_newer_entry_with_no_directive("GET", 200, &[("cache-control", "max-age=0"), ("etag", "\"w\"")], false)]
    #[case::an_options_between("OPTIONS", 204, &[], true)]
    #[case::an_unstorable_412_between("GET", 412, &[], true)]
    fn the_directive_is_read_off_the_newest_entry(
        #[case] method: &str,
        #[case] status: u16,
        #[case] between: &[(&str, &str)],
        #[case] expect_finding: bool,
    ) {
        let base = chrono::Utc::now();
        let mut first = make_prev(&[("cache-control", "no-cache"), ("etag", "\"v\"")]);
        first.timestamp = base;
        let mut between = crate::test_helpers::make_test_transaction_with_response(status, between);
        between.request.method = method.to_string();
        between.timestamp = base + chrono::Duration::seconds(1);
        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(5);
        tx.request.method = "GET".to_string();
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![between, first]);
        let v = crate::test_helpers::run_rule(
            &NoCacheRevalidation,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["no_cache_revalidation"]),
        );
        assert_eq!(v.is_some(), expect_finding, "{v:?}");
    }

    /// RFC 9111 § 4.1: the entry is stored for the variant the earlier request
    /// selected, so a later request that presents a different value for a
    /// field the response varies on is not reusing it, and declined nothing.
    /// The same value presented twice is the ordinary finding.
    #[rstest::rstest]
    #[case(None, None, true)]
    #[case(Some("gzip"), Some("gzip"), true)]
    #[case(None, Some("gzip"), false)]
    #[case(Some("gzip"), None, false)]
    #[case(Some("gzip"), Some("br"), false)]
    fn an_entry_stored_for_another_variant_is_not_reused(
        #[case] stored: Option<&str>,
        #[case] presented: Option<&str>,
        #[case] expect_finding: bool,
    ) {
        fn asked(e: Option<&str>) -> Vec<(&str, &str)> {
            e.map(|e| ("accept-encoding", e)).into_iter().collect()
        }
        let rule = NoCacheRevalidation;
        let mut prev = make_prev(&[
            ("cache-control", "no-cache"),
            ("etag", "\"v\""),
            ("vary", "Accept-Encoding"),
        ]);
        prev.request.headers = crate::test_helpers::make_headers_from_pairs(&asked(stored));
        let mut tx = presented_exchange();
        tx.request.method = "GET".to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&asked(presented));
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["no_cache_revalidation"]),
        );
        assert_eq!(v.is_some(), expect_finding, "{v:?}");
    }

    /// A `412` carrying the directive and an `ETag` is not an entry, because
    /// § 3's last term refuses it: no freshness, no `public` or `private`, and
    /// a status no cache may keep heuristically. The same response at 200 is.
    #[rstest::rstest]
    #[case(412, false)]
    #[case(200, true)]
    fn a_response_no_cache_could_keep_is_no_entry(
        #[case] status: u16,
        #[case] expect_finding: bool,
    ) {
        let rule = NoCacheRevalidation;
        let mut prev = make_prev(&[("cache-control", "no-cache"), ("etag", "\"v\"")]);
        prev.response.as_mut().expect("response").status = status;
        let mut tx = presented_exchange();
        tx.request.method = "GET".to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["no_cache_revalidation"]),
        );
        assert_eq!(v.is_some(), expect_finding, "{v:?}");
    }

    #[test]
    fn no_history_no_violation() {
        let rule = NoCacheRevalidation;
        let tx = presented_exchange();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["no_cache_revalidation"]),
        );
        assert!(v.is_none());
    }

    /// A stored `GET` marked `no-cache` answers a later `GET`, and a `HEAD` off
    /// the back of it, and nothing else. The methods below are the ones a cache
    /// never serves from that entry, so on them no entry was reused and the
    /// origin answered — which the 405s such requests come back with confirm.
    ///
    /// **`HEAD` is a `false` here for the other reason, and the two must not be
    /// read as one.** It is a pairing § 4 allows — the assertion below says so —
    /// and draws nothing because § 9.3.2 leaves no content in the answer, so the
    /// body this entry says a validator would have spared was never going to be
    /// sent.
    #[rstest::rstest]
    #[case("GET", true)]
    #[case("HEAD", false)]
    #[case("OPTIONS", false)]
    #[case("TRACE", false)]
    #[case("PUT", false)]
    #[case("DELETE", false)]
    #[case("POST", false)]
    fn only_a_method_the_stored_entry_could_answer_is_reuse(
        #[case] presented: &str,
        #[case] reports: bool,
    ) {
        let rule = NoCacheRevalidation;
        let prev = make_prev(&[("cache-control", "no-cache"), ("etag", "\"v\"")]);
        let mut tx = presented_exchange();
        tx.request.method = presented.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["no_cache_revalidation"]),
        );
        assert_eq!(v.is_some(), reports, "presented method {presented}");
        // The `HEAD` case above is silent because nothing was transferred, not
        // because § 4 refused the pairing. Were this to become false, that case
        // would keep passing for a reason its doc does not state.
        assert!(crate::helpers::stored_response::method_allows(
            "GET", "HEAD"
        ));
    }

    /// A stored `POST` is no entry: § 9.3.3 lets no `POST` be answered from
    /// it, and the `GET` it may answer needs a `Content-Location` equal to the
    /// target, which the pairing does not read. So neither request declined
    /// the validator the `POST`'s answer carried.
    #[rstest::rstest]
    #[case("POST")]
    #[case("GET")]
    fn a_stored_post_is_no_entry(#[case] presented: &str) {
        let mut prev = make_prev(&[("cache-control", "no-cache"), ("etag", "\"v\"")]);
        prev.request.method = "POST".to_string();
        let mut tx = presented_exchange();
        tx.request.method = presented.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &NoCacheRevalidation,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["no_cache_revalidation"]),
        );
        assert!(v.is_none(), "presented method {presented}: {v:?}");
    }

    /// The saving the entry names has to be one the exchange could have made.
    /// A `304` stands in for a `200` (§ 15.4.5) and a `HEAD` answer carries no
    /// content whatever its status (§ 9.3.2), so on every shape but a
    /// `GET`-like `200` the sentence would name a body that never crossed the
    /// wire. The stored entry, its validator and the missing precondition are
    /// identical across all of these.
    #[rstest::rstest]
    #[case("GET", Some(200), true)]
    #[case("HEAD", Some(200), false)]
    #[case("GET", Some(412), false)]
    #[case("GET", Some(400), false)]
    #[case("GET", Some(206), false)]
    #[case("GET", Some(304), false)]
    #[case("GET", None, false)]
    fn only_a_transfer_a_304_could_have_spared_is_reported(
        #[case] method: &str,
        #[case] answered: Option<u16>,
        #[case] reports: bool,
    ) {
        let rule = NoCacheRevalidation;
        let mut prev = make_prev(&[("cache-control", "no-cache"), ("etag", "\"v\"")]);
        prev.request.method = method.to_string();
        let mut tx = match answered {
            Some(status) => crate::test_helpers::make_test_transaction_with_response(status, &[]),
            None => crate::test_helpers::make_test_transaction(),
        };
        tx.request.method = method.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["no_cache_revalidation"]),
        );
        assert_eq!(
            v.is_some(),
            reports,
            "{method} answered {answered:?}: {v:?}"
        );
    }

    /// The entry says the client held a validator and sent none. § 13.1.5 is a
    /// third place to send the same entity tag, so a client resuming a download
    /// with the tag it was handed has sent it, whatever § 4.3.1 names.
    /// `If-Match` and `If-Unmodified-Since` are not on that list on purpose:
    /// they guard a request rather than offer the entry for revalidation, and a
    /// `200` to one of them is still a body a `304` could have replaced.
    #[rstest::rstest]
    #[case(&[], true)]
    #[case(&[("if-none-match", "\"v\"")], false)]
    #[case(&[("if-modified-since", "Sun, 06 Nov 1994 08:49:37 GMT")], false)]
    #[case(&[("range", "bytes=0-9"), ("if-range", "\"v\"")], false)]
    #[case(&[("if-match", "\"v\"")], true)]
    #[case(&[("if-unmodified-since", "Sun, 06 Nov 1994 08:49:37 GMT")], true)]
    fn a_validator_sent_as_if_range_is_a_validator_sent(
        #[case] asked: &[(&str, &str)],
        #[case] reports: bool,
    ) {
        let rule = NoCacheRevalidation;
        let base = chrono::Utc::now();
        let mut prev = make_prev(&[("cache-control", "no-cache"), ("etag", "\"v\"")]);
        prev.timestamp = base;
        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(5);
        tx.request.method = "GET".to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(asked);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["no_cache_revalidation"]),
        );
        assert_eq!(v.is_some(), reports, "{asked:?}: {v:?}");
    }

    /// The same method on both sides is still not reuse when that method stores
    /// nothing: an `OPTIONS` answered after an earlier `OPTIONS` had no entry
    /// behind it to be reused.
    #[rstest::rstest]
    #[case("OPTIONS")]
    #[case("TRACE")]
    fn a_method_that_stores_nothing_is_no_entry_even_against_itself(#[case] method: &str) {
        let rule = NoCacheRevalidation;
        let mut prev = make_prev(&[("cache-control", "no-cache"), ("etag", "\"v\"")]);
        prev.request.method = method.to_string();
        let mut tx = presented_exchange();
        tx.request.method = method.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["no_cache_revalidation"]),
        );
        assert!(v.is_none(), "stored and presented {method}");
    }

    /// A `no-cache` `GET` entry with a `no-cache` `HEAD` response in front of
    /// it. The `HEAD` is the newer match but is no candidate for a presented
    /// `GET`, and the entry that `GET` would have been served from is the one
    /// behind it — so the search has to look past the first match, not stop at
    /// it.
    #[test]
    fn a_newer_entry_this_request_could_not_use_does_not_hide_one_it_could() {
        let rule = NoCacheRevalidation;
        let marked: &[(&str, &str)] = &[("cache-control", "no-cache"), ("etag", "\"v\"")];
        let older_get = make_prev(marked);
        let mut newer_head = make_prev(marked);
        newer_head.request.method = "HEAD".to_string();

        let mut tx = presented_exchange();
        tx.request.method = "GET".to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        // newest first
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            newer_head, older_get,
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["no_cache_revalidation"]),
        );
        assert!(v.is_some());
    }

    #[test]
    fn no_cache_parsing_variants() {
        // basic case-insensitive match
        let mut headers = hyper::HeaderMap::new();
        headers.insert(
            "cache-control",
            hyper::header::HeaderValue::from_static("max-age=0, no-cache"),
        );
        assert!(header_has_no_cache(&headers));
        // different casing and extra whitespace
        let mut headers = hyper::HeaderMap::new();
        headers.insert(
            "cache-control",
            hyper::header::HeaderValue::from_static("  NO-CACHE  "),
        );
        assert!(header_has_no_cache(&headers));
        // semicolon as a separator, unqualified no-cache
        let mut headers = hyper::HeaderMap::new();
        headers.insert(
            "cache-control",
            hyper::header::HeaderValue::from_static("private; no-cache"),
        );
        assert!(header_has_no_cache(&headers));
        // qualified `no-cache="field"` is NOT the reuse-forbidding unqualified form
        let mut headers = hyper::HeaderMap::new();
        headers.insert(
            "cache-control",
            hyper::header::HeaderValue::from_static("private, no-cache=\"field\""),
        );
        assert!(!header_has_no_cache(&headers));
        // negative control: header present but no no-cache directive
        let mut headers = hyper::HeaderMap::new();
        headers.insert(
            "cache-control",
            hyper::header::HeaderValue::from_static("max-age=60, public"),
        );
        assert!(!header_has_no_cache(&headers));
    }

    #[test]
    fn qualified_no_cache_with_validator_not_flagged() {
        // A qualified `no-cache="field"` response MAY be reused (revalidating only the named
        // fields), so an unconditional follow-up must not be flagged (RFC 9111 §5.2.2.4).
        let rule = NoCacheRevalidation;
        let mut prev = make_prev(&[
            ("cache-control", "no-cache=\"Set-Cookie\""),
            ("etag", "\"a\""),
        ]);
        prev.request.uri = "/resource".to_string();
        prev.client = crate::test_helpers::make_test_client();
        let mut tx = presented_exchange();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["no_cache_revalidation"]),
        );
        assert!(v.is_none(), "qualified no-cache must not be flagged");
    }

    #[test]
    fn no_cache_unconditional_flagged() {
        let rule = NoCacheRevalidation;
        // `no-cache` responses without a validator should not trigger a
        // violation (see `no_validator_no_violation`), so include a validator
        // here to exercise the warning path.
        let mut prev = make_prev(&[("cache-control", "no-cache"), ("etag", "\"a\"")]);
        prev.request.uri = "/resource".to_string();
        prev.client = crate::test_helpers::make_test_client();
        let mut tx = presented_exchange();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["no_cache_revalidation"]),
        );
        // The entry an operator configures, and the level that says how far
        // the evidence reaches: an unconditional request crossing this seam is
        // the forwarding § 5.2.2.4 asks for, not the reuse it forbids, and
        // § 4.3 lets a cache use the conditional mechanism without requiring
        // it. So the finding is the unsent validator, at `warn`.
        let v = v.expect("a finding");
        assert_eq!(v.violation, "cache_control_no_cache_ignored");
        assert_eq!(v.severity, crate::lint::Severity::Warn);
        assert!(v.message.contains("no-cache"));
        // The claim the message may no longer make, pinned as a value that
        // stays true of the entry: nothing observed here was reused.
        assert!(!v.message.contains("reuse of"), "{}", v.message);
        assert!(v.message.contains("If-None-Match"), "{}", v.message);
    }

    #[test]
    fn conditional_after_no_cache_allowed() {
        let rule = NoCacheRevalidation;
        let mut prev = make_prev(&[("cache-control", "no-cache"), ("etag", "\"a\"")]);
        prev.request.uri = "/resource".to_string();
        prev.client = crate::test_helpers::make_test_client();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["no_cache_revalidation"]),
        )
        .is_none());
    }

    /// `no-cache` and `no-store` arrive together on more than half the
    /// responses that carry either, and they say different things: the first
    /// forbids reuse without validation, the second forbids the storing that
    /// would give the client something to validate with. Where both are
    /// present the client held nothing, so it declined nothing.
    #[rstest::rstest]
    #[case(&[("cache-control", "no-cache, no-store"), ("etag", "\"a\"")], &[])]
    #[case(&[("cache-control", "no-store, no-cache, must-revalidate"), ("etag", "\"a\"")], &[])]
    #[case(
        &[("cache-control", "no-cache"), ("etag", "\"a\"")],
        &[("cache-control", "no-store")]
    )]
    fn a_response_no_cache_stored_is_no_entry_to_revalidate(
        #[case] prev_response: &[(&str, &str)],
        #[case] prev_request: &[(&str, &str)],
    ) {
        let rule = NoCacheRevalidation;
        let mut prev = make_prev(prev_response);
        prev.request.uri = "/resource".to_string();
        prev.request.headers = crate::test_helpers::make_headers_from_pairs(prev_request);
        prev.client = crate::test_helpers::make_test_client();
        let mut tx = presented_exchange();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(
            crate::test_helpers::run_rule(
                &rule,
                &tx,
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "no_cache_revalidation"
                ]),
            )
            .is_none(),
            "no cache held this response, so no validator was withheld"
        );
    }

    /// A response no cache was allowed to keep does not unstore the entry an
    /// earlier exchange left, so the search looks past it rather than stopping.
    #[test]
    fn a_no_store_response_does_not_hide_the_entry_behind_it() {
        let rule = NoCacheRevalidation;
        let base = chrono::Utc::now();
        let mut older = make_prev(&[("cache-control", "no-cache"), ("etag", "\"a\"")]);
        older.request.uri = "/resource".to_string();
        older.client = crate::test_helpers::make_test_client();
        older.timestamp = base;
        let mut newer = make_prev(&[("cache-control", "no-cache, no-store"), ("etag", "\"b\"")]);
        newer.request.uri = "/resource".to_string();
        newer.client = crate::test_helpers::make_test_client();
        newer.timestamp = base + chrono::Duration::seconds(1);

        let mut tx = presented_exchange();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.timestamp = base + chrono::Duration::seconds(2);

        // newest first
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![newer, older]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["no_cache_revalidation"]),
        )
        .is_some());
    }

    #[test]
    fn no_validator_no_violation() {
        let rule = NoCacheRevalidation;
        let mut prev = make_prev(&[("cache-control", "no-cache")]);
        prev.request.uri = "/resource".to_string();
        prev.client = crate::test_helpers::make_test_client();
        let mut tx = presented_exchange();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["no_cache_revalidation"]),
        )
        .is_none());
    }

    #[test]
    fn validate_rules_with_valid_config() {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "no_cache_revalidation");
        // Enabling the rule with a valid config must pass validation.
        crate::rules::validate_rules(&cfg).unwrap();
        // Ensure the rule is registered in the global RULES registry.
        assert!(crate::rules::RULES
            .iter()
            .any(|rule| rule.id() == "no_cache_revalidation"));
    }
}
