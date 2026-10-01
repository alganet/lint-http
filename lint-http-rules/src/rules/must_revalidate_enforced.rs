// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cache_control::{CACHE_CONTROL_MUST_REVALIDATE_IGNORED, RFC_9111_5_2_2_2};
use crate::violations::ViolationDef;

/// One entry: a stale response the directive said to validate first,
/// reused without a validator.
static DECLARED: &[&ViolationDef] = &[&CACHE_CONTROL_MUST_REVALIDATE_IGNORED];

/// Ensure that responses containing the `must-revalidate` cache directive are
/// never reused once they are stale without first performing revalidation.
///
/// The `must-revalidate` directive (RFC 9111 §5.2.2.2) instructs caches that
/// once a stored response becomes stale it **must not** be served to satisfy a
/// request unless the entry has been successfully revalidated with the origin
/// server.  In practice this means that, for any prior response bearing
/// `Cache-Control: must-revalidate`, a subsequent request for the same
/// resource should include a conditional header (`If-None-Match` or
/// `If-Modified-Since`) if the response would be stale at the time the request
/// is made.  If the cached entry carried no validator then the cache has no way
/// to revalidate; our lint rules therefore do not flag that situation.
///
/// This rule examines the history for the given client+resource and locates the
/// most recent response that the request now presented could have been answered
/// from at all, then asks whether it contained a `must-revalidate` directive —
/// § 4 has a cache use the most recent suitable stored response, so an earlier
/// one carrying the directive behind a newer entry is not the entry the request
/// met. Could have been answered from means (§4): the same method, or a `HEAD`
/// against a stored `GET`, and only a method with caching semantics leaves a
/// stored response behind in the first place.  A cache satisfies neither an
/// `OPTIONS` nor a `TRACE` from a stored `GET`, and stores no response to
/// either of them to reuse against itself, so on those there is no entry and no
/// reuse to report.  It then computes an estimated "age" for that response
/// (using the `Age` header and elapsed time) and compares it against whatever
/// explicit freshness lifetime the response advertised.  The lifetime is
/// derived first from a `max-age=<seconds>` directive (if present) and
/// otherwise from an `Expires` header.  Responses that provide neither value
/// are considered immediately stale, as per the specification's guidance for
/// entries lacking explicit freshness information.  If the calculated age
/// exceeds the freshness lifetime *and* the current request is unconditional, a
/// violation is emitted.  If a validator (ETag or Last-Modified) was never seen
/// on the original response, the rule does not warn, because there is nothing
/// the client could have done to revalidate.
pub struct MustRevalidateEnforced;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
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
const RFC_9111_4_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("4.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-4.2",
    note: "Freshness (a response is stale once its age reaches its freshness lifetime)",
};
const RFC_9111_4_2_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("4.2.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-4.2.3",
    note: "Calculating Age (the response age this rule estimates)",
};
const RFC_9111_4_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("4.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-4.3",
    note: "Validation (revalidating a stale entry before reuse)",
};

impl RuleMeta for MustRevalidateEnforced {
    fn id(&self) -> &'static str {
        "must_revalidate_enforced"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Stateful must-revalidate enforcement")
    }

    fn description(&self) -> &'static str {
        "The `must-revalidate` cache-control directive (RFC 9111 §5.2.2.2) tells caches that once a stored response becomes stale it **must not** be used to satisfy subsequent requests unless the entry has been successfully revalidated with the origin server.  Serving a stale value without revalidation can expose clients to outdated or incorrect data.\n\nThis rule reconstructs a small piece of cache state for a given client+resource by locating the most recent prior response that the request now presented was allowed to be answered from, and asking whether it included `Cache-Control: must-revalidate`: when more than one stored response suits, §4 has a cache use the most recent, so an earlier one carrying the directive behind a newer entry is not the one the request met. Allowed to be answered from (§4) means the same method, or a `HEAD` against a stored `GET`, presenting the same selecting header fields under the response's `Vary` (§4.1) — an entry stored for one variant could not have answered a request for another, so no validator was declined. A response no cache was allowed to keep at all is no entry either, whatever validator or directive it carries: §3 also asks that the status be final and that the response advertise a freshness lifetime, or be `public` or `private`, or have a status defined as heuristically cacheable — a `412` with an `ETag` satisfies none of those, and the search reads past it.  Only GET, HEAD and POST have caching semantics at all, so a response to an `OPTIONS` or a `TRACE` is no stored entry even against a later request of its own method.  A stored `GET` is likewise no candidate for an `OPTIONS`, a `TRACE`, or an unsafe method, and where nothing could have been reused there is no reuse to report. A stored `POST` answers nothing here: RFC 9110 §9.3.3 lets no later `POST` be served from it, and the `GET` or `HEAD` it may answer only where it carried a `Content-Location` equal to the target, which this pairing does not compare.  It estimates the age of that entry as RFC 9111 §4.2.3 does with what a capture carries: the larger of its `Age` and the apparent age its `Date` gives against the moment it arrived, plus the time elapsed since. The advertised freshness lifetime is taken from a `max-age` directive, if present, or else from an `Expires` header; replies that provide neither are considered immediately stale.  If the computed age exceeds or **equals** the freshness lifetime (a zero lifetime is therefore immediately stale) *and* the current request is unconditional and the original response carried a validator, the rule raises a warning. Unconditional here means carrying none of `If-None-Match`, `If-Modified-Since` or `If-Range`: the last is a third place to send the very entity tag the entry holds (RFC 9110 §13.1.5 writes `If-Range = entity-tag / HTTP-date`, and a client that has a tag must put that there rather than a date), so a client resuming a download has sent its validator and is not withholding one.  Directive names in `Cache-Control` are parsed case-insensitively, so `Max-Age` or `MAX-AGE` are treated the same as the canonical lowercase form.  Clients that lack validators are not flagged because they have no way to revalidate.\n\n**The reuse the directive forbids is not what this reads.** §5.2.2.2 binds a cache, and this implementation watches the wire between a client and an origin: had the client's cache reused the stale entry, no request would have crossed it. Every finding here therefore sits on a request the cache did *not* satisfy — the directive honoured — and what it reports is the narrower fact the wire carries, that a validator the client held went unsent and a full body came back where a `304` would have served. The level follows: a `warn` whose obligation is unstated, because the `MUST NOT` binds the cache and not the client the finding names. **And the saving has to be one this exchange could have made.** A `304` stands in for a `200` and for nothing else (RFC 9110 §15.4.5), so a request the origin refused — a `412`, a `400`, anything that never reached the representation — resent no body for a validator to have spared; and a `HEAD` answer carries no content at any status (RFC 9110 §9.3.2), so there too the precondition would have bought nothing. On those shapes the rule is silent, because the sentence would otherwise name a body that never crossed the wire. **And § 3 comes before § 4.** A prior response carrying `no-store` is one no cache was permitted to store, so there is no entry for the later request to have reused and no validator the client could have sent; the search skips such a response rather than stopping at it, because an entry an earlier exchange left is still stored. The directive on the earlier request has the same effect (RFC 9111 §5.2.1.5). `no-cache, no-store, must-revalidate` is one of the commonest `Cache-Control` lines on the web, and while it drew this finding there was no request a client could make that drew nothing: sending the validator instead draws `cache_control_no_store_ignored`.\n\nThis stateful check complements the existing `max_age_directive_valid` rule by covering situations where `must-revalidate` is present but no explicit `max-age` is provided (stale data is prohibited immediately), and by emphasising the intent of the `must-revalidate` directive when both rules are enabled."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9111_5_2_2_2,
            RFC_9110_9_2_3,
            RFC_9111_4,
            RFC_9111_4_2,
            RFC_9111_4_2_3,
            RFC_9111_4_3,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// we need to inspect both the request and prior responses
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("— fresh entry reused without conditional headers"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=60, must-revalidate\n\n# thirty seconds later the cache is still fresh and may satisfy a request\n# without conditional headers.  The linter does not observe a violation.",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— stale entry revalidated"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=1, must-revalidate\n< ETag: \"v1\"\n\n# later, after expiry:\n> GET /resource HTTP/1.1\n> Host: example.com\n> If-None-Match: \"v1\"    # conditional request used",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— must-revalidate with no freshness never reused"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: must-revalidate\n< ETag: \"v2\"\n\n# client must revalidate on every request; a conditional request is fine\n> GET /resource HTTP/1.1\n> Host: example.com\n> If-None-Match: \"v2\"",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a method the stored entry could not have answered"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=1, must-revalidate\n< ETag: \"v1\"\n\n# later, after expiry, a different method on the same resource:\n> OPTIONS /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 405 Method Not Allowed\n\n# no cache answers an OPTIONS from a stored GET, so nothing was reused",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— the validator sent, as If-Range"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=1, must-revalidate\n< ETag: \"v1\"\n< Accept-Ranges: bytes\n\n# later, the client resumes with the tag it was handed:\n> GET /resource HTTP/1.1\n> Host: example.com\n> Range: bytes=0-9\n> If-Range: \"v1\"\n\n< HTTP/1.1 200 OK\n< ETag: \"v2\"\n\n# If-Range carries the entity tag, so the client sent its validator; that\n# the tag no longer matches is why a whole representation came back",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a request the origin refused, so no body was resent"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=1, must-revalidate\n< ETag: \"v1\"\n\n# later, after expiry, an If-Match the origin declines:\n> GET /resource HTTP/1.1\n> Host: example.com\n> If-Match: \"other\"\n\n< HTTP/1.1 412 Precondition Failed\n\n# the origin never reached the representation, so nothing was resent and\n# no 304 could have replaced what came back",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a HEAD, whose answer carries no content either way"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=1, must-revalidate\n< ETag: \"v1\"\n\n# later, after expiry, the client asks for metadata only:\n> HEAD /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n\n# a HEAD response sends no content, so the validator would have spared\n# no body and there is no saving to report",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a stale entry's validator held back"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=1, must-revalidate\n< ETag: \"v1\"\n\n# several seconds later the client fetches again but omits validators\n> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=1, must-revalidate\n< ETag: \"v1\"\n\n# violation: the client held \"v1\" for a stale must-revalidate entry and\n# asked again without it, so a full body came back where a 304 would have done",
            },
        ]
    }
}

impl Rule for MustRevalidateEnforced {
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
            // from; whether it carried must-revalidate is asked of it below.
            // Staleness only matters for an entry that was a candidate at all:
            // no cache answers an OPTIONS or a TRACE from a stored GET, so on
            // those nothing was reused and the origin answered -- as the 405s
            // such requests come back with attest.
            //
            // The method belongs in the search, not after it. Asked only for the
            // newest must-revalidate response, this took a stored HEAD as the entry
            // a GET had reused, and a GET that really had a stale GET entry behind
            // it went unreported because a HEAD sat in front of it.
            // cite(RFC 9111 § 4): "the request method associated with the stored response allows it to be used for the presented request"
            //
            // And § 3 comes before § 4: a response carrying `no-store` is one
            // no cache was permitted to hold, so there is no entry for this
            // request to have reused and no validator the client could have
            // sent. `no-cache, no-store, must-revalidate` is one of the
            // commonest `Cache-Control` lines there is, and on every response
            // spelling it this rule was naming a repair the client had no way
            // to make — while `cache_control_no_store_ignored` reports the
            // client that keeps the validator and sends it, leaving no request
            // that draws nothing. The search skips such a response rather than
            // stopping at it: a stored entry from an earlier exchange is still
            // stored, and one the origin refused to let a cache keep does not
            // unstore it.
            // cite(RFC 9111 § 3): "A cache MUST NOT store a response to a request unless:"
            let (prev_tx, prev_resp) = history.responses().find(|(prev_tx, resp)| {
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
            if !header_has_must_revalidate(&prev_resp.headers) {
                return None;
            }

            // Freshness lifetime advertised by the response. The helper owns the §4.2.1
            // derivation (max-age wins, else Expires − Date), returning zero when no explicit
            // lifetime is available.
            let freshness_lifetime = crate::helpers::cache_control::compute_freshness_lifetime(
                &prev_resp.headers,
                prev_tx.timestamp,
            );

            // § 4.2.3's age: the larger of the stated `Age` and the apparent age
            // `Date` gives on arrival, plus the time since spent in our record;
            // the helper owns that estimate and what it leaves out.
            let current_age = crate::helpers::cache_control::estimated_age(
                &prev_resp.headers,
                prev_tx.timestamp,
                tx.timestamp,
            );

            // A conditional request (carrying a precondition header field) is how a client
            // revalidates — the "successfully validated by the origin" that §5.2.2.2 requires.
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

            // A response is stale once its age reaches its freshness lifetime. §4.2's normative
            // calculation is `response_is_fresh = (freshness_lifetime > current_age)` (a sourcecode
            // block, not machine-citeable), so stale is `>=` — which also makes a zero lifetime
            // (max-age=0 or no explicit freshness) immediately stale.
            // cite(RFC 9111 § 4.2): "A "fresh" response is one whose age has not yet exceeded its freshness lifetime. Conversely, a "stale" response is one where it has."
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

            if current_age >= freshness_lifetime
                && !has_conditional
                && a_304_would_have_spared_content
            {
                // warn only if there was a validator on the original response
                let has_validator = prev_resp.headers.contains_key("etag")
                    || prev_resp.headers.contains_key("last-modified");
                // cite(RFC 9111 § 5.2.2.2): "The must-revalidate response directive indicates that once the response has become stale, a cache MUST NOT reuse that response to satisfy another request until it has been successfully validated by the origin, as defined by Section 4.3."
                if has_validator {
                    return Some(ctx.report_with(&CACHE_CONTROL_MUST_REVALIDATE_IGNORED, format!(
                            "Stored response carrying 'must-revalidate' is stale (age {} >= freshness {}) and held a validator, but this request for it went out with no If-None-Match, If-Modified-Since or If-Range. Forwarding the request is what the directive asks for; a conditional one would have let the origin answer 304 instead of resending the body",
                            current_age, freshness_lifetime
                        )));
                }
            }

            None
        };
        Vec::from_iter(finding())
    }
}

/// Helper to detect presence of a must-revalidate directive in Cache-Control
/// headers. The directive takes no argument, so the bare form is the only form.
fn header_has_must_revalidate(headers: &hyper::HeaderMap) -> bool {
    crate::helpers::cache_control::has_unqualified(headers, "must-revalidate")
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &MustRevalidateEnforced;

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

    fn make_prev(
        status: u16,
        headers: &[(&str, &str)],
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, headers);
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
        let mut first = make_prev(
            200,
            &[
                ("cache-control", "no-cache, must-revalidate"),
                ("etag", "\"v\""),
            ],
        );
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
            &MustRevalidateEnforced,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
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
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut prev = make_prev(
            200,
            &[
                ("cache-control", "no-cache, must-revalidate"),
                ("etag", "\"v\""),
                ("vary", "Accept-Encoding"),
            ],
        );
        prev.timestamp = base;
        prev.request.headers = crate::test_helpers::make_headers_from_pairs(&asked(stored));
        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(5);
        tx.request.method = "GET".to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&asked(presented));
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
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
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut prev = make_prev(
            status,
            &[
                ("cache-control", "no-cache, must-revalidate"),
                ("etag", "\"v\""),
            ],
        );
        prev.timestamp = base;
        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(5);
        tx.request.method = "GET".to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        assert_eq!(v.is_some(), expect_finding, "{v:?}");
    }

    #[test]
    fn no_history_no_violation() {
        let rule = MustRevalidateEnforced;
        let tx = presented_exchange();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn unrelated_history_ignored() {
        let rule = MustRevalidateEnforced;
        let prev = make_prev(200, &[("cache-control", "max-age=60")]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let tx = presented_exchange();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn header_has_must_revalidate_variations() {
        let mut hm = hyper::HeaderMap::new();
        // no header -> false
        assert!(!header_has_must_revalidate(&hm));
        hm.insert("cache-control", "must-revalidate".parse().unwrap());
        assert!(header_has_must_revalidate(&hm));
        // case insensitivity
        hm.clear();
        hm.insert("cache-control", "MuSt-ReVaLiDaTe".parse().unwrap());
        assert!(header_has_must_revalidate(&hm));
        // comma separation
        hm.clear();
        hm.insert(
            "cache-control",
            "public, must-revalidate, max-age=0".parse().unwrap(),
        );
        assert!(header_has_must_revalidate(&hm));
        // semicolon separation
        hm.clear();
        hm.insert(
            "cache-control",
            "max-age=0;must-revalidate".parse().unwrap(),
        );
        assert!(header_has_must_revalidate(&hm));
        // absence
        hm.clear();
        hm.insert("cache-control", "max-age=60".parse().unwrap());
        assert!(!header_has_must_revalidate(&hm));
    }

    #[test]
    fn age_header_and_elapsed_handling() {
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut prev = make_prev(
            200,
            &[
                ("cache-control", "must-revalidate, max-age=0"),
                ("age", "5"),
            ],
        );
        prev.timestamp = base;
        let mut tx = presented_exchange();
        // set timestamp earlier to test clamp
        tx.timestamp = base - chrono::Duration::seconds(10);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        // current_age should equal age header (5) not negative elapsed
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        // freshness zero and no validator -> no violation
        assert!(v.is_none());
    }

    #[test]
    fn age_header_contributes_to_violation() {
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        // prev has validator and age 10, max-age 5, so stale
        let mut prev = make_prev(
            200,
            &[
                ("cache-control", "must-revalidate, max-age=5"),
                ("etag", "\"v\""),
            ],
        );
        prev.timestamp = base;
        // inject age header into response
        prev.response
            .as_mut()
            .unwrap()
            .headers
            .insert("age", hyper::header::HeaderValue::from_static("10"));
        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(1);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![prev.clone()]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        // The entry an operator configures, and the level that says how far
        // the evidence reaches: a request arriving on this seam is one the
        // client's cache did *not* answer, so the reuse § 5.2.2.2 forbids is
        // the one event that cannot be witnessed here. What is left is the
        // unsent validator, which is a `warn` and not a broken `MUST`.
        let v = v.expect("a finding");
        assert_eq!(v.violation, "cache_control_must_revalidate_ignored");
        assert_eq!(v.severity, crate::lint::Severity::Warn);
        // The claim the message may no longer make, pinned as a value that
        // stays true of the entry: nothing observed here was reused.
        assert!(!v.message.contains("reused"), "{}", v.message);
        assert!(v.message.contains("If-None-Match"), "{}", v.message);
    }

    #[test]
    fn invalid_age_header_treated_as_age_zero() {
        // with the >= comparison an unparseable Age header (treated as zero)
        // combined with a zero freshness lifetime should now be considered
        // stale when a validator is present.
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut prev = make_prev(
            200,
            &[
                ("cache-control", "must-revalidate, max-age=0"),
                ("etag", "\"v\""),
            ],
        );
        prev.timestamp = base;
        // invalid age in response
        prev.response
            .as_mut()
            .unwrap()
            .headers
            .insert("age", hyper::header::HeaderValue::from_static("bad"));
        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(1);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        assert!(v.is_some(), "equal age should now be treated as stale");
    }

    #[test]
    fn must_revalidate_with_validator_no_conditional_reports() {
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut prev = make_prev(
            200,
            &[("cache-control", "must-revalidate"), ("etag", "\"v\"")],
        );
        prev.timestamp = base;
        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(5);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        assert!(v.is_some());
    }

    #[test]
    fn must_revalidate_without_validator_no_violation() {
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        // previous response has must-revalidate but no validator at all
        let mut prev = make_prev(200, &[("cache-control", "must-revalidate")]);
        prev.timestamp = base;
        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(5);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn fresh_entity_with_max_age_ok() {
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut prev = make_prev(
            200,
            &[
                ("cache-control", "max-age=60, must-revalidate"),
                ("etag", "\"v\""),
            ],
        );
        prev.timestamp = base;
        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(10);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn stale_entity_with_max_age_warns() {
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut prev = make_prev(
            200,
            &[
                ("cache-control", "max-age=1, must-revalidate"),
                ("etag", "\"v\""),
            ],
        );
        prev.timestamp = base;
        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(5);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        assert!(v.is_some());
    }

    /// The stored entry is a stale `GET` response carrying `must-revalidate` and
    /// a validator — everything the rule needs except a request the entry could
    /// have answered. Only the method varies, and it decides the verdict on its
    /// own.
    ///
    /// **`HEAD` is a `false` here for the other reason, and the two must not be
    /// read as one.** An `OPTIONS` or a `TRACE` reused no entry: § 4 refuses the
    /// pairing, and [`crate::helpers::stored_response::method_allows`] is where
    /// that is decided. A `HEAD` *is* a pairing § 4 allows — the assertion below
    /// says so — and draws nothing because § 9.3.2 leaves no content in the
    /// answer, so the body this entry says a validator would have spared was
    /// never going to be sent.
    #[rstest::rstest]
    #[case("GET", true)]
    #[case("HEAD", false)]
    #[case("OPTIONS", false)]
    #[case("TRACE", false)]
    #[case("POST", false)]
    #[case("PUT", false)]
    #[case("DELETE", false)]
    fn only_a_method_the_entry_could_answer_is_reuse(
        #[case] presented: &str,
        #[case] reports: bool,
    ) {
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut prev = make_prev(
            200,
            &[
                ("cache-control", "max-age=1, must-revalidate"),
                ("etag", "\"v\""),
            ],
        );
        prev.timestamp = base;
        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(5);
        tx.request.method = presented.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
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
        let base = chrono::Utc::now();
        let mut prev = make_prev(
            200,
            &[
                ("cache-control", "max-age=1, must-revalidate"),
                ("etag", "\"v\""),
            ],
        );
        prev.request.method = "POST".to_string();
        prev.timestamp = base;
        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(5);
        tx.request.method = presented.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &MustRevalidateEnforced,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        assert!(v.is_none(), "presented method {presented}: {v:?}");
    }

    /// The saving the entry names has to be one the exchange could have made.
    /// A `304` stands in for a `200` (§ 15.4.5) and a `HEAD` answer carries no
    /// content whatever its status (§ 9.3.2), so on every shape but a
    /// `GET`-like `200` the sentence would name a body that never crossed the
    /// wire. The stored entry, the staleness, the validator and the missing
    /// precondition are identical across all of these.
    #[rstest::rstest]
    #[case("GET", Some(200), true)]
    // Silent for the other reason: § 9.3.3 lets no `POST` be answered from a
    // stored one, so there was no entry to revalidate (`a_stored_post_is_no_entry`).
    #[case("POST", Some(200), false)]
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
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut prev = make_prev(
            200,
            &[
                ("cache-control", "max-age=1, must-revalidate"),
                ("etag", "\"v\""),
            ],
        );
        prev.timestamp = base;
        prev.request.method = method.to_string();
        let mut tx = match answered {
            Some(status) => crate::test_helpers::make_test_transaction_with_response(status, &[]),
            None => crate::test_helpers::make_test_transaction(),
        };
        tx.timestamp = base + chrono::Duration::seconds(5);
        tx.request.method = method.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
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
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut prev = make_prev(
            200,
            &[
                ("cache-control", "max-age=1, must-revalidate"),
                ("etag", "\"v\""),
            ],
        );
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
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        assert_eq!(v.is_some(), reports, "{asked:?}: {v:?}");
    }

    /// The same method on both sides is still not reuse when that method stores
    /// nothing: an `OPTIONS` answered after an earlier `OPTIONS` had no entry
    /// behind it to go stale.
    #[rstest::rstest]
    #[case("OPTIONS")]
    #[case("TRACE")]
    fn a_method_that_stores_nothing_is_no_entry_even_against_itself(#[case] method: &str) {
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut prev = make_prev(
            200,
            &[
                ("cache-control", "max-age=1, must-revalidate"),
                ("etag", "\"v\""),
            ],
        );
        prev.request.method = method.to_string();
        prev.timestamp = base;
        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(5);
        tx.request.method = method.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        assert!(v.is_none(), "stored and presented {method}");
    }

    /// A stale `GET` entry with a `HEAD` response in front of it. The `HEAD` is
    /// the newer must-revalidate response but is no candidate for a presented
    /// `GET`, and the entry the `GET` would have been served from is the one
    /// behind it — so the search has to look past the first match, not stop at it.
    #[test]
    fn a_newer_entry_this_request_could_not_use_does_not_hide_one_it_could() {
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let stale = &[
            ("cache-control", "max-age=1, must-revalidate"),
            ("etag", "\"v\""),
        ];
        let mut older_get = make_prev(200, stale);
        older_get.timestamp = base;
        let mut newer_head = make_prev(200, stale);
        newer_head.request.method = "HEAD".to_string();
        newer_head.timestamp = base + chrono::Duration::seconds(1);

        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(5);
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
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        assert!(v.is_some());
    }

    /// A response `no-store` kept out of every cache is no entry, however stale
    /// the arithmetic would make it.
    ///
    /// `no-cache, no-store, must-revalidate` is one of the commonest
    /// `Cache-Control` lines on the web, and on every response spelling it this
    /// rule named a repair the client could not make: the validator it is
    /// reported for withholding reached no store. The directive on the earlier
    /// *request* has the same effect, one section over.
    #[rstest::rstest]
    #[case(&[("cache-control", "max-age=1, must-revalidate, no-store"), ("etag", "\"v\"")], &[])]
    #[case(&[("cache-control", "no-store, no-cache, must-revalidate"), ("etag", "\"v\"")], &[])]
    #[case(
        &[("cache-control", "max-age=1, must-revalidate"), ("etag", "\"v\"")],
        &[("cache-control", "no-store")]
    )]
    fn a_response_no_cache_stored_is_no_entry_to_revalidate(
        #[case] prev_response: &[(&str, &str)],
        #[case] prev_request: &[(&str, &str)],
    ) {
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut prev = make_prev(200, prev_response);
        prev.timestamp = base;
        prev.request.headers = crate::test_helpers::make_headers_from_pairs(prev_request);

        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(5);
        tx.request.method = "GET".to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(
            crate::test_helpers::run_rule(
                &rule,
                &tx,
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "must_revalidate_enforced",
                ]),
            )
            .is_none(),
            "no cache held this response, so no validator was withheld"
        );
    }

    /// The boundary from the other side: take `no-store` out and the same
    /// exchange is reported exactly as before. The reading is about storage,
    /// not about a `Cache-Control` line being long.
    #[test]
    fn the_same_exchange_without_no_store_is_still_reported() {
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut prev = make_prev(
            200,
            &[
                ("cache-control", "no-cache, must-revalidate"),
                ("etag", "\"v\""),
            ],
        );
        prev.timestamp = base;
        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(5);
        tx.request.method = "GET".to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        )
        .expect("a finding");
        assert_eq!(v.violation, "cache_control_must_revalidate_ignored");
    }

    /// A response the origin refused to let a cache keep does not unstore the
    /// entry an earlier exchange left, so the search looks past it — the same
    /// reasoning the method filter above rests on.
    #[test]
    fn a_no_store_response_does_not_hide_the_entry_behind_it() {
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut older = make_prev(
            200,
            &[
                ("cache-control", "max-age=1, must-revalidate"),
                ("etag", "\"v\""),
            ],
        );
        older.timestamp = base;
        let mut newer = make_prev(
            200,
            &[
                ("cache-control", "must-revalidate, no-store"),
                ("etag", "\"w\""),
            ],
        );
        newer.timestamp = base + chrono::Duration::seconds(1);

        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(5);
        tx.request.method = "GET".to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        // newest first
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![newer, older]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        )
        .is_some());
    }

    #[test]
    fn stale_entity_revalidated_is_ok() {
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut prev = make_prev(
            200,
            &[
                ("cache-control", "max-age=1, must-revalidate"),
                ("etag", "\"v\""),
            ],
        );
        prev.timestamp = base;
        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(5);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v\"")]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn stale_entity_age_equal_warns() {
        // equality should count as stale under the new >= logic
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut prev = make_prev(
            200,
            &[
                ("cache-control", "max-age=5, must-revalidate"),
                ("etag", "\"v\""),
            ],
        );
        prev.timestamp = base;
        let mut tx = presented_exchange();
        tx.timestamp = base + chrono::Duration::seconds(5);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        assert!(v.is_some(), "equal age should be considered stale");
    }

    #[test]
    fn zero_max_age_with_validator_immediately_stale() {
        let rule = MustRevalidateEnforced;
        let base = chrono::Utc::now();
        let mut prev = make_prev(
            200,
            &[
                ("cache-control", "max-age=0, must-revalidate"),
                ("etag", "\"v\""),
            ],
        );
        prev.timestamp = base;
        let mut tx = presented_exchange();
        tx.timestamp = base; // no elapsed time
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        assert!(v.is_some(), "max-age=0 should be stale immediately");
    }

    #[test]
    fn conditional_before_stale_ok() {
        let rule = MustRevalidateEnforced;
        let ts = chrono::Utc::now();
        let prev = make_prev(
            200,
            &[
                ("cache-control", "max-age=60, must-revalidate"),
                ("etag", "\"v\""),
            ],
        );
        let mut tx = presented_exchange();
        tx.timestamp = ts + chrono::Duration::seconds(10);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v\"")]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "must_revalidate_enforced",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "must_revalidate_enforced");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
