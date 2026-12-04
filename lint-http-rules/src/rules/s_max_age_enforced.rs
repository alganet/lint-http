// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cache_control::{CACHE_CONTROL_S_MAXAGE_IGNORED, RFC_9111_5_2_2_10};
use crate::violations::ViolationDef;

/// One entry: a cache outside the directive's description using it anyway.
static DECLARED: &[&ViolationDef] = &[&CACHE_CONTROL_S_MAXAGE_IGNORED];

/// Ensure that `Cache-Control: s-maxage` is not treated as the freshness
/// lifetime by *private* clients or caches.
///
/// The `s-maxage` directive (RFC 9111 §5.2.2.10) only applies to shared caches and
/// overrides any `max-age`/`Expires` value in that context.  Private caches
/// should ignore `s-maxage` and rely on the regular freshness lifetime
/// (`max-age`/`Expires`) instead.  A private client that revalidates a resource
/// after the `s-maxage` interval but before the `max-age` interval is misusing
/// the directive and may generate unnecessary conditional requests.
///
/// This stateful rule inspects the most recent previous response for the same
/// client+resource that carried *both* an `s-maxage` and a larger `max-age`.
/// When the current request is conditional and the estimated age of the stored
/// response is **greater than or equal to** the `s-maxage` but still strictly
/// less than the `max-age`, a violation is emitted.  In other words, the
/// client revalidated based on `s-maxage` even though it should have treated
/// the entry as fresh until `max-age` expired.
pub struct SMaxAgeEnforced;

// The sections this rule names now live on the subject beside the entries that
// quote them, and are imported back for `specifications()`.

impl RuleMeta for SMaxAgeEnforced {
    fn id(&self) -> &'static str {
        "s_max_age_enforced"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Stateful s-maxage Enforcement")
    }

    fn description(&self) -> &'static str {
        "Responses that include a `Cache-Control: s-maxage=<seconds>` directive are intended to limit how long **shared** caches may consider the representation fresh.  Private caches (e.g. in a browser or single-client proxy) **must ignore** `s-maxage` and instead rely on the ordinary freshness lifetime (`max-age`, `Expires`, heuristics, etc.).  Misinterpreting `s-maxage` on the client side can lead to unnecessary conditional requests and wasted network traffic.\n\nThis rule watches a series of transactions from the same client and examines the most recent prior response for the same resource that the request now presented could have been answered from, and asks whether it carried both an `<s-maxage>` value and a larger `max-age`: when more than one stored response suits, §4 has a cache use the most recent, so an older one carrying them behind a newer entry is not the one the request met.  If the client subsequently issues a conditional request **after** the `s-maxage` interval but **before** the `max-age` interval has elapsed, the cached entry was still fresh according to the private-cache semantics and revalidation was premature.  A warning is issued in that case.\n\nA request that carries `Via` is not reported: a proxy and a gateway each send it in the requests they forward (RFC 9110 §7.6.3), either may be the shared cache §5.2.2.10 binds, and for that cache the revalidation is owed. And a stored response whose `Date` was already old when it arrived without an `Age` is as old as that `Date` says: the age is §4.2.3's, the larger of the stated `Age` (aged by the time the exchange took to arrive) and the apparent age, so such an entry may already be past `max-age`, and its revalidation is owed.\n\nA request that refused the entry itself is not reported: `no-cache` (or `Pragma: no-cache` with no `Cache-Control`), a `max-age` the entry has outlived, or a `min-fresh` the private lifetime cannot meet (RFC 9111 §5.2.1). Such a request has stated why it revalidated, and it was not `s-maxage`.\n\n**Nor is a revalidation after the client's own write.** A `2xx` or `3xx` answer to an unsafe method — `POST`, `PUT`, `PATCH`, `DELETE`, or any method whose safety is unknown — sent by the same client to the same URI makes its cache invalidate the stored responses for that URI (RFC 9111 §4.4): remove them, or mark them as needing validation before they are used. Either way the fresh entry is not one the next request could be served from, and the conditional request is owed. An entry stored after the write is fresh again and is read as before.\n\n**Nor after a write elsewhere that names the URI.** A `2xx` or `3xx` to an unsafe method on another URI of the same origin whose `Location` or `Content-Location` names this one lets a cache invalidate this one too (RFC 9111 §4.4, a MAY). A cache that did holds no fresh entry, so the revalidation may be owed, and it is not reported. A field naming a URI on another origin invalidates nothing there.\n\n**Nor after a `HEAD` that staled the entry.** A `HEAD` answered `200` whose response matches the stored one in no validator field it carries (`ETag`, `Last-Modified`), or states another `Content-Length`, makes a cache consider the stored response stale (RFC 9111 §4.3.5), so the revalidation that follows is owed. A `HEAD` that matches freshens the entry rather than staling it, and the revalidation after it is read as before."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9111_5_2_2_10]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// we inspect past responses as well as the current request
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a variant this request did not select"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n> Accept-Encoding: gzip\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=3600, s-maxage=60\n< Vary: Accept-Encoding\n< ETag: \"v1\"\n\n# after 120s, the same resource asked for without a coding preference:\n> GET /resource HTTP/1.1\n> Host: example.com\n> If-None-Match: \"v1\"\n\n# the entry holding both directives is the gzip variant, which could not have\n# answered this request, so no cache read s-maxage as its freshness limit",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a request that refused the entry itself"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=3600, s-maxage=60\n< Age: 120\n< ETag: \"v1\"\n\n# a reload, after s-maxage and inside max-age\n> GET /resource HTTP/1.1\n> Host: example.com\n> Cache-Control: max-age=0\n> If-None-Match: \"v1\"\n\n# the request says why it revalidated, and it was not s-maxage",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a revalidation after the client's own write"),
                snippet: "> GET /items/7 HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=600, s-maxage=10\n< ETag: \"v1\"\n\n> PUT /items/7 HTTP/1.1\n> Host: example.com\n> Content-Length: 12\n\n< HTTP/1.1 204 No Content\n\n# a minute later, the client asks for the item again:\n> GET /items/7 HTTP/1.1\n> Host: example.com\n> If-None-Match: \"v1\"\n\n# the PUT made the cache invalidate its entry for /items/7, so validating\n# it before use is required, not early",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— premature revalidation based on `s-maxage`"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=3600, s-maxage=60\n< ETag: \"v1\"\n\n# seconds later, same client revalidates after 120s (s-maxage expired but\n# max-age still valid)\n> GET /resource HTTP/1.1\n> Host: example.com\n> If-None-Match: \"v1\"",
            },
        ]
    }
}

impl Rule for SMaxAgeEnforced {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Every claim here is about the client, so it reads only what could
        // have reached the client: an answer to a request that left after this
        // one is neither evidence nor a reason to lift it. A reason to lift it
        // is any answer that may have reached the client, and the evidence is
        // what certainly had (`received::held_to_what_it_had`).
        use crate::transaction_history::TransactionHistory;
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = |history: &TransactionHistory| -> Option<Violation> {
            // The finding presumes the cache that revalidated is a private
            // one, and a request that came through an intermediary says it did
            // not: a proxy and a gateway each send `Via` in the requests they
            // forward, and either is where a shared cache sits. The
            // revalidation in [s-maxage, max-age) is then what § 5.2.2.10 asks
            // of that cache. lint-http's own proxy adds no `Via`, so the field
            // is the sender's path and not ours.
            // cite(RFC 9110 § 7.6.3): "A proxy MUST send an appropriate Via header field, as described below, in each message that it forwards."
            // cite(RFC 9110 § 7.6.3): "An HTTP-to-HTTP gateway MUST send an appropriate Via header field in each inbound request message and MAY send a Via header field in forwarded response messages."
            // cite(RFC 9111 § 5.2.2.10): "The s-maxage response directive indicates that, for a shared cache, the maximum age specified by this directive overrides the maximum age specified by either the max-age directive or the Expires header field."
            if tx.request.headers.contains_key("via") {
                return None;
            }

            // The most recent prior response carrying both s-maxage and a larger
            // max-age **that this request could have been served from**. s-maxage
            // by itself is not actionable for this check; we need a "real" private
            // freshness lifetime to compare.
            //
            // Stating two lifetimes does not make a response an entry. § 3 decides
            // whether one was stored and § 4 whether this request could have been
            // answered from it, and a request with no entry behind it read no
            // directive off one. The conditions belong in the search rather than
            // after it: asked only for the newest response spelling both
            // directives, this took a stored OPTIONS as the entry a GET
            // revalidated, and a GET that really did hold such an entry went
            // unreported because an OPTIONS sat in front of it.
            // cite(RFC 9111 § 4): "the request method associated with the stored response allows it to be used for the presented request"
            // cite(RFC 9111 § 4): "request header fields nominated by the stored response (if any) match those presented (see Section 4.1)"
            // cite(RFC 9111 § 3): "A cache MUST NOT store a response to a request unless:"
            //
            // And it reads only what the client's last write left. A 2xx or 3xx
            // to an unsafe method made the cache invalidate every entry before
            // it, and a revalidation of one of those is owed, not early.
            let mut entries =
                crate::helpers::stored_response::responses_since_invalidation(history);
            let (prev_tx, prev_resp) = entries.find(|(prev_tx, resp)| {
                crate::helpers::stored_response::storage_allowed(
                    &prev_tx.request.headers,
                    resp.status,
                    &resp.headers,
                ) && crate::helpers::stored_response::method_allows(
                    &prev_tx.request.method,
                    &tx.request.method,
                ) && crate::helpers::stored_response::selecting_fields_match(
                    &prev_tx.request.headers,
                    &resp.headers,
                    &tx.request.headers,
                )
                // § 3.3: a part of the representation answers no request for
                // the whole, so a client holding only a range had no copy it
                // could have used without asking.
                && crate::helpers::stored_response::complete_for(resp, &tx.request.headers)
            })?;
            // And a `HEAD` answered since with another tag or length made the
            // cache consider the entry stale (RFC 9111 § 4.3.5): what follows
            // is owed, whatever the entry's own lifetime says.
            if crate::helpers::stored_response::staled_by_a_head(history, prev_tx, prev_resp) {
                return None;
            }
            // The directive is asked of the entry the search found, and not
            // searched for: § 4 has a cache use the most recent suitable stored
            // response, so an earlier one carrying the directive, behind a
            // newer entry that does not, is not the entry this request met.
            // cite(RFC 9111 § 4): "When more than one suitable response is stored, a cache MUST use the most recent one (as determined by the Date header field)."
            let s_max_age =
                crate::helpers::cache_control::get_cache_control_s_maxage(&prev_resp.headers)?;
            let max_age =
                crate::helpers::cache_control::get_cache_control_max_age(&prev_resp.headers)?;
            if max_age <= s_max_age {
                return None;
            }

            // The age the stored response arrived with — the larger of its `Age`,
            // aged by its own time in transit, and the apparent age its `Date`
            // gives — plus the time it has since spent in our record: §4.2.3's
            // algorithm, which is the estimate the two neighbouring staleness
            // rules ask for by name. This rule had written it out instead, so a
            // third copy of the simplification stood where the helper's own doc
            // said there were two.
            // At the instant the request left, when the client chose to revalidate:
            // its record is stamped once the answer is in, a duration later.
            let current_age = prev_tx.response.as_ref().map_or(0, |resp| {
                crate::helpers::cache_control::estimated_age(
                    &resp.headers,
                    prev_tx.departed(),
                    prev_tx.timestamp,
                    tx.departed(),
                )
            });

            // A conditional request is the revalidation whose timing this rule judges.
            // cite(RFC 9111 § 4.3.1): "It then updates that request with one or more precondition header fields."
            let has_conditional = tx.request.headers.contains_key("if-none-match")
                || tx.request.headers.contains_key("if-modified-since");

            // Heuristic: revalidating in the [s-maxage, max-age) window is the behaviour of a *shared*
            // cache, so on a presumed-private client it suggests s-maxage was misread as the freshness
            // limit. The cite establishes only that s-maxage is shared-cache-only; no sentence forbids
            // a cache from revalidating a still-fresh response, so the flag is an inference (it also
            // assumes the observed client is private, which cannot be verified from traffic).
            // cite(RFC 9111 § 5.2.2.10): "The s-maxage response directive indicates that, for a shared cache, the maximum age specified by this directive overrides the maximum age specified by either the max-age directive or the Expires header field."
            //
            // A request that refused the entry itself explains its revalidation
            // without any reading of `s-maxage`: `no-cache`, a `max-age` the
            // entry has outlived, or a `min-fresh` the private lifetime cannot
            // meet. The finding's claim is about why the client revalidated, and
            // there the request has already said why.
            if has_conditional
                && current_age >= s_max_age
                && current_age < max_age
                && !crate::helpers::stored_response::request_refuses_entry(
                    &tx.request.headers,
                    current_age,
                    max_age,
                )
            {
                return Some(ctx.report_with(&CACHE_CONTROL_S_MAXAGE_IGNORED, format!(
                        "Resource revalidated after s-maxage={} but before max-age={} (age {}) — private caches must ignore s-maxage and use max-age for freshness",
                        s_max_age, max_age, current_age
                    )));
            }

            None
        };
        // The origin's history, cut to this target and the writes elsewhere
        // that name it: one of those may have invalidated the entry (§ 4.4).
        let history = &crate::helpers::stored_response::target_and_writes_naming_it(history, tx);
        Vec::from_iter(crate::helpers::received::held_to_what_it_had(
            history, tx, finding,
        ))
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &SMaxAgeEnforced;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::make_test_transaction_with_response;

    fn make_prev_with_headers(
        headers: &[(&str, &str)],
        ts: jiff::Timestamp,
    ) -> crate::http_transaction::HttpTransaction {
        let mut prev = make_test_transaction_with_response(200, headers);
        prev.request.method = "GET".to_string();
        prev.request.uri = "/resource".to_string();
        prev.client = crate::test_helpers::make_test_client();
        prev.timestamp = ts;
        prev
    }

    /// A request that refused the entry revalidated for its own stated reason,
    /// and not because it read `s-maxage` as its limit. At age 20 of a private
    /// lifetime of 100, `max-age=20` still accepts the entry.
    #[rstest::rstest]
    #[case(&[], true)]
    #[case(&[("cache-control", "max-age=0")], false)]
    #[case(&[("cache-control", "no-cache")], false)]
    #[case(&[("cache-control", "min-fresh=90")], false)]
    #[case(&[("cache-control", "max-age=20")], true)]
    fn a_request_that_refused_the_entry_explains_its_revalidation(
        #[case] request: &[(&str, &str)],
        #[case] expect_finding: bool,
    ) {
        let base = jiff::Timestamp::now();
        let prev = make_prev_with_headers(
            &[
                ("cache-control", "max-age=100, s-maxage=10"),
                ("etag", "\"e\""),
            ],
            base,
        );
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        let mut headers = vec![("if-none-match", "\"e\"")];
        headers.extend_from_slice(request);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&headers);
        tx.timestamp = base + jiff::SignedDuration::from_secs(20);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &SMaxAgeEnforced,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        );
        assert_eq!(v.is_some(), expect_finding, "{request:?} -> {v:?}");
    }

    /// The two ways a revalidation in [s-maxage, max-age) is not a private
    /// cache misreading the directive. A request carrying `Via` came through a
    /// proxy or a gateway, which may be the shared cache § 5.2.2.10 binds. And
    /// a stored response whose `Date` was already `date_age` seconds old when it
    /// arrived, with no `Age`, is that much older under § 4.2.3: at 120 + 70 it
    /// is past a `max-age` of 150, and at 30 + 40 it is past an `s-maxage` of
    /// 60 that the elapsed time alone does not reach.
    #[rstest::rstest]
    #[case::direct(&[], 0, 120, 3600, true)]
    #[case::through_a_proxy(&[("via", "1.1 varnish")], 0, 120, 3600, false)]
    #[case::through_a_gateway(&[("via", "1.1 edge, 1.1 cache")], 0, 120, 3600, false)]
    #[case::date_new_on_arrival(&[], 0, 70, 150, true)]
    #[case::date_old_past_max_age(&[], 120, 70, 150, false)]
    #[case::date_old_into_the_window(&[], 30, 40, 150, true)]
    fn an_intermediary_or_an_apparent_age_explains_the_revalidation(
        #[case] request: &[(&str, &str)],
        #[case] date_age: i64,
        #[case] elapsed: i64,
        #[case] max_age: i64,
        #[case] expect_finding: bool,
    ) {
        let base = jiff::Timestamp::now();
        let cache_control = format!("max-age={max_age}, s-maxage=60");
        let date = (base - jiff::SignedDuration::from_secs(date_age))
            .strftime("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();
        let mut stored = vec![("cache-control", cache_control.as_str()), ("etag", "\"e\"")];
        if date_age > 0 {
            stored.push(("date", date.as_str()));
        }
        let prev = make_prev_with_headers(&stored, base);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        let mut headers = vec![("if-none-match", "\"e\"")];
        headers.extend_from_slice(request);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&headers);
        tx.timestamp = base + jiff::SignedDuration::from_secs(elapsed);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &SMaxAgeEnforced,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        );
        assert_eq!(v.is_some(), expect_finding, "{request:?} -> {v:?}");
    }

    #[test]
    fn no_history_no_violation() {
        let rule = SMaxAgeEnforced;
        let tx = crate::test_helpers::make_test_transaction();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn s_maxage_without_max_age_skips() {
        let rule = SMaxAgeEnforced;
        let base = jiff::Timestamp::now();

        let prev = make_prev_with_headers(&[("cache-control", "s-maxage=5")], base);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        )
        .is_none());
    }

    #[test]
    fn max_age_less_or_equal_s_maxage_skips() {
        let rule = SMaxAgeEnforced;
        let base = jiff::Timestamp::now();

        // equal values should not trigger
        let prev = make_prev_with_headers(&[("cache-control", "max-age=5, s-maxage=5")], base);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(6);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        )
        .is_none());

        // max-age smaller than s-maxage also irrelevant
        let prev2 = make_prev_with_headers(&[("cache-control", "max-age=3, s-maxage=10")], base);
        let mut tx2 = crate::test_helpers::make_test_transaction();
        tx2.client = crate::test_helpers::make_test_client();
        tx2.request.uri = "/resource".to_string();
        tx2.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx2.timestamp = base + jiff::SignedDuration::from_secs(4);
        let history2 =
            crate::transaction_history::TransactionHistory::from_transactions(vec![prev2]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx2,
            &history2,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        )
        .is_none());
    }

    /// RFC 9111 § 4: a response is an entry for the request now presented only
    /// where the method it answered allows it to be, and § 4.1 only where the
    /// request selects the same variant. On a pairing neither allows, no cache
    /// read `s-maxage` off anything — there was no entry to read it off.
    #[rstest::rstest]
    #[case("GET", "GET", None, None, true)]
    #[case("GET", "HEAD", None, None, true)]
    #[case("OPTIONS", "GET", None, None, false)]
    #[case("GET", "OPTIONS", None, None, false)]
    #[case("GET", "GET", Some("gzip"), Some("gzip"), true)]
    #[case("GET", "GET", Some("gzip"), None, false)]
    #[case("GET", "GET", None, Some("gzip"), false)]
    fn an_entry_this_request_could_not_have_used_gave_it_no_freshness(
        #[case] stored_method: &str,
        #[case] presented_method: &str,
        #[case] stored_encoding: Option<&str>,
        #[case] presented_encoding: Option<&str>,
        #[case] expect_finding: bool,
    ) {
        let rule = SMaxAgeEnforced;
        let base = jiff::Timestamp::now();
        let mut prev = make_prev_with_headers(
            &[
                ("cache-control", "max-age=100, s-maxage=10"),
                ("etag", "\"e\""),
                ("vary", "Accept-Encoding"),
            ],
            base,
        );
        prev.request.method = stored_method.to_string();
        prev.request.headers = crate::test_helpers::make_headers_from_pairs(
            &stored_encoding
                .map(|e| ("accept-encoding", e))
                .into_iter()
                .collect::<Vec<_>>(),
        );
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.method = presented_method.to_string();
        let mut presented: Vec<(&str, &str)> = presented_encoding
            .map(|e| ("accept-encoding", e))
            .into_iter()
            .collect();
        presented.push(("if-none-match", "\"e\""));
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&presented);
        tx.timestamp = base + jiff::SignedDuration::from_secs(20);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        );
        assert_eq!(v.is_some(), expect_finding, "{v:?}");
    }

    /// The conditions are in the search, not after it: a response the pairing
    /// refuses is stepped over, so the entry behind it is still found.
    #[test]
    fn a_refused_response_is_stepped_over_and_the_entry_behind_it_is_found() {
        let rule = SMaxAgeEnforced;
        let base = jiff::Timestamp::now();
        let older = make_prev_with_headers(
            &[
                ("cache-control", "max-age=100, s-maxage=10"),
                ("etag", "\"e\""),
            ],
            base,
        );
        let mut newer = make_prev_with_headers(
            &[
                ("cache-control", "max-age=100, s-maxage=10"),
                ("etag", "\"e\""),
            ],
            base + jiff::SignedDuration::from_secs(1),
        );
        newer.request.method = "OPTIONS".to_string();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.method = "GET".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"e\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(20);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![newer, older]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        )
        .expect("the GET entry behind the OPTIONS");
        assert_eq!(v.violation, "cache_control_s_maxage_ignored");
    }

    /// The client's own write between the entry and the revalidation. A 2xx or
    /// 3xx to an unsafe method, or to one whose safety is unknown, invalidated
    /// the entry, so the revalidation was owed; an error answer, or a safe
    /// method, left the entry as it was.
    #[rstest::rstest]
    #[case("POST", 200, false)]
    #[case("PUT", 204, false)]
    #[case("POST", 303, false)]
    #[case("PURGE", 200, false)]
    #[case("POST", 403, true)]
    #[case("DELETE", 500, true)]
    #[case("OPTIONS", 200, true)]
    fn a_write_between_decides_whether_the_entry_is_still_held(
        #[case] method: &str,
        #[case] status: u16,
        #[case] reported: bool,
    ) {
        let base = jiff::Timestamp::now();
        let prev = make_prev_with_headers(
            &[
                ("cache-control", "max-age=100, s-maxage=10"),
                ("etag", "\"e\""),
            ],
            base,
        );
        let mut write = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        write.client = crate::test_helpers::make_test_client();
        write.request.method = method.to_string();
        write.request.uri = "/resource".to_string();
        write.timestamp = base + jiff::SignedDuration::from_secs(5);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(304, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"e\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(20);

        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![write, prev]);
        let v = crate::test_helpers::run_rule(
            &SMaxAgeEnforced,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        );
        assert_eq!(
            v.as_ref().map(|v| v.violation.as_str()),
            reported.then_some("cache_control_s_maxage_ignored"),
            "{method} -> {status}"
        );
    }

    #[test]
    fn conditional_between_s_and_max_age_reports_violation() {
        let rule = SMaxAgeEnforced;
        let base = jiff::Timestamp::now();

        // max-age 100, s-maxage 10; revalidate at age 20
        let prev = make_prev_with_headers(
            &[
                ("cache-control", "max-age=100, s-maxage=10"),
                ("etag", "\"e\""),
            ],
            base,
        );
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"e\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(20);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        );
        // The entry, and the severity that goes with what the miss costs.
        let v = v.expect("a finding");
        assert_eq!(v.violation, "cache_control_s_maxage_ignored");
        assert_eq!(v.severity, crate::lint::Severity::Warn);
        assert!(v.message.contains("s-maxage=10"));
    }

    #[test]
    fn conditional_at_exact_s_maxage_reports() {
        let rule = SMaxAgeEnforced;
        let base = jiff::Timestamp::now();

        let prev = make_prev_with_headers(
            &[
                ("cache-control", "max-age=60, s-maxage=10"),
                ("etag", "\"e\""),
            ],
            base,
        );
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"e\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        // Sent at the boundary: the age is judged when the request left.
        tx.timing.duration_ms = 0;
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        )
        .is_some());
    }

    /// **The age is the one the request left at.** A record is stamped once
    /// its response is in, and its duration runs from the request's departure,
    /// so a revalidation sent at age 5 that took 15 seconds to answer is
    /// stamped at age 20. The client decided at 5; before `s-maxage` had passed, so it did not revalidate inside the window.
    #[rstest::rstest]
    #[case::sent_before_s_maxage_passed(15000, false)]
    #[case::sent_and_answered_at_once(0, true)]
    fn a_revalidation_is_judged_at_the_age_it_was_sent(
        #[case] duration_ms: u64,
        #[case] reported: bool,
    ) {
        let base = jiff::Timestamp::now();
        let prev = make_prev_with_headers(
            &[
                ("cache-control", "max-age=100, s-maxage=10"),
                ("etag", "\"a\""),
            ],
            base,
        );
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(20);
        tx.timing.duration_ms = duration_ms;
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let found = crate::test_helpers::run_rule(
            &SMaxAgeEnforced,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        );
        assert_eq!(found.is_some(), reported, "{found:?}");
    }

    #[test]
    fn conditional_after_max_age_ok() {
        let rule = SMaxAgeEnforced;
        let base = jiff::Timestamp::now();

        let prev = make_prev_with_headers(
            &[
                ("cache-control", "max-age=30, s-maxage=10"),
                ("etag", "\"e\""),
            ],
            base,
        );
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"e\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(40);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        )
        .is_none());
    }

    #[test]
    fn uncond_between_s_and_max_age_no_flag() {
        let rule = SMaxAgeEnforced;
        let base = jiff::Timestamp::now();

        let prev = make_prev_with_headers(
            &[
                ("cache-control", "max-age=100, s-maxage=10"),
                ("etag", "\"e\""),
            ],
            base,
        );
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.timestamp = base + jiff::SignedDuration::from_secs(20);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        )
        .is_none());
    }

    #[test]
    fn age_header_affects_violation() {
        let rule = SMaxAgeEnforced;
        let base = jiff::Timestamp::now();

        // age 15 + elapsed 5 = 20 >= s-maxage(10) and < max-age(100)
        let prev = make_prev_with_headers(
            &[
                ("cache-control", "max-age=100, s-maxage=10"),
                ("etag", "\"e\""),
                ("age", "15"),
            ],
            base,
        );
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"e\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(5);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        )
        .is_some());
    }

    #[test]
    fn negative_elapsed_is_clamped() {
        let rule = SMaxAgeEnforced;
        let base = jiff::Timestamp::now();

        let mut prev = make_prev_with_headers(
            &[
                ("cache-control", "max-age=10, s-maxage=5"),
                ("etag", "\"e\""),
            ],
            base,
        );
        prev.timing.duration_ms = 20_000;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        // The request left while that answer was still arriving: recorded
        // after it, it departed ten seconds before its stamp, so the time
        // since is negative.
        tx.timestamp = base + jiff::SignedDuration::from_secs(1);
        tx.timing.duration_ms = 11_000;
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"e\"")]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        // age clamped to 0, so current_age=0 < s_max_age -> no violation even though
        // the conditional header is present
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        )
        .is_none());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "s_max_age_enforced");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// RFC 9111 § 4: a cache uses the most recent suitable stored response, so
    /// the directive is read off the newest entry this request could have been
    /// answered from. A newer entry under `no-cache`, or with no lifetime at
    /// all, owes the revalidation this rule would call early. A response that
    /// stores nothing in between (an `OPTIONS`, a `412` with no lifetime)
    /// leaves the directive's entry the newest, and the finding stands. So
    /// does a `206` (§ 3.3): a part of the representation answers no request
    /// for the whole of it, and the complete entry before it is the one met.
    #[rstest::rstest]
    #[case::a_newer_entry_under_no_cache("GET", 200, &[("cache-control", "no-cache"), ("etag", "\"b\"")], false)]
    #[case::a_newer_entry_with_no_lifetime("GET", 200, &[("cache-control", "private"), ("etag", "\"b\"")], false)]
    #[case::an_options_between("OPTIONS", 200, &[("cache-control", "no-cache")], true)]
    #[case::an_unstorable_412_between("GET", 412, &[("etag", "\"b\"")], true)]
    #[case::a_newer_tail_read_by_range("GET", 206, &[("cache-control", "no-cache"), ("etag", "\"b\""), ("content-range", "bytes 84-99/100")], true)]
    fn the_directive_is_read_off_the_newest_entry(
        #[case] method: &str,
        #[case] status: u16,
        #[case] between: &[(&str, &str)],
        #[case] expect_finding: bool,
    ) {
        let base = jiff::Timestamp::now();
        let mut first = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[
                ("cache-control", "max-age=600, s-maxage=0"),
                ("etag", "\"a\""),
            ],
        );
        first.request.method = "GET".to_string();
        first.timestamp = base;
        let mut newer = crate::test_helpers::make_test_transaction_with_response(status, between);
        newer.request.method = method.to_string();
        newer.timestamp = base + jiff::SignedDuration::from_secs(1);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(304, &[]);
        tx.request.method = "GET".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![newer, first]);
        let found: Vec<String> = crate::test_helpers::run_rule_all(
            &SMaxAgeEnforced,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["s_max_age_enforced"]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(
            found
                .iter()
                .any(|id| id == "cache_control_s_maxage_ignored"),
            expect_finding,
            "{found:?}"
        );
    }
}
