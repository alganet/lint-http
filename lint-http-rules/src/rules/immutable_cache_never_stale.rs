// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cache_control::{CACHE_CONTROL_IMMUTABLE_IGNORED, RFC_8246_2};
use crate::violations::ViolationDef;

/// One entry: the revalidation the extension exists to prevent.
static DECLARED: &[&ViolationDef] = &[&CACHE_CONTROL_IMMUTABLE_IGNORED];

/// Ensure that responses labelled `Cache-Control: immutable` are not
/// needlessly revalidated while still within their advertised freshness
/// lifetime.  The `immutable` directive (RFC 8246) tells caches that the
/// representation will not change; clients SHOULD therefore treat the
/// entry as fresh for the duration of its freshness lifetime and avoid
/// conditional requests during that period.  Sending a conditional request
/// (e.g. `If-None-Match`/`If-Modified-Since`) while the cached entry is still
/// fresh is wasteful and indicates the client is not honouring the
/// directive.
///
/// The rule scans the transaction history for the most recent prior response
/// containing an `immutable` directive without accompanying `no-store` or
/// `no-cache` (these directives forbid caching).  If such a response is found,
/// the helper in `helpers::headers` is used to compute its advertised freshness
/// lifetime; the current "age" of the entry is estimated using the `Age`
/// header and elapsed time since the response was observed.  If the
/// current request for that resource includes a conditional header and the
/// entry would still be fresh at that moment (age < freshness lifetime), a
/// warning is emitted.  No violation is raised for unconditional requests or
/// for any requests made after the freshness lifetime has expired; once the
/// entry is stale, normal caching rules apply and this rule no longer emits,
/// regardless of whether the request is conditional or unconditional.
pub struct ImmutableCacheNeverStale;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9111_4_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("4.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-4.2",
    note: "Freshness — Calculating Freshness Lifetime (§4.2.1) and Calculating Age (§4.2.3)",
};

impl RuleMeta for ImmutableCacheNeverStale {
    fn id(&self) -> &'static str {
        "immutable_cache_never_stale"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Stateful immutable cache never stale")
    }

    fn description(&self) -> &'static str {
        "The `immutable` cache-control directive (RFC 8246) signals that the representation is not expected to change.  Clients and caches are therefore encouraged to treat the response as fresh for the duration of its advertised freshness lifetime and to avoid revalidation during that period.  Revalidating (issuing a conditional request) while the entry is still fresh is wasteful and undermines the purpose of `immutable`.\n\nThis rule reconstructs a small piece of cache state for a given client and resource by locating the most recent prior response the request now presented could have been answered from, and asking whether it bears an `immutable` directive that does not simultaneously forbid caching (`no-store` or `no-cache`): when more than one stored response suits, §4 has a cache use the most recent, so an older `immutable` response behind a newer entry is not the one the request met.  It estimates the \"age\" of that response as RFC 9111 §4.2.3 does with what a capture carries: the larger of its `Age`, aged by the time its own exchange took to arrive, and the apparent age its `Date` gives against the moment it arrived, plus the time elapsed since.  The advertised freshness lifetime is computed using the shared helper in `helpers::headers`, which honours `Cache-Control: max-age` and falls back to an `Expires` header if necessary.  If a subsequent request for the same resource includes a conditional header (`If-None-Match` or `If-Modified-Since`) **and** the calculated age is still less than the freshness lifetime, a warning is produced.  Unconditional requests and conditional requests made after the freshness lifetime expires are permitted, since `immutable` entries may still be reused without revalidation once stale.\n\n**The lifetime is the one the sender's cache keeps.** A request carrying `Via` came through a proxy or a gateway (RFC 9110 §7.6.3), which may be a shared cache, and for a shared cache `s-maxage` overrides `max-age` (RFC 9111 §5.2.2.10). RFC 8246 §2 confines `immutable` to the freshness lifetime, so such a request is reported only while the entry is fresh under both.\n\n**A reload is still reported, and a force reload is not.** RFC 8246 §2 names a reload as a case in which the client should still not revalidate, so a request carrying `Cache-Control: max-age=0` is reported like any other. The exception it makes is an explicit override by the user, such as a force reload, which reaches the wire as a request `no-cache` (or `Pragma: no-cache` with no `Cache-Control`).\n\n**Nor is a revalidation after the client's own write.** A `2xx` or `3xx` answer to an unsafe method — `POST`, `PUT`, `PATCH`, `DELETE`, or any method whose safety is unknown — sent by the same client to the same URI makes its cache invalidate the stored responses for that URI (RFC 9111 §4.4): remove them, or mark them as needing validation before they are used. Either way the fresh entry is not one the next request could be served from, and the conditional request is owed. An entry stored after the write is fresh again and is read as before.\n\n**Nor after a write elsewhere that names the URI.** A `2xx` or `3xx` to an unsafe method on another URI of the same origin whose `Location` or `Content-Location` names this one lets a cache invalidate this one too (RFC 9111 §4.4, a MAY). A cache that did holds no fresh entry, so the revalidation may be owed, and it is not reported. A field naming a URI on another origin invalidates nothing there.\n\n**Nor after a `HEAD` that staled the entry.** A `HEAD` answered `200` whose response matches the stored one in no validator field it carries (`ETag`, `Last-Modified`), or states another `Content-Length`, makes a cache consider the stored response stale (RFC 9111 §4.3.5), so the revalidation that follows is owed. A `HEAD` that matches freshens the entry rather than staling it, and the revalidation after it is read as before."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_8246_2, RFC_9111_4_2]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The rule correlates a client's conditional request with a prior origin
    /// response that carried `immutable`, so it reads each side — the prior
    /// response being the yardstick.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("— fresh response reused without revalidation"),
                snippet: "> GET /static.css HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=3600, immutable\n\n# thirty seconds later the cache is still fresh; no conditional request is sent",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— conditional request after expiry is allowed"),
                snippet: "> GET /static.css HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=1, immutable\n< ETag: \"v1\"\n\n# later, after expiry:\n> GET /static.css HTTP/1.1\n> Host: example.com\n> If-None-Match: \"v1\"    # revalidation after freshness is fine",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a method the stored entry could not have answered"),
                snippet: "> OPTIONS /asset.js HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=31536000, immutable\n\n# later, a GET for the same resource:\n> GET /asset.js HTTP/1.1\n> Host: example.com\n> If-None-Match: \"v1\"\n\n# no cache stores an OPTIONS response, so nothing promised this GET that the\n# representation would not change and nothing was revalidated against it",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a force reload, which the user asked for"),
                snippet: "> GET /image.png HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=600, immutable\n< ETag: \"a\"\n\n# the user forces a reload\n> GET /image.png HTTP/1.1\n> Host: example.com\n> Cache-Control: no-cache\n> If-None-Match: \"a\"",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a revalidation after the client's own write"),
                snippet: "> GET /items/7 HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=31536000, immutable\n< ETag: \"v1\"\n\n> PUT /items/7 HTTP/1.1\n> Host: example.com\n> Content-Length: 12\n\n< HTTP/1.1 204 No Content\n\n# a minute later, the client asks for the item again:\n> GET /items/7 HTTP/1.1\n> Host: example.com\n> If-None-Match: \"v1\"\n\n# the PUT made the cache invalidate its entry for /items/7, so validating\n# it before use is required, not early",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a plain reload is still owed no revalidation"),
                snippet: "> GET /image.png HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=600, immutable\n< Age: 5\n< ETag: \"a\"\n\n# the user reloads\n> GET /image.png HTTP/1.1\n> Host: example.com\n> Cache-Control: max-age=0\n> If-None-Match: \"a\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— unnecessary revalidation while still fresh"),
                snippet: "> GET /image.png HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=600, immutable\n< ETag: \"a\"\n\n# still within the advertised lifetime\n> GET /image.png HTTP/1.1\n> Host: example.com\n> If-None-Match: \"a\"        # unnecessary conditional request",
            },
        ]
    }
}

impl Rule for ImmutableCacheNeverStale {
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
            // The most recent prior response with an immutable directive that
            // isn't simultaneously forbidding caching **and that this request
            // could have been served from**. Carrying the directive does not make
            // a response an entry: § 3 decides whether one was stored and § 4
            // whether this request could have been answered from it, and a request
            // that had no entry revalidated nothing early.
            //
            // The conditions belong in the search rather than after it. Asked only
            // for the newest `immutable` response, this took a stored OPTIONS as
            // the entry a GET revalidated, and a GET that really did hold a fresh
            // `immutable` entry went unreported because an OPTIONS sat in front of it.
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
            if !header_has_immutable(&prev_resp.headers) {
                return None;
            }

            // Advertised freshness lifetime. The max-age/Expires calculation
            // (RFC 9111 §4.2.1) is owned by the helper, which carries the cite.
            let freshness_lifetime = crate::helpers::cache_control::compute_freshness_lifetime(
                &prev_resp.headers,
                prev_tx.timestamp,
            );

            // § 4.2.3's age: the larger of the stated `Age`, aged by the entry's
            // own time in transit, and the apparent age `Date` gives on arrival,
            // plus the time since spent in our record;
            // the helper owns that estimate and what it leaves out.
            // At the instant the request left, when the client chose to revalidate:
            // its record is stamped once the answer is in, a duration later.
            let current_age = crate::helpers::cache_control::estimated_age(
                &prev_resp.headers,
                prev_tx.departed(),
                prev_tx.timestamp,
                tx.departed(),
            );

            // Only the two revalidation preconditions count as "revalidation" here:
            // If-None-Match and If-Modified-Since are what a cache sends to revalidate.
            // If-Match / If-Unmodified-Since are update preconditions, not cache
            // revalidation, so their presence is not the waste this rule targets.
            let has_conditional = tx.request.headers.contains_key("if-none-match")
                || tx.request.headers.contains_key("if-modified-since");

            // Only while fresh. `immutable` says nothing about a stale response, and this rule
            // must not either — hence the age check guarding the branch.
            // cite(RFC 8246 § 2): "Clients SHOULD NOT issue a conditional request during the response's freshness lifetime (e.g., upon a reload) unless explicitly overridden by the user (e.g., a force reload)."
            // cite(RFC 8246 § 2): "The immutable extension only applies during the freshness lifetime of the stored response."
            //
            // **The sentence's exception is read, and it is narrower than the
            // other two rules' decline.** A reload is the case the sentence names
            // as still owed no revalidation, so a `max-age=0` request is reported
            // here as it is everywhere this directive is honoured. What excuses
            // one is the user overriding it, and the request's `no-cache` (or the
            // HTTP/1.0 `Pragma: no-cache`) is how a force reload says so on the
            // wire.
            //
            // **The lifetime is the one the sender's cache keeps.** Behind `Via`
            // the sender may be a shared cache, for which `s-maxage` overrides
            // `max-age`, so the extension's window ends at the shorter of the
            // two; the finding still names the lifetime it is true of.
            let lifetime = crate::helpers::cache_control::lifetime_for_any_sender(
                &tx.request.headers,
                &prev_resp.headers,
                freshness_lifetime,
            );
            if has_conditional
                && current_age < lifetime
                && !crate::helpers::stored_response::request_asks_for_validation(
                    &tx.request.headers,
                )
            {
                return Some(ctx.report_with(&CACHE_CONTROL_IMMUTABLE_IGNORED, format!(
                        "Request revalidates an immutable response that is still fresh (age {} < freshness {}): `immutable` says its content will not change while it is fresh, so the round trip buys nothing until the response is stale",
                        current_age, freshness_lifetime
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

/// Detect the presence of `immutable` in Cache-Control headers.  We ignore
/// values that also forbid caching (`no-store` or `no-cache`).
fn header_has_immutable(headers: &hyper::HeaderMap) -> bool {
    // Exclude responses that no-store or no-cache: under no-store nothing is
    // stored, so there is no cached entry for a later request to reuse; under
    // no-cache a conditional (validation) request is required before reuse, so
    // sending one is expected, not the wasteful revalidation this rule flags.
    // Either way there is no "fresh immutable entry reused without revalidation"
    // to reason about. (Substring match is deliberately coarse — a false skip on
    // a value that merely contains the text is safe, since it only suppresses a
    // best-effort warning.)
    // cite(RFC 9111 § 5.2.2.5): "The no-store response directive indicates that a cache MUST NOT store any part of either the immediate request or the response and MUST NOT use the response to satisfy any other request"
    // cite(RFC 9111 § 5.2.2.4): "the response MUST NOT be used to satisfy any other request without forwarding it for validation and receiving a successful response"
    if crate::helpers::cache_control::forbids_storage_or_reuse(headers) {
        return false;
    }
    // The immutable directive (RFC 8246 §2) takes no argument.
    crate::helpers::cache_control::has_unqualified(headers, "immutable")
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ImmutableCacheNeverStale;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::make_test_transaction_with_response;
    use hyper::header::HeaderValue;

    /// RFC 9111 § 4: a response is an entry for the request now presented only
    /// where the method it answered allows it to be, and § 4.1 only where the
    /// request selects the same variant. On a pairing neither allows, no stored
    /// `immutable` response was revalidated early — there was none to revalidate.
    #[rstest::rstest]
    #[case("GET", "GET", None, None, true)]
    #[case("GET", "HEAD", None, None, true)]
    #[case("OPTIONS", "GET", None, None, false)]
    #[case("GET", "OPTIONS", None, None, false)]
    #[case("GET", "GET", Some("gzip"), Some("gzip"), true)]
    #[case("GET", "GET", Some("gzip"), None, false)]
    #[case("GET", "GET", None, Some("gzip"), false)]
    fn an_entry_this_request_could_not_have_used_was_not_revalidated_early(
        #[case] stored_method: &str,
        #[case] presented_method: &str,
        #[case] stored_encoding: Option<&str>,
        #[case] presented_encoding: Option<&str>,
        #[case] expect_finding: bool,
    ) {
        let rule = ImmutableCacheNeverStale;
        let base = jiff::Timestamp::now();
        let mut prev = make_test_transaction_with_response(
            200,
            &[
                ("cache-control", "max-age=600, immutable"),
                ("vary", "Accept-Encoding"),
            ],
        );
        prev.request.method = stored_method.to_string();
        prev.timestamp = base;
        prev.request.headers = crate::test_helpers::make_headers_from_pairs(
            &stored_encoding
                .map(|e| ("accept-encoding", e))
                .into_iter()
                .collect::<Vec<_>>(),
        );
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = presented_method.to_string();
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        let mut presented: Vec<(&str, &str)> = presented_encoding
            .map(|e| ("accept-encoding", e))
            .into_iter()
            .collect();
        presented.push(("if-none-match", "\"v1\""));
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&presented);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "immutable_cache_never_stale",
            ]),
        );
        assert_eq!(v.is_some(), expect_finding, "{v:?}");
    }

    /// The conditions are in the search, not after it: a response the pairing
    /// refuses is stepped over, so the entry behind it is still found.
    #[test]
    fn a_refused_response_is_stepped_over_and_the_entry_behind_it_is_found() {
        let rule = ImmutableCacheNeverStale;
        let base = jiff::Timestamp::now();
        let mut older = make_test_transaction_with_response(
            200,
            &[("cache-control", "max-age=600, immutable")],
        );
        older.request.method = "GET".to_string();
        older.timestamp = base;
        let mut newer = make_test_transaction_with_response(
            200,
            &[("cache-control", "max-age=600, immutable")],
        );
        newer.request.method = "OPTIONS".to_string();
        newer.timestamp = base + jiff::SignedDuration::from_secs(1);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = "GET".to_string();
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v1\"")]);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![newer, older]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "immutable_cache_never_stale",
            ]),
        )
        .expect("the GET entry behind the OPTIONS");
        assert_eq!(v.violation, "cache_control_immutable_ignored");
    }

    #[test]
    fn header_has_immutable_variations() {
        let mut hm = hyper::HeaderMap::new();
        // no header
        assert!(!header_has_immutable(&hm));
        // simple immutable
        hm.insert("cache-control", "immutable".parse().unwrap());
        assert!(header_has_immutable(&hm));
        // case insensitivity
        hm.clear();
        hm.insert("cache-control", "ImMuTaBlE".parse().unwrap());
        assert!(header_has_immutable(&hm));
        // comma separated
        hm.clear();
        hm.insert("cache-control", "max-age=0, immutable".parse().unwrap());
        assert!(header_has_immutable(&hm));
        // semicolon separated
        hm.clear();
        hm.insert("cache-control", "immutable; max-age=0".parse().unwrap());
        assert!(header_has_immutable(&hm));
        // ignore when no-cache or no-store present in same header
        hm.clear();
        hm.insert("cache-control", "immutable, no-cache".parse().unwrap());
        assert!(!header_has_immutable(&hm));
        hm.clear();
        hm.insert("cache-control", "no-store, immutable".parse().unwrap());
        assert!(!header_has_immutable(&hm));
        // ignore when directives split across headers
        hm.clear();
        hm.append("cache-control", "immutable".parse().unwrap());
        hm.append("cache-control", "no-cache".parse().unwrap());
        assert!(!header_has_immutable(&hm));
        hm.clear();
        hm.append("cache-control", "no-store".parse().unwrap());
        hm.append("cache-control", "immutable".parse().unwrap());
        assert!(!header_has_immutable(&hm));
    }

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

    /// RFC 8246 § 2 names a reload as a revalidation the client still should
    /// not send, so `max-age=0` is reported; the user's explicit override is the
    /// exception, and a request `no-cache` is how a force reload says so.
    #[rstest::rstest]
    #[case(&[], true)]
    #[case(&[("cache-control", "max-age=0")], true)]
    #[case(&[("cache-control", "no-cache")], false)]
    #[case(&[("pragma", "no-cache")], false)]
    fn a_reload_is_still_owed_none_and_a_force_reload_is_excused(
        #[case] request: &[(&str, &str)],
        #[case] expect_finding: bool,
    ) {
        let base = jiff::Timestamp::now();
        let prev = make_prev_with_headers(
            &[
                ("cache-control", "max-age=60, immutable"),
                ("etag", "\"v\""),
            ],
            base,
        );
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        let mut headers = vec![("if-none-match", "\"v\"")];
        headers.extend_from_slice(request);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&headers);
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &ImmutableCacheNeverStale,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "immutable_cache_never_stale",
            ]),
        );
        assert_eq!(v.is_some(), expect_finding, "{request:?} -> {v:?}");
    }

    /// Behind `Via` the sender may be a shared cache, whose lifetime is
    /// `s-maxage`; at age 10 an entry with `s-maxage=5` is stale for it and
    /// outside the extension, and with no `s-maxage` it is fresh for every cache.
    #[rstest::rstest]
    #[case(&[], "max-age=60, s-maxage=5, immutable", true)]
    #[case(&[("via", "1.1 varnish")], "max-age=60, s-maxage=5, immutable", false)]
    #[case(&[("via", "1.1 varnish")], "max-age=60, s-maxage=30, immutable", true)]
    #[case(&[("via", "1.1 varnish")], "max-age=60, immutable", true)]
    fn a_shared_cache_reads_s_maxage(
        #[case] request: &[(&str, &str)],
        #[case] stored_cc: &str,
        #[case] expect_finding: bool,
    ) {
        let base = jiff::Timestamp::now();
        let prev = make_prev_with_headers(&[("cache-control", stored_cc), ("etag", "\"v\"")], base);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        let mut headers = vec![("if-none-match", "\"v\"")];
        headers.extend_from_slice(request);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&headers);
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &ImmutableCacheNeverStale,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "immutable_cache_never_stale",
            ]),
        );
        assert_eq!(
            v.is_some(),
            expect_finding,
            "{request:?} {stored_cc} -> {v:?}"
        );
    }

    #[test]
    fn no_history_no_violation() {
        let rule = ImmutableCacheNeverStale;
        let tx = crate::test_helpers::make_test_transaction();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "immutable_cache_never_stale",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn unrelated_history_ignored() {
        let rule = ImmutableCacheNeverStale;
        let prev =
            make_prev_with_headers(&[("cache-control", "max-age=60")], jiff::Timestamp::now());
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let tx = crate::test_helpers::make_test_transaction();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "immutable_cache_never_stale",
            ]),
        );
        assert!(v.is_none());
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
                ("cache-control", "max-age=60, immutable"),
                ("etag", "\"v\""),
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
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);

        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![write, prev]);
        let v = crate::test_helpers::run_rule(
            &ImmutableCacheNeverStale,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "immutable_cache_never_stale",
            ]),
        );
        assert_eq!(
            v.as_ref().map(|v| v.violation.as_str()),
            reported.then_some("cache_control_immutable_ignored"),
            "{method} -> {status}"
        );
    }

    #[test]
    fn fresh_conditional_reports_violation() {
        let rule = ImmutableCacheNeverStale;
        let base = jiff::Timestamp::now();
        let prev = make_prev_with_headers(&[("cache-control", "max-age=60, immutable")], base);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "immutable_cache_never_stale",
            ]),
        );
        // The entry, and the severity that goes with what the miss costs.
        let v = v.expect("a finding");
        assert_eq!(v.violation, "cache_control_immutable_ignored");
        assert_eq!(v.severity, crate::lint::Severity::Warn);
        assert!(v
            .message
            .contains("the round trip buys nothing until the response is stale"));
    }

    #[test]
    fn boundary_age_conditional_allowed() {
        let rule = ImmutableCacheNeverStale;
        let base = jiff::Timestamp::now();
        let prev = make_prev_with_headers(
            &[
                ("cache-control", "max-age=10, immutable"),
                ("etag", "\"a\""),
            ],
            base,
        );
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        // Sent at the boundary: the age is judged when the request left.
        tx.timing.duration_ms = 0;
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "immutable_cache_never_stale"
            ]),
        )
        .is_none());
    }

    /// **The age is the one the request left at.** A record is stamped once
    /// its response is in, and its duration runs from the request's departure,
    /// so a revalidation sent at age 5 that took 15 seconds to answer is
    /// stamped at age 20. The client decided at 5; the immutable response was fresh, so the conditional request was one the extension says not to send.
    #[rstest::rstest]
    #[case::sent_while_fresh(15000, true)]
    #[case::sent_and_answered_at_once(0, false)]
    fn a_revalidation_is_judged_at_the_age_it_was_sent(
        #[case] duration_ms: u64,
        #[case] reported: bool,
    ) {
        let base = jiff::Timestamp::now();
        let prev = make_prev_with_headers(
            &[
                ("cache-control", "max-age=10, immutable"),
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
            &ImmutableCacheNeverStale,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "immutable_cache_never_stale",
            ]),
        );
        assert_eq!(found.is_some(), reported, "{found:?}");
    }

    #[test]
    fn stale_conditional_ok() {
        let rule = ImmutableCacheNeverStale;
        let base = jiff::Timestamp::now();
        let prev = make_prev_with_headers(&[("cache-control", "max-age=1, immutable")], base);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(5);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "immutable_cache_never_stale"
            ]),
        )
        .is_none());
    }

    #[test]
    fn no_immutable_skips() {
        let rule = ImmutableCacheNeverStale;
        let base = jiff::Timestamp::now();
        let prev = make_prev_with_headers(&[("cache-control", "max-age=60")], base);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "immutable_cache_never_stale"
            ]),
        )
        .is_none());
    }

    #[test]
    fn validate_rules_with_valid_config() {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "immutable_cache_never_stale");
        crate::rules::validate_rules(&cfg).unwrap();
    }

    #[test]
    fn unconditional_fresh_no_violation() {
        let rule = ImmutableCacheNeverStale;
        let base = jiff::Timestamp::now();
        // previous immutable response fresh for 60s
        let prev = make_prev_with_headers(&[("cache-control", "max-age=60, immutable")], base);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "immutable_cache_never_stale",
            ]),
        );
        assert!(v.is_none(), "unconditional fresh use should not warn");
    }

    /// **An entry still arriving when the request left is no entry it
    /// revalidated early.** Its request left twenty seconds before its stamp
    /// and the judged one ten seconds before its own, a second later: the
    /// answer was on the wire when the request left, and may not have reached
    /// the cache. This was reported, reading the answer as stored and the time
    /// since it as negative and clamped.
    #[test]
    fn an_entry_still_arriving_when_the_request_left_was_not_revalidated_early() {
        let rule = ImmutableCacheNeverStale;
        let base = jiff::Timestamp::now();
        let mut prev = make_prev_with_headers(&[("cache-control", "max-age=50, immutable")], base);
        // add age header
        prev.response
            .as_mut()
            .unwrap()
            .headers
            .append("age", HeaderValue::from_static("5"));
        prev.timing.duration_ms = 20_000;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(1);
        tx.timing.duration_ms = 11_000;
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "immutable_cache_never_stale",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn conditional_no_freshness_skips() {
        let rule = ImmutableCacheNeverStale;
        let base = jiff::Timestamp::now();
        let prev = make_prev_with_headers(&[("cache-control", "immutable")], base);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        // freshness lifetime zero, so no violation should be reported
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "immutable_cache_never_stale"
            ]),
        )
        .is_none());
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
                ("cache-control", "max-age=600, immutable"),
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
            &ImmutableCacheNeverStale,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "immutable_cache_never_stale",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(
            found
                .iter()
                .any(|id| id == "cache_control_immutable_ignored"),
            expect_finding,
            "{found:?}"
        );
    }
}
