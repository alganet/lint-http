// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::conditional::CONDITIONAL_REDUNDANT;
use crate::violations::ViolationDef;

/// One entry, and it used to be two findings. The other half — a stale entry
/// refetched without a conditional request — is `cached_validators_reused`'s,
/// whose gate is the wider one, so it went rather than being declared beside
/// it.
static DECLARED: &[&ViolationDef] = &[&CONDITIONAL_REDUNDANT];

/// Ensure that the freshness lifetime advertised by
/// `Cache-Control: max-age=<seconds>` is actually respected by a client or
/// cache when re-requesting a resource.
///
/// The rule looks back at the most recent previous response for the same
/// client+resource that carried a valid `max-age` directive.  It computes an
/// approximate current "age" for that response based on the captured
/// timestamp, any `Age` header, its `Date`, and the elapsed time since it was
/// seen, and reports one thing: a conditional request
/// (`If-None-Match`/`If-Modified-Since`) issued while the stored response is
/// still within its freshness lifetime, which revalidates a copy nothing had
/// made doubtful.
///
/// The other side of that comparison — a stale entry refetched with no
/// conditional request — was reported here too, and is
/// `cached_validators_reused`'s: that rule asks for a validator on the stored
/// response and no precondition on this request and never consults freshness,
/// so its gate is the wider one and every finding this arm could make it makes
/// already.
pub struct MaxAgeDirectiveValid;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9111_4_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("4.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-4.2",
    note: "Freshness — fresh/stale definitions, and reuse without contacting the origin as an efficiency opportunity (age itself is calculated per §4.2.3)",
};

impl RuleMeta for MaxAgeDirectiveValid {
    fn id(&self) -> &'static str {
        "max_age_directive_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Stateful max-age directive validity")
    }

    fn description(&self) -> &'static str {
        "Responses tagged with a `Cache-Control` `max-age=<seconds>` directive promise that the representation may safely be reused without revalidation for `<seconds>` seconds after it was stored.\n\nThis rule reconstructs a very small piece of cache state for a given client+resource by examining the most recent prior response the request now presented could have been answered from, and reading a parseable `max-age` directive off it: when more than one stored response suits, §4 has a cache use the most recent, so an older fresh response behind a newer entry that carries none, or carries `no-cache`, is not the one the request met.  It then computes the stored response's age the way RFC 9111 §4.2.3 does with what a capture carries: the larger of the `Age` it stated, aged by the time its own exchange took to arrive, and the apparent age its own `Date` gives against the moment it arrived, plus the time elapsed since. An entry with no `Age` whose `Date` was already old on arrival is that old.\n\nOne thing is reported: sending a **conditional request** (`If-None-Match` or `If-Modified-Since`) while the cached copy is still fresh (age < max‑age).  Revalidation at this point is a redundant round‑trip — a fresh response can be reused without contacting the origin at all.\n\n**Fresh for the cache that sent the request.** A request carrying `Via` came through a proxy or a gateway (RFC 9110 §7.6.3), which may be a shared cache, and for a shared cache `s-maxage` overrides `max-age` (RFC 9111 §5.2.2.10). Such a request is reported only while the entry is fresh under both.\n\n**Unless the request refused the stored response itself.** A request carrying `no-cache` (or `Pragma: no-cache` with no `Cache-Control`), a `max-age` the entry has outlived, or a `min-fresh` it cannot meet has told the cache not to reuse the entry unvalidated (RFC 9111 §5.2.1). That is what a browser sends on a reload, and it is not reported: the round-trip is the one the client asked for.\n\nIt is an efficiency finding rather than a protocol violation: RFC 9111 §4.2 frames fresh reuse as something a cache *can* do, not an obligation, so the entry names no sentence.  The exception is `Cache-Control: immutable`, which does turn early revalidation into a SHOULD NOT; that is [a separate rule](immutable_cache_never_stale.md).\n\n**The other side of the comparison is not reported here.** A stale entry refetched without a conditional request is [`cached_validators_reused`](cached_validators_reused.md)'s finding, from the same evidence: that rule asks for a validator on the stored response and no precondition on this request, without consulting freshness at all, so it makes every report this rule could make and does not need the freshness estimate to make it.\n\n**Nor is a revalidation after the client's own write.** A `2xx` or `3xx` answer to an unsafe method — `POST`, `PUT`, `PATCH`, `DELETE`, or any method whose safety is unknown — sent by the same client to the same URI makes its cache invalidate the stored responses for that URI (RFC 9111 §4.4): remove them, or mark them as needing validation before they are used. Either way the fresh entry is not one the next request could be served from, and the conditional request is owed. An entry stored after the write is fresh again and is read as before.\n\n**Nor after a write elsewhere that names the URI.** A `2xx` or `3xx` to an unsafe method on another URI of the same origin whose `Location` or `Content-Location` names this one lets a cache invalidate this one too (RFC 9111 §4.4, a MAY). A cache that did holds no fresh entry, so the revalidation may be owed, and it is not reported. A field naming a URI on another origin invalidates nothing there.\n\n**Nor after a `HEAD` that staled the entry.** A `HEAD` answered `200` whose response matches the stored one in no validator field it carries (`ETag`, `Last-Modified`), or states another `Content-Length`, makes a cache consider the stored response stale (RFC 9111 §4.3.5), so the revalidation that follows is owed. A `HEAD` that matches freshens the entry rather than staling it, and the revalidation after it is read as before."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9111_4_2]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// examines both request and past responses
    /// The client. The directive this rule is named after is the server's,
    /// and that is the yardstick: what the finding reports is a precondition
    /// the *request* carried while the copy it revalidates was still fresh,
    /// and the request is the message the evidence was found in. Its two
    /// siblings — the stale entry refetched without a validator, and the
    /// `immutable` response revalidated early — say the same.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("— fresh entry reused without conditional headers"),
                snippet: "> GET /data HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=60\n\n# thirty seconds later, no request is even sent (cache hit), so linter\n# never observes a transaction.  If a request were visible, it would not\n# include conditional headers during the freshness window.",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— stale entry revalidated"),
                snippet: "> GET /data HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=1\n< ETag: \"v1\"\n\n# later, after expiry:\n> GET /data HTTP/1.1\n> Host: example.com\n> If-None-Match: \"v1\"    # conditional request used",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a method the stored entry could not have answered"),
                snippet: "> OPTIONS /data HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=600\n\n# later, a GET for the same resource, carrying a validator from an entry\n# this linter never saw:\n> GET /data HTTP/1.1\n> Host: example.com\n> If-None-Match: \"v1\"\n\n# no cache stores an OPTIONS response, so its max-age describes no entry and\n# this GET revalidated nothing early",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a validator for a variant this request did not select"),
                snippet: "> GET /style.css HTTP/1.1\n> Host: example.com\n> Accept-Encoding: gzip\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=600\n< Vary: Accept-Encoding\n< ETag: \"v1\"\n\n# later, the same resource asked for without a coding preference:\n> GET /style.css HTTP/1.1\n> Host: example.com\n> If-None-Match: \"v1\"\n\n# the fresh entry is the gzip variant, which could not have answered this\n# request, so the round trip was not spent confirming a copy it could use",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a reload, which refuses the stored response itself"),
                snippet: "> GET /data HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=60\n< Age: 5\n< ETag: \"v1\"\n\n# the user reloads: the browser asks for a response no older than 0s\n> GET /data HTTP/1.1\n> Host: example.com\n> Cache-Control: max-age=0\n> If-None-Match: \"v1\"\n\n# the stored response is older than the request accepts, so validating it is\n# what the client asked for",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a revalidation after the client's own write"),
                snippet: "> GET /items/7 HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=60\n< ETag: \"v1\"\n\n> PUT /items/7 HTTP/1.1\n> Host: example.com\n> Content-Length: 12\n\n< HTTP/1.1 204 No Content\n\n# ten seconds later, the client asks for the item again:\n> GET /items/7 HTTP/1.1\n> Host: example.com\n> If-None-Match: \"v1\"\n\n# the PUT made the cache invalidate its entry for /items/7, so validating\n# it before use is required, not early",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— unnecessary revalidation while still fresh"),
                snippet: "> GET /data HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Cache-Control: max-age=60\n< ETag: \"v1\"\n\n# ten seconds later, client inexplicably revalidates\n> GET /data HTTP/1.1\n> Host: example.com\n> If-None-Match: \"v1\"    # age 10 < 60, should not revalidate yet",
            },
        ]
    }
}

impl Rule for MaxAgeDirectiveValid {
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
            // The most recent past response carrying a usable max-age **that this
            // request could have been served from**. A response is not an entry
            // because it stated a lifetime; § 3 decides whether one was stored and
            // § 4 decides whether this request could have been answered from it,
            // and both come before the arithmetic below.
            //
            // The conditions belong in the search rather than after it. Asked only
            // for the newest response with a max-age, this took a stored OPTIONS as
            // the entry a GET revalidated early, and a GET that really did hold a
            // fresh GET entry went unreported because an OPTIONS sat in front of it.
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
            //
            // The helper owns the directive parse. Two of its behaviours matter
            // here: it returns None when no-cache or no-store is also present —
            // which is what this rule wants, since under those directives
            // revalidating is required rather than wasteful — and it reads the
            // value with an integer parse, so a max-age too large for i64 yields
            // None and the resource is skipped rather than treated as long-lived.
            let max_age =
                crate::helpers::cache_control::get_cache_control_max_age(&prev_resp.headers)?;

            // § 4.2.3's age: the larger of the stated `Age`, aged by the entry's
            // own time in transit, and the apparent age `Date` gives on arrival,
            // plus the time since spent in our record.
            // This rule had written out a fourth copy with neither the apparent
            // age nor `Age`'s own grammar, so an entry whose `Date` was weeks old
            // on arrival read as new and its owed revalidation as early.
            // cite(RFC 9111 § 4.2.3): "corrected_initial_age = max(apparent_age, corrected_age_value)"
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

            let has_conditional = tx.request.headers.contains_key("if-none-match")
                || tx.request.headers.contains_key("if-modified-since");

            // The comparison is the max-age definition applied: an age past the advertised
            // seconds is exactly what makes the stored response stale.
            // cite(RFC 9111 § 5.2.2.1): "The max-age response directive indicates that the response is to be considered stale after its age is greater than the specified number of seconds."
            // cite(RFC 9111 § 4.2): "A "fresh" response is one whose age has not yet exceeded its freshness lifetime"
            // Efficiency heuristic, not a violation: no sentence forbids revalidating
            // early. §4.2 frames reuse-while-fresh as an opportunity ("can"), so a
            // conditional request inside the freshness window is a wasted round-trip
            // — which is what this reports. (`immutable` is the one directive that
            // turns this into a SHOULD NOT, and that is a separate rule.)
            // cite(RFC 9111 § 4.2): "When a response is fresh, it can be used to satisfy subsequent requests without contacting the origin server, thereby improving efficiency"
            //
            // **Early against what the client asked for, not against the entry
            // alone.** A request stating `no-cache`, a `max-age` the entry has
            // outlived (a browser's reload is `max-age=0`) or a `min-fresh` it
            // cannot meet has refused the stored response itself, so the
            // round-trip this reports as wasted is the one it asked for.
            //
            // **Fresh for the cache that sent it.** Behind `Via` the sender may
            // be a shared cache, for which `s-maxage` overrides `max-age`, and
            // the helper bounds the window by the shorter; the finding still
            // names `max-age`, which is the lifetime it is true of.
            let lifetime = crate::helpers::cache_control::lifetime_for_any_sender(
                &tx.request.headers,
                &prev_resp.headers,
                max_age,
            );
            if current_age < lifetime
                && has_conditional
                && !crate::helpers::stored_response::request_refuses_entry(
                    &tx.request.headers,
                    current_age,
                    lifetime,
                )
            {
                return Some(ctx.report_with(&CONDITIONAL_REDUNDANT, format!(
                        "Request revalidates a response that is still fresh (age {} < max-age {}), which the client could have reused from storage without asking: the round trip buys nothing until the response is stale",
                        current_age, max_age
                    )));
            }

            // The other side of the comparison was a second finding here: a stale
            // entry refetched with no conditional request though the stored
            // response carried a validator. That is `cached_validators_reused`'s
            // `conditional_missing`, and its gate is the wider one — it asks for a
            // validator on the previous response and no precondition on this
            // request, without consulting freshness at all, so every finding this
            // arm could make it makes already. What the freshness test added was
            // not a second defect but a narrower window on the same one.
            //
            // It also made a report this rule had no business making: with no
            // method gate, a POST re-request without an `If-None-Match` was
            // reported as a missed revalidation, where §13.1.2's SHOULD is written
            // about a GET and a POST's preconditions are `If-Match` and
            // `If-Unmodified-Since`.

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
static REGISTRATION: &dyn crate::rules::Rule = &MaxAgeDirectiveValid;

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

    /// **Early against what the client asked for.** A request that refuses the
    /// entry itself -- a browser's reload is `max-age=0`, a force reload
    /// `no-cache` -- asked for the round-trip this rule reports as wasted. An
    /// entry ten seconds into sixty: `max-age=30` and `min-fresh=50` it still
    /// meets, so those two revalidations were early.
    #[rstest::rstest]
    #[case(&[], true)]
    #[case(&[("cache-control", "max-age=0")], false)]
    #[case(&[("cache-control", "no-cache")], false)]
    #[case(&[("pragma", "no-cache")], false)]
    #[case(&[("cache-control", "max-age=30")], true)]
    #[case(&[("cache-control", "min-fresh=55")], false)]
    #[case(&[("cache-control", "min-fresh=50")], true)]
    fn a_request_that_refused_the_entry_asked_for_the_revalidation(
        #[case] request: &[(&str, &str)],
        #[case] expect_finding: bool,
    ) {
        let base = jiff::Timestamp::now();
        let prev =
            make_prev_with_headers(&[("cache-control", "max-age=60"), ("etag", "\"a\"")], base);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        let mut headers = vec![("if-none-match", "\"a\"")];
        headers.extend_from_slice(request);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&headers);
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &MaxAgeDirectiveValid,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert_eq!(v.is_some(), expect_finding, "{request:?} -> {v:?}");
    }

    /// The finding names the peer that wrote the precondition. A report read
    /// with `--about server` must not carry it, and one read with `--about
    /// client` must.
    #[test]
    fn the_finding_is_about_the_client_that_revalidated_early() {
        let rule = MaxAgeDirectiveValid;
        let base = jiff::Timestamp::now();
        let mut prev = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cache-control", "max-age=600"), ("etag", "\"v1\"")],
        );
        prev.request.method = "GET".to_string();
        prev.timestamp = base;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        tx.request.method = "GET".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v1\"")]);
        let found = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(found.violation, "conditional_redundant");
        assert_eq!(found.party, Some(crate::lint::Party::Client));
    }

    /// RFC 9111 § 4: the method a response answered has to allow it to be used
    /// for the request now presented. A stored `OPTIONS` is no entry for a `GET`
    /// and a stored `GET` is none for an `OPTIONS`, so on neither pairing did a
    /// client revalidate anything early — the origin answered because there was
    /// nothing to answer from.
    #[rstest::rstest]
    #[case("GET", "GET", true)]
    #[case("GET", "HEAD", true)]
    #[case("OPTIONS", "GET", false)]
    #[case("GET", "OPTIONS", false)]
    #[case("GET", "PUT", false)]
    fn an_entry_no_method_pairing_allows_was_not_revalidated_early(
        #[case] stored: &str,
        #[case] presented: &str,
        #[case] expect_finding: bool,
    ) {
        let rule = MaxAgeDirectiveValid;
        let base = jiff::Timestamp::now();
        let mut prev = make_prev_with_headers(&[("cache-control", "max-age=600")], base);
        prev.request.method = stored.to_string();
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.method = presented.to_string();
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v1\"")]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert_eq!(v.is_some(), expect_finding, "{v:?}");
    }

    /// RFC 9111 § 4.1: the entry is stored for the variant the earlier request
    /// selected. A request presenting a different value for a field the response
    /// varies on could not have been answered from it, so its precondition
    /// revalidated nothing and cost nothing.
    #[rstest::rstest]
    #[case(None, None, true)]
    #[case(Some("gzip"), Some("gzip"), true)]
    #[case(None, Some("gzip"), false)]
    #[case(Some("gzip"), None, false)]
    #[case(Some("gzip"), Some("br"), false)]
    fn an_entry_stored_for_another_variant_was_not_revalidated_early(
        #[case] stored: Option<&str>,
        #[case] presented: Option<&str>,
        #[case] expect_finding: bool,
    ) {
        fn asked(e: Option<&str>, cond: bool) -> Vec<(&str, &str)> {
            let mut v: Vec<(&str, &str)> = e.map(|e| ("accept-encoding", e)).into_iter().collect();
            if cond {
                v.push(("if-none-match", "\"v1\""));
            }
            v
        }
        let rule = MaxAgeDirectiveValid;
        let base = jiff::Timestamp::now();
        let mut prev = make_prev_with_headers(
            &[
                ("cache-control", "max-age=600"),
                ("vary", "Accept-Encoding"),
            ],
            base,
        );
        prev.request.headers = crate::test_helpers::make_headers_from_pairs(&asked(stored, false));
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.method = "GET".to_string();
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&asked(presented, true));
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert_eq!(v.is_some(), expect_finding, "{v:?}");
    }

    /// The pairing conditions are in the search, not after it, and this is the
    /// direction that says so: a response the pairing refuses must be stepped
    /// over rather than stopped at. A stored `OPTIONS` in front of a stored
    /// `GET` hid the entry the `GET` really did leave, so filtering without
    /// continuing the walk would trade a false positive for a false negative.
    #[test]
    fn a_refused_response_is_stepped_over_and_the_entry_behind_it_is_found() {
        let rule = MaxAgeDirectiveValid;
        let base = jiff::Timestamp::now();
        let older = make_prev_with_headers(&[("cache-control", "max-age=600")], base);
        let mut newer = make_prev_with_headers(
            &[("cache-control", "max-age=600")],
            base + jiff::SignedDuration::from_secs(1),
        );
        newer.request.method = "OPTIONS".to_string();
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.method = "GET".to_string();
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v1\"")]);
        // newest first, as the history contract requires.
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![newer, older]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        )
        .expect("the GET entry behind the OPTIONS");
        assert_eq!(v.violation, "conditional_redundant");
    }

    #[test]
    fn fresh_unconditional_no_violation() {
        let rule = MaxAgeDirectiveValid;
        let base = jiff::Timestamp::now();

        let prev = make_prev_with_headers(&[("cache-control", "max-age=60")], base);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.timestamp = base + jiff::SignedDuration::from_secs(30);

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert!(v.is_none());
    }

    /// `age == max-age` is stale, so the freshness window has closed and there
    /// is nothing left for this rule to report — the unconditional half of this
    /// test asserted the finding that moved to `cached_validators_reused`.
    #[test]
    fn a_conditional_at_the_exact_boundary_is_not_early() {
        let rule = MaxAgeDirectiveValid;
        let base = jiff::Timestamp::now();

        let prev =
            make_prev_with_headers(&[("cache-control", "max-age=10"), ("etag", "\"a\"")], base);

        // conditional at boundary should be permitted
        let mut tx2 = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx2.client = crate::test_helpers::make_test_client();
        tx2.request.uri = "/resource".to_string();
        tx2.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx2.timestamp = base + jiff::SignedDuration::from_secs(10);
        // Sent at the boundary: the age is judged when the request left.
        tx2.timing.duration_ms = 0;
        let history2 =
            crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(
            crate::test_helpers::run_rule(
                &rule,
                &tx2,
                &history2,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "max_age_directive_valid"
                ]),
            )
            .is_none(),
            "conditional at boundary should not warn"
        );
    }

    /// **The age is the one the request left at.** A record is stamped once
    /// its response is in, and its duration runs from the request's departure,
    /// so a revalidation sent at age 5 that took 15 seconds to answer is
    /// stamped at age 20. The client decided at 5; the stored response was fresh, so the revalidation was early.
    #[rstest::rstest]
    #[case::sent_while_fresh(15000, true)]
    #[case::sent_and_answered_at_once(0, false)]
    fn a_revalidation_is_judged_at_the_age_it_was_sent(
        #[case] duration_ms: u64,
        #[case] reported: bool,
    ) {
        let base = jiff::Timestamp::now();
        let prev =
            make_prev_with_headers(&[("cache-control", "max-age=10"), ("etag", "\"a\"")], base);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(20);
        tx.timing.duration_ms = duration_ms;
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let found = crate::test_helpers::run_rule(
            &MaxAgeDirectiveValid,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert_eq!(found.is_some(), reported, "{found:?}");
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
        let prev =
            make_prev_with_headers(&[("cache-control", "max-age=60"), ("etag", "\"a\"")], base);
        let mut write = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        write.client = crate::test_helpers::make_test_client();
        write.request.method = method.to_string();
        write.request.uri = "/resource".to_string();
        write.timestamp = base + jiff::SignedDuration::from_secs(5);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(304, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);

        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![write, prev]);
        let v = crate::test_helpers::run_rule(
            &MaxAgeDirectiveValid,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert_eq!(
            v.as_ref().map(|v| v.violation.as_str()),
            reported.then_some("conditional_redundant"),
            "{method} -> {status}"
        );
    }

    #[test]
    fn fresh_conditional_reports_violation() {
        let rule = MaxAgeDirectiveValid;
        let base = jiff::Timestamp::now();

        let prev =
            make_prev_with_headers(&[("cache-control", "max-age=60"), ("etag", "\"a\"")], base);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        let v = v.expect("a finding");
        assert_eq!(v.violation, "conditional_redundant");
        assert!(v.message.contains("still fresh"), "{}", v.message);
    }

    #[test]
    fn stale_conditional_is_ok() {
        let rule = MaxAgeDirectiveValid;
        let base = jiff::Timestamp::now();

        let prev =
            make_prev_with_headers(&[("cache-control", "max-age=1"), ("etag", "\"a\"")], base);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(5);

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert!(v.is_none());
    }

    /// A stale entry refetched without a conditional request is
    /// `cached_validators_reused`'s finding, from the same evidence and with a
    /// wider gate — it asks for a validator on the stored response and no
    /// precondition on this request, and never consults freshness. This rule
    /// stopped making it.
    #[test]
    fn a_stale_refetch_belongs_to_the_validator_rule() {
        let rule = MaxAgeDirectiveValid;
        let base = jiff::Timestamp::now();

        let prev =
            make_prev_with_headers(&[("cache-control", "max-age=1"), ("etag", "\"a\"")], base);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.timestamp = base + jiff::SignedDuration::from_secs(5);

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert!(v.is_none(), "{v:?}");
    }

    #[test]
    fn stale_unconditional_no_violation_without_validator() {
        let rule = MaxAgeDirectiveValid;
        let base = jiff::Timestamp::now();

        let prev = make_prev_with_headers(&[("cache-control", "max-age=1")], base);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.timestamp = base + jiff::SignedDuration::from_secs(5);

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn no_max_age_skips() {
        let rule = MaxAgeDirectiveValid;
        let base = jiff::Timestamp::now();

        let prev = make_prev_with_headers(&[("cache-control", "no-store")], base);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn max_age_ignored_when_no_cache_or_no_store() {
        let rule = MaxAgeDirectiveValid;
        let base = jiff::Timestamp::now();

        // previous response had max-age but also no-cache, should be ignored
        let prev = make_prev_with_headers(&[("cache-control", "max-age=60, no-cache")], base);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert!(
            v.is_none(),
            "max-age should be ignored when no-cache present"
        );
    }

    /// § 4.2.3's age takes the apparent age when it is the larger: an entry
    /// with no `Age` whose `Date` was `date_age` seconds old on arrival is that
    /// old, so at 120 + 30 under `max-age=100` it is stale and the
    /// revalidation is owed, while a `Date` of the arrival instant leaves it
    /// fresh at 30.
    #[rstest::rstest]
    #[case(0, true)]
    #[case(120, false)]
    fn the_apparent_age_counts(#[case] date_age: i64, #[case] reported: bool) {
        let base = jiff::Timestamp::now();
        let date = (base - jiff::SignedDuration::from_secs(date_age))
            .strftime("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();
        let prev = make_prev_with_headers(
            &[("cache-control", "max-age=100"), ("date", date.as_str())],
            base,
        );
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(30);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &MaxAgeDirectiveValid,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert_eq!(v.is_some(), reported, "date_age {date_age}: {v:?}");
    }

    /// § 4.2.3 ages the stated `Age` by the stored exchange's own delay: an
    /// entry arriving with `Age: 55` under `max-age=60` after `delay_ms` in
    /// transit is 55 seconds old plus that delay, so revalidated one second
    /// later it is fresh at 56 when it arrived at once, still fresh a
    /// millisecond short of four seconds, and stale at 60 from four.
    #[rstest::rstest]
    #[case(0, true)]
    #[case(3_999, true)]
    #[case(4_000, false)]
    #[case(10_000, false)]
    fn the_response_delay_ages_the_stated_age(#[case] delay_ms: u64, #[case] reported: bool) {
        let base = jiff::Timestamp::now();
        let mut prev =
            make_prev_with_headers(&[("cache-control", "max-age=60"), ("age", "55")], base);
        prev.timing.duration_ms = delay_ms;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(1);
        tx.timing.duration_ms = 0;
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &MaxAgeDirectiveValid,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert_eq!(v.is_some(), reported, "delay_ms {delay_ms}: {v:?}");
    }

    /// Behind `Via` the sender may be a shared cache, for which `s-maxage`
    /// overrides `max-age`; at age 30 an entry with `s-maxage=10` is stale for
    /// it, and with no `s-maxage` it is fresh for every cache.
    #[rstest::rstest]
    #[case(&[], "max-age=100, s-maxage=10", true)]
    #[case(&[("via", "1.1 varnish")], "max-age=100, s-maxage=10", false)]
    #[case(&[("via", "1.1 varnish")], "max-age=100, s-maxage=60", true)]
    #[case(&[("via", "1.1 varnish")], "max-age=100", true)]
    fn a_shared_cache_reads_s_maxage(
        #[case] request: &[(&str, &str)],
        #[case] stored_cc: &str,
        #[case] reported: bool,
    ) {
        let base = jiff::Timestamp::now();
        let prev = make_prev_with_headers(&[("cache-control", stored_cc)], base);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        let mut headers = vec![("if-none-match", "\"a\"")];
        headers.extend_from_slice(request);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&headers);
        tx.timestamp = base + jiff::SignedDuration::from_secs(30);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &MaxAgeDirectiveValid,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert_eq!(v.is_some(), reported, "{request:?} {stored_cc}: {v:?}");
    }

    #[test]
    fn age_header_affects_freshness() {
        let rule = MaxAgeDirectiveValid;
        let base = jiff::Timestamp::now();

        // age header 10 + elapsed 30 = 40 < max-age 100
        let prev = make_prev_with_headers(&[("cache-control", "max-age=100"), ("age", "10")], base);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx.timestamp = base + jiff::SignedDuration::from_secs(30);

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert!(v.is_some(), "expected violation because still fresh");
    }

    /// The `Age` seeding still decides freshness, which is what this pins now
    /// that the stale half is another rule's: 15 seconds of stored age against
    /// a `max-age` of 10 closes the window, so a request arriving with no
    /// precondition is nothing this rule has to say.
    #[test]
    fn the_age_header_closes_the_window() {
        let rule = MaxAgeDirectiveValid;
        let base = jiff::Timestamp::now();

        // age header 15 + elapsed 0 = 15 > max-age 10
        let prev = make_prev_with_headers(
            &[
                ("cache-control", "max-age=10"),
                ("age", "15"),
                ("etag", "\"a\""),
            ],
            base,
        );
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.timestamp = base;

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert!(v.is_none(), "{v:?}");
    }

    #[test]
    fn max_age_zero_behaviour() {
        let rule = MaxAgeDirectiveValid;
        let base = jiff::Timestamp::now();

        // zero max-age means freshness lifetime is immediate
        let prev =
            make_prev_with_headers(&[("cache-control", "max-age=0"), ("etag", "\"a\"")], base);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.timestamp = base;
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![prev.clone()]);
        // `age == max-age` is stale, so there is no freshness window at all and
        // neither request below is early. The unconditional one used to be
        // reported here; it is `cached_validators_reused`'s.
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert!(v.is_none(), "{v:?}");

        // conditional at same moment is appropriate (entry stale) and should NOT trigger a violation
        let mut tx2 = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx2.client = crate::test_helpers::make_test_client();
        tx2.request.uri = "/resource".to_string();
        tx2.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx2.timestamp = base;
        let history2 =
            crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(
            crate::test_helpers::run_rule(
                &rule,
                &tx2,
                &history2,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "max_age_directive_valid"
                ]),
            )
            .is_none(),
            "conditional at boundary should not warn"
        );
    }

    #[test]
    fn negative_elapsed_is_clamped() {
        let rule = MaxAgeDirectiveValid;
        let base = jiff::Timestamp::now();

        // The request left while that answer was still arriving: recorded
        // after it, it departed ten seconds before its stamp, so the time
        // since is negative.
        let mut prev =
            make_prev_with_headers(&[("cache-control", "max-age=5"), ("etag", "\"a\"")], base);
        prev.timing.duration_ms = 20_000;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.uri = "/resource".to_string();
        tx.timestamp = base + jiff::SignedDuration::from_secs(1);
        tx.timing.duration_ms = 11_000;
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        // age computed from elapsed clamped to 0 yields fresh state; no violation expected
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn cache_control_max_age_helper_tests() {
        use crate::helpers::cache_control::get_cache_control_max_age;

        // no header
        let mut hm = hyper::HeaderMap::new();
        assert!(get_cache_control_max_age(&hm).is_none());

        hm.append("cache-control", "max-age=30".parse().unwrap());
        assert_eq!(get_cache_control_max_age(&hm), Some(30));

        // multiple directives (extensions allowed), comma and semicolon should both work
        hm.clear();
        hm.append("cache-control", "private, max-age=5".parse().unwrap());
        assert_eq!(get_cache_control_max_age(&hm), Some(5));

        // invalid number
        hm.clear();
        hm.append("cache-control", "max-age=abc".parse().unwrap());
        assert!(get_cache_control_max_age(&hm).is_none());

        // negative value not allowed
        hm.clear();
        hm.append("cache-control", "max-age=-1".parse().unwrap());
        assert!(get_cache_control_max_age(&hm).is_none());

        // explicit directives that forbid caching result in None
        hm.clear();
        hm.append("cache-control", "max-age=30, no-store".parse().unwrap());
        assert!(get_cache_control_max_age(&hm).is_none());
        hm.clear();
        hm.append("cache-control", "no-cache, max-age=30".parse().unwrap());
        assert!(get_cache_control_max_age(&hm).is_none());

        // directive name is case-insensitive
        hm.clear();
        hm.append("cache-control", "Max-Age=7".parse().unwrap());
        assert_eq!(get_cache_control_max_age(&hm), Some(7));
        hm.clear();
        hm.append("cache-control", "MAX-AGE=8".parse().unwrap());
        assert_eq!(get_cache_control_max_age(&hm), Some(8));
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "max_age_directive_valid");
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
            &[("cache-control", "max-age=60"), ("etag", "\"a\"")],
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
            &MaxAgeDirectiveValid,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["max_age_directive_valid"]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(
            found.iter().any(|id| id == "conditional_redundant"),
            expect_finding,
            "{found:?}"
        );
    }
}
