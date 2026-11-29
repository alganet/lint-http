// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};

/// Ensure that responses for a given resource do not regress in their
/// representation date.  This is a heuristic, not a direct spec check: RFC 9111
/// §4.2.4 forbids a cache from generating a *stale* response, but it defines
/// "stale" against the §4.2 freshness calculation, which this rule performs
/// only where the response carries its terms — and where it does, the
/// arithmetic decides: a response whose lifetime exceeds its age is fresh and
/// is not reported, whatever its representation time says against the
/// history.  Elsewhere we approximate the observable symptom — a later response
/// carrying an older `Last-Modified` (RFC 9110 §8.8.2, the representation's own
/// modification time) than one already seen for the same URI.  `Date` is not
/// read, for the reasons `rep_time` gives: it names no version, and the one
/// shape it could still show is a copy past a lifetime that may have been
/// written for the caches after a gateway.  Only a GET or HEAD
/// response that carries the resource is read at all — see
/// `dates_the_resource`.  The engine keys the history it hands this rule on the
/// client and the request target; the method and the Vary secondary key are
/// read off each entry, by `dates_the_resource` and
/// `selects_the_same_representation`.  What the key still misses is a validator
/// such as `ETag`, so two representations one origin distinguishes and `Vary`
/// does not are read as one.
pub struct CacheCoherence;

/// Whether a response times the *target resource* rather than the exchange
/// that asked for it. Both halves of the question have to be asked, because a
/// 200 is not one answer: § 15.3.1 tabulates six, one per method.
///
/// **The status.** A 200 carries the resource and so does a 206, which
/// transfers parts of the very same selected representation. Nothing else
/// does: a 3xx describes where to go next, a 4xx or 5xx describes what went
/// wrong, and a 204 or a 304 carries no representation at all. Those are
/// generated when the request arrives, so their `Date` is the moment of asking
/// — while a cache hit for the resource legitimately carries the *stored*
/// response's `Date`, which is older by design.
///
/// **The method.** Even at 200 the content is a representation of the target
/// resource only for GET and, per § 4.3.5 of the caching specification,
/// for the HEAD that would have been that GET without the body. Answering
/// OPTIONS it represents the communication options, answering TRACE it is a
/// copy of our own request, answering POST or PUT it is the status of the
/// action. None of those has a modification time the resource owns, and none
/// of them shares a cache entry with the GET: reading their `Date` as the
/// resource's is the same category error as reading a 304's.
///
/// Letting either kind onto the timeline poisons it: a single conditional
/// request answered `304`, or one `TRACE` refused with `405`, or one `OPTIONS`
/// answered now, raises the maximum to *now*, and every subsequent cache hit
/// for the resource reads as a representation that went backwards. That is not
/// a stale response, it is two different kinds of message read off one clock.
///
/// The rule already declined to *report* on a 304 for exactly this reason. The
/// same sentence rules it out as something to report *against*.
fn dates_the_resource(method: &str, status: u16) -> bool {
    // cite(RFC 9110 § 15.3.1): "The content sent in a 200 response depends on the request method."
    // cite(RFC 9111 § 4.3.5): "A response to the HEAD method is identical to what an equivalent request made with a GET would have been, without sending the content."
    // Compared exactly, because the method token is case-sensitive: `Get` names
    // no method, so neither of the two sentences above is about it and nothing
    // says its response dates the resource.
    // cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
    if !matches!(method, "GET" | "HEAD") {
        return false;
    }
    // cite(RFC 9110 § 15.3.7): "The 206 (Partial Content) status code indicates that the server is successfully fulfilling a range request for the target resource by transferring one or more parts of the selected representation."
    // cite(RFC 9110 § 15.4.5): "there is no need for the server to transfer a representation of the target resource because the request indicates that the client, which made the request conditional, already has a valid representation"
    // cite(RFC 9110 § 15.5): "Except when responding to a HEAD request, the server SHOULD send a representation containing an explanation of the error situation, and whether it is a temporary or permanent condition."
    matches!(status, 200 | 206)
}

/// Whether the stored response's `Vary` lets these two requests read the same
/// entry — that is, whether the two responses are timestamps of one selected
/// representation or of two.
///
/// `Vary` is the cache key's second half. A response that nominates
/// `Accept-Encoding` is stored once per encoding, and the compressed variant of
/// a page carrying a `Last-Modified` a few seconds apart from the identity one
/// is two files built at two moments, not one file that went backwards. The
/// rule reported that difference as a stale response, on origins that were
/// serving both variants correctly.
///
/// The question is § 4's, asked of every reader that pairs a stored response
/// with a later request, so the reading lives with the other conditions on
/// that pairing in [`crate::helpers::stored_response`]; what it tolerates,
/// and why the strict direction is the right one, is written there.
fn selects_the_same_representation(
    stored: &crate::http_transaction::ResponseInfo,
    stored_request: &hyper::HeaderMap,
    presented: &hyper::HeaderMap,
) -> bool {
    crate::helpers::stored_response::selecting_fields_match(
        stored_request,
        &stored.headers,
        presented,
    )
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
use crate::violations::cache::{CACHE_RESPONSE_CONFLICTING, RFC_9111_4_2, RFC_9111_4_2_4};
use crate::violations::ViolationDef;

/// One entry, and it belongs to a subject about caches rather than about
/// fields: what this rule sees is two responses disagreeing, and § 4.2.4's
/// MUST NOT is what makes that disagreement worth reporting.
static DECLARED: &[&ViolationDef] = &[&CACHE_RESPONSE_CONFLICTING];
const RFC_9110_8_8_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.8.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.2",
    note: "Last-Modified — the representation's modification time (preferred signal)",
};
const RFC_9110_6_6_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("6.6.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-6.6.1",
    note: "Date — the message's origination time, which names no version and is not read",
};
const RFC_9110_3_7: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("3.7"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-3.7",
    note: "A gateway answers as the origin server, so a lifetime it writes addresses the caches after it",
};
const RFC_9111_4_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("4.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-4.1",
    note: "Vary — the cache key's second half, so two variants are two timelines",
};
const RFC_9110_15_3_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("15.3.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.1",
    note: "200 OK — what its content represents depends on the request method",
};
const RFC_9111_4_3_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("4.3.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-4.3.5",
    note: "HEAD answers as the GET would have, so it dates the same resource",
};
const RFC_9110_15_3_7: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("15.3.7"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.7",
    note: "206 Partial Content — parts of the same selected representation, so it dates it",
};
const RFC_9110_15_4_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("15.4.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4.5",
    note: "304 Not Modified — conveys no representation, so it dates nothing",
};
const RFC_9110_15_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("15.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5",
    note: "4xx Client Error — the representation explains the error, not the resource",
};

impl RuleMeta for CacheCoherence {
    fn id(&self) -> &'static str {
        "cache_coherence"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Cache coherence ensures that once a newer representation of a resource is\navailable, earlier (stale) copies are not inadvertently served without\nrevalidation or invalidation.  Misconfigured caches or origin servers may\nreturn an older version of a document after a newer one has been observed.\n\nThis rule reconstructs a simple timeline for each resource observed by the\nclient from the `Last-Modified` header of its responses.  If a subsequent\nresponse for the *same URI* carries a `Last-Modified` strictly older than one\nseen previously, we report a violation — two responses disagree about which\nversion of the resource is current.  The finding quotes both values and says\nwhether the later response carried `Age`, since a cache holding an old copy\nand two servers that disagree are two different repairs.\n\n`Date` is not read.  It names when a message was sent and no version, so two\nresponses out of order on it are two servers' clocks.  The one shape it could\nstill show is a copy served with an `Age` past the lifetime it states, and\nthat lifetime may be a gateway's: a gateway answers as the origin server, the\nlifetime it writes addresses the caches after it, and a proxy cannot tell\nthat edge from a shared cache serving something stale.  A `Last-Modified` is\nnever compared with a `Date` either: within one response the edit precedes\nthe sending, so comparing across them reports a page whose siblings simply\nomit `Last-Modified` as stale.\n\nOnly transactions whose response contains a parseable `Last-Modified` are\nexamined; a missing or unparseable one is ignored.  Only a 200 or a 206\nanswering a GET or a HEAD joins the timeline, on either side of the\ncomparison.  Those carry the resource; a 3xx, a 4xx, a 5xx, a 204 or a 304\nis generated when the request arrives and carries no representation of it,\nand even a 200 represents the communication options rather than the\nresource when it answers an OPTIONS, or our own request when it answers a\nTRACE.  None of those has a modification time the resource owns.\n\nA previous response is compared only when its `Vary` nominates nothing the\ntwo requests wrote differently.  Two encodings of one page are two stored\nentries, and the timestamps of one say nothing about the freshness of the\nother.\n\nA response that carries the terms of §4.2's definition is judged by the\ndefinition rather than by the timeline.  Where `max-age`, `s-maxage` or\n`Expires` gives a freshness lifetime and `Age` or `Date` gives a current\nage, a lifetime that exceeds the age makes the response fresh, and a fresh\nresponse is one a cache on the path was permitted to serve — a cache\nhit under `max-age=600` with `Age: 31` is not stale because a sibling node\nhanded over a newer copy five seconds earlier.  Such a response is not\nreported.  The lifetime is the longest any cache was granted: RFC 9213's\n`CDN-Cache-Control` gives CDN caches their own, which they use in place of\n`Cache-Control`, so `max-age=600` beside a targeted `max-age=3600` at\n`Age: 1800` is a copy the CDN was permitted to serve; and a `no-store`\nbeside `must-understand` binds only the caches that do not implement it\n(RFC 9111 §5.2.2.3), so the lifetime written beside it still counts.  The\ntargeted field is read as the Dictionary it is defined as: empty or\nunparsable, it is ignored, and a lifetime written as a String or a Decimal\ngrants nothing.  One whose age has run past every lifetime, or one that\nadvertises no lifetime at all, is reported by the timeline as before."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9111_4_2_4,
            RFC_9111_4_2,
            RFC_9111_4_1,
            RFC_9110_8_8_2,
            RFC_9110_6_6_1,
            RFC_9110_3_7,
            RFC_9110_15_3_1,
            RFC_9111_4_3_5,
            RFC_9110_15_3_7,
            RFC_9110_15_4_5,
            RFC_9110_15_5,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "> GET /foo HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Date: Wed, 21 Oct 2015 07:28:00 GMT\n\n> GET /foo HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Date: Wed, 21 Oct 2015 08:28:00 GMT",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— using `Last-Modified`"),
                snippet: "< HTTP/1.1 200 OK\n< Last-Modified: Wed, 21 Oct 2015 08:28:00 GMT\n\n< HTTP/1.1 200 OK\n< Last-Modified: Wed, 21 Oct 2015 09:00:00 GMT",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— out‑of‑order `Date` from two servers"),
                snippet: "< HTTP/1.1 200 OK\n< Date: Wed, 21 Oct 2015 08:28:00 GMT\n\n< HTTP/1.1 200 OK\n< Date: Wed, 21 Oct 2015 08:27:51 GMT    # no Age: another server's clock",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— the representation was replaced in between"),
                snippet: "> GET /foo HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Last-Modified: Wed, 21 Oct 2015 08:28:00 GMT\n\n> PUT /foo HTTP/1.1\n> Host: example.com\n> Content-Length: 0\n\n< HTTP/1.1 204 No Content\n\n> GET /foo HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Last-Modified: Wed, 21 Oct 2015 07:00:00 GMT    # an older file, put back",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a copy past the lifetime a gateway wrote, behind a newer `Date`"),
                snippet: "< HTTP/1.1 200 OK\n< Date: Wed, 21 Oct 2015 08:28:00 GMT\n< Cache-Control: max-age=60\n\n< HTTP/1.1 200 OK\n< Date: Wed, 21 Oct 2015 07:28:00 GMT\n< Cache-Control: max-age=60\n< Age: 3700    # max-age addresses the caches after the gateway",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a CDN's copy inside the lifetime the origin wrote for it"),
                snippet: "< HTTP/1.1 200 OK\n< Last-Modified: Wed, 21 Oct 2015 08:28:00 GMT\n< Cache-Control: max-age=600\n\n< HTTP/1.1 200 OK\n< Last-Modified: Wed, 21 Oct 2015 07:00:00 GMT\n< Cache-Control: max-age=600\n< CDN-Cache-Control: max-age=3600\n< Age: 1800    # stale to other caches, fresh to the CDN that served it",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— `Last-Modified` decreases"),
                snippet: "< HTTP/1.1 200 OK\n< Last-Modified: Wed, 21 Oct 2015 08:28:00 GMT\n\n< HTTP/1.1 200 OK\n< Last-Modified: Wed, 21 Oct 2015 07:00:00 GMT    # stale copy",
            },
        ]
    }
}

impl Rule for CacheCoherence {
    fn needs_response(&self) -> bool {
        // the rule only inspects server responses; request headers are used
        // to identify the resource but nothing else is required.
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            let resp = tx.response.as_ref()?;

            // Only a response that carries the resource itself belongs on the
            // timeline — as the message being judged and as one it is judged
            // against.
            if !dates_the_resource(&tx.request.method, resp.status) {
                return None;
            }

            // The representation time, read off `Last-Modified`: it timestamps
            // the *representation* itself, so a decrease directly signals the
            // representation went backwards. The value is returned as the field
            // wrote it too, so the finding can name the octets an operator will
            // find on the wire. The HTTP-date grammar is owned by the parse
            // helper (§5.6.7).
            //
            // `Date` is not read. It is when the message was sent and names no
            // version, so two responses out of order on it are two servers'
            // clocks — a mirror pool whose nodes disagree by seconds produces
            // nothing else. The one shape it could still show is a copy served
            // with an `Age` past the lifetime it states, and that is stale only
            // if the lifetime was written for the cache that served it. A
            // gateway answers as the origin server, so a lifetime it writes
            // addresses the caches after it, and a proxy cannot tell that edge
            // from a shared cache.
            // cite(RFC 9110 § 8.8.2): "The "Last-Modified" header field in a response provides a timestamp indicating the date and time at which the origin server believes the selected representation was last modified"
            // cite(RFC 9110 § 6.6.1): "The "Date" header field represents the date and time at which the message was originated"
            // cite(RFC 9110 § 3.7): "All HTTP requirements applicable to an origin server also apply to the outbound communication of a gateway."
            fn rep_time(headers: &hyper::HeaderMap) -> Option<(jiff::Timestamp, &str)> {
                let s = headers.get("last-modified")?.to_str().ok()?.trim();
                let dt = crate::http_date::parse_http_date_to_datetime(s).ok()?;
                Some((dt, s))
            }

            let (curr_time, curr_value) = rep_time(&resp.headers)?; // nothing we can compare
            let served_from_storage = resp.headers.get("age").and_then(|v| v.to_str().ok());

            // Scan previous history entries for the same URI and track the largest
            // `Last-Modified` among them.
            //
            // The scan stops at a non-error response to an unsafe method: the
            // representation was replaced there, and § 4.4 had every cache on
            // the path let go of the copies it held, so nothing before it bounds
            // what a later response may carry. A replacement restored from a
            // backup, or uploaded with its own modification date, is older and
            // current.
            //
            // The replacement is the resource's, so any client's write ends the
            // scan: the history holds every client's exchanges with this target
            // (`ByResourceAll`), and the dates compared are only the ones this
            // client was sent.
            let mut max_prev: Option<(jiff::Timestamp, &str)> = None;
            for (prev, prev_resp) in
                crate::helpers::stored_response::own_responses_since_replacement(
                    history, &tx.client,
                )
            {
                // The URI half of the cache key is the engine's: this rule is
                // registered `ByResourceAll`, so every entry here already has this
                // request target. The rule used to test it again, which was a
                // test that could not be false. The method and the Vary secondary
                // key are the rest of the key, and both are read off the entry
                // below.
                if !dates_the_resource(&prev.request.method, prev_resp.status) {
                    continue;
                }
                if !selects_the_same_representation(
                    prev_resp,
                    &prev.request.headers,
                    &tx.request.headers,
                ) {
                    continue;
                }
                if let Some((t, value)) = rep_time(&prev_resp.headers) {
                    if max_prev.is_none_or(|(existing, _)| t > existing) {
                        max_prev = Some((t, value));
                    }
                }
            }

            // A representation going backwards in time across two responses is the observable
            // form of a cache serving something it should have revalidated. §4.2.4's MUST NOT
            // is the requirement this heuristic stands in for, where the response does not
            // carry §4.2's terms itself; where it does, they decide, below.
            // cite(RFC 9111 § 4.2.4): "A cache MUST NOT generate a stale response unless it is disconnected or doing so is explicitly permitted by the client or origin server"
            if let Some((prev_max, prev_value)) = max_prev {
                if curr_time < prev_max {
                    // The shape is only a stand-in for the definition, and a response
                    // that carries the definition's terms is judged by them. A cache hit
                    // under `max-age=600` with `Age: 31` is fresh, and a fresh response
                    // is exactly what § 4.2.4 permits a cache to serve — however much
                    // newer the representation a sibling node handed over moments
                    // before. Only a response past its lifetime, or one that states no
                    // lifetime at all, is left for the shape to describe. The lifetime is
                    // the longest some cache on the path was granted: a `CDN-Cache-Control`
                    // one the origin wrote for its CDN, or the one beside a `no-store` that
                    // `must-understand` addresses to the caches that do not implement it.
                    // cite(RFC 9111 § 4.2): "response_is_fresh = (freshness_lifetime > current_age)"
                    if crate::helpers::cache_control::fresh_when_observed(
                        &resp.headers,
                        tx.departed(),
                        tx.timestamp,
                    ) {
                        return None;
                    }
                    // The sentence names both values as written, and what
                    // the response says about where it came from, because those
                    // are what differ between the two repairs: a cache holding an
                    // old copy, or two servers that disagree. `Age` is what a cache
                    // MUST write when it serves a stored response unvalidated, so its
                    // absence says no cache on the path served one.
                    // cite(RFC 9111 § 4): "When a stored response is used to satisfy a request without validation, a cache MUST generate an Age header field (Section 5.1), replacing any present in the response with a value equal to the stored response's current_age; see Section 4.2.3."
                    let uri = &tx.request.uri;
                    let message = match served_from_storage {
                        Some(age) => format!(
                            "A response for '{uri}' carries Last-Modified '{curr_value}', older \
                             than the '{prev_value}' an earlier response for it carried, and \
                             was served from storage (Age: {age})"
                        ),
                        None => format!(
                            "A response for '{uri}' carries Last-Modified '{curr_value}', older \
                             than the '{prev_value}' an earlier response for it carried, and \
                             no Age: no cache on the path says it served a stored copy"
                        ),
                    };
                    return Some(ctx.report_with(&CACHE_RESPONSE_CONFLICTING, message));
                }
            }

            None
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CacheCoherence;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn make_resp_tx(
        uri: &str,
        status: u16,
        headers: &[(&str, &str)],
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, headers);
        tx.request.uri = uri.to_string();
        tx
    }

    /// The same, for the Vary dimension: what the request wrote matters only
    /// when the stored response nominated the field.
    fn make_negotiated_tx(
        uri: &str,
        req_headers: &[(&str, &str)],
        status: u16,
        headers: &[(&str, &str)],
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = make_resp_tx(uri, status, headers);
        for (name, value) in req_headers {
            tx.request.headers.insert(
                hyper::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                hyper::header::HeaderValue::from_str(value).unwrap(),
            );
        }
        tx
    }

    /// The same, for the method dimension: `make_resp_tx` answers a GET.
    fn make_method_tx(
        method: &str,
        uri: &str,
        status: u16,
        headers: &[(&str, &str)],
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = make_resp_tx(uri, status, headers);
        tx.request.method = method.to_string();
        tx
    }

    /// A response timed by `Last-Modified`, the one field the rule reads, so a
    /// test of what joins the timeline has to be written with one or it passes
    /// because nothing could fire.
    fn edited(last_modified: &str) -> [(&str, &str); 1] {
        [("last-modified", last_modified)]
    }

    #[test]
    fn no_violation_without_history() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let tx = make_resp_tx(
            "https://example.com/foo",
            200,
            &edited("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        let history = crate::transaction_history::TransactionHistory::empty();
        assert!(crate::test_helpers::run_rule(&rule, &tx, &history, &cfg).is_none());
    }

    #[test]
    fn increasing_last_modified_ok() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let prev = make_resp_tx(
            "https://example.com/foo",
            200,
            &edited("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        let mut curr = make_resp_tx(
            "https://example.com/foo",
            200,
            &edited("Wed, 21 Oct 2015 08:28:00 GMT"),
        );
        curr.timestamp = prev.timestamp + jiff::SignedDuration::from_secs(1);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(&rule, &curr, &history, &cfg,).is_none());
    }

    /// A `Date` names when a message was sent and no version, so two out of
    /// order are two servers' clocks whatever else the later one carries: no
    /// `Age`; an `Age` and no lifetime; or an `Age` past the `max-age` or
    /// `s-maxage` it states, which a gateway answering as the origin server
    /// writes for the caches after it.
    #[rstest]
    #[case(&[])]
    #[case(&[("cache-control", "max-age=0")])]
    #[case(&[("age", "3600")])]
    #[case(&[("cache-control", "max-age=60"), ("age", "3700")])]
    #[case(&[("cache-control", "s-maxage=5"), ("age", "16")])]
    #[case(&[("cache-control", "private, s-maxage=0, max-age=0, must-revalidate"), ("age", "17")])]
    #[case(&[("expires", "0"), ("age", "300")])]
    fn a_date_out_of_order_is_never_reported(#[case] later: &[(&str, &str)]) {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let prev = make_resp_tx(
            "https://example.com/foo",
            200,
            &[
                ("date", "Sat, 19 Sep 2026 21:50:24 GMT"),
                ("cache-control", "max-age=60"),
            ],
        );
        let mut fields = vec![("date", "Sat, 19 Sep 2026 21:50:15 GMT")];
        fields.extend_from_slice(later);
        let mut curr = make_resp_tx("https://example.com/foo", 200, &fields);
        curr.timestamp = prev.timestamp + jiff::SignedDuration::from_secs(2);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(&rule, &curr, &history, &cfg).is_none());
    }

    #[test]
    fn last_modified_decrease_flagged() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let prev = make_resp_tx(
            "https://example.com/foo",
            200,
            &[("last-modified", "Wed, 21 Oct 2015 08:28:00 GMT")],
        );
        let mut curr = make_resp_tx(
            "https://example.com/foo",
            200,
            &[("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")],
        );
        curr.timestamp = prev.timestamp + jiff::SignedDuration::from_secs(1);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(&rule, &curr, &history, &cfg).expect("a finding");
        assert_eq!(v.violation, "cache_response_conflicting");
        assert_eq!(
            v.message,
            "A response for 'https://example.com/foo' carries Last-Modified 'Wed, 21 Oct 2015 \
             07:28:00 GMT', older than the 'Wed, 21 Oct 2015 08:28:00 GMT' an earlier response \
             for it carried, and no Age: no cache on the path says it served a stored copy"
        );
    }

    /// The shape a multi-node CDN serves for a page whose modification time is
    /// its generation time: one node misses and hands over a copy stamped
    /// *now*, and five seconds later a sibling node hits on the copy it stored
    /// half a minute ago. The representation went backwards on the wire and
    /// nothing was served stale: the hit carries `max-age=600` and `Age: 31`,
    /// so § 4.2's arithmetic makes it fresh, and a fresh response is one
    /// every cache on the path was permitted to serve.
    #[test]
    fn a_fresh_hit_behind_a_newer_miss_is_not_stale() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let miss = make_resp_tx(
            "https://example.com/foo",
            200,
            &[
                ("last-modified", "Sun, 30 Aug 2026 01:36:09 GMT"),
                ("cache-control", "max-age=600, must-revalidate"),
            ],
        );
        let mut hit = make_resp_tx(
            "https://example.com/foo",
            200,
            &[
                ("last-modified", "Sun, 30 Aug 2026 01:35:43 GMT"),
                ("cache-control", "max-age=600, must-revalidate"),
                ("age", "31"),
            ],
        );
        hit.timestamp = miss.timestamp + jiff::SignedDuration::from_secs(5);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![miss]);
        assert!(crate::test_helpers::run_rule(&rule, &hit, &history, &cfg).is_none());
    }

    /// The same hit once its lifetime has run out is what the definition calls
    /// stale, and the timeline is allowed to say so.
    #[test]
    fn a_hit_past_its_lifetime_behind_a_newer_miss_is_stale() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let miss = make_resp_tx(
            "https://example.com/foo",
            200,
            &[
                ("last-modified", "Sun, 30 Aug 2026 01:36:09 GMT"),
                ("cache-control", "max-age=600, must-revalidate"),
            ],
        );
        let mut hit = make_resp_tx(
            "https://example.com/foo",
            200,
            &[
                ("last-modified", "Sun, 30 Aug 2026 01:35:43 GMT"),
                ("cache-control", "max-age=600, must-revalidate"),
                ("age", "700"),
            ],
        );
        hit.timestamp = miss.timestamp + jiff::SignedDuration::from_secs(5);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![miss]);
        let v = crate::test_helpers::run_rule(&rule, &hit, &history, &cfg).expect("a finding");
        assert_eq!(v.violation, "cache_response_conflicting");
        assert!(
            v.message
                .ends_with("and was served from storage (Age: 700)"),
            "{}",
            v.message
        );
    }

    /// The hit's own time in transit ages the `Age` it states (§ 4.2.3's
    /// `response_delay`): `Age: 597` under `max-age=600` is fresh when the
    /// answer came at once and 601 seconds old when it took four seconds. The
    /// hit leaves after the miss's answer, so the miss is in its past either way.
    #[test]
    fn a_hit_s_time_in_transit_ages_its_stated_age() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        for (duration_ms, expected_silent) in [(0, true), (4_000, false)] {
            let miss = make_resp_tx(
                "https://example.com/foo",
                200,
                &[
                    ("last-modified", "Sun, 30 Aug 2026 01:36:09 GMT"),
                    ("cache-control", "max-age=600, must-revalidate"),
                ],
            );
            let mut hit = make_resp_tx(
                "https://example.com/foo",
                200,
                &[
                    ("last-modified", "Sun, 30 Aug 2026 01:35:43 GMT"),
                    ("cache-control", "max-age=600, must-revalidate"),
                    ("age", "597"),
                ],
            );
            hit.timestamp = miss.timestamp + jiff::SignedDuration::from_secs(5);
            hit.timing.duration_ms = duration_ms;
            let history =
                crate::transaction_history::TransactionHistory::from_transactions(vec![miss]);
            assert_eq!(
                crate::test_helpers::run_rule(&rule, &hit, &history, &cfg).is_none(),
                expected_silent,
                "after {duration_ms} ms in transit"
            );
        }
    }

    /// A lifetime the response gives only to a shared cache is a lifetime
    /// some conforming cache served it under; and a lifetime a bare
    /// `no-cache` withdraws is no lifetime, so the shape decides again.
    #[test]
    fn the_lifetime_read_is_any_a_conforming_cache_could_use() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        for (cache_control, expected_silent) in [
            ("max-age=0, s-maxage=600", true),
            ("no-cache, max-age=600", false),
        ] {
            let miss = make_resp_tx(
                "https://example.com/foo",
                200,
                &[
                    ("last-modified", "Sun, 30 Aug 2026 01:36:09 GMT"),
                    ("cache-control", cache_control),
                ],
            );
            let mut hit = make_resp_tx(
                "https://example.com/foo",
                200,
                &[
                    ("last-modified", "Sun, 30 Aug 2026 01:35:43 GMT"),
                    ("cache-control", cache_control),
                    ("age", "31"),
                ],
            );
            hit.timestamp = miss.timestamp + jiff::SignedDuration::from_secs(5);
            let history =
                crate::transaction_history::TransactionHistory::from_transactions(vec![miss]);
            assert_eq!(
                crate::test_helpers::run_rule(&rule, &hit, &history, &cfg).is_none(),
                expected_silent,
                "under `{cache_control}`"
            );
        }
    }

    /// A lifetime granted to one class of cache covers the copy that class
    /// served. `CDN-Cache-Control` is the CDN's, read as the Dictionary RFC 9213
    /// defines it, so a field that fails parsing, a lifetime written as a
    /// String or a Decimal, a spent one, `s-maxage` overriding it and
    /// `no-store` inside it each leave the `Cache-Control` reading to decide.
    /// A `no-store` beside `must-understand` binds only the caches that do not
    /// implement it, so the lifetime beside it is one a cache served under.
    #[rstest]
    #[case(&[("cache-control", "max-age=600"), ("cdn-cache-control", "max-age=3600"), ("age", "1800")], true)]
    #[case(&[("cache-control", "no-store"), ("cdn-cache-control", "max-age=600"), ("age", "300")], true)]
    #[case(&[("cache-control", "private, max-age=60"), ("cdn-cache-control", "max-age=600"), ("age", "300")], true)]
    #[case(&[("cache-control", "max-age=600, must-understand, no-store"), ("age", "30")], true)]
    #[case(&[("cache-control", "max-age=600"), ("cdn-cache-control", "max-age=1200"), ("age", "1800")], false)]
    #[case(&[("cache-control", "max-age=600"), ("cdn-cache-control", "max-age=3600, s-maxage=900"), ("age", "1800")], false)]
    #[case(&[("cache-control", "max-age=600"), ("cdn-cache-control", "no-store, max-age=3600"), ("age", "1800")], false)]
    #[case(&[("cache-control", "max-age=600"), ("cdn-cache-control", "Max-Age=3600"), ("age", "1800")], false)]
    #[case(&[("cache-control", "max-age=600"), ("cdn-cache-control", "max-age=\"3600\""), ("age", "1800")], false)]
    #[case(&[("cache-control", "max-age=600"), ("cdn-cache-control", "max-age=3600.0"), ("age", "1800")], false)]
    #[case(&[("cache-control", "max-age=600, must-understand, no-store"), ("age", "700")], false)]
    fn a_lifetime_granted_to_one_class_of_cache_covers_its_copy(
        #[case] hit_headers: &[(&str, &str)],
        #[case] expected_silent: bool,
    ) {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let miss = make_resp_tx(
            "https://example.com/foo",
            200,
            &[
                ("last-modified", "Sun, 30 Aug 2026 01:36:09 GMT"),
                ("cache-control", "max-age=600"),
            ],
        );
        let mut headers = vec![("last-modified", "Sun, 30 Aug 2026 01:35:43 GMT")];
        headers.extend_from_slice(hit_headers);
        let mut hit = make_resp_tx("https://example.com/foo", 200, &headers);
        hit.timestamp = miss.timestamp + jiff::SignedDuration::from_secs(5);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![miss]);
        assert_eq!(
            crate::test_helpers::run_rule(&rule, &hit, &history, &cfg).is_none(),
            expected_silent,
            "{hit_headers:?}"
        );
    }

    /// The shape a real origin serves: one unchanging page, fetched three
    /// times, where the middle response happens to omit `Last-Modified`. Its
    /// `Date` is *now* and the page's edit time is months back, so a rule that
    /// compares the two clocks reports the third response — byte-identical to
    /// the first — as stale.
    #[test]
    fn last_modified_under_a_sibling_date_is_not_a_regression() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let edited = "Tue, 16 Jun 2026 14:44:29 GMT";
        let first = make_resp_tx(
            "https://example.com/foo",
            200,
            &[
                ("last-modified", edited),
                ("date", "Sat, 29 Aug 2026 23:57:49 GMT"),
            ],
        );
        // Same page, same hop-visible content, but this response times only
        // itself: its Date is the newest number either header has produced.
        let mut bare = make_resp_tx(
            "https://example.com/foo",
            200,
            &[("date", "Sat, 29 Aug 2026 23:57:53 GMT")],
        );
        bare.timestamp = first.timestamp + jiff::SignedDuration::from_secs(1);
        let mut curr = make_resp_tx(
            "https://example.com/foo",
            200,
            &[
                ("last-modified", edited),
                ("date", "Sat, 29 Aug 2026 23:57:54 GMT"),
            ],
        );
        curr.timestamp = first.timestamp + jiff::SignedDuration::from_secs(2);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![bare, first]);
        assert!(crate::test_helpers::run_rule(&rule, &curr, &history, &cfg).is_none());
    }

    /// The clocks are kept apart, not silenced: a `Last-Modified` that descends
    /// against another `Last-Modified` still reports, even with a later `Date`
    /// standing between them.
    #[test]
    fn last_modified_decrease_flagged_across_a_bare_sibling() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let first = make_resp_tx(
            "https://example.com/foo",
            200,
            &[("last-modified", "Sun, 30 Aug 2026 01:36:09 GMT")],
        );
        let mut bare = make_resp_tx(
            "https://example.com/foo",
            200,
            &[("date", "Sun, 30 Aug 2026 01:40:00 GMT")],
        );
        bare.timestamp = first.timestamp + jiff::SignedDuration::from_secs(1);
        let mut curr = make_resp_tx(
            "https://example.com/foo",
            200,
            &[("last-modified", "Sun, 30 Aug 2026 01:35:43 GMT")],
        );
        curr.timestamp = first.timestamp + jiff::SignedDuration::from_secs(2);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![bare, first]);
        let v = crate::test_helpers::run_rule(&rule, &curr, &history, &cfg);
        assert!(v.is_some());
        assert_eq!(v.unwrap().violation, "cache_response_conflicting");
    }

    /// A `304` conveys no representation, so whatever `Last-Modified` it
    /// carries is not a point on the resource's timeline: reading one newer
    /// than the copy around it as a previous observation makes the next hit,
    /// identical to the first, the one that went backwards.
    #[test]
    fn a_304_between_two_hits_is_not_the_resource_going_backwards() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let stored = "Sat, 29 Aug 2026 23:57:32 GMT";
        let hit = make_resp_tx("https://example.com/foo", 200, &edited(stored));
        let mut revalidated = make_resp_tx(
            "https://example.com/foo",
            304,
            &edited("Sun, 30 Aug 2026 00:02:09 GMT"),
        );
        revalidated.timestamp = hit.timestamp + jiff::SignedDuration::from_secs(1);
        let mut curr = make_resp_tx("https://example.com/foo", 200, &edited(stored));
        curr.timestamp = hit.timestamp + jiff::SignedDuration::from_secs(2);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            revalidated,
            hit,
        ]);
        assert!(crate::test_helpers::run_rule(&rule, &curr, &history, &cfg).is_none());
    }

    /// A conditional request the origin refused with `412`, or a `TRACE` it
    /// refused with `405`, describes the refusal. Neither says the resource is
    /// newer than the copy the cache is still serving, whatever
    /// `Last-Modified` it carries.
    #[test]
    fn a_refusal_does_not_date_the_resource() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        for refused in [405u16, 412, 416, 404, 204, 302] {
            let stored = "Sun, 30 Aug 2026 01:12:41 GMT";
            let hit = make_resp_tx("https://example.com/foo", 200, &edited(stored));
            let mut declined = make_resp_tx(
                "https://example.com/foo",
                refused,
                &edited("Sun, 30 Aug 2026 01:18:28 GMT"),
            );
            declined.timestamp = hit.timestamp + jiff::SignedDuration::from_secs(1);
            let mut curr = make_resp_tx("https://example.com/foo", 200, &edited(stored));
            curr.timestamp = hit.timestamp + jiff::SignedDuration::from_secs(2);
            let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
                declined, hit,
            ]);
            assert!(
                crate::test_helpers::run_rule(&rule, &curr, &history, &cfg).is_none(),
                "a {refused} in history was read as the resource moving forward"
            );
        }
    }

    /// The other side of the same reading: a response that only explains why
    /// the request failed is not itself a representation that went backwards,
    /// however old its `Last-Modified` is against the hits around it.
    #[test]
    fn a_refusal_is_not_a_representation_that_regressed() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let hit = make_resp_tx(
            "https://example.com/foo",
            200,
            &edited("Sun, 30 Aug 2026 01:41:18 GMT"),
        );
        let mut curr = make_resp_tx(
            "https://example.com/foo",
            416,
            &edited("Sun, 30 Aug 2026 01:41:17 GMT"),
        );
        curr.timestamp = hit.timestamp + jiff::SignedDuration::from_secs(1);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![hit]);
        assert!(crate::test_helpers::run_rule(&rule, &curr, &history, &cfg).is_none());
    }

    /// A `206` transfers parts of the very same selected representation, so it
    /// stays on the timeline on both sides of the comparison.
    #[test]
    fn a_206_still_dates_the_representation() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let prev = make_resp_tx(
            "https://example.com/foo",
            200,
            &[("last-modified", "Sun, 30 Aug 2026 01:30:13 GMT")],
        );
        let mut curr = make_resp_tx(
            "https://example.com/foo",
            206,
            &[("last-modified", "Sun, 30 Aug 2026 01:30:05 GMT")],
        );
        curr.timestamp = prev.timestamp + jiff::SignedDuration::from_secs(1);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(&rule, &curr, &history, &cfg);
        assert_eq!(v.unwrap().violation, "cache_response_conflicting");
    }

    /// A 200 to OPTIONS represents the communication options and a 200 to TRACE
    /// is a copy of the request that asked for it. Neither is the resource the
    /// cache hits around them are serving, so neither's `Last-Modified` is a
    /// point on its timeline.
    #[test]
    fn a_200_to_another_method_does_not_date_the_resource() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        for method in ["OPTIONS", "TRACE", "POST", "PUT"] {
            let stored = "Sat, 29 Aug 2026 23:57:32 GMT";
            let hit = make_resp_tx("https://example.com/foo", 200, &edited(stored));
            let mut aside = make_method_tx(
                method,
                "https://example.com/foo",
                200,
                &edited("Sun, 30 Aug 2026 00:02:09 GMT"),
            );
            aside.timestamp = hit.timestamp + jiff::SignedDuration::from_secs(1);
            let mut curr = make_resp_tx("https://example.com/foo", 200, &edited(stored));
            curr.timestamp = hit.timestamp + jiff::SignedDuration::from_secs(2);
            let history =
                crate::transaction_history::TransactionHistory::from_transactions(vec![aside, hit]);
            assert!(
                crate::test_helpers::run_rule(&rule, &curr, &history, &cfg).is_none(),
                "a 200 to {method} was read as the resource moving forward"
            );
        }
    }

    /// And the other side of it: an `OPTIONS` carrying an older `Last-Modified`
    /// than the GET beside it is not the resource regressing, so it is not
    /// reported.
    #[test]
    fn a_200_to_another_method_is_not_a_representation_that_regressed() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let hit = make_resp_tx(
            "https://example.com/foo",
            200,
            &edited("Sun, 30 Aug 2026 01:12:53 GMT"),
        );
        let mut curr = make_method_tx(
            "OPTIONS",
            "https://example.com/foo",
            200,
            &edited("Sun, 30 Aug 2026 01:07:09 GMT"),
        );
        curr.timestamp = hit.timestamp + jiff::SignedDuration::from_secs(1);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![hit]);
        assert!(crate::test_helpers::run_rule(&rule, &curr, &history, &cfg).is_none());
    }

    /// HEAD is the exception the caching specification names: it answers as the
    /// GET would have, so it stays on the resource's timeline on both sides.
    #[test]
    fn a_head_dates_the_same_resource_as_the_get() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let prev = make_method_tx(
            "HEAD",
            "https://example.com/foo",
            200,
            &[("last-modified", "Sun, 30 Aug 2026 01:36:09 GMT")],
        );
        let mut curr = make_resp_tx(
            "https://example.com/foo",
            200,
            &[("last-modified", "Sun, 30 Aug 2026 01:35:43 GMT")],
        );
        curr.timestamp = prev.timestamp + jiff::SignedDuration::from_secs(1);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(&rule, &curr, &history, &cfg);
        assert_eq!(v.unwrap().violation, "cache_response_conflicting");
    }

    /// And that exception is HEAD's, not that of anything spelled like it. The
    /// method token is case-sensitive, so `Head` names no method, nothing says
    /// its response answers as the GET would have, and it does not join the
    /// resource's timeline — the same reading as the `OPTIONS` above.
    #[rstest]
    #[case("Head")]
    #[case("head")]
    #[case("Get")]
    fn a_method_spelled_in_another_case_is_on_no_resource_timeline(#[case] method: &str) {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let prev = make_method_tx(
            method,
            "https://example.com/foo",
            200,
            &[("last-modified", "Sun, 30 Aug 2026 01:36:09 GMT")],
        );
        let mut curr = make_resp_tx(
            "https://example.com/foo",
            200,
            &[("last-modified", "Sun, 30 Aug 2026 01:35:43 GMT")],
        );
        curr.timestamp = prev.timestamp + jiff::SignedDuration::from_secs(1);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(
            crate::test_helpers::run_rule(&rule, &curr, &history, &cfg).is_none(),
            "{method} dates no resource"
        );
    }

    /// A non-error response to an unsafe method between the two replaced the
    /// representation, so the `Last-Modified` before it bounds nothing: a file
    /// restored from a backup is older and current. An error replaced nothing,
    /// and a safe method changes nothing, so both leave the timeline standing.
    #[rstest]
    #[case("PUT", 204, false)]
    #[case("PUT", 201, false)]
    #[case("POST", 200, false)]
    #[case("POST", 303, false)]
    #[case("DELETE", 204, false)]
    #[case("PURGE", 200, false)]
    #[case("PUT", 409, true)]
    #[case("POST", 500, true)]
    #[case("OPTIONS", 204, true)]
    fn a_representation_replaced_between_is_not_a_stale_copy(
        #[case] method: &str,
        #[case] status: u16,
        #[case] reported: bool,
    ) {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let uri = "https://example.com/foo";
        let newer = make_resp_tx(
            uri,
            200,
            &[("last-modified", "Tue, 29 Sep 2026 09:00:00 GMT")],
        );
        let mut write = make_method_tx(method, uri, status, &[]);
        write.timestamp = newer.timestamp + jiff::SignedDuration::from_secs(1);
        let mut older = make_resp_tx(
            uri,
            200,
            &[("last-modified", "Mon, 28 Sep 2026 09:00:00 GMT")],
        );
        older.timestamp = newer.timestamp + jiff::SignedDuration::from_secs(2);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![write, newer]);
        assert_eq!(
            crate::test_helpers::run_rule(&rule, &older, &history, &cfg)
                .map(|v| v.violation)
                .as_deref(),
            reported.then_some("cache_response_conflicting"),
            "{method} answered {status} between the two"
        );
    }

    /// Another client's write replaced the representation for this client too,
    /// so the `Last-Modified` this client was sent before it bounds nothing. An
    /// error replaced nothing. And another client's `GET` is never measured
    /// against: the scan reads every client's exchanges only to find the write.
    #[rstest]
    #[case(
        "PUT",
        204,
        "Tue, 29 Sep 2026 09:00:00 GMT",
        "Mon, 28 Sep 2026 09:00:00 GMT",
        false
    )]
    #[case(
        "PUT",
        409,
        "Tue, 29 Sep 2026 09:00:00 GMT",
        "Mon, 28 Sep 2026 09:00:00 GMT",
        true
    )]
    #[case(
        "GET",
        200,
        "Tue, 29 Sep 2026 09:00:00 GMT",
        "Mon, 28 Sep 2026 09:00:00 GMT",
        true
    )]
    #[case(
        "GET",
        200,
        "Wed, 30 Sep 2026 09:00:00 GMT",
        "Tue, 29 Sep 2026 09:00:00 GMT",
        false
    )]
    fn another_clients_write_replaces_the_representation_too(
        #[case] method: &str,
        #[case] status: u16,
        #[case] their_last_modified: &str,
        #[case] current_last_modified: &str,
        #[case] reported: bool,
    ) {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let uri = "https://example.com/foo";
        let newer = make_resp_tx(
            uri,
            200,
            &[("last-modified", "Tue, 29 Sep 2026 09:00:00 GMT")],
        );
        let mut theirs = make_method_tx(
            method,
            uri,
            status,
            &[("last-modified", their_last_modified)],
        );
        theirs.client = crate::state::ClientIdentifier::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7)),
            "another-agent".to_string(),
        );
        theirs.timestamp = newer.timestamp + jiff::SignedDuration::from_secs(1);
        let mut older = make_resp_tx(uri, 200, &[("last-modified", current_last_modified)]);
        older.timestamp = newer.timestamp + jiff::SignedDuration::from_secs(2);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![theirs, newer]);
        assert_eq!(
            crate::test_helpers::run_rule(&rule, &older, &history, &cfg)
                .map(|v| v.violation)
                .as_deref(),
            reported.then_some("cache_response_conflicting"),
            "another client's {method} answered {status} between the two"
        );
    }

    /// A page served under `Vary: Accept-Encoding` is stored once per encoding.
    /// Its compressed variant carrying a `Last-Modified` seconds apart from the
    /// identity one is two files built at two moments, not one file that went
    /// backwards, and the two timelines do not meet.
    #[test]
    fn two_variants_of_one_page_are_two_timelines() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let identity = make_negotiated_tx(
            "https://example.com/foo",
            &[],
            200,
            &[
                ("vary", "Accept-Encoding"),
                ("last-modified", "Sun, 30 Aug 2026 01:30:13 GMT"),
            ],
        );
        let mut compressed = make_negotiated_tx(
            "https://example.com/foo",
            &[("accept-encoding", "gzip, br, identity;q=0")],
            200,
            &[
                ("vary", "Accept-Encoding"),
                ("last-modified", "Sun, 30 Aug 2026 01:30:05 GMT"),
            ],
        );
        compressed.timestamp = identity.timestamp + jiff::SignedDuration::from_secs(1);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![identity]);
        assert!(crate::test_helpers::run_rule(&rule, &compressed, &history, &cfg).is_none());
    }

    /// The nomination is what decides it, not the presence of `Vary`: a response
    /// that varies on a field neither request wrote is one entry, and a
    /// regression across it is still a regression.
    #[test]
    fn a_vary_on_a_field_neither_request_wrote_is_still_one_timeline() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let first = make_negotiated_tx(
            "https://example.com/foo",
            &[],
            200,
            &[
                ("vary", "rsc, next-router-prefetch"),
                ("last-modified", "Sun, 30 Aug 2026 01:12:53 GMT"),
            ],
        );
        let mut curr = make_negotiated_tx(
            "https://example.com/foo",
            &[("accept-encoding", "gzip")],
            200,
            &[
                ("vary", "rsc, next-router-prefetch"),
                ("last-modified", "Sun, 30 Aug 2026 01:12:41 GMT"),
            ],
        );
        curr.timestamp = first.timestamp + jiff::SignedDuration::from_secs(1);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![first]);
        let v = crate::test_helpers::run_rule(&rule, &curr, &history, &cfg);
        assert_eq!(v.unwrap().violation, "cache_response_conflicting");
    }

    /// `Vary: *` never matches, so nothing is ever compared against a response
    /// that sent one, however alike the two requests look.
    #[test]
    fn a_wildcard_vary_matches_nothing() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let first = make_resp_tx(
            "https://example.com/foo",
            200,
            &[
                ("vary", "*"),
                ("last-modified", "Sun, 30 Aug 2026 01:36:09 GMT"),
            ],
        );
        let mut curr = make_resp_tx(
            "https://example.com/foo",
            200,
            &[
                ("vary", "*"),
                ("last-modified", "Sun, 30 Aug 2026 01:35:43 GMT"),
            ],
        );
        curr.timestamp = first.timestamp + jiff::SignedDuration::from_secs(1);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![first]);
        assert!(crate::test_helpers::run_rule(&rule, &curr, &history, &cfg).is_none());
    }

    #[test]
    fn no_time_headers_no_violation() {
        let rule = CacheCoherence;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let prev = make_resp_tx("https://example.com/foo", 200, &[]);
        let mut curr = make_resp_tx("https://example.com/foo", 200, &[]);
        curr.timestamp = prev.timestamp + jiff::SignedDuration::from_secs(1);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(&rule, &curr, &history, &cfg,).is_none());
    }

    /// The rule reads `history` without re-testing the request target, because
    /// the engine has already keyed it, and across clients, because another
    /// client's write replaces the representation too. This is the
    /// registration that makes both true; if it ever changed, the rule would
    /// start comparing one resource's timeline against another's, or miss a
    /// replacement, and say nothing about it.
    #[test]
    fn history_is_keyed_on_the_request_target() {
        assert_eq!(
            crate::rules::query_type_for(CacheCoherence.id()),
            Some(crate::queries::QueryType::ByResourceAll)
        );
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "cache_coherence");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
