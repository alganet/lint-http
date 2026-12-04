// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::conditional::CONDITIONAL_MISSING;
use crate::violations::ViolationDef;

/// One entry: a repeat request that declined the validator it was given.
static DECLARED: &[&ViolationDef] = &[&CONDITIONAL_MISSING];

pub struct CachedValidatorsReused;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_13_1_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("13.1.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.2",
    note: "If-None-Match — a client SHOULD send it for stored responses that have entity tags when making a GET request",
};
const RFC_9110_13_1_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("13.1.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.3",
    note: "If-Modified-Since — typically used for efficient cache updates (no client obligation to send; the Last-Modified path here is a heuristic)",
};

impl RuleMeta for CachedValidatorsReused {
    fn id(&self) -> &'static str {
        "cached_validators_reused"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "This rule checks if the client correctly uses conditional headers (`If-None-Match`, `If-Modified-Since`, or `If-Range`) when re-requesting a resource it has previously fetched.\n\n**A request carrying any precondition is not one sent with none.** `If-Match` and `If-Unmodified-Since` ask for a `412` rather than a `304`, and a client that wrote either conditioned on the validator it was given, so the rule stays silent on them too; the entry it reports is the request that reused nothing.\n\nIf a server provides validators (like `ETag` or `Last-Modified`) in a response, a well-behaved client should use them in subsequent requests for the same resource to allow the server to return a `304 Not Modified` response, saving bandwidth and processing time.\n\n**Only an answer a `304` could have replaced is reported.** A `304` stands in for a `200` to a `GET` (RFC 9110 §15.4.5) and for nothing else. A `HEAD` answer carries no content to spare, and §4.3.5 of RFC 9111 describes an unconditional `HEAD` as a way to freshen a stored response. A range answered `206` or `416` carries its validator in `If-Range`, which yields the range or the whole representation and never a `304`. A request the origin refused is answered with every precondition ignored (§13.2.1). None of those round trips could have been shortened, so the rule stays silent on them.\n\n**Nor a reload sent past the cache on purpose.** A browser's cache-bypassing reload is Fetch's \"reload\" mode, which writes `Pragma: no-cache` beside `Cache-Control: no-cache` and selects no stored response, so it holds no validator to send; RFC 9110 §13.1.2's SHOULD is addressed to a client that desires to update a stored response. A request carrying that pair is not reported. `Cache-Control: no-cache` alone asks for validation, which a validator would give, and is reported as before.\n\n**An offer no cache was allowed to accept is not one that was declined.** RFC 9111 §3 decides whether the earlier exchange left a stored response at all, and a `no-store` on either of its two messages — the response's (§5.2.2.5) or the request's (§5.2.1.5) — answers no. The `ETag` beside such a directive reached no store, so the round trip this rule calls avoidable could not have been a `304`, and the rule stays silent.\n\n**An entry stored for one variant is not one a request for another declined.** §4's last condition on the pairing is §4.1's: the request now presented must match the stored request in every field the response's `Vary` nominates. A response served under `Vary: Accept-Encoding` to a request that asked for nothing is stored for the identity variant, and its validator could not have turned a request for gzip into a `304`, so the search reads past it. A response no cache was allowed to keep at all is no entry either, whatever validator or directive it carries: §3 also asks that the status be final and that the response advertise a freshness lifetime, or be `public` or `private`, or have a status defined as heuristically cacheable — a `412` with an `ETag` satisfies none of those, and the search reads past it.\n\n**The entry is the newest response a cache could have kept, not simply the last one.** An exchange that left nothing stored does not replace the entry before it, and there are two ways to leave nothing: a `no-store` response was never stored, and only GET, HEAD and POST leave a stored response behind at all (RFC 9111 §4) — a stored `GET` answers a `HEAD` and nothing else. So an `OPTIONS` or a `TRACE` between the response that handed over the validator and the request that declines it is not the entry, and reading it as one reported that no validator had been offered when one had. An ordinary `200` carrying no validator is a different matter: it *was* storable, so it replaced the entry, and after it there is nothing left to condition on.\n\n**Nor is a part of the representation an entry for the whole of it.** RFC 9111 §3.3 has a cache store a `206`, or a `200` whose content stopped short, as an incomplete response, and use it for nothing but a range wholly within it. A client that read a file's tail by range and then asks for the whole file holds only the tail: a `304` would have completed nothing, and the whole representation is being sent for the first time. The search reads past such a response, to a complete one before it if there is one."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_13_1_2,
            RFC_9110_13_1_3,
            crate::violations::cache_control::FETCH_4_6,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The SHOULD is on the client's request; the prior response is read only
    /// to learn whether a validator was offered.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("— the second GET names the validator the first response provided"),
                snippet: "> GET /image.png HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< ETag: \"abcdef12345\"\n< Content-Length: 1024\n\n> GET /image.png HTTP/1.1\n> Host: example.com\n> If-None-Match: \"abcdef12345\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— the second GET carries no precondition at all"),
                snippet: "> GET /image.png HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< ETag: \"abcdef12345\"\n< Content-Length: 1024\n\n> GET /image.png HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< ETag: \"abcdef12345\"\n< Content-Length: 1024\n\n# the whole body again, where a 304 would have done",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a HEAD after the GET: there is no content for a 304 to spare"),
                snippet: "> GET /image.png HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< ETag: \"abcdef12345\"\n< Content-Length: 1024\n\n> HEAD /image.png HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< ETag: \"abcdef12345\"\n< Content-Length: 1024",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a range answered 206: the validator would have gone in If-Range, which never yields a 304"),
                snippet: "> GET /image.png HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< ETag: \"abcdef12345\"\n< Content-Length: 1024\n\n> GET /image.png HTTP/1.1\n> Host: example.com\n> Range: bytes=0-99\n\n< HTTP/1.1 206 Partial Content\n< Content-Range: bytes 0-99/1024\n< ETag: \"abcdef12345\"",
            },
        ]
    }
}

impl Rule for CachedValidatorsReused {
    /// The finding is about the answer as much as the request: only a `200` is
    /// one a `304` could have stood in for.
    fn needs_response(&self) -> bool {
        true
    }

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
            // Only a GET re-request is in scope. If-None-Match / If-Modified-Since
            // are the cache-revalidation preconditions, and RFC 9110 §13.1.2's client
            // SHOULD is written "when making a GET request". On other methods a validator
            // is carried by If-Match / If-Unmodified-Since instead, so a POST/PUT that
            // omits If-None-Match is not the omission this rule is about.
            //
            // HEAD is out for the reason the finding gives: what a declined validator
            // costs is a body that a `304` would have spared, and a HEAD response
            // carries no content at any status. A client re-asking with HEAD has
            // nothing to save by conditioning it, and RFC 9111 § 4.3.5 describes an
            // unconditional HEAD as a way to freshen a stored GET response.
            // cite(RFC 9110 § 9.3.2): "The HEAD method is identical to GET except that the server MUST NOT send content in the response."
            // cite(RFC 9111 § 4.3.5): "A response to the HEAD method is identical to what an equivalent request made with a GET would have been, without sending the content."
            //
            // Read as written rather than folded to upper case: the method
            // token is case-sensitive, so `Get` is not a GET request and the
            // SHOULD § 13.1.2 writes "when making a GET request" is not
            // addressed to whoever sent it.
            // cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
            if tx.request.method != "GET" {
                return None;
            }

            // Nor a request sent past the cache on purpose. A browser's
            // cache-bypassing reload is Fetch's "reload" mode, which writes
            // `Pragma: no-cache` beside `Cache-Control: no-cache` and selects
            // no stored response, so there was no stored response to update
            // and no validator to send: § 13.1.2's SHOULD is written for a
            // client that "desires to update" one. The full answer is what the
            // reload asked for.
            // cite(Fetch § 4.6): "If httpRequest’s cache mode is neither "no-store" nor "reload", then:"
            if crate::helpers::cache_control::bypassed_by_fetch(&tx.request.headers) {
                return None;
            }

            // And the answer has to be the one a `304` stands in for. A `304` replaces
            // a `200` and nothing else, so a range answered `206` or `416`, or a
            // request the origin refused, is a round trip no validator could have
            // shortened: § 13.2.1 has the origin ignore every precondition when its
            // answer without them would not have been a 2xx, and a range request's
            // validator goes in `If-Range`, which answers the range or the whole
            // representation but never a `304`. The sweep of a range, an
            // unsatisfiable range or a rate limit was being reported as a body the
            // client could have been spared.
            // cite(RFC 9110 § 13.2.1): "A server MUST ignore all received preconditions if its response to the same request without those conditions, prior to processing the request content, would have been a status code other than a 2xx (Successful) or 412 (Precondition Failed)."
            // cite(RFC 9110 § 15.4.5): "The 304 (Not Modified) status code indicates that a conditional GET or HEAD request has been received and would have resulted in a 200 (OK) response if it were not for the fact that the condition evaluated to false."
            if tx.response.as_ref()?.status != 200 {
                return None;
            }

            // The stored entry, which is the newest response for this resource
            // that a cache could have kept and that this request may be served
            // from. History is scoped to the (client, resource) pair by the
            // rule's ByResource query; the two filters here are the rest of it.
            //
            // Taking the immediately previous transaction instead asked the
            // question of whatever happened last, which is not the same thing.
            // An exchange that left no entry does not replace the one before
            // it, and there are two ways to leave none. § 3 names the first: a
            // response carrying `no-store` was never stored, so its `ETag`
            // reached no cache — and neither did it evict the validator an
            // earlier response handed over, which the client is still holding
            // and still declining. § 4 names the second, and it is the reading
            // both sibling rules already carry: only `GET`, `HEAD` and `POST`
            // leave a stored response behind at all, and a stored `GET`
            // answers a `HEAD` and nothing else — so an `OPTIONS` or a `TRACE`
            // in front of the entry is not the entry, and reading it as one
            // said a client had been offered no validator when it had.
            // cite(RFC 9111 § 3): "A cache MUST NOT store a response to a request unless:"
            // cite(RFC 9111 § 4): "the request method associated with the stored response allows it to be used for the presented request"
            let (_previous_tx, resp) = history.responses().find(|(prev_tx, resp)| {
                crate::helpers::stored_response::storage_allowed(
                    &prev_tx.request.headers,
                    resp.status,
                    &resp.headers,
                ) && crate::helpers::stored_response::method_allows(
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
                // And § 3.3's: an incomplete response answers no request for
                // the whole representation. A client that read a wheel's or
                // a video's tail by range and then asks for all of it holds
                // only the tail, so a `304` to that request would have
                // completed nothing, and the body was never sent before.
                && crate::helpers::stored_response::complete_for(resp, &tx.request.headers)
            })?;

            // The rule only has a case to make if the prior response gave the client a
            // validator to revalidate with: an ETag (If-None-Match) or a Last-Modified
            // date (If-Modified-Since). Without one there is nothing to omit. This also
            // assumes the client stored that response — the linter cannot see its cache,
            // so a validator on the most recent response for this resource is the proxy.
            let has_validators =
                resp.headers.contains_key("etag") || resp.headers.contains_key("last-modified");

            if !has_validators {
                return None;
            }

            // Check if client is using conditional headers
            let has_if_none_match = tx.request.headers.contains_key("if-none-match");
            let has_if_modified_since = tx.request.headers.contains_key("if-modified-since");

            // `If-Range` is the third field a stored entity tag goes back in, and on a
            // range request it is the only one that can carry it: RFC 9110 §13.1.5 bars
            // the field from a request with no `Range`, and `If-None-Match` on a range
            // request asks for a `304` instead of the bytes, which is not what a client
            // resuming a download is asking for. So a resumed download conditioned on
            // the validator it was given spells that with `If-Range` and cannot spell it
            // any other way. This rule read only the two cache-revalidation fields and
            // called that request unconditional, which named a client that used the
            // validator as one that declined it -- the same reasoning the method gate
            // above already makes for `If-Match`/`If-Unmodified-Since`, one axis over.
            // cite(RFC 9111 § 4.3.1): "MUST send the relevant entity tags (using If-Match, If-None-Match, or If-Range) if the entity tags were provided in the stored response(s) being validated."
            let has_if_range = tx.request.headers.contains_key("if-range");

            // And the two that ask for a `412` rather than a `304`. A client
            // that wrote `If-Match` or `If-Unmodified-Since` conditioned on
            // the validator it was given — for a different answer, which
            // § 13.1.1 reserves for completing a partial representation — and
            // the entry names a request with no precondition on it at all. The
            // message used to say "without conditional headers" beside an
            // `If-Match`, describing a request that had one.
            let has_if_match = tx.request.headers.contains_key("if-match");
            let has_if_unmodified_since = tx.request.headers.contains_key("if-unmodified-since");

            // The governing SHOULD, on the ETag/GET path. The Last-Modified-only case is
            // an efficiency heuristic rather than a SHOULD: §13.1.3 describes
            // If-Modified-Since as "typically used" to allow efficient cache updates but
            // states no client obligation to send it (its SHOULDs are all on the origin
            // server).
            // cite(RFC 9110 § 13.1.2): "When a client desires to update one or more stored responses that have entity tags, the client SHOULD generate an If-None-Match header field containing a list of those entity tags when making a GET request"
            // cite(RFC 9110 § 13.1.3): "If-Modified-Since is typically used for two distinct purposes: 1) to allow efficient updates of a cached representation that does not have an entity tag"
            if !has_if_none_match
                && !has_if_modified_since
                && !has_if_range
                && !has_if_match
                && !has_if_unmodified_since
            {
                // Name the validators the response carried, and only those: the
                // message used to print both slots and fill an absent one with
                // "none", which read as the server providing a validator called
                // none. The value is shown as written, so an `ETag` carrying
                // `obs-text` -- which `to_str` refuses -- is named rather than
                // reported absent beside the finding that it was offered.
                let offered: Vec<String> = [("ETag", "etag"), ("Last-Modified", "last-modified")]
                    .into_iter()
                    .filter_map(|(shown, name)| {
                        resp.headers.get(name).map(|hv| {
                            format!(
                                "{shown}: {}",
                                crate::helpers::shown::shown_in_finding(
                                    &crate::helpers::headers::field_line_as_written(hv)
                                )
                            )
                        })
                    })
                    .collect();
                let noun = if offered.len() == 1 {
                    "a validator"
                } else {
                    "validators"
                };
                // What the omission costs, and the field that would have
                // avoided it: § 13.1.2's If-None-Match where there is a tag,
                // § 13.1.3's If-Modified-Since where there is only a date.
                let ask = if let Some(tag) = resp.headers.get("etag") {
                    format!(
                        "If-None-Match: {}",
                        crate::helpers::shown::shown_in_finding(
                            &crate::helpers::headers::field_line_as_written(tag)
                        )
                    )
                } else {
                    let date = resp
                        .headers
                        .get("last-modified")
                        .expect("a validator, since has_validators held");
                    format!(
                        "If-Modified-Since: {}",
                        crate::helpers::shown::shown_in_finding(
                            &crate::helpers::headers::field_line_as_written(date)
                        )
                    )
                };
                Some(ctx.report_with(
                    &CONDITIONAL_MISSING,
                    format!(
                        "Client re-requesting resource with no precondition on it. The server \
                         provided {noun} ({}) and the request carries none of If-None-Match, \
                         If-Modified-Since, If-Match, If-Unmodified-Since or If-Range, so the \
                         server cannot answer 304 even where nothing changed, and sends the \
                         whole representation again; '{ask}' would let it answer 304.",
                        offered.join("; ")
                    ),
                ))
            } else {
                None
            }
        };
        Vec::from_iter(crate::helpers::received::held_to_what_it_had(
            history, tx, finding,
        ))
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CachedValidatorsReused;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ClientIdentifier;
    use crate::state::StateStore;
    use rstest::rstest;
    use std::net::{IpAddr, Ipv4Addr};

    fn make_client() -> ClientIdentifier {
        ClientIdentifier::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
            "test-client/1.0".to_string(),
        )
    }

    #[rstest]
    #[case(None, vec![], false)]
    #[case(Some(vec![("etag", "\"abc123\"")]), vec![("if-none-match","\"abc123\"")], false)]
    #[case(Some(vec![("etag", "\"abc123\"")]), vec![], true)]
    #[case(Some(vec![("last-modified", "Mon, 01 Jan 2020 00:00:00 GMT")]), vec![], true)]
    #[case(Some(vec![]), vec![], false)]
    // A resumed download conditioned on the entity tag it was given. `If-Range`
    // is the only field that can carry it here, so this is the conditional
    // request the entry asks for and not the omission it names.
    #[case(
        Some(vec![("etag", "\"abc123\"")]),
        vec![("range", "bytes=100-199"), ("if-range", "\"abc123\"")],
        false
    )]
    // The same request with the validator left off is still the omission: what
    // the gate above turns on is the precondition, never the `Range` beside it.
    #[case(Some(vec![("etag", "\"abc123\"")]), vec![("range", "bytes=100-199")], true)]
    // A request conditioned on the tag for a `412` rather than a `304` still
    // conditioned on it: `If-Match` and `If-Unmodified-Since` are preconditions
    // too, and a request carrying one is not one sent with none.
    #[case(Some(vec![("etag", "\"abc123\"")]), vec![("if-match", "\"abc123\"")], false)]
    #[case(
        Some(vec![("last-modified", "Mon, 01 Jan 2020 00:00:00 GMT")]),
        vec![("if-unmodified-since", "Mon, 01 Jan 2020 00:00:00 GMT")],
        false
    )]
    // `If-Range` carrying a date, the other half of `entity-tag / HTTP-date`.
    #[case(
        Some(vec![("last-modified", "Mon, 01 Jan 2020 00:00:00 GMT")]),
        vec![("range", "bytes=0-99"), ("if-range", "Mon, 01 Jan 2020 00:00:00 GMT")],
        false
    )]
    // § 3 is asked before the offer. A response carrying `no-store` reached no
    // store, so the `ETag` on it was never in the client's hands and the round
    // trip this entry calls avoidable could not have been a `304`.
    #[case(
        Some(vec![("etag", "\"abc123\""), ("cache-control", "no-store")]),
        vec![],
        false
    )]
    #[case(
        Some(vec![
            ("etag", "\"abc123\""),
            ("cache-control", "no-cache, no-store, must-revalidate"),
        ]),
        vec![],
        false
    )]
    // The boundary: the same offer with `no-store` taken out is declined
    // exactly as before, so the reading is about storage and not about the
    // length of a `Cache-Control` line.
    #[case(
        Some(vec![
            ("etag", "\"abc123\""),
            ("cache-control", "no-cache, must-revalidate"),
        ]),
        vec![],
        true
    )]
    // Either directive alone asks a cache to validate before it reuses, and a
    // request on this wire is that forwarding: the directive was honoured, and
    // what is left is this entry's offer declined, at this entry's level.
    #[case(
        Some(vec![("etag", "\"abc123\""), ("cache-control", "max-age=0, must-revalidate")]),
        vec![],
        true
    )]
    #[case(
        Some(vec![("etag", "\"abc123\""), ("cache-control", "no-cache")]),
        vec![],
        true
    )]
    // The tag's other place: a GET conditioned on `If-Match` asks for the body
    // only if it is still the one the client was given, and sent its validator.
    // cite(RFC 9110 § 13.1.1): "In general, it can be used with any method that involves the selection or modification of a representation to abort the request if the selected representation's current entity tag is not a member within the If-Match field value."
    #[case(
        Some(vec![("etag", "\"abc123\""), ("cache-control", "max-age=0, must-revalidate")]),
        vec![("if-match", "\"abc123\"")],
        false
    )]
    // A cache-bypassing reload, Fetch's "reload" mode: it selects no stored
    // response, so it has no validator to send. A `Cache-Control: no-cache`
    // alone, or the `Pragma` beside `max-age=0`, is not that reload.
    #[case(
        Some(vec![("etag", "\"abc123\"")]),
        vec![("pragma", "no-cache"), ("cache-control", "no-cache")],
        false
    )]
    #[case(Some(vec![("etag", "\"abc123\"")]), vec![("cache-control", "no-cache")], true)]
    #[case(
        Some(vec![("etag", "\"abc123\"")]),
        vec![("pragma", "no-cache"), ("cache-control", "max-age=0")],
        true
    )]
    fn check_request_cases(
        #[case] prev_resp_headers: Option<Vec<(&str, &str)>>,
        #[case] req_headers_pairs: Vec<(&str, &str)>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = CachedValidatorsReused;
        let store = StateStore::new(300, 10);
        let client = make_client();
        let resource = "http://example.com/api/data";

        // Record previous response if provided
        if let Some(pairs) = prev_resp_headers {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &pairs);
            tx.client = client.clone();
            tx.request.uri = resource.to_string();
            store.record_transaction(&tx);
        }

        // build request headers from pairs when needed (assigned later into transaction)
        use crate::test_helpers::make_test_transaction_with_response;
        let mut tx = make_test_transaction_with_response(200, &[]);
        tx.client = client.clone();
        tx.request.uri = resource.to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(req_headers_pairs.as_slice());
        let history = crate::queries::by_resource::by_resource(&store, &client, resource);
        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );

        if expect_violation {
            let v = violation.ok_or_else(|| anyhow::anyhow!("expected violation"))?;
            assert_eq!(v.rule, "cached_validators_reused");
            // The entry names no sentence and defaults to `info`: nothing
            // requires a client to make a request conditional, and an `ETag` is
            // an offer rather than an instruction.
            assert_eq!(v.violation, "conditional_missing");
            assert_eq!(v.severity, crate::lint::Severity::Info);
            assert!(v.message.contains("no precondition"));
        } else {
            assert!(violation.is_none());
        }

        Ok(())
    }

    /// The directive on the earlier *request* has the same effect, one section
    /// over: § 5.2.1.5 keeps a cache from storing any part of that request or
    /// any response to it, so the validator the response offered reached no
    /// store either.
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
        let rule = CachedValidatorsReused;
        let mut prev = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("etag", "\"v\""), ("vary", "Accept-Encoding")],
        );
        prev.request.method = "GET".to_string();
        prev.request.headers = crate::test_helpers::make_headers_from_pairs(&asked(stored));
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.method = "GET".to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&asked(presented));
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cached_validators_reused",
            ]),
        );
        assert_eq!(v.is_some(), expect_finding, "{v:?}");
    }

    /// A `412` carrying an `ETag` is not an entry -- § 3's last term refuses
    /// it -- and it does not hide the entry behind it: the search reads past
    /// it to the 200 that offered the tag, and reports that.
    #[test]
    fn a_response_no_cache_could_keep_is_no_entry_and_hides_none() {
        let rule = CachedValidatorsReused;
        let mut refused = crate::test_helpers::make_test_transaction_with_response(
            412,
            &[
                ("cache-control", "no-cache, must-revalidate"),
                ("etag", "\"v\""),
            ],
        );
        refused.request.method = "GET".to_string();
        let mut offered =
            crate::test_helpers::make_test_transaction_with_response(200, &[("etag", "\"v\"")]);
        offered.request.method = "GET".to_string();
        offered.timestamp = refused.timestamp - jiff::SignedDuration::from_secs(5);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.timestamp = refused.timestamp + jiff::SignedDuration::from_secs(5);
        tx.request.method = "GET".to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        let run = |history: Vec<crate::http_transaction::HttpTransaction>| {
            crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::from_transactions(history),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "cached_validators_reused",
                ]),
            )
        };
        assert!(
            run(vec![refused.clone()]).is_none(),
            "a 412 alone is no entry"
        );
        // newest first
        let found = run(vec![refused, offered]).expect("the 200 behind the 412 is the entry");
        assert_eq!(found.violation, "conditional_missing");
    }

    #[test]
    fn a_request_that_forbade_storing_leaves_no_validator_to_decline() -> anyhow::Result<()> {
        let rule = CachedValidatorsReused;
        let store = StateStore::new(300, 10);
        let client = make_client();
        let resource = "http://example.com/api/no_store_request";

        let mut prev = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("etag", "\"abc123\"")],
        );
        prev.client = client.clone();
        prev.request.uri = resource.to_string();
        prev.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("cache-control", "no-store")]);
        store.record_transaction(&prev);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = client.clone();
        tx.request.uri = resource.to_string();
        let history = crate::queries::by_resource::by_resource(&store, &client, resource);
        assert!(
            crate::test_helpers::run_rule(
                &rule,
                &tx,
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
            )
            .is_none(),
            "no cache held that response, so its ETag was never on offer"
        );
        Ok(())
    }

    /// An exchange that left no entry does not replace the one before it.
    ///
    /// Two ways to leave none, and a third response that is not one of them:
    /// a `no-store` response was never stored, an `OPTIONS` or a `TRACE`
    /// stores nothing a `GET` can be served from, and an ordinary `200` with
    /// no validator *did* replace the entry — after which there is genuinely
    /// nothing left to condition on, which is the boundary the first two rest
    /// against.
    #[rstest]
    #[case(vec![("cache-control", "no-store")], "GET", false)]
    #[case(vec![("cache-control", "no-cache, no-store, must-revalidate")], "GET", false)]
    #[case(vec![], "OPTIONS", false)]
    #[case(vec![], "TRACE", false)]
    #[case(vec![], "GET", true)]
    fn an_exchange_that_stored_nothing_does_not_hide_the_entry_behind_it(
        #[case] in_front_headers: Vec<(&str, &str)>,
        #[case] in_front_method: &str,
        #[case] hides_it: bool,
    ) -> anyhow::Result<()> {
        let rule = CachedValidatorsReused;
        let store = StateStore::new(300, 10);
        let client = make_client();
        let resource = "http://example.com/api/behind";

        // The entry: a stored GET that handed over an ETag.
        let mut entry =
            crate::test_helpers::make_test_transaction_with_response(200, &[("etag", "\"v1\"")]);
        entry.client = client.clone();
        entry.request.uri = resource.to_string();
        entry.request.method = "GET".to_string();
        store.record_transaction(&entry);

        // Whatever happened last, which is not the same as the entry.
        let mut in_front = crate::test_helpers::make_test_transaction_with_response(
            200,
            in_front_headers.as_slice(),
        );
        in_front.client = client.clone();
        in_front.request.uri = resource.to_string();
        in_front.request.method = in_front_method.to_string();
        store.record_transaction(&in_front);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = client.clone();
        tx.request.uri = resource.to_string();
        tx.request.method = "GET".to_string();
        let history = crate::queries::by_resource::by_resource(&store, &client, resource);
        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        if hides_it {
            assert!(
                violation.is_none(),
                "a stored 200 with no validator replaced the entry, so nothing is left to decline"
            );
        } else {
            let v = violation.ok_or_else(|| anyhow::anyhow!("expected violation"))?;
            assert_eq!(v.violation, "conditional_missing");
            assert!(v.message.contains("\"v1\""), "{}", v.message);
        }
        Ok(())
    }

    #[test]
    fn previous_without_response_returns_none() -> anyhow::Result<()> {
        let rule = CachedValidatorsReused;
        let store = StateStore::new(300, 10);
        let client = make_client();
        let resource = "http://example.com/api/no_resp";

        // Record a previous transaction that has no response
        let mut prev_tx = crate::test_helpers::make_test_transaction();
        prev_tx.client = client.clone();
        prev_tx.request.uri = resource.to_string();
        store.record_transaction(&prev_tx);

        // Build a fresh request transaction
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = client.clone();
        tx.request.uri = resource.to_string();

        let history = crate::queries::by_resource::by_resource(&store, &client, resource);
        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );

        assert!(violation.is_none());
        Ok(())
    }

    #[test]
    fn non_get_rerequest_is_not_flagged() -> anyhow::Result<()> {
        // A POST re-request of a resource whose prior response carried an ETag is
        // not expected to carry If-None-Match — that is not the validation this
        // rule is about, so it must not fire.
        let rule = CachedValidatorsReused;
        let store = StateStore::new(300, 10);
        let client = make_client();
        let resource = "http://example.com/api/data";

        let mut prev = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("etag", "\"abc123\"")],
        );
        prev.client = client.clone();
        prev.request.uri = resource.to_string();
        store.record_transaction(&prev);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = client.clone();
        tx.request.uri = resource.to_string();
        tx.request.method = "POST".to_string();

        let history = crate::queries::by_resource::by_resource(&store, &client, resource);
        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(violation.is_none(), "POST re-request must not be flagged");
        Ok(())
    }

    /// The scope is the GET method, and the method token is case-sensitive,
    /// so `Get` is outside it. The value was folded to upper
    /// case before the comparison, which put a request nobody defined inside a
    /// SHOULD § 13.1.2 writes "when making a GET request".
    #[rstest]
    #[case("Get")]
    #[case("get")]
    #[case("Head")]
    fn a_method_spelled_in_another_case_is_out_of_scope(
        #[case] method: &str,
    ) -> anyhow::Result<()> {
        let rule = CachedValidatorsReused;
        let store = StateStore::new(300, 10);
        let client = make_client();
        let resource = "http://example.com/api/data";

        let mut prev = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("etag", "\"abc123\"")],
        );
        prev.client = client.clone();
        prev.request.uri = resource.to_string();
        store.record_transaction(&prev);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.client = client.clone();
        tx.request.uri = resource.to_string();
        tx.request.method = method.to_string();

        let history = crate::queries::by_resource::by_resource(&store, &client, resource);
        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(violation.is_none(), "{method} is not a GET request");
        Ok(())
    }

    /// The message names the validators the response carried and no others,
    /// with the noun agreeing, and shows a value `to_str` would refuse.
    #[rstest]
    // The request to send names the tag where there is one: § 13.1.2's
    // If-None-Match, and § 13.1.3's If-Modified-Since only beside no tag.
    #[case(&[("etag", "\"v1\"")], "a validator (ETag: \"v1\")", "If-None-Match: \"v1\"")]
    #[case(
        &[("last-modified", "Mon, 01 Jan 2020 00:00:00 GMT")],
        "a validator (Last-Modified: Mon, 01 Jan 2020 00:00:00 GMT)",
        "If-Modified-Since: Mon, 01 Jan 2020 00:00:00 GMT"
    )]
    #[case(
        &[("etag", "\"v1\""), ("last-modified", "Mon, 01 Jan 2020 00:00:00 GMT")],
        "validators (ETag: \"v1\"; Last-Modified: Mon, 01 Jan 2020 00:00:00 GMT)",
        "If-None-Match: \"v1\""
    )]
    fn the_message_names_what_was_offered(
        #[case] offered_headers: &[(&str, &str)],
        #[case] named: &str,
        #[case] ask: &str,
    ) {
        let rule = CachedValidatorsReused;
        let offered =
            crate::test_helpers::make_test_transaction_with_response(200, offered_headers);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.timestamp = offered.timestamp + jiff::SignedDuration::from_secs(5);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![offered]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(
            v.message,
            format!(
                "Client re-requesting resource with no precondition on it. The server provided \
                 {named} and the request carries none of If-None-Match, If-Modified-Since, \
                 If-Match, If-Unmodified-Since or If-Range, so the server cannot answer 304 \
                 even where nothing changed, and sends the whole representation again; '{ask}' \
                 would let it answer 304."
            )
        );
        assert!(!v.message.contains("none,") && !v.message.contains(": none"));
    }

    /// An `ETag` carrying an `obs-text` octet is a validator the response
    /// offered; `to_str` refuses it, and the message used to call it "none".
    #[test]
    fn an_obs_text_etag_is_named_not_called_none() {
        let rule = CachedValidatorsReused;
        let mut offered = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        if let Some(resp) = offered.response.as_mut() {
            resp.headers.insert(
                "etag",
                hyper::header::HeaderValue::from_bytes(b"\"v\xe91\"")
                    .expect("obs-text is a field value"),
            );
        }
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.timestamp = offered.timestamp + jiff::SignedDuration::from_secs(5);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![offered]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert!(
            v.message.contains("a validator (ETag: \"v\u{e9}1\")"),
            "{}",
            v.message
        );
    }

    #[test]
    fn needs_a_response() {
        let r = CachedValidatorsReused;
        assert!(crate::rules::Rule::needs_response(&r));
    }

    /// The finding's cost is a body a `304` would have spared, and a `304`
    /// stands in for a `200` answering a GET and for nothing else. A HEAD
    /// answer has no content to spare; a `206` or a `416` answers a range,
    /// whose validator goes in `If-Range`, which never yields a `304`; a
    /// refusal is an answer § 13.2.1 has the origin give with every
    /// precondition ignored. The `200` rows are the boundary: a GET answered
    /// in full, with or without a `Range` the origin ignored, is the round
    /// trip the entry names.
    #[rstest]
    #[case("GET", 200, &[], true)]
    #[case("GET", 200, &[("range", "bytes=0-9")], true)]
    #[case("HEAD", 200, &[], false)]
    #[case("HEAD", 405, &[], false)]
    #[case("GET", 206, &[("range", "bytes=0-9")], false)]
    #[case("GET", 416, &[("range", "bytes=500-")], false)]
    #[case("GET", 400, &[], false)]
    #[case("GET", 429, &[], false)]
    #[case("GET", 502, &[], false)]
    fn only_an_answer_a_304_could_replace_is_reported(
        #[case] method: &str,
        #[case] status: u16,
        #[case] request_headers: &[(&str, &str)],
        #[case] expect_finding: bool,
    ) {
        let rule = CachedValidatorsReused;
        let mut offered =
            crate::test_helpers::make_test_transaction_with_response(200, &[("etag", "\"v1\"")]);
        offered.request.method = "GET".to_string();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        tx.timestamp = offered.timestamp + jiff::SignedDuration::from_secs(5);
        tx.request.method = method.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(request_headers);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![offered]);
        let findings = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(findings.len() <= 1, "{findings:?}");
        assert_eq!(
            findings.first().map(|v| v.violation.as_str()),
            expect_finding.then_some("conditional_missing"),
            "{method} answered {status}"
        );
    }

    /// A part of the representation is no entry for the whole of it (RFC 9111
    /// § 3.3): a `206`, or a `200` whose content stopped short, answers a range
    /// within it and nothing else. A client that read a file's tail and then
    /// asks for all of it declined no validator a `304` could have used. A
    /// complete `200` before the part is still the entry, and a `206` that
    /// spans the whole representation is complete.
    #[rstest::rstest]
    #[case::a_tail_read_by_range(&[("GET", 206, "bytes 84-99/100", false)], false)]
    #[case::a_head_and_a_tail(&[("HEAD", 200, "", false), ("GET", 206, "bytes 84-99/100", false)], false)]
    #[case::a_whole_get_abandoned(&[("GET", 200, "", true)], false)]
    #[case::a_whole_get_and_then_a_tail(&[("GET", 200, "", false), ("GET", 206, "bytes 84-99/100", false)], true)]
    #[case::a_whole_get_and_then_one_abandoned(&[("GET", 200, "", false), ("GET", 200, "", true)], true)]
    #[case::a_206_spanning_every_octet(&[("GET", 206, "bytes 0-99/100", false)], true)]
    fn a_part_of_the_representation_is_no_entry_for_the_whole(
        #[case] earlier: &[(&str, u16, &str, bool)],
        #[case] expect_finding: bool,
    ) {
        let rule = CachedValidatorsReused;
        let base = jiff::Timestamp::now();
        let mut past: Vec<crate::http_transaction::HttpTransaction> = earlier
            .iter()
            .enumerate()
            .map(|(i, &(method, status, content_range, interrupted))| {
                let mut fields = vec![
                    ("etag", "\"w1\""),
                    ("cache-control", "max-age=31536000, immutable"),
                ];
                if !content_range.is_empty() {
                    fields.push(("content-range", content_range));
                }
                let mut t =
                    crate::test_helpers::make_test_transaction_with_response(status, &fields);
                t.request.method = method.to_string();
                if status == 206 {
                    t.request.headers =
                        crate::test_helpers::make_headers_from_pairs(&[("range", "bytes=-16")]);
                }
                if let Some(r) = t.response.as_mut() {
                    r.body_interrupted = interrupted;
                }
                t.timestamp = base + jiff::SignedDuration::from_secs(i as i64);
                t
            })
            .collect();
        past.reverse();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.method = "GET".to_string();
        tx.timestamp = base + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(past);
        let findings = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(
            findings.first().map(|v| v.violation.as_str()),
            expect_finding.then_some("conditional_missing"),
            "{earlier:?}: {findings:?}"
        );
    }
}
