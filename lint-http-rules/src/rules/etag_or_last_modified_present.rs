// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::status::RFC_9110_15_3_1;
use crate::violations::validator::{
    HTML_IANA_17_7, RFC_9110_3_2, RFC_9110_8_8_2_1, RFC_9110_8_8_3_1, VALIDATOR_MISSING,
};
use crate::violations::ViolationDef;

/// One entry: a response that hands a later request nothing to condition on.
static DECLARED: &[&ViolationDef] = &[&VALIDATOR_MISSING];

pub struct EtagOrLastModifiedPresent;

// The sections this rule names now live on the subject beside the entries that
// quote them, and are imported back for `specifications()`.

impl RuleMeta for EtagOrLastModifiedPresent {
    fn id(&self) -> &'static str {
        "etag_or_last_modified_present"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Server ETag or Last-Modified Present")
    }

    fn description(&self) -> &'static str {
        "This rule checks if `200 OK` responses to `GET` and `HEAD` include either an `ETag` or a `Last-Modified` header.\n\nThese headers act as validators, allowing clients to perform conditional requests (`If-None-Match` or `If-Modified-Since`). This enables efficient caching and revalidation, significantly reducing bandwidth when resources haven't changed.\n\nOnly a `GET` or a `HEAD` is asked, because both sentences the rule rests on are about the *selected representation* — what RFC 9110 §3.2 defines as the representation a `GET` would select, and the thing a conditional request is evaluated against. §15.3.1 tabulates what a `200`'s content is for every other method: the status of an action for `POST`, `PUT` and `DELETE`, the communication options for `OPTIONS`, the request echoed back for `TRACE`. None of those is a representation a later request could validate, and a `200` to `OPTIONS` or `TRACE` is not cacheable at all (§9.3.7, §9.3.8), so no validator was owed on them. A `POST` response that names its own target in `Content-Location` is the one cacheable exception (§9.3.3) and is not read; it stays silent here.\n\n**An event stream is not asked either.** HTML defines `text/event-stream` (§17.7) for \"dynamic open-ended streams\" and says \"finite resources are not expected to be labeled with this type\", so a `200` carrying it has no representation whose changes can be \"reasonably and consistently determined\", which is the condition both SHOULDs are written with. A browser's `EventSource` fetches the stream with the cache mode `no-store` (§9.2.2) and resumes it with `Last-Event-ID`, so no later request is conditional on it. The type is compared case-insensitively.\n\nAn `ETag` in the **trailer section** counts: §8.8.3 lets a sender put the field there, for a tag computed while the content streams, so a response that did has sent one. `Last-Modified` is read in the header section only, because no sentence grants it the other one; written after the content, it is `trailer_fields_valid`'s finding."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_8_8_2_1,
            RFC_9110_8_8_3_1,
            RFC_9110_3_2,
            RFC_9110_15_3_1,
            HTML_IANA_17_7,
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
                label: Some("Response (ETag)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: image/png\nETag: \"33a64df551425fcc55e4d42a148795d9f25f89d4\"",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("Response (Last-Modified)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/html\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("Response"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: image/png\n# Missing both ETag and Last-Modified",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("An event stream, which is open-ended"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: text/event-stream\nCache-Control: no-cache",
            },
        ]
    }
}

impl Rule for EtagOrLastModifiedPresent {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            let Some(resp) = &tx.response else {
                return None;
            };
            let status = resp.status;
            // Both sentences below are about the *selected representation*: the one a
            // GET would select, and the thing a conditional request is evaluated
            // against. A 200 carries it only when it answers a GET or a HEAD; § 15.3.1
            // tabulates what the content is for every other method — the status of an
            // action, the communication options, the request echoed back — and none of
            // those is something a later request could validate, so no validator was
            // owed. A 200 to OPTIONS or TRACE is not even cacheable, so the full
            // transfer the finding warns of was never avoidable there.
            // cite(RFC 9110 § 3.2): "This "selected representation" provides the data and metadata for evaluating conditional requests (Section 13)"
            // cite(RFC 9110 § 15.3.1): "The content sent in a 200 response depends on the request method."
            // cite(RFC 9110 § 9.3.7): "Responses to the OPTIONS method are not cacheable."
            // cite(RFC 9110 § 9.3.8): "Responses to the TRACE method are not cacheable."
            if !matches!(tx.request.method.as_str(), "GET" | "HEAD") {
                return None;
            }
            // An event stream: the condition both SHOULDs below are written
            // with fails, and the wire says so. The type labels an open-ended
            // stream, which has no representation whose changes can be
            // determined, and the one client it is written for fetches it with
            // nothing stored and resumes it with `Last-Event-ID`.
            // cite(HTML IANA § 17.7): "This format is only expected to be used by dynamic open-ended streams served using HTTP or a similar protocol."
            // cite(HTML IANA § 17.7): "Finite resources are not expected to be labeled with this type."
            // cite(HTML Server-Sent Events § 9.2.2): "Set request's cache mode to "no-store"."
            // cite(RFC 9110 § 8.3.1): "The type and subtype tokens are case-insensitive."
            if crate::helpers::headers::first_field_line_as_written(&resp.headers, "content-type")
                .and_then(|value| {
                    crate::helpers::media_type::parse_media_type(&value)
                        .ok()
                        .map(|parsed| {
                            parsed.type_.eq_ignore_ascii_case("text")
                                && parsed.subtype.eq_ignore_ascii_case("event-stream")
                        })
                })
                .unwrap_or(false)
            {
                return None;
            }
            // A 200 with no validator cannot be revalidated: every later request for it is a
            // full transfer, and a conditional request has nothing to be conditional on. The rule
            // accepts *either* validator, so it rests on both parallel SHOULD-send sentences.
            // (It flags every validator-less 200, not only those where a modification date /
            // change detection "can be reasonably and consistently determined" — a stricter
            // default than the conditioned SHOULDs, argued on the entry itself.)
            // cite(RFC 9110 § 8.8.2.1): "An origin server SHOULD send Last-Modified for any selected representation for which a last modification date can be reasonably and consistently determined"
            // cite(RFC 9110 § 8.8.3.1): "An origin server SHOULD send an ETag for any selected representation for which detection of changes can be reasonably and consistently determined"
            //
            // An entity tag sent after the content was sent: § 8.8.3 grants `ETag`
            // the trailer section by name, for a tag computed while the content
            // streams. `Last-Modified` has no such sentence, so one written there is
            // `trailer_fields_valid`'s finding and not a validator.
            // cite(RFC 9110 § 8.8.3): "A sender MAY send the ETag field in a trailer section"
            let sent_etag = crate::helpers::headers::response_field_sections(resp)
                .any(|(_section, fields)| fields.contains_key("etag"));
            if status != 200 || sent_etag || resp.headers.contains_key("last-modified") {
                return None;
            }
            // What the missing validator costs depends on whether a cache may
            // keep the response. Where `no-store` on either message forbids
            // every cache to, no cache holds one to revalidate, and the cost
            // left is the lost update; the entry's sentence names a cache that
            // is not there. "Every cache" is the claim the sentence makes, so a
            // response `no-store` beside `must-understand`, which a cache
            // understanding the status code may ignore, keeps the first
            // sentence.
            // cite(RFC 9111 § 3): "A cache MUST NOT store a response to a request unless:"
            if !crate::helpers::stored_response::no_store_forbids_every_cache(
                &tx.request.headers,
                &resp.headers,
            ) {
                // When the full refetch comes is the response's own: a bare
                // `no-cache` sends every reuse to the origin however fresh the
                // copy, and an explicit lifetime already spent on arrival makes
                // it stale at once; with no validator to send, each of those
                // validations is the whole response again. A response stating
                // no lifetime is left to a heuristic a cache may or may not
                // apply, so it keeps "once it is stale".
                // cite(RFC 9111 § 5.2.2.4): "The no-cache response directive, in its unqualified form (without an argument), indicates that the response MUST NOT be used to satisfy any other request without forwarding it for validation and receiving a successful response; see Section 4.3."
                // cite(RFC 9111 § 4.2): "response_is_fresh = (freshness_lifetime > current_age)"
                let when =
                    if crate::helpers::cache_control::has_unqualified(&resp.headers, "no-cache") {
                        "a cache holding it must revalidate it before each reuse, as its no-cache \
                     asks, and with no validator to send fetches it in full every time"
                    } else if states_a_lifetime(&resp.headers)
                        && !crate::helpers::cache_control::fresh_when_observed(
                            &resp.headers,
                            tx.departed(),
                            tx.timestamp,
                        )
                    {
                        "its stated lifetime was already spent when it arrived, so a cache holding \
                     it fetches it in full on every reuse"
                    } else {
                        "a cache holding it fetches it in full again once it is stale"
                    };
                Some(ctx.report_with(
                    &VALIDATOR_MISSING,
                    format!(
                        "Response 200 carries neither ETag nor Last-Modified, so no later request \
                         can be conditional on it: {when}, and a client changing the resource \
                         cannot ask the server to refuse if someone else changed it first; send \
                         either validator wherever its value can be determined"
                    ),
                ))
            } else {
                Some(ctx.report_with(
                    &VALIDATOR_MISSING,
                    "Response 200 carries neither ETag nor Last-Modified, so no later request can \
                     be conditional on it. No cache may store it, since no-store forbids that, so \
                     nothing revalidates it; what is lost is that a client changing the resource \
                     cannot ask the server to refuse if someone else changed it first. Send either \
                     validator wherever its value can be determined"
                        .into(),
                ))
            }
        };
        Vec::from_iter(finding())
    }
}

/// Whether the response states a freshness lifetime of its own, in
/// `Cache-Control` or `Expires`, rather than leaving one to a cache's
/// heuristic.
// cite(RFC 9111 § 4.2.2): "Since origin servers do not always provide explicit expiration times, a cache MAY assign a heuristic expiration time when an explicit time is not specified, employing algorithms that use other field values (such as the Last-Modified time) to estimate a plausible expiration time."
fn states_a_lifetime(headers: &hyper::HeaderMap) -> bool {
    use crate::helpers::cache_control::delta_seconds;
    delta_seconds(headers, "max-age").is_some()
        || delta_seconds(headers, "s-maxage").is_some()
        || headers.contains_key("expires")
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &EtagOrLastModifiedPresent;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// The two methods whose 200 carries the selected representation are
    /// asked; a 200 answering anything else carries the status of an action,
    /// the communication options, or the request echoed back, and none of
    /// those has a validator to send.
    #[rstest]
    #[case("GET", 200, &[], true)]
    #[case("HEAD", 200, &[], true)]
    #[case("GET", 200, &[("etag", "\"12345\"")], false)]
    #[case("GET", 200, &[("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")], false)]
    // A response nothing may store still hands a later `If-Match` its tag,
    // and neither SHOULD is written for storable responses only.
    #[case("GET", 200, &[("cache-control", "no-store")], true)]
    // HTML § 17.7: an event stream is open-ended, so no validator is owed,
    // in any case and with parameters; a finite type beside it still is.
    #[case("GET", 200, &[("content-type", "text/event-stream")], false)]
    #[case("GET", 200, &[("content-type", "Text/Event-Stream; charset=utf-8")], false)]
    #[case("HEAD", 200, &[("content-type", "text/event-stream")], false)]
    #[case("GET", 200, &[("content-type", "text/plain")], true)]
    #[case("GET", 200, &[("content-type", "application/event-stream")], true)]
    #[case("GET", 404, &[], false)]
    #[case("OPTIONS", 200, &[], false)]
    #[case("POST", 200, &[], false)]
    #[case("TRACE", 200, &[], false)]
    #[case("PUT", 200, &[], false)]
    #[case("DELETE", 200, &[], false)]
    fn check_response_validation(
        #[case] method: &str,
        #[case] status: u16,
        #[case] headers: &[(&str, &str)],
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = EtagOrLastModifiedPresent;

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = method.to_string();
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(headers),

            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        if expect_violation {
            // `warn`, although the conforming case and the defect are the same
            // bytes: the exception the sentence carries is not on the wire,
            // and the entry says why that does not lower it to `info`.
            let found = violation.clone().expect("a finding");
            assert_eq!(found.violation, "validator_missing");
            assert_eq!(found.severity, crate::lint::Severity::Warn);
            // The finding says what the absence costs: no later request can
            // be conditional on the representation.
            let message = violation.map(|v| v.message).unwrap_or_default();
            assert!(
                message.contains("no later request can be conditional on it"),
                "{message}"
            );
        } else {
            assert!(violation.is_none());
        }
        Ok(())
    }

    /// The cost the finding names is the one the response can have: a stored
    /// response is revalidated in full once stale, and one `no-store` on
    /// either message keeps from every cache costs only the lost update.
    #[rstest]
    #[case(&[], &[], true)]
    #[case(&[("cache-control", "private, max-age=0")], &[], true)]
    #[case(&[("cache-control", "no-store")], &[], false)]
    #[case(&[], &[("cache-control", "no-store")], false)]
    #[case(&[("cache-control", "no-store, must-understand")], &[], true)]
    fn the_cost_named_is_the_one_the_response_has(
        #[case] response: &[(&str, &str)],
        #[case] request: &[(&str, &str)],
        #[case] names_a_cache: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, response);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(request);
        let message = crate::test_helpers::run_rule(
            &EtagOrLastModifiedPresent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "etag_or_last_modified_present",
            ]),
        )
        .expect("a finding")
        .message;
        assert_eq!(
            message.contains("a cache holding it"),
            names_a_cache,
            "{message}"
        );
        assert!(
            message.contains("cannot ask the server to refuse"),
            "{message}"
        );
    }

    /// When the full refetch comes is the response's own: every reuse under a
    /// bare `no-cache`, every reuse once an explicit lifetime is spent (here on
    /// arrival), and "once it is stale" where a lifetime remains or none is
    /// stated, which leaves the heuristic to the cache.
    #[rstest]
    #[case(&[("cache-control", "no-cache")], "before each reuse")]
    #[case(&[("cache-control", "max-age=3600, no-cache")], "before each reuse")]
    #[case(&[("cache-control", "no-cache=\"set-cookie\", max-age=3600")], "once it is stale")]
    #[case(&[("cache-control", "max-age=0")], "already spent when it arrived")]
    #[case(&[("cache-control", "max-age=60"), ("age", "120")], "already spent when it arrived")]
    #[case(&[("expires", "0")], "already spent when it arrived")]
    #[case(&[("cache-control", "max-age=3600")], "once it is stale")]
    #[case(&[], "once it is stale")]
    fn the_refetch_comes_when_the_response_says(
        #[case] response: &[(&str, &str)],
        #[case] says: &str,
    ) {
        let tx = crate::test_helpers::make_test_transaction_with_response(200, response);
        let message = crate::test_helpers::run_rule(
            &EtagOrLastModifiedPresent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "etag_or_last_modified_present",
            ]),
        )
        .expect("a finding")
        .message;
        assert!(message.contains(says), "{message}");
    }

    /// § 8.8.3 grants `ETag` the trailer section, so a response whose tag
    /// arrives after the content sent one. No sentence grants `Last-Modified`
    /// the same, and a field no definition names validates nothing.
    #[rstest]
    #[case(&[("etag", "\"v1\"")], false)]
    #[case(&[("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")], true)]
    #[case(&[("x-checksum", "abc")], true)]
    fn a_validator_in_the_trailer_section(
        #[case] trailers: &[(&str, &str)],
        #[case] expect_violation: bool,
    ) {
        let rule = EtagOrLastModifiedPresent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").trailers =
            Some(crate::test_helpers::make_headers_from_pairs(trailers));

        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(
            violation.is_some(),
            expect_violation,
            "{trailers:?}: {violation:?}"
        );
    }

    #[test]
    fn check_missing_response() {
        let rule = EtagOrLastModifiedPresent;
        let tx = crate::test_helpers::make_test_transaction();
        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(violation.is_none());
    }
}
