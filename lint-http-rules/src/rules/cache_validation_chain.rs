// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::conditional::CONDITIONAL_VALIDATOR_CONFLICTING;
use crate::violations::ViolationDef;

/// One entry, and two ways of reaching it: an entity-tag precondition or a
/// date one, neither matching the last validator this exchange saw.
static DECLARED: &[&ViolationDef] = &[&CONDITIONAL_VALIDATOR_CONFLICTING];

/// Stateful check ensuring that conditional requests use the most recently
/// observed validator for a given resource.
///
/// Caches revalidate stored responses by sending conditional requests such as
/// `If-None-Match` and `If-Modified-Since`.  To be effective the validator
/// value included in the request must correspond to the current version of the
/// representation.  If a prior response carried a validator (an `ETag` or
/// `Last-Modified` date) and a later request reuses an *older* value, the
/// cache's validation chain is broken; the origin server may return a
/// successful 200 response when the client expected a `304 Not Modified`, or
/// worse the cache may serve stale content to other clients.
///
/// This rule walks the transaction history (newest-first) for the same
/// client/resource pair and determines the most recent validator that a cache
/// could reasonably be expected to have recorded.  It then compares that value
/// against any conditional header present on the current request.  A mismatch
/// triggers a warning.
///
/// The rule is intentionally permissive when no prior validator is available
/// (for example, only unvalidated 200 responses were seen); in that case there
/// is nothing useful a cache could supply and no violation is reported.  The
/// presence or absence of conditional headers on otherwise-cacheable requests
/// is covered by the separate `cached_validators_reused` rule.
pub struct CacheValidationChain;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9111_4_3_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("4.3.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-4.3.1",
    note: "Sending a Validation Request — a cache builds preconditions from stored validators (entity tags MUST, Last-Modified SHOULD)",
};
const RFC_9110_13_1_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("13.1.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.2",
    note: "If-None-Match",
};
const RFC_9110_13_1_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("13.1.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.3",
    note: "If-Modified-Since",
};

impl RuleMeta for CacheValidationChain {
    fn id(&self) -> &'static str {
        "cache_validation_chain"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Caches must validate stored responses using up-to-date validators.  When a server supplies an `ETag` or `Last-Modified` header, a well-behaved cache will include that validator in subsequent conditional requests (`If-None-Match` or `If-Modified-Since`).  The value in those request headers should match the most recently observed validator for the resource; if it does not, revalidation may fail and clients can receive stale or unexpected content.\n\nThis rule applies weak comparison semantics for entity-tags, meaning a weak ETag (`W/\"tag\"`) is considered equivalent to its strong counterpart when the opaque tag matches.\n\nThis rule examines the recorded history for the same client+resource and recomputes the current validator, taking into account updates that may arrive in `304 Not Modified` responses.\n\n**The validator is the one of an entry this request could be revalidating**, not the newest one seen. RFC 9111 §4 lets a stored response answer a request only where the method allows it and the request presents the fields the response's `Vary` nominates, and §3 decides whether there was an entry at all. So a resource varied on `Accept-Encoding` with a tag per coding has one current validator per variant, and a request asking for gzip is compared against the gzip response's tag however recently the identity one arrived; a `no-store` answer, an `OPTIONS` answer, or a response no cache was licensed to keep does not replace the entry before it. A `no-store` beside `must-understand` binds only the caches that do not implement that directive (RFC 9111 §5.2.2.3), so after one the client may hold either entry, and a validator naming either is not reported. A `304` does renew it: it is never stored itself, but it freshens the stored response it validated (§4.3.4).  If the current request contains a conditional header whose value does not match the known validator, a violation is raised.  The rule ignores requests that are not conditional and situations where no validator was ever seen.\n\n**Only validators from after the client's last write are compared.** A `2xx` or `3xx` answer to an unsafe method sent by the same client to the same URI makes its cache invalidate the stored responses (RFC 9111 §4.4), and the write's own answer may carry the new representation's validators, which RFC 9110 §9.3.4 says a client can use in later conditional requests. After such a write, both the old validator and the new one are ones the client may send, so neither is reported; an entry stored after the write is compared as before."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9111_4_3_1, RFC_9110_13_1_2, RFC_9110_13_1_3]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The client's conditional request is compared against validators carried
    /// by prior origin responses for the same resource, so both halves are read
    /// — but only one of them is the evidence.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("— the precondition names the newest validator"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< ETag: \"abc\"\n\n> GET /resource HTTP/1.1\n> Host: example.com\n> If-None-Match: \"abc\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a 304 renewed the validator, and the next precondition names the old one"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< ETag: \"abc\"\n\n> GET /resource HTTP/1.1\n> Host: example.com\n> If-None-Match: \"abc\"\n\n< HTTP/1.1 304 Not Modified\n< ETag: \"xyz\"\n\n> GET /resource HTTP/1.1\n> Host: example.com\n> If-None-Match: \"abc\"",
            },
        ]
    }
}

impl Rule for CacheValidationChain {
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
        // one finding (or none) becomes the vector. It is asked of the entries
        // one kind of cache could hold, named by `is_entry`.
        type EntryTest = fn(
            &crate::http_transaction::HttpTransaction,
            &crate::http_transaction::RequestInfo,
        ) -> bool;
        let finding = |is_entry: EntryTest, history: &TransactionHistory| -> Option<Violation> {
            let req = &tx.request;
            let has_inm = req.headers.contains_key("if-none-match");
            let has_ims = req.headers.contains_key("if-modified-since");
            if !has_inm && !has_ims {
                return None;
            }

            // If the request uses `If-None-Match: *`, it is not referring to any
            // specific validator value — `*` is the "no current representation"
            // form — and therefore cannot be matched against a previously observed
            // ETag.  Skip the rule in that case to avoid spurious warnings.
            // cite(RFC 9110 § 13.1.2): "The "If-None-Match" header field makes the request method conditional on a recipient cache or origin server either not having any current representation of the target resource, when the field value is "*""
            // As written: an `If-None-Match` member is an entity tag, and `etagc`
            // admits `obs-text`, so a line the string reader drops is a validator
            // the client did send — invisible to the comparison below and quoted
            // into the finding as a placeholder.
            let inm_lines =
                crate::helpers::headers::field_lines_as_written(&req.headers, "if-none-match");
            if inm_lines
                .iter()
                .flat_map(|line| crate::helpers::list::entity_tag_members(line))
                .any(|member| member == "*")
            {
                return None;
            }

            // The most recent validator of an entry this request could be
            // revalidating: the newest response carrying one that a cache was
            // allowed to keep (§ 3), whose method allows it to answer this
            // request, and whose selecting fields this request presents (§ 4,
            // § 4.1). A resource varied on `Accept-Encoding` with a tag per
            // coding has one current validator per variant, and a cache
            // revalidating its gzip entry sends the gzip tag however recently
            // the identity one was seen; a `no-store` answer left nothing behind
            // to replace the entry before it. A `304` is kept although it is
            // never stored itself: it freshens the stored response it validated
            // and carries that entry's validators (§ 4.3.4). History is already
            // scoped to this (client, resource) pair by the rule's ByResource
            // query, so no URI or client filter is needed.
            // cite(RFC 9111 § 4): "request header fields nominated by the stored response (if any) match those presented (see Section 4.1)"
            // cite(RFC 9111 § 4.3.4): "When a cache receives a 304 (Not Modified) response, it needs to identify stored responses that are suitable for updating with the new information provided, and then do so."
            //
            // **And none from before the client's last write.** A 2xx or 3xx to
            // an unsafe method invalidated every entry before it (RFC 9111 § 4.4),
            // and the write's own answer may hand back the new representation's
            // validators, which RFC 9110 § 9.3.4 says a client can use in later
            // conditional requests. After one, the old tag (a marked entry's) and
            // the new one are both a validator the client may send, so neither
            // says the chain broke.
            // cite(RFC 9110 § 9.3.4): "The new validator(s) received in the response can be used for future conditional requests in order to prevent accidental overwrites (Section 13.1)."
            let (etag, last_modified) =
                crate::helpers::stored_response::responses_since_invalidation(history)
                    .filter(|(past, _)| is_entry(past, req))
                    .map(|(_, resp)| {
                        crate::helpers::validator::extract_validators_from_response(&resp.headers)
                    })
                    .find(|(etag, last_modified)| etag.is_some() || last_modified.is_some())?;

            // Within that response ETag wins over Last-Modified, matching the
            // MUST-vs-SHOULD strength §4.3.1 assigns to the two validators when a
            // cache builds a conditional request.
            // cite(RFC 9111 § 4.3.1): "MUST send the relevant entity tags (using If-Match, If-None-Match, or If-Range) if the entity tags were provided in the stored response(s) being validated."
            // cite(RFC 9111 § 4.3.1): "SHOULD send the Last-Modified value (using If-Modified-Since) if the request is not for a subrange, a single stored response is being validated, and that response contains a Last-Modified value."
            if let Some(known_etag) = etag {
                if has_inm
                    && !inm_lines
                        .iter()
                        .any(|line| crate::helpers::validator::inm_matches_known(line, &known_etag))
                {
                    let reported = inm_lines.first().map_or("", String::as_str);
                    // cite(RFC 9111 § 4.3.1): "It then updates that request with one or more precondition header fields. These contain validator metadata sourced from a stored response(s) that has the same URI."
                    return Some(ctx.report_with(&CONDITIONAL_VALIDATOR_CONFLICTING, format!(
                            "Conditional request uses If-None-Match '{}' which does not match most recent validator '{}' from history; cache validation chain may be broken",
                            crate::helpers::headers::trim_ows(reported),
                            known_etag
                        )));
                }
                return None;
            }

            let known_last_modified = last_modified?;
            if !has_ims {
                return None;
            }
            let ims =
                crate::helpers::headers::get_header_str(&req.headers, "if-modified-since")?.trim();
            // If the IMS value is not even a valid HTTP-date, let another rule
            // handle it rather than flagging a validation mismatch.
            if !crate::http_date::is_valid_http_date(ims) {
                return None;
            }

            // The same guard from the other side. A stored `Last-Modified` that
            // is no HTTP-date is the server's defect, reported on the response
            // that wrote it, and a client sending the date it reads there has
            // not broken a chain the server's value never formed. The value is
            // compared as written: the reader hands it back `OWS`-trimmed, and
            // a second `str::trim` took %xA0 off (one `char` per octet makes it
            // U+00A0) where it kept %xA4, so one malformed value answered two
            // ways.
            if !crate::http_date::is_valid_http_date(&known_last_modified) {
                return None;
            }

            // Compare as instants where both sides parse, so two spellings of one
            // time still match; the parser is occasionally conservative, so a
            // failure on either side falls back to comparing the text.
            let known_last_modified = known_last_modified.as_str();
            let mismatch = match (
                crate::http_date::parse_http_date_to_datetime(ims),
                crate::http_date::parse_http_date_to_datetime(known_last_modified),
            ) {
                (Ok(ims_dt), Ok(lm_dt)) => ims_dt != lm_dt,
                _ => ims != known_last_modified,
            };
            // Same basis as the If-None-Match branch: the cache is expected to
            // carry the stored validator into its conditional request, so a stale
            // Last-Modified signals a broken chain.
            // cite(RFC 9111 § 4.3.1): "It then updates that request with one or more precondition header fields. These contain validator metadata sourced from a stored response(s) that has the same URI."
            if mismatch {
                return Some(ctx.report_with(&CONDITIONAL_VALIDATOR_CONFLICTING, format!(
                        "Conditional request uses If-Modified-Since '{}' which does not match most recent Last-Modified '{}' from history; cache validation chain may be broken",
                        ims,
                        known_last_modified
                    )));
            }

            None
        };
        // **A finding has to hold for whichever entry the client kept.** A
        // `no-store` beside `must-understand` binds only the caches that do not
        // implement that directive, so after it a client may hold the entry
        // before it or the one it answered, and which depends on a capability
        // no message states. The two questions agree on every other response.
        // cite(RFC 9111 § 5.2.2.3): "When a cache that implements the must-understand directive receives a response that includes it, the cache SHOULD ignore the no-store directive if it understands and implements the status code's caching requirements."
        Vec::from_iter({
            let held = |is_entry: EntryTest| {
                crate::helpers::received::held_to_what_it_had(history, tx, |h| finding(is_entry, h))
            };
            held(crate::helpers::stored_response::is_entry_for).filter(|_| {
                held(crate::helpers::stored_response::is_entry_for_some_cache).is_some()
            })
        })
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CacheValidationChain;

#[cfg(test)]
mod tests {
    use super::*;

    fn make_prev(
        status: u16,
        headers: &[(&str, &str)],
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, headers);
        tx.request.method = "GET".to_string();
        tx
    }

    #[test]
    fn non_conditional_request_is_ok() {
        let rule = CacheValidationChain;
        let tx = crate::test_helpers::make_test_transaction();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn no_history_conditional_is_ok() {
        let rule = CacheValidationChain;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn inm_wildcard_skips_chain() {
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("etag", "\"a\"")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "*")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_none());
    }

    /// One earlier exchange: method, request fields, status, response fields.
    type Earlier<'a> = (
        &'a str,
        Vec<(&'a str, &'a str)>,
        u16,
        Vec<(&'a str, &'a str)>,
    );

    /// A labelled case: the exchanges before, the conditional request, and how
    /// many findings it draws.
    type Case<'a> = (&'a str, Vec<Earlier<'a>>, Vec<(&'a str, &'a str)>, usize);

    /// The earlier exchanges, oldest first, and then a conditional `GET`
    /// carrying `request`; the findings on it.
    fn after(earlier: &[Earlier<'_>], request: &[(&str, &str)]) -> Vec<Violation> {
        let base = jiff::Timestamp::now();
        let n = earlier.len() as i64;
        let mut history: Vec<_> = earlier
            .iter()
            .enumerate()
            .map(|(i, (method, rq, status, rs))| {
                let mut t = make_prev(*status, rs);
                t.request.method = method.to_string();
                t.request.headers = crate::test_helpers::make_headers_from_pairs(rq);
                t.timestamp = base - jiff::SignedDuration::from_secs(n - i as i64);
                t
            })
            .collect();
        history.reverse();
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.method = "GET".to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(request);
        crate::test_helpers::run_rule_all(
            &CacheValidationChain,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(history),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        )
    }

    /// The entry a revalidation names is one this request could be answered
    /// from, not the newest response of any kind.
    #[test]
    fn the_validator_is_the_entrys_this_request_could_revalidate() {
        let gz = vec![("accept-encoding", "gzip")];
        let varied = |tag| vec![("etag", tag), ("vary", "Accept-Encoding")];
        let cases: Vec<Case<'_>> = vec![
            (
                "a tag per coding: the gzip entry is revalidated with the gzip tag",
                vec![
                    ("GET", gz.clone(), 200, varied("\"a-gz\"")),
                    ("GET", vec![], 200, varied("\"a\"")),
                ],
                vec![("accept-encoding", "gzip"), ("if-none-match", "\"a-gz\"")],
                0,
            ),
            (
                "the other variant's tag is still reported",
                vec![
                    ("GET", gz.clone(), 200, varied("\"a-gz\"")),
                    ("GET", vec![], 200, varied("\"a\"")),
                ],
                vec![("if-none-match", "\"a-gz\"")],
                1,
            ),
            (
                "a no-store answer left nothing to replace the entry",
                vec![
                    (
                        "GET",
                        vec![],
                        200,
                        vec![("etag", "\"v1\""), ("cache-control", "max-age=60")],
                    ),
                    (
                        "GET",
                        vec![],
                        200,
                        vec![("etag", "\"v2\""), ("cache-control", "no-store")],
                    ),
                ],
                vec![("if-none-match", "\"v1\"")],
                0,
            ),
            (
                "a cache implementing must-understand kept the entry no-store answered",
                vec![
                    (
                        "GET",
                        vec![],
                        200,
                        vec![("etag", "\"v1\""), ("cache-control", "max-age=60")],
                    ),
                    (
                        "GET",
                        vec![],
                        200,
                        vec![
                            ("etag", "\"v2\""),
                            ("cache-control", "max-age=600, must-understand, no-store"),
                        ],
                    ),
                ],
                vec![("if-none-match", "\"v2\"")],
                0,
            ),
            (
                "and a cache that does not still holds the one before it",
                vec![
                    (
                        "GET",
                        vec![],
                        200,
                        vec![("etag", "\"v1\""), ("cache-control", "max-age=60")],
                    ),
                    (
                        "GET",
                        vec![],
                        200,
                        vec![
                            ("etag", "\"v2\""),
                            ("cache-control", "max-age=600, must-understand, no-store"),
                        ],
                    ),
                ],
                vec![("if-none-match", "\"v1\"")],
                0,
            ),
            (
                "a tag neither entry holds",
                vec![
                    (
                        "GET",
                        vec![],
                        200,
                        vec![("etag", "\"v1\""), ("cache-control", "max-age=60")],
                    ),
                    (
                        "GET",
                        vec![],
                        200,
                        vec![
                            ("etag", "\"v2\""),
                            ("cache-control", "max-age=600, must-understand, no-store"),
                        ],
                    ),
                ],
                vec![("if-none-match", "\"v9\"")],
                1,
            ),
            (
                "without must-understand no cache kept it",
                vec![
                    (
                        "GET",
                        vec![],
                        200,
                        vec![("etag", "\"v1\""), ("cache-control", "max-age=60")],
                    ),
                    (
                        "GET",
                        vec![],
                        200,
                        vec![
                            ("etag", "\"v2\""),
                            ("cache-control", "max-age=600, no-store"),
                        ],
                    ),
                ],
                vec![("if-none-match", "\"v2\"")],
                1,
            ),
            (
                "an OPTIONS answer is no entry for a GET",
                vec![
                    ("GET", vec![], 200, vec![("etag", "\"v1\"")]),
                    ("OPTIONS", vec![], 200, vec![("etag", "\"o1\"")]),
                ],
                vec![("if-none-match", "\"v1\"")],
                0,
            ),
            (
                "a 304 renews the validator of the entry it freshened",
                vec![
                    ("GET", vec![], 200, vec![("etag", "\"v1\"")]),
                    (
                        "GET",
                        vec![("if-none-match", "\"v1\"")],
                        304,
                        vec![("etag", "\"v2\"")],
                    ),
                ],
                vec![("if-none-match", "\"v1\"")],
                1,
            ),
            (
                "the tag a PUT's answer handed back",
                vec![
                    ("GET", vec![], 200, vec![("etag", "\"v1\"")]),
                    ("PUT", vec![], 200, vec![("etag", "\"v2\"")]),
                ],
                vec![("if-none-match", "\"v2\"")],
                0,
            ),
            (
                "the tag of an entry a POST marked for validation",
                vec![
                    ("GET", vec![], 200, vec![("etag", "\"v1\"")]),
                    ("POST", vec![], 204, vec![]),
                ],
                vec![("if-none-match", "\"v1\"")],
                0,
            ),
            (
                "a write the origin refused replaced nothing",
                vec![
                    ("GET", vec![], 200, vec![("etag", "\"v1\"")]),
                    ("PUT", vec![], 409, vec![("etag", "\"v2\"")]),
                ],
                vec![("if-none-match", "\"v2\"")],
                1,
            ),
            (
                "an entry stored after the write is the chain again",
                vec![
                    ("GET", vec![], 200, vec![("etag", "\"v1\"")]),
                    ("PUT", vec![], 204, vec![]),
                    ("GET", vec![], 200, vec![("etag", "\"v3\"")]),
                ],
                vec![("if-none-match", "\"v2\"")],
                1,
            ),
        ];
        for (label, earlier, request, expected) in cases {
            let found = after(&earlier, &request);
            assert_eq!(found.len(), expected, "{label}: {found:?}");
        }
    }

    #[test]
    fn matching_etag_is_ok() {
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("etag", "\"a\"")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn an_obs_text_tag_matches_the_one_the_response_offered() {
        use hyper::header::HeaderValue;

        let rule = CacheValidationChain;
        let mut prev = make_prev(200, &[]);
        let mut resp_headers = hyper::HeaderMap::new();
        resp_headers.insert(
            "etag",
            HeaderValue::from_bytes(b"\"caf\xe9\"").expect("a field line"),
        );
        prev.response.as_mut().expect("a response").headers = resp_headers;

        let mut tx = crate::test_helpers::make_test_transaction();
        let mut req_headers = hyper::HeaderMap::new();
        req_headers.insert(
            "if-none-match",
            HeaderValue::from_bytes(b"\"caf\xe9\"").expect("a field line"),
        );
        tx.request.headers = req_headers;

        // Both sides used to be dropped by the decode: the response offered no
        // validator this rule could see, and the request quoted a placeholder.
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_none(), "{v:?}");
    }

    /// A stored `Last-Modified` carrying an octet after its date is no
    /// HTTP-date, and a client sending the date it holds is not reported for a
    /// chain the server's value broke. Every octet answers alike: %xA0 and
    /// %x85 were trimmed back to the date by a second `str::trim`, and %xA4
    /// was kept and fell to a text comparison the client could not pass.
    #[rstest::rstest]
    #[case::nbsp(b"Sat, 26 Sep 2026 09:00:00 GMT\xa0")]
    #[case::next_line(b"Sat, 26 Sep 2026 09:00:00 GMT\x85")]
    #[case::currency(b"Sat, 26 Sep 2026 09:00:00 GMT\xa4")]
    fn a_stored_last_modified_that_is_no_date_breaks_no_chain(#[case] stored: &[u8]) {
        use hyper::header::HeaderValue;

        let rule = CacheValidationChain;
        let mut prev = make_prev(200, &[]);
        let mut resp_headers = hyper::HeaderMap::new();
        resp_headers.insert(
            "last-modified",
            HeaderValue::from_bytes(stored).expect("obs-text is a legal field value"),
        );
        prev.response.as_mut().expect("a response").headers = resp_headers;

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "if-modified-since",
            "Sat, 26 Sep 2026 09:00:00 GMT",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_none(), "{v:?}");
    }

    #[test]
    fn weak_etag_history_strong_request_ok() {
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("etag", "W/\"a\"")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn weak_etag_history_and_request_match() {
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("etag", "W/\"a\"")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "W/\"a\"")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn weak_etag_mismatch_reports() {
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("etag", "W/\"a\"")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "W/\"b\"")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        // Separate from the entry about a validator this exchange never saw:
        // here it did see one, and the precondition names another. `info`,
        // because an older cached copy is the common explanation.
        let found = v.expect("a finding");
        assert_eq!(found.violation, "conditional_validator_conflicting");
        assert_eq!(found.severity, crate::lint::Severity::Info);
    }

    #[test]
    fn wildcard_inm_is_ok_even_if_known_etag() {
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("etag", "\"a\"")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "*")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn mismatched_etag_reports() {
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("etag", "\"a\"")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"b\"")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_some());
    }

    /// The stored tag is the second member, so the list names it. In the last
    /// two the first tag ends in a backslash, which `etagc` admits and an
    /// opaque-tag does not escape: read with quoted-string's escape, the two
    /// tags were one member and the chain was reported broken.
    #[rstest::rstest]
    #[case("\"x\", \"a\"")]
    #[case("\"x\\\", \"a\"")]
    #[case("W/\"x\\\",\"a\"")]
    fn inm_with_multiple_tokens_matches(#[case] inm: &str) {
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("etag", "\"a\"")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", inm)]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn only_inm_with_only_lm_known_is_ok() {
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("last-modified", "Wed, 01 Jan 2020 00:00:00 GMT")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn both_headers_with_lm_known_and_ims_mismatch_reports() {
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("last-modified", "Wed, 01 Jan 2020 00:00:00 GMT")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("if-none-match", "\"a\""),
            ("if-modified-since", "Thu, 02 Jan 2020 00:00:00 GMT"),
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_some());
    }

    #[test]
    fn ims_formatting_variation_reports_violation() {
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("last-modified", "Wed, 01 Jan 2020 00:00:00 GMT")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        // lower-case weekday is not parsed by our date helper, so the header is
        // considered invalid and the rule should skip checking.
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "if-modified-since",
            "wed, 01 Jan 2020 00:00:00 GMT",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn both_headers_with_lm_known_and_ims_match_is_ok() {
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("last-modified", "Wed, 01 Jan 2020 00:00:00 GMT")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("if-none-match", "\"a\""),
            ("if-modified-since", "Wed, 01 Jan 2020 00:00:00 GMT"),
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn last_modified_mismatch_reports() {
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("last-modified", "Wed, 01 Jan 2020 00:00:00 GMT")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "if-modified-since",
            "Thu, 02 Jan 2020 00:00:00 GMT",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_some());
    }

    #[test]
    fn invalid_ims_does_not_report_violation() {
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("last-modified", "Mon, 01 Jan 2020 00:00:00 GMT")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-modified-since", "not-a-date")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn ims_ignored_when_etag_known() {
        // presence of a known ETag means we only check If-None-Match
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("etag", "\"a\"")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "if-modified-since",
            "Thu, 02 Jan 2020 00:00:00 GMT",
        )]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn both_headers_etag_known_and_inm_mismatch_reports() {
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("etag", "\"a\"")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("if-none-match", "\"b\""),
            ("if-modified-since", "Thu, 02 Jan 2020 00:00:00 GMT"),
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_some());
    }

    #[test]
    fn both_headers_etag_known_and_inm_match_is_ok() {
        let rule = CacheValidationChain;
        let prev = make_prev(200, &[("etag", "\"a\"")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("if-none-match", "\"a\""),
            ("if-modified-since", "Thu, 02 Jan 2020 00:00:00 GMT"),
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn validator_updated_via_304() {
        // history has a 200 with etag "a" then a 304 that updates to "b".
        let rule = CacheValidationChain;
        let prev1 = make_prev(200, &[("etag", "\"a\"")]);
        let prev2 = make_prev(304, &[("etag", "\"b\"")]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev2, prev1]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cache_validation_chain"]),
        );
        assert!(v.is_some());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "cache_validation_chain");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
