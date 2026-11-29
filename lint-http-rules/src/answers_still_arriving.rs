// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! **An answer still arriving when a request left is no evidence about what
//! its sender had.**
//!
//! Every reading here accuses a client on the strength of an answer it was
//! given: a fresh entry it revalidated, a `417` it ignored, an
//! `Accept-Ranges: none` it ranged past, a `no-store` tag it kept, another
//! client's private tag, the challenge its credential is held to. A record is
//! stamped when its body ends, so an answer whose request left before the
//! judged one's and whose stamp is after the judged request left may not have
//! reached the client; a reading that asked every answer whose request had
//! left read it as had. Each row is the same three exchanges at three timings
//! of the answer it rests on: ended a second before the request left
//! (reported), recorded but still arriving then (not), and not recorded yet
//! at all (not).
//!
//! What a client is held to is what it received; the `417`'s sentence says so
//! in as many words.
// cite(RFC 9110 § 10.1.1): "A client that receives a 417 (Expectation Failed) status code in response to a request containing a 100-continue expectation SHOULD repeat that request without a 100-continue expectation, since the 417 response merely indicates that the response chain does not support expectations (e.g., it passes through an HTTP/1.0 server)."

use crate::http_transaction::HttpTransaction;
use crate::transaction_history::TransactionHistory;
use std::sync::Arc;

/// One exchange: method, status, request fields, response fields, and
/// whether a second client made it.
type Exchange = (
    &'static str,
    u16,
    &'static [(&'static str, &'static str)],
    &'static [(&'static str, &'static str)],
    bool,
);

const D: &str = "Sat, 01 Jan 2000 00:00:00 GMT";
const PUT_417: &[(&str, &str)] = &[
    ("expect", "100-continue"),
    ("content-type", "text/plain"),
    ("content-length", "3"),
];
const N1_O1: &[(&str, &str)] = &[(
    "www-authenticate",
    r#"Digest realm="r", nonce="n1", qop="auth", algorithm=SHA-256, opaque="o1""#,
)];
const N2_O2: &[(&str, &str)] = &[(
    "www-authenticate",
    r#"Digest realm="r", nonce="n2", qop="auth", algorithm=SHA-256, opaque="o2""#,
)];
const N1: &[(&str, &str)] = &[(
    "www-authenticate",
    r#"Digest realm="r", nonce="n1", qop="auth", algorithm=SHA-256"#,
)];
const N2: &[(&str, &str)] = &[(
    "www-authenticate",
    r#"Digest realm="r", nonce="n2", qop="auth", algorithm=SHA-256"#,
)];
const EMPTY_NONCE: &[(&str, &str)] = &[(
    "www-authenticate",
    r#"Digest realm="r", nonce="", qop="auth", algorithm=SHA-256"#,
)];
const ANSWER_N1_O1: &[(&str, &str)] = &[(
    "authorization",
    r#"Digest username="u", realm="r", nonce="n1", uri="/r", response="0000000000000000000000000000000000000000000000000000000000000000", qop=auth, nc=00000001, cnonce="c1", algorithm=SHA-256, opaque="o1""#,
)];
const ANSWER_N1: &[(&str, &str)] = &[(
    "authorization",
    r#"Digest username="u", realm="r", nonce="n1", uri="/r", response="0000000000000000000000000000000000000000000000000000000000000000", qop=auth, nc=00000001, cnonce="c1", algorithm=SHA-256"#,
)];
const ANSWER_EMPTY: &[(&str, &str)] = &[(
    "authorization",
    r#"Digest username="u", realm="r", nonce="", uri="/r", response="0000000000000000000000000000000000000000000000000000000000000000", qop=auth, nc=00000001, cnonce="c1", algorithm=SHA-256"#,
)];

/// An exchange, its fields written as arrays.
const fn e(
    method: &'static str,
    status: u16,
    request: &'static [(&'static str, &'static str)],
    response: &'static [(&'static str, &'static str)],
    second_client: bool,
) -> Exchange {
    (method, status, request, response, second_client)
}

/// When the answer the reading rests on ended, against the judged request's
/// departure.
#[derive(Debug, Clone, Copy)]
enum Timing {
    /// A second before the request left.
    Ended,
    /// After it left, and recorded before the request's own record.
    Arriving,
    /// After the request's own record, so it is in flight when it is judged.
    InFlight,
}

fn exchange(e: Exchange, stamp: jiff::Timestamp, took_ms: u64) -> HttpTransaction {
    let (method, status, request, response, second_client) = e;
    let mut tx = crate::test_helpers::make_test_transaction_with_response(status, response);
    tx.request.method = method.to_string();
    tx.request.uri = "http://example.com/r".to_string();
    tx.request.headers = crate::test_helpers::make_headers_from_pairs(request);
    if second_client {
        tx.client.user_agent = "second-client".to_string();
    }
    if method == "PUT" {
        tx.request.body_length = Some(3);
    }
    tx.timestamp = stamp;
    tx.timing.duration_ms = took_ms;
    tx
}

#[rstest::rstest]
#[case::accept_patch("patch_method_content_type_match", "accept_patch_ignored", None,
    e("GET", 200, &[], &[("accept-patch", "application/json-patch+json")], false),
    e("PATCH", 415, &[("content-type", "application/merge-patch+json")], &[], false))]
#[case::max_age("max_age_directive_valid", "conditional_redundant", None,
    e("GET", 200, &[], &[("cache-control", "max-age=60"), ("etag", "\"v1\"")], false),
    e("GET", 304, &[("if-none-match", "\"v1\"")], &[("etag", "\"v1\"")], false))]
#[case::validator_held("cached_validators_reused", "conditional_missing", None,
    e("GET", 200, &[], &[("etag", "\"v1\"")], false),
    e("GET", 200, &[], &[("etag", "\"v1\"")], false))]
#[case::if_range_date("range_request_and_caching", "if_range_validator_date_forbidden", None,
    e("GET", 200, &[], &[("etag", "\"a\""), ("last-modified", D)], false),
    e("GET", 206, &[("range", "bytes=0-0"), ("if-range", D)], &[("etag", "\"a\""), ("content-range", "bytes 0-0/2")], false))]
#[case::partial_copy("range_request_and_caching", "conditional_entity_tag_missing", None,
    e("GET", 206, &[("range", "bytes=0-0")], &[("etag", "\"a\""), ("content-range", "bytes 0-0/2")], false),
    e("GET", 206, &[("range", "bytes=1-1"), ("if-unmodified-since", D)], &[("etag", "\"a\""), ("content-range", "bytes 1-1/2")], false))]
#[case::chain("cache_validation_chain", "conditional_validator_conflicting",
    Some(e("GET", 200, &[], &[("etag", "\"v1\"")], false)),
    e("GET", 200, &[], &[("etag", "\"v2\"")], false),
    e("GET", 304, &[("if-none-match", "\"v1\"")], &[("etag", "\"v1\"")], false))]
#[case::s_maxage("s_max_age_enforced", "cache_control_s_maxage_ignored", None,
    e("GET", 200, &[], &[("cache-control", "s-maxage=0, max-age=600"), ("etag", "\"v1\"")], false),
    e("GET", 304, &[("if-none-match", "\"v1\"")], &[("etag", "\"v1\"")], false))]
#[case::immutable("immutable_cache_never_stale", "cache_control_immutable_ignored", None,
    e("GET", 200, &[], &[("cache-control", "max-age=31536000, immutable"), ("etag", "\"h\"")], false),
    e("GET", 304, &[("if-none-match", "\"h\"")], &[("etag", "\"h\"")], false))]
#[case::private("private_cache_visibility", "cache_control_private_ignored", None,
    e("GET", 200, &[], &[("cache-control", "private"), ("etag", "\"p\"")], true),
    e("GET", 304, &[("if-none-match", "\"p\"")], &[("etag", "\"p\"")], false))]
#[case::expect_417("expect_header_valid", "status_417_ignored", None,
    e("PUT", 417, PUT_417, &[], false),
    e("PUT", 204, PUT_417, &[], false))]
#[case::accept_ranges("accept_ranges_on_partial_content", "accept_ranges_ignored", None,
    e("GET", 200, &[], &[("accept-ranges", "none")], false),
    e("GET", 206, &[("range", "bytes=0-0")], &[("content-range", "bytes 0-0/2")], false))]
#[case::no_store("no_store_enforced", "cache_control_no_store_ignored", None,
    e("GET", 200, &[], &[("cache-control", "no-store"), ("etag", "\"v1\"")], false),
    e("GET", 304, &[("if-none-match", "\"v1\"")], &[("etag", "\"v1\"")], false))]
#[case::digest_opaque("digest_auth_nonce_handling", "digest_credentials_opaque_conflicting",
    Some(e("GET", 401, &[], N1_O1, false)),
    e("GET", 401, &[], N2_O2, false),
    e("GET", 200, ANSWER_N1_O1, &[], false))]
#[case::digest_newest("digest_auth_nonce_handling", "digest_credentials_challenge_missing",
    Some(e("GET", 401, &[], N1, false)),
    e("GET", 401, &[], N2, false),
    e("GET", 200, ANSWER_N1, &[], false))]
#[case::digest_empty("digest_auth_valid", "digest_credentials_parameter_empty",
    Some(e("GET", 401, &[], EMPTY_NONCE, false)),
    e("GET", 401, &[], N2, false),
    e("GET", 200, ANSWER_EMPTY, &[], false))]
fn an_answer_still_arriving_is_no_evidence_against_the_client(
    #[case] rule: &str,
    #[case] id: &str,
    #[case] context: Option<Exchange>,
    #[case] answer: Exchange,
    #[case] judged: Exchange,
    #[values(Timing::Ended, Timing::Arriving, Timing::InFlight)] timing: Timing,
) {
    let rule = crate::rules::RULES
        .iter()
        .copied()
        .find(|r| r.id() == rule)
        .expect("a rule by that id");
    let base = jiff::Timestamp::now();
    let s = |seconds: i64| base + jiff::SignedDuration::from_secs(seconds);
    // The judged request leaves at `base` and is recorded two seconds later;
    // the answer's request leaves five seconds before it.
    let judged = exchange(judged, s(2), 2_000);
    let answer = match timing {
        Timing::Ended => exchange(answer, s(-1), 4_000),
        Timing::Arriving => exchange(answer, s(1), 6_000),
        Timing::InFlight => exchange(answer, s(3), 8_000),
    };
    let mut recorded: Vec<_> = context
        .map(|e| exchange(e, s(-10), 0))
        .into_iter()
        .collect();
    let mut in_flight = Vec::new();
    match timing {
        Timing::InFlight => in_flight.push(Arc::new(answer)),
        _ => recorded.insert(0, answer),
    }
    let history = TransactionHistory::from_transactions(recorded).with_in_flight(in_flight);
    let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
    let found = crate::test_helpers::run_rule_all(rule, &judged, &history, &cfg);
    let reported = found.iter().any(|v| v.violation == id);
    assert_eq!(
        reported,
        matches!(timing, Timing::Ended),
        "{id} under {timing:?}: {found:?}"
    );
}

/// **What the client certainly had still holds it.** The same readings, with
/// an older answer it had received saying what the newer one says: the
/// finding rests on that one, and the newer one's timing changes nothing. A
/// browser re-requesting a script while parallel fetches of it are still
/// arriving had the validator of the one it fetched minutes before.
#[rstest::rstest]
#[case::validator_held("cached_validators_reused", "conditional_missing",
    e("GET", 200, &[], &[("etag", "\"v1\"")], false),
    e("GET", 200, &[], &[("etag", "\"v1\"")], false))]
#[case::accept_ranges("accept_ranges_on_partial_content", "accept_ranges_ignored",
    e("GET", 200, &[], &[("accept-ranges", "none")], false),
    e("GET", 206, &[("range", "bytes=0-0")], &[("content-range", "bytes 0-0/2")], false))]
#[case::expect_417("expect_header_valid", "status_417_ignored",
    e("PUT", 417, PUT_417, &[], false),
    e("PUT", 204, PUT_417, &[], false))]
fn what_it_certainly_had_still_holds_it(
    #[case] rule: &str,
    #[case] id: &str,
    #[case] answer: Exchange,
    #[case] judged: Exchange,
    #[values(Timing::Ended, Timing::Arriving, Timing::InFlight)] timing: Timing,
) {
    let rule = crate::rules::RULES
        .iter()
        .copied()
        .find(|r| r.id() == rule)
        .expect("a rule by that id");
    let base = jiff::Timestamp::now();
    let s = |seconds: i64| base + jiff::SignedDuration::from_secs(seconds);
    let judged = exchange(judged, s(2), 2_000);
    let newer = match timing {
        Timing::Ended => exchange(answer, s(-1), 4_000),
        Timing::Arriving => exchange(answer, s(1), 6_000),
        Timing::InFlight => exchange(answer, s(3), 8_000),
    };
    let mut recorded = vec![exchange(answer, s(-120), 0)];
    let mut in_flight = Vec::new();
    match timing {
        Timing::InFlight => in_flight.push(Arc::new(newer)),
        _ => recorded.insert(0, newer),
    }
    let history = TransactionHistory::from_transactions(recorded).with_in_flight(in_flight);
    let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
    let found = crate::test_helpers::run_rule_all(rule, &judged, &history, &cfg);
    assert!(
        found.iter().any(|v| v.violation == id),
        "{id} under {timing:?}: {found:?}"
    );
}
