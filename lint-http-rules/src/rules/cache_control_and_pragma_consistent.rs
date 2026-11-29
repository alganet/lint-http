// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::oauth2::RFC_6749_5_1;
use crate::violations::pragma::{PRAGMA_CONFLICTING, PRAGMA_OBSOLETE, RFC_9111_5_4};
use crate::violations::ViolationDef;

/// Two entries, and only one of them is about a contradiction. The deprecation
/// is about the field being there at all, in either direction; the conflict is
/// about a request asking for two opposite things.
static DECLARED: &[&ViolationDef] = &[&PRAGMA_OBSOLETE, &PRAGMA_CONFLICTING];

pub struct CacheControlAndPragmaConsistent;

// The sections this rule names now live on the subject beside the entries that
// quote them, and are imported back for `specifications()`.

impl RuleMeta for CacheControlAndPragmaConsistent {
    fn id(&self) -> &'static str {
        "cache_control_and_pragma_consistent"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Reports the deprecated `Pragma` field wherever it appears, and one contradiction it takes part in.\n\n**The deprecation is not direction-specific.** RFC 9111 § 5.4 opens by naming the `Pragma` *request* header field and closes with \"this specification deprecates Pragma\"; the field registry in § 11 records its status as `deprecated` with no direction attached. So a request carrying one is reported, which is the deprecated thing being done, and a response carrying one is reported too — there the field was never given a meaning at all, which § 5.4's Note states when it says `Pragma: no-cache` cannot stand in for `Cache-Control: no-cache` in a response. One entry, one retired field, and the message names which side wrote it.\n\n**Except where a later specification requires it.** RFC 6749 § 5.1 obliges an OAuth 2.0 authorization server to write `Pragma: no-cache` beside `Cache-Control: no-store` on any response containing tokens, and RFC 9111 deprecates the field without updating that sentence. So a response whose content is a token response, a JSON object carrying the `access_token` and `token_type` members § 5.1 makes required, each a non-empty string, is not reported for a `Pragma` of `no-cache`. A token response whose `Pragma` says something else is still reported, and so is one the capture cannot read as that object.\n\n**Nor where Fetch writes it.** Fetch's HTTP-network-or-cache fetch appends `Pragma: no-cache` to a request sent for a reload, and `Cache-Control: no-cache` beside it when the request has none, so a browser's reload carries both. A request whose `Pragma` says `no-cache` and nothing else, beside a `Cache-Control` holding `no-cache`, is that pair and is not reported; a `Pragma` beside any other `Cache-Control`, or alone, still is.\n\n**The contradiction is a heuristic and says so.** `Pragma: no-cache` asks a cache to validate with the origin and `Cache-Control: only-if-cached` asks it to answer from what it holds or fail, so a request carrying both asks for opposite things. No sentence forbids the combination.\n\nWhat a `Pragma` value may contain is `pragma_token_valid`'s question, not this rule's."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9111_5_4,
            RFC_6749_5_1,
            crate::violations::cache_control::FETCH_4_6,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **One sender per site, and the field is written by both of them.** The
    /// conflict is between a request's `Pragma` and its own `Cache-Control`,
    /// which is the client's; the deprecation is about whichever section the
    /// field arrived in, so it answers against the client for a request and the
    /// origin for a response.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "GET /resource HTTP/1.1\nHost: example.com\nCache-Control: no-cache, max-age=0\n\nHTTP/1.1 200 OK\nCache-Control: no-cache",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(an OAuth 2.0 token response, which RFC 6749 § 5.1 requires to carry the field)"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: application/json;charset=UTF-8\nCache-Control: no-store\nPragma: no-cache\n\n{\"access_token\":\"2YotnFZFEjr1zCsicMWpAA\",\"token_type\":\"example\",\"expires_in\":3600}",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a browser's reload, which Fetch writes with both fields)"),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\nPragma: no-cache\nCache-Control: no-cache",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a request carries the deprecated field"),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\nPragma: no-cache\n\n# The direction § 5.4 defines, and the one it deprecates",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— and the two directives ask for opposite things"),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\nPragma: no-cache\nCache-Control: only-if-cached\n\n# Contradictory directives: 'no-cache' requests should not force 'only-if-cached'",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nPragma: no-cache\n\n# 'Pragma' in responses has unspecified semantics; state the policy in 'Cache-Control'",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nPragma: foo\n\n# Any Pragma in responses is discouraged; prefer Cache-Control",
            },
        ]
    }
}

impl Rule for CacheControlAndPragmaConsistent {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // One finding per section. The two entries are about two senders — the
        // client that wrote a `Pragma` its own `Cache-Control` contradicts, and
        // the origin that wrote one into a response where the field never had a
        // meaning — so neither answers for the other.
        let mut out = Vec::new();

        // Check requests: Pragma: no-cache vs Cache-Control: only-if-cached contradiction
        // `Pragma` is the HTTP/1.0 spelling of a request `no-cache`, and `Cache-Control`
        // is the one that means anything now. A message carrying both is asking to be
        // read by two generations of cache and had better say the same thing to each.
        // cite(RFC 9111 § 5.4): "The "Pragma" request header field was defined for HTTP/1.0 caches, so that clients could specify a "no-cache" request"
        //
        // Each line as written. A directive's argument may be a quoted-string
        // (RFC 7234 § 5.4's `extension-pragma`, the shape `pragma_token_valid`
        // reads), which may carry `obs-text`, and a line `to_str` refused was
        // skipped with the `no-cache` beside it.
        for s in crate::helpers::headers::field_lines_as_written(&tx.request.headers, "pragma") {
            // The members are searched rather than walked, and the
            // difference is what the finding is about. This one is not a
            // member's defect -- it is the disagreement between two
            // *fields*, and a `Pragma: no-cache, no-cache` states the same
            // disagreement once. So the question asked of the list is
            // whether it holds the directive at all.
            //
            // if request also contains Cache-Control: only-if-cached, that's contradictory
            // No sentence says this combination is illegal; it is a
            // heuristic — Pragma: no-cache asks a cache to revalidate,
            // only-if-cached asks it to serve from cache or fail. Recorded
            // in the tracker.
            let asks_for_revalidation =
                crate::helpers::list::list_members(&s).any(|m| m.eq_ignore_ascii_case("no-cache"));
            if asks_for_revalidation
                && crate::helpers::cache_control::has(&tx.request.headers, "only-if-cached")
            {
                out.push(ctx.by_client().report(&PRAGMA_CONFLICTING));
                break;
            }
        }

        // The field is deprecated wherever it arrives, and for as long as this
        // site asked only about the response, the direction § 5.4 is written
        // about drew nothing at all. The section opens by naming the *request*
        // header field — that is the sentence quoted here — and closes by
        // deprecating it; the registry table in § 11 records the field's status
        // as `deprecated` with no direction attached. A request carrying a
        // `Pragma` is the deprecated thing being done.
        //
        // Except the one a user agent is told to write. Fetch appends
        // `Pragma: no-cache` to every request it sends for a reload, beside a
        // `Cache-Control: no-cache` it appends too, and RFC 9111 deprecates the
        // field without that step changing. Telling a browser to "send the
        // directive in `Cache-Control` instead" asked it to do what it already
        // does and to stop doing what its own algorithm requires; nearly every
        // request carrying the field on the counted web is that reload.
        // cite(Fetch § 4.6): "If httpRequest’s cache mode is "no-store" or "reload", then:"
        //
        // `pragma_token_valid` reads the value on both sides and defers the
        // question of whether the field belongs at all to this rule, so a
        // direction missing here was a direction nothing asked about.
        //
        // cite(RFC 9111 § 5.4): "The "Pragma" request header field was defined for HTTP/1.0 caches, so that clients could specify a "no-cache" request"
        // cite(RFC 9111 § 5.4): "However, support for Cache-Control is now widespread.  As a result, this specification deprecates Pragma."
        if tx.request.headers.contains_key("pragma")
            && !crate::helpers::cache_control::bypassed_by_fetch(&tx.request.headers)
        {
            out.push(ctx.by_client().report_with(
                &PRAGMA_OBSOLETE,
                "Request contains a 'Pragma' header field; the field was defined so an HTTP/1.0 \
                 client could ask for 'no-cache' before 'Cache-Control' existed, and RFC 9111 \
                 § 5.4 deprecates it — send the request directive in 'Cache-Control' instead"
                    .into(),
            ));
        }

        // The same deprecation on the other side, where a second argument sits
        // on top of it: § 5.4 defines the field for requests, so a response
        // carrying one is not merely deprecated but undefined in the direction
        // it arrived in. § 5.4's gutter Note says so — it cannot be
        // machine-cited, because the `|` gutter markers break extraction, so it
        // is paraphrased in the message rather than quoted.
        //
        // Except the one response a later specification obliges to carry it. An
        // OAuth 2.0 authorization server MUST write `Pragma: no-cache` beside
        // `Cache-Control: no-store` on any response carrying a token, and RFC
        // 9111 deprecates the field without updating RFC 6749, so "use
        // `Cache-Control` instead" asked that server to break a MUST it was
        // keeping. RFC 9700, which does update RFC 6749, prints the same response.
        // cite(RFC 6749 § 5.1): "The authorization server MUST include the HTTP "Cache-Control" response header field [RFC2616] with a value of "no-store" in any response containing tokens, credentials, or other sensitive information, as well as the "Pragma" response header field [RFC2616] with a value of "no-cache"."
        //
        // The repair depends on what stands beside it. Nearly every response
        // writing `Pragma: no-cache` already writes a `Cache-Control`, and
        // "use `Cache-Control` instead" told it to do what it does: there the
        // line can simply go, since every cache that implements the directives
        // reads them and none is required to read this — unless the line says
        // `no-cache` and the response has a lifetime some cache reuses it
        // for, where a browser acting on the `Pragma` and a cache that never
        // reads it disagree, and the sentence names both repairs. Without
        // `Cache-Control`, the
        // policy the field was reaching for belongs in `Cache-Control`. Both
        // values are shown as written, trimmed of OWS only, so an obs-text
        // octet at either end is in the sentence the operator reads.
        if let Some(resp) = &tx.response {
            if resp.headers.contains_key("pragma") && !pragma_owed_to_a_token(tx, resp) {
                let pragma = crate::helpers::headers::combined_field_value_as_written(
                    &resp.headers,
                    "pragma",
                )
                .unwrap_or_default();
                let pragma = crate::helpers::shown::shown_in_finding(
                    crate::helpers::headers::trim_ows(&pragma),
                );
                let message = match (
                    crate::helpers::headers::combined_field_value_as_written(
                        &resp.headers,
                        "cache-control",
                    ),
                    pragma_outlives_its_deprecation(&tx.request.headers, resp),
                ) {
                    (Some(cc), Some(reuse)) => format!(
                        "Response carries 'Pragma: {pragma}' beside 'Cache-Control: {}'; Pragma was defined for requests, its meaning in a response was never specified, and RFC 9111 § 5.4 deprecates it, but implementations still act on it: Chromium reads a response's Pragma: no-cache as Cache-Control: no-cache and revalidates this response on every use, while {} — write no-cache in Cache-Control if every use is to be revalidated, or delete the Pragma line if the lifetime is meant",
                        crate::helpers::shown::shown_in_finding(crate::helpers::headers::trim_ows(&cc)),
                        match reuse {
                            Reuse::MaxAge(n) => format!("a cache reading only Cache-Control reuses it unvalidated for {n} seconds"),
                            Reuse::Expires(n) => format!("a cache that does not read the Pragma reuses it unvalidated for {n} seconds, the span from its Date to its Expires"),
                            Reuse::Heuristic => "a cache reading only Cache-Control may reuse it unvalidated for a heuristic lifetime".to_string(),
                        }
                    ),
                    (Some(cc), None) => format!(
                        "Response carries 'Pragma: {pragma}' beside 'Cache-Control: {}'; Pragma was defined for requests, its meaning in a response was never specified, and RFC 9111 § 5.4 deprecates it, while every cache that implements Cache-Control reads the directives beside it — the Pragma line can be removed",
                        crate::helpers::shown::shown_in_finding(crate::helpers::headers::trim_ows(&cc))
                    ),
                    (None, _) => format!(
                        "Response carries 'Pragma: {pragma}' and no Cache-Control; Pragma was defined for requests, its meaning in a response was never specified, and RFC 9111 § 5.4 deprecates it, so no cache is required to read it — state the caching policy in Cache-Control (for no-cache, 'Cache-Control: no-cache')"
                    ),
                };
                out.push(ctx.by_server().report_with(&PRAGMA_OBSOLETE, message));
            }
        }

        out
    }
}

/// How long a cache that never reads a response's `Pragma` reuses it
/// unvalidated, where it reuses it at all.
enum Reuse {
    /// For the `max-age` the response states.
    MaxAge(i64),
    /// For the span from its `Date` to its `Expires`, which § 4.2.1 has a
    /// cache read where `max-age` is absent.
    Expires(i64),
    /// For a lifetime of the cache's own choosing.
    Heuristic,
}

/// Whether removing a response's `Pragma` would change what a browser does,
/// and if so, what a cache that never reads the field does instead: the field
/// says `no-cache`, and the response is one some cache reuses unvalidated,
/// with neither `no-cache` nor a `no-store` that binds every cache (one beside
/// `must-understand` binds only the caches that do not implement it, RFC 9111
/// § 5.2.2.3).
///
/// **The field's response meaning is the implementation's**, and Chromium's
/// is `no-cache`, whatever `Cache-Control` grants (its freshness computation
/// returns no lifetime for a response carrying `Pragma: no-cache`). So where
/// `Cache-Control` already says `no-cache` or `no-store`, the two agree and
/// the line can go; where the response has a lifetime, a browser and a cache
/// that ignores the field disagree, and deleting the line is one of two
/// repairs, not the only one. `immutable` is left out: Chromium lets it
/// override the `Pragma` behind a feature flag, and which way that flag stands
/// is not the message's to say.
///
/// **The lifetime is § 4.2.1's, not `max-age` alone.** This used to ask only
/// whether `max-age` was 0, and called every other response one a cache "may
/// reuse for a heuristic lifetime"; but an `Expires` stands in for an absent
/// `max-age`, and a cache uses a heuristic only where no explicit expiration
/// time is present. A `private` response expiring at its own `Date` is stale
/// to every cache, so the `Pragma` beside it changes nothing, and one expiring
/// in an hour is reused for that hour, not for a heuristic. An `Expires` of
/// `0` is past to every reader; any other value that does not parse is read
/// as past by RFC 9111 § 5.3 and as absent by Chromium, and a cache doing the
/// latter is the one the heuristic sentence describes. Where no lifetime is
/// stated, a status no heuristic applies to is reused by no cache unless
/// `public` says otherwise.
// cite(MDN Pragma): "The HTTP Pragma header is an implementation-specific header that may have various effects along the request-response chain."
// cite(RFC 9111 § 4.2.1): "If the max-age response directive (Section 5.2.2.1) is present, use its value, or"
// cite(RFC 9111 § 4.2.1): "If the Expires response header field (Section 5.3) is present, use its value minus the value of the Date response header field (using the time the message was received if it is not present, as per Section 6.6.1 of [HTTP]), or"
// cite(RFC 9111 § 4.2.2): "Since origin servers do not always provide explicit expiration times, a cache MAY assign a heuristic expiration time when an explicit time is not specified, employing algorithms that use other field values (such as the Last-Modified time) to estimate a plausible expiration time."
fn pragma_outlives_its_deprecation(
    request: &hyper::HeaderMap,
    response: &crate::http_transaction::ResponseInfo,
) -> Option<Reuse> {
    use crate::helpers::cache_control::{delta_seconds, has, has_unqualified};
    use crate::helpers::stored_response::no_store_forbids_every_cache;
    let headers = &response.headers;
    let says_no_cache = crate::helpers::headers::field_lines_as_written(headers, "pragma")
        .iter()
        .any(|line| {
            crate::helpers::list::list_members(line).any(|m| m.eq_ignore_ascii_case("no-cache"))
        });
    if !says_no_cache
        || has_unqualified(headers, "no-cache")
        || no_store_forbids_every_cache(request, headers)
        || has(headers, "immutable")
    {
        return None;
    }
    if let Some(max_age) = delta_seconds(headers, "max-age") {
        return (max_age > 0).then_some(Reuse::MaxAge(max_age));
    }
    if let Some(expires) = crate::http_date::header_timestamp(headers, "expires") {
        // With no readable `Date` the span runs from the moment a cache
        // received the message, which a reader of the message does not have;
        // the response still has an explicit lifetime, so no heuristic.
        let date = crate::http_date::header_timestamp(headers, "date")?;
        let span = expires.duration_since(date).as_secs();
        return (span > 0).then_some(Reuse::Expires(span));
    }
    let expires_zero = crate::helpers::headers::field_lines_as_written(headers, "expires")
        .iter()
        .any(|line| crate::helpers::headers::trim_ows(line) == "0");
    (!expires_zero
        && (crate::helpers::status::is_heuristically_cacheable(response.status)
            || has(headers, "public")))
    .then_some(Reuse::Heuristic)
}

/// Whether a response's `Pragma` is the one RFC 6749 § 5.1 obliges an
/// authorization server to write: the field says `no-cache` and nothing else,
/// and the content is a token response.
///
/// What counts as a token response is `access_token::issued_in`'s answer, read
/// from the content; a capture it cannot read as one leaves the finding
/// standing. A `Pragma` holding anything but `no-cache` is not the value the
/// sentence asks for, so it is reported on a token response too.
fn pragma_owed_to_a_token(
    tx: &crate::http_transaction::HttpTransaction,
    resp: &crate::http_transaction::ResponseInfo,
) -> bool {
    let lines = crate::helpers::headers::field_lines_as_written(&resp.headers, "pragma");
    let only_no_cache = lines.iter().all(|line| {
        crate::helpers::list::list_members_as_written(line)
            .iter()
            .all(|m| m.eq_ignore_ascii_case("no-cache"))
    });
    only_no_cache && crate::helpers::access_token::issued_in(tx, resp)
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CacheControlAndPragmaConsistent;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// A request carrying `Pragma` and what the rule says about it, entry by
    /// entry.
    ///
    /// **The case for `Pragma` alone used to assert silence**, and that was the
    /// belief this rule was built on: that the field is reportable only where a
    /// `Cache-Control` contradicts it. § 5.4 names the request field and
    /// deprecates it, so the field alone is the finding, and the contradiction
    /// is a second one on top.
    ///
    /// The entries are compared as a set rather than through a single finding:
    /// this rule answers per requirement and a request can break both at once,
    /// so a helper that takes the first of however many cannot tell the two
    /// apart.
    #[rstest]
    #[case(Some("no-cache"), Some("only-if-cached"), &["pragma_obsolete", "pragma_conflicting"][..])]
    #[case::fetchs_reload(Some("no-cache"), Some("no-cache"), &[][..])]
    #[case::beside_max_age(Some("no-cache"), Some("max-age=0"), &["pragma_obsolete"][..])]
    #[case::another_directive(Some("no-cache, x"), Some("no-cache"), &["pragma_obsolete"][..])]
    #[case(Some("no-cache"), None, &["pragma_obsolete"][..])]
    #[case(Some("private"), None, &["pragma_obsolete"][..])]
    #[case(None, Some("only-if-cached"), &[][..])]
    #[case(None, None, &[][..])]
    fn request_pragma_and_cache_control_cases(
        #[case] pragma_val: Option<&str>,
        #[case] cc_val: Option<&str>,
        #[case] expected: &[&str],
    ) -> anyhow::Result<()> {
        let rule = CacheControlAndPragmaConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "cache_control_and_pragma_consistent",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.response = None;
        // Build headers map and append values so both headers can coexist
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        if let Some(p) = pragma_val {
            hm.append(
                "pragma",
                hyper::header::HeaderValue::from_str(p).expect("valid header value"),
            );
        }
        if let Some(cc) = cc_val {
            hm.append(
                "cache-control",
                hyper::header::HeaderValue::from_str(cc).expect("valid header value"),
            );
        }
        tx.request.headers = hm;

        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let mut got: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        got.sort_unstable();
        let mut want: Vec<&str> = expected.to_vec();
        want.sort_unstable();
        assert_eq!(got, want, "pragma={pragma_val:?} cache-control={cc_val:?}");
        // Every finding about the request names the peer that wrote it.
        assert!(found
            .iter()
            .all(|v| v.party == Some(crate::lint::Party::Client)));
        Ok(())
    }

    /// The field arrives in both sections and the entry answers for both, so a
    /// transaction carrying one each is two findings and not one -- which is
    /// also the only place the two parties can be told apart.
    #[test]
    fn a_pragma_in_each_section_is_two_findings_and_two_senders() {
        let rule = CacheControlAndPragmaConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "cache_control_and_pragma_consistent",
        ]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("pragma", "no-cache")],
        );
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("pragma", "no-cache")]);

        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.iter().all(|v| v.violation == "pragma_obsolete"));
        assert_eq!(
            found
                .iter()
                .filter(|v| v.party == Some(crate::lint::Party::Client))
                .count(),
            1
        );
        assert_eq!(
            found
                .iter()
                .filter(|v| v.party == Some(crate::lint::Party::Server))
                .count(),
            1
        );
        // The two sentences are not interchangeable: an operator reading the
        // report has to know which section to edit.
        assert_ne!(found[0].message, found[1].message);
    }

    #[test]
    fn response_with_pragma_reports_violation() {
        let rule = CacheControlAndPragmaConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "cache_control_and_pragma_consistent",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("pragma", "no-cache")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        // The rarest ending in the vocabulary, on the direction that makes the
        // clearest case: § 5.4 defines `Pragma` as a request header field, so a
        // response carrying one is a field with no definition here at all.
        let v = v.expect("a finding");
        assert_eq!(v.violation, "pragma_obsolete");
        assert_eq!(v.severity, crate::lint::Severity::Info);
        assert!(v.message.contains("Pragma"));
    }

    /// RFC 6749 § 5.1 obliges an authorization server to write `Pragma:
    /// no-cache` on a response carrying a token, so that response is not told
    /// to drop it. A response carrying no token, or a `Pragma` other than
    /// `no-cache`, is reported as before; what a token response is, is
    /// `access_token::issued_in`'s to answer and its cases hold.
    #[rstest]
    #[case::token_response(
        "POST",
        200,
        "no-cache",
        None,
        br#"{"access_token":"2YotnFZFEjr1zCsicMWpAA","token_type":"example","expires_in":3600}"#,
        false
    )]
    #[case::directive_folds_case(
        "POST",
        200,
        "No-Cache",
        None,
        br#"{"access_token":"a","token_type":"bearer"}"#,
        false
    )]
    #[case::error_response("POST", 400, "no-cache", None, br#"{"error":"invalid_request"}"#, true)]
    #[case::another_directive(
        "POST",
        200,
        "no-cache, x-other",
        None,
        br#"{"access_token":"a","token_type":"bearer"}"#,
        true
    )]
    fn a_token_response_owes_its_pragma(
        #[case] method: &str,
        #[case] status: u16,
        #[case] pragma: &str,
        #[case] content_encoding: Option<&str>,
        #[case] body: &[u8],
        #[case] expect_finding: bool,
    ) {
        let rule = CacheControlAndPragmaConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        tx.request.method = method.into();
        let mut pairs = vec![
            ("content-type", "application/json;charset=UTF-8"),
            ("cache-control", "no-store"),
            ("pragma", pragma),
        ];
        if let Some(coding) = content_encoding {
            pairs.push(("content-encoding", coding));
        }
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&pairs);
        tx.response_body = Some(bytes::Bytes::copy_from_slice(body));
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            found.iter().any(|v| v.violation == "pragma_obsolete"),
            expect_finding,
            "{method} {status} Pragma: {pragma} {:?} -> {found:?}",
            String::from_utf8_lossy(body)
        );
    }

    /// The other entry: the client asked for a fresh copy in the field a cache
    /// stops reading once `Cache-Control` is there, and for a cached copy in
    /// the field it does read.
    #[test]
    fn the_request_contradiction_names_its_entry() {
        let rule = CacheControlAndPragmaConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "cache_control_and_pragma_consistent",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("pragma", "no-cache"),
            ("cache-control", "only-if-cached"),
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("a finding");
        assert_eq!(v.violation, "pragma_conflicting");
        assert_eq!(v.severity, crate::lint::Severity::Warn);
    }

    /// A value no recipient can read is still a field that arrived.
    ///
    /// The deprecation entry is about the field's *presence*, so it answers for
    /// this one; the contradiction entry has to read `no-cache` out of the
    /// value and cannot, so it declines. The encoding itself is
    /// `pragma_token_valid`'s finding and is not reported twice here.
    #[test]
    fn non_utf8_pragma_is_the_field_arriving_and_not_a_contradiction() -> anyhow::Result<()> {
        use hyper::header::HeaderValue;
        let rule = CacheControlAndPragmaConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "cache_control_and_pragma_consistent",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        let bad = HeaderValue::from_bytes(&[0xff])?;
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        hm.append("pragma", bad);
        tx.request.headers = hm;

        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, vec!["pragma_obsolete"]);
        Ok(())
    }

    #[test]
    fn request_multiple_cache_control_headers_detection() -> anyhow::Result<()> {
        let rule = CacheControlAndPragmaConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "cache_control_and_pragma_consistent",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        hm.append(
            "pragma",
            hyper::header::HeaderValue::from_static("no-cache"),
        );
        hm.append(
            "cache-control",
            hyper::header::HeaderValue::from_static("public"),
        );
        hm.append(
            "cache-control",
            hyper::header::HeaderValue::from_static("only-if-cached"),
        );
        tx.request.headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        Ok(())
    }

    /// A request `Pragma` naming something other than `no-cache`.
    ///
    /// The contradiction needs the `no-cache` directive and this value has
    /// none, so that entry stays silent; the deprecation does not read the
    /// value at all, and the field is here. **This case asserted silence
    /// outright** and was the second place the old reading was written down.
    #[test]
    fn request_non_no_cache_pragma_is_the_deprecation_and_not_the_conflict() {
        let rule = CacheControlAndPragmaConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "cache_control_and_pragma_consistent",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        hm.append("pragma", hyper::header::HeaderValue::from_static("foo"));
        hm.append(
            "cache-control",
            hyper::header::HeaderValue::from_static("only-if-cached"),
        );
        tx.request.headers = hm;

        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, vec!["pragma_obsolete"]);
    }

    /// The repair the sentence names depends on what stands beside the field:
    /// a response already writing `Cache-Control` was told to use it, which it
    /// does, and is now told the line can go; one without is told where the
    /// policy belongs. Each names the value it read.
    #[rstest]
    #[case(&[("pragma", "no-cache"), ("cache-control", "no-cache")], "beside 'Cache-Control: no-cache'", "can be removed")]
    #[case(&[("pragma", "no-cache")], "and no Cache-Control", "state the caching policy in Cache-Control")]
    #[case(&[("pragma", "no-cache"), ("cache-control", "no-store")], "beside 'Cache-Control: no-store'", "can be removed")]
    #[case(&[("pragma", "no-cache"), ("cache-control", "max-age=0, private")], "beside 'Cache-Control: max-age=0, private'", "can be removed")]
    #[case(&[("pragma", "no-cache"), ("cache-control", "max-age=43200")], "beside 'Cache-Control: max-age=43200'", "reuses it unvalidated for 43200 seconds — write no-cache in Cache-Control if every use is to be revalidated, or delete the Pragma line if the lifetime is meant")]
    #[case(&[("pragma", "no-cache"), ("cache-control", "private")], "beside 'Cache-Control: private'", "may reuse it unvalidated for a heuristic lifetime")]
    #[case(&[("pragma", "no-cache"), ("cache-control", "no-cache=\"Set-Cookie\", max-age=60")], "beside 'Cache-Control: no-cache=\"Set-Cookie\", max-age=60'", "Chromium reads")]
    #[case(&[("pragma", "no-cache"), ("cache-control", "max-age=60, immutable")], "beside 'Cache-Control: max-age=60, immutable'", "can be removed")]
    #[case(&[("pragma", "no-cache"), ("cache-control", "private"), ("date", "Sun, 30 Aug 2026 00:03:39 GMT"), ("expires", "Sun, 30 Aug 2026 00:03:39 GMT")], "beside 'Cache-Control: private'", "can be removed")]
    #[case(&[("pragma", "no-cache"), ("cache-control", "private"), ("date", "Sun, 30 Aug 2026 00:03:39 GMT"), ("expires", "Thu, 19 Nov 1981 08:52:00 GMT")], "beside 'Cache-Control: private'", "can be removed")]
    #[case(&[("pragma", "no-cache"), ("cache-control", "private"), ("date", "Sun, 30 Aug 2026 00:03:39 GMT"), ("expires", "Sun, 30 Aug 2026 01:03:39 GMT")], "beside 'Cache-Control: private'", "a cache that does not read the Pragma reuses it unvalidated for 3600 seconds, the span from its Date to its Expires")]
    #[case(&[("pragma", "no-cache"), ("cache-control", "private"), ("expires", "Sun, 30 Aug 2026 01:03:39 GMT")], "beside 'Cache-Control: private'", "can be removed")]
    #[case(&[("pragma", "no-cache"), ("cache-control", "private"), ("expires", "0")], "beside 'Cache-Control: private'", "can be removed")]
    #[case(&[("pragma", "no-cache"), ("cache-control", "private"), ("expires", "-1")], "beside 'Cache-Control: private'", "may reuse it unvalidated for a heuristic lifetime")]
    #[case(&[("pragma", "no-cache"), ("cache-control", "max-age=60"), ("date", "Sun, 30 Aug 2026 00:03:39 GMT"), ("expires", "Sun, 30 Aug 2026 00:03:39 GMT")], "beside 'Cache-Control: max-age=60'", "reuses it unvalidated for 60 seconds")]
    fn a_response_pragma_is_told_the_repair_its_cache_control_leaves(
        #[case] headers: &[(&str, &str)],
        #[case] beside: &str,
        #[case] repair: &str,
    ) {
        let tx = crate::test_helpers::make_test_transaction_with_response(200, headers);
        let v = crate::test_helpers::run_rule(
            &CacheControlAndPragmaConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cache_control_and_pragma_consistent",
            ]),
        )
        .expect("a finding");
        assert!(v.message.contains("'Pragma: no-cache'"), "{}", v.message);
        assert!(v.message.contains(beside), "{}", v.message);
        assert!(v.message.contains(repair), "{}", v.message);
        assert!(
            !v.message.contains("use 'Cache-Control' instead"),
            "{}",
            v.message
        );
    }

    /// A response that states no lifetime is reused unvalidated only where
    /// a heuristic applies to its status, or `public` grants one; elsewhere
    /// no cache reuses it, and the `Pragma` beside it changes nothing.
    #[rstest]
    #[case(302, &[("pragma", "no-cache"), ("cache-control", "private")], "can be removed")]
    #[case(302, &[("pragma", "no-cache"), ("cache-control", "public")], "may reuse it unvalidated for a heuristic lifetime")]
    #[case(404, &[("pragma", "no-cache"), ("cache-control", "private")], "may reuse it unvalidated for a heuristic lifetime")]
    #[case(500, &[("pragma", "no-cache"), ("cache-control", "max-age=60")], "reuses it unvalidated for 60 seconds")]
    fn a_status_no_heuristic_applies_to_states_its_own_lifetime(
        #[case] status: u16,
        #[case] headers: &[(&str, &str)],
        #[case] repair: &str,
    ) {
        let tx = crate::test_helpers::make_test_transaction_with_response(status, headers);
        let v = crate::test_helpers::run_rule(
            &CacheControlAndPragmaConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cache_control_and_pragma_consistent",
            ]),
        )
        .expect("a finding");
        assert!(v.message.contains(repair), "{}", v.message);
    }

    /// An obs-text octet at the end of the value is in the sentence: %xA0 is
    /// no whitespace HTTP knows, and a `str::trim` would have removed it from
    /// the value the operator is shown.
    #[test]
    fn a_trailing_obs_text_octet_is_shown_as_written() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        hm.append(
            "pragma",
            hyper::header::HeaderValue::from_bytes(b"no-cache\xa0").unwrap(),
        );
        tx.response.as_mut().unwrap().headers = hm;
        let v = crate::test_helpers::run_rule(
            &CacheControlAndPragmaConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cache_control_and_pragma_consistent",
            ]),
        )
        .expect("a finding");
        assert!(
            v.message.contains("'Pragma: no-cache\\u{a0}'"),
            "{}",
            v.message
        );
    }

    #[test]
    fn response_non_no_cache_pragma_reports_violation() -> anyhow::Result<()> {
        let rule = CacheControlAndPragmaConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "cache_control_and_pragma_consistent",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("pragma", "foo")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        Ok(())
    }

    #[test]
    fn pragma_with_multiple_members_triggers_on_no_cache() {
        let rule = CacheControlAndPragmaConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "cache_control_and_pragma_consistent",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        hm.append(
            "pragma",
            hyper::header::HeaderValue::from_static("no-cache, foo"),
        );
        hm.append(
            "cache-control",
            hyper::header::HeaderValue::from_static("only-if-cached"),
        );
        tx.request.headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
    }

    #[test]
    fn multiple_pragma_headers_trigger_on_response() {
        let rule = CacheControlAndPragmaConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "cache_control_and_pragma_consistent",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        hm.append("pragma", hyper::header::HeaderValue::from_static("foo"));
        hm.append("pragma", hyper::header::HeaderValue::from_static("bar"));
        tx.response.as_mut().unwrap().headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
    }

    /// A `Pragma` directive's argument may be a quoted-string carrying `obs-text`,
    /// and the `no-cache` beside it was skipped with the line.
    /// `octet` is `e` for the ASCII control, which draws the same entry.
    #[rstest::rstest]
    #[case::latin1(0xE9)]
    #[case::ascii(b'e')]
    fn a_quoted_latin1_octet_leaves_the_pragma_read(#[case] octet: u8) {
        let value = |before: &str, after: &str| {
            let mut v = before.as_bytes().to_vec();
            v.push(octet);
            v.extend_from_slice(after.as_bytes());
            hyper::header::HeaderValue::from_bytes(&v).expect("obs-text is a field value")
        };
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request
            .headers
            .insert("pragma", value("no-cache, x=\"caf", "\""));
        tx.request
            .headers
            .insert("cache-control", "only-if-cached".parse().unwrap());
        let history = crate::transaction_history::TransactionHistory::empty();
        let found = crate::test_helpers::run_rule_all(
            &CacheControlAndPragmaConsistent,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cache_control_and_pragma_consistent",
            ]),
        );
        assert!(
            found.iter().any(|v| v.violation == "pragma_conflicting"),
            "{found:?}"
        );
    }
}
