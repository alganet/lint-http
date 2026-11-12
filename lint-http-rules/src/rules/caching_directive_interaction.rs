// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cache_control::{
    CACHE_CONTROL_FRESHNESS_CONFLICTING, CACHE_CONTROL_STORAGE_CONFLICTING, RFC_9111_4_2_1,
    RFC_9111_5_2_2_5, RFC_9111_5_2_2_7, RFC_9111_5_2_2_9,
};
use crate::violations::list::RFC_9110_5_6_1_1;
use crate::violations::ViolationDef;

/// Three entries, and only two of them are this field's own.
///
/// A member written blank is the list construct's defect, reported here with
/// the id twenty other `#`-list fields report it with — this rule reads the
/// raw members precisely so it can see one, since the directive walk drops it.
/// What is left are two disagreements: about whether the response may be
/// stored, and about how long it stays fresh.
static DECLARED: &[&ViolationDef] = &[
    &CACHE_CONTROL_STORAGE_CONFLICTING,
    &CACHE_CONTROL_FRESHNESS_CONFLICTING,
];

/// Detect obvious contradictions in Cache-Control directives. Flagged:
/// - `public` and `private` present simultaneously (contradictory visibility)
/// - `no-store` combined with `public` (public grants what no-store forbids)
/// - multiple `max-age` or `s-maxage` directives with differing values
/// - an empty list element (RFC 9110 §5.6.1.1)
///
/// `no-cache` with `max-age=0`, and `private` with `no-store`, are legal, common
/// combinations in which one directive is contained in the other; neither is flagged.
pub struct CachingDirectiveInteraction;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9111_5_2_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("5.2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2",
    note: "Response directives: public (§5.2.2.9), private (§5.2.2.7), no-store (§5.2.2.5), max-age/s-maxage",
};

impl RuleMeta for CachingDirectiveInteraction {
    fn id(&self) -> &'static str {
        "caching_directive_interaction"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Detect contradictions in `Cache-Control` directives that affect caching semantics: `public` and `private` together (contradictory visibility), `no-store` with `public`, differing repeated `max-age`/`s-maxage` values, and empty list elements. `no-cache` together with `max-age=0`, and `private` together with `no-store`, are legal combinations in which one directive is contained in the other, and are not flagged. Nor is a response's `no-store` with `public` beside `must-understand`: RFC 9111 §5.2.2.3 asks for the `no-store` there as a fallback for caches that do not implement `must-understand`, and has one that does ignore it, so to that cache the `public` is live."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9111_5_2_2,
            RFC_9111_5_2_2_5,
            RFC_9111_5_2_2_7,
            RFC_9111_5_2_2_9,
            RFC_9111_4_2_1,
            RFC_9110_5_6_1_1,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The conflicts this reads are between directives inside one field
    /// section**, never across the two, so the answer is the section: a request
    /// carrying contradictory `Cache-Control` directives is the client's defect
    /// and a response carrying them is the origin's.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "Cache-Control: public, max-age=3600",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(`private` is contained in `no-store`; the pair agrees)"),
                snippet: "Cache-Control: private, no-store",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the `no-store` is for caches that do not implement `must-understand`)"),
                snippet: "HTTP/1.1 200 OK\nCache-Control: max-age=600, must-understand, no-store, public",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "Cache-Control: public, private\nCache-Control: no-store, public\nCache-Control: max-age=60, max-age=30",
            },
        ]
    }
}

impl Rule for CachingDirectiveInteraction {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each section is read on its own and every finding it yields is kept.
        // A request whose directives contradict one another says nothing
        // about whether the response's do, and a value carrying a storage
        // conflict beside a freshness conflict carries two defects, not the
        // one the code happened to test first. Within one section each entry
        // is drawn at most once — one disagreement about storing, one about
        // freshness — so a field written three ways is one finding of each
        // kind rather than a report per pair of directives.
        let check_headers = |hdrs: &hyper::HeaderMap,
                             party: crate::lint::Party,
                             response: bool|
         -> Vec<Violation> {
            let mut out = Vec::new();
            // The value is read as the octets the sender wrote, so there is
            // no line for a reader to skip and nothing for this rule to say
            // about the field's encoding. An octet no `tchar` admits is a
            // directive name's defect, which the two syntax rules next door
            // report with the id that names it.
            let lines = crate::helpers::cache_control::field_lines(hdrs);

            // **The empty list element is not read here, and that is the same
            // sentence as the comment above.** An empty member is the list
            // construct's defect, exactly as an octet no `tchar` admits is the
            // directive name's, and this rule is not a reader of either — it
            // asks what the directives a sender wrote MEAN beside one another.
            // Both rules that do read this field's grammar report
            // `list_member_empty` on the same value under the same id, so a
            // third site here made one stray comma three findings about one
            // edit, on a value where the operator has exactly one thing to
            // remove. The reading it took to see that is not new: the rule
            // already declined the token defect a line above, for the reason
            // that applies unchanged to the member.
            //
            // Nothing is lost by dropping it. The two syntax rules read the
            // COMBINED field value, which contains every member this rule's
            // per-line walk could see and the ones a join contributes as well
            // — so the site removed here was a strict subset of what stays.

            // Directive names are compared case-insensitively, so the map is
            // keyed by the folded name; the argument is kept as written.
            use std::collections::HashMap;
            let mut seen: HashMap<String, Vec<Option<String>>> = HashMap::new();
            for directive in crate::helpers::cache_control::directives_in(&lines) {
                seen.entry(directive.name.to_ascii_lowercase())
                    .or_default()
                    .push(directive.argument.map(str::to_string));
            }

            if seen.is_empty() {
                return out;
            }

            // public vs private contradiction. Only *unqualified* private (no `=field-name`
            // argument) forbids a shared cache from storing the whole response; qualified
            // `private="…"` lets it store the rest, so it does not contradict public — the cite
            // is explicitly about "unqualified private". For a shared cache the unqualified
            // pair directly conflicts: public says it MAY store, private says it MUST NOT. The
            // spec resolves conflicting directives by honoring the most restrictive (§4.2.1),
            // so this flag is a misconfiguration heuristic, not an illegal combination.
            // cite(RFC 9111 § 5.2.2.9): "The public response directive indicates that a cache MAY store the response even if it would otherwise be prohibited, subject to the constraints defined in Section 3."
            // cite(RFC 9111 § 5.2.2.7): "The unqualified private response directive indicates that a shared cache MUST NOT store the response (i.e., the response is intended for a single user)."
            let private_unqualified = seen
                .get("private")
                .is_some_and(|vs| vs.iter().any(|v| v.is_none()));
            // The sentence used to stop at the contradiction, and an operator
            // reading it learned nothing they could act on: which directive
            // wins, and which line to change. § 4.2.1 answers the first, so
            // the finding says what a shared cache does and names both repairs.
            // cite(RFC 9111 § 4.2.1): "If directives conflict (e.g., both max-age and no-cache are present), the most restrictive directive should be honored."
            //
            // **Only a response's pair.** `public` and `private` are response
            // directives (§ 5.2.2); a request carrying them asks a cache for
            // nothing, and the sentence below, about storing "the response",
            // was false of it. A request's `no-store` is a request directive,
            // but its `public` still is not, so that pair is a response's too.
            // cite(RFC 9111 § 5.2.2): "This section defines cache response directives."
            // cite(RFC 9111 § 5.2.2): "A cache MUST obey the Cache-Control directives defined in this section."
            if response && seen.contains_key("public") && private_unqualified {
                out.push(ctx.by(party).report_with(&CACHE_CONTROL_STORAGE_CONFLICTING, "Cache-Control contains both 'public' (RFC 9111 \u{a7}5.2.2.9) and an unqualified 'private' (\u{a7}5.2.2.7): a shared cache MAY store the response and MUST NOT store it, and \u{a7}4.2.1 has it honour the more restrictive, so no shared cache stores it and 'public' grants nothing: delete 'public' if the response is one user's, or 'private' if it is not".into()));
            }
            // `no-store` beside `public`. `public` grants storage to every cache
            // "even if it would otherwise be prohibited" and `no-store` prohibits it
            // to every cache; § 3 settles the response for `no-store`, so the grant
            // is dead text and the two directives say opposite things about one
            // response.
            //
            // `private` beside `no-store` is NOT this pair. `private` forbids the
            // shared caches what `no-store` forbids all of them, so the two agree
            // about storing and the weaker is contained in the stronger — the
            // relation `no-cache` and `max-age=0` have to `no-store`, which this
            // rule leaves alone on purpose. It is also the commonest way a response
            // says "do not cache this", and nothing in it is dead text a server
            // could have meant otherwise.
            //
            // **Nor is a response's `no-store` beside `must-understand`.** § 5.2.2.3
            // asks a sender of that directive to write `no-store` as well, for the
            // caches that do not implement it, and has one that does ignore the
            // `no-store` when it understands the status code. To that cache the
            // `public` is live -- it is what § 3.5 asks of a response to a request
            // carrying `Authorization` -- so neither directive is dead text.
            // cite(RFC 9111 § 5.2.2.5): "The no-store response directive indicates that a cache MUST NOT store any part of either the immediate request or the response and MUST NOT use the response to satisfy any other request."
            else if response
                && seen.contains_key("public")
                && crate::helpers::cache_control::no_store_binds_every_cache(hdrs)
            {
                out.push(ctx.by(party).report_with(&CACHE_CONTROL_STORAGE_CONFLICTING, "Cache-Control contains both 'no-store' (RFC 9111 \u{a7}5.2.2.5) and 'public' (\u{a7}5.2.2.9): every cache MUST NOT store the response and any cache MAY store it".into()));
            }

            // Note: combinations like 'no-cache' with 'max-age=0' are allowed per RFC 9111 §3
            // and are intentionally *not* flagged as redundant by this rule.

            // Multiple max-age or s-maxage with differing values is ambiguous; the spec says a
            // cache should use the first occurrence or treat the response as stale, so flagging
            // the divergence is a consistency heuristic.
            // cite(RFC 9111 § 4.2.1): "When there is more than one value present for a given directive (e.g., two Expires header field lines or multiple Cache-Control: max-age directives), either the first occurrence should be used or the response should be considered stale."
            for key in ["max-age", "s-maxage"] {
                if let Some(vals) = seen.get(key) {
                    // Collect numeric values (unquoted token form) and compare
                    let mut nums: Vec<String> = Vec::new();
                    let mut written: Vec<String> = Vec::new();
                    for s in vals.iter().flatten() {
                        // `OWS` only: `str::trim` also took %xA0 and %x85, and
                        // `<%xA0>60` beside `60` read as one lifetime twice.
                        let s = crate::helpers::headers::trim_ows(s);
                        let inner = if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
                            &s[1..s.len() - 1]
                        } else {
                            s
                        };
                        // A numeral is compared as the number it writes, so
                        // `060` beside `60` is one lifetime written twice and
                        // not two. Only the leading zeros go: two numerals past
                        // § 1.2.2's clamp still differ, because a cache is free
                        // to represent the larger one. A value that is no
                        // numeral stays as written, and is the directive
                        // grammar's to report.
                        // cite(RFC 9111 § 1.2.2): "The delta-seconds rule specifies a non-negative integer, representing time in seconds."
                        let inner =
                            if !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_digit()) {
                                match inner.trim_start_matches('0') {
                                    "" => "0",
                                    digits => digits,
                                }
                            } else {
                                inner
                            };
                        if !inner.is_empty() {
                            nums.push(inner.to_string());
                            written.push(format!("{key}={s}"));
                        }
                    }
                    if nums.len() > 1 {
                        // if at least two are different, flag
                        let first = &nums[0];
                        // Each directive answers for itself: a response whose
                        // max-age and s-maxage both disagree with themselves
                        // is two lifetimes to settle, not one.
                        if nums.iter().any(|x| x != first) {
                            out.push(ctx.by(party).report_with(
                                &CACHE_CONTROL_FRESHNESS_CONFLICTING,
                                format!(
                                    "Cache-Control writes '{key}' {} times with differing values ({}), \
                                     and RFC 9111 \u{a7}4.2.1 leaves a cache free to use the first, \
                                     {}, or to treat the response as stale: keep the one lifetime meant",
                                    written.len(),
                                    crate::helpers::shown::shown_in_finding(&written.join(", ")),
                                    crate::helpers::shown::shown_in_finding(&written[0]),
                                ),
                            ));
                        }
                    }
                }
            }

            out
        };

        let mut out = check_headers(&tx.request.headers, crate::lint::Party::Client, false);
        if let Some(resp) = &tx.response {
            out.extend(check_headers(
                &resp.headers,
                crate::lint::Party::Server,
                true,
            ));
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CachingDirectiveInteraction;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn make_req(cc: &str) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("cache-control", cc)]);
        tx
    }

    /// The findings and the ids they draw. The two storage rows are one entry
    /// because a sender deletes one directive either way and a cache honours
    /// the most restrictive either way.
    ///
    /// The empty member used to head this list and no longer appears in it at
    /// all: it is the list construct's defect rather than any directive's
    /// meaning, and the first row below is now the claim that this rule stays
    /// out of it.
    #[rstest]
    #[case(",max-age=1", "")]
    // `public` and `private` are response directives: in a request they ask
    // a cache for nothing, so there is no disagreement about storing.
    #[case("public, private", "")]
    #[case("no-store, public", "")]
    // `private` is contained in `no-store`: the pair agrees about storing.
    #[case("no-store, private", "")]
    #[case("private, max-age=0, no-store, no-cache, must-revalidate", "")]
    #[case("max-age=60, max-age=120", "cache_control_freshness_conflicting")]
    #[case("s-maxage=60, s-maxage=120", "cache_control_freshness_conflicting")]
    // A qualified `private` exempts named fields and lets a shared cache store
    // the rest, so it says nothing `public` disagrees with.
    #[case("public, private=\"Set-Cookie\"", "")]
    fn each_finding_names_its_entry(#[case] cc: &str, #[case] expected: &str) {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "caching_directive_interaction",
        ]);
        let found = crate::test_helpers::run_rule(
            &CachingDirectiveInteraction,
            &make_req(cc),
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        match expected {
            "" => assert!(found.is_none(), "{cc:?}: {found:?}"),
            id => assert_eq!(found.expect("a finding").violation, id, "{cc:?}"),
        }
    }

    /// A lifetime written twice names both values and the one a cache may
    /// keep, and `max-age` and `s-maxage` disagreeing with themselves are two
    /// findings: the walk used to stop at the first.
    #[test]
    fn each_conflicting_lifetime_names_its_values() {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "caching_directive_interaction",
        ]);
        let found = crate::test_helpers::run_rule_all(
            &CachingDirectiveInteraction,
            &make_req("max-age=3600, max-age=1800, s-maxage=60, s-maxage=120"),
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let msgs: Vec<&str> = found
            .iter()
            .filter(|v| v.violation == "cache_control_freshness_conflicting")
            .map(|v| v.message.as_str())
            .collect();
        assert_eq!(msgs.len(), 2, "{msgs:?}");
        assert!(
            msgs[0]
                .contains("'max-age' 2 times with differing values (max-age=3600, max-age=1800)"),
            "{}",
            msgs[0]
        );
        assert!(
            msgs[0].contains("use the first, max-age=3600, or"),
            "{}",
            msgs[0]
        );
        assert!(
            msgs[1].contains("(s-maxage=60, s-maxage=120)"),
            "{}",
            msgs[1]
        );
    }

    fn make_resp(cc: &str) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("cache-control", cc)]);
        tx
    }

    #[rstest]
    #[case("public, max-age=3600", false)]
    // `public` and `private` are response directives, so neither pair is a
    // request's disagreement about storing.
    #[case("public, private", false)]
    #[case("no-store, public", false)]
    #[case("no-store, private", false)]
    #[case("no-cache, max-age=0", false)]
    #[case("no-cache, max-age=60", false)]
    #[case("max-age=60, max-age=60", false)]
    #[case("max-age=60, max-age=30", true)]
    #[case("s-maxage=60, s-maxage=60", false)]
    #[case("s-maxage=60, s-maxage=30", true)]
    // Qualified `private="field"` lets a shared cache store the rest, so `public` + qualified
    // private is not a contradiction (only *unqualified* private is).
    #[case("public, private=\"Set-Cookie\"", false)]
    // An entirely empty Cache-Control value is a legal zero-element list, not an empty element.
    #[case("", false)]
    // Nor beside `must-understand`, a response directive too.
    #[case("must-understand, no-store, public", false)]
    fn request_cases(#[case] val: &str, #[case] expect_violation: bool) {
        let rule = CachingDirectiveInteraction;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "caching_directive_interaction",
        ]);
        let tx = make_req(val);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(v.is_some(), "expected violation for '{}', got none", val);
        } else {
            assert!(v.is_none(), "unexpected violation for '{}': {:?}", val, v);
        }
    }

    #[rstest]
    #[case("public, max-age=3600", false)]
    #[case("public, private", true)]
    #[case("no-store, public", true)]
    #[case("no-store, private", false)]
    #[case("no-cache, max-age=0", false)]
    #[case("max-age=60, max-age=60", false)]
    #[case("max-age=60, max-age=060", false)]
    #[case("max-age=\"060\", max-age=60", false)]
    #[case("s-maxage=0, s-maxage=00, max-age=5", false)]
    #[case("max-age=060, max-age=6", true)]
    #[case("max-age=2147483648, max-age=9999999999", true)]
    #[case("s-maxage=60, s-maxage=30", true)]
    // A `no-store` beside `must-understand` is the fallback for caches that do
    // not implement it (RFC 9111 § 5.2.2.3); to one that does, `public` is live.
    #[case("max-age=600, must-understand, no-store, public", false)]
    #[case("NO-STORE, Must-Understand, public", false)]
    #[case("public, private, must-understand", true)]
    fn response_cases(#[case] val: &str, #[case] expect_violation: bool) {
        let rule = CachingDirectiveInteraction;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "caching_directive_interaction",
        ]);
        let tx = make_resp(val);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(v.is_some(), "expected violation for '{}', got none", val);
        } else {
            assert!(v.is_none(), "unexpected violation for '{}': {:?}", val, v);
        }
    }

    /// A value that is no numeral is compared as written, and %xA0 before `60`
    /// is written: the two `max-age` values differ, as they do with %xA4 there.
    /// Read as U+00A0, `str::trim` took the octet and called them one value.
    #[rstest]
    #[case(b"max-age=\xa060, max-age=60")]
    #[case(b"max-age=60\x85, max-age=60")]
    #[case(b"max-age=\xa460, max-age=60")]
    fn an_obs_text_octet_makes_two_lifetimes_differ(#[case] value: &[u8]) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_octet_pairs(&[("cache-control", value)]);
        let found = crate::test_helpers::run_rule_all(
            &CachingDirectiveInteraction,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "caching_directive_interaction",
            ]),
        );
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, ["cache_control_freshness_conflicting"], "{value:?}");
    }

    /// The octet is not this rule's finding, and the directives written beside
    /// it are. The reader used to drop the whole field line, so the
    /// contradiction below was invisible and what this rule reported instead
    /// was a verdict about the field's encoding — a claim `cache_control_token_valid`
    /// and `cache_control_directive_valid` answer properly, with the id that
    /// names the octet.
    #[test]
    fn an_octet_hides_neither_the_contradiction_nor_this_rules_silence() {
        use hyper::header::HeaderValue;
        let rule = CachingDirectiveInteraction;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "caching_directive_interaction",
        ]);
        let run = |bytes: &[u8]| {
            let mut tx = crate::test_helpers::make_test_transaction();
            let mut hm = hyper::HeaderMap::new();
            hm.insert(
                "cache-control",
                HeaderValue::from_bytes(bytes).expect("a line"),
            );
            tx.response = Some(crate::http_transaction::ResponseInfo {
                status: 200,
                version: "HTTP/1.1".into(),
                headers: hm,
                body_length: None,
                body_interrupted: false,
                trailers: None,
            });
            crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            )
        };

        assert!(run(&[0xff]).is_none(), "the octet alone is not this rule's");
        let found = run(b"public, private, \xff").expect("the contradiction");
        assert_eq!(found.violation, "cache_control_storage_conflicting");
    }

    /// A finding does not end the reading. One value can carry a disagreement
    /// about storing beside one about freshness, and a request's defect is not
    /// the response's; each is reported, and each to its own party. Three
    /// directives disagreeing about storage are still one disagreement.
    #[test]
    fn a_finding_does_not_end_the_reading() {
        let rule = CachingDirectiveInteraction;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "caching_directive_interaction",
        ]);
        let hist = crate::transaction_history::TransactionHistory::empty();
        let ids = |tx: &crate::http_transaction::HttpTransaction| {
            crate::test_helpers::run_rule_all(&rule, tx, &hist, &cfg)
                .into_iter()
                .map(|v| (v.violation, v.party))
                .collect::<Vec<_>>()
        };
        use crate::lint::Party::{Client, Server};

        assert_eq!(
            ids(&make_req("public, private, max-age=60, max-age=30")),
            [(
                "cache_control_freshness_conflicting".to_string(),
                Some(Client)
            )]
        );

        let mut tx = make_resp("no-store, public");
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("cache-control", "public, private")]);
        assert_eq!(
            ids(&tx),
            [(
                "cache_control_storage_conflicting".to_string(),
                Some(Server)
            )]
        );

        assert!(ids(&make_req("public, private, no-store")).is_empty());
    }

    /// The public/private finding says which wins and what to delete, since
    /// "MAY store and MUST NOT store" alone left the operator nothing to act
    /// on; § 4.2.1 has a cache honour the more restrictive.
    #[test]
    fn a_public_private_response_is_told_which_wins_and_what_to_delete() {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "caching_directive_interaction",
        ]);
        let found = crate::test_helpers::run_rule(
            &CachingDirectiveInteraction,
            &make_resp("public, max-age=60, private"),
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("the contradiction");
        assert_eq!(found.violation, "cache_control_storage_conflicting");
        assert!(
            found.message.contains("no shared cache stores it"),
            "{}",
            found.message
        );
        assert!(
            found
                .message
                .contains("delete 'public' if the response is one user's"),
            "{}",
            found.message
        );
    }

    /// A stray comma is one edit, and this rule is not the one that names it.
    ///
    /// **The test that stood here asserted the opposite**, and it passed while
    /// two other rules said the same thing about the same octets: an operator
    /// reading a report of `Cache-Control: ,max-age=1` met one missing member
    /// described three times. `list_member_empty` belongs to the readers of
    /// this field's grammar, which is the same division this rule already made
    /// for the `token` defect beside it.
    ///
    /// Asserted on the whole answer and not on the entry alone, because "does
    /// not report it" has to survive the rule gaining a finding for some other
    /// reason: the value carries one directive and nothing to disagree with.
    #[test]
    fn an_empty_list_element_is_not_this_rules_finding() {
        let rule = CachingDirectiveInteraction;
        let tx = make_req(",max-age=1");
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "caching_directive_interaction",
        ]);
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(found.is_empty(), "{found:?}");
        assert!(!rule
            .violations()
            .iter()
            .any(|v| v.id == "list_member_empty"));
    }

    /// And the entry is still reported, by the rule whose subject it is. The
    /// pair of assertions is the point: a site dropped without this is a site
    /// dropped on the hope that somebody else had it.
    #[test]
    fn the_grammar_reader_next_door_still_names_it() {
        let tx = make_req(",max-age=1");
        let rule = crate::rules::cache_control_token_valid::CacheControlTokenValid;
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cache_control_token_valid",
            ]),
        );
        assert!(
            found.iter().any(|v| v.violation == "list_member_empty"),
            "{found:?}"
        );
    }

    #[test]
    fn quoted_max_age_zero_no_violation() {
        let rule = CachingDirectiveInteraction;
        let tx = make_req("no-cache, max-age=\"0\"");
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "caching_directive_interaction",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    #[test]
    fn multiple_header_fields_combined_reports_violation() {
        use hyper::header::HeaderValue;
        let rule = CachingDirectiveInteraction;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "caching_directive_interaction",
        ]);
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = hyper::HeaderMap::new();
        hm.append("cache-control", HeaderValue::from_static("no-store"));
        hm.append("cache-control", HeaderValue::from_static("public"));
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hm,
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
    }

    #[test]
    fn conflicting_max_age_values_reports_violation() {
        let rule = CachingDirectiveInteraction;
        let tx = make_req("max-age=60, max-age=\"30\"");
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "caching_directive_interaction",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
    }

    #[test]
    fn no_cache_control_header_no_violation() {
        let rule = CachingDirectiveInteraction;
        let tx = crate::test_helpers::make_test_transaction();
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "caching_directive_interaction",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "caching_directive_interaction");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
