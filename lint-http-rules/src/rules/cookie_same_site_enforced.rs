// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::request_target::target_uri_host;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cookie::{COOKIE_SAME_SITE_IGNORED, DRAFT_IETF_HTTPBIS_RFC6265BIS};
use crate::violations::ViolationDef;

/// One entry for both attribute values: one sender, one repair, and the value
/// named in the message.
static DECLARED: &[&ViolationDef] = &[&COOKIE_SAME_SITE_IGNORED];

/// Enforce the semantics of the `SameSite` cookie attribute when cookies are
/// attached to outgoing requests.  A client should not include `Strict` or
/// `Lax` cookies in a cross-site context except where the Lax rules explicitly
/// permit top‑level navigations with safe methods.  Cookies with no attribute
/// (or an unrecognised value) are treated as `Lax` per modern defaults.
///
/// The rule relies on `Sec-Fetch-Site` and `Sec-Fetch-Mode` headers to
/// approximate the navigation context; if the site relationship is unknown the
/// check is skipped to avoid spurious warnings.
pub struct CookieSameSiteEnforced;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const FETCH: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "Fetch",
    section: None,
    url: "https://fetch.spec.whatwg.org/#sec-fetch-site",
    note: "Fetch `Sec-Fetch-Site` (cross-site detection) and `Sec-Fetch-Mode` (the `navigate` mode gating the Lax carve-out)",
};

impl RuleMeta for CookieSameSiteEnforced {
    fn id(&self) -> &'static str {
        "cookie_same_site_enforced"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Stateful Cookie SameSite Enforcement")
    }

    fn description(&self) -> &'static str {
        "Cookies marked with the `SameSite` attribute impose restrictions on when they may be included in requests.  `Strict` cookies are only sent in a same-site context, while `Lax` cookies may also be included on top-level navigations using safe methods such as `GET`.  `None` cookies have no such restrictions but must be paired with `Secure` (checked by a different rule).\n\nThis rule rebuilds a simple cookie store from prior `Set-Cookie` responses for a given origin and compares it against the `Cookie` header on outgoing requests.  If a request includes a cookie whose stored metadata indicates a `Strict`/`Lax` policy that is violated by the current site relationship and navigation context, a violation is reported.  Cookies without an explicit `SameSite` value are treated as `Lax` to reflect modern browser defaults.\n\nThe check uses `Sec-Fetch-Site` (and, for Lax decisions, `Sec-Fetch-Mode`) headers to approximate whether the request is cross-site and whether it represents a top‑level navigation.\n\nIf the relationship cannot be determined (e.g. missing `Sec-Fetch-Site`), the rule conservatively abstains rather than raising false positives."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[DRAFT_IETF_HTTPBIS_RFC6265BIS, FETCH]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("— same-site request"),
                snippet: "> GET /foo HTTP/1.1\n> Host: example.com\n> Sec-Fetch-Site: same-site\n> Cookie: id=1\n\n< HTTP/1.1 200 OK\n< Set-Cookie: id=1; SameSite=Strict; Path=/",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— Lax cookie sent on top-level navigation"),
                snippet: "> GET /login HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: sid=abc; SameSite=Lax; Path=/\n\n> GET /foo HTTP/1.1\n> Host: example.com\n> Sec-Fetch-Site: cross-site\n> Sec-Fetch-Mode: navigate\n> Cookie: sid=abc\n\n< HTTP/1.1 200 OK",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— Strict cookie sent cross-site"),
                snippet: "> GET /login HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: session=xyz; SameSite=Strict; Path=/\n\n> GET /resource HTTP/1.1\n> Host: example.com\n> Sec-Fetch-Site: cross-site\n> Cookie: session=xyz\n\n< HTTP/1.1 200 OK",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— Lax cookie sent in cross-site subresource request"),
                snippet: "> GET /login HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: auth=1; SameSite=Lax; Path=/\n\n> GET /image.png HTTP/1.1\n> Host: example.com\n> Sec-Fetch-Site: cross-site\n> Sec-Fetch-Mode: cors\n> Cookie: auth=1\n\n< HTTP/1.1 200 OK",
            },
        ]
    }
}

impl Rule for CookieSameSiteEnforced {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // One finding per cookie the request sent, not one per request: a
        // `Cookie` field carries as many `cookie-pair`s as the store had for
        // the host, and each is its own decision to send. The walk used to
        // return at the first cookie whose `SameSite` the context does not
        // allow, so a cross-site request carrying two of them named one.
        let findings = || -> Vec<Violation> {
            // only care about outgoing requests that carry Cookie headers
            if !tx.request.headers.contains_key("cookie") {
                return Vec::new();
            }

            // compute simple request metadata needed for matching
            let req_uri = &tx.request.uri;

            // extract host portion (without port) using shared helper
            // § 3.3 puts the target URI's authority in the request-target only
            // when the form carries one; for an origin-form target it is in
            // `Host`, which is what that field is for. Reading the target
            // string alone and defaulting to `""` makes every stored cookie
            // fail to domain-match a host that was never in question.
            let Some(req_host) = target_uri_host(req_uri, &tx.request.headers) else {
                return Vec::new();
            };
            // Three-valued, because the request-target is: an origin-form
            // target — the ordinary HTTP/1.1 shape — states no scheme, and
            // reading that as `http` drops every `Secure` cookie out of the
            // walk below on a request that may well have crossed TLS. And
            // asked of the host too: a user agent counts its own machine a
            // trusted host, so `http` to it keeps its `Secure` cookies.
            let security = crate::helpers::cookie::retrieval_channel(req_uri, &req_host);

            let req_path =
                crate::helpers::request_target::extract_path_from_request_target(req_uri)
                    .unwrap_or_else(|| "/".into());

            // determine site relationship; None means unknown and we skip enforcement
            let is_cross = match crate::helpers::headers::get_header_str(
                &tx.request.headers,
                "sec-fetch-site",
            )
            .and_then(crate::helpers::structured_fields::item_bare)
            {
                Some("same-origin") | Some("same-site") => false,
                Some("cross-site") => true,
                // `none` means there is no initiator site (e.g., user‑initiated
                // top‑level navigation). Treat it as unknown and skip enforcement
                // to avoid false positives.
                Some("none") => return Vec::new(),
                _ => return Vec::new(),
            };

            // allow sending of Lax cookies in top-level safe navigations
            let allow_lax = {
                let method = tx.request.method.as_str();
                let fetch_mode =
                    crate::helpers::headers::get_header_str(&tx.request.headers, "sec-fetch-mode")
                        .and_then(crate::helpers::structured_fields::item_bare);
                // RFC draft allows GET/HEAD navigation requests
                let safe_method = matches!(method, "GET" | "HEAD");
                safe_method && fetch_mode == Some("navigate")
            };

            // The store as it stood when this request left.
            let live_cookies =
                crate::helpers::cookie::build_cookie_store(history, tx.departed_earliest());

            // parse sent cookies into pairs
            let sent_pairs = crate::helpers::cookie::pairs_sent(&tx.request.headers);

            // examine each sent cookie against its stored metadata
            let mut out = Vec::new();
            for (name, value) in sent_pairs {
                // look for the most specific applicable live cookie with exact name/value
                let candidate = live_cookies
                    .iter()
                    .filter(|c| {
                        c.name == name
                            && c.value == value
                            && c.domain_matches(&req_host)
                            && c.path_matches(&req_path)
                            && c.channel_allows(security)
                    })
                    .max_by(|a, b| {
                        // Prefer longer path; on tie, prefer more specific (longer) domain.
                        let a_path_len = a.path.len();
                        let b_path_len = b.path.len();
                        a_path_len.cmp(&b_path_len).then_with(|| {
                            let a_domain_len = a.domain.as_str().len();
                            let b_domain_len = b.domain.as_str().len();
                            a_domain_len.cmp(&b_domain_len)
                        })
                    });
                if let Some(c) = candidate {
                    // determine effective SameSite value (default Lax)
                    let effective = match c.same_site {
                        crate::helpers::cookie::SameSite::Strict => {
                            crate::helpers::cookie::SameSite::Strict
                        }
                        crate::helpers::cookie::SameSite::Lax => {
                            crate::helpers::cookie::SameSite::Lax
                        }
                        crate::helpers::cookie::SameSite::None => {
                            crate::helpers::cookie::SameSite::None
                        }
                        // A missing or unrecognised attribute is not "no policy": the
                        // same paragraph as the Strict/Lax cites gives it a default
                        // enforcement equivalent to Lax, which is why this rule holds
                        // such cookies to the Lax cross-site rule below.
                        // cite(draft-ietf-httpbis-rfc6265bis § 4.1.2.7): "If the "SameSite" attribute's value is something other than these three known keywords, the attribute's value will be subject to a default enforcement mode that is equivalent to "Lax"."
                        crate::helpers::cookie::SameSite::Unspecified => {
                            crate::helpers::cookie::SameSite::Lax
                        }
                    };

                    if is_cross {
                        match effective {
                            // cite(draft-ietf-httpbis-rfc6265bis § 4.1.2.7): "If the "SameSite" attribute's value is "Strict", the cookie will only be sent along with "same-site" requests."
                            crate::helpers::cookie::SameSite::Strict => {
                                out.push(ctx.report_with(&COOKIE_SAME_SITE_IGNORED, format!(
                                        "{} has SameSite=Strict but is sent in a cross-site context",
                                        crate::helpers::cookie::sent_cookie(&name, &value)
                                    )));
                            }
                            // `allow_lax` is the carve-out named in the second half of this
                            // sentence: a top-level navigation is where a Lax cookie legitimately
                            // crosses sites, which is why this arm only fires when it is not one.
                            // cite(draft-ietf-httpbis-rfc6265bis § 4.1.2.7): "If the value is "Lax", the cookie will be sent with same-site requests, and with "cross-site" top-level navigations, as described in Section 5.6.7.1."
                            crate::helpers::cookie::SameSite::Lax if !allow_lax => {
                                out.push(ctx.report_with(&COOKIE_SAME_SITE_IGNORED, format!(
                                        "{} has SameSite=Lax but is sent in a restricted cross-site context",
                                        crate::helpers::cookie::sent_cookie(&name, &value)
                                    )));
                            }
                            _ => { /* None is allowed */ }
                        }
                    }
                }
            }

            out
        };
        findings()
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CookieSameSiteEnforced;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::{make_headers_from_pairs, make_test_transaction};
    use hyper::header::HeaderValue;

    fn make_tx_with_req(
        uri: &str,
        cookie: Option<&str>,
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = make_test_transaction();
        tx.request.uri = uri.to_string();
        if let Some(val) = cookie {
            tx.request
                .headers
                .append("Cookie", hyper::header::HeaderValue::from_str(val).unwrap());
        }
        tx
    }

    fn make_resp_tx(
        uri: &str,
        set_cookie: Option<&str>,
        timestamp: Option<jiff::Timestamp>,
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = make_tx_with_req(uri, None);
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: match set_cookie {
                Some(sc) => make_headers_from_pairs(&[("set-cookie", sc)]),
                None => make_headers_from_pairs(&[]),
            },
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        if let Some(ts) = timestamp {
            tx.timestamp = ts;
        }
        tx
    }

    #[test]
    fn no_violation_without_history() {
        let rule = CookieSameSiteEnforced;
        let mut tx = make_tx_with_req("https://example.com/", Some("foo=1"));
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        let history = crate::transaction_history::TransactionHistory::empty();
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced"
            ]),
        )
        .is_none());
    }

    /// Two `SameSite=Strict` cookies on one cross-site request are two
    /// cookies the user agent was not to send.
    ///
    /// The walk returned at the first of them, so the second was reported
    /// nowhere. A `Cookie` field carries as many pairs as the store had for
    /// the host, and each is its own decision to send.
    #[test]
    fn every_cookie_the_request_sent_is_answered_for() {
        let rule = CookieSameSiteEnforced;
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            make_resp_tx(
                "https://example.com/",
                Some("b=2; SameSite=Strict"),
                Some(ts + jiff::SignedDuration::from_secs(1)),
            ),
            make_resp_tx(
                "https://example.com/",
                Some("a=1; SameSite=Strict"),
                Some(ts),
            ),
        ]);
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1; b=2"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced",
            ]),
        );
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(
            found[0].message.contains("Cookie 'a'"),
            "{:?}",
            found[0].message
        );
        assert!(
            found[1].message.contains("Cookie 'b'"),
            "{:?}",
            found[1].message
        );
    }

    #[test]
    fn request_without_cookie_header_skips() {
        let rule = CookieSameSiteEnforced;
        let mut tx = make_test_transaction();
        tx.request.uri = "https://example.com/".to_string();
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![make_resp_tx(
                "https://example.com/",
                Some("a=1; SameSite=Strict"),
                Some(jiff::Timestamp::now()),
            )]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &crate::test_helpers::recorded_after(tx.clone(), &history),
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced"
            ]),
        )
        .is_none());
    }

    #[test]
    fn fetch_site_none_skips() {
        let rule = CookieSameSiteEnforced;
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![make_resp_tx(
                "https://example.com/",
                Some("a=1; SameSite=Strict"),
                Some(ts),
            )]);
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_static("none"));
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced"
            ]),
        )
        .is_none());
    }

    #[test]
    fn fetch_site_invalid_skips() {
        let rule = CookieSameSiteEnforced;
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![make_resp_tx(
                "https://example.com/",
                Some("a=1; SameSite=Strict"),
                Some(ts),
            )]);
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_static("invalid"));
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced"
            ]),
        )
        .is_none());
    }

    #[test]
    fn unrelated_cookie_does_not_report() {
        let rule = CookieSameSiteEnforced;
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        // history sets cookie b; request sends cookie a
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![make_resp_tx(
                "https://example.com/",
                Some("b=1; SameSite=Strict"),
                Some(ts),
            )]);
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced"
            ]),
        )
        .is_none());
    }

    #[test]
    fn secure_cookie_over_http_ignored_for_samesite() {
        let rule = CookieSameSiteEnforced;
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![make_resp_tx(
                "http://example.com/",
                Some("a=1; SameSite=Strict; Secure"),
                Some(ts),
            )]);
        let mut tx = make_tx_with_req("http://example.com/", Some("a=1"));
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        // even though cross-site, the secure cookie should not match because of scheme
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced"
            ]),
        )
        .is_none());
    }

    #[test]
    fn strict_cookie_cross_site_reports() {
        let rule = CookieSameSiteEnforced;
        // history sets a Strict cookie
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let htx = make_resp_tx(
            "https://example.com/",
            Some("a=1; SameSite=Strict"),
            Some(ts),
        );
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![htx]);
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        // One entry for both attribute values: one sender, one repair, and the
        // value named in the message.
        let found = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced",
            ]),
        )
        .expect("a finding");
        assert_eq!(found.violation, "cookie_same_site_ignored");
        assert_eq!(found.severity, crate::lint::Severity::Info);
    }

    #[test]
    fn lax_cookie_cross_site_non_nav_reports() {
        let rule = CookieSameSiteEnforced;
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![make_resp_tx(
                "https://example.com/",
                Some("a=1; SameSite=Lax"),
                Some(ts),
            )]);
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        // not a navigation
        tx.request
            .headers
            .append("sec-fetch-mode", HeaderValue::from_static("cors"));
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced"
            ]),
        )
        .is_some());
    }

    #[test]
    fn lax_cookie_cross_site_nav_get_allowed() {
        let rule = CookieSameSiteEnforced;
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![make_resp_tx(
                "https://example.com/",
                Some("a=1; SameSite=Lax"),
                Some(ts),
            )]);
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        tx.request
            .headers
            .append("sec-fetch-mode", HeaderValue::from_static("navigate"));
        tx.request.method = "GET".parse().unwrap();
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced"
            ]),
        )
        .is_none());
    }

    /// The site and the mode are each an Item's bare item, and a parameter
    /// after the token is the Item's (RFC 9651 § 2.3): a Lax cookie on a
    /// cross-site navigation is allowed and a Strict one is not, whatever
    /// follows the token. A parameter that does not parse fails the field,
    /// and a site nothing states is not judged.
    #[rstest::rstest]
    #[case::lax_navigation("SameSite=Lax", "cross-site", "navigate;x=\"a, b\"", false)]
    #[case::strict_cross_site("SameSite=Strict", "cross-site;x=1", "navigate", true)]
    #[case::site_failed("SameSite=Strict", "cross-site;X=1", "navigate", false)]
    #[case::mode_failed("SameSite=Lax", "cross-site", "navigate;X=1", true)]
    fn a_fetch_metadata_parameter_is_the_items(
        #[case] attribute: &str,
        #[case] site: &str,
        #[case] mode: &str,
        #[case] reported: bool,
    ) {
        let rule = CookieSameSiteEnforced;
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![make_resp_tx(
                "https://example.com/",
                Some(&format!("a=1; {attribute}")),
                Some(ts),
            )]);
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_str(site).unwrap());
        tx.request
            .headers
            .append("sec-fetch-mode", HeaderValue::from_str(mode).unwrap());
        let found = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced",
            ]),
        );
        assert_eq!(found.is_some(), reported, "{found:?}");
    }

    #[test]
    fn lax_cookie_cross_site_nav_head_allowed() {
        let rule = CookieSameSiteEnforced;
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![make_resp_tx(
                "https://example.com/",
                Some("a=1; SameSite=Lax"),
                Some(ts),
            )]);
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        tx.request
            .headers
            .append("sec-fetch-mode", HeaderValue::from_static("navigate"));
        tx.request.method = "HEAD".parse().unwrap();
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced"
            ]),
        )
        .is_none());
    }

    #[test]
    fn none_cookie_cross_site_allowed() {
        let rule = CookieSameSiteEnforced;
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![make_resp_tx(
                "https://example.com/",
                Some("a=1; SameSite=None; Secure"),
                Some(ts),
            )]);
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced"
            ]),
        )
        .is_none());
    }

    #[test]
    fn unspecified_treated_as_lax() {
        let rule = CookieSameSiteEnforced;
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![make_resp_tx(
                "https://example.com/",
                Some("a=1"),
                Some(ts),
            )]);
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        tx.request
            .headers
            .append("sec-fetch-mode", HeaderValue::from_static("cors"));
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced"
            ]),
        )
        .is_some());
    }

    #[test]
    fn missing_fetch_site_skips() {
        let rule = CookieSameSiteEnforced;
        let tx = make_tx_with_req("https://example.com/", Some("a=1"));
        let history = crate::transaction_history::TransactionHistory::empty();
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced"
            ]),
        )
        .is_none());
    }

    /// A `Set-Cookie` line holding an octet above %x7F still sets its cookie,
    /// since § 5.2 parses the line whatever its octets. The store used to skip
    /// it, so a `Strict` cookie set again as `None` on such a line was still
    /// `Strict` to this rule, and a `Strict` cookie set on one was never seen.
    /// `octet` is `e` for the ASCII control.
    #[rstest::rstest]
    #[case::set_again_as_none(
        0xE9,
        Some("pref=1; Path=/; SameSite=Strict; Secure"),
        "SameSite=None; Secure",
        None
    )]
    #[case::set_as_strict(
        0xE9,
        None,
        "SameSite=Strict; Secure",
        Some("cookie_same_site_ignored")
    )]
    #[case::set_again_as_none_ascii(
        b'e',
        Some("pref=1; Path=/; SameSite=Strict; Secure"),
        "SameSite=None; Secure",
        None
    )]
    #[case::set_as_strict_ascii(
        b'e',
        None,
        "SameSite=Strict; Secure",
        Some("cookie_same_site_ignored")
    )]
    fn a_latin1_octet_does_not_unset_the_cookie_its_line_sets(
        #[case] octet: u8,
        #[case] earlier: Option<&str>,
        #[case] attributes: &str,
        #[case] expected: Option<&str>,
    ) {
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let mut history = Vec::new();
        let mut last = make_resp_tx(
            "https://example.com/",
            None,
            Some(ts + jiff::SignedDuration::from_secs(5)),
        );
        let mut line = format!("pref=1; Path=/; {attributes}; X=caf").into_bytes();
        line.push(octet);
        last.response.as_mut().unwrap().headers.append(
            "set-cookie",
            HeaderValue::from_bytes(&line).expect("obs-text is a field value"),
        );
        history.push(last);
        if let Some(earlier) = earlier {
            history.push(make_resp_tx(
                "https://example.com/",
                Some(earlier),
                Some(ts),
            ));
        }
        let history = crate::transaction_history::TransactionHistory::from_transactions(history);
        let mut tx = make_tx_with_req("https://example.com/", Some("pref=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        let v = crate::test_helpers::run_rule(
            &CookieSameSiteEnforced,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced",
            ]),
        );
        assert_eq!(v.as_ref().map(|v| v.violation.as_str()), expected);
    }

    /// **The scope this rule is wired to, asserted rather than assumed.** The
    /// cookie a cross-site request carries was set by whichever host its
    /// `Domain` covers, over either scheme (RFC 6265 § 8.5), so the response
    /// that set it is in the client's history and not necessarily in the
    /// request's origin's.
    #[test]
    fn a_cookie_crosses_origins_so_the_history_is_the_clients() {
        assert_eq!(
            crate::rules::query_type_for("cookie_same_site_enforced"),
            Some(crate::queries::QueryType::ByClient),
        );
    }

    #[test]
    fn validate_rules_with_valid_config() {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "cookie_same_site_enforced");
        crate::rules::validate_rules(&cfg).unwrap();
    }

    #[test]
    fn same_site_context_allows_strict() {
        let rule = CookieSameSiteEnforced;
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![make_resp_tx(
                "https://example.com/",
                Some("a=1; SameSite=Strict"),
                Some(ts),
            )]);
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_static("same-site"));
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced"
            ]),
        )
        .is_none());
    }

    #[test]
    fn mismatched_cookie_value_does_not_report() {
        let rule = CookieSameSiteEnforced;
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![make_resp_tx(
                "https://example.com/",
                Some("a=1; SameSite=Strict"),
                Some(ts),
            )]);
        let mut tx = make_tx_with_req("https://example.com/", Some("a=2"));
        tx.request
            .headers
            .append("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced"
            ]),
        )
        .is_none());
    }
    fn make_origin_form_tx(
        path: &str,
        host: Option<&str>,
        cookie: &str,
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = make_test_transaction();
        tx.request.uri = path.to_string();
        tx.request.headers =
            make_headers_from_pairs(&[("cookie", cookie), ("sec-fetch-site", "cross-site")]);
        if let Some(h) = host {
            tx.request
                .headers
                .insert("host", HeaderValue::from_str(h).unwrap());
        }
        tx
    }

    /// The candidate is looked up by host, and on an origin-form target the
    /// host is in `Host`. Read from the target string alone it was `""`, so no
    /// stored cookie was ever the candidate and this rule had nothing to
    /// enforce on the ordinary HTTP/1.1 request.
    #[test]
    fn an_origin_form_target_is_judged_against_the_host_field() {
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let prev = make_resp_tx(
            "https://example.com/",
            Some("sid=abc; SameSite=Strict; Path=/"),
            Some(ts),
        );
        let mut tx = make_origin_form_tx("/account", Some("example.com"), "sid=abc");
        tx.timestamp = ts + jiff::SignedDuration::from_secs(1);
        let found = crate::test_helpers::run_rule_all(
            &CookieSameSiteEnforced,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced",
            ]),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].violation, "cookie_same_site_ignored");
    }

    /// And a `Secure` cookie is still the candidate, because a target that
    /// states no scheme is not a scheme that fails to denote a secure
    /// protocol. `Secure` beside `SameSite=Strict` is the everyday session
    /// cookie, so folding the two-valued reading in here silenced the pairing
    /// this rule is most for.
    #[test]
    fn a_secure_cookie_is_still_the_candidate_when_the_target_states_no_scheme() {
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let prev = make_resp_tx(
            "https://example.com/",
            Some("sid=abc; Secure; SameSite=Strict; Path=/"),
            Some(ts),
        );
        let mut tx = make_origin_form_tx("/account", Some("example.com"), "sid=abc");
        tx.timestamp = ts + jiff::SignedDuration::from_secs(1);
        let found = crate::test_helpers::run_rule_all(
            &CookieSameSiteEnforced,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced",
            ]),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].violation, "cookie_same_site_ignored");
    }

    /// Nothing names the host, so no candidate can be chosen and the rule
    /// declines rather than choosing none.
    #[test]
    fn an_origin_form_target_with_no_host_field_is_not_judged() {
        let ts = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(1);
        let prev = make_resp_tx(
            "https://example.com/",
            Some("sid=abc; SameSite=Strict; Path=/"),
            Some(ts),
        );
        let mut tx = make_origin_form_tx("/account", None, "sid=abc");
        tx.request.headers.remove("host");
        tx.timestamp = ts + jiff::SignedDuration::from_secs(1);
        let found = crate::test_helpers::run_rule_all(
            &CookieSameSiteEnforced,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cookie_same_site_enforced",
            ]),
        );
        assert!(found.is_empty(), "{found:?}");
    }
}
