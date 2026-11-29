// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::request_target::target_uri_host;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cookie::{COOKIE_SCOPE_IGNORED, RFC_6265_5_3, RFC_6265_5_4};
use crate::violations::ViolationDef;

/// One entry, shared with `cookie_lifecycle` and not overlapping it: that rule
/// reads the store for an expiry or a path, this one for a host.
static DECLARED: &[&ViolationDef] = &[&COOKIE_SCOPE_IGNORED];

/// Ensure a client only attaches cookies to requests when the cookie's domain
/// (and path) attributes actually permit it.  A browser's cookie store should
/// restrict cookies to hosts that domain‑match the cookie's effective domain
/// and to request paths that satisfy the path‑matching algorithm in RFC 6265.
///
/// This rule is intentionally narrow; it only emits a warning when the exact
/// name/value pair seen in a `Cookie` header corresponds to a previously
/// observed `Set-Cookie` header whose attributes would not allow that value to
/// be sent for the current request URI.  Unknown cookies (e.g. ones that
/// pre-date the capture) are ignored, and the similar `cookie_lifecycle`
/// rule already handles path mismatches and secure-cookie checks, so in
/// practice this rule mostly catches domain‑mismatch cases that the other rule
/// misses.
pub struct CookieDomainMatching;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_6265_5_1_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6265",
    section: Some("5.1.3"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-5.1.3",
    note: "Domain matching",
};
const RFC_6265_5_1_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6265",
    section: Some("5.1.4"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-5.1.4",
    note: "Path matching",
};

impl RuleMeta for CookieDomainMatching {
    fn id(&self) -> &'static str {
        "cookie_domain_matching"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "A client should only send a cookie back to a server when the request URI satisfies the cookie's domain and path constraints.  Browsers build the `Cookie` header with the cookie-list algorithm of [RFC 6265 §5.4](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.4), which sends only cookies meeting the domain-match ([§5.1.3](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.1.3)) and path-match ([§5.1.4](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.1.4)) requirements; this rule flags instances where the observed `Cookie` header contains a name/value pair that corresponds to a previously set cookie whose attributes would *not* allow it to be sent for the current host/path.\n\nTo avoid spurious warnings the check only considers cookies that have been seen in the capture history and matches on the exact value.  Unknown cookies are assumed to pre‑date the capture and are ignored. A value is not an identity, though: two sites setting `lang=en` hold one pair between them, so a pair the request's own host set itself, and has since replaced or deleted, is that host's stale cookie (which `cookie_lifecycle` reports) and not the other host's. The store read is the one the request left with. A user agent that runs script is not judged at all: it stores cookies its scripts write for the page's own site, which no record shows, and an ID-sync script writes the very value a third party set for its own domain, so the client holds two cookies of one name and value and the pair cannot say which one a request carried. A request carrying Fetch metadata (`Sec-Fetch-*`), or one from a client whose history holds a navigation, is such a user agent's.  The related `cookie_lifecycle` rule already handles path‑mismatch diagnostics and secure‑cookie checks; this rule is primarily intended to catch domain mismatches that the other rule overlooks."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_6265_5_4, RFC_6265_5_3, RFC_6265_5_1_3, RFC_6265_5_1_4]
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
                label: None,
                snippet: "> GET / HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: session=abc; Path=/\n\n> GET /foo HTTP/1.1\n> Host: example.com\n> Cookie: session=abc",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— domain mismatch"),
                snippet: "> GET / HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: sid=123; Domain=example.com\n\n> GET / HTTP/1.1\n> Host: other.com\n> Cookie: sid=123               # invalid; domain does not match",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a value a page's script copied to its own site"),
                snippet: "> GET https://sync.example/id HTTP/1.1\n> Host: sync.example\n\n< HTTP/1.1 200 OK\n< Set-Cookie: uid=753e; Domain=sync.example; Secure; SameSite=None\n\n> GET https://news.example/img HTTP/1.1\n> Host: news.example\n> Sec-Fetch-Site: same-origin\n> Cookie: uid=753e               # the page's own copy, written by its script",
            },
        ]
    }
}

impl Rule for CookieDomainMatching {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // One finding per cookie the request sent, not one per request: a
        // `Cookie` field carries as many `cookie-pair`s as the store had for
        // the host, and each is its own decision to send. The walk used to
        // return at the first one that should not have been sent, so a request
        // carrying two cookies scoped to another host named one of them.
        let findings = || -> Vec<Violation> {
            // only care about outgoing requests that carry Cookie headers
            if !tx.request.headers.contains_key("cookie") {
                return Vec::new();
            }

            let req_uri = &tx.request.uri;

            // host and path information used for matching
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

            // The store as it stood when this request left, expired cookies
            // removed, so only cookies the user agent could have sent are read.
            // Whether this host set the pair asks every answer whose request
            // had left: one still streaming its body may have handed it.
            let handed = &history.handed_to(tx);
            // **A value a script copied is not the cookie it was copied
            // from.** A user agent also stores cookies its scripts write, for
            // their own document's site, and no record shows those. An
            // ID-sync script writes the very value a third party set for its
            // own domain as a cookie of the page's, and the client then holds
            // two cookies of one name and value, each sent only where it
            // domain-matches. The pair alone cannot say which of the two a
            // request carried, so a client that runs script is not reported
            // for sending the other one; this rule reports nothing else.
            // cite(RFC 6265 § 5.3): "If the cookie was received from a "non-HTTP" API and the cookie's http-only-flag is set, abort these steps and ignore the cookie entirely."
            if runs_script(tx, handed) {
                return Vec::new();
            }
            let history = &history.complete_by(tx.departed_earliest());
            let live_cookies =
                crate::helpers::cookie::build_cookie_store(history, tx.departed_earliest());

            // parse Cookie headers into name/value pairs
            let sent_pairs = crate::helpers::cookie::pairs_sent(&tx.request.headers);

            let mut out = Vec::new();
            for (name, value) in sent_pairs {
                let mut valid_match = false;
                let mut domain_mismatch = false;

                for c in &live_cookies {
                    if c.name != name || c.value != value {
                        continue;
                    }

                    // cookie value matches; now classify according to domain/path
                    if !c.domain_matches(&req_host) {
                        domain_mismatch = true;
                    } else if c.path_matches(&req_path) && c.channel_allows(security) {
                        valid_match = true;
                    }
                }

                if valid_match {
                    continue;
                }

                // The domain-match and path-match *definitions* (§5.1.3, §5.1.4)
                // are owned by the helper's `domain_matches`/`path_matches`, which
                // this rule only calls. What this rule enforces is §5.4's decision
                // to *send*: a cookie the user agent puts in the Cookie header must
                // have met every requirement of the cookie-list, so a stored cookie
                // failing the domain requirement was never eligible to be sent.
                //
                // **A value is not an identity.** The match above is on name and
                // value, and two sites setting `lang=en` or `consent=1` hold one
                // pair between them. When this host set that very pair itself and
                // has since replaced or deleted it, the pair is this host's own
                // stale or evicted cookie, which `cookie_lifecycle` reports from
                // the same store; read as the other host's cookie it was a second
                // sentence about the pair, and not a true one.
                // cite(RFC 6265 § 5.4): "Let cookie-list be the set of cookies from the cookie store that meets all of the following requirements:"
                if domain_mismatch && !set_by_this_host(handed, &name, &value, &req_host) {
                    out.push(ctx.report_with(
                        &COOKIE_SCOPE_IGNORED,
                        format!(
                            "{} was set for a different domain and should not be sent to host '{}'",
                            if name.is_empty() {
                                format!("Nameless cookie '{value}'")
                            } else {
                                format!("Cookie '{name}' with value '{value}'")
                            },
                            req_host
                        ),
                    ));
                    continue;
                }

                // The path half of the same §5.4 requirement was checked here and
                // is not any more, because `cookie_lifecycle` already reports it
                // from the same evidence: its `previously_set` walk finds a
                // `Set-Cookie` for this name whose domain matches and whose path
                // does not, which is this branch's condition written the other way
                // round, and both rules read the same reconstructed store. Two
                // rules reporting one defect is what the catalogue counts, so the
                // narrower reading went rather than being declared beside the
                // wider one.
                //
                // What stays is the half no other rule makes: a host the cookie
                // was never set for.

                // otherwise the cookie is unknown to our history; skip
            }

            out
        };
        findings()
    }
}

/// Whether the client is a user agent that runs script, and so stores cookies
/// through an API no record shows: the request carries Fetch metadata, which
/// a user agent implementing Fetch sends, or a request it sent before was a
/// navigation, which loads a document. Fetch metadata goes only to a
/// potentially trustworthy URL, so an `http` request from a browser carries
/// none, and its history says what it is.
fn runs_script(
    tx: &crate::http_transaction::HttpTransaction,
    history: &crate::transaction_history::TransactionHistory,
) -> bool {
    const FETCH_METADATA: [&str; 4] = [
        "sec-fetch-dest",
        "sec-fetch-mode",
        "sec-fetch-site",
        "sec-fetch-user",
    ];
    FETCH_METADATA
        .iter()
        .any(|name| tx.request.headers.contains_key(*name))
        || history.iter().any(|past| {
            crate::helpers::headers::field_lines_as_written(&past.request.headers, "sec-fetch-mode")
                .iter()
                .any(|mode| crate::helpers::structured_fields::item_bare(mode) == Some("navigate"))
        })
}

/// Whether a response put this exact pair in the store for `host` -- a
/// `Set-Cookie` with this name and value whose domain the host matches,
/// whatever became of it since. Asked of every answer whose request had left
/// when the pair was sent, since a user agent stores a cookie as the header
/// section arrives, which the record bounds by the departure and the stamp.
fn set_by_this_host(
    history: &crate::transaction_history::TransactionHistory,
    name: &str,
    value: &str,
    host: &str,
) -> bool {
    history.responses().any(|(past, resp)| {
        crate::helpers::headers::field_lines_as_written(&resp.headers, "set-cookie")
            .iter()
            .any(|line| {
                crate::helpers::cookie::parse_set_cookie(
                    line,
                    &past.request.uri,
                    &past.request.headers,
                    past.timestamp,
                )
                .is_some_and(|c| c.name == name && c.value == value && c.domain_matches(host))
            })
    })
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CookieDomainMatching;

#[cfg(test)]
mod tests {
    use super::*;

    fn make_tx_with_req(
        uri: &str,
        cookie: Option<&str>,
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction();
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
                Some(sc) => crate::test_helpers::make_headers_from_pairs(&[("set-cookie", sc)]),
                None => crate::test_helpers::make_headers_from_pairs(&[]),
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
        let rule = CookieDomainMatching;
        let tx = make_tx_with_req("https://example.com/", Some("foo=1"));
        let history = crate::transaction_history::TransactionHistory::empty();
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        )
        .is_none());
    }

    #[test]
    fn valid_cookie_allowed() {
        let rule = CookieDomainMatching;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://example.com/", Some("a=1; Path=/"), Some(ts));
        let mut tx = make_tx_with_req("https://example.com/foo", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        )
        .is_none());
    }

    #[test]
    fn domain_mismatch_flagged() {
        let rule = CookieDomainMatching;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx(
            "https://example.com/",
            Some("a=1; Domain=example.com"),
            Some(ts),
        );
        let mut tx = make_tx_with_req("https://other.com/", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("different domain"));
    }

    /// Two cookies scoped elsewhere are two cookies to stop sending.
    ///
    /// The walk returned at the first, so a request carrying both named one of
    /// them and an operator fixing it found the second waiting behind it. A
    /// `Cookie` field carries as many pairs as the store had for the host.
    #[test]
    fn every_cookie_the_request_sent_is_answered_for() {
        let rule = CookieDomainMatching;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx(
            "https://example.com/",
            Some("a=1; Domain=example.com"),
            Some(ts),
        );
        let mut prev2 = make_resp_tx(
            "https://example.com/",
            Some("b=2; Domain=example.com"),
            Some(ts + jiff::SignedDuration::from_secs(1)),
        );
        // The client sends what it holds; one leaving without it is a request
        // whose answer no store takes.
        prev2
            .request
            .headers
            .insert("cookie", hyper::header::HeaderValue::from_static("a=1"));
        let mut tx = make_tx_with_req("https://other.com/", Some("a=1; b=2"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![prev2, prev]);
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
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
    fn domain_mismatch_but_value_matches_valid_cookie_not_flagged() {
        let rule = CookieDomainMatching;
        let ts = jiff::Timestamp::now();
        let prev1 = make_resp_tx(
            "https://example.com/",
            Some("a=1; Domain=example.com"),
            Some(ts),
        );
        let prev2 = make_resp_tx(
            "https://other.com/",
            Some("a=1; Domain=other.com"),
            Some(ts + jiff::SignedDuration::from_secs(1)),
        );
        let mut tx = make_tx_with_req("https://other.com/", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![prev2, prev1]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        )
        .is_none());
    }

    #[test]
    fn host_only_cookie_to_subdomain_flagged() {
        // A cookie set with no Domain attribute is "host-only" (RFC 6265 §5.3);
        // §5.4 permits sending it only when the request-host is *identical* to
        // the cookie's domain, so a client presenting it to a subdomain is
        // misbehaving and must be flagged.
        let rule = CookieDomainMatching;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://example.com/", Some("a=1; Path=/"), Some(ts));
        let mut tx = make_tx_with_req("https://sub.example.com/", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        );
        assert!(
            v.is_some(),
            "host-only cookie sent to a subdomain should be flagged"
        );
        assert!(v.unwrap().message.contains("different domain"));
    }

    #[test]
    fn domain_scoped_cookie_allowed_to_subdomain() {
        // With an explicit Domain attribute the cookie is NOT host-only and
        // does domain-match subdomains (RFC 6265 §5.1.3); it must stay allowed.
        let rule = CookieDomainMatching;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx(
            "https://example.com/",
            Some("a=1; Domain=example.com; Path=/"),
            Some(ts),
        );
        let mut tx = make_tx_with_req("https://sub.example.com/", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        )
        .is_none());
    }

    #[test]
    /// The path half is `cookie_lifecycle`'s, and this rule stopped making it:
    /// that rule's history walk finds a `Set-Cookie` for this name whose domain
    /// matches and whose path does not, from the same reconstructed store, so
    /// the two were one defect reported twice.
    fn the_path_half_belongs_to_the_lifecycle_rule() {
        let rule = CookieDomainMatching;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://example.com/", Some("a=1; Path=/private"), Some(ts));
        let mut tx = make_tx_with_req("https://example.com/public", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        );
        assert!(v.is_none(), "{v:?}");

        // …and the rule that owns it still reports it, on the same fixture.
        let mut tx = make_tx_with_req("https://example.com/public", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let prev = make_resp_tx("https://example.com/", Some("a=1; Path=/private"), Some(ts));
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let found = crate::test_helpers::run_rule(
            &crate::rules::cookie_lifecycle::CookieLifecycle,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        )
        .expect("the lifecycle rule reports the path half");
        assert_eq!(found.violation, "cookie_scope_ignored");
    }

    #[test]
    fn no_cookie_header_ignored() {
        let rule = CookieDomainMatching;
        let tx = make_tx_with_req("https://example.com/", None);
        let history = crate::transaction_history::TransactionHistory::empty();
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        )
        .is_none());
    }

    #[test]
    fn unrelated_value_ignored() {
        // history has a cookie with same name but different value for another
        // domain; sending a different value should not trigger.
        let rule = CookieDomainMatching;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx(
            "https://example.com/",
            Some("a=1; Domain=example.com"),
            Some(ts),
        );
        let mut tx = make_tx_with_req("https://other.com/", Some("a=2"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        )
        .is_none());
    }

    #[test]
    fn http_scheme_valid_cookie() {
        // non-secure cookie should still be allowed over plain HTTP when domain/path match
        let rule = CookieDomainMatching;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("http://example.com/", Some("a=1; Path=/"), Some(ts));
        let mut tx = make_tx_with_req("http://example.com/foo", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        )
        .is_none());
    }

    #[test]
    fn secure_cookie_over_http_not_flagged() {
        // scheme logic should ensure secure cookies are simply ignored by this rule
        let rule = CookieDomainMatching;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx(
            "https://example.com/",
            Some("a=1; Secure; Path=/"),
            Some(ts),
        );
        let mut tx = make_tx_with_req("http://example.com/", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        )
        .is_none());
    }

    /// A `Set-Cookie` line holding an octet above %x7F still sets its cookie,
    /// since § 5.2 parses the line whatever its octets. The store used to skip
    /// it, so a cookie this host set on such a line and another host also set
    /// read as the other host's alone, and one only another host set, on such
    /// a line, was never there to be sent where it did not belong. `octet` is
    /// `e` for the ASCII control.
    #[rstest::rstest]
    #[case::set_here_too(0xE9, Some("pref=1; Path=/"), "https://example.com/", None)]
    #[case::set_there_only(0xE9, None, "https://other.test/", Some("cookie_scope_ignored"))]
    #[case::set_here_too_ascii(b'e', Some("pref=1; Path=/"), "https://example.com/", None)]
    #[case::set_there_only_ascii(b'e', None, "https://other.test/", Some("cookie_scope_ignored"))]
    fn a_latin1_octet_does_not_unset_the_cookie_its_line_sets(
        #[case] octet: u8,
        #[case] set_on_other_test: Option<&str>,
        #[case] line_host: &str,
        #[case] expected: Option<&str>,
    ) {
        let ts = jiff::Timestamp::now();
        let mut last = make_resp_tx(
            line_host,
            None,
            Some(ts + jiff::SignedDuration::from_secs(5)),
        );
        let mut line = b"pref=1; Path=/; X=caf".to_vec();
        line.push(octet);
        last.response.as_mut().unwrap().headers.append(
            "set-cookie",
            hyper::header::HeaderValue::from_bytes(&line).expect("obs-text is a field value"),
        );
        let mut history = vec![last];
        if let Some(earlier) = set_on_other_test {
            history.push(make_resp_tx("https://other.test/", Some(earlier), Some(ts)));
        }
        let mut tx = make_tx_with_req("https://example.com/", Some("pref=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(history);
        let v = crate::test_helpers::run_rule(
            &CookieDomainMatching,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        );
        assert_eq!(v.as_ref().map(|v| v.violation.as_str()), expected);
    }

    #[test]
    fn validate_rules_with_valid_config() {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "cookie_domain_matching");
        crate::rules::validate_rules(&cfg).unwrap();
    }

    /// **The scope this rule is wired to, asserted rather than assumed.**
    ///
    /// A domain mismatch is a comparison between the host that set the cookie
    /// and the host that received it, so the `Set-Cookie` and the `Cookie` are
    /// never at one origin — that is what makes it a mismatch. Paired with
    /// `ByResource` this rule was handed a history keyed on the exact request
    /// URI, in which the only `Set-Cookie` that can appear is one sent by a
    /// response to the very target now carrying the `Cookie`, and the store
    /// built from it is not a cookie store. Its own published example of the
    /// entry could not draw it.
    #[test]
    fn a_domain_mismatch_is_two_hosts_so_the_history_spans_them() {
        assert_eq!(
            crate::rules::query_type_for("cookie_domain_matching"),
            Some(crate::queries::QueryType::ByClient),
            "the host that set the cookie and the host that received it are two hosts, \
             so a history scoped to a resource or an origin cannot hold both"
        );
    }

    /// **A value is not an identity.** Two hosts can hold one pair, and a
    /// pair the request's own host set and then replaced or deleted is its own
    /// stale cookie, not the other host's. A pair only the other host ever set
    /// is still reported.
    #[rstest::rstest]
    #[case::replaced_here(&["b=en; Path=/", "b=fr; Path=/"], false)]
    #[case::deleted_here(&["b=en; Path=/", "b=; Max-Age=0; Path=/"], false)]
    #[case::never_set_here_with_this_value(&["b=fr; Path=/"], true)]
    #[case::never_set_here(&[], true)]
    fn a_pair_this_host_set_itself_is_not_another_hosts(
        #[case] here: &[&str],
        #[case] reported: bool,
    ) {
        let ts = jiff::Timestamp::now();
        let mut history = vec![make_resp_tx(
            "https://a.example/",
            Some("b=en; Path=/"),
            Some(ts),
        )];
        for (i, line) in here.iter().enumerate() {
            history.push(make_resp_tx(
                "https://b.example/",
                Some(line),
                Some(ts + jiff::SignedDuration::from_secs(1 + i as i64)),
            ));
        }
        history.reverse();
        let mut tx = make_tx_with_req("https://b.example/", Some("b=en"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let found = crate::test_helpers::run_rule_all(
            &CookieDomainMatching,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(history),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        );
        assert_eq!(!found.is_empty(), reported, "{found:?}");
    }

    /// **An answer still streaming may have handed the pair.** A user agent
    /// stores a cookie when the header section arrives, which the record
    /// bounds by the answer's departure and its stamp; a request leaving
    /// between the two may carry the pair this host's answer handed, and
    /// another host holding the same pair does not make it that host's. The
    /// control leaves before this host's answer's own request did.
    #[rstest::rstest]
    #[case::handed_mid_stream(3, false)]
    #[case::left_before_it(0, true)]
    fn a_pair_an_answer_still_streaming_handed_is_this_hosts(
        #[case] here_took_s: u64,
        #[case] reported: bool,
    ) {
        let ts = jiff::Timestamp::now();
        let there = make_resp_tx("https://a.example/", Some("b=en; Path=/"), Some(ts));
        let mut here = make_resp_tx(
            "https://b.example/",
            Some("b=en; Path=/"),
            Some(ts + jiff::SignedDuration::from_secs(2)),
        );
        here.timing.duration_ms = here_took_s * 1000;
        let mut tx = make_tx_with_req("https://b.example/", Some("b=en"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(3);
        tx.timing.duration_ms = 2000;
        let found = crate::test_helpers::run_rule_all(
            &CookieDomainMatching,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![here, there]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        );
        assert_eq!(!found.is_empty(), reported, "{found:?}");
    }

    /// **A value a script copied is not the cookie it was copied from.** A
    /// third party sets `uid` for its own domain and the page's host is sent
    /// the same value: by a client that sends Fetch metadata, or one that
    /// navigated before, that is the page's own copy, which a script wrote.
    /// A client nothing says runs script is still reported.
    #[rstest::rstest]
    #[case::fetch_metadata(Some(("sec-fetch-site", "same-origin")), None, false)]
    #[case::fetch_metadata_dest(Some(("sec-fetch-dest", "image")), None, false)]
    #[case::navigated_before(None, Some("navigate"), false)]
    #[case::navigated_before_with_a_parameter(None, Some("navigate;x=1"), false)]
    #[case::a_subresource_before(None, Some("no-cors"), true)]
    #[case::no_script(None, None, true)]
    fn a_value_a_script_copied_is_not_the_other_domains_cookie(
        #[case] metadata: Option<(&'static str, &str)>,
        #[case] earlier_mode: Option<&str>,
        #[case] reported: bool,
    ) {
        let ts = jiff::Timestamp::now();
        let mut history = vec![make_resp_tx(
            "https://sync.example/id",
            Some("uid=753e; Domain=sync.example; Path=/; Secure; SameSite=None"),
            Some(ts),
        )];
        if let Some(mode) = earlier_mode {
            let mut page = make_resp_tx(
                "https://news.example/",
                None,
                Some(ts - jiff::SignedDuration::from_secs(1)),
            );
            page.request.headers.insert(
                "sec-fetch-mode",
                hyper::header::HeaderValue::from_str(mode).unwrap(),
            );
            history.push(page);
        }
        let mut tx = make_tx_with_req("https://news.example/img", Some("uid=753e"));
        if let Some((name, value)) = metadata {
            tx.request
                .headers
                .insert(name, hyper::header::HeaderValue::from_str(value).unwrap());
        }
        tx.timestamp = ts + jiff::SignedDuration::from_secs(1);
        let found = crate::test_helpers::run_rule_all(
            &CookieDomainMatching,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(history),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        );
        assert_eq!(!found.is_empty(), reported, "{found:?}");
    }

    /// The property that assertion buys, at the rule rather than at the table:
    /// a cookie scoped to one host, sent to another, is reported.
    #[test]
    fn a_cookie_sent_to_a_host_its_domain_excludes_is_reported() {
        let rule = CookieDomainMatching;
        let mut prior = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("set-cookie", "sid=123; Domain=example.com")],
        );
        prior.request.uri = "http://example.com/".into();
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.uri = "http://other.com/".into();
        tx.request.headers.insert(
            hyper::header::COOKIE,
            hyper::header::HeaderValue::from_static("sid=123"),
        );
        prior.timestamp = tx.timestamp - jiff::SignedDuration::from_secs(1);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![prior]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        )
        .expect("a cookie whose Domain does not cover the request host is reported");
        assert_eq!(v.violation, "cookie_scope_ignored");
    }
    fn make_origin_form_tx(
        path: &str,
        host: Option<&str>,
        cookie: &str,
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.uri = path.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("cookie", cookie)]);
        if let Some(h) = host {
            tx.request
                .headers
                .insert("host", hyper::header::HeaderValue::from_str(h).unwrap());
        }
        tx
    }

    /// The host is in `Host` when the request-target is in origin-form, which
    /// is what §3.3 reconstructs and what that field exists for.
    ///
    /// Read from the target string alone the host was `""`, and `""`
    /// domain-matches nothing — so a client echoing a cookie the server had
    /// just set was told the cookie "was set for a different domain and should
    /// not be sent to host ''". That is the ordinary HTTP/1.1 exchange, and
    /// the empty name in the sentence was the tell.
    #[test]
    fn an_origin_form_target_is_judged_against_the_host_field() {
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://example.com/", Some("sid=abc; Path=/"), Some(ts));
        let mut tx = make_origin_form_tx("/account", Some("example.com"), "sid=abc");
        tx.timestamp = ts + jiff::SignedDuration::from_secs(1);
        let found = crate::test_helpers::run_rule_all(
            &CookieDomainMatching,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        );
        assert!(
            found.is_empty(),
            "a cookie echoed to the host that set it: {:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
    }

    /// And the finding this rule exists for still lands on the same shape, so
    /// the repair above is a host being read and not a rule being silenced.
    #[test]
    fn an_origin_form_target_still_reports_a_cookie_for_another_host() {
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://other.example/", Some("sid=abc; Path=/"), Some(ts));
        let mut tx = make_origin_form_tx("/account", Some("example.com"), "sid=abc");
        tx.timestamp = ts + jiff::SignedDuration::from_secs(1);
        let found = crate::test_helpers::run_rule_all(
            &CookieDomainMatching,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].violation, "cookie_scope_ignored");
        assert!(
            found[0].message.contains("example.com"),
            "the sentence names the host the request addressed: {}",
            found[0].message
        );
    }

    /// With neither source naming a host, the scope is unknown and there is
    /// nothing to judge. `""` was the third answer written as the second.
    #[test]
    fn an_origin_form_target_with_no_host_field_is_not_judged() {
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://other.example/", Some("sid=abc; Path=/"), Some(ts));
        let mut tx = make_origin_form_tx("/account", None, "sid=abc");
        tx.request.headers.remove("host");
        tx.timestamp = ts + jiff::SignedDuration::from_secs(1);
        let found = crate::test_helpers::run_rule_all(
            &CookieDomainMatching,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        );
        assert!(found.is_empty(), "{found:?}");
    }

    /// A `Secure` cookie on a target that states no scheme is not a `Secure`
    /// cookie in the clear: the walk keeps it, so the domain question is still
    /// asked of it.
    #[test]
    fn a_secure_cookie_is_still_walked_when_the_target_states_no_scheme() {
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx(
            "https://other.example/",
            Some("sid=abc; Secure; Path=/"),
            Some(ts),
        );
        let mut tx = make_origin_form_tx("/account", Some("example.com"), "sid=abc");
        tx.timestamp = ts + jiff::SignedDuration::from_secs(1);
        let found = crate::test_helpers::run_rule_all(
            &CookieDomainMatching,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_domain_matching"]),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].violation, "cookie_scope_ignored");
    }
}
