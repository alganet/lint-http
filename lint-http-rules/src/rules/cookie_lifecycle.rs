// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::request_target::{target_uri_host, ConnectionSecurity};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cookie::{
    COOKIE_SCOPE_IGNORED, COOKIE_SECURE_IGNORED, COOKIE_VALUE_CONFLICTING, RFC_6265_5_1_3,
    RFC_6265_5_3, RFC_6265_5_4,
};
use crate::violations::ViolationDef;

/// Path matching, which is where `path-matches` is defined for the algorithm
/// § 5.4 runs and for the store this rule keeps.
const RFC_6265_5_1_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6265",
    section: Some("5.1.4"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-5.1.4",
    note:
        "Paths and Path-Match — the comparison § 5.4's first step runs a request-uri's path through",
};

/// Three entries, and all three are the *user agent's* rather than the
/// server's — which is what makes them the first `cookie` entries about the
/// `Cookie` field instead of the `Set-Cookie` one.
///
/// § 5.4's algorithm decides which stored cookies a request may carry, and two
/// of these are cookies it excludes: one whose `Secure` attribute the scheme
/// contradicts, and one the store should not have offered at all. The third is
/// a value this exchange never set, which no sentence forbids and which the
/// entry marks as the heuristic it is.
static DECLARED: &[&ViolationDef] = &[
    &COOKIE_SECURE_IGNORED,
    &COOKIE_SCOPE_IGNORED,
    &COOKIE_VALUE_CONFLICTING,
];

/// Ensure cookies set via `Set-Cookie` are stored and sent correctly by the
/// client: expired cookies should not be included, updated cookies should
/// replace previous values, and secure cookies should not be leaked over HTTP.
///
/// This rule reconstructs a simple cookie store from the history of
/// `Set-Cookie` responses this client received from any origin, then compares that state with
/// the `Cookie` header on outgoing requests.
pub struct CookieLifecycle;

/// The request a cookie is being sent on, in the three terms a cookie is
/// matched against.
struct RequestScope {
    security: ConnectionSecurity,
    host: String,
    path: String,
}

impl RequestScope {
    /// `None` when nothing in the message names the host the request addressed.
    ///
    /// § 3.3 reconstructs that from the request-target *or* from `Host`, and
    /// an origin-form target with neither leaves it unknown. Every question
    /// below is asked of a cookie store keyed by host, so an unknown host is
    /// not a host that matches nothing — it is a scope this rule cannot judge.
    fn of(request_uri: &str, request_headers: &hyper::HeaderMap) -> Option<Self> {
        let host = target_uri_host(request_uri, request_headers)?;
        Some(Self {
            security: crate::helpers::cookie::retrieval_channel(request_uri, &host),
            host,
            path: crate::helpers::request_target::extract_path_from_request_target(request_uri)
                .unwrap_or_else(|| "/".into()),
        })
    }

    /// Whether a stored cookie would be sent on this request.
    // cite(RFC 6265 § 5.4): "The user agent MUST use an algorithm equivalent to the following algorithm to compute the "cookie-string" from a cookie store and a request-uri:"
    fn applies(&self, cookie: &crate::helpers::cookie::Cookie) -> bool {
        cookie.domain_matches(&self.host)
            && cookie.path_matches(&self.path)
            && cookie.channel_allows(self.security)
    }
}

/// Whether a cookie the client sent was ever set, and how closely.
enum PreviouslySet {
    /// Never seen set for this request's host — it may predate the capture,
    /// or a script may have written it.
    Never,
    /// Seen set for the host, but never for a path this request matches.
    ForAnotherPath,
    /// Seen set for host and path, so it was applicable once and is not now.
    AndApplicable,
}

/// Search the history for a `Set-Cookie` that would have put the cookie sent
/// as `name` and `value` in the store for this request.
///
/// **The value is part of the question.** A deletion, or a lifetime running
/// out, removes the cookie of its own name, domain and path (§ 5.3 step 11
/// matches all three), and a `Cookie` field states none but the name. The
/// value is what ties the cookie sent to one an answer set: a value no answer
/// wrote is a cookie whose domain and path no record shows -- a script wrote
/// it, or the client held it from before the capture -- so nothing says the
/// deletion covered it, or that its path is the one another cookie of the
/// name was set for. Asked of the name alone, a page's script writing a new
/// value of a cookie the server had just deleted was reported on every
/// request after as one the user agent failed to evict.
///
/// The history is walked in whatever order it comes in: `AndApplicable` ends
/// the walk wherever it is found, and `ForAnotherPath` is true of the whole
/// history or of none of it, so neither answer depends on the order.
fn previously_set(
    history: &crate::transaction_history::TransactionHistory,
    name: &str,
    value: &str,
    request: &RequestScope,
) -> PreviouslySet {
    let mut for_another_path = false;
    for (past, resp) in history.responses() {
        // As written, as the store is: a line skipped here is a cookie this
        // answers `Never` or `ForAnotherPath` about while the user agent set
        // it for this path.
        for line in crate::helpers::headers::field_lines_as_written(&resp.headers, "set-cookie") {
            let Some(cookie) = crate::helpers::cookie::parse_set_cookie(
                &line,
                &past.request.uri,
                &past.request.headers,
                past.timestamp,
            ) else {
                continue;
            };
            if cookie.name != name || cookie.value != value || !cookie.domain_matches(&request.host)
            {
                continue;
            }
            if cookie.path_matches(&request.path) {
                return PreviouslySet::AndApplicable;
            }
            for_another_path = true;
        }
    }
    if for_another_path {
        PreviouslySet::ForAnotherPath
    } else {
        PreviouslySet::Never
    }
}

impl CookieLifecycle {
    /// A cookie marked `Secure` is not sent over an insecure channel.
    ///
    /// The stored cookie is matched on name *and value*, not name alone: the
    /// `Cookie` header omits domain and path, so a name-only match would flag a
    /// legitimate non-secure cookie whenever a secure one shares its name. The
    /// stale-value check that follows catches the mismatches this misses.
    // cite(RFC 6265 § 4.1.2.5): "The Secure attribute limits the scope of the cookie to "secure" channels"
    fn secure_cookie_stayed_on_https(
        &self,
        live: &[crate::helpers::cookie::Cookie],
        request: &RequestScope,
        name: &str,
        value: &str,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        // Not `!= Secure`. A request-target in origin-form — the ordinary
        // HTTP/1.1 shape — states no scheme at all, and the connection that
        // would have supplied one is not in the capture. This entry accuses a
        // user agent of putting a value the server marked too sensitive for
        // clear text onto the wire in clear text, so it is reported only where
        // the target says the channel was unsecured.
        if !request.security.is_known_insecure() {
            return None;
        }
        let sent_a_secure_cookie = live.iter().any(|c| {
            c.name == name
                && c.value == value
                && c.secure
                && c.domain_matches(&request.host)
                && c.path_matches(&request.path)
        });
        if !sent_a_secure_cookie {
            return None;
        }
        Some(ctx.report_with(
            &COOKIE_SECURE_IGNORED,
            format!(
                "Secure {} sent over insecure transport; RFC 6265 \u{a7}5.4 excludes it from the cookie-string on a scheme that is not secure",
                if name.is_empty() {
                    format!("nameless cookie '{value}'")
                } else {
                    format!("cookie '{name}'")
                }
            ),
        ))
    }
}

impl RuleMeta for CookieLifecycle {
    fn id(&self) -> &'static str {
        "cookie_lifecycle"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Cookies sent by servers via the `Set-Cookie` header establish state that a client is expected to retain and present on subsequent requests. This rule reconstructs a simplistic cookie store from every response the client received and verifies that outgoing requests are consistent with that store.  It flags three broad classes of client misbehaviour:\n\n* Sending cookies after they have clearly expired or been removed.\n* Continuing to send an old value after a newer cookie with the same name/domain/path has been observed. Two cookies of one name at two paths, or at a host and its parent domain, are both sent (RFC 6265 §5.4), so a value either of them holds is not an old one.\n* Transmitting a cookie marked `Secure` over an insecure (HTTP) transport.  The rule only flags this if the actual name/value pair sent corresponds to a known secure cookie, which avoids false positives when a non‑secure cookie with the same name is used.  A request to the user agent's own machine — `localhost`, a name under it, or a loopback address — is not one: RFC 6265 §5.4 leaves a secure protocol \"as defined by the user agent\", and RFC 6265bis §5.8.3 says user agents count a connection secure \"if the host is trusted\", naming \"localhost\".\n\nThe store is the client's, not one origin's: a cookie is scoped by host and path and crosses schemes and ports (RFC 6265 §8.5), so a `Secure` cookie set over https and sent over http is seen whole, and the store's own domain, path and channel tests decide which cookies a request may carry. The check relies solely on the captured traffic for a given client; if a cookie appears in a request but the linter has never seen it set in the past, the rule assumes it pre‑dates the capture and does not complain. A cookie is the name *and* value sent: a value no `Set-Cookie` wrote is one a script wrote, or the client held from before, and a deletion of its name — which removes only the cookie of that name, domain and path — is not shown to have covered it.\n\n**The store is the one the request left with.** A browser has many requests in flight at once, and a response rotating or deleting a cookie reaches the store after the cookie-strings of requests already on the wire were computed (RFC 6265 §5.4 computes one \"from a cookie store and a request-uri\" as the request is made). An exchange is recorded once its response is in, and its duration runs from the request's departure, so the store a request is judged against holds only the answers that had arrived when it left, and a cookie's expiry is judged at that instant too: the old value in a request sent before the new one arrived is not a stale one. The duration is a whole number of milliseconds, truncated, so the departure is known to the millisecond: the store is the one at that millisecond's start, and an answer stamped inside it may have completed after the request left.\n\n**An answer to a request sent without credentials is not in the store.** Fetch stores a response's `Set-Cookie` only when its request included credentials, so a `fetch` omitting them, or a script loaded `crossorigin=\"anonymous\"`, re-sets nothing the user agent holds. The capture keeps one trace of that: a request with no `Cookie` field although the store held a `SameSite=None` cookie it would have carried from any site. A CORS-preflight request — `OPTIONS` carrying `Access-Control-Request-Method` — never includes credentials, so it is one whatever the store held. Such a request's answer is left out of the store, and the value the client goes on sending is not reported as stale."
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// Observes client request headers only; does not examine server
    /// behavior directly (other rules cover syntax).
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_6265_5_3, RFC_6265_5_4, RFC_6265_5_1_3, RFC_6265_5_1_4]
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "> GET /foo HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: session=abc; Max-Age=3600; Path=/\n\n> GET /bar HTTP/1.1\n> Host: example.com\n> Cookie: session=abc",
            },
            // **The secure cookie covers `/login` and the plain one `/`**, the
            // arrangement RFC 6265bis § 5.7's note allows: a cookie without
            // `Secure`, set over http, whose path path-matches a secure
            // cookie's of its name is ignored, so a plain `id` at `/foo` under a
            // secure one at `/` is never stored. And the secure one is set over
            // https, since one set over http is ignored outright.
            Example {
                compliance: Compliance::Compliant,
                label: Some("— different non-secure cookie over HTTP"),
                snippet: "> GET https://example.com/login HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: id=secure; Secure; Path=/login\n\n> GET http://example.com/ HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: id=plain; Path=/\n\n> GET http://example.com/login HTTP/1.1\n> Host: example.com\n> Cookie: id=plain           # only the non-secure value is sent over HTTP",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— one name at two paths, both sent"),
                snippet: "> GET /shop/ HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: id=cart; Path=/shop\n\n> GET / HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: id=site; Path=/\n\n> GET /shop/item HTTP/1.1\n> Host: example.com\n> Cookie: id=cart; id=site   # two cookies, longer path first; neither is stale",
            },
            // **The middle request carries no `Cookie` field, though the store
            // holds a `SameSite=None` cookie for its host**: it was made
            // without credentials (a `fetch` omitting them), and Fetch stores
            // no `Set-Cookie` from such an answer. So `k=1` is still what the
            // user agent holds, and sending it is not sending a stale value.
            Example {
                compliance: Compliance::Compliant,
                label: Some("— an answer to a request sent without credentials"),
                snippet: "> GET https://a.example.com/ HTTP/1.1\n> Host: a.example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: k=1; Domain=example.com; Path=/; Secure; SameSite=None\n\n> GET https://b.example.com/api HTTP/1.1\n> Host: b.example.com\n> Origin: https://www.example.org   # credentials omitted: no Cookie\n\n< HTTP/1.1 200 OK\n< Set-Cookie: k=2; Domain=example.com; Path=/; Secure; SameSite=None\n\n> GET https://a.example.com/next HTTP/1.1\n> Host: a.example.com\n> Cookie: k=1                 # the answer above was never stored",
            },
            // **The manifest request carries no `Cookie` field, though the
            // cookie the page set applies to it**: a page's web app manifest
            // is fetched with credentials omitted, from its own origin, and a
            // cookie naming no `SameSite` goes on every credentialed request
            // there with a safe method. So no `Set-Cookie` in its answer is
            // stored, and `id=1` is what the user agent still holds.
            Example {
                compliance: Compliance::Compliant,
                label: Some("— an answer to a page's manifest request"),
                snippet: "> GET https://www.example.com/ HTTP/1.1\n> Host: www.example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: id=1; Domain=example.com; Path=/; Secure; HttpOnly\n\n> GET https://www.example.com/manifest.json HTTP/1.1\n> Host: www.example.com\n> Sec-Fetch-Site: same-origin\n> Sec-Fetch-Dest: manifest     # credentials omitted: no Cookie\n\n< HTTP/1.1 200 OK\n< Set-Cookie: id=2; Domain=example.com; Path=/; Secure; HttpOnly\n\n> GET https://www.example.com/app.js HTTP/1.1\n> Host: www.example.com\n> Cookie: id=1                # the answer above was never stored",
            },
            // **The `OPTIONS` request is a CORS preflight**, and Fetch sends
            // no credentials on one: its `Cookie` field is absent whatever
            // the user agent holds, and no `Set-Cookie` in its answer is
            // stored. The held `k=1` is `Strict`, which a same-site request
            // with credentials would carry, so the absence alone would show
            // nothing; the preflight's own fields do.
            Example {
                compliance: Compliance::Compliant,
                label: Some("— an answer to a CORS preflight"),
                snippet: "> GET https://api.example.com/ HTTP/1.1\n> Host: api.example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: k=1; Domain=example.com; Path=/; Secure; SameSite=Strict\n\n> OPTIONS https://api.example.com/items HTTP/1.1\n> Host: api.example.com\n> Origin: https://www.example.com\n> Access-Control-Request-Method: PUT   # a preflight: never credentials\n\n< HTTP/1.1 204 No Content\n< Set-Cookie: k=2; Domain=example.com; Path=/; Secure; SameSite=Strict\n\n> PUT https://api.example.com/items HTTP/1.1\n> Host: api.example.com\n> Origin: https://www.example.com\n> Cookie: k=1                 # the preflight's answer was never stored",
            },
            // **The value sent is one no answer wrote**: the page's script
            // wrote `_ga` host-only, the server's deletion names
            // `Domain=example.com`, and § 5.3 removes only the cookie of the
            // deletion's own name, domain and path. A script writing a new
            // value once the old is gone is a cookie the capture never saw
            // set, as one held from before it is.
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a value a script wrote after the server's deletion"),
                snippet: "> GET https://www.example.com/ HTTP/1.1\n> Host: www.example.com\n> Cookie: _ga=1.1.17\n\n< HTTP/1.1 200 OK\n< Set-Cookie: _ga=; Domain=example.com; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT\n\n> GET https://www.example.com/app.js HTTP/1.1\n> Host: www.example.com\n> Cookie: _ga=1.1.18          # written by the page's script, not by an answer",
            },
            // **The delay is a comment line of its own, before the request.**
            // Written at the end of the `Cookie` line it named no delay the
            // example was judged with: the request came a second after a
            // one-second lifetime, and was expired only because the record's
            // departure was read as an instant.
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— expired cookie sent"),
                snippet: "> GET /foo HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: session=abc; Max-Age=1\n\n# five minutes later, the cookie long expired:\n> GET /bar HTTP/1.1\n> Host: example.com\n> Cookie: session=abc",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— stale value"),
                snippet: "> GET /foo HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: id=1; Path=/\n\n> GET /bar HTTP/1.1\n> Host: example.com\n> Cookie: id=1\n\n< HTTP/1.1 200 OK\n< Set-Cookie: id=2; Path=/\n\n> GET /baz HTTP/1.1\n> Host: example.com\n> Cookie: id=1               # old value should have been replaced",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— two cookies, two separate mistakes"),
                snippet: "> GET https://example.com/login HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: sid=abc; Secure; Path=/\n< Set-Cookie: theme=dark; Path=/\n\n> GET http://example.com/dashboard HTTP/1.1\n> Host: example.com\n> Cookie: sid=abc; theme=light   # a leaked Secure cookie and a stale value, reported separately",
            },
            // **The request-target is in absolute-form because the label says
            // "over HTTP" and only that form says so.** An origin-form target
            // carries a path and nothing else; the scheme of the target URI is
            // then the connection's, and a snippet has no connection. Written
            // in origin-form this example claimed a transport it did not show.
            //
            // **Set over https, sent over http**, because that is the leak: a
            // user agent ignores a `Secure` cookie a connection that is not
            // secure tries to set (RFC 6265bis § 5.7), so one set over http
            // cannot be in its store to leak. The two requests are two origins
            // and one host, which is why the store is the client's.
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— secure cookie over HTTP"),
                snippet: "> GET https://example.com/login HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: sid=123; Secure\n\n> GET http://example.com/dashboard HTTP/1.1\n> Host: example.com\n> Cookie: sid=123            # insecure transport",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a Secure cookie on a target that states no scheme"),
                snippet: "> GET https://example.com/login HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: sid=123; Secure\n\n> GET /dashboard HTTP/1.1\n> Host: example.com\n> Cookie: sid=123            # origin-form: the scheme is the connection's, not the target's",
            },
        ]
    }
}

impl Rule for CookieLifecycle {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Only requests that carry cookies say anything about the store.
        let sent = crate::helpers::cookie::pairs_sent(&tx.request.headers);
        if sent.is_empty() {
            return Vec::new();
        }

        let Some(request) = RequestScope::of(&tx.request.uri, &tx.request.headers) else {
            return Vec::new();
        };
        // The store as it stood when this request left: every answer that
        // arrived while it was on the wire came after its cookie-string was
        // computed, so neither the store nor the walk asking what was ever
        // set reads one. Expiry is judged at the same instant -- a cookie
        // whose lifetime ran out mid-flight was live when it was sent.
        // An answer still streaming may have handed its value already, and
        // two whose lifetimes overlapped have no order a record states; a
        // value either could have left the client holding is not one it
        // should have dropped, which is `may_hold`'s question, asked of every
        // answer and not only the complete ones.
        // The record puts the departure in a millisecond, and what the
        // request certainly left with is what had arrived by its start.
        let left = tx.departed_earliest();
        let handed = history;
        let history = &history.complete_by(left);
        let live = crate::helpers::cookie::build_cookie_store(history, left);
        let may_hold = |name: &str, value: &str| {
            crate::helpers::cookie::may_hold(handed, tx, name, value, |c| request.applies(c))
        };

        // The pair is the unit, not the request. § 4.2.1 writes the field as
        // `cookie-pair *( ";" SP cookie-pair )`, so the pairs share a line and
        // no comma separates them; each one is a cookie the user agent decided
        // to send on its own terms, and every sentence below names the cookie it
        // is about. A request carrying ten cookies of which three are stale is
        // three things for the operator to correct, so the walk states all three
        // rather than ending at the first.
        // cite(RFC 6265 § 4.2.1): "cookie-string = cookie-pair *( ";" SP cookie-pair )"
        let mut out = Vec::new();
        for (name, value) in sent {
            // Within one pair the checks stay a chain: a value that matched a
            // stored Secure cookie exactly is not also a value the store
            // replaced, and the two sentences would be one mistake described
            // twice.
            if let Some(v) = self.secure_cookie_stayed_on_https(&live, &request, &name, &value, ctx)
            {
                out.push(v);
                continue;
            }

            // Every stored cookie of this name the request applies to. § 5.4
            // puts each of them on the line, so two cookies of one name -- at
            // two paths, or at a host and its parent domain -- are both sent,
            // and a value either holds is one the exchange set. Compared with
            // the most specific alone, the second of the two was reported as a
            // stale value of the first. The order § 5.4 lists them in is the
            // order a finding names the stored values in.
            // cite(RFC 6265 § 5.4): "Let cookie-list be the set of cookies from the cookie store that meets all of the following requirements:"
            // cite(RFC 6265 § 5.4): "Cookies with longer paths are listed before cookies with shorter paths."
            let mut applicable: Vec<_> = live
                .iter()
                .filter(|c| request.applies(c) && c.name == name)
                .collect();

            if !applicable.is_empty() {
                if applicable.iter().all(|c| c.value != value) && !may_hold(&name, &value) {
                    // A stable sort, so equally specific cookies keep the
                    // order the store was built in.
                    applicable.sort_by_key(|c| std::cmp::Reverse((c.path.len(), c.domain.len())));
                    let stored = applicable
                        .iter()
                        .map(|c| format!("'{}'", c.value))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let what = if applicable.len() == 1 {
                        format!("does not match stored value {stored}")
                    } else {
                        format!("matches none of the stored values {stored}")
                    };
                    // Stale only if the store once held it. A value no answer
                    // set for this request is one a script wrote, or the
                    // client held from before the capture, and calling it old
                    // is the guess the entry declines to make.
                    let why = match previously_set(history, &name, &value, &request) {
                        PreviouslySet::AndApplicable => "likely stale",
                        _ => "and no observed answer set it for this request",
                    };
                    out.push(ctx.report_with(
                        &COOKIE_VALUE_CONFLICTING,
                        if name.is_empty() {
                            format!("Nameless cookie '{value}' {what}, {why}")
                        } else {
                            format!("Cookie '{name}' value '{value}' {what}, {why}")
                        },
                    ));
                }
                continue;
            }

            // Nothing live by that name. Why not? Not because an answer that
            // overlapped the one deleting it had set it again.
            if may_hold(&name, &value) {
                continue;
            }
            match previously_set(history, &name, &value, &request) {
                // It was live once and is not now, so the client is holding
                // a store the user agent was required to have emptied.
                // cite(RFC 6265 § 5.3): "The user agent MUST evict all expired cookies from the cookie store if, at any time, an expired cookie exists in the cookie store."
                PreviouslySet::AndApplicable => out.push(ctx.report_with(
                    &COOKIE_SCOPE_IGNORED,
                    format!(
                        "{} was previously set but is expired or removed and should not be sent; RFC 6265 \u{a7}5.3 has a user agent evict it from the store",
                        crate::helpers::cookie::sent_cookie(&name, &value)
                    ),
                )),
                PreviouslySet::ForAnotherPath => out.push(ctx.report_with(
                    &COOKIE_SCOPE_IGNORED,
                    format!(
                        "{} is not valid for path '{}' and should not be sent; RFC 6265 \u{a7}5.4 excludes a cookie whose path does not path-match the request",
                        crate::helpers::cookie::sent_cookie(&name, &value),
                        request.path
                    ),
                )),
                // The cookie may predate the capture, or a script wrote it;
                // assume it is legitimate.
                PreviouslySet::Never => {}
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CookieLifecycle;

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

    /// `tx` with the `Cookie` field its client sent: the cookies it held for
    /// the target. A request that left without them is one whose answer the
    /// store does not take.
    fn sending(
        mut tx: crate::http_transaction::HttpTransaction,
        cookie: &str,
    ) -> crate::http_transaction::HttpTransaction {
        tx.request.headers.insert(
            "cookie",
            hyper::header::HeaderValue::from_str(cookie).unwrap(),
        );
        tx
    }

    /// Every finding and the id it draws. All three are the *user agent's*
    /// rather than the server's, which is what makes them the first `cookie`
    /// entries about the `Cookie` field, and only the first of the three is
    /// something this proxy can be sure of.
    #[test]
    fn each_finding_names_its_entry() {
        let ts = jiff::Timestamp::now();
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]);
        let judge = |set_cookie: &str, set_on: &str, sent_on: &str, cookie: &str| {
            let prev = make_resp_tx(set_on, Some(set_cookie), Some(ts));
            let mut tx = make_tx_with_req(sent_on, Some(cookie));
            tx.timestamp = ts + jiff::SignedDuration::from_secs(1);
            crate::test_helpers::run_rule(
                &CookieLifecycle,
                &tx,
                &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
                &cfg,
            )
        };

        let found = judge(
            "a=1; Secure",
            "https://example.com/",
            "http://example.com/",
            "a=1",
        )
        .expect("a finding");
        assert_eq!(found.violation, "cookie_secure_ignored");

        let found = judge(
            "a=1; Path=/only",
            "https://example.com/only",
            "https://example.com/elsewhere",
            "a=1",
        )
        .expect("a finding");
        assert_eq!(found.violation, "cookie_scope_ignored");

        let found =
            judge("a=1", "https://example.com/", "https://example.com/", "a=2").expect("a finding");
        assert_eq!(found.violation, "cookie_value_conflicting");
    }

    #[test]
    fn no_violation_without_history() {
        let rule = CookieLifecycle;
        let tx = make_tx_with_req("https://example.com/", Some("foo=1"));
        let history = crate::transaction_history::TransactionHistory::empty();
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        )
        .is_none());
    }

    #[test]
    fn unrelated_cookie_ignored() {
        let rule = CookieLifecycle;
        let ts = jiff::Timestamp::now();
        // history contains a cookie named a
        let prev = make_resp_tx("https://example.com/", Some("a=1; Path=/"), Some(ts));
        let mut tx = make_tx_with_req("https://example.com/", Some("b=2"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(1);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        )
        .is_none());
    }

    /// A user agent counts its own machine a trusted host (RFC 6265bis
    /// § 5.8.3), so a `Secure` cookie sent back to it over `http` is the
    /// cookie-string § 5.4 builds there. A host that only contains the word is
    /// not that machine, and the cookie it leaks was set over `https`: one set
    /// over `http` to a host that is not trusted is a cookie § 5.7 has the user
    /// agent ignore, so it was never in the store to leak.
    #[rstest::rstest]
    #[case("http://localhost:3000/", "http://localhost:3000/", false)]
    #[case("http://127.0.0.1:8080/", "http://127.0.0.1:8080/", false)]
    #[case("http://[::1]:8080/", "http://[::1]:8080/", false)]
    #[case("https://mylocalhost/", "http://mylocalhost/", true)]
    #[case("https://example.com/", "http://example.com/", true)]
    #[case("http://example.com/", "http://example.com/", false)]
    fn a_secure_cookie_sent_to_the_user_agents_own_machine_stayed_secure(
        #[case] set_on: &str,
        #[case] origin: &str,
        #[case] reported: bool,
    ) {
        let rule = CookieLifecycle;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx(set_on, Some("a=1; Secure"), Some(ts));
        let mut tx = make_tx_with_req(origin, Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert_eq!(
            v.as_ref()
                .is_some_and(|v| v.violation == "cookie_secure_ignored"),
            reported,
            "{origin}: {v:?}"
        );
    }

    #[test]
    fn secure_cookie_over_https_ok() {
        let rule = CookieLifecycle;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://example.com/", Some("a=1; Secure"), Some(ts));
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn cookie_sent_within_lifetime() {
        let rule = CookieLifecycle;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://example.com/", Some("a=1; Max-Age=60"), Some(ts));
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(30);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        )
        .is_none());
    }

    #[test]
    fn expired_cookie_sent_flagged() {
        let rule = CookieLifecycle;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://example.com/", Some("a=1; Max-Age=1"), Some(ts));
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(5);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("expired or removed"));
    }

    #[test]
    fn stale_value_flagged() {
        let rule = CookieLifecycle;
        let ts = jiff::Timestamp::now();
        let prev1 = make_resp_tx("https://example.com/", Some("a=1; Max-Age=60"), Some(ts));
        let prev2 = sending(
            make_resp_tx(
                "https://example.com/",
                Some("a=2; Max-Age=60"),
                Some(ts + jiff::SignedDuration::from_secs(10)),
            ),
            "a=1",
        );
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(20);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![prev2, prev1]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("value"));
    }

    /// **An answer that arrived after the request left is not in its store.**
    /// A record is stamped once its response is in, and its duration runs
    /// from the request's departure, so a request taking fifteen seconds left
    /// before an answer stamped five seconds ahead of it. A browser has many
    /// requests in flight at once, and one response rotating or deleting a
    /// cookie reaches the store after the others' cookie-strings were
    /// computed; each control is the same exchange departing after it, and a
    /// lifetime that ran out mid-flight is judged at the same instant.
    #[rstest::rstest]
    #[case::replaced_in_flight("a=1; Path=/", "a=2; Path=/", 15, &[])]
    #[case::replaced_before_departure("a=1; Path=/", "a=2; Path=/", 5, &["cookie_value_conflicting"])]
    #[case::deleted_in_flight("a=1; Path=/", "a=; Max-Age=0; Path=/", 15, &[])]
    #[case::deleted_before_departure("a=1; Path=/", "a=; Max-Age=0; Path=/", 5, &["cookie_scope_ignored"])]
    #[case::expired_in_flight("a=1; Max-Age=12; Path=/", "b=1; Path=/", 15, &[])]
    #[case::expired_before_departure("a=1; Max-Age=12; Path=/", "b=1; Path=/", 5, &["cookie_scope_ignored"])]
    fn an_answer_that_arrived_after_the_request_left_is_not_in_its_store(
        #[case] first: &str,
        #[case] second: &str,
        #[case] duration_s: u64,
        #[case] expected: &[&str],
    ) {
        let ts = jiff::Timestamp::now();
        let prev1 = make_resp_tx("https://example.com/", Some(first), Some(ts));
        let prev2 = sending(
            make_resp_tx(
                "https://example.com/",
                Some(second),
                Some(ts + jiff::SignedDuration::from_secs(10)),
            ),
            "a=1",
        );
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(20);
        tx.timing.duration_ms = duration_s * 1000;
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![prev2, prev1]);
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]);
        let found = crate::test_helpers::run_rule_all(&CookieLifecycle, &tx, &history, &cfg);
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, expected);
    }

    /// **A departure is a millisecond, not an instant.** A record states its
    /// duration in whole milliseconds, truncated, so the request left within
    /// the millisecond before its stamp less the duration. An answer stamped
    /// inside that millisecond may have completed after the request left,
    /// and the old value it carried was the one held; each control's answer
    /// completed a millisecond before the departure could have begun.
    #[rstest::rstest]
    #[case::replaced_at_the_departure("a=2; Path=/", 0, &[])]
    #[case::replaced_inside_the_millisecond("a=2; Path=/", 500, &[])]
    #[case::replaced_a_millisecond_before("a=2; Path=/", 1000, &["cookie_value_conflicting"])]
    #[case::deleted_inside_the_millisecond("a=; Max-Age=0; Path=/", 500, &[])]
    #[case::deleted_a_millisecond_before("a=; Max-Age=0; Path=/", 1000, &["cookie_scope_ignored"])]
    fn an_answer_stamped_inside_the_departures_millisecond_is_not_certainly_held(
        #[case] second: &str,
        #[case] departed_after_us: i64,
        #[case] expected: &[&str],
    ) {
        let ts = jiff::Timestamp::now();
        let prev1 = make_resp_tx("https://example.com/", Some("a=1; Path=/"), Some(ts));
        let replaced = ts + jiff::SignedDuration::from_secs(10);
        let prev2 = sending(
            make_resp_tx("https://example.com/", Some(second), Some(replaced)),
            "a=1",
        );
        let mut tx = make_tx_with_req("https://example.com/", Some("a=1"));
        tx.timing.duration_ms = 5;
        tx.timestamp = replaced
            + jiff::SignedDuration::from_micros(departed_after_us)
            + jiff::SignedDuration::from_millis(5);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![prev2, prev1]);
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]);
        let found = crate::test_helpers::run_rule_all(&CookieLifecycle, &tx, &history, &cfg);
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, expected);
    }

    /// **An answer whose request may have left first may have handed the
    /// value.** Its record's duration names an instant half a millisecond
    /// after the judged request's, inside a millisecond that began before it;
    /// the control's begins a full millisecond after.
    #[rstest::rstest]
    #[case::left_in_the_same_millisecond(500, &[])]
    #[case::left_a_millisecond_after(1000, &["cookie_value_conflicting"])]
    fn an_answer_whose_request_may_have_left_first_may_have_handed_the_value(
        #[case] left_after_us: i64,
        #[case] expected: &[&str],
    ) {
        let ts = jiff::Timestamp::now();
        let prev1 = make_resp_tx("https://example.com/", Some("a=1; Path=/"), Some(ts));
        let mut tx = make_tx_with_req("https://example.com/", Some("a=2"));
        tx.timing.duration_ms = 5;
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        // Its request leaves after the judged one's record says that one
        // did, and its answer completes two milliseconds later, while the
        // judged request is still on the wire.
        let mut prev2 = sending(
            make_resp_tx(
                "https://example.com/",
                Some("a=2; Path=/"),
                Some(
                    tx.departed()
                        + jiff::SignedDuration::from_micros(left_after_us)
                        + jiff::SignedDuration::from_millis(2),
                ),
            ),
            "a=1",
        );
        prev2.timing.duration_ms = 2;
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![prev2, prev1]);
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]);
        let found = crate::test_helpers::run_rule_all(&CookieLifecycle, &tx, &history, &cfg);
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, expected);
    }

    /// **An answer still streaming when this request's record is written
    /// may have handed the value.** Its record completes after this one's,
    /// so it is in no recorded history; held in flight, its request left
    /// before this one's in the first case and after it in the control.
    #[rstest::rstest]
    #[case::left_before_and_still_streaming(15, &[])]
    #[case::left_after(5, &["cookie_value_conflicting"])]
    fn an_answer_still_streaming_may_have_handed_the_value(
        #[case] duration_s: i64,
        #[case] expected: &[&str],
    ) {
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://example.com/", Some("a=1; Path=/"), Some(ts));
        let mut tx = make_tx_with_req("https://example.com/", Some("a=2"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let mut streaming = make_resp_tx(
            "https://example.com/",
            Some("a=2; Path=/"),
            Some(ts + jiff::SignedDuration::from_secs(20)),
        );
        streaming.timing.duration_ms = (duration_s * 1000) as u64;
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev])
            .with_in_flight(vec![std::sync::Arc::new(streaming)]);
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]);
        let found = crate::test_helpers::run_rule_all(&CookieLifecycle, &tx, &history, &cfg);
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, expected);
    }

    /// **Answers whose lifetimes overlapped have no order.** A user agent
    /// stores a cookie when the header section arrives, which happened after
    /// the request left and by the stamp; two answers stamped ten seconds
    /// apart whose requests left fifteen seconds before each overlap, and
    /// either one's value may be the one the client read last. An answer
    /// whose request left before this one may have handed its value while
    /// its body was still streaming. Each control orders the same answers: the
    /// second request leaves after the first answer's stamp, or after the
    /// request being judged.
    #[rstest::rstest]
    #[case::rotated_concurrently("a=2; Path=/", (15, 15, 0), "a=1", &[])]
    #[case::rotated_in_order("a=2; Path=/", (0, 0, 0), "a=1", &["cookie_value_conflicting"])]
    #[case::rotated_mid_stream("a=2; Path=/", (0, 15, 15), "a=2", &[])]
    #[case::rotated_after_departure("a=2; Path=/", (0, 4, 15), "a=2", &["cookie_value_conflicting"])]
    #[case::deleted_concurrently("a=; Max-Age=0; Path=/", (15, 15, 0), "a=1", &[])]
    #[case::deleted_in_order("a=; Max-Age=0; Path=/", (0, 0, 0), "a=1", &["cookie_scope_ignored"])]
    fn answers_whose_lifetimes_overlapped_have_no_order(
        #[case] second: &str,
        #[case] durations_s: (u64, u64, u64),
        #[case] sent: &str,
        #[case] expected: &[&str],
    ) {
        let ts = jiff::Timestamp::now();
        let mut prev1 = make_resp_tx("https://example.com/", Some("a=1; Path=/"), Some(ts));
        prev1.timing.duration_ms = durations_s.0 * 1000;
        let mut prev2 = sending(
            make_resp_tx(
                "https://example.com/",
                Some(second),
                Some(ts + jiff::SignedDuration::from_secs(10)),
            ),
            "a=1",
        );
        prev2.timing.duration_ms = durations_s.1 * 1000;
        let mut tx = make_tx_with_req("https://example.com/", Some(sent));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(20);
        tx.timing.duration_ms = durations_s.2 * 1000;
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![prev2, prev1]);
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]);
        let found = crate::test_helpers::run_rule_all(&CookieLifecycle, &tx, &history, &cfg);
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, expected);
    }

    /// **A cookie no answer set is not one a deletion removed.** A deletion,
    /// or a lifetime running out, removes the cookie of its own name, domain
    /// and path, and the `Cookie` field states the name alone; a value no
    /// answer wrote is a cookie no record scopes -- a script's, or one held
    /// from before the capture -- however many namesakes the store knew.
    /// Each control sends the value an answer set.
    #[rstest::rstest]
    #[case::deleted_then_a_new_value(None, "a=; Max-Age=0; Path=/", "/", "a=2", &[])]
    #[case::deleted_then_an_unset_value(None, "a=; Max-Age=0; Path=/", "/", "a=1", &[])]
    #[case::deleted_then_the_value_set(Some("a=1; Path=/"), "a=; Max-Age=0; Path=/", "/", "a=1", &["cookie_scope_ignored"])]
    #[case::expired_then_another_value(Some("a=1; Max-Age=12; Path=/"), "b=1; Path=/", "/", "a=2", &[])]
    #[case::expired_then_the_value_set(Some("a=1; Max-Age=12; Path=/"), "b=1; Path=/", "/", "a=1", &["cookie_scope_ignored"])]
    #[case::other_path_an_unset_value(None, "a=1; Path=/x", "/", "a=2", &[])]
    #[case::other_path_the_value_set(None, "a=1; Path=/x", "/", "a=1", &["cookie_scope_ignored"])]
    fn a_cookie_no_answer_set_is_not_one_a_deletion_removed(
        #[case] first: Option<&str>,
        #[case] second: &str,
        #[case] path: &str,
        #[case] sent: &str,
        #[case] expected: &[&str],
    ) {
        let ts = jiff::Timestamp::now();
        let mut entries = vec![sending(
            make_resp_tx(
                "https://example.com/x/",
                Some(second),
                Some(ts + jiff::SignedDuration::from_secs(10)),
            ),
            "a=1",
        )];
        if let Some(first) = first {
            entries.push(make_resp_tx(
                "https://example.com/x/",
                Some(first),
                Some(ts),
            ));
        }
        let mut tx = make_tx_with_req(&format!("https://example.com{path}"), Some(sent));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(20);
        let history = crate::transaction_history::TransactionHistory::from_transactions(entries);
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]);
        let found = crate::test_helpers::run_rule_all(&CookieLifecycle, &tx, &history, &cfg);
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, expected);
    }

    /// **Two cookies of one name are both sent.** § 5.4 puts every stored
    /// cookie whose domain and path match on the line, so a name stored at two
    /// paths, or at a host and at its parent domain, comes back twice. Each
    /// value is one the exchange set; compared with the most specific cookie
    /// alone, the other was reported as its stale value. A value neither
    /// holds is still reported, naming both, most specific first.
    #[rstest::rstest]
    #[case::two_paths(
        ("http://example.com/x/a", "a=1; Path=/x"),
        ("http://example.com/b", "a=2; Path=/"),
        "http://example.com/x/c",
        "a=1; a=2",
        None
    )]
    #[case::the_shorter_path_alone(
        ("http://example.com/x/a", "a=1; Path=/x"),
        ("http://example.com/b", "a=2; Path=/"),
        "http://example.com/x/c",
        "a=2",
        None
    )]
    #[case::a_host_and_its_parent_domain(
        ("http://www.example.com/a", "a=1; Domain=example.com; Path=/"),
        ("http://www.example.com/b", "a=2; Path=/"),
        "http://www.example.com/c",
        "a=1; a=2",
        None
    )]
    #[case::a_value_neither_holds(
        ("http://example.com/x/a", "a=1; Path=/x"),
        ("http://example.com/b", "a=2; Path=/"),
        "http://example.com/x/c",
        "a=1; a=3",
        Some("Cookie 'a' value '3' matches none of the stored values '1', '2', and no observed answer set it for this request")
    )]
    #[case::a_value_the_store_once_held(
        ("http://example.com/x/a", "a=1; Path=/x"),
        ("http://example.com/b", "a=2; Path=/x"),
        "http://example.com/x/c",
        "a=1",
        Some("Cookie 'a' value '1' does not match stored value '2', likely stale")
    )]
    fn every_cookie_of_a_name_is_sent(
        #[case] first: (&str, &str),
        #[case] second: (&str, &str),
        #[case] uri: &str,
        #[case] cookie: &str,
        #[case] expected: Option<&str>,
    ) {
        let ts = jiff::Timestamp::now();
        let set1 = make_resp_tx(first.0, Some(first.1), Some(ts));
        let set2 = make_resp_tx(
            second.0,
            Some(second.1),
            Some(ts + jiff::SignedDuration::from_secs(1)),
        );
        let mut tx = make_tx_with_req(uri, Some(cookie));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![set2, set1]);
        let found = crate::test_helpers::run_rule_all(
            &CookieLifecycle,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        let messages: Vec<&str> = found.iter().map(|v| v.message.as_str()).collect();
        assert_eq!(
            messages,
            expected.into_iter().collect::<Vec<_>>(),
            "{cookie} at {uri}"
        );
    }

    /// **A nameless cookie is its own cookie in the store.** RFC 6265bis
    /// § 5.6 keeps `Set-Cookie: abc` as a cookie whose name is empty, beside
    /// an `abc=1` and not in place of it, and § 5.8.3 sends it as `abc`. Read
    /// as a cookie named `abc` with no value, it replaced `abc=1`, and the
    /// browser sending both was told its `abc=1` was stale. Two nameless
    /// cookies at one path are one cookie, the later replacing the earlier,
    /// and the finding names it by the value it carries. A stray `;` is no
    /// cookie at all.
    #[rstest::rstest]
    #[case::beside_a_named_cookie_of_its_value("abc=1; Path=/", "abc; Path=/", "abc=1; abc", None)]
    #[case::a_stray_semicolon("a=1; Path=/", "abc; Path=/", "a=1; abc; ", None)]
    #[case::replaced_by_the_next_nameless_cookie(
        "abc; Path=/",
        "def; Path=/",
        "abc",
        Some("Nameless cookie 'abc' does not match stored value 'def', likely stale")
    )]
    #[case::evicted(
        "abc; Path=/",
        "abc; Path=/; Max-Age=0",
        "abc",
        Some("Nameless cookie 'abc' was previously set but is expired or removed and should not be sent; RFC 6265 \u{a7}5.3 has a user agent evict it from the store")
    )]
    fn a_nameless_cookie_is_its_own_cookie(
        #[case] first: &str,
        #[case] second: &str,
        #[case] cookie: &str,
        #[case] expected: Option<&str>,
    ) {
        let ts = jiff::Timestamp::now();
        let set1 = make_resp_tx("http://example.com/a", Some(first), Some(ts));
        let held = first.split(';').next().unwrap();
        let set2 = sending(
            make_resp_tx(
                "http://example.com/b",
                Some(second),
                Some(ts + jiff::SignedDuration::from_secs(1)),
            ),
            held,
        );
        let mut tx = make_tx_with_req("http://example.com/c", Some(cookie));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![set2, set1]);
        let found = crate::test_helpers::run_rule_all(
            &CookieLifecycle,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        let messages: Vec<&str> = found.iter().map(|v| v.message.as_str()).collect();
        assert_eq!(
            messages,
            expected.into_iter().collect::<Vec<_>>(),
            "{cookie}"
        );
    }

    #[test]
    fn secure_cookie_over_http_flagged() {
        let rule = CookieLifecycle;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://example.com/", Some("a=1; Secure"), Some(ts));
        let mut tx = make_tx_with_req("http://example.com/", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("Secure cookie"));
    }

    /// **The scope this rule is wired to, asserted rather than assumed.** The
    /// test above hands the rule a history holding an `https` response and an
    /// `http` request, and the engine built no such history: scoped to the
    /// request's origin, the response that set the cookie was in another one,
    /// and the leak the entry names could not be reported.
    #[test]
    fn a_cookie_crosses_schemes_so_the_history_is_the_clients() {
        assert_eq!(
            crate::rules::query_type_for("cookie_lifecycle"),
            Some(crate::queries::QueryType::ByClient),
            "RFC 6265 § 8.5: a cookie does not isolate by scheme or port, so the \
             response that set it and the request carrying it may be two origins"
        );
    }

    #[test]
    fn secure_cookie_different_value_not_flagged_over_http() {
        // simulate a secure cookie stored for path=/ and a later non-secure
        // cookie with the same name but a different value and a more
        // specific path.  The client sends only the non-secure value over
        // plain HTTP; the rule should *not* report a secure-over-http
        // violation (the sent pair doesn't actually match the secure cookie).
        let rule = CookieLifecycle;
        let ts = jiff::Timestamp::now();
        let prev_secure = make_resp_tx(
            "https://example.com/",
            Some("a=1; Secure; Path=/"),
            Some(ts),
        );
        let prev_nonsecure = make_resp_tx(
            "https://example.com/specific",
            Some("a=2; Path=/specific"),
            Some(ts + jiff::SignedDuration::from_secs(1)),
        );
        let mut tx = make_tx_with_req("http://example.com/specific", Some("a=2"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            prev_nonsecure,
            prev_secure,
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert!(
            v.is_none(),
            "should not flag secure cookie if sent value is different"
        );
    }

    /// A `Set-Cookie` RFC 6265bis § 5.7 has the user agent ignore leaves the
    /// cookie it would have replaced in the store, so a client that goes on
    /// sending the old value is sending what it holds. These read as a stale
    /// value while the store kept every line it was handed.
    #[rstest::rstest]
    #[case::host_prefix_with_domain(
        "https://example.com/",
        "__Host-s=old; Secure; Path=/",
        "__Host-s=new; Secure; Path=/; Domain=example.com",
        "__Host-s=old"
    )]
    #[case::secure_prefix_without_secure(
        "https://example.com/",
        "__Secure-s=old; Secure",
        "__Secure-s=new",
        "__Secure-s=old"
    )]
    #[case::same_site_none_without_secure(
        "https://example.com/",
        "s=old; Secure; SameSite=None",
        "s=new; SameSite=None",
        "s=old"
    )]
    #[case::secure_over_http("http://example.com/", "s=old", "s=new; Secure", "s=old")]
    fn an_ignored_cookie_leaves_the_old_one_in_the_store(
        #[case] uri: &str,
        #[case] first: &str,
        #[case] ignored: &str,
        #[case] sent: &str,
    ) {
        let ts = jiff::Timestamp::now();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            make_resp_tx(
                uri,
                Some(ignored),
                Some(ts - jiff::SignedDuration::from_secs(1)),
            ),
            make_resp_tx(
                uri,
                Some(first),
                Some(ts - jiff::SignedDuration::from_secs(2)),
            ),
        ]);
        let mut tx = make_tx_with_req(uri, Some(sent));
        tx.timestamp = ts;
        let found = crate::test_helpers::run_rule_all(
            &CookieLifecycle,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert!(
            found.is_empty(),
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
    }

    #[test]
    fn path_mismatch_flagged() {
        let rule = CookieLifecycle;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://example.com/", Some("a=1; Path=/private"), Some(ts));
        let mut tx = make_tx_with_req("https://example.com/public", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("not valid for path"));
    }

    #[test]
    fn path_prefix_boundary_flagged() {
        // /foo should not match /foobar
        let rule = CookieLifecycle;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://example.com/", Some("a=1; Path=/foo"), Some(ts));
        let mut tx = make_tx_with_req("https://example.com/foobar", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("not valid for path"));
    }

    #[test]
    fn host_only_cookie_to_subdomain_not_stale_fp() {
        // Regression: a host-only cookie (no Domain attribute) set on
        // example.com must not be treated as applicable to sub.example.com.
        // A different value carried to the subdomain is another host's cookie,
        // not a stale one, so the rule must stay silent (RFC 6265 §5.4).
        let rule = CookieLifecycle;
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://example.com/", Some("a=1; Path=/"), Some(ts));
        let mut tx = make_tx_with_req("https://sub.example.com/", Some("a=2"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(
            crate::test_helpers::run_rule(
                &rule,
                &tx,
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
            )
            .is_none(),
            "host-only cookie must not be seen as applicable to a subdomain"
        );
    }

    #[test]
    fn domain_mismatch_ignored() {
        let rule = CookieLifecycle;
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
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        // request to other.com should not be influenced by cookie from example.com
        assert!(
            v.is_none(),
            "cookie from different domain should be ignored"
        );
    }

    /// Three pairs on one `Cookie` line, each defective in a different way, and
    /// each drawing its own entry. `cookie-string = cookie-pair *( ";" SP
    /// cookie-pair )` puts them on one line with no comma between them, so a
    /// reading that ends at the first pair it has something to say about tells
    /// an operator to fix one of three cookies and stay silent about the rest.
    #[test]
    fn every_defective_pair_is_reported() {
        let ts = jiff::Timestamp::now();
        let mut prev = make_resp_tx(
            "https://example.com/",
            Some("a=1; Secure; Path=/"),
            Some(ts),
        );
        for extra in ["b=1; Path=/", "c=1; Path=/private"] {
            prev.response.as_mut().unwrap().headers.append(
                "set-cookie",
                hyper::header::HeaderValue::from_str(extra).unwrap(),
            );
        }
        let mut tx = make_tx_with_req("http://example.com/public", Some("a=1; b=2; c=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let found = crate::test_helpers::run_rule_all(
            &CookieLifecycle,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "cookie_secure_ignored",
                "cookie_value_conflicting",
                "cookie_scope_ignored"
            ],
            "one finding per defective pair, in the order the pairs were sent"
        );
        // Each names the cookie it is about, which is what makes the pair the
        // unit rather than the request.
        assert!(found[0].message.contains("'a'"));
        assert!(found[1].message.contains("'b'"));
        assert!(found[2].message.contains("'c'"));
    }

    /// The other direction: pairs the store agrees with are walked past rather
    /// than ending the reading, so a defective pair behind two sound ones is
    /// still reported.
    #[test]
    fn sound_pairs_do_not_end_the_walk() {
        let ts = jiff::Timestamp::now();
        let mut prev = make_resp_tx("https://example.com/", Some("a=1; Path=/"), Some(ts));
        prev.response.as_mut().unwrap().headers.append(
            "set-cookie",
            hyper::header::HeaderValue::from_str("b=1; Path=/").unwrap(),
        );
        let mut tx = make_tx_with_req("https://example.com/public", Some("a=1; b=1; c=9"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![prev.clone()]);
        // `c` was never set at all, so it may predate the capture and is not a
        // finding; nothing is reported.
        assert!(crate::test_helpers::run_rule_all(
            &CookieLifecycle,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        )
        .is_empty());

        // Same two sound pairs, and a third the store says was replaced.
        let mut tx = make_tx_with_req("https://example.com/public", Some("a=1; b=2"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let found = crate::test_helpers::run_rule_all(
            &CookieLifecycle,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].violation, "cookie_value_conflicting");
        assert!(found[0].message.contains("'b'"));
    }

    /// One pair states one thing. `a=1` matches a stored `Secure` cookie
    /// exactly, and a *different* non-secure `a` is what the store would
    /// otherwise offer for this path — so both checks have something to say and
    /// the pair still draws one finding. The checks within a pair stay a chain;
    /// only the walk across pairs was ever the masking.
    #[test]
    fn one_pair_draws_one_finding() {
        let ts = jiff::Timestamp::now();
        let mut prev = make_resp_tx(
            "https://example.com/",
            Some("a=1; Secure; Path=/"),
            Some(ts),
        );
        prev.response.as_mut().unwrap().headers.append(
            "set-cookie",
            hyper::header::HeaderValue::from_str("a=2; Path=/public").unwrap(),
        );
        let mut tx = make_tx_with_req("http://example.com/public", Some("a=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let found = crate::test_helpers::run_rule_all(
            &CookieLifecycle,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].violation, "cookie_secure_ignored");
    }

    /// A `Set-Cookie` line holding an octet above %x7F still sets its cookie:
    /// § 5.2 parses the line whatever its octets. The store used to skip such a
    /// line, so the client sending the value it set was reported and the one
    /// sending the value it replaced was not. `octet` is `e` for the ASCII
    /// control, the same history with nothing refused.
    #[rstest::rstest]
    #[case::sends_the_new_value(0xE9, "id=2", None)]
    #[case::sends_the_old_value(0xE9, "id=1", Some("cookie_value_conflicting"))]
    #[case::sends_the_new_value_ascii(b'e', "id=2", None)]
    #[case::sends_the_old_value_ascii(b'e', "id=1", Some("cookie_value_conflicting"))]
    fn a_latin1_octet_does_not_unset_the_cookie_its_line_sets(
        #[case] octet: u8,
        #[case] sent: &str,
        #[case] expected: Option<&str>,
    ) {
        let ts = jiff::Timestamp::now();
        let first = make_resp_tx("https://example.com/", Some("id=1; Path=/"), Some(ts));
        let mut second = sending(
            make_resp_tx(
                "https://example.com/",
                None,
                Some(ts + jiff::SignedDuration::from_secs(10)),
            ),
            "id=1",
        );
        let mut line = b"id=2; Path=/; X=caf".to_vec();
        line.push(octet);
        second.response.as_mut().unwrap().headers.append(
            "set-cookie",
            hyper::header::HeaderValue::from_bytes(&line).expect("obs-text is a field value"),
        );
        let mut tx = make_tx_with_req("https://example.com/", Some(sent));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(20);
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![second, first]);
        let v = crate::test_helpers::run_rule(
            &CookieLifecycle,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert_eq!(v.as_ref().map(|v| v.violation.as_str()), expected, "{sent}");
    }

    /// The other half of the same skip: a cookie deleted and then set again on
    /// a line holding an octet above %x7F is live, and sending it is not
    /// sending an evicted cookie.
    #[rstest::rstest]
    #[case::latin1(0xE9)]
    #[case::ascii(b'e')]
    fn a_latin1_octet_does_not_leave_a_deleted_cookie_deleted(#[case] octet: u8) {
        let ts = jiff::Timestamp::now();
        let set = make_resp_tx("https://example.com/", Some("s=1; Path=/"), Some(ts));
        let deleted = make_resp_tx(
            "https://example.com/",
            Some("s=1; Path=/; Max-Age=0"),
            Some(ts + jiff::SignedDuration::from_secs(5)),
        );
        let mut set_again = make_resp_tx(
            "https://example.com/",
            None,
            Some(ts + jiff::SignedDuration::from_secs(10)),
        );
        let mut line = b"s=1; Path=/; X=caf".to_vec();
        line.push(octet);
        set_again.response.as_mut().unwrap().headers.append(
            "set-cookie",
            hyper::header::HeaderValue::from_bytes(&line).expect("obs-text is a field value"),
        );
        let mut tx = make_tx_with_req("https://example.com/", Some("s=1"));
        tx.timestamp = ts + jiff::SignedDuration::from_secs(20);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            set_again, deleted, set,
        ]);
        let v = crate::test_helpers::run_rule(
            &CookieLifecycle,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert!(v.is_none(), "{v:?}");
    }

    /// A value carrying an octet above %x7F is stored as written and sent back
    /// as written (§ 5.4), so the two compare equal; and a `Cookie` line holding
    /// one is read, so the pair beside it is judged. Both used to be skipped.
    #[rstest::rstest]
    #[case::the_value_it_set(b"city=caf\xE9".as_slice(), None)]
    #[case::another_spelling(b"city=cafe".as_slice(), Some("cookie_value_conflicting"))]
    #[case::a_stale_pair_beside_it(b"city=caf\xE9; id=1".as_slice(), Some("cookie_value_conflicting"))]
    fn a_latin1_value_is_compared_as_written(#[case] sent: &[u8], #[case] expected: Option<&str>) {
        let ts = jiff::Timestamp::now();
        let mut set = make_resp_tx("https://example.com/", Some("id=2; Path=/"), Some(ts));
        set.response.as_mut().unwrap().headers.append(
            "set-cookie",
            hyper::header::HeaderValue::from_bytes(b"city=caf\xE9; Path=/")
                .expect("obs-text is a field value"),
        );
        let mut tx = make_tx_with_req("https://example.com/", None);
        tx.request.headers.append(
            "cookie",
            hyper::header::HeaderValue::from_bytes(sent).expect("obs-text is a field value"),
        );
        tx.timestamp = ts + jiff::SignedDuration::from_secs(10);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![set]);
        let v = crate::test_helpers::run_rule(
            &CookieLifecycle,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert_eq!(v.as_ref().map(|v| v.violation.as_str()), expected);
    }

    #[test]
    fn validate_rules_with_valid_config() {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "cookie_lifecycle");
        crate::rules::validate_rules(&cfg).unwrap();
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

    /// The scope of an origin-form request is the `Host` field's, so the store
    /// has something to be compared against and this rule's questions are
    /// asked at all.
    ///
    /// Read from the target string alone the host was `""`, which
    /// domain-matches no stored cookie, so every one of the three entries went
    /// quiet on the ordinary HTTP/1.1 request rather than on a request whose
    /// scope was in doubt.
    #[test]
    fn an_origin_form_target_is_judged_against_the_host_field() {
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://example.com/", Some("sid=abc"), Some(ts));
        let mut tx = make_origin_form_tx("/account", Some("example.com"), "sid=stale");
        tx.timestamp = ts + jiff::SignedDuration::from_secs(1);
        let found = crate::test_helpers::run_rule_all(
            &CookieLifecycle,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].violation, "cookie_value_conflicting");
    }

    /// **A target that states no scheme is not a target that states an
    /// unsecured one**, and this entry says the value the server marked too
    /// sensitive for clear text went out in clear text.
    ///
    /// Reading the host out of `Host` is what puts a `Secure` cookie in front
    /// of this question in the first place, so the two halves of § 3.3's
    /// reconstruction have to be repaired together: with the host read and the
    /// scheme still guessed, every conforming HTTP/1.1 client echoing a
    /// `Secure` cookie over TLS would be accused here.
    #[test]
    fn a_secure_cookie_is_not_in_the_clear_because_the_target_states_no_scheme() {
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://example.com/", Some("sid=abc; Secure"), Some(ts));
        let mut tx = make_origin_form_tx("/account", Some("example.com"), "sid=abc");
        tx.timestamp = ts + jiff::SignedDuration::from_secs(1);
        let found = crate::test_helpers::run_rule_all(
            &CookieLifecycle,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert!(
            found.is_empty(),
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
    }

    /// The other direction: where the target does say the channel was
    /// unsecured, the entry still fires.
    #[test]
    fn a_secure_cookie_on_a_stated_http_target_is_still_reported() {
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://example.com/", Some("sid=abc; Secure"), Some(ts));
        let mut tx = make_origin_form_tx("/account", Some("example.com"), "sid=abc");
        tx.request.uri = "http://example.com/account".into();
        tx.timestamp = ts + jiff::SignedDuration::from_secs(1);
        let found = crate::test_helpers::run_rule_all(
            &CookieLifecycle,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].violation, "cookie_secure_ignored");
    }

    /// Nothing names the host, so nothing here is answerable.
    #[test]
    fn an_origin_form_target_with_no_host_field_is_not_judged() {
        let ts = jiff::Timestamp::now();
        let prev = make_resp_tx("https://example.com/", Some("sid=abc"), Some(ts));
        let mut tx = make_origin_form_tx("/account", None, "sid=stale");
        tx.request.headers.remove("host");
        tx.timestamp = ts + jiff::SignedDuration::from_secs(1);
        let found = crate::test_helpers::run_rule_all(
            &CookieLifecycle,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_lifecycle"]),
        );
        assert!(found.is_empty(), "{found:?}");
    }
}
