// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::digest_credentials::{
    DIGEST_CREDENTIALS_CHALLENGE_MISSING, DIGEST_CREDENTIALS_NC_INVALID,
    DIGEST_CREDENTIALS_NC_MALFORMED, DIGEST_CREDENTIALS_OPAQUE_CONFLICTING, RFC_7616_3_3,
    RFC_7616_3_4, RFC_7616_3_5,
};
use crate::violations::ViolationDef;

/// Four entries, all `digest_credentials`', and the ranking is what the rule's
/// one severity could not draw.
///
/// An `opaque` returned changed and an `opaque` not returned at all are one
/// entry, because § 3.4 says the value *must be* the one the challenge
/// supplied and both fail that equally; the count sent a second time and
/// the one that did not restart after a `stale` challenge are one for the same
/// kind of reason. Below all of them sits the nonce this observer never saw
/// offered, which is a heuristic and says so.
static DECLARED: &[&ViolationDef] = &[
    &DIGEST_CREDENTIALS_CHALLENGE_MISSING,
    &DIGEST_CREDENTIALS_OPAQUE_CONFLICTING,
    &DIGEST_CREDENTIALS_NC_MALFORMED,
    &DIGEST_CREDENTIALS_NC_INVALID,
];

/// Stateful tracking of Digest authentication nonce/opaque lifecycle.
///
/// "Digest" authentication uses a server-supplied `nonce` (and optional
/// `opaque`) and a client-supplied `nc` (nonce-count) to guard against replay.
/// RFC 7616 requires clients to never reuse the same nonce-count for a given
/// nonce, and servers to reject stale nonces (typically indicated by a
/// subsequent `WWW-Authenticate` challenge with `stale=true`).  The `opaque`
/// value, if present in the challenge, must be returned unchanged by the client.
///
/// This rule watches both sides of the transaction history (client requests and
/// server challenges) and flags the following mistakes:
///
/// * Authorization header using a nonce for which no previous challenge was
///   seen.
/// * Client sends a different `opaque` value than the challenge it answers.
/// * `nc` value already sent with the same nonce.
/// * When a challenge includes `stale=true` and the client switches to a new
///   nonce, the first request must reset `nc` to `00000001`.
///
/// Implementing this rule requires history spanning an entire origin (not just
/// the same resource) because nonces are shared across a protection space.  The
/// engine therefore queries transactions `ByOrigin` for this rule.
///
/// The challenge each credential is compared with is the one it answers
/// ([`digest_challenge_answered`](crate::helpers::answered_challenge::digest_challenge_answered)):
/// the newest for its realm, and within that the one for its algorithm. The
/// newest challenge of the origin was compared before, whatever its realm, and
/// its first Digest challenge whatever its algorithm, so an MD5 answer to
/// § 3.7's second challenge returned "the wrong opaque" and a wrong opaque
/// matching the first went unseen.
/// Every nonce-count (`nc`) already sent with `nonce` across history.
/// Extracted to keep the dispatcher flat.
///
/// The counts and not their maximum, because a count lower than one seen is
/// not a replay: a client numbering requests on two connections sends 1 and 2,
/// and the second can arrive first. Only a count seen again is what § 3.4 has
/// the server read as one.
fn counts_sent_with_nonce(
    history: &crate::transaction_history::TransactionHistory,
    nonce: &str,
    credentials: &crate::helpers::auth::AuthField,
) -> Vec<u64> {
    let mut counts = Vec::new();
    for prev in history.iter() {
        for hv3 in prev.request.headers.get_all(credentials.key).iter() {
            let val3 = crate::helpers::headers::field_line_as_written(hv3);
            let (scheme3, rest3) = crate::helpers::auth::split_scheme_and_tail(&val3);
            if !scheme3.eq_ignore_ascii_case("digest") {
                continue;
            }
            let rest3 = rest3.unwrap_or("");
            let (map3, _) = crate::helpers::auth::parse_auth_params(rest3);
            let Some(prev_nonce) = map3.get("nonce") else {
                continue;
            };
            if prev_nonce.trim_matches('"') != nonce {
                continue;
            }
            if let Some(prev_nc) = map3.get("nc") {
                if let Ok(prev_nc_val) = crate::helpers::auth::parse_nc_hex(prev_nc) {
                    counts.push(prev_nc_val);
                }
            }
        }
    }
    counts
}

pub struct DigestAuthNonceHandling;

impl RuleMeta for DigestAuthNonceHandling {
    fn id(&self) -> &'static str {
        "digest_auth_nonce_handling"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Digest authentication relies on a server-provided `nonce` value (and optionally `opaque`) and a client-maintained `nc` (nonce-count) counter to protect against replay attacks.  The client must never reuse a nonce-count for an already-seen nonce, and must return the `opaque` value verbatim.  When a server signals that a nonce is stale (`stale=true` in a subsequent challenge), the client is expected to start a new handshake with the fresh nonce, resetting the nonce-count to `00000001`.\n\nThis rule ensures that an observed stream of transactions follows these lifecycle expectations by tracking challenges and responses across an origin.\n\n**Both exchanges § 11 defines, and never across them.** RFC 7616 §3.8 puts Digest in the `Proxy-Authenticate`/`Proxy-Authorization` pair as well, so the same lifecycle is read there — but a `401`'s nonce and a `407`'s are separate: credentials answering one demand say nothing about the other, and a join that crossed them would read a conforming client as answering a challenge it never received."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_7616_3_3, RFC_7616_3_4, RFC_7616_3_5]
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
                label: Some("– basic progression"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n\n< 401 Unauthorized HTTP/1.1\n< WWW-Authenticate: Digest realm=\"r\", nonce=\"n1\", opaque=\"o\"\n\n> GET /resource HTTP/1.1\n> Host: example.com\n> Authorization: Digest username=\"u\", realm=\"r\", nonce=\"n1\", nc=00000001, uri=\"/resource\", response=\"...\", opaque=\"o\"\n\n< 200 OK HTTP/1.1\n\n> GET /other HTTP/1.1\n> Host: example.com\n> Authorization: Digest username=\"u\", realm=\"r\", nonce=\"n1\", nc=00000002, uri=\"/other\", response=\"...\", opaque=\"o\"",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("– answering the second of two challenges, and a challenge for another realm"),
                snippet: "< 401 Unauthorized HTTP/1.1\n< WWW-Authenticate: Digest realm=\"r\", algorithm=SHA-256, nonce=\"s\", opaque=\"os\"\n< WWW-Authenticate: Digest realm=\"r\", algorithm=MD5, nonce=\"m\", opaque=\"om\"\n\n> GET /resource HTTP/1.1\n> Host: example.com\n> Authorization: Digest username=\"u\", realm=\"r\", algorithm=MD5, nonce=\"m\", nc=00000001, uri=\"/resource\", response=\"...\", opaque=\"om\"\n\n< 401 Unauthorized HTTP/1.1\n< WWW-Authenticate: Digest realm=\"admin\", nonce=\"a\", opaque=\"oa\"\n\n> GET /other HTTP/1.1\n> Host: example.com\n> Authorization: Digest username=\"u\", realm=\"r\", algorithm=MD5, nonce=\"m\", nc=00000002, uri=\"/other\", response=\"...\", opaque=\"om\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("– missing challenge"),
                snippet: "> GET /resource HTTP/1.1\n> Host: example.com\n> Authorization: Digest username=\"u\", realm=\"r\", nonce=\"n1\", nc=00000001, uri=\"/resource\", response=\"...\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("– opaque mismatch"),
                snippet: "< 401 Unauthorized HTTP/1.1\n< WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", opaque=\"o\"\n\n> GET /resource HTTP/1.1\n> Host: example.com\n> Authorization: Digest username=\"u\", realm=\"r\", nonce=\"n\", nc=00000001, uri=\"/resource\", response=\"...\", opaque=\"bad\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("– nonce-count sent twice"),
                snippet: "< 401 Unauthorized HTTP/1.1\n< WWW-Authenticate: Digest realm=\"r\", nonce=\"n\"\n\n> GET /a HTTP/1.1\n> Host: example.com\n> Authorization: Digest username=\"u\", realm=\"r\", nonce=\"n\", nc=00000005, uri=\"/a\", response=\"...\"\n\n> GET /b HTTP/1.1\n> Host: example.com\n> Authorization: Digest username=\"u\", realm=\"r\", nonce=\"n\", nc=00000005, uri=\"/b\", response=\"...\"",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("– counts arriving out of order"),
                snippet: "< 401 Unauthorized HTTP/1.1\n< WWW-Authenticate: Digest realm=\"r\", nonce=\"n\"\n\n> GET /a HTTP/1.1\n> Host: example.com\n> Authorization: Digest username=\"u\", realm=\"r\", nonce=\"n\", nc=00000002, uri=\"/a\", response=\"...\"\n\n> GET /b HTTP/1.1\n> Host: example.com\n> Authorization: Digest username=\"u\", realm=\"r\", nonce=\"n\", nc=00000001, uri=\"/b\", response=\"...\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("– stale nonce but counter not reset"),
                snippet: "< 401 Unauthorized HTTP/1.1\n< WWW-Authenticate: Digest realm=\"r\", nonce=\"n2\", stale=true\n\n> GET /x HTTP/1.1\n> Host: example.com\n> Authorization: Digest username=\"u\", realm=\"r\", nonce=\"n2\", nc=00000005, uri=\"/x\", response=\"...\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("– the same nonce-count sent twice in the proxy exchange"),
                snippet: "< 407 Proxy Authentication Required HTTP/1.1\n< Proxy-Authenticate: Digest realm=\"r\", nonce=\"n\"\n\n> GET /a HTTP/1.1\n> Host: example.com\n> Proxy-Authorization: Digest username=\"u\", realm=\"r\", nonce=\"n\", nc=00000005, uri=\"/a\", response=\"...\"\n\n> GET /b HTTP/1.1\n> Host: example.com\n> Proxy-Authorization: Digest username=\"u\", realm=\"r\", nonce=\"n\", nc=00000005, uri=\"/b\", response=\"...\"",
            },
        ]
    }
}

impl Rule for DigestAuthNonceHandling {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Every claim here is about the client, so it reads only what could
        // have reached the client: an answer to a request that left after this
        // one is neither evidence nor a reason to lift it. A credential with a
        // challenge to answer is one that may have been handed one, a `401`
        // still streaming its body when the request left included; a
        // credential compared with *the* challenge it answers is compared
        // with one the client had certainly read. The counts it sent before
        // are the requests it had made, those still awaiting an answer
        // included.
        let handed = &history.handed_to(tx);
        let had = &history.complete_by(tx.departed_earliest());
        let history = &history.sent_before(tx);
        // One finding per credential line, never one per request. Each line
        // is joined to *its own* exchange's challenge: RFC 7616 § 3.8 puts the
        // scheme in the proxy pair as well, and § 11 makes the two exchanges
        // independent, so a nonce a proxy issued in a `407` was never offered
        // by the origin, and a defect in the credential answering one says
        // nothing about the credential answering the other. The body returned
        // at the first finding across both fields, so a request through an
        // authenticating proxy reported one of its two credentials.
        // cite(RFC 7616 § 3.3): "The nonce is opaque to the client."
        crate::helpers::auth::AUTH_EXCHANGES
            .iter()
            .flat_map(|e| {
                tx.request
                    .headers
                    .get_all(e.credentials.key)
                    .iter()
                    .map(move |hv| (e, hv))
            })
            .filter_map(|(exchange, hv)| {
                credential_finding(exchange, hv, [handed, had], history, ctx)
            })
            .collect()
    }
}

/// The one finding a Digest credential line draws against the challenge it
/// answers, or `None`. Single-finding: the checks are ranked, and the first
/// that fails is the one the sender fixes first.
fn credential_finding(
    exchange: &crate::helpers::auth::AuthExchange,
    hv: &hyper::header::HeaderValue,
    [handed, had]: [&crate::transaction_history::TransactionHistory; 2],
    history: &crate::transaction_history::TransactionHistory,
    ctx: &crate::rules::RuleContext<'_>,
) -> Option<Violation> {
    let shown = exchange.credentials.shown;
    // As written: a `username="caf<%xE9>"` is `obs-text` in a
    // quoted-string and no other rule's finding, and skipping the
    // line left its nonce, opaque and count unread.
    let s = crate::helpers::headers::field_line_as_written(hv);
    let (scheme, rest) = crate::helpers::auth::split_scheme_and_tail(&s);
    if !scheme.eq_ignore_ascii_case("digest") {
        return None;
    }
    let rest = rest.filter(|r| !r.is_empty())?;

    // A malformed member is `digest_auth_valid`'s finding. The
    // members that parse are still a nonce, an opaque and a count,
    // and what this rule asks of them is not about syntax, so a
    // bad member beside them is no reason to stop asking it.
    let (params, _) = crate::helpers::auth::parse_auth_params(rest);

    let nonce = params.get("nonce").map(|v| v.trim_matches('"').to_string());
    let opaque = params
        .get("opaque")
        .map(|v| v.trim_matches('"').to_string());
    let nc_str = params.get("nc").map(|v| v.as_str());

    let may_answer =
        crate::helpers::answered_challenge::digest_challenge_answered(handed, exchange, &params);
    // The newest challenge that may have reached the client is the one it
    // answers, and the checks below hold the credential to it only where the
    // client had certainly read it. Where a newer one was still arriving when
    // the request left, the client may be answering either.
    let answered = may_answer.clone().filter(|newest| {
        crate::helpers::answered_challenge::digest_challenge_answered(had, exchange, &params)
            .as_ref()
            == Some(newest)
    });
    let last_challenge_nonce = answered.as_ref().map(|c| &c.nonce);
    let last_challenge_opaque = answered.as_ref().and_then(|c| c.opaque.as_ref());
    let last_challenge_stale = answered.as_ref().and_then(|c| c.stale.clone());

    // 1. nonce must have been offered in a challenge for this realm
    if nonce.is_some() && may_answer.is_none() {
        let realm = params
            .get("realm")
            .map(|r| r.trim_matches('"'))
            .filter(|r| !r.is_empty())
            .map(|r| format!(" for realm \"{r}\""))
            .unwrap_or_default();
        return Some(ctx.report_with(
            &DIGEST_CREDENTIALS_CHALLENGE_MISSING,
            format!(
                "Digest {shown} used without a prior Digest {} challenge{realm}",
                exchange.challenge.shown
            ),
        ));
    }

    // 2. opaque must be echoed unchanged from the challenge (omitting it when
    //    the challenge supplied one is a mismatch too).
    // cite(RFC 7616 § 3.3): "A string of data, specified by the server, that SHOULD be returned by the client unchanged in the Authorization header field of subsequent requests"
    if let (Some(o), Some(expected)) = (opaque.as_ref(), last_challenge_opaque) {
        if o != expected {
            return Some(ctx.report_with(
                &DIGEST_CREDENTIALS_OPAQUE_CONFLICTING,
                format!("Digest {shown} returns opaque \"{o}\" where the challenge it answers supplied \"{expected}\""),
            ));
        }
    } else if opaque.is_none() && last_challenge_opaque.is_some() {
        // Challenge included opaque, but client omitted it
        return Some(ctx.report_with(
            &DIGEST_CREDENTIALS_OPAQUE_CONFLICTING,
            format!("Digest {shown} omits the opaque the challenge it answers supplied"),
        ));
    }

    // 3. nonce must correspond to the newest challenge for its realm.
    // `stale=true` does **not** relax this requirement; it only affects
    // the expected nonce-count reset behaviour which is checked later.
    if let (Some(n), Some(expected)) = (nonce.as_ref(), last_challenge_nonce) {
        if n != expected {
            return Some(ctx.report_with(
                &DIGEST_CREDENTIALS_CHALLENGE_MISSING,
                format!("Digest {shown} nonce \"{n}\" is not the \"{expected}\" of the newest challenge for its realm"),
            ));
        }
    }

    // 4. nonce-count progression and reset behavior
    if let Some(nc_val) = nc_str {
        let current_nc = match crate::helpers::auth::parse_nc_hex(nc_val) {
            Ok(v) => v,
            Err(msg) => {
                return Some(ctx.report_with(
                    &DIGEST_CREDENTIALS_NC_MALFORMED,
                    format!("Digest {shown} nonce-count: {msg}"),
                ));
            }
        };

        let seen = nonce
            .as_ref()
            .map(|n| counts_sent_with_nonce(history, n, &exchange.credentials))
            .unwrap_or_default();

        // A repeated count is the signature of a replay, which nc
        // exists to let the server detect. A lower one is not: the
        // order requests arrive in is not the order they were
        // numbered in.
        // cite(RFC 7616 § 3.4): "if the same nc value is seen twice, then the request is a replay."
        if seen.contains(&current_nc) {
            return Some(ctx.report_with(
                &DIGEST_CREDENTIALS_NC_INVALID,
                format!("Digest {shown} nonce-count {current_nc:08x} was already sent with this nonce, which RFC 7616 \u{a7}3.4 names as the signature of a replay"),
            ));
        }

        // When the challenge answered is stale, the client keeps the (new)
        // nonce but restarts the count, so the first request must carry nc=1.
        // stale is a case-insensitive flag, hence the eq_ignore_ascii_case.
        // cite(RFC 7616 § 3.3): "A case-insensitive flag indicating that the previous request from the client was rejected because the nonce value was stale."
        if last_challenge_stale
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("true"))
            && seen.is_empty()
            && current_nc != 1
        {
            return Some(ctx.report_with(&DIGEST_CREDENTIALS_NC_INVALID, format!("Digest {shown} answers a RFC 7616 \u{a7}3.3 stale challenge with a new nonce and nc={current_nc:08x}: the count is of requests sent with this nonce, so the first is 00000001")));
        }
    }
    None
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &DigestAuthNonceHandling;

#[cfg(test)]
mod tests {
    use super::*;

    fn tx_resp_with_challenge(challenge: &str) -> crate::http_transaction::HttpTransaction {
        crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", challenge)],
        )
    }

    /// Generate a random nonce string suitable for tests (32 hex digits) using
    /// a UUID v4.  This avoids hard-coded values and relies on an existing
    /// dependency (`uuid`).
    fn random_nonce() -> String {
        // `Uuid::new_v4()` produces 16 random bytes which we render as lowercase
        // hex without hyphens (32 chars).
        uuid::Uuid::new_v4().simple().to_string()
    }

    fn make_challenge(nonce: &str, opaque: Option<&str>, stale: Option<&str>) -> String {
        let mut v = format!("Digest realm=\"r\", nonce=\"{}\"", nonce);
        if let Some(o) = opaque {
            v.push_str(&format!(", opaque=\"{}\"", o));
        }
        if let Some(s) = stale {
            v.push_str(&format!(", stale={}", s));
        }
        v
    }

    fn make_auth(nonce: &str, nc: Option<&str>, opaque: Option<&str>) -> String {
        let mut v = format!(
            "Digest username=U, realm=\"r\", nonce=\"{}\", uri=/, response=d",
            nonce
        );
        if let Some(nc_val) = nc {
            v.push_str(&format!(", nc={}", nc_val));
        }
        if let Some(o) = opaque {
            v.push_str(&format!(", opaque=\"{}\"", o));
        }
        v
    }

    fn tx_req_with_auth(auth: &str) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("authorization", auth)]);
        tx
    }

    /// **The proxy exchange has the same lifecycle, and the two never cross.**
    ///
    /// RFC 7616 § 3.8 puts Digest in the `Proxy-Authenticate` /
    /// `Proxy-Authorization` pair too, and nothing read it: a client repeating
    /// a nonce-count against a proxy's nonce drew nothing, where the identical
    /// sequence against an origin's is a finding.
    ///
    /// The last two rows are the half a careless reader gets wrong. A `401`'s
    /// nonce is not a `407`'s, so a `Proxy-Authorization` echoing a nonce only
    /// the origin ever offered has no challenge behind it and a credential
    /// answering the exchange it was actually offered is conforming — a search
    /// that took either challenge would call the first correct and the second a
    /// replay.
    #[test]
    /// A count sent on a request still awaiting its answer was sent: the
    /// second of two overlapping requests repeating it is a replay, though
    /// the first is answered last and is in no recorded history yet. The
    /// first is not judged a replay of the second, which left after it.
    fn a_count_sent_on_a_request_still_in_flight_was_sent() {
        use crate::transaction_history::TransactionHistory;
        use std::sync::Arc;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "digest_auth_nonce_handling",
        ]);
        let nonce = random_nonce();
        let at = jiff::Timestamp::now();
        let mut challenge = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[(
                "www-authenticate",
                make_challenge(&nonce, None, None).as_str(),
            )],
        );
        challenge.timestamp = at - jiff::SignedDuration::from_secs(10);
        challenge.timing.duration_ms = 0;
        // Leaves at `at + left` and is answered at `at + answered`.
        let credential = |left: i64, answered: i64| {
            let mut tx = crate::test_helpers::make_test_transaction();
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
                "authorization",
                make_auth(&nonce, Some("00000001"), None).as_str(),
            )]);
            tx.timestamp = at + jiff::SignedDuration::from_secs(answered);
            tx.timing.duration_ms = u64::try_from((answered - left) * 1000).unwrap();
            tx
        };
        let (first, second) = (credential(1, 5), credential(2, 3));

        let held = TransactionHistory::from_transactions(vec![challenge.clone()])
            .with_in_flight(vec![Arc::new(first.clone())]);
        let replay = crate::test_helpers::run_rule(&DigestAuthNonceHandling, &second, &held, &cfg)
            .expect("a count sent on a request in flight is a count seen");
        assert_eq!(replay.violation, "digest_credentials_nc_invalid");

        let recorded = TransactionHistory::from_transactions(vec![second, challenge]);
        assert!(
            crate::test_helpers::run_rule(&DigestAuthNonceHandling, &first, &recorded, &cfg)
                .is_none(),
            "the request that left first replays nothing"
        );
    }

    #[test]
    fn each_exchange_has_its_own_challenge() {
        use crate::transaction_history::TransactionHistory;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "digest_auth_nonce_handling",
        ]);
        let nonce = random_nonce();

        let challenge = |status: u16, key: &str| {
            crate::test_helpers::make_test_transaction_with_response(
                status,
                &[(key, make_challenge(&nonce, None, None).as_str())],
            )
        };
        let credential = |key: &str, nc: &str| {
            let mut tx = crate::test_helpers::make_test_transaction();
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
                key,
                make_auth(&nonce, Some(nc), None).as_str(),
            )]);
            tx
        };
        // Written in the order the exchange happened and handed over newest
        // first, which is the invariant `TransactionHistory` asserts.
        let judge = |mut history: Vec<crate::http_transaction::HttpTransaction>, tx| {
            history.reverse();
            crate::test_helpers::run_rule(
                &DigestAuthNonceHandling,
                &tx,
                &TransactionHistory::from_transactions(history),
                &cfg,
            )
        };

        let replay = judge(
            vec![
                challenge(407, "proxy-authenticate"),
                credential("proxy-authorization", "00000005"),
            ],
            credential("proxy-authorization", "00000005"),
        )
        .expect("a repeated nonce-count is a replay in either exchange");
        assert_eq!(replay.violation, "digest_credentials_nc_invalid");
        assert!(
            replay.message.contains("Proxy-Authorization"),
            "the finding says {:?} and does not name the field it read",
            replay.message
        );

        let crossed = judge(
            vec![challenge(401, "www-authenticate")],
            credential("proxy-authorization", "00000001"),
        )
        .expect("an origin's challenge does not answer a proxy's credentials");
        assert_eq!(crossed.violation, "digest_credentials_challenge_missing");

        assert!(
            judge(
                vec![
                    challenge(401, "www-authenticate"),
                    challenge(407, "proxy-authenticate"),
                ],
                credential("proxy-authorization", "00000001"),
            )
            .is_none(),
            "credentials answering the challenge they were offered are conforming",
        );
    }

    /// Every finding this rule makes and the id it draws. The two `opaque`
    /// rows and the two `nc` rows are the commit's argument: § 3.4 says the
    /// `opaque` must *be* the challenge's, which an omission fails as squarely
    /// as a change, and a count sent twice and one that did not
    /// restart are both the count not being the number the exchange calls for.
    #[test]
    fn each_finding_names_its_entry() {
        use crate::transaction_history::TransactionHistory;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "digest_auth_nonce_handling",
        ]);
        let nonce = random_nonce();
        let other = random_nonce();

        let judge = |history: Vec<crate::http_transaction::HttpTransaction>, auth: &str| {
            crate::test_helpers::run_rule(
                &DigestAuthNonceHandling,
                &tx_req_with_auth(auth),
                &TransactionHistory::from_transactions(history),
                &cfg,
            )
        };

        // No challenge at all, and a challenge naming a different nonce: one
        // claim, one id — this exchange cannot account for the nonce.
        for history in [
            vec![],
            vec![tx_resp_with_challenge(&make_challenge(&other, None, None))],
        ] {
            let found =
                judge(history, &make_auth(&nonce, Some("00000001"), None)).expect("a finding");
            assert_eq!(found.violation, "digest_credentials_challenge_missing");
        }

        // An opaque changed, and an opaque dropped.
        let challenge = vec![tx_resp_with_challenge(&make_challenge(
            &nonce,
            Some("o"),
            None,
        ))];
        for auth in [
            make_auth(&nonce, Some("00000001"), Some("other")),
            make_auth(&nonce, Some("00000001"), None),
        ] {
            let found = judge(challenge.clone(), &auth).expect("a finding");
            assert_eq!(found.violation, "digest_credentials_opaque_conflicting");
        }

        // A count that is not eight hexadecimal digits.
        let challenge = vec![tx_resp_with_challenge(&make_challenge(&nonce, None, None))];
        let found = judge(challenge, &make_auth(&nonce, Some("1"), None)).expect("a finding");
        assert_eq!(found.violation, "digest_credentials_nc_malformed");

        // A count that did not restart after a stale challenge.
        let stale = vec![tx_resp_with_challenge(&make_challenge(
            &nonce,
            None,
            Some("true"),
        ))];
        let found = judge(stale, &make_auth(&nonce, Some("00000004"), None)).expect("a finding");
        assert_eq!(found.violation, "digest_credentials_nc_invalid");
    }

    #[test]
    fn no_challenge_before_auth_is_reported() {
        let nonce1 = random_nonce();
        let tx = tx_req_with_auth(&make_auth(&nonce1, Some("00000001"), None));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_some());
        assert!(v
            .unwrap()
            .message
            .contains("used without a prior Digest WWW-Authenticate challenge"));
    }

    /// A line holding an octet above %x7F is read, since a quoted-string may
    /// carry one as `obs-text`. Each of the three lines this rule reads used to
    /// be skipped when `to_str` refused it.
    ///
    /// The challenge: a Digest challenge beside a Basic one whose realm is
    /// Latin-1 was never seen, and credentials answering its nonce were
    /// reported as having no challenge before them. The credentials, now and
    /// earlier: a Latin-1 `username` left the nonce-count unread, so a replay
    /// drew nothing.
    #[test]
    fn a_latin1_octet_in_a_quoted_string_hides_no_line() {
        use hyper::header::HeaderValue;
        let config = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "digest_auth_nonce_handling",
        ]);
        let nonce = random_nonce();

        let mut challenge = crate::test_helpers::make_test_transaction_with_response(401, &[]);
        challenge
            .response
            .as_mut()
            .expect("a response")
            .headers
            .insert(
                "www-authenticate",
                HeaderValue::from_bytes(
                    format!(
                        "Basic realm=\"caf\u{e9}\", {}",
                        make_challenge(&nonce, None, None)
                    )
                    .chars()
                    .map(|c| c as u8)
                    .collect::<Vec<u8>>()
                    .as_slice(),
                )
                .expect("obs-text is a field value"),
            );
        let history =
            crate::transaction_history::TransactionHistory::from_transactions(vec![challenge]);
        let answer = tx_req_with_auth(&make_auth(&nonce, Some("00000001"), None));
        let v = crate::test_helpers::run_rule(&DigestAuthNonceHandling, &answer, &history, &config);
        assert!(v.is_none(), "{v:?}");

        let latin1_auth = |nc: &str| {
            let mut tx = crate::test_helpers::make_test_transaction();
            let value =
                make_auth(&nonce, Some(nc), None).replace("username=U", "username=\"caf\u{e9}\"");
            tx.request.headers.insert(
                "authorization",
                HeaderValue::from_bytes(&value.chars().map(|c| c as u8).collect::<Vec<u8>>())
                    .expect("obs-text is a field value"),
            );
            tx
        };
        let offered = tx_resp_with_challenge(&make_challenge(&nonce, None, None));
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            latin1_auth("00000001"),
            offered,
        ]);
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &latin1_auth("00000001"),
            &history,
            &config,
        )
        .expect("a replayed count");
        assert_eq!(v.violation, "digest_credentials_nc_invalid");
    }

    #[test]
    fn opaque_mismatch() {
        let nonce1 = random_nonce();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            tx_resp_with_challenge(&make_challenge(&nonce1, Some("o1"), None)),
        ]);
        let tx = tx_req_with_auth(&make_auth(&nonce1, Some("00000001"), Some("o2")));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_some());
        assert!(v
            .unwrap()
            .message
            .contains("where the challenge it answers supplied"));
    }

    #[test]
    fn missing_opaque_reports() {
        let nonce1 = random_nonce();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            tx_resp_with_challenge(&make_challenge(&nonce1, Some("o1"), None)),
        ]);
        let tx = tx_req_with_auth(&make_auth(&nonce1, Some("00000001"), None));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("omits the opaque"));
    }

    #[test]
    fn non_digest_auth_header_ignored() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("authorization", "Basic abc")]);
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn digest_without_nonce_is_ignored() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "authorization",
            "Digest realm=\"r\"",
        )]);
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn parse_error_in_auth_is_ignored() {
        let mut tx = crate::test_helpers::make_test_transaction();
        // malformed auth-param list will make parse_auth_params return Err
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "authorization",
            "Digest bogus=\"x\", =bad",
        )]);
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_none());
    }

    /// § 3.4's replay is a count *seen twice*. A count lower than one already
    /// seen was reported as one, and it is what two requests numbered on two
    /// connections look like when the second arrives first.
    #[rstest::rstest]
    #[case::repeated("00000005", "00000005", true)]
    #[case::repeated_among_others("00000003", "00000003", true)]
    #[case::lower("00000005", "00000004", false)]
    #[case::higher("00000005", "00000006", false)]
    fn only_a_count_seen_twice_is_a_replay(
        #[case] earlier: &str,
        #[case] now: &str,
        #[case] replay: bool,
    ) {
        let nonce1 = random_nonce();
        // The challenge first, then the earlier requests, built in that order
        // and handed over newest first; `00000002` beside the earlier count
        // makes the repeat one of several and not always the highest.
        let mut run = vec![
            tx_resp_with_challenge(&make_challenge(&nonce1, None, None)),
            tx_req_with_auth(&make_auth(&nonce1, Some(earlier), None)),
            tx_req_with_auth(&make_auth(&nonce1, Some("00000002"), None)),
        ];
        run.reverse();
        let history = crate::transaction_history::TransactionHistory::from_transactions(run);
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx_req_with_auth(&make_auth(&nonce1, Some(now), None)),
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        if replay {
            let v = v.expect("a count seen twice is a replay");
            assert_eq!(v.violation, "digest_credentials_nc_invalid");
            assert!(
                v.message
                    .contains(&format!("nonce-count {now} was already sent")),
                "{}",
                v.message
            );
        } else {
            assert!(v.is_none(), "{v:?}");
        }
    }

    #[test]
    fn new_nonce_after_stale_must_reset_nc() {
        let nonce = random_nonce();
        // challenge with stale=true provides a new nonce value, which the client
        // must then reuse but reset nc to 1
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            tx_resp_with_challenge(&make_challenge(&nonce, None, Some("true"))),
        ]);
        // client correctly uses same nonce but wrong nc
        let tx = tx_req_with_auth(&make_auth(&nonce, Some("00000005"), None));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("so the first is 00000001"));
    }

    #[test]
    fn valid_sequence_passes() {
        let nonce1 = random_nonce();
        // build history with challenge first then the request so timestamps
        // increase and the list is newest-first.
        let prev_challenge = tx_resp_with_challenge(&make_challenge(&nonce1, Some("o1"), None));
        let prev_request = tx_req_with_auth(&make_auth(&nonce1, Some("00000001"), Some("o1")));
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            prev_request,
            prev_challenge,
        ]);
        let tx = tx_req_with_auth(&make_auth(&nonce1, Some("00000002"), Some("o1")));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn nonce_mismatch_without_stale_reports() {
        let nonce1 = random_nonce();
        let nonce2 = random_nonce();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            tx_resp_with_challenge(&make_challenge(&nonce1, None, None)),
        ]);
        let tx = tx_req_with_auth(&make_auth(&nonce2, Some("00000001"), None));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_some());
        assert!(v
            .unwrap()
            .message
            .contains("of the newest challenge for its realm"));
    }

    #[test]
    fn missing_opaque_reports_violation() {
        let nonce1 = random_nonce();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            tx_resp_with_challenge(&make_challenge(&nonce1, Some("o123"), None)),
        ]);
        // request omits opaque entirely
        let tx = tx_req_with_auth(&make_auth(&nonce1, Some("00000001"), None));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("omits the opaque"));
    }

    #[test]
    fn stale_challenge_with_wrong_nonce_reports() {
        let nonce1 = random_nonce();
        let nonce2 = random_nonce();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            tx_resp_with_challenge(&make_challenge(&nonce1, None, Some("true"))),
        ]);
        // client uses different nonce entirely
        let tx = tx_req_with_auth(&make_auth(&nonce2, Some("00000001"), None));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_some());
        assert!(v
            .unwrap()
            .message
            .contains("of the newest challenge for its realm"));
    }

    #[test]
    fn request_without_nc_is_allowed() {
        let nonce1 = random_nonce();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            tx_resp_with_challenge(&make_challenge(&nonce1, None, None)),
        ]);
        let tx = tx_req_with_auth(&make_auth(&nonce1, None, None));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn invalid_nc_value_reports() {
        let nonce1 = random_nonce();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            tx_resp_with_challenge(&make_challenge(&nonce1, None, None)),
        ]);
        let tx = tx_req_with_auth(&make_auth(&nonce1, Some("GARBAGE"), None));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("is not a hexadecimal digit"));
    }

    /// The challenge compared is the one the credential answers. RFC 7616
    /// § 3.7 has a server offer one challenge per algorithm, most preferred
    /// first, and RFC 9110 § 11.5 lets an origin challenge for several realms;
    /// the newest challenge's first Digest member was compared whatever its
    /// realm or algorithm, so an MD5 answer to the second challenge, and a
    /// credential for a realm another challenge followed, drew
    /// `digest_credentials_opaque_conflicting` -- and an MD5 answer carrying
    /// the first challenge's opaque drew nothing.
    #[rstest::rstest]
    #[case::second_algorithm(
        &["Digest realm=\"r\", algorithm=SHA-256, nonce=\"s\", opaque=\"os\"",
          "Digest realm=\"r\", algorithm=MD5, nonce=\"m\", opaque=\"om\""],
        "realm=\"r\", algorithm=MD5, nonce=\"m\", opaque=\"om\"",
        None
    )]
    #[case::second_algorithm_first_opaque(
        &["Digest realm=\"r\", algorithm=SHA-256, nonce=\"s\", opaque=\"os\"",
          "Digest realm=\"r\", algorithm=MD5, nonce=\"m\", opaque=\"om\""],
        "realm=\"r\", algorithm=MD5, nonce=\"m\", opaque=\"os\"",
        Some("digest_credentials_opaque_conflicting")
    )]
    #[case::two_realms_in_one_line(
        &["Digest realm=\"a\", nonce=\"na\", opaque=\"oa\", Digest realm=\"b\", nonce=\"nb\", opaque=\"ob\""],
        "realm=\"b\", nonce=\"nb\", opaque=\"ob\"",
        None
    )]
    #[case::realm_never_challenged(
        &["Digest realm=\"a\", nonce=\"na\""],
        "realm=\"z\", nonce=\"na\"",
        Some("digest_credentials_challenge_missing")
    )]
    fn the_challenge_answered(
        #[case] lines: &[&str],
        #[case] credential: &str,
        #[case] expected: Option<&str>,
    ) {
        let pairs: Vec<(&str, &str)> = lines.iter().map(|l| ("www-authenticate", *l)).collect();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            crate::test_helpers::make_test_transaction_with_response(401, &pairs),
        ]);
        let found = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx_req_with_auth(&format!(
                "Digest username=\"u\", uri=\"/\", response=\"d\", nc=00000001, {credential}"
            )),
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert_eq!(found.map(|v| v.violation).as_deref(), expected);
    }

    /// RFC 7616 § 3.6: a session lasts until a challenge "from any server in
    /// the protection space". A newer challenge for another realm is not one.
    #[test]
    fn a_challenge_for_another_realm_ends_no_session() {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "digest_auth_nonce_handling",
        ]);
        let mut run = vec![
            tx_resp_with_challenge("Digest realm=\"a\", nonce=\"na\", opaque=\"oa\""),
            tx_resp_with_challenge("Digest realm=\"b\", nonce=\"nb\", opaque=\"ob\""),
        ];
        run.reverse();
        let history = crate::transaction_history::TransactionHistory::from_transactions(run);
        let judge = |credential: &str| {
            crate::test_helpers::run_rule(
                &DigestAuthNonceHandling,
                &tx_req_with_auth(&format!(
                    "Digest username=\"u\", uri=\"/\", response=\"d\", nc=00000001, {credential}"
                )),
                &history,
                &cfg,
            )
            .map(|v| v.violation)
        };
        assert_eq!(judge("realm=\"a\", nonce=\"na\", opaque=\"oa\""), None);
        assert_eq!(
            judge("realm=\"a\", nonce=\"na\", opaque=\"ob\""),
            Some("digest_credentials_opaque_conflicting".to_string())
        );
    }

    /// A request through an authenticating proxy to an authenticating origin
    /// carries a credential for each, and each answers for itself: the
    /// origin's nonce nobody offered and the proxy's changed opaque are two
    /// findings, where the first used to end the reading.
    #[test]
    fn each_credential_answers_for_itself() {
        let mut run = vec![
            crate::test_helpers::make_test_transaction_with_response(
                401,
                &[("www-authenticate", "Digest realm=\"o\", nonce=\"no\"")],
            ),
            crate::test_helpers::make_test_transaction_with_response(
                407,
                &[(
                    "proxy-authenticate",
                    "Digest realm=\"p\", nonce=\"np\", opaque=\"op\"",
                )],
            ),
        ];
        run.reverse();
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            (
                "authorization",
                "Digest username=\"u\", realm=\"o\", nonce=\"never\", uri=\"/\", response=\"d\"",
            ),
            (
                "proxy-authorization",
                "Digest username=\"u\", realm=\"p\", nonce=\"np\", uri=\"/\", response=\"d\", opaque=\"changed\"",
            ),
        ]);
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &DigestAuthNonceHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(run),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(
            found,
            [
                "digest_credentials_challenge_missing",
                "digest_credentials_opaque_conflicting"
            ]
        );
    }

    /// A quoted count breaks § 3.4's quoting MUST, which is
    /// `digest_auth_valid`'s finding; between the quotes are eight hexadecimal
    /// digits. Measured with its quotes, `"00000001"` was ten characters: the
    /// count drew `digest_credentials_nc_malformed`, and the same quoted count
    /// sent twice was never compared, because neither parsed.
    #[test]
    fn a_quoted_count_is_read_inside_its_quotes() {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "digest_auth_nonce_handling",
        ]);
        let nonce = random_nonce();
        let challenge = tx_resp_with_challenge(&make_challenge(&nonce, None, None));
        let quoted = make_auth(&nonce, Some("\"00000001\""), None);

        let first = {
            let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
                challenge.clone(),
            ]);
            crate::test_helpers::run_rule(
                &DigestAuthNonceHandling,
                &crate::test_helpers::recorded_after(tx_req_with_auth(&quoted), &history),
                &history,
                &cfg,
            )
        };
        assert!(first.is_none(), "a quoted count is a count: {first:?}");

        let again = {
            let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
                tx_req_with_auth(&quoted),
                challenge,
            ]);
            crate::test_helpers::run_rule(
                &DigestAuthNonceHandling,
                &crate::test_helpers::recorded_after(tx_req_with_auth(&quoted), &history),
                &history,
                &cfg,
            )
        }
        .expect("the same count twice is a replay, quoted or not");
        assert_eq!(again.violation, "digest_credentials_nc_invalid");
    }

    #[test]
    fn stale_nonce_mismatch_reports() {
        let nonce1 = random_nonce();
        let nonce2 = random_nonce();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            tx_resp_with_challenge(&make_challenge(&nonce1, None, Some("true"))),
        ]);
        let tx = tx_req_with_auth(&make_auth(&nonce2, Some("00000001"), None));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_some());
        let msg = v.unwrap().message;
        assert!(
            msg.contains("of the newest challenge for its realm"),
            "got message: {}",
            msg
        );
    }

    #[test]
    fn stale_uppercase_true_missing_reset_reports() {
        // §3.3: stale is a case-insensitive flag, so stale=TRUE must be honored
        // exactly like stale=true — a new-nonce request that fails to reset nc is
        // still a violation.
        let nonce = random_nonce();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            tx_resp_with_challenge(&make_challenge(&nonce, None, Some("TRUE"))),
        ]);
        let tx = tx_req_with_auth(&make_auth(&nonce, Some("00000005"), None));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("so the first is 00000001"));
    }

    #[test]
    fn stale_correct_reset_passes() {
        let nonce = random_nonce();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            tx_resp_with_challenge(&make_challenge(&nonce, None, Some("true"))),
        ]);
        // correct reset
        let tx = tx_req_with_auth(&make_auth(&nonce, Some("00000001"), None));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn stale_quoted_true_correct_reset_passes() {
        let nonce = random_nonce();
        // Explicitly use quoted-string form for stale: stale="true"
        let header = format!("Digest realm=\"r\", nonce=\"{}\", stale=\"true\"", nonce);
        let txh = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", &header)],
        );
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![txh]);
        let tx = tx_req_with_auth(&make_auth(&nonce, Some("00000001"), None));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn no_nc_produced_no_violation() {
        let nonce = random_nonce();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            tx_resp_with_challenge(&make_challenge(&nonce, None, None)),
        ]);
        let tx = tx_req_with_auth(&make_auth(&nonce, None, None));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn digest_after_non_digest_challenge() {
        let nonce = random_nonce();
        // header contains Basic then Digest; processing should skip Basic and
        // pick Digest challenge
        let mixed = format!("Basic realm=\"r\", Digest realm=\"r\", nonce=\"{}\"", nonce);
        let txh = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", &mixed)],
        );
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![txh]);
        let tx = tx_req_with_auth(&make_auth(&nonce, Some("00000001"), None));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn non_utf8_challenge_header_is_ignored() {
        // create response with invalid bytes in WWW-Authenticate
        use hyper::header::HeaderValue;
        let mut headers = crate::test_helpers::make_headers_from_pairs(&[]);
        headers.insert(
            "www-authenticate",
            HeaderValue::from_bytes(&[0xff, 0xff]).unwrap(),
        );
        let mut txh = crate::test_helpers::make_test_transaction_with_response(401, &[]);
        txh.response.as_mut().unwrap().headers = headers;
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![txh]);
        let nonce = random_nonce();
        let tx = tx_req_with_auth(&make_auth(&nonce, Some("00000001"), None));
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        // no digest challenge seen -> violation for missing challenge
        assert!(v.is_some());
        assert!(v
            .unwrap()
            .message
            .contains("used without a prior Digest WWW-Authenticate challenge"));
    }

    #[test]
    fn digest_scheme_no_credentials_ignored() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("authorization", "Digest")]);
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn non_utf8_authorization_header_ignored() {
        use hyper::header::HeaderValue;
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut headers = crate::test_helpers::make_headers_from_pairs(&[]);
        headers.insert(
            "authorization",
            HeaderValue::from_bytes(&[0xff, 0xff]).unwrap(),
        );
        tx.request.headers = headers;
        let v = crate::test_helpers::run_rule(
            &DigestAuthNonceHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_auth_nonce_handling",
            ]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn validate_rules_with_valid_config() {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "digest_auth_nonce_handling");
        crate::rules::validate_rules(&cfg).unwrap();
    }
}
