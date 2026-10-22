// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::shown::shown_in_finding;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::status::{
    RFC_9110_7_8, RFC_9113_8_6, RFC_9114_4_5, STATUS_101_IGNORED, STATUS_101_PROTOCOL_FORBIDDEN,
    STATUS_101_UNSOLICITED,
};
use crate::violations::upgrade::{RFC_9110_15_2_2, UPGRADE_101_EMPTY, UPGRADE_101_MISSING};
use crate::violations::ViolationDef;

/// Validate 101 Switching Protocols responses follow correct upgrade semantics.
///
/// Per RFC 9110 §15.2.2 a server MUST NOT send 101 unless the client requested
/// an upgrade, the response MUST include an `Upgrade` header indicating the
/// chosen protocol, and that protocol MUST have been offered by the client.
///
/// Additionally:
/// - HTTP/1.0 is declined: it does not support the Upgrade mechanism (RFC 9110
///   §7.8), but RFC 9110 §15.2 prohibits the *response* outright — "a server
///   MUST NOT send a 1xx response to an HTTP/1.0 client" — and
///   `status_1xx_vs_request_version` makes that finding for the whole class.
/// - HTTP/2 forbids 101 entirely (RFC 9113 §8.6).
/// - HTTP/3 forbids 101 (RFC 9114 §4.5).
/// - After a successful 101 exchange on a connection, no further HTTP messages
///   should appear (the connection has been handed off to the upgraded protocol),
///   unless they are HTTP of the version the 101's protocol stack carries.
pub struct Status101SwitchingProtocols;

/// Everything this rule says, in five entries over two subjects: the `Upgrade`
/// field a 101 owes and the two ways it is not there; the status code sent on a
/// version that has no upgrade mechanism to answer; the protocol nobody offered;
/// and the connection that kept speaking HTTP after being handed off.
///
/// **This rule declares no `SpecRef` of its own.** Every sentence it names is on
/// one of these entries, in `violations/upgrade.rs` and `violations/status.rs`,
/// and `specifications()` is assembled from those — the three sections the
/// version entry holds among them, since one entry naming three documents is
/// what a per-version const would otherwise have split.
static DECLARED: &[&ViolationDef] = &[
    &UPGRADE_101_MISSING,
    &UPGRADE_101_EMPTY,
    &STATUS_101_UNSOLICITED,
    &STATUS_101_PROTOCOL_FORBIDDEN,
    &STATUS_101_IGNORED,
];

impl RuleMeta for Status101SwitchingProtocols {
    fn id(&self) -> &'static str {
        "status_101_switching_protocols"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Validates that `101 Switching Protocols` responses follow correct HTTP upgrade semantics. The rule checks:\n\n- The client must have requested the upgrade via the `Upgrade` header; unsolicited 101 responses are a protocol violation.\n- The 101 itself must name what it switched to: RFC 9110 \u{a7} 15.2.2 requires an `Upgrade` header field in the response, and the requirement holds whatever the request said.\n- The protocol chosen in the response `Upgrade` header must match one offered by the client. The HTTP version the exchange already speaks, named on top of a stack as RFC 2817 answers `Upgrade: TLS/1.0` with `TLS/1.0, HTTP/1.1`, is not a protocol switched to.\n- 101 must not be sent over HTTP/2 or HTTP/3, where the Upgrade mechanism is not supported. **An HTTP/1.0 request is declined rather than reported.** RFC 9110 \u{a7}7.8 binds what a server does with an `Upgrade` *field* — which is why this rule's entry is `status_101_unsolicited` and claims no keyword — while RFC 9110 \u{a7}15.2 prohibits the response itself: \"a server MUST NOT send a 1xx response to an HTTP/1.0 client\". `status_1xx_vs_request_version` makes that stronger finding, over every member of the class, so an HTTP/1.0 exchange draws one finding rather than two with one repair between them. The `Upgrade` obligations below are declined for the same exchange, since they presuppose a version that has the mechanism. The decline is exactly what that rule reports: a `101` recorded off an HTTP/2 or HTTP/3 leg answered a request of that version, that rule does not report it, and it is reported here under that version.\n- After a successful 101 exchange, no further HTTP messages should appear on the same connection — the connection has been handed off to the upgraded protocol — unless they are HTTP of the version the 101's stack carries on top: HTTP/2 after `h2c`, the version an `HTTP/<major>` token names, or HTTP/1.1 after a `TLS` upgrade, which completes the request it was asked on.\n\n**The client's obligation and the server's are reported separately.** They are written for different senders and neither is a measurement the other needs, so a 101 that answers a request carrying no `Upgrade` *and* names no protocol of its own draws both findings rather than the first one alone."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9110_15_2_2, RFC_9110_7_8, RFC_9113_8_6, RFC_9114_4_5]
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
                label: Some("— client requests upgrade and server agrees"),
                snippet: "> GET /chat HTTP/1.1\n> Upgrade: websocket\n> Connection: Upgrade\n\n< HTTP/1.1 101 Switching Protocols\n< Upgrade: websocket\n< Connection: Upgrade",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— server declines upgrade (non-101 response)"),
                snippet: "> GET /resource HTTP/1.1\n> Upgrade: h2c\n> Connection: Upgrade\n\n< HTTP/1.1 200 OK",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— upgrade to TLS, naming the stack bottom-up (RFC 2817)"),
                snippet: "> OPTIONS * HTTP/1.1\n> Upgrade: TLS/1.0\n> Connection: Upgrade\n\n< HTTP/1.1 101 Switching Protocols\n< Upgrade: TLS/1.0, HTTP/1.1\n< Connection: Upgrade",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— unsolicited 101 (no Upgrade in request)"),
                snippet: "> GET /resource HTTP/1.1\n\n< HTTP/1.1 101 Switching Protocols\n< Upgrade: websocket",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— protocol mismatch"),
                snippet: "> GET /chat HTTP/1.1\n> Upgrade: websocket\n> Connection: Upgrade\n\n< HTTP/1.1 101 Switching Protocols\n< Upgrade: h2c\n< Connection: Upgrade",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— 101 over HTTP/2"),
                snippet: "> GET /chat HTTP/2\n> Upgrade: websocket\n\n< HTTP/2 101 Switching Protocols\n< Upgrade: websocket",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— HTTP traffic after 101 on the same connection"),
                snippet: "> GET /chat HTTP/1.1\n> Upgrade: websocket\n> Connection: Upgrade\n\n< HTTP/1.1 101 Switching Protocols\n< Upgrade: websocket\n< Connection: Upgrade\n\n> GET /other HTTP/1.1\n\n< HTTP/1.1 200 OK",
            },
        ]
    }
}

impl Rule for Status101SwitchingProtocols {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // A 101 answers for two senders, so the body collects rather than
        // returning the first thing it finds. The checks above the status gate
        // are still exclusive -- each describes a response that is not a
        // well-formed 101 at all -- and return outright; only the pair of
        // Upgrade obligations below is answered on both sides at once.
        let findings = || -> Vec<Violation> {
            let Some(resp) = tx.response.as_ref() else {
                return Vec::new();
            };

            // ── Check: HTTP traffic after a prior 101 on the same connection ──
            // The operative clause is "for a change in the application protocol being
            // used on this connection": a 101 switches the connection's protocol, so a
            // later HTTP transaction on it means the hand-off did not take. There is no
            // hard "MUST NOT send HTTP after 101"; the defect is derived from what the
            // code indicates, which is the sentence quoted on the entry — and the reason
            // an earlier cite here quoted the wrong (introductory) half of it.
            //
            // The connection id is what makes the reading possible and it is optional:
            // a capture written without one produces no finding, which is a limit of the
            // capture rather than a verdict about the traffic.
            //
            // **Not every hand-off leaves HTTP.** A 101 names the stack it switches
            // to, bottom-up, and where the top of that stack is HTTP the transaction
            // after it is the hand-off having taken: § 7.8 upgrades "to protocols
            // with the same semantics as HTTP", `h2c` is HTTP/2, and a TLS upgrade
            // completes the current HTTP/1.1 request once the handshake is done. So
            // the later transaction is evidence only when it is not HTTP of the
            // version the stack carries -- HTTP/1.1 after `h2c`, or after
            // `websocket`, still is.
            // cite(RFC 9110 § 7.8): "This allows a connection to be upgraded to protocols with the same semantics as HTTP without the latency cost of an additional round trip."
            if tx.connection_id.is_some() {
                // The version this transaction's response came back in, for the
                // reason the version arms below give: a 101 hands over the
                // connection it travelled on, which is the response's.
                let carried = crate::http_version::major(&resp.version);
                for prev in history.iter() {
                    if let Some(prev_resp) = &prev.response {
                        if prev_resp.status == 101
                            && (carried.is_none()
                                || http_major_carried(&prev_resp.headers) != carried)
                        {
                            return vec![ctx.report(&STATUS_101_IGNORED)];
                        }
                    }
                }
            }

            // Remaining checks only apply to 101 responses
            if resp.status != 101 {
                return Vec::new();
            }

            // ── Check: 101 on a version with no upgrade mechanism ──
            // One entry for all three versions, and the message is where the
            // governing section goes: the entry names three sections, so a
            // finding of it carries no citation and the version is what decides
            // which sentence it broke. The quotes are on the entry.
            //
            // Two versions reach a report here, not three: HTTP/1.0 is
            // declined just below, for a reason that is about which sentence
            // names the defect rather than about whether there is one.
            //
            // Both of these read the major digit only. Two spellings of HTTP/2
            // were once listed here because the value is one a writer chose —
            // this version carries no version field of its own — and neither
            // enumerating them nor guessing which arrives is the question.
            //
            // RFC 9114 § 4.5 is the only place that document mentions 101 at
            // all. A second rule used to report the same message from the status
            // code's own side, behind a narrower gate that also required the
            // response to be HTTP/3; every finding it could make was one of
            // these, so it was deleted rather than declared beside this one.
            // HTTP/1.0 is declined, and it is the one of the three that
            // another sentence prohibits outright. § 7.8 binds what a server
            // does with an `Upgrade` *field*, which is why this entry ends in
            // `_unsolicited` and claims no keyword; § 15.2 binds the status
            // code — "a server MUST NOT send a 1xx response to an HTTP/1.0
            // client" — and `status_1xx_forbidden` is that MUST NOT, reported
            // over the whole class by `status_1xx_vs_request_version`. One
            // response, one repair, so the stronger and more precise claim is
            // the only one made; reporting from here as well would be two
            // findings a recipient could act on only once.
            //
            // The decline keeps the short-circuit the report had. The two
            // `Upgrade` obligations below presuppose a version that has the
            // mechanism, so asking them of an HTTP/1.0 exchange would report
            // a request for not offering a protocol on a version whose
            // server is required to ignore the field it would have offered
            // it in.
            //
            // The decline asks the other rule's own question, not the
            // request's version alone: a `101` recorded off an HTTP/2 or
            // HTTP/3 leg answered a request of that version, the other rule
            // does not report it, and the version arms below do.
            // cite(RFC 9110 § 15.2): "Since HTTP/1.0 did not define any 1xx status codes, a server MUST NOT send a 1xx response to an HTTP/1.0 client."
            if crate::helpers::status::is_1xx_to_http_1_0_client(
                resp.status,
                &tx.request.version,
                &resp.version,
            ) {
                return Vec::new();
            }

            // Which version forbids the status is the one it travelled
            // over, and that is the response's. A capture's two halves are
            // two connections -- the client's leg and the origin's -- and an
            // HTTP/2 client's request can be answered over HTTP/1.1, where a
            // `101` is how a WebSocket handshake is accepted. Reading the
            // request's version told that origin it had used a status its
            // connection does not have, and said nothing to an origin that
            // sent a `101` over HTTP/2 to an HTTP/1.1 client's request.
            //
            // cite(RFC 9113 § 8.6): "HTTP/2 does not support the 101 (Switching Protocols) informational status code"
            if crate::http_version::is_major(&resp.version, 2) {
                let message = "101 Switching Protocols must not be sent over HTTP/2, which \
                     does not support the status code (RFC 9113 §8.6)";
                return vec![ctx.report_with(&STATUS_101_UNSOLICITED, message.into())];
            }

            if crate::http_version::is_major(&resp.version, 3) {
                let message = "101 Switching Protocols must not be sent over HTTP/3, which \
                     does not support the status code or the upgrade mechanism (RFC 9114 §4.5)";
                return vec![ctx.report_with(&STATUS_101_UNSOLICITED, message.into())];
            }

            // ── The two Upgrade obligations, one per sender ──
            // These are two requirements written for two different senders, and
            // neither is a measurement the other needs. RFC 9110 § 7.8 is about
            // the server switching to a protocol the client never indicated;
            // § 15.2.2's MUST is about the 101 naming what it switched to, and
            // it holds whatever the request said. The reading used to return on
            // the request-side finding, so a 101 defective on both sides was
            // answered about the request alone and the response's own MUST went
            // unreported -- a false negative no report showed, since the record
            // was not silent.
            //
            // At most one finding per side: the request's three faces are one
            // entry (nothing / no tokens / a protocol it did not offer) and the
            // response's two are another, so `out` gains two findings at most
            // and never the same entry twice.
            let mut out = Vec::new();

            // Each side's `Upgrade` lines, combined into one list as written; the
            // field-combining grammar (RFC 9110 § 5.2) is cited on the helper,
            // which owns that quote.
            //
            // **As written, because both obligations below begin with whether the
            // field is there.** A join through `to_str` is `None` for a section
            // with one line holding an octet above %x7F, and both checks read
            // `None` as the field's absence: `Upgrade: h2c` beside a second line
            // holding %xA4 was "missing required Upgrade header" on a 101 that
            // carries one, and "the request did not include an Upgrade header"
            // of a request that does. The octet is a protocol-name defect, which
            // the token reader names on either side; here a member holding it is
            // compared as the sender wrote it, the way an ASCII malformity is.
            let req_upgrade_combined = crate::helpers::headers::combined_field_value_as_written(
                &tx.request.headers,
                "upgrade",
            );
            let resp_upgrade_combined =
                crate::helpers::headers::combined_field_value_as_written(&resp.headers, "upgrade");

            // Protocol names carry a preferred case but are matched case-insensitively,
            // so both lists are folded to lowercase before comparison.
            // cite(RFC 9110 § 7.8): "Although protocol names are registered with a preferred case, recipients SHOULD use case-insensitive comparison when matching each protocol-name to supported protocols."
            let members = |v: &Option<String>| -> Vec<String> {
                v.as_deref()
                    .map(|s| {
                        crate::helpers::list::list_members(s)
                            .map(str::to_ascii_lowercase)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let offered = members(&req_upgrade_combined);
            let chosen = members(&resp_upgrade_combined);

            // The client's side. No request Upgrade at all, or one indicating no
            // protocol, are two faces of the same entry -- "not indicated by the
            // client" arriving as nothing or as a field with nothing in it -- and
            // the sentence is quoted once, on the entry.
            if req_upgrade_combined.is_none() {
                out.push(
                    ctx.report_with(
                        &STATUS_101_PROTOCOL_FORBIDDEN,
                        "Server sent 101 Switching Protocols but the request did not include an \
                     Upgrade header"
                            .into(),
                    ),
                );
            } else if offered.is_empty() {
                out.push(ctx.report_with(
                    &STATUS_101_PROTOCOL_FORBIDDEN,
                    format!(
                        "Server sent 101 Switching Protocols but the request Upgrade \
                                 header is `{}`, which contains no protocol tokens",
                        shown_in_finding(crate::helpers::headers::trim_ows(
                            req_upgrade_combined.as_deref().unwrap_or_default()
                        ))
                    ),
                ));
            }

            // The server's side, and § 15.2.2's MUST is unconditional on a 101:
            // an absent field and a present one naming no protocol both leave the
            // response saying nothing about what it switched to. Two entries
            // because the repair differs -- send the field, or put a protocol in
            // the one already sent.
            if resp_upgrade_combined.is_none() {
                out.push(ctx.report_with(
                    &UPGRADE_101_MISSING,
                    "101 Switching Protocols response missing required Upgrade header, so it says nothing about which protocol the connection speaks after the empty line".into(),
                ));
            } else if chosen.is_empty() {
                out.push(ctx.report_with(
                    &UPGRADE_101_EMPTY,
                    format!(
                        "101 Switching Protocols response Upgrade header is `{}`, which \
                                 contains no protocol tokens",
                        shown_in_finding(crate::helpers::headers::trim_ows(
                            resp_upgrade_combined.as_deref().unwrap_or_default()
                        ))
                    ),
                ));
            }

            // The third face of the request-side entry, and it is asked only when
            // both senders named something: a mismatch is a comparison, and a list
            // with no members states nothing to compare. That gate is also what
            // keeps the entry from being drawn twice -- the request-side findings
            // above fire exactly when `offered` is empty, so the two are exclusive
            // by construction.
            //
            // The server may choose one or more of the offered protocols, but every
            // chosen protocol must have been offered — `all` fails on the first that
            // was not, which is exactly "switch to a protocol not indicated" and the
            // third face of the entry's sentence.
            //
            // **A member naming the HTTP the exchange is already speaking is not a
            // protocol switched to.** A 101 names its stack bottom-up, and RFC
            // 2817's own answer to `Upgrade: TLS/1.0` is `TLS/1.0, HTTP/1.1`: the
            // HTTP/1.1 on top is the request's own protocol, carried over the TLS
            // the client asked for, and the client had nothing to indicate about
            // it. Another HTTP version on top is a switch like any other, and so is
            // the version in use named alone or under something: the exemption is
            // the stack's top, over what the client did ask for.
            // cite(RFC 2817 § 3.3): "if the server is prepared to initiate the TLS handshake, it MUST send the intermediate "101 Switching Protocol" and MUST include an Upgrade response header specifying the tokens of the protocol stack it is switching to:"
            let in_use = resp.version.to_ascii_lowercase();
            let switched_to = match chosen.split_last() {
                Some((top, below)) if !below.is_empty() && *top == in_use => below,
                _ => &chosen[..],
            };
            if !offered.is_empty()
                && !chosen.is_empty()
                && !switched_to.iter().all(|c| offered.contains(c))
            {
                out.push(ctx.report_with(
                    &STATUS_101_PROTOCOL_FORBIDDEN,
                    format!(
                        "101 response Upgrade '{}' was not offered by the client's Upgrade '{}'",
                        shown_in_finding(crate::helpers::headers::trim_ows(
                            resp_upgrade_combined.as_deref().unwrap_or("")
                        )),
                        shown_in_finding(crate::helpers::headers::trim_ows(
                            req_upgrade_combined.as_deref().unwrap_or("")
                        ))
                    ),
                ));
            }

            out
        };
        findings()
    }
}

/// The HTTP major version the protocol stack a 101's `Upgrade` names carries on
/// top, if it carries HTTP at all.
///
/// The members are the stack bottom-up, so the last is the protocol the
/// connection's messages are written in. `HTTP/<major>` is that version; `h2c`
/// is HTTP/2, whatever version it is written with; `TLS` with or without a
/// version is HTTP/1.1, since the upgrade exists to finish the HTTP/1.1 request
/// it was asked on. Anything else -- `websocket`, a token no document here
/// defines, an `HTTP` with no version or one that is not a number -- carries
/// no HTTP this reading can name, and `None` keeps the transaction after it as
/// the evidence it was.
///
/// cite(RFC 9110 § 7.8): "A server that sends a 101 (Switching Protocols) response MUST send an Upgrade header field to indicate the new protocol(s) to which the connection is being switched; if multiple protocol layers are being switched, the sender MUST list the protocols in layer-ascending order."
/// cite(RFC 2817 § 3.3): "Note that the protocol tokens listed in the Upgrade header of a 101 Switching Protocols response specify an ordered 'bottom-up' stack."
/// cite(RFC 2817 § 3): "When the client sends an HTTP/1.1 request with an Upgrade header field containing the token "TLS/1.0", it is requesting the server to complete the current HTTP/1.1 request after switching to TLS/1.0."
/// cite(RFC 2817 § 3.3): "Once the TLS handshake completes successfully, the server MUST continue with the response to the original request."
/// cite(RFC 9113 § 11.2): "Description: (OBSOLETE) Hypertext Transfer Protocol version 2 (HTTP/2)"
fn http_major_carried(resp_headers: &hyper::HeaderMap) -> Option<u8> {
    let named = crate::helpers::headers::combined_field_value_as_written(resp_headers, "upgrade")?;
    let top = crate::helpers::list::list_members(&named).last()?;
    let name_end = crate::helpers::token::token_run_end(top);
    let (name, version) = (&top[..name_end], top[name_end..].strip_prefix('/'));
    if name.eq_ignore_ascii_case("tls") {
        Some(1)
    } else if name.eq_ignore_ascii_case("h2c") {
        Some(2)
    } else if name.eq_ignore_ascii_case("http") {
        let digits = version?;
        let major_end = digits
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(digits.len());
        digits[..major_end].parse().ok()
    } else {
        None
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &Status101SwitchingProtocols;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;
    use uuid::Uuid;

    fn make_upgrade_tx(
        req_version: &str,
        req_headers: &[(&str, &str)],
        resp_status: u16,
        resp_headers: &[(&str, &str)],
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(resp_status, &[]);
        tx.request.version = req_version.into();
        // One connection's version on both halves, as a capture made without an
        // intermediary records it; the test below that separates them says so.
        tx.response.as_mut().unwrap().version = req_version.into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(req_headers);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(resp_headers);
        tx
    }

    /// Every finding the rule makes about one transaction, in order.
    ///
    /// `run_rule` takes the first of however many, so a test written on it
    /// passes whether the second finding arrived or not -- which is how the
    /// masking below survived a green suite.
    fn judge_all(tx: &crate::http_transaction::HttpTransaction) -> Vec<String> {
        let rule = Status101SwitchingProtocols;
        crate::test_helpers::run_rule_all(
            &rule,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect()
    }

    // ── Both senders answered ──

    /// § 7.8 is about the client indicating a protocol and § 15.2.2 about the
    /// 101 naming one, so a response failing both owes two findings. It used to
    /// answer for the request and return.
    #[rstest]
    fn a_101_defective_on_both_sides_is_answered_about_both() {
        let tx = make_upgrade_tx("HTTP/1.1", &[("connection", "Upgrade")], 101, &[]);
        let mut got = judge_all(&tx);
        got.sort();
        assert_eq!(
            got,
            vec!["status_101_protocol_forbidden", "upgrade_101_missing"]
        );
    }

    /// The same seam one check further down: both fields present, neither
    /// naming a protocol.
    #[rstest]
    fn two_upgrade_fields_naming_no_protocol_are_two_findings() {
        let tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", ","), ("connection", "Upgrade")],
            101,
            &[("upgrade", ",")],
        );
        let mut got = judge_all(&tx);
        got.sort();
        assert_eq!(
            got,
            vec!["status_101_protocol_forbidden", "upgrade_101_empty"]
        );
    }

    /// The other direction: answering both sides must not invent a request-side
    /// finding for a request that indicated a protocol.
    #[rstest]
    fn a_response_naming_nothing_is_not_also_the_clients_defect() {
        let tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", "websocket"), ("connection", "Upgrade")],
            101,
            &[],
        );
        assert_eq!(judge_all(&tx), vec!["upgrade_101_missing"]);
    }

    /// A mismatch is the request-side entry's third face, so it must be drawn
    /// once and not beside the two the empty lists draw. The gate that makes it
    /// exclusive is `offered` being non-empty; this pins the count.
    #[rstest]
    fn a_mismatch_draws_the_entry_once() {
        let tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", "h2c"), ("connection", "Upgrade")],
            101,
            &[("upgrade", "websocket")],
        );
        assert_eq!(judge_all(&tx), vec!["status_101_protocol_forbidden"]);
    }

    /// An `Upgrade` line holding an octet above %x7F is still a line of the
    /// field, so neither side is absent. Joined through `to_str` the section
    /// was `None`, and both checks read that as no field at all: a 101 naming
    /// `h2c` was "missing required Upgrade header", and a request offering
    /// `h2c` "did not include an Upgrade header". Compared as written, the
    /// member holding the octet is one the other side did not write. Each line
    /// is written one `char` per octet, so `¤` is the octet %xA4.
    #[rstest]
    #[case::second_response_line(&["h2c"], &["h2c", "h2c¤"], &["status_101_protocol_forbidden"])]
    #[case::second_request_line(&["h2c", "h2c¤"], &["h2c"], &[])]
    #[case::only_response_line(&["h2c"], &["h2c¤"], &["status_101_protocol_forbidden"])]
    #[case::only_request_line(&["h2c¤"], &["h2c"], &["status_101_protocol_forbidden"])]
    #[case::the_same_pair_on_both_sides(&["h2c", "h2c¤"], &["h2c", "h2c¤"], &[])]
    fn an_upgrade_line_holding_obs_text_is_a_line_of_the_field(
        #[case] req_lines: &[&str],
        #[case] resp_lines: &[&str],
        #[case] expected: &[&str],
    ) {
        let octets = |line: &str| -> Vec<u8> { line.chars().map(|c| c as u8).collect() };
        let mut tx = make_upgrade_tx("HTTP/1.1", &[("connection", "Upgrade")], 101, &[]);
        for line in req_lines {
            tx.request.headers.append(
                "upgrade",
                hyper::header::HeaderValue::from_bytes(&octets(line)).unwrap(),
            );
        }
        let resp = tx.response.as_mut().unwrap();
        for line in resp_lines {
            resp.headers.append(
                "upgrade",
                hyper::header::HeaderValue::from_bytes(&octets(line)).unwrap(),
            );
        }
        let findings = crate::test_helpers::run_rule_all(
            &Status101SwitchingProtocols,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        );
        let got: Vec<&str> = findings.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(got, expected);
        for v in &findings {
            assert!(
                !v.message.contains("missing") && !v.message.contains("did not include"),
                "{}",
                v.message
            );
            assert!(v.message.contains("h2c¤"), "{}", v.message);
        }
    }

    // ── Valid cases ──

    #[rstest]
    fn valid_upgrade_to_websocket() {
        let tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", "websocket"), ("connection", "Upgrade")],
            101,
            &[("upgrade", "websocket"), ("connection", "Upgrade")],
        );
        let rule = Status101SwitchingProtocols;
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols"
            ]),
        )
        .is_none());
    }

    #[rstest]
    fn valid_upgrade_to_h2c() {
        let tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", "h2c"), ("connection", "Upgrade")],
            101,
            &[("upgrade", "h2c"), ("connection", "Upgrade")],
        );
        let rule = Status101SwitchingProtocols;
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols"
            ]),
        )
        .is_none());
    }

    #[rstest]
    fn valid_upgrade_case_insensitive() {
        let tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", "WebSocket"), ("connection", "Upgrade")],
            101,
            &[("upgrade", "websocket"), ("connection", "Upgrade")],
        );
        let rule = Status101SwitchingProtocols;
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols"
            ]),
        )
        .is_none());
    }

    #[rstest]
    fn non_101_response_ignored() {
        let tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", "websocket"), ("connection", "Upgrade")],
            200,
            &[],
        );
        let rule = Status101SwitchingProtocols;
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols"
            ]),
        )
        .is_none());
    }

    #[rstest]
    fn no_response_ignored() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("upgrade", "websocket"),
            ("connection", "Upgrade"),
        ]);
        tx.response = None;
        let rule = Status101SwitchingProtocols;
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols"
            ]),
        )
        .is_none());
    }

    // ── Violation: unsolicited 101 ──

    #[rstest]
    fn unsolicited_101_no_upgrade_in_request() {
        let tx = make_upgrade_tx("HTTP/1.1", &[], 101, &[("upgrade", "websocket")]);
        let rule = Status101SwitchingProtocols;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        )
        .unwrap();
        assert!(v.message.contains("did not include an Upgrade header"));
    }

    // ── Violation: missing response Upgrade ──

    #[rstest]
    fn missing_response_upgrade_header() {
        let tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", "websocket"), ("connection", "Upgrade")],
            101,
            &[("connection", "Upgrade")],
        );
        let rule = Status101SwitchingProtocols;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        )
        .unwrap();
        assert!(v
            .message
            .contains("missing required Upgrade header, so it says nothing about which protocol"));
    }

    // ── Violation: protocol mismatch ──

    #[rstest]
    fn upgrade_protocol_mismatch() {
        let tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", "websocket"), ("connection", "Upgrade")],
            101,
            &[("upgrade", "h2c"), ("connection", "Upgrade")],
        );
        let rule = Status101SwitchingProtocols;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        )
        .unwrap();
        assert!(v.message.contains("was not offered by the client"));
    }

    // ── Declined: HTTP/1.0 ──

    /// The version this rule surrendered. § 15.2 prohibits the response
    /// outright and `status_1xx_vs_request_version` reports it over the whole
    /// class, so nothing is said from here — not the version entry, and not the
    /// two `Upgrade` obligations, which presuppose a mechanism this version
    /// does not have. Both directions are asserted: the conforming handshake
    /// and the one that would otherwise draw both sides' findings.
    #[rstest]
    #[case(&[("upgrade", "websocket")][..], &[("upgrade", "websocket")][..])]
    #[case(&[][..], &[][..])]
    fn an_http_1_0_exchange_is_declined(
        #[case] req: &[(&str, &str)],
        #[case] resp: &[(&str, &str)],
    ) {
        let tx = make_upgrade_tx("HTTP/1.0", req, 101, resp);
        let rule = Status101SwitchingProtocols;
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        )
        .is_none());
    }

    // ── Violation: HTTP/2 ──

    /// `HTTP/2` is not a version number: RFC 9110 § 2.5 writes two digits and a
    /// period, and RFC 9113 § 8.3.1 spells this version's implied number `2.0`.
    /// This test asserted the gate fired on it, which was a claim about a
    /// spelling nothing in this workspace writes and no production generates.
    /// The gate now reads the major digit, so a value that fails the production
    /// names no major version and reaches the checks below it instead — here,
    /// the ordinary 101 handshake, which this request satisfies.
    #[rstest]
    fn a_version_number_missing_its_minor_digit_names_no_major_version() {
        let tx = make_upgrade_tx(
            "HTTP/2",
            &[("upgrade", "websocket")],
            101,
            &[("upgrade", "websocket")],
        );
        let rule = Status101SwitchingProtocols;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        );
        assert!(v.is_none(), "{v:?}");
    }

    #[rstest]
    fn http2_dot_zero_101_forbidden() {
        let tx = make_upgrade_tx(
            "HTTP/2.0",
            &[("upgrade", "websocket")],
            101,
            &[("upgrade", "websocket")],
        );
        let rule = Status101SwitchingProtocols;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        )
        .unwrap();
        assert!(v.message.contains("HTTP/2"));
    }

    /// The two halves on different versions: the verdict follows the
    /// connection the `101` came over, not the one the request went out on.
    #[rstest]
    #[case("HTTP/2.0", "HTTP/1.1", None)]
    #[case("HTTP/3.0", "HTTP/1.1", None)]
    #[case("HTTP/1.1", "HTTP/2.0", Some("HTTP/2"))]
    #[case("HTTP/1.1", "HTTP/3.0", Some("HTTP/3"))]
    // An HTTP/1.0 client's request is declined for § 15.2's rule only where
    // that rule reports: off another leg, the version arm is this rule's.
    #[case("HTTP/1.0", "HTTP/1.1", None)]
    #[case("HTTP/1.0", "HTTP/2.0", Some("HTTP/2"))]
    #[case("HTTP/1.0", "HTTP/3.0", Some("HTTP/3"))]
    fn a_101_is_judged_by_the_connection_it_came_over(
        #[case] request: &str,
        #[case] response: &str,
        #[case] named: Option<&str>,
    ) {
        let mut tx = make_upgrade_tx(
            request,
            &[("upgrade", "websocket")],
            101,
            &[("upgrade", "websocket")],
        );
        tx.response.as_mut().unwrap().version = response.into();
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &Status101SwitchingProtocols,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        )
        .into_iter()
        .filter(|v| v.violation == "status_101_unsolicited")
        .collect();
        match named {
            None => assert!(found.is_empty(), "{found:?}"),
            Some(version) => assert!(
                found.len() == 1 && found[0].message.contains(version),
                "{found:?}"
            ),
        }
    }

    // ── Violation: HTTP/3 ──

    #[rstest]
    fn http3_101_forbidden() {
        let tx = make_upgrade_tx(
            "HTTP/3.0",
            &[("upgrade", "websocket")],
            101,
            &[("upgrade", "websocket")],
        );
        let rule = Status101SwitchingProtocols;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        )
        .unwrap();
        assert!(v.message.contains("HTTP/3"));
    }

    // ── Violation: post-upgrade HTTP traffic ──

    #[rstest]
    fn post_upgrade_http_traffic_detected() {
        let conn_id = Uuid::new_v4();

        // Previous transaction was a successful 101 upgrade
        let mut prev = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", "websocket"), ("connection", "Upgrade")],
            101,
            &[("upgrade", "websocket"), ("connection", "Upgrade")],
        );
        prev.connection_id = Some(conn_id);
        prev.sequence_number = Some(0);

        // Current transaction is normal HTTP on the same connection
        let mut current = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        current.connection_id = Some(conn_id);
        current.sequence_number = Some(1);

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let rule = Status101SwitchingProtocols;
        let v = crate::test_helpers::run_rule(
            &rule,
            &current,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        )
        .unwrap();
        assert!(v.message.contains("HTTP traffic after 101"));
    }

    /// HTTP after a 101 is the hand-off having taken when the stack the 101
    /// named carries HTTP of that version on top, and evidence it did not
    /// otherwise -- including HTTP of another version than the one carried.
    #[rstest]
    #[case::websocket("websocket", "HTTP/1.1", true)]
    #[case::h2c_then_http_1_1("h2c", "HTTP/1.1", true)]
    #[case::h2c_then_http_2("h2c", "HTTP/2.0", false)]
    #[case::rfc_2817_stack("TLS/1.0, HTTP/1.1", "HTTP/1.1", false)]
    #[case::tls_alone("TLS/1.0", "HTTP/1.1", false)]
    #[case::http_2_then_http_2("HTTP/2.0", "HTTP/2.0", false)]
    #[case::http_2_then_http_1_1("HTTP/2.0", "HTTP/1.1", true)]
    #[case::tls_under_http_2("TLS/1.0, HTTP/2.0", "HTTP/1.1", true)]
    #[case::http_with_no_version("HTTP", "HTTP/1.1", true)]
    fn http_after_a_101_is_judged_by_the_stack_it_named(
        #[case] named: &str,
        #[case] later_version: &str,
        #[case] reported: bool,
    ) {
        let conn_id = Uuid::new_v4();
        let mut prev = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", named), ("connection", "Upgrade")],
            101,
            &[("upgrade", named), ("connection", "Upgrade")],
        );
        prev.connection_id = Some(conn_id);
        prev.sequence_number = Some(0);
        let mut current = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        current.request.version = later_version.into();
        current.response.as_mut().unwrap().version = later_version.into();
        current.connection_id = Some(conn_id);
        current.sequence_number = Some(1);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let got: Vec<String> = crate::test_helpers::run_rule_all(
            &Status101SwitchingProtocols,
            &current,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(
            got.contains(&"status_101_ignored".to_string()),
            reported,
            "{got:?}"
        );
    }

    /// RFC 2817's 101 names its stack bottom-up, and the HTTP/1.1 on top of the
    /// TLS the client asked for is the protocol already in use, not one
    /// switched to. Only as the top of a stack: alone, or under something, or
    /// another version, it is compared like any member.
    #[rstest]
    #[case::rfc_2817_stack("TLS/1.0", "TLS/1.0, HTTP/1.1", false)]
    #[case::another_version_on_top("TLS/1.0", "TLS/1.0, HTTP/2.0", true)]
    #[case::the_version_in_use_alone("websocket", "HTTP/1.1", true)]
    #[case::the_version_in_use_underneath("TLS/1.0", "HTTP/1.1, TLS/1.0", true)]
    fn the_http_in_use_on_top_of_a_stack_is_no_switch(
        #[case] offered: &str,
        #[case] named: &str,
        #[case] reported: bool,
    ) {
        let tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", offered), ("connection", "Upgrade")],
            101,
            &[("upgrade", named), ("connection", "Upgrade")],
        );
        let got = judge_all(&tx);
        let want: Vec<String> = if reported {
            vec!["status_101_protocol_forbidden".into()]
        } else {
            vec![]
        };
        assert_eq!(got, want);
    }

    /// Both readings of the version are of the leg the 101 travelled on, the
    /// response's: a capture's two halves are two connections, and the
    /// request's version is the client's.
    #[rstest]
    fn the_version_read_is_the_responses_leg() {
        // An HTTP/2 client answered over an HTTP/1.1 origin connection, with
        // RFC 2817's stack: HTTP/1.1 on top is what that connection speaks.
        let mut tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", "TLS/1.0"), ("connection", "Upgrade")],
            101,
            &[("upgrade", "TLS/1.0, HTTP/1.1"), ("connection", "Upgrade")],
        );
        tx.request.version = "HTTP/2.0".into();
        assert!(!judge_all(&tx).contains(&"status_101_protocol_forbidden".to_string()));

        // After an `h2c` hand-off on the origin's connection, HTTP/2 there is
        // the new protocol, whatever the client's leg spoke.
        let conn_id = Uuid::new_v4();
        let mut prev = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", "h2c"), ("connection", "Upgrade")],
            101,
            &[("upgrade", "h2c"), ("connection", "Upgrade")],
        );
        prev.connection_id = Some(conn_id);
        prev.sequence_number = Some(0);
        let mut current = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        current.request.version = "HTTP/1.1".into();
        current.response.as_mut().unwrap().version = "HTTP/2.0".into();
        current.connection_id = Some(conn_id);
        current.sequence_number = Some(1);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        assert!(crate::test_helpers::run_rule_all(
            &Status101SwitchingProtocols,
            &current,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        )
        .is_empty());
    }

    #[rstest]
    fn no_false_positive_without_connection_id() {
        // Previous transaction was 101 but no connection_id set
        let prev = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", "websocket"), ("connection", "Upgrade")],
            101,
            &[("upgrade", "websocket"), ("connection", "Upgrade")],
        );
        let current = crate::test_helpers::make_test_transaction_with_response(200, &[]);

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let rule = Status101SwitchingProtocols;
        assert!(crate::test_helpers::run_rule(
            &rule,
            &current,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols"
            ]),
        )
        .is_none());
    }

    // ── Violation: multiple offered protocols, server picks one ──

    #[rstest]
    fn valid_multiple_offered_protocols() {
        let tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", "h2c, websocket"), ("connection", "Upgrade")],
            101,
            &[("upgrade", "websocket"), ("connection", "Upgrade")],
        );
        let rule = Status101SwitchingProtocols;
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols"
            ]),
        )
        .is_none());
    }

    #[rstest]
    fn mismatch_with_multiple_offered() {
        let tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", "h2c, websocket"), ("connection", "Upgrade")],
            101,
            &[("upgrade", "IRC/6.9"), ("connection", "Upgrade")],
        );
        let rule = Status101SwitchingProtocols;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        )
        .unwrap();
        assert!(v.message.contains("was not offered"));
    }

    // ── Edge cases ──

    #[rstest]
    fn upgrade_protocol_with_whitespace_matches() {
        let tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", " websocket "), ("connection", "Upgrade")],
            101,
            &[("upgrade", " websocket "), ("connection", "Upgrade")],
        );
        let rule = Status101SwitchingProtocols;
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols"
            ]),
        )
        .is_none());
    }

    #[rstest]
    fn multiple_upgrade_header_fields_combined() {
        // Client sends two separate Upgrade header fields
        let mut tx = crate::test_helpers::make_test_transaction_with_response(101, &[]);
        tx.request.version = "HTTP/1.1".into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("upgrade", "h2c"),
            ("connection", "Upgrade"),
        ]);
        // Append a second Upgrade header field
        tx.request
            .headers
            .append("upgrade", "websocket".parse().unwrap());
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[
            ("upgrade", "websocket"),
            ("connection", "Upgrade"),
        ]);
        let rule = Status101SwitchingProtocols;
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols"
            ]),
        )
        .is_none());
    }

    #[rstest]
    fn request_upgrade_whitespace_only_tokens_rejected() {
        let tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", " , , "), ("connection", "Upgrade")],
            101,
            &[("upgrade", "websocket"), ("connection", "Upgrade")],
        );
        let rule = Status101SwitchingProtocols;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        )
        .unwrap();
        assert!(v.message.contains("no protocol tokens"));
    }

    /// Both halves of "contains no protocol tokens" name the value they read.
    /// The sentence is true of every value that reaches it, so without the
    /// value in it an operator is told a field is empty and not which field
    /// line to go and look at -- and these two are the only report of the
    /// defect now that the WebSocket rule has stopped drawing the same entries
    /// beside them.
    #[rstest]
    /// The value named is the *combined* field value, which is what the reading
    /// was done on: the join that turns however many `Upgrade` lines into one
    /// list leaves each line's `OWS` where it is, and the finding trims the
    /// value's own ends, which § 5.5 keeps out of a field value, so ` , , ` is
    /// quoted back as `, ,`.
    #[case(&[("upgrade", " , , "), ("connection", "Upgrade")], &[("upgrade", "websocket"), ("connection", "Upgrade")], ", ,")]
    #[case(&[("upgrade", "websocket"), ("connection", "Upgrade")], &[("upgrade", ","), ("connection", "Upgrade")], ",")]
    fn a_field_naming_no_protocol_is_quoted_in_the_finding(
        #[case] req: &[(&str, &str)],
        #[case] resp: &[(&str, &str)],
        #[case] expected: &str,
    ) {
        let tx = make_upgrade_tx("HTTP/1.1", req, 101, resp);
        let v = crate::test_helpers::run_rule(
            &Status101SwitchingProtocols,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        )
        .unwrap();
        assert!(
            v.message.contains(&format!("`{expected}`")),
            "{}",
            v.message
        );
    }

    #[rstest]
    fn response_upgrade_whitespace_only_tokens_rejected() {
        let tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", "websocket"), ("connection", "Upgrade")],
            101,
            &[("upgrade", " , , "), ("connection", "Upgrade")],
        );
        let rule = Status101SwitchingProtocols;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        )
        .unwrap();
        assert!(v.message.contains("no protocol tokens"));
    }

    #[rstest]
    fn response_upgrade_unknown_protocol_mismatches() {
        let tx = make_upgrade_tx(
            "HTTP/1.1",
            &[("upgrade", "websocket"), ("connection", "Upgrade")],
            101,
            &[("upgrade", "TLS/1.0"), ("connection", "Upgrade")],
        );
        let rule = Status101SwitchingProtocols;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols",
            ]),
        )
        .unwrap();
        assert!(v.message.contains("was not offered"));
    }

    #[rstest]
    fn post_upgrade_no_violation_when_history_has_non_101() {
        let conn_id = Uuid::new_v4();
        let mut prev = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        prev.connection_id = Some(conn_id);
        prev.sequence_number = Some(0);

        let mut current = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        current.connection_id = Some(conn_id);
        current.sequence_number = Some(1);

        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
        let rule = Status101SwitchingProtocols;
        assert!(crate::test_helpers::run_rule(
            &rule,
            &current,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_101_switching_protocols"
            ]),
        )
        .is_none());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "status_101_switching_protocols");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
