// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! A `103 (Early Hints)` response, and the one thing a capture can say about it.
//!
//! RFC 8297 defines the status code and **states no requirement on the server
//! at all**. Every BCP 14 keyword in the document is either addressed to the
//! client — three of them — or a `MAY` handed to the server; the declines below
//! quote all five, which is every one the document contains. So a rule reporting a server's use of
//! `103` has to take its requirement from the document that defines what an
//! informational response *is*, which is RFC 9110 § 15, and the two sentences
//! this file rests on were cited nowhere in this tree.
//!
//! **What the model can hold.** A `103` is interim, and the requirement about it
//! is a relation between two responses to **one** request. An
//! [`HttpTransaction`](crate::http_transaction::HttpTransaction) has one
//! `response` field, so a capture in this format never holds both. That is what
//! makes the finding below the only one available — and it is why the check that
//! used to be here, comparing this transaction against the previous one for the
//! same client and target, could not have been about this requirement: two
//! transactions are two *requests*, and a second request to a URI answered with
//! a `103` is the document's ordinary case, not a defect.
// cite(RFC 9110 § 15): "A single request can have multiple associated responses: zero or more "interim" (non-final) responses with status codes in the "informational" (1xx) range, followed by exactly one "final" response with a status code in one of the other ranges."
//!
//! **Where the input comes from.** On the two upstream legs this proxy serves
//! through hyper, a `103` is discarded before anything here could see it — the
//! HTTP/1.x client returns `Ok(None)` for `100 | 102..=199` and reads on for the
//! final response, and the HTTP/2 client polls `h2`'s `poll_response`, which
//! skips interim headers to find the main response. On the HTTP/3 leg `h3`'s
//! `recv_response` returns the **first** HEADERS frame with no status-class test
//! of any kind, so a `103` from an HTTP/3 origin is taken for the response,
//! recorded as one, and relayed to the client as one. A capture recording a
//! `103` therefore comes either from that leg or from a tool other than this
//! proxy, and in both cases it records an exchange whose final response is not
//! in the capture. `lint-captures` over such a file is the other reader.
//!
//! **Declines.** RFC 8297's three client requirements are about what a client
//! does with the fields it received, which no captured message states:
// cite(RFC 8297 § 2): "Aside from performance optimizations, such evaluation of the 103 (Early Hints) response's header fields MUST NOT affect how the final response is processed."
// cite(RFC 8297 § 2): "A client MUST NOT interpret the 103 (Early Hints) response header fields as if they applied to the informational response itself (e.g., as metadata about the 103 (Early Hints) response)."
// cite(RFC 8297 § 2): "A client SHOULD NOT interpret the nonexistence of a header field in a 103 (Early Hints) response as a speculation that the header field is unlikely to be part of the final response."
//!
//! Its two server sentences are permissions, so neither a partial set of fields
//! nor a run of several `103`s is a finding:
// cite(RFC 8297 § 2): "A server MAY use a 103 (Early Hints) response to indicate only some of the header fields that are expected to be found in the final response."
// cite(RFC 8297 § 2): "A server MAY emit multiple 103 (Early Hints) responses with additional header fields as new information becomes available while the request is being processed."
//!
//! **§ 15.2's MUST NOT is not made here.** "Since HTTP/1.0 did not define any
//! 1xx status codes, a server MUST NOT send a 1xx response to an HTTP/1.0
//! client" is a sentence about the class, and this rule is scoped to one member
//! of it — so making the finding from here applied it to `103` alone and left a
//! `100 (Continue)` to an HTTP/1.0 client, which is the shape the sentence most
//! plainly covers, unreported. `status_1xx_vs_request_version` reads the class.
//! The version is declined below rather than falling through to the finding
//! this rule does make, because a response that may not be sent at all has one
//! repair.
//!
//! And comparing a `103`'s fields against the final response's is declined at
//! the source: the document says the repetition is typical and then says in the
//! next breath that not repeating is legitimate.
// cite(RFC 8297 § 2): "Typically, a server will include the header fields sent in a 103 (Early Hints) response in the final response as well."
// cite(RFC 8297 § 2): "However, there might be cases when this is not desirable, such as when the server learns that the header fields in the 103 (Early Hints) response are not correct before the final response is sent."

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::status::{RFC_9110_15, RFC_9110_15_2, STATUS_103_AMBIGUOUS};
use crate::violations::ViolationDef;

/// One entry: the interim response standing where the final one goes.
///
/// `status_1xx_forbidden` was declared here too, and reported from inside this
/// rule's gate on `103`. Its sentence is about the whole `1xx` class, so a
/// reading scoped to one status could only ever apply it to one member.
/// `status_1xx_vs_request_version` is scoped to the class and owns it now.
static DECLARED: &[&ViolationDef] = &[&STATUS_103_AMBIGUOUS];

/// Report a `103 (Early Hints)` recorded as a request's response.
pub struct Status103EarlyHintsBeforeFinal;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_8297_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 8297",
    section: Some("2"),
    url: "https://www.rfc-editor.org/rfc/rfc8297.html#section-2",
    note: "The status code's definition, which is the scope gate — and every one of the document's BCP 14 keywords: three requirements addressed to the client and two MAYs addressed to the server, so nothing here is a requirement this rule could enforce",
};
const RFC_8297_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 8297",
    section: Some("3"),
    url: "https://www.rfc-editor.org/rfc/rfc8297.html#section-3",
    note: "Why an interim response recorded as the answer is worth reporting rather than shrugging at: the document's Security Considerations are about a recipient mishandling an informational response as a final one",
};

impl RuleMeta for Status103EarlyHintsBeforeFinal {
    fn id(&self) -> &'static str {
        "status_103_early_hints_before_final"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "A `103 (Early Hints)` response is *interim*: RFC 9110 §15 gives a single request zero or more interim responses \"followed by exactly one final response\", and RFC 8297 §2 defines the status as telling the client that a final response is still likely to come. This rule reports a capture in which the response recorded for a request **is** the `103` — an exchange whose final response is not in the capture, or an interim response that some recipient took for the final one (RFC 8297 §3 describes exactly that mishandling). \n\n**A `103` answering an HTTP/1.0 request is not reported here.** RFC 9110 §15.2 makes it a MUST NOT — HTTP/1.0 defined no `1xx` status codes at all — and that sentence is about the whole class rather than about this status code, so applying it from a rule scoped to `103` left every other member of the class unreported. `status_1xx_vs_request_version` reads the class and makes that finding. This rule declines the version rather than adding a second finding beside it: a response that may not be sent under any circumstances has one repair, and the ambiguity below is a consequence of the message existing rather than a second thing to fix. The decline is exactly what that rule reports: a `103` recorded off an HTTP/2 or HTTP/3 leg answered a request of that version, that rule does not report it, and the `103` standing as the response is reported here.\n\n**What this rule does not report, and why.** A conforming `103` followed by a final response is not a defect and is not visible either: a transaction in this capture format has one response field, so a `103` and the final response for the same request are never both recorded. The check this rule used to make — a `103` for a client and target whose *previous* transaction had ended in a final response — was therefore not about RFC 9110 §15's requirement at all. Two transactions are two requests, and a repeat request to a URI answered with a `103` is the document's ordinary case; that finding is retired.\n\n**RFC 8297 states no requirement on a server.** Its three BCP 14 requirements — two MUST NOTs and a SHOULD NOT — are addressed to the client and concern what it does with the fields, which no captured message states. Its two server sentences are MAYs: a `103` may carry only some of the fields expected in the final response, and a server may emit several of them. Comparing a `103`'s fields against a final response's is declined at the source, since §2 calls the repetition typical and then names cases where omitting it is right.\n\n**Where a `103` in a capture comes from.** On the HTTP/1.x and HTTP/2 upstream legs this proxy discards interim responses before recording anything — hyper's HTTP/1.x client skips `100` and `102..=199` outright, and its HTTP/2 client reads `h2`'s main response, which steps over interim headers. The HTTP/3 leg does not: `h3`'s `recv_response` returns the first HEADERS frame whatever its status, so a `103` from an HTTP/3 origin becomes the recorded response. That leg and `lint-captures` over capture files written elsewhere are where this rule's findings live."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9110_15, RFC_9110_15_2, RFC_8297_2, RFC_8297_3]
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
                label: Some(
                    "— the response recorded for the request is the final one; a 103 that preceded it is not something this capture format holds",
                ),
                snippet: "> GET /resource HTTP/1.1\n\n< 200 OK\n< Content-Type: text/html; charset=utf-8\n< Link: </static/style.css>; rel=preload; as=style",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— the interim response is what the capture records as this request's answer, and no final response follows it",
                ),
                snippet: "> GET /resource HTTP/1.1\n\n< 103 Early Hints\n< Link: </static/style.css>; rel=preload; as=style",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some(
                    "— as far as this rule is concerned: HTTP/1.0 defined no 1xx status codes, and `status_1xx_vs_request_version` reports the response on §15.2's MUST NOT rather than this rule reporting the ambiguity beside it",
                ),
                snippet: "> GET /resource HTTP/1.0\n\n< 103 Early Hints\n< Link: </static/style.css>; rel=preload; as=style",
            },
        ]
    }
}

impl Rule for Status103EarlyHintsBeforeFinal {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        // Deliberately unread, and the rule is no longer in `STATEFUL_RULES`.
        // The requirement relates two responses to one request; a history entry
        // is a different request, so every question this rule can ask is
        // answered by the transaction in hand. Registering it anyway would make
        // the engine build a `ByResource` history nothing looks at.
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            let resp = tx.response.as_ref()?;

            // The scope gate. The sentence is the status code's definition, quoted
            // to its end: the clause after "final response" is what makes the
            // fields a *hint* about a message still to come, which is the whole
            // reason a `103` standing alone as an answer is worth a finding.
            // cite(RFC 8297 § 2): "The 103 (Early Hints) informational status code indicates to the client that the server is likely to send a final response with the header fields included in the informational response."
            if resp.status != 103 {
                return None;
            }

            // ── The HTTP/1.0 client, declined ──
            // The narrower fact wins, and it is no longer this rule's to state.
            // § 15.2's MUST NOT is about any `1xx`, so making it from a rule
            // gated on `103` applied it to one member of the class and left the
            // rest — a `100 (Continue)` above all — unreported.
            // `status_1xx_vs_request_version` is scoped to the class and makes
            // that finding for every member of it.
            //
            // The version is declined here rather than falling through to the
            // finding below, which is the behaviour the report had: a response
            // that may not be sent under any circumstances has one repair, and
            // "either the final response never arrived, or the interim one was
            // taken for it" describes a consequence of the message existing
            // rather than a second thing to fix. RFC 8297 § 3 spends its
            // Security Considerations on what goes wrong when a client cannot
            // place an informational response, and it worries about HTTP/1.1
            // clients — RFC 9110 turns the same concern into a requirement one
            // version down, where the client cannot have learned about `1xx` at
            // all, and that is the sentence the other rule cites.
            //
            // The decline asks the other rule's own question, not the version
            // alone: a `103` recorded off an HTTP/2 or HTTP/3 leg answered a
            // request of that version, the other rule does not report it, and
            // the response standing where the final one goes is this rule's
            // finding again.
            // cite(RFC 9110 § 15.2): "Since HTTP/1.0 did not define any 1xx status codes, a server MUST NOT send a 1xx response to an HTTP/1.0 client."
            if crate::helpers::status::is_1xx_to_http_1_0_client(
                resp.status,
                &tx.request.version,
                &resp.version,
            ) {
                return None;
            }

            // ── The interim response standing where the final one goes ──
            // § 15 is the requirement: interim responses are followed by exactly one
            // final response. This model records one response per request, so a
            // `103` in that slot is a capture of an exchange whose final response is
            // not there. RFC 8297 § 3 names the second reading of the same bytes and
            // is why the message states both: a recipient that took the interim
            // response for the final one records exactly this.
            // cite(RFC 9110 § 15.2): "The 1xx (Informational) class of status code indicates an interim response for communicating connection status or request progress prior to completing the requested action and sending a final response."
            // cite(RFC 8297 § 3): "In particular, an HTTP/1.1 client that mishandles an informational response as a final response is likely to consider all responses to the succeeding requests sent over the same connection to be part of the final response."
            Some(ctx.report_with(&STATUS_103_AMBIGUOUS, format!(
                    "103 (Early Hints) is recorded as the response to '{}', and a 103 is an interim \
                     response that exactly one final response has to follow: either the final \
                     response never arrived, or the interim one was taken for it",
                    tx.request.uri
                )))
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &Status103EarlyHintsBeforeFinal;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn cfg() -> crate::config::Config {
        crate::test_helpers::make_test_config_with_enabled_rules(&[
            "status_103_early_hints_before_final",
        ])
    }

    fn run(tx: &crate::http_transaction::HttpTransaction) -> Option<Violation> {
        crate::test_helpers::run_rule(
            &Status103EarlyHintsBeforeFinal,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg(),
        )
    }

    fn tx_with(status: u16, version: &str) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        tx.request.uri = "/resource".to_string();
        tx.request.version = version.to_string();
        tx
    }

    /// The one entry left, and the sentence it rests on: the interim response
    /// standing where the one final response goes. Nothing prohibits a `103`,
    /// which is what the id's `_ambiguous` ending says.
    #[test]
    fn the_finding_names_its_entry() {
        let found = run(&tx_with(103, "HTTP/1.1")).expect("a finding");
        assert_eq!(found.violation, "status_103_ambiguous");
        assert_eq!(found.severity, crate::lint::Severity::Warn);
    }

    /// The surrender, asserted from this side. `status_1xx_forbidden` is
    /// `status_1xx_vs_request_version`'s to report, over the whole class, and
    /// this rule says nothing at all about an HTTP/1.0 exchange — neither the
    /// entry it gave up nor the one it kept.
    #[test]
    fn an_http_1_0_request_is_declined_rather_than_answered() {
        assert!(run(&tx_with(103, "HTTP/1.0")).is_none());
        assert!(
            !Status103EarlyHintsBeforeFinal
                .violations()
                .iter()
                .any(|v| v.id == "status_1xx_forbidden"),
            "the entry is declared by the rule scoped to the class",
        );
    }

    /// The surrender covers what `status_1xx_vs_request_version` reports and
    /// no more. A `103` recorded off an HTTP/2 or HTTP/3 leg answered a request
    /// of that version, so the other rule says nothing about it, and the
    /// interim response standing as the response is this rule's again.
    #[rstest]
    #[case("HTTP/2.0")]
    #[case("HTTP/3.0")]
    fn an_http_1_0_request_answered_off_another_leg_is_reported(#[case] response: &str) {
        let mut tx = tx_with(103, "HTTP/1.0");
        tx.response.as_mut().expect("a response").version = response.to_string();
        let v = run(&tx).expect("the 103 stands as the response");
        assert_eq!(v.violation, "status_103_ambiguous");
    }

    #[test]
    fn id_and_scope() {
        let r = Status103EarlyHintsBeforeFinal;
        assert_eq!(r.id(), "status_103_early_hints_before_final");
        assert!(r.needs_response());
    }

    #[test]
    fn a_103_recorded_as_the_response_is_reported() {
        let v = run(&tx_with(103, "HTTP/1.1")).expect("a 103 in the response slot is the finding");
        assert!(v.message.contains("interim response"));
        assert!(v.message.contains("/resource"));
    }

    /// The `103` reaches this rule on every version, because § 15 is not a
    /// sentence about a messaging syntax. The HTTP/1.0 case is the one that
    /// answers differently, and it has its own test below.
    #[rstest]
    #[case("HTTP/1.1")]
    #[case("HTTP/2.0")]
    #[case("HTTP/3.0")]
    fn a_103_is_reported_on_every_version_that_has_1xx(#[case] version: &str) {
        assert!(run(&tx_with(103, version)).is_some());
    }

    /// The retired finding. Two transactions are two requests, and a repeat
    /// request answered with a `103` is RFC 8297's ordinary case — so this
    /// history, which the old check reported, now decides nothing. The current
    /// finding still fires, on the transaction in hand and for its own reason.
    #[test]
    fn a_103_after_a_previous_final_response_is_not_a_cross_transaction_finding() {
        let mut prev = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        prev.request.uri = "/resource".to_string();

        let tx = tx_with(103, "HTTP/1.1");
        let with_history = crate::test_helpers::run_rule(
            &Status103EarlyHintsBeforeFinal,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &cfg(),
        );
        assert_eq!(
            with_history.map(|v| v.message),
            run(&tx).map(|v| v.message),
            "history must not change the verdict"
        );
    }

    /// The other direction of the same retirement: a final response is what the
    /// model is *supposed* to hold, whatever preceded it.
    #[rstest]
    #[case(200)]
    #[case(204)]
    #[case(404)]
    #[case(500)]
    fn a_final_response_is_clean(#[case] status: u16) {
        assert!(run(&tx_with(status, "HTTP/1.1")).is_none());
    }

    /// This rule's id names one status, and the others are not its business.
    /// Every member of the class answering an HTTP/1.0 request now has an owner
    /// — `status_1xx_vs_request_version` — which is the gap this used to record.
    #[rstest]
    #[case(100)]
    #[case(101)]
    #[case(102)]
    fn other_informational_statuses_are_left_to_their_owners(#[case] status: u16) {
        assert!(run(&tx_with(status, "HTTP/1.1")).is_none());
    }

    /// A malformed version is not an HTTP/1.0 one, and must not silence the
    /// § 15 finding — `parse` failing is `http_version_syntax`'s report to
    /// make, and the decline above turns on a version that parses as HTTP/1.0
    /// rather than on one that fails to parse.
    #[rstest]
    #[case("HTTP/1.0.0")]
    #[case("http/1.0")]
    #[case("1.0")]
    #[case("")]
    fn an_unparseable_version_still_leaves_the_interim_finding(#[case] version: &str) {
        let v = run(&tx_with(103, version)).expect("the § 15 finding does not depend on a version");
        assert!(v.message.contains("interim response"));
    }

    #[test]
    fn no_response_is_ignored() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.uri = "/resource".to_string();
        assert!(run(&tx).is_none());
    }

    /// The published examples are messages this rule can actually see, which is
    /// the thing the old pair got wrong: both of them printed two responses to
    /// one request, and this format records one.
    #[test]
    fn published_examples_match_the_rules_verdicts() {
        // "The guard is green" and "the guard ran" are separate claims.
        let mut reported_count = 0;
        for ex in Status103EarlyHintsBeforeFinal.examples() {
            let status: u16 = if ex.snippet.contains("< 103 ") {
                103
            } else {
                200
            };
            let version = if ex.snippet.contains("HTTP/1.0") {
                "HTTP/1.0"
            } else {
                "HTTP/1.1"
            };
            let reported = run(&tx_with(status, version)).is_some();
            assert_eq!(
                reported,
                matches!(ex.compliance, crate::rules::Compliance::NonCompliant),
                "example {:?} does not match the rule's verdict",
                ex.label,
            );
            reported_count += usize::from(reported);
        }
        assert_eq!(
            reported_count, 1,
            "the one NonCompliant example must actually produce a finding"
        );
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "status_103_early_hints_before_final");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
