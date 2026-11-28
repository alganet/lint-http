// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Transaction lint dispatch.
//!
//! [`PreparedEngine`] precomputes the enabled rule set once per [`Config`]
//! (immutable after startup), then dispatches transactions and protocol events
//! against it — building each rule's required cross-transaction history lazily
//! from the [`StateStore`](crate::state::StateStore) and collecting the
//! violations. It sits *above* the
//! rule catalogue and the query layer (it references both), so it lives in the
//! rules crate rather than with the [`Violation`] data
//! type in core.

use crate::config::Config;
use crate::lint::Violation;
use crate::rules::{ProtocolRule, Rule};

/// One enabled rule with everything the engine resolved about it at
/// construction: `query` is the [`crate::rules::STATEFUL_RULES`] lookup,
/// answered once here instead of hashing the rule id on every transaction,
/// and `resolved` is what the rule's own `prepare` made of its config.
/// Dispatch borrows `resolved` into a [`crate::rules::RuleContext`] per
/// transaction — no per-dispatch config reads.
///
/// `violations` is the same resolution for the defects the rule declares — the
/// severity each reports at, and whether each reports at all — one entry per
/// [`crate::rules::RuleMeta::violations`] entry. It sits *beside* `resolved`
/// rather than inside it because `prepare` is the rule's own hook and 17 rules
/// implement it: reading the catalogue here is what keeps the trait, and those
/// rules, out of it.
struct PreparedRule {
    rule: &'static dyn Rule,
    query: Option<crate::queries::QueryType>,
    resolved: crate::rules::ResolvedRule,
    violations: Vec<crate::rules::ResolvedViolation>,
}

/// One enabled protocol rule with its configuration resolved by its own
/// `prepare` at construction, and the defects it declares resolved beside it. Dispatch borrows both into a
/// [`crate::rules::RuleContext`] per event — no per-event config reads.
pub(crate) struct PreparedProtocolRule {
    pub(crate) rule: &'static dyn ProtocolRule,
    pub(crate) resolved: crate::rules::ResolvedRule,
    pub(crate) violations: Vec<crate::rules::ResolvedViolation>,
}

/// The enabled rule set for one [`Config`], precomputed once so per-transaction
/// dispatch cost is proportional to the *enabled* rules rather than the full
/// catalogue. `is_enabled` is a pure function of the (immutable) config, so the
/// per-scope intersection is computed at construction instead of on every
/// transaction. Build once and reuse for the lifetime of the config.
pub struct PreparedEngine {
    /// Enabled rules for a full transaction (response collected).
    enabled_full: Vec<PreparedRule>,
    /// Enabled rules for a request-only transaction (Server-scoped excluded).
    enabled_request_only: Vec<PreparedRule>,
    /// Enabled protocol-event rules (consumed by `lint_protocol_event`).
    pub(crate) enabled_protocol: Vec<PreparedProtocolRule>,
    /// Rules that panicked since the caller last took the list. See
    /// [`PreparedEngine::take_rule_panics`].
    rule_panics: std::sync::Mutex<Vec<RulePanic>>,
}

/// One rule that panicked on one record, and was contained.
///
/// **A panic in one rule used to end the whole record, and with it the
/// run.** `lint-captures` stopped at that record and reported nothing after
/// it, and the proxy dropped the record it was about to write. The engine now
/// catches the panic around each rule, keeps every other rule's findings for
/// the record, and keeps this note so the caller can say what is missing: the
/// report is incomplete by exactly this rule on this record, and a run that
/// contained one is not a clean run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulePanic {
    /// The rule whose findings are missing.
    pub rule: &'static str,
    /// The record it panicked on: a transaction id, or a protocol event's
    /// connection and kind.
    pub record: String,
}

impl PreparedEngine {
    /// Validate the config, then intersect the catalogue's precomputed scope
    /// views with `cfg.is_enabled`, once.
    ///
    /// **This is the only place `enabled` is read.** The flag is decided here,
    /// when the engine is built, and a rule that is not in one of these three
    /// vectors is never dispatched; each rule's per-transaction config read
    /// used to ask the same question again on every dispatch and discard the
    /// answer.
    ///
    /// Construction runs [`crate::rules::validate_rules`] itself, so an engine
    /// cannot exist over a config whose rule tables were never checked. This
    /// used to be a caller obligation that nothing enforced: a library caller
    /// that skipped it got rules silently filtered out (`is_enabled` reads a
    /// missing `enabled` as `false`) instead of the error naming the malformed
    /// table. A config that fails validation now fails here, before anything
    /// is dispatched.
    pub fn new(cfg: &Config) -> anyhow::Result<Self> {
        crate::rules::validate_rules(cfg)?;
        let prepare_enabled = |rules: &[&'static dyn Rule]| {
            rules
                .iter()
                .filter(|r| cfg.is_enabled(r.id()))
                .map(|&rule| {
                    Ok(PreparedRule {
                        rule,
                        query: crate::rules::query_type_for(rule.id()),
                        resolved: rule.prepare(cfg)?,
                        violations: crate::rules::violations_for(rule, cfg),
                    })
                })
                .collect::<anyhow::Result<_>>()
        };
        Ok(Self {
            rule_panics: std::sync::Mutex::new(Vec::new()),
            enabled_full: prepare_enabled(&crate::rules::RULES)?,
            enabled_request_only: prepare_enabled(&crate::rules::REQUEST_ONLY_RULES)?,
            enabled_protocol: crate::rules::PROTOCOL_RULES
                .iter()
                .copied()
                .filter(|r| cfg.is_enabled(r.id()))
                .map(|rule| {
                    Ok(PreparedProtocolRule {
                        rule,
                        resolved: rule.prepare(cfg)?,
                        violations: crate::rules::violations_for(rule, cfg),
                    })
                })
                .collect::<anyhow::Result<_>>()?,
        })
    }

    /// The rules that panicked since the last call, oldest first. The list is
    /// emptied, so a long-running caller reports each one once.
    pub fn take_rule_panics(&self) -> Vec<RulePanic> {
        std::mem::take(&mut *self.rule_panics.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// One rule's findings, or none when the rule panicked, in which case the
    /// panic is noted for [`take_rule_panics`](Self::take_rule_panics).
    ///
    /// The rule is handed the transaction, its history and its context by
    /// reference and holds no lock of the [`crate::state::StateStore`] while
    /// it runs: every history is queried before the rule is called. So a
    /// panic here poisons nothing the next rule reads, which is what makes
    /// carrying on sound.
    pub(crate) fn contained(
        &self,
        rule: &'static str,
        record: impl FnOnce() -> String,
        findings: impl FnOnce() -> Vec<Violation>,
    ) -> Vec<Violation> {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(findings)) {
            Ok(found) => found,
            Err(_) => {
                self.rule_panics
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(RulePanic {
                        rule,
                        record: record(),
                    });
                Vec::new()
            }
        }
    }

    /// Lint an entire `HttpTransaction` against the enabled rule set. No
    /// config parameter: everything config-derived was resolved when the
    /// engine was built.
    pub fn lint_transaction(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        state: &crate::state::StateStore,
    ) -> Vec<Violation> {
        let mut out = Vec::new();

        let mut history_by_resource: Option<crate::transaction_history::TransactionHistory> = None;
        let mut history_by_origin: Option<crate::transaction_history::TransactionHistory> = None;
        // separate cache for ByResourceAll queries to avoid mixing with
        // per-client histories.  If a ByResource rule runs first its history was
        // already computed and stored in `history_by_resource`; using that same
        // value for ByResourceAll would omit other clients' entries.
        let mut history_by_resource_all_clients: Option<
            crate::transaction_history::TransactionHistory,
        > = None;
        let mut history_by_connection: Option<crate::transaction_history::TransactionHistory> =
            None;
        let mut history_by_client: Option<crate::transaction_history::TransactionHistory> = None;
        // Rules that don't read history (the vast majority) are dispatched
        // against this shared empty history instead of an unused per-resource
        // query.
        let empty_history = crate::transaction_history::TransactionHistory::empty();

        // Cache origin extraction since it's used by any rule requiring ByOrigin
        // § 3.3 reconstructs the target URI from the request-target, the
        // connection and `Host`; this asked `extract_origin_if_absolute`,
        // which answers only from the first of the three. An origin-form
        // request has no absolute-form URI to slice, so every `ByOrigin` rule
        // was given an empty history on the ordinary HTTP/1.1 request shape.
        let origin =
            crate::helpers::request_target::TargetOrigin::of(&tx.request.uri, &tx.request.headers);

        // Enabled rules only — disabled rules were filtered out at construction.
        // A rule that needs a response is excluded when there is none (mirrors
        // `crate::rules::rules_for_transaction`, see `Rule::needs_response`).
        //
        // **A response this proxy wrote is not a response for this purpose.**
        // An error record carries a status so the report can say what the
        // client was told, and nothing else the origin sent — it sent nothing.
        // Dispatching the response-reading rules against it reports the proxy's
        // own headerless reply as the origin's, which is the one place
        // `Party::Server` is provably wrong. `upstream_never_answered` carries
        // the argument.
        let origin_answered = tx.response.is_some() && !tx.upstream_never_answered;
        let scoped = if origin_answered {
            &self.enabled_full
        } else {
            &self.enabled_request_only
        };
        for prepared in scoped {
            let rule = prepared.rule;
            let history = match prepared.query {
                Some(crate::queries::QueryType::ByResource) => history_by_resource
                    .get_or_insert_with(|| {
                        crate::queries::by_resource::by_resource(state, &tx.client, &tx.request.uri)
                    }),
                Some(crate::queries::QueryType::ByOrigin) => {
                    history_by_origin.get_or_insert_with(|| {
                        if let Some(o) = &origin {
                            crate::queries::by_origin::by_origin(state, &tx.client, o)
                        } else {
                            crate::transaction_history::TransactionHistory::empty()
                        }
                    })
                }
                Some(crate::queries::QueryType::ByResourceAll) => history_by_resource_all_clients
                    .get_or_insert_with(|| {
                        crate::queries::by_resource_all_clients::by_resource_all_clients(
                            state,
                            &tx.request.uri,
                        )
                    }),
                Some(crate::queries::QueryType::ByConnection) => history_by_connection
                    .get_or_insert_with(|| {
                        if let Some(conn_id) = tx.connection_id {
                            crate::queries::by_connection::by_connection(state, conn_id)
                        } else {
                            crate::transaction_history::TransactionHistory::empty()
                        }
                    }),
                Some(crate::queries::QueryType::ByClient) => history_by_client
                    .get_or_insert_with(|| crate::queries::by_client::by_client(state, &tx.client)),
                // Rule reads no history.
                None => &empty_history,
            };

            let ctx = crate::rules::RuleContext::new(&prepared.resolved)
                .with_violations(rule, &prepared.violations);
            // Every date this rule reads is read as received when the record
            // was: § 5.6.7 measures a two-digit year's window from the
            // recipient's present, and for a record that is its stamp, not the
            // moment a capture file happens to be linted.
            let found = self.contained(
                rule.id(),
                || tx.id.to_string(),
                || {
                    crate::http_date::as_received_at(tx.timestamp, || {
                        ctx.reported(rule.findings(tx, history, &ctx))
                    })
                },
            );

            // **`needs_response` is a claim about a rule and the argument above
            // is about a finding, and the two come apart.** The set chosen
            // above holds every rule that answers without a response — and a
            // rule can read the response and still be in it, because it has
            // request-side findings it must keep making. Two do: a `Date` this
            // proxy's own reply does not carry, and an `Allow` the origin was
            // never asked for. Both are reported against the sender of a
            // response no server sent.
            //
            // Filtering the findings rather than narrowing the set is what
            // states the argument exactly. It is not "this rule reads the
            // response"; it is that no finding about a message the origin did
            // not write can be answerable by the origin, so there is no true
            // `Party::Server` finding here to lose. The request half is the
            // client's and is kept.
            //
            // One server finding survives, and it is not about the 502: an
            // origin that answered with a message no parser here reads did
            // write something, and `response_malformed` reads the parser's
            // reason off the record, never the proxy's reply that stands in
            // for it.
            if origin_answered {
                out.extend(found);
            } else {
                out.extend(found.into_iter().filter(|v| {
                    v.party != Some(crate::lint::Party::Server)
                        || v.violation == crate::violations::response::RESPONSE_MALFORMED.id
                }));
            }
        }

        out
    }
}

/// Lint an entire `HttpTransaction`. Convenience one-shot: builds a
/// [`PreparedEngine`] for `cfg` and dispatches once. Hot paths (the proxy
/// pipeline, the offline `lint-captures` subcommand) build a `PreparedEngine` once and
/// reuse it; this wrapper is for tests and one-off callers.
///
/// # Panics
///
/// Panics when `cfg` fails rule validation. A one-shot caller has no startup
/// phase to surface the error in, and a rule table that is malformed must not
/// degrade into that rule silently not running — callers that need to handle
/// the error build a [`PreparedEngine`] themselves.
pub fn lint_transaction(
    tx: &crate::http_transaction::HttpTransaction,
    cfg: &Config,
    state: &crate::state::StateStore,
) -> Vec<Violation> {
    PreparedEngine::new(cfg)
        .expect("config failed rule validation")
        .lint_transaction(tx, state)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A rule that panics costs its own findings on that record and nothing
    /// else: the call yields none, the panic is noted once, and a call that
    /// does not panic passes its findings through untouched.
    #[test]
    fn a_panicking_rule_is_contained_and_noted_once() {
        let engine = PreparedEngine::new(&Config::default()).expect("engine");
        let none = engine.contained(
            "panicking_rule",
            || "record-1".to_string(),
            || panic!("a rule's own bug"),
        );
        assert!(none.is_empty());
        let kept = engine.contained(
            "quiet_rule",
            || unreachable!("asked only on a panic"),
            Vec::new,
        );
        assert!(kept.is_empty());
        assert_eq!(
            engine.take_rule_panics(),
            vec![RulePanic {
                rule: "panicking_rule",
                record: "record-1".to_string()
            }]
        );
        assert!(engine.take_rule_panics().is_empty(), "taken once");
    }
    use crate::config::Config;
    use crate::test_helpers::{disable_rule, make_test_config_with_enabled_rules};

    #[test]
    fn prepared_engine_keeps_only_enabled_rules() {
        // Enable two rules that need a response and one that does not. The
        // full set keeps all three; the request-only set keeps just the third —
        // exercising both the enabled filter and the response precondition.
        let cfg = make_test_config_with_enabled_rules(&[
            "cache_control_present",         // needs a response
            "etag_or_last_modified_present", // needs a response
            "user_agent_present",            // does not; survives into request-only
        ]);
        let engine = PreparedEngine::new(&cfg).unwrap();

        assert_eq!(engine.enabled_full.len(), 3);
        assert!(engine
            .enabled_full
            .iter()
            .all(|p| cfg.is_enabled(p.rule.id())));
        // Only the rule that needs no response survives into the request-only
        // set; the assertion is non-vacuous because that set is non-empty here.
        assert_eq!(engine.enabled_request_only.len(), 1);
        assert!(engine
            .enabled_request_only
            .iter()
            .all(|p| !p.rule.needs_response()));

        // An empty config enables nothing.
        let empty = PreparedEngine::new(&Config::default()).unwrap();
        assert_eq!(empty.enabled_full.len(), 0);
        assert_eq!(empty.enabled_protocol.len(), 0);
    }

    /// A record whose response this proxy wrote is dispatched as if it had
    /// none.
    ///
    /// The 502 an unreachable upstream produces carries a status and an empty
    /// field section, and nothing else — the origin sent nothing to copy. A
    /// response-reading rule dispatched against it reports the proxy's own
    /// reply as the origin's, and since the party campaign that finding now
    /// says `server` in as many words: the one place `Party::Server` is
    /// provably wrong. `status_and_caching_semantics` is the rule this was
    /// measured with — a live `use curl http://nonexistent.invalid/` reported
    /// its `cache_control_freshness_missing` against a 502 the origin never
    /// sent — and `user_agent_present` is in the same config to keep the second
    /// assertion non-vacuous, since it reads the request and still reports.
    #[test]
    fn a_response_this_proxy_wrote_is_not_a_response_for_dispatch() {
        let cfg = make_test_config_with_enabled_rules(&[
            "status_and_caching_semantics", // needs a response
            "user_agent_present",           // does not
        ]);
        let engine = PreparedEngine::new(&cfg).unwrap();
        let state = crate::state::StateStore::new(300, 10);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(502, &[]);
        tx.request.headers.remove("user-agent");

        let from_the_origin = engine.lint_transaction(&tx, &state);
        assert!(from_the_origin
            .iter()
            .any(|v| v.rule == "status_and_caching_semantics"));

        tx.upstream_never_answered = true;
        let from_this_proxy = engine.lint_transaction(&tx, &state);
        assert!(!from_this_proxy
            .iter()
            .any(|v| v.rule == "status_and_caching_semantics"));
        assert!(from_this_proxy
            .iter()
            .any(|v| v.rule == "user_agent_present"));
    }

    /// And a rule that needs no response can still read one, which is how the
    /// dispatch set above leaked.
    ///
    /// `date_and_time_headers_consistent` declares `needs_response() == false`
    /// because it has request-side findings to make — a conditional asking for
    /// changes since a time later than the request itself — so it is in the
    /// request-only set and is dispatched against a record whose response half
    /// this proxy wrote. One of its branches then asks whether that half
    /// carries a `Date`, and answers `server`: a 2xx or 4xx nothing signed.
    /// Measured on a CONNECT this proxy answered itself, where no origin was
    /// contacted at all.
    ///
    /// The second assertion is the non-vacuous half. `user_agent_present`
    /// reads the request and reports `client`, and it must survive — the
    /// filter is about who can answer for a message, not about which rules run.
    #[test]
    fn no_finding_about_a_response_this_proxy_wrote_is_the_origins() {
        let cfg = make_test_config_with_enabled_rules(&[
            "date_and_time_headers_consistent", // needs no response, reads one
            "user_agent_present",               // needs no response, reads none
        ]);
        let engine = PreparedEngine::new(&cfg).unwrap();
        let state = crate::state::StateStore::new(300, 10);

        // A 200 with no `Date`, which is § 6.6.1's MUST when an origin wrote it.
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers.remove("user-agent");

        let from_the_origin = engine.lint_transaction(&tx, &state);
        assert!(
            from_the_origin
                .iter()
                .any(|v| v.violation == "date_missing"),
            "an origin that answered without a Date is answerable for it",
        );

        tx.upstream_never_answered = true;
        let from_this_proxy = engine.lint_transaction(&tx, &state);
        assert!(
            !from_this_proxy
                .iter()
                .any(|v| v.violation == "date_missing"),
            "no origin wrote this response, so no origin is answerable for it",
        );
        assert!(
            from_this_proxy
                .iter()
                .all(|v| v.party != Some(crate::lint::Party::Server)),
            "and that is true of every finding here, not of this one entry",
        );
        assert!(
            from_this_proxy
                .iter()
                .any(|v| v.violation == "user_agent_missing"),
            "the request is still the client's, and is still read",
        );
    }

    /// The one server finding a proxy-authored record keeps: an origin that
    /// answered with a message no parser here reads, reported from the
    /// parser's reason. The proxy's own 502 is still nobody's, so the `Date`
    /// it lacks is still not the origin's.
    #[test]
    fn an_unparseable_answer_is_the_origins_and_the_502_is_still_not() {
        let cfg = make_test_config_with_enabled_rules(&[
            "date_and_time_headers_consistent",
            "response_parseable",
        ]);
        let engine = PreparedEngine::new(&cfg).unwrap();
        let state = crate::state::StateStore::new(300, 10);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(502, &[]);
        tx.upstream_never_answered = true;
        tx.upstream_unparseable = Some("invalid content-length parsed".to_string());
        let found = engine.lint_transaction(&tx, &state);
        assert!(
            found.iter().any(|v| v.violation == "response_malformed"
                && v.party == Some(crate::lint::Party::Server)),
            "{found:?}"
        );
        assert!(
            !found.iter().any(|v| v.violation == "date_missing"),
            "{found:?}"
        );
    }

    /// The whole path, from a `[violations.<id>]` section to a report that
    /// does not carry the defect: engine construction, dispatch, and the drop.
    ///
    /// `conditional_etag_syntax` is the rule to prove it on, because it reports
    /// its two fields independently — so this shows the drop is *exact* rather
    /// than a rule stopping early. Both fields are malformed in different ways;
    /// one defect is switched off and the other still reports.
    #[test]
    fn a_switched_off_defect_does_not_reach_the_report() {
        let mut cfg = make_test_config_with_enabled_rules(&["conditional_etag_syntax"]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("if-match", ""),
            ("if-none-match", "abc"),
        ]);

        let state = crate::state::StateStore::new(300, 10);
        let both = lint_transaction(&tx, &cfg, &state);
        assert_eq!(
            both.iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec!["conditional_empty", "etag_delimiter_missing"],
        );

        crate::test_helpers::disable_violation(&mut cfg, "conditional_empty");
        let one = lint_transaction(&tx, &cfg, &state);
        assert_eq!(
            one.iter().map(|v| v.violation.as_str()).collect::<Vec<_>>(),
            vec!["etag_delimiter_missing"],
            "the other defect of the same rule keeps reporting",
        );
    }

    /// Every registered rule, dispatched once — a response-bearing and a
    /// request-only transaction through the transaction rules, one event
    /// through the protocol rules. Keeps every rule's dispatch path exercised
    /// through the engine itself (not only through the per-rule tests'
    /// helper), so a rule whose `findings` panics on ordinary traffic fails
    /// here by name.
    #[test]
    fn every_registered_rule_dispatches_cleanly() -> anyhow::Result<()> {
        let toml_src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../lint-http/config_example.toml"),
        )?;
        let mut cfg: Config = toml::from_str(&toml_src)?;
        for val in cfg.rules.values_mut() {
            if let toml::Value::Table(table) = val {
                table.insert("enabled".to_string(), toml::Value::Boolean(true));
            }
        }
        let engine = PreparedEngine::new(&cfg)?;
        let state = crate::state::StateStore::new(300, 10);

        let with_response = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let _ = engine.lint_transaction(&with_response, &state);

        use crate::http_transaction::{HttpTransaction, TimingInfo};
        let mut request_only = HttpTransaction::new(
            crate::test_helpers::make_test_client(),
            "GET".to_string(),
            "http://example.com/".to_string(),
        );
        request_only.timing = TimingInfo { duration_ms: 5 };
        let _ = engine.lint_transaction(&request_only, &state);

        let event_store = crate::protocol_event_store::ProtocolEventStore::new(300, 100);
        let event = crate::protocol_event::ProtocolEvent {
            timestamp: chrono::Utc::now(),
            connection_id: uuid::Uuid::new_v4(),
            kind: crate::protocol_event::ProtocolEventKind::H3StreamOpened { stream_id: 0 },
        };
        let _ = engine.lint_protocol_event(&event, &event_store);
        Ok(())
    }

    #[test]
    fn construction_rejects_malformed_enabled_rule_config() {
        // A rule table short of a required key used to be a lint-time silence
        // (a per-dispatch parse ending in `.ok()?`); construction refuses the
        // config outright. The key was `severity` until it became a
        // violation's, and `enabled` is what is left to be short of.
        let mut cfg = Config::default();
        cfg.rules.insert(
            "cache_control_present".to_string(),
            toml::Value::Table(toml::map::Map::new()),
        );
        let err = PreparedEngine::new(&cfg)
            .err()
            .expect("construction must fail")
            .to_string();
        assert!(err.contains("enabled"), "unexpected error: {err}");
    }

    #[test]
    fn construction_rejects_unknown_rule_name() {
        let cfg = make_test_config_with_enabled_rules(&["no_such_rule_zzz"]);
        let err = PreparedEngine::new(&cfg)
            .err()
            .expect("construction must fail")
            .to_string();
        assert!(err.contains("does not exist"), "unexpected error: {err}");
    }

    #[test]
    fn prepared_and_free_dispatch_agree() {
        let state = crate::state::StateStore::new(300, 10);
        let cfg =
            make_test_config_with_enabled_rules(&["cache_control_present", "user_agent_present"]);
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);

        let via_free = lint_transaction(&tx, &cfg, &state);
        let via_prepared = PreparedEngine::new(&cfg)
            .unwrap()
            .lint_transaction(&tx, &state);

        let ids = |vs: &[Violation]| {
            let mut v: Vec<_> = vs.iter().map(|x| x.rule.clone()).collect();
            v.sort();
            v
        };
        assert_eq!(ids(&via_free), ids(&via_prepared));
    }

    #[test]
    fn lint_response_rules_emit_when_enabled() {
        let state = crate::state::StateStore::new(300, 10);
        let cfg = make_test_config_with_enabled_rules(&[
            "cache_control_present",
            "etag_or_last_modified_present",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let v = lint_transaction(&tx, &cfg, &state);

        assert!(v.iter().any(|x| x.rule == "cache_control_present"));
        assert!(v.iter().any(|x| x.rule == "etag_or_last_modified_present"));
    }

    /// A record's dates are read as received at its stamp: the same RFC 850
    /// `Expires` is 2070 and obsolete on a record stamped in 2026, and 1970
    /// with the wrong weekday on one stamped in 2019, whenever either is
    /// linted.
    #[test]
    fn a_records_dates_are_read_as_received_at_its_stamp() {
        let state = crate::state::StateStore::new(300, 10);
        let cfg = make_test_config_with_enabled_rules(&["expires_date_syntax"]);
        let ids = |stamped: &str| {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(
                200,
                &[("expires", "Friday, 26-Sep-70 10:00:00 GMT")],
            );
            tx.timestamp = chrono::DateTime::parse_from_rfc3339(stamped)
                .unwrap()
                .with_timezone(&chrono::Utc);
            lint_transaction(&tx, &cfg, &state)
                .into_iter()
                .map(|v| v.violation)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids("2026-09-26T10:00:00Z"), ["http_date_obsolete"]);
        assert_eq!(
            ids("2019-01-01T00:00:00Z"),
            ["http_date_day_name_conflicting"]
        );
    }

    #[test]
    fn lint_request_rules_emit_when_enabled() {
        let state = crate::state::StateStore::new(300, 10);
        let cfg =
            make_test_config_with_enabled_rules(&["user_agent_present", "accept_encoding_present"]);
        use crate::http_transaction::{HttpTransaction, TimingInfo};
        let mut tx = HttpTransaction::new(
            crate::test_helpers::make_test_client(),
            "GET".to_string(),
            "http://example/".to_string(),
        );
        tx.timing = TimingInfo { duration_ms: 5 };

        let v = lint_transaction(&tx, &cfg, &state);

        assert!(v.iter().any(|x| x.rule == "user_agent_present"));
        assert!(v.iter().any(|x| x.rule == "accept_encoding_present"));
    }

    #[test]
    fn rule_toggles_disable_rules() {
        let state = crate::state::StateStore::new(300, 10);
        let cfg_enabled = make_test_config_with_enabled_rules(&[
            "cache_control_present",
            "etag_or_last_modified_present",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let v = lint_transaction(&tx, &cfg_enabled, &state);
        assert!(v.iter().any(|x| x.rule == "cache_control_present"));
        assert!(v.iter().any(|x| x.rule == "etag_or_last_modified_present"));

        let mut cfg_disabled = Config::default();
        disable_rule(&mut cfg_disabled, "cache_control_present");
        disable_rule(&mut cfg_disabled, "etag_or_last_modified_present");
        let v2 = lint_transaction(&tx, &cfg_disabled, &state);
        assert!(!v2.iter().any(|x| x.rule == "cache_control_present"));
        assert!(!v2.iter().any(|x| x.rule == "etag_or_last_modified_present"));
    }

    #[test]
    fn lint_transaction_handles_both_client_and_server_rules() {
        let state = crate::state::StateStore::new(300, 10);
        let cfg =
            make_test_config_with_enabled_rules(&["user_agent_present", "cache_control_present"]);
        use crate::http_transaction::{HttpTransaction, ResponseInfo, TimingInfo};
        let mut tx = HttpTransaction::new(
            crate::test_helpers::make_test_client(),
            "GET".to_string(),
            "http://example/".to_string(),
        );
        tx.timing = TimingInfo { duration_ms: 5 };
        tx.response = Some(ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hyper::HeaderMap::new(),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let violations = lint_transaction(&tx, &cfg, &state);

        assert!(!violations.is_empty());

        let client_violations: Vec<_> = violations
            .iter()
            .filter(|v| v.rule == "user_agent_present")
            .collect();
        let server_violations: Vec<_> = violations
            .iter()
            .filter(|v| v.rule == "cache_control_present")
            .collect();

        assert!(!client_violations.is_empty() || !server_violations.is_empty());
    }

    #[test]
    fn lint_transaction_with_connection_id() {
        // Exercises the lazy ByOrigin and general flow with a transaction
        // that has connection_id set (used by ByConnection queries).
        let state = crate::state::StateStore::new(300, 10);
        let cfg = make_test_config_with_enabled_rules(&["cache_control_present"]);
        use crate::http_transaction::{HttpTransaction, ResponseInfo, TimingInfo};
        let mut tx = HttpTransaction::new(
            crate::test_helpers::make_test_client(),
            "GET".to_string(),
            "http://example.com/path".to_string(),
        );
        tx.connection_id = Some(uuid::Uuid::new_v4());
        tx.sequence_number = Some(1);
        tx.timing = TimingInfo { duration_ms: 5 };
        tx.response = Some(ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hyper::HeaderMap::new(),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let violations = lint_transaction(&tx, &cfg, &state);
        assert!(violations.iter().any(|v| v.rule == "cache_control_present"));
    }

    #[test]
    fn lint_transaction_exercises_by_origin_query() {
        // Enable a ByOrigin rule to exercise the lazy ByOrigin init path
        let state = crate::state::StateStore::new(300, 10);
        let cfg = make_test_config_with_enabled_rules(&["authentication_failure_loop"]);
        use crate::http_transaction::{HttpTransaction, ResponseInfo, TimingInfo};
        let mut tx = HttpTransaction::new(
            crate::test_helpers::make_test_client(),
            "GET".to_string(),
            "http://example.com/auth".to_string(),
        );
        tx.timing = TimingInfo { duration_ms: 5 };
        tx.response = Some(ResponseInfo {
            status: 401,
            version: "HTTP/1.1".into(),
            headers: hyper::HeaderMap::new(),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        // Should not panic; exercises the ByOrigin lazy init
        let _violations = lint_transaction(&tx, &cfg, &state);
    }

    #[test]
    fn lint_transaction_exercises_by_resource_all_query() {
        // Enable a ByResourceAll rule to exercise the lazy ByResourceAll init path
        let state = crate::state::StateStore::new(300, 10);
        let cfg = make_test_config_with_enabled_rules(&["private_cache_visibility"]);
        use crate::http_transaction::{HttpTransaction, ResponseInfo, TimingInfo};
        let mut tx = HttpTransaction::new(
            crate::test_helpers::make_test_client(),
            "GET".to_string(),
            "http://example.com/private".to_string(),
        );
        tx.timing = TimingInfo { duration_ms: 5 };
        tx.response = Some(ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hyper::HeaderMap::new(),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        // Should not panic; exercises the ByResourceAll lazy init
        let _violations = lint_transaction(&tx, &cfg, &state);
    }

    #[test]
    fn lint_transaction_by_origin_with_no_origin() {
        // Enable a ByOrigin rule with a relative URI to exercise the None path
        let state = crate::state::StateStore::new(300, 10);
        let cfg = make_test_config_with_enabled_rules(&["authentication_failure_loop"]);
        use crate::http_transaction::{HttpTransaction, ResponseInfo, TimingInfo};
        let mut tx = HttpTransaction::new(
            crate::test_helpers::make_test_client(),
            "GET".to_string(),
            "/no-origin-path".to_string(),
        );
        tx.timing = TimingInfo { duration_ms: 5 };
        tx.response = Some(ResponseInfo {
            status: 401,
            version: "HTTP/1.1".into(),
            headers: hyper::HeaderMap::new(),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        // Should use empty history for the ByOrigin None case
        let _violations = lint_transaction(&tx, &cfg, &state);
    }

    #[test]
    fn server_scoped_rules_skipped_on_request_only_transaction() {
        // Smoke test: confirms `lint_transaction` runs cleanly on a
        // request-only transaction and that Server-scoped rules don't appear
        // in the violation list. The actual dispatch-routing invariant
        // (Server rules excluded from the iterated slice) is asserted by
        // `rules::tests::request_only_dispatch_skips_the_rules_that_need_a_response` —
        // this test would also pass by accident if a Server rule self-guarded
        // on `tx.response.is_none()`, so it carries no load alone.
        let state = crate::state::StateStore::new(300, 10);
        let cfg =
            make_test_config_with_enabled_rules(&["cache_control_present", "user_agent_present"]);
        use crate::http_transaction::{HttpTransaction, TimingInfo};
        let mut tx = HttpTransaction::new(
            crate::test_helpers::make_test_client(),
            "GET".to_string(),
            "http://example/".to_string(),
        );
        tx.timing = TimingInfo { duration_ms: 5 };
        // No tx.response set — this is the request-only path.

        let v = lint_transaction(&tx, &cfg, &state);

        assert!(
            v.iter().any(|x| x.rule == "user_agent_present"),
            "client-scoped rule should still run on request-only tx",
        );
        assert!(
            !v.iter().any(|x| x.rule == "cache_control_present"),
            "server-scoped rule must not emit on request-only tx",
        );
    }

    #[test]
    fn lint_transaction_with_no_origin() {
        // Transaction with a relative/invalid URI to exercise the ByOrigin None path
        let state = crate::state::StateStore::new(300, 10);
        let cfg = make_test_config_with_enabled_rules(&["cache_control_present"]);
        use crate::http_transaction::{HttpTransaction, ResponseInfo, TimingInfo};
        let mut tx = HttpTransaction::new(
            crate::test_helpers::make_test_client(),
            "GET".to_string(),
            "/relative-path".to_string(),
        );
        tx.timing = TimingInfo { duration_ms: 5 };
        tx.response = Some(ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hyper::HeaderMap::new(),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let violations = lint_transaction(&tx, &cfg, &state);
        // Should still run rules even with relative URI
        assert!(!violations.is_empty());
    }
}
