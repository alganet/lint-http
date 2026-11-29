// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Test utilities for the rules crate.
//!
//! Re-exports the core fixtures (built on core types) and adds rule-layer
//! fixtures that need types defined here. Rule modules reach these through
//! `crate::test_helpers::…`.

pub use lint_http_core::test_helpers::*;

/// The configuration a user who copies `rule`'s shipped example runs under:
/// its `config_example()`, parsed, as the rule's whole table.
///
/// A test judging the published examples reads this rather than a list typed
/// into the test, since the examples are published beside the shipped list. A
/// copy agrees with it only until one of the two changes, and then judges the
/// examples under a configuration nobody runs.
pub fn make_shipped_config(rule: &dyn crate::rules::Rule) -> crate::config::Config {
    let mut cfg = crate::config::Config::default();
    let table: toml::Table = toml::from_str(rule.config_example())
        .unwrap_or_else(|e| panic!("{}: unreadable config_example: {e}", rule.id()));
    cfg.rules
        .insert(rule.id().into(), toml::Value::Table(table));
    cfg
}

/// Prepare `rule` under `cfg`, then dispatch one transaction through it — the
/// way the engine does, collapsed to one call for tests.
///
/// Returns the **first** finding, which for every single-finding rule is the
/// finding; tests of the multi-finding rules read [`run_rule_all`] instead.
/// Returns `None` when `prepare` rejects the config, which preserves what a
/// failed per-dispatch parse used to answer. Tests asserting *why*
/// preparation fails call `prepare` directly.
pub fn run_rule(
    rule: &dyn crate::rules::Rule,
    tx: &crate::http_transaction::HttpTransaction,
    history: &crate::transaction_history::TransactionHistory,
    cfg: &crate::config::Config,
) -> Option<crate::lint::Violation> {
    run_rule_all(rule, tx, history, cfg).into_iter().next()
}

/// `tx`, stamped a second after the newest entry of `history`, and so
/// recorded after every one of them, as the engine's history is.
///
/// A fixture that builds its request first and its past after it stamps them
/// in that order, and [`run_rule_all`] refuses a history stamped after the
/// request it is asked about. Only the stamp moves; the request still left its
/// duration before it, after every entry's own request had.
pub fn recorded_after(
    mut tx: crate::http_transaction::HttpTransaction,
    history: &crate::transaction_history::TransactionHistory,
) -> crate::http_transaction::HttpTransaction {
    if let Some(newest) = history.iter().map(|past| past.timestamp).max() {
        tx.timestamp = tx
            .timestamp
            .max(newest + jiff::SignedDuration::from_secs(1));
    }
    tx
}

/// Prepare `rule` under `cfg`, then dispatch one transaction and return every
/// finding. An unpreparable config yields the empty vector.
///
/// The context is built exactly as the engine builds one, catalogue included.
/// A rule test dispatches through here rather than calling `findings` itself,
/// so a rule reporting a declared defect resolves its severity the way it does
/// in production — and none of the 1,473 call sites has to know the catalogue
/// exists.
pub fn run_rule_all(
    rule: &dyn crate::rules::Rule,
    tx: &crate::http_transaction::HttpTransaction,
    history: &crate::transaction_history::TransactionHistory,
    cfg: &crate::config::Config,
) -> Vec<crate::lint::Violation> {
    // A history holds what was recorded before the exchange it is asked
    // about, and a record is stamped when it is assembled, so no entry of it
    // is stamped after `tx`. A fixture building its history after `tx` hands
    // the rule a past whose requests left after the one it judges, which a
    // reading of what the client could have seen rightly leaves out.
    assert!(
        history.iter().all(|past| past.timestamp <= tx.timestamp),
        "a history entry is stamped after the transaction it is asked about: build the history first, or stamp it earlier"
    );
    let Ok(resolved) = rule.prepare(cfg) else {
        return Vec::new();
    };
    let violations = crate::rules::violations_for(rule, cfg);
    let ctx = crate::rules::RuleContext::new(&resolved).with_violations(rule, &violations);
    ctx.reported(rule.findings(tx, history, &ctx))
}

/// Prepare `rule` under `cfg`, then dispatch one event through it — the way
/// the engine does, collapsed to one call for tests.
///
/// Returns `None` when `prepare` rejects the config, which preserves what a
/// direct `check_event` call answered when its own parse failed: the rule
/// yields nothing. Tests asserting *why* preparation fails call `prepare`
/// directly.
pub fn run_protocol_rule(
    rule: &dyn crate::rules::ProtocolRule,
    event: &crate::protocol_event::ProtocolEvent,
    history: &crate::protocol_event::ProtocolEventHistory,
    cfg: &crate::config::Config,
) -> Option<crate::lint::Violation> {
    let resolved = rule.prepare(cfg).ok()?;
    let violations = crate::rules::violations_for(rule, cfg);
    let ctx = crate::rules::RuleContext::new(&resolved).with_violations(rule, &violations);
    ctx.reported(rule.findings(event, history, &ctx))
        .into_iter()
        .next()
}
