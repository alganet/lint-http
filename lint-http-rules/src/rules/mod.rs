// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::queries::QueryType;
use crate::violations::ViolationDef;
use linkme::distributed_slice;
use std::sync::LazyLock;

/// The one key a rule's table must carry, checked once at startup.
///
/// `enabled` must be present and a boolean. **It used to be two**: a rule table
/// also had to name a `severity`, which every finding then reported at — one
/// scalar for everything a rule said. Severity is a violation's now, so the key
/// is gone and this asks for what is left. The two `prepare` defaults ask it,
/// and every custom `prepare` is expected to ask it after its own options —
/// which is the one place it could be forgotten, and why `validate_rules` also
/// walks `Config::rules` itself before it calls any of them.
pub fn validate_rule_table(cfg: &crate::config::Config, rule_id: &str) -> anyhow::Result<()> {
    get_rule_enabled_required(cfg, rule_id)?;
    Ok(())
}

/// Everything a rule derives from its configuration, resolved once when the
/// engine is built. What [`RuleMeta::prepare`] returns.
///
/// `state` is the rule's own resolved shape — an allowed-list, a set of
/// header names — behind `dyn Any` so the trait stays object-safe (the
/// catalogue is dispatched through `&'static dyn Rule`, which rules out an
/// associated type). A rule with nothing to resolve returns `Box::new(())`,
/// which is most of them: the severity that used to sit beside `state` was the
/// only thing the other 176 had here.
pub struct ResolvedRule {
    pub state: Box<dyn std::any::Any + Send + Sync>,
}

impl std::fmt::Debug for ResolvedRule {
    /// `state` is `dyn Any` and there is nothing else, so this prints the name
    /// alone; tests `expect_err` on `prepare` results, which needs the Ok side
    /// printable.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedRule").finish_non_exhaustive()
    }
}

/// One rule's resolved configuration, borrowed for one dispatch.
///
/// This is what replaces `cfg: &Config` at the check sites: no hashing, no
/// TOML, no allocation. Rule-specific state comes back out through
/// [`RuleContext::state`], typed by the rule that put it in.
///
/// It is also where a finding is built from the catalogue. **It used to carry a
/// `severity` too** — one scalar for the whole rule, which is what made a rule
/// that says four different things say them all at the same level. The defects
/// a rule declares each carry their own, [`report`](RuleContext::report) reads
/// the one for the defect being reported, and the scalar went when the last
/// finding stopped asking for it.
/// What a rule says about the peer answerable for its findings.
///
/// **Two states, and it had three.** `Unread` said nobody had read the rule for
/// the question — a fact about the catalogue rather than about the traffic, and
/// distinct from `PerSite` for exactly as long as the distinction was work:
/// both leave a finding unattributed, and only one of them was owed. It went
/// when the last rule converted, the way [`RuleMeta::violations`] lost its `&[]`
/// default when the last site did, and its ratchet went with it. What replaces
/// the gate is the trait: [`RuleMeta::party`] has no default, so a new rule
/// cannot fail to answer and the compiler says so at the rule.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RuleParty {
    /// The peer every finding of this rule is about, unless a site rebuts it.
    /// A presumption rather than a decree, which is what lets one line answer
    /// for every reporting site in the file.
    Presumed(crate::lint::Party),
    /// Read, and the answer is that the rule has no single one: it reports
    /// defects in both halves, and each site names its own peer.
    ///
    /// Not a hiding place. `a_per_site_rule_names_a_party_at_every_finding`
    /// refuses a bare `ctx.report` in a file that declares this, so parking a
    /// rule here costs exactly what attributing it costs — which is the
    /// property that keeps the ratchet honest.
    PerSite,
}

#[derive(Clone, Copy)]
pub struct RuleContext<'a> {
    state: &'a (dyn std::any::Any + Send + Sync),
    /// What the *rule* said — [`RuleMeta::party`], read once in
    /// [`with_violations`](RuleContext::with_violations) rather than per
    /// finding. The context is handed the answer rather than the rule for the
    /// reason `rule_id` is: `report` is a method here and cannot dispatch back.
    party: RuleParty,
    /// What a *site* said, through [`by_client`](RuleContext::by_client) and
    /// its siblings. Rebuts `party` for every finding built through this copy,
    /// and is the only way a finding's party becomes `Some` under
    /// [`RuleParty::PerSite`].
    site_party: Option<crate::lint::Party>,
    /// The reporting rule's id, for the `Violation.rule` a report carries. A
    /// context has to be told, because `report` is a method on the context and
    /// not on the rule.
    rule_id: &'static str,
    /// The defects this rule may report — [`RuleMeta::violations`], carried
    /// here so a report can be resolved without dispatching back through the
    /// rule.
    declared: &'static [&'static ViolationDef],
    /// How each entry of `declared` is configured, same order, same length.
    /// Resolved once when the engine is built; see [`violations_for`].
    violations: &'a [ResolvedViolation],
}

/// What an operator's configuration says about one declared defect: the
/// severity it reports at, and whether it reports at all.
///
/// One struct rather than two parallel tables, because both answers are read
/// off the same index and a second `Vec<bool>` beside the first is a length
/// invariant nothing states. Both fields have a default in code — see
/// [`violations_for`] for why severity does, and the same argument carries
/// `enabled`: a catalogue this size cannot be answered entry by entry before
/// it can run.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ResolvedViolation {
    /// The level a finding of this defect carries.
    pub severity: crate::lint::Severity,
    /// Whether the defect is reported at all. `false` is
    /// `[violations.<id>] enabled = false`, and it drops the finding after the
    /// rule made it — see [`RuleContext::reported`], which is where the drop
    /// happens and where the one thing it cannot do is written down.
    pub enabled: bool,
}

impl<'a> RuleContext<'a> {
    /// Borrow a prepared rule's resolved configuration for one dispatch.
    ///
    /// The context this builds declares no defects, which is what an empty
    /// `declared` list says: reporting one through it is a wiring error and
    /// says so in debug. Every dispatch path names the rule and its catalogue
    /// through [`with_violations`](RuleContext::with_violations); this is the
    /// half that carries only what `prepare` resolved.
    pub fn new(resolved: &'a ResolvedRule) -> Self {
        Self {
            state: &*resolved.state,
            // Presumes nothing, which is what a context declaring no defects
            // can honestly say: reporting through one is the wiring error the
            // empty `declared` list is here to catch, and this makes the party
            // assertion catch it too. Dispatch always overwrites this in
            // `with_violations`.
            party: RuleParty::PerSite,
            site_party: None,
            rule_id: "",
            declared: &[],
            violations: &[],
        }
    }

    /// Name the reporting rule and hand it the defects it declares, with what
    /// the configuration says about each: `violations[i]` configures
    /// `declared[i]`, which is what lets [`report`](RuleContext::report)
    /// resolve a severity by index instead of hashing an id on every finding.
    ///
    /// Separate from [`new`](RuleContext::new) because the two halves are
    /// resolved by different things. A [`ResolvedRule`] is what the rule's own
    /// `prepare` made of its `[rules.<id>]` section, and 17 rules build one
    /// themselves; this table is read from the catalogue and the configuration
    /// together, alongside that result rather than inside it, so neither the
    /// trait nor those rules have to know it exists.
    pub fn with_violations(self, rule: &dyn RuleMeta, violations: &'a [ResolvedViolation]) -> Self {
        Self {
            rule_id: rule.id(),
            declared: rule.violations(),
            party: rule.party(),
            site_party: None,
            violations,
            ..self
        }
    }

    /// This context, with the **client** — the sender of the request — named
    /// answerable for the findings built through it:
    /// `ctx.by_client().report_with(&DEF, message)`.
    ///
    /// # Why this returns a context rather than a wrapper
    ///
    /// A rule that answers for all its findings at once says so once, in
    /// [`RuleMeta::party`], and its reporting sites do not move. This is for
    /// the rules that read both halves, where the answer belongs to the site.
    ///
    /// Returning `Self` rather than a borrowing wrapper is what lets it
    /// **compose with the helpers rules already have**: twelve rule files carry
    /// a private `fn check_value(&self, …, ctx: &RuleContext<'_>)` that builds
    /// a finding, and `helper(&ctx.by_server())` reaches them with no change to
    /// their signatures. A wrapper type would have made every one of those
    /// helpers take the wrapper instead — a second migration, inside the first,
    /// for no reader's benefit. The context is five `Copy` borrows and two
    /// small enums, so handing back a copy costs nothing.
    #[must_use]
    pub fn by_client(self) -> Self {
        self.by(crate::lint::Party::Client)
    }

    /// This context, with the **server** — the sender of the response — named
    /// answerable. See [`by_client`](RuleContext::by_client).
    #[must_use]
    pub fn by_server(self) -> Self {
        self.by(crate::lint::Party::Server)
    }

    /// This context, with **neither peer alone** named answerable: the defect
    /// is in the exchange rather than in either message.
    ///
    /// An answer, not a shrug, which is why it is spelled at a site rather than
    /// reached by leaving the site alone. A finding nobody has read yet carries
    /// no party at all, and a report counts the two apart.
    #[must_use]
    pub fn by_neither(self) -> Self {
        self.by(crate::lint::Party::Neither)
    }

    /// This context, with the peer that **sent the frame** named answerable —
    /// the shape a protocol rule uses, since an event records the leg it was
    /// observed on and that is the whole answer for a single message.
    ///
    /// The conversion is `From<MessageDirection> for Party`, written once in
    /// core, where the argument for why it is sound for a frame and not for a
    /// transaction is recorded beside it.
    #[must_use]
    pub fn by_direction(self, direction: crate::protocol_event::MessageDirection) -> Self {
        self.by(direction.into())
    }

    /// This context, with a party the site **computed** named answerable.
    ///
    /// The three named siblings above are what a site writes when it knows the
    /// answer as it stands there. This is for the shape that recurs across the
    /// field-grammar rules instead: one reader, run once over the request's
    /// field section and once over the response's, which cannot name a peer in
    /// its own body because it does not know which half it was handed.
    ///
    /// Those readers thread the answer as a value rather than taking an
    /// already-attributed context, and the reason is the gate. A helper whose
    /// parameter is named `ctx` reports through `ctx.report_with(`, which is
    /// the exact text `a_per_site_rule_names_a_party_at_every_finding` reads a
    /// file for — so composing that way would have made every such rule opt out
    /// of the check that keeps it honest. Threading the party keeps
    /// `ctx.by(party).report_with(` at the site, where both the gate and a
    /// reader can see it.
    #[must_use]
    pub fn by(self, party: crate::lint::Party) -> Self {
        Self {
            site_party: Some(party),
            ..self
        }
    }

    /// The findings a dispatch actually reports: everything the rule returned,
    /// less the defects an operator switched off.
    ///
    /// **Every dispatch path goes through here** — `no_dispatch_skips_the_enabled_table`
    /// is the gate — because a rule cannot do the dropping itself. Its report
    /// sites build a finding and return it, and a method that answered "this
    /// one is off" would have to be checked at 585 sites, each of which would
    /// then have to decide whether to carry on looking.
    ///
    /// **Which is the one thing this cannot do, and it is worth being exact
    /// about.** Switching off defect A does not promote defect B into view on a
    /// transaction where A fired first: almost every rule body ends in
    /// `Vec::from_iter(finding())` and reports at most one finding per
    /// dispatch, so the rule stopped at A and never evaluated B. *That
    /// truncation is the rule's, not this knob's* — B was invisible on that
    /// transaction before anything was switched off, and stays exactly as
    /// invisible. What an operator loses by writing `enabled = false` is A,
    /// which is what they asked to lose. The few rules that push findings
    /// independently have no truncation at all and the drop is exact for them.
    ///
    /// The split was 179 single-finding bodies to 11 when this was written;
    /// the recipe is `grep -c 'Vec::from_iter(finding())'` over `src/rules/`,
    /// and it moves with the catalogue, so read it rather than trusting the
    /// number.
    ///
    /// The lookup is by id rather than by identity: a [`Violation`] carries the
    /// def's id and not its address, and `declared` is 1–6 entries long. It
    /// runs once per finding, which is the rare path.
    pub fn reported(&self, findings: Vec<Violation>) -> Vec<Violation> {
        let reported: Vec<Violation> = findings
            .into_iter()
            .filter(|finding| {
                self.declared
                    .iter()
                    .position(|def| def.id == finding.violation)
                    .and_then(|i| self.violations.get(i))
                    .is_none_or(|resolved| resolved.enabled)
            })
            .collect();
        #[cfg(test)]
        for finding in &reported {
            reported_trace::record(&finding.violation);
        }
        reported
    }

    /// The rule-specific state this rule's own `prepare` returned.
    ///
    /// # Panics
    ///
    /// Panics on a type mismatch. The engine builds each context from the
    /// same rule's [`ResolvedRule`], so a mismatch means a rule asked for a
    /// type its `prepare` does not produce — a wiring bug, not a config one.
    pub fn state<T: 'static>(&self) -> &T {
        self.state.downcast_ref().expect("rule state wiring")
    }

    /// Report one of this rule's declared defects, at the severity configured
    /// for it.
    ///
    /// The def carries the wording and the sentence it enforces, so naming the
    /// defect names both. That was the difference from the two methods this
    /// replaced — `RuleMeta::violation` and its cited sibling, deleted with the
    /// last site that called them — where the message was written out at the
    /// site and the citation was a second argument beside it: there, two sites
    /// reporting the same defect agreed only by having been written the same
    /// way, and an operator had no name for what they shared.
    ///
    /// # Panics
    ///
    /// In debug builds: if `def` is not one of this rule's declared defects,
    /// or if it holds no message of its own — a parameterised def is reported
    /// through [`report_with`](RuleContext::report_with), and reporting it
    /// here would emit an empty message. The suite runs debug, so any test
    /// reaching the site catches both.
    pub fn report(&self, def: &'static ViolationDef) -> Violation {
        debug_assert!(
            !def.message.is_empty(),
            "{}: {} holds no message of its own; report_with formats one",
            self.rule_id,
            def.id,
        );
        self.finding(def, def.message.to_string())
    }

    /// Report one of this rule's declared defects with a message formatted
    /// here — the shape for a defect whose wording names the value that caused
    /// it. Such a def carries an empty `message`, because the format arguments
    /// are at the site and the catalogue cannot hold them.
    ///
    /// # Panics
    ///
    /// In debug builds, on an undeclared def, or on one that holds its own
    /// whole message: reporting that through here would let the site say
    /// something the catalogue does not.
    pub fn report_with(&self, def: &'static ViolationDef, message: String) -> Violation {
        debug_assert!(
            def.message.is_empty(),
            "{}: {} holds its own message; report emits it",
            self.rule_id,
            def.id,
        );
        self.finding(def, message)
    }

    /// The common half: everything but the message comes from the def and the
    /// context, so the two entry points differ only in where the message came
    /// from.
    ///
    /// A finding is cited when its def names exactly one sentence. A def
    /// naming several names them because no one of them governs — the
    /// requirement is written once per protocol version — and picking one here
    /// would put an HTTP/2 reference on an HTTP/3 finding half the time. Such a
    /// finding says which section governs it in its own message, which is what
    /// it did while the entry carried no reference at all; the references are
    /// on the def for the catalogue and the docs to read.
    fn finding(&self, def: &'static ViolationDef, message: String) -> Violation {
        // A rule that presumes nothing is a rule whose every finding names its
        // own peer, and a site that forgot emits an unattributed finding under
        // a rule claiming to attribute them all — which reads downstream
        // exactly like a rule nobody has migrated. The suite runs debug, so a
        // test reaching the site catches it; a site no test reaches is caught
        // by `a_per_site_rule_names_a_party_at_every_finding` instead, which is
        // why both exist. The same division of labour
        // `no_rule_constructs_a_violation_literal` makes.
        debug_assert!(
            !matches!(self.party, RuleParty::PerSite) || self.site_party.is_some(),
            "{}: {} is reported by a rule that presumes no party, so its sites name one \
             — ctx.by_client(), by_server() or by_neither()",
            self.rule_id,
            def.id,
        );
        Violation {
            rule: self.rule_id.into(),
            violation: def.id.into(),
            severity: self.severity_for(def),
            // Here and not at each site: a site formatting a value raw printed
            // an obs-text %xA0 as a space the sender did not write, and an
            // assertion in this place found such sites in some seventy rules
            // once the fuzzer reached them. Which characters is one decision,
            // so it is made once. A site that names its octet in hex says
            // more, and still should where the finding is about that octet.
            message: crate::helpers::shown::unseen_escaped(message),
            cite: match def.spec {
                [only] => Some(only.citation()),
                _ => None,
            },
            // The site rebuts the rule's presumption. An unrebutted `PerSite`
            // lands on `None` — the one thing a report may not confuse with
            // `Party::Neither` — and the two assertions above are what keep a
            // shipped rule from producing one. What reaches a report as `None`
            // now is a capture written before this field existed.
            party: self.site_party.or(match self.party {
                RuleParty::Presumed(party) => Some(party),
                RuleParty::PerSite => None,
            }),
            // Off the def and not off the context: whether a defect can exist
            // at all without a proxy in the path is a property of the defect,
            // and an entry that has it has it on every finding.
            proxy_induced: matches!(def.induced, crate::violations::Induced::ByTheProxy),
            // Off the def for the same reason `proxy_induced` is: what a
            // sentence obliges is a property of the defect, not of the site
            // that spotted it, so every finding of an entry carries the same
            // reading. A configuration that overrides `severity` deliberately
            // does *not* move this — an operator downgrading a broken MUST is
            // stating a preference about their report, not a claim about what
            // RFC 9110 says.
            strength: def.strength,
        }
    }

    /// The severity `def` reports at, found by identity: the defs are
    /// `static`, so the address is the name and nothing on the finding path
    /// compares a string. A rule declares a handful, and this runs only when
    /// there is something to report.
    ///
    /// An undeclared def is the same wiring error [`RuleMeta::cited`] refuses
    /// an undeclared spec for, and is caught the same way. Falling back to the
    /// def's own default in release keeps a release build reporting the defect
    /// rather than dropping it — what cannot be honoured is the configuration
    /// for something the rule never said it reports.
    fn severity_for(&self, def: &'static ViolationDef) -> crate::lint::Severity {
        let index = self.declared.iter().position(|d| std::ptr::eq(*d, def));
        debug_assert!(
            index.is_some(),
            "{}: a finding may only report a violation the rule declares, and {} is not in its list",
            self.rule_id,
            def.id,
        );
        index
            .and_then(|i| self.violations.get(i))
            .map_or(def.default_severity, |resolved| resolved.severity)
    }
}

/// Which entries this crate's own suite ever produces, when it is asked.
///
/// The catalogue can already say which of its entries carry no published
/// example, and a coverage run can say which readings a corpus never reaches.
/// Neither answers the question a reviewer of an untested claim actually has —
/// *has any input at all ever been put in front of this entry* — because the
/// third place an input lives is the suite in this crate, and nothing could
/// read that set out.
///
/// Reading it out of the source would be reading a spelling: a test names the
/// entry it expects by id, by def constant or by the wording, it may just as
/// well be asserting the entry must **not** fire, and all four look alike to a
/// search. So it is observed instead, at the one place every dispatch passes
/// through — [`RuleContext::reported`], whose funnel
/// `no_dispatch_skips_the_enabled_table` already gates — and what is recorded
/// is a finding the suite actually produced and kept.
///
/// **It is a floor, deliberately.** A test that reaches a rule's inner
/// functions without dispatching through a context records nothing, and an
/// entry switched off by the test's own config is filtered out before this
/// sees it. Both make the recorded set smaller than the truth, which is the
/// direction that keeps an unread claim visible rather than hiding one.
///
/// Off unless `LINT_HTTP_REPORTED_IDS` names a file to append to, so an
/// ordinary `cargo test` pays one `OnceLock` read and writes nothing.
///
/// **Deliberately not tested from inside the suite.** The sink is decided once
/// per process, so a test that set the variable would either be too late to
/// change it or early enough to redirect every other test's findings into its
/// own temporary file. What a reader of the record needs instead is a check
/// that it was written at all — the empty file that a dropped hook or a
/// misspelled variable produces reads exactly like a catalogue no test touches,
/// and that belongs to whoever asks for the recording, before they subtract it
/// from anything.
#[cfg(test)]
mod reported_trace {
    use std::io::Write;
    use std::sync::{Mutex, OnceLock};

    /// The append sink, opened once per test process and shared by its threads.
    /// `None` once means off for the rest of the process — the environment does
    /// not change under a running suite, and a path that cannot be opened is a
    /// mistake in the invocation rather than something to retry per finding.
    static SINK: OnceLock<Option<Mutex<std::fs::File>>> = OnceLock::new();

    /// Note that `id` was reported, and by whom. One line per finding,
    /// duplicates included: the reader wants the set, and counting here would
    /// mean holding state no process can flush at the end of a test binary's
    /// life.
    ///
    /// The second column is the thread's name, which the test harness sets to
    /// the name of the test running on it. That is what makes the record worth
    /// reading rather than counting — an entry the suite produces is a claim
    /// somebody may or may not have *asserted*, and the test that produced it
    /// is where to look. Under `--test-threads=1` every test shares the main
    /// thread and the column says `main`, which is honest and useless; run it
    /// parallel.
    pub(super) fn record(id: &str) {
        let sink = SINK.get_or_init(|| {
            let path = std::env::var_os("LINT_HTTP_REPORTED_IDS")?;
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .ok()
                .map(Mutex::new)
        });
        if let Some(sink) = sink {
            // A poisoned lock means another thread panicked mid-write, which is
            // a failing test and not this record's business; the id still goes
            // down. Write errors are ignored for the same reason.
            let thread = std::thread::current();
            let by = thread.name().unwrap_or("?");
            let mut file = sink.lock().unwrap_or_else(|e| e.into_inner());
            let _ = writeln!(file, "{id}\t{by}");
        }
    }
}

/// What the configuration says about each of `rule`'s declared defects: one
/// entry per [`RuleMeta::violations`] entry, in that order — the table
/// [`RuleContext::with_violations`] hands to dispatch.
///
/// Both fields default in code, unlike a rule's *options*: an option is policy
/// about the traffic and has to be chosen, while a severity is a preference and
/// a defect reporting at all is the reason it was written down. A catalogue of
/// this many defects cannot be answered entry by entry before it can run at
/// all, so a `[violations.<id>]` section is the exception an operator writes
/// and the whole table resolves without one.
pub fn violations_for(rule: &dyn RuleMeta, cfg: &crate::config::Config) -> Vec<ResolvedViolation> {
    rule.violations()
        .iter()
        .map(|def| resolve_violation(cfg, def))
        .collect()
}

/// How `def` is configured under `cfg` — its `[violations.<id>]` overrides, or
/// the defaults the catalogue entry carries.
///
/// Infallible where [`get_rule_enabled_required`] is not, and for a reason
/// that only holds because of where it runs: [`validate_rules`] has already
/// refused a malformed `[violations.*]` table by the time an engine prepares
/// anything, so an unreadable value here is not a configuration this code can
/// reach. Reading it as "no override" rather than as an error is also the
/// safe half of being wrong in both fields — the defect is still reported, at
/// the severity its author chose.
fn resolve_violation(cfg: &crate::config::Config, def: &ViolationDef) -> ResolvedViolation {
    let table = cfg
        .get_violation_config(def.id)
        .and_then(toml::Value::as_table);
    ResolvedViolation {
        severity: table
            .and_then(|table| table.get("severity"))
            .and_then(toml::Value::as_str)
            .and_then(crate::lint::Severity::from_name)
            .unwrap_or(def.default_severity),
        enabled: table
            .and_then(|table| table.get("enabled"))
            .and_then(toml::Value::as_bool)
            .unwrap_or(true),
    }
}

/// Whether an [`Example`] illustrates traffic the rule accepts or rejects.
/// Maps to the ✅ Good / ❌ Bad sections of the generated `docs/rules/<id>.md`.
/// Serializes as `"compliant"` / `"non_compliant"` for
/// `rules list --format json`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Compliance {
    /// Traffic the rule accepts (a "✅ Good" docs example).
    Compliant,
    /// Traffic the rule flags (a "❌ Bad" docs example).
    NonCompliant,
}

/// A documentation example for a rule: a snippet of HTTP traffic tagged with
/// whether the rule accepts or rejects it. Consumed by the docs generator
/// (#11b) and `rules list` (#18c). Intrinsic to the rule, so it lives in the
/// rule crate alongside the trait rather than in downstream tooling.
#[derive(Copy, Clone, Debug, serde::Serialize)]
pub struct Example {
    pub compliance: Compliance,
    /// Optional heading suffix, rendered after `Good`/`Bad` in the doc
    /// subheading (e.g. `Some("Response")` → `### ✅ Good Response`,
    /// `Some("(invalid percent-encoding)")` → `### ❌ Bad (invalid
    /// percent-encoding)`). `None` renders a bare `### ✅ Good` / `### ❌ Bad`.
    pub label: Option<&'static str>,
    pub snippet: &'static str,
}

/// Derive a human-readable title from a snake_case rule id, e.g.
/// `user_agent_present` → `"User Agent Present"`. A deterministic
/// approximation: it does not reproduce hand-written hyphenation/acronyms
/// (`User-Agent`), which is what a rule's own [`RuleMeta::title`] is for.
pub fn title_from_id(id: &str) -> String {
    id.split('_')
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().chain(chars).collect::<String>(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// A reference to the specification text a rule enforces.
///
/// This used to be a free-form markdown bullet — a display string, not data —
/// and five spellings of it had grown up side by side, across three spellings of
/// the same host. Nothing could be checked, because there was nothing to check:
/// no field held the URL, so no tool could fetch it.
///
/// `spec` names the document in **exactly the vocabulary `specs/sources.yaml`
/// uses**. That is the point of it: a `SpecRef` and a `// cite` comment name one
/// source the same way, so the rule's metadata and the verified quote inside its
/// code cannot drift into describing different documents.
///
/// What is deliberately absent is the quoted sentence. A rule emits violations
/// from several branches, and a quote on the *rule* cannot say which branch
/// implements which normative sentence. Quotes live at the statement that
/// enforces them, as a `// cite` comment.
#[derive(Copy, Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct SpecRef {
    /// The document: `"RFC 9110"`, `"Fetch"`, `"MDN Origin"`.
    pub spec: &'static str,
    /// The section within it: `"7.2"`. `None` when the reference names the
    /// document as a whole (a registry, an explainer).
    pub section: Option<&'static str>,
    /// Where to read it. Canonical: one host per document, always.
    pub url: &'static str,
    /// What this reference contributes to *this* rule. May be empty when the
    /// section title already says it.
    pub note: &'static str,
}

impl SpecRef {
    /// This reference as an owned, serializable [`crate::lint::SpecCitation`]
    /// — what a finding carries. The `note` stays behind: it is rule-scoped
    /// prose for the docs, not part of locating the text.
    pub fn citation(&self) -> crate::lint::SpecCitation {
        crate::lint::SpecCitation {
            spec: self.spec.to_string(),
            section: self.section.map(str::to_string),
            url: self.url.to_string(),
        }
    }
}

impl std::fmt::Display for SpecRef {
    /// The markdown bullet body the docs render. One spelling now, derived —
    /// which is what retires the format drift rather than merely tidying it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.section {
            Some(section) => write!(f, "[{} §{}]({})", self.spec, section, self.url)?,
            None => write!(f, "[{}]({})", self.spec, self.url)?,
        }
        if !self.note.is_empty() {
            write!(f, ": {}", self.note)?;
        }
        Ok(())
    }
}

/// Everything a rule says about itself, whatever subject it examines.
///
/// [`Rule`] and [`ProtocolRule`] are handed different subjects — a transaction,
/// a protocol event — and agreed on everything else. That agreement was written
/// out twice, with a comment on the second copy saying it matched the first,
/// and the three bodies the copies shared were extracted into free functions
/// called from both. A reader who has to be told two declarations agree is
/// reading one declaration too many: the nine members live here once, each
/// trait keeps only the hook that takes its own subject, and the three
/// go-betweens are gone because there is no longer a second caller to reach
/// them from.
///
/// The upcast is the other half of what this buys. `&dyn Rule` and
/// `&dyn ProtocolRule` both coerce to `&dyn RuleMeta`, so a check that reads
/// only metadata runs once over [`all_rules`] instead of once over `RULES` and
/// again over `PROTOCOL_RULES` — which is what a dozen gates were doing, each
/// carrying a second loop free to fall out of step with the first.
pub trait RuleMeta: Send + Sync {
    /// This rule's id: the `[rules.<id>]` section that configures it, the
    /// `Violation.rule` its findings carry, and the `docs/rules/<id>.md` page
    /// that documents it.
    fn id(&self) -> &'static str;

    /// The body of this rule's `[rules.<id>]` section, as it appears in the
    /// generated `config_example.toml` and in the generated doc page's
    /// Configuration block. The `[rules.<id>]` header itself is rendered from
    /// [`id`](RuleMeta::id), so the two cannot name different rules; what a
    /// rule writes here is everything under that header — the two required
    /// keys, its own options, and any comment explaining them.
    ///
    /// Required rather than defaulted, for the reason §6 of
    /// `docs/development.md` gives for options: an example nobody chose is
    /// still an example someone will copy. A default would silently answer
    /// `enabled = true` / `severity = "warn"` for a rule whose author never
    /// considered either, and 40 of the catalogue's 193 rules write something
    /// else.
    ///
    /// A comment belongs *below* the key it explains. Sections are rendered
    /// one after another with a blank line between them, so a comment written
    /// above a key reads as introducing everything under it — including, at
    /// the top of a body, the whole rule.
    fn config_example(&self) -> &'static str;

    /// Resolve this rule's configuration once, when the engine is built —
    /// which is also when it is validated: a malformed section fails fast at
    /// startup rather than silently disabling the rule at lint time.
    ///
    /// Validation *is* successful preparation: what a separate `validate`
    /// hook would answer with `Ok(())`, this answers with the resolved values
    /// themselves, so the same parse cannot run again — typed or untyped —
    /// on the lint path. The default validates the table's one required key and
    /// resolves nothing, which is the true statement about 176 of the rules; a
    /// rule with a custom config section overrides this to parse it into its
    /// own `state`.
    fn prepare(&self, cfg: &crate::config::Config) -> anyhow::Result<ResolvedRule> {
        validate_rule_table(cfg, self.id())?;
        Ok(ResolvedRule {
            state: Box::new(()),
        })
    }

    /// The defects this rule may report, and the only ones it may:
    /// [`RuleContext::report`] resolves a def against this list by identity
    /// and reads the severity at the same index, so a def missing here has no
    /// configured severity and says so in debug.
    ///
    /// Hand-declared, and a named `static DECLARED` per rule rather than an
    /// inline `&[…]` — an array of references to statics is not
    /// const-promotable, so the inline form does not typecheck as `'static`.
    /// The defs it names are themselves `static` for the identity lookup's
    /// sake; see [`ViolationDef`].
    ///
    /// **Required, with no default.** The default was `&[]` while the two ways
    /// of reporting coexisted — a true statement about a rule whose defects had
    /// not been read out of its body yet — and it is what let them coexist one
    /// rule at a time instead of all 193 at once. The last site converted, so
    /// the default went with it: a rule that declares nothing can now report
    /// nothing, and the compiler says so at the rule rather than a gate saying
    /// it at the catalogue.
    fn violations(&self) -> &'static [&'static ViolationDef];

    /// Who this rule's findings hold answerable, when the rule can answer for
    /// all of them at once.
    ///
    /// A rule that reads one half of a transaction can: the peer that wrote
    /// that half is the one the report names, every time, and saying it here
    /// says it for every reporting site in the file. A rule that reads both
    /// halves cannot, and leaves this alone — its sites say it one at a time
    /// through [`RuleContext::by_client`] and its siblings.
    ///
    /// A rule that has no single answer declares [`RuleParty::PerSite`], and
    /// its sites each say who — including
    /// [`Party::Neither`](crate::lint::Party::Neither), where the defect is in
    /// the exchange rather than in a message.
    ///
    /// **There is no default, and that is the gate.** While the catalogue was
    /// being migrated there was a third state and a ratchet counting it down;
    /// both went when the last rule converted. A required method is a stronger
    /// guarantee than the ratchet ever was, and it is enforced at the rule a
    /// contributor is writing rather than at a catalogue-wide count they have
    /// to go and read.
    ///
    /// # Why this sits on `RuleMeta` where `needs_response` does not
    ///
    /// The dispatch precondition partitions a *transaction* into its halves,
    /// which is a thing only a transaction rule has — so it lives on [`Rule`].
    /// A party is a property of a *finding*, and both kinds of rule make
    /// findings. It also has to be legible to everything that reads the
    /// catalogue as metadata: the generated index, `rules list`, and the
    /// coverage ratchet all iterate [`all_rules`], and putting this on `Rule`
    /// would make each of them special-case protocol rules again — the exact
    /// doubling `all_rules` exists to retire.
    ///
    /// Protocol rules nonetheless answer [`RuleParty::PerSite`] almost without
    /// exception. An event has no request and no response, but it does carry a
    /// [`MessageDirection`](crate::protocol_event::MessageDirection) saying
    /// which leg it was observed on, so those rules attribute at the site from
    /// the event in hand rather than declaring one answer for the file.
    fn party(&self) -> RuleParty;

    /// Doc title override (the `# ` heading of the generated per-rule doc).
    /// Defaults to `None`, which makes the generator derive the title from the
    /// rule id. Rules override this only when the desired title differs from
    /// the derived form (e.g. to preserve header casing like `Accept-Encoding`).
    fn title(&self) -> Option<&'static str> {
        None
    }

    /// The title a reader is shown: [`title`](Self::title) when the rule sets
    /// one, and otherwise the one derived from its id, which is what the
    /// generated doc heads the page with. One answer for every place that
    /// prints a rule's title, so `rules list` cannot print nothing where the
    /// docs print a heading.
    fn display_title(&self) -> String {
        self.title()
            .map_or_else(|| title_from_id(self.id()), str::to_string)
    }

    /// Human-readable summary of what this rule checks and why it matters.
    /// Renders as the "Description" section of the generated per-rule doc.
    /// Empty by default; rules override it with content sourced from
    /// `docs/rules/`.
    fn description(&self) -> &'static str {
        ""
    }

    /// The specification text this rule enforces. Renders into the
    /// "Specifications" section of the generated doc; empty by default.
    fn specifications(&self) -> &'static [SpecRef] {
        &[]
    }

    /// Compliant / non-compliant traffic examples for the generated doc's
    /// "Examples" section. Empty by default.
    fn examples(&self) -> &'static [Example] {
        &[]
    }
}

/// A rule that reads one canonical `HttpTransaction`. Everything it says about
/// itself comes from [`RuleMeta`]; what it adds is the subject it examines and
/// the half of the transaction it needs to see.
pub trait Rule: RuleMeta {
    /// Whether this rule has anything to say about a transaction whose
    /// upstream never answered. `false` — the default — means it does.
    ///
    /// The engine partitions on this and nothing else: a rule that returns
    /// `true` is not dispatched when `tx.response.is_none()`, and may therefore
    /// assume the response is present. Some implementations still check
    /// defensively; tightening those is follow-up cleanup.
    ///
    /// # It was `RuleScope`, and the name was the problem
    ///
    /// The enum had three variants and one effect: `Server` skipped a
    /// response-less transaction, and `Client` and `Both` dispatched
    /// identically. So two thirds of what it said was documentation, and a
    /// dozen rules carried a comment saying exactly that — while a reader,
    /// `docs/rules.md` and `rules list` all took it for a claim about *whose*
    /// rule this is. It is not one, and never was: nineteen `Server`-scoped
    /// rules read the request. That question is [`RuleMeta::party`]'s, it is
    /// answered per rule and sometimes per finding, and it is what the index
    /// and the report filter read now.
    ///
    /// What is left is the one thing the enum did, said as what it is: a
    /// precondition on dispatch, with no second reading available.
    fn needs_response(&self) -> bool {
        false
    }

    /// Every finding this rule has about the transaction; empty means clean.
    /// Everything the rule derived from its configuration arrives resolved in
    /// `ctx` — its own `prepare` ran when the engine was built, so nothing
    /// here reads TOML.
    ///
    /// `Vec`, deliberately: a field with three defects is three findings, and
    /// the previous `Option` return capped every rule at one per message —
    /// ten rules were string-joining defects into a single message to get
    /// around it. `Vec::new()` does not allocate, so the clean path — nearly
    /// every message — still costs nothing. A single-finding rule keeps its
    /// `?`-shaped body behind a private `Option` adapter and collects it.
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &RuleContext<'_>,
    ) -> Vec<Violation>;
}

/// Get rule enabled flag, failing if not explicitly configured.
/// All rules must have an explicit enabled field.
pub fn get_rule_enabled_required(cfg: &crate::config::Config, rule: &str) -> anyhow::Result<bool> {
    let Some(rule_cfg) = cfg.get_rule_config(rule) else {
        return Err(anyhow::anyhow!(
            "Rule '{}' missing configuration. Add:\n[rules.{}]\nenabled = true",
            rule,
            rule
        ));
    };
    let Some(table) = rule_cfg.as_table() else {
        return Err(anyhow::anyhow!(
            "Rule '{}' configuration must be a table",
            rule
        ));
    };
    let Some(enabled) = table.get("enabled").and_then(|v| v.as_bool()) else {
        return Err(anyhow::anyhow!(
            "Rule '{}' missing required 'enabled' field. Must be true or false",
            rule
        ));
    };
    Ok(enabled)
}

/// Check the whole lint configuration: the `[rules.*]` tables this is named
/// for, and the `[violations.*]` overrides beside them.
///
/// One entry point rather than two, because a second function is a second
/// thing every caller has to remember — the proxy, the offline `lint`
/// subcommand and [`crate::engine::PreparedEngine::new`] each call this once
/// and get everything. A caller that validated only half would start under a
/// configuration naming a defect that does not exist.
pub fn validate_rules(config: &crate::config::Config) -> anyhow::Result<()> {
    // Ensure every rule table specifies valid `enabled` and `severity` entries.
    for (rule_name, val) in &config.rules {
        if let toml::Value::Table(table) = val {
            // Validate `enabled` field - must be present and be a boolean
            match table.get("enabled") {
                Some(toml::Value::Boolean(_)) => {}
                Some(_) => {
                    return Err(anyhow::anyhow!(
                        "Invalid 'enabled' for rule '{}': must be a boolean (true or false)",
                        rule_name
                    ));
                }
                None => {
                    return Err(anyhow::anyhow!(
                        "Missing required 'enabled' key for rule '{}'",
                        rule_name
                    ));
                }
            }

            // A `severity` under `[rules.*]` is refused rather than ignored.
            // The key was required until severity became a violation's, and a
            // configuration that still carries one is asking for something this
            // engine no longer does: every finding reports at the level its
            // defect names. Accepting it silently would leave an operator
            // believing a rule had been turned down. This tree refuses a
            // configured name that matches no rule for the same reason, in the
            // same words — breaking by decision, never aliased.
            if table.contains_key("severity") {
                return Err(anyhow::anyhow!(
                    "Rule '{}' carries a 'severity' key, which no longer exists: severity is configured per violation. Remove the key, and use [violations.<id>] severity = \"...\" for the defects this rule reports — {}/blob/main/docs/rules/{}.md lists them",
                    rule_name,
                    env!("CARGO_PKG_REPOSITORY"),
                    rule_name
                ));
            }
        }
    }

    // A configured name that matches no registered rule fails, loudly. A
    // section under an unknown name used to validate fine and configure
    // nothing — which is a rule the operator believes is on and is not. Both
    // ways of arriving here deserve the error: a typo, and a configuration
    // written against ids this catalogue no longer uses. Renames here are
    // breaking by decision, never aliased, so this is the only place a
    // configuration hears about one.
    //
    // The message names `docs/rules.md` rather than any particular old id. It
    // used to carry the most recent rename as a worked example, which is a
    // shape that only survives while renames arrive one at a time; every id in
    // the catalogue was rewritten at once, and a hint listing 193 pairs is a
    // document, not an error message.
    //
    // A name one or two edits from a real id is far likelier a typo than a
    // stale id, and the message offers that id. It is never applied: a guess
    // that configures the wrong rule silently is the failure this check exists
    // to prevent.
    for rule_name in config.rules.keys() {
        if !all_rules().any(|r| r.id() == rule_name) {
            return Err(anyhow::anyhow!(
                "Configuration names a rule '{}' that does not exist.{} Every rule id is listed \
                 in {}/blob/main/docs/rules.md",
                rule_name,
                did_you_mean(rule_name, all_rules().map(|r| r.id())),
                env!("CARGO_PKG_REPOSITORY")
            ));
        }
    }

    validate_violation_overrides(config)?;

    // Per-rule validation: every enabled rule parses its own config section so
    // a malformed section (including custom fields) fails fast at startup.
    // Last, because it is the only part that runs rule code.
    for rule in all_rules() {
        if config.is_enabled(rule.id()) {
            rule.prepare(config).map_err(|e| {
                anyhow::anyhow!("Invalid configuration for rule '{}': {}", rule.id(), e)
            })?;
        }
    }
    Ok(())
}

/// " Did you mean 'x'?" for the one id within two edits of `name`, and
/// nothing when none is, or when two are equally near: a suggestion that could
/// be either is a coin the operator did not ask to have tossed.
fn did_you_mean<'a>(name: &str, ids: impl Iterator<Item = &'a str>) -> String {
    let mut best: Option<(usize, &str)> = None;
    let mut tied = false;
    for id in ids {
        let d = edit_distance(name, id);
        match best {
            Some((b, _)) if d > b => {}
            Some((b, _)) if d == b => tied = true,
            _ => {
                best = Some((d, id));
                tied = false;
            }
        }
    }
    match best {
        Some((d, id)) if d <= 2 && !tied => format!(" Did you mean '{id}'?"),
        _ => String::new(),
    }
}

/// Levenshtein distance over characters: insertions, deletions and
/// substitutions, each costing one.
pub(crate) fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut row = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != *cb);
            row.push((prev[j] + cost).min(prev[j + 1] + 1).min(row[j] + 1));
        }
        prev = row;
    }
    prev[b.len()]
}

/// Ids the catalogue renamed, each with the id it carries now. A
/// `[violations.<old>]` table fails validation naming the new id, rather than
/// with the bare "names no defect" an unknown id gets, so a config written
/// for an earlier build says what to change.
///
/// The two `_unregistered` ids compared a name with a list the deployment
/// configured, never with an IANA registry, and their ending said otherwise.
const RENAMED_VIOLATIONS: &[(&str, &str)] = &[
    (
        "alpn_protocol_name_unregistered",
        "alpn_protocol_name_unlisted",
    ),
    ("field_name_unregistered", "field_name_unlisted"),
];

/// Ids the catalogue split, each with the ids that report what it did. A
/// `[violations.<old>]` table fails validation naming them, since no one of
/// them is the old id's whole meaning and the operator decides which to set.
///
/// `base64_malformed` was the digest fields' answer for any value that did not
/// decode, under a sentence about characters outside the alphabet; those
/// fields now say which of RFC 4648's three checks failed, as every other
/// reader of the encoding does.
const SPLIT_VIOLATIONS: &[(&str, &[&str])] = &[(
    "base64_malformed",
    &[
        "base64_character_forbidden",
        "base64_quantum_malformed",
        "base64_pad_bits_invalid",
    ],
)];

/// Check every `[violations.<id>]` table: it sets a severity, or switches the
/// defect off, or both; it sets nothing else; and it names a defect in the
/// catalogue.
///
/// Stricter than the rule tables in the one way that matters here. A rule's
/// table is required and carries the rule's own options, so an unknown key is
/// the rule's business and its `prepare` judges it; a violation's table is
/// optional and exists only to disagree with a default, so it has exactly the
/// two keys there are defaults for. An unrecognised key in it is always a
/// mistake.
///
/// **`enabled` was refused here until Phase 4**, with an error explaining that
/// a rule reports its first finding and stops, so switching one defect off
/// would silence whatever the same branch would have said next. The first half
/// is true and the conclusion did not follow: a rule that stops at its first
/// finding never said the next thing *anyway*. See
/// [`RuleContext::reported`] for what the knob does and does not reach.
fn validate_violation_overrides(config: &crate::config::Config) -> anyhow::Result<()> {
    for (id, value) in &config.violations {
        if let Some((_, now)) = RENAMED_VIOLATIONS.iter().find(|(was, _)| was == id) {
            return Err(anyhow::anyhow!(
                "Violation '{id}' was renamed to '{now}': rename the [violations.{id}] table to [violations.{now}]"
            ));
        }
        if let Some((_, now)) = SPLIT_VIOLATIONS.iter().find(|(was, _)| was == id) {
            return Err(anyhow::anyhow!(
                "Violation '{id}' was split into {}: replace the [violations.{id}] table with one for each that it should still configure",
                now.iter().map(|n| format!("'{n}'")).collect::<Vec<_>>().join(", ")
            ));
        }
        let Some(table) = value.as_table() else {
            return Err(anyhow::anyhow!(
                "Violation '{}' configuration must be a table",
                id
            ));
        };
        for key in table.keys() {
            if key != "severity" && key != "enabled" {
                return Err(anyhow::anyhow!(
                    "Unknown key '{}' for violation '{}': a violation table configures \
                     'severity' and 'enabled', and nothing else",
                    key,
                    id
                ));
            }
        }
        match table.get("severity") {
            Some(toml::Value::String(s)) if crate::lint::Severity::from_name(s).is_some() => {}
            Some(toml::Value::String(s)) => {
                return Err(anyhow::anyhow!(
                    "Invalid severity '{}' for violation '{}': must be one of 'info', 'warn', \
                     'error'",
                    s,
                    id
                ));
            }
            Some(_) => {
                return Err(anyhow::anyhow!(
                    "Invalid severity for violation '{}': must be a string 'info', 'warn', or \
                     'error'",
                    id
                ));
            }
            None => {}
        }
        match table.get("enabled") {
            Some(toml::Value::Boolean(_)) | None => {}
            Some(_) => {
                return Err(anyhow::anyhow!(
                    "Invalid 'enabled' for violation '{}': must be true or false",
                    id
                ));
            }
        }
        // Required *of* a table that was written, though the table itself is
        // optional: everything it can say is an override, so one that says
        // nothing is a section its author expected to do something.
        if table.is_empty() {
            return Err(anyhow::anyhow!(
                "Violation '{}' has an empty table. A violation section overrides the \
                 defaults on its catalogue entry — severity, enabled, or both — and has \
                 nothing else to say",
                id
            ));
        }
        // Last, so that a well-formed section naming nothing is the error an
        // operator hears about a typo — and a malformed one is judged on its
        // shape whichever name it carries. Same order the rule tables are
        // checked in, for the same reason.
        if !crate::violations::VIOLATIONS.iter().any(|def| def.id == id) {
            // `lint-http config export` and not the repository's example
            // file: the export is the catalogue this binary ships, on every
            // machine the binary is, and it prints every id as a table.
            return Err(anyhow::anyhow!(
                "Configuration names a violation '{}' that does not exist.{} A violation is one \
                 defect a rule reports, not the rule itself; `lint-http config export` lists \
                 every violation id",
                id,
                did_you_mean(id, crate::violations::VIOLATIONS.iter().map(|def| def.id))
            ));
        }
    }
    Ok(())
}

// Leaf rule modules are declared by `build.rs` (see `rule_modules.rs`),
// discovered from the `src/rules/*.rs` directory listing. Each module
// self-registers into the distributed slices below, so adding a rule is
// just creating one file here.
include!(concat!(env!("OUT_DIR"), "/rule_modules.rs"));

// ── Protocol-level rule trait ──────────────────────────────────────────
//
// `ProtocolRule` mirrors `Rule` but operates on `ProtocolEvent` instead of
// `HttpTransaction`.  It lives in the same module to share `ResolvedRule`,
// the severity helpers, and the config TOML infrastructure.

/// A rule that evaluates protocol-level events (WebSocket frames, HTTP/3
/// control frames, QUIC transport events) rather than HTTP transactions.
///
/// It says the same things about itself a transaction rule does — that is
/// [`RuleMeta`] — and differs in the one member below, which is the whole of
/// what "protocol-level" means here. Scope is absent because it partitions a
/// transaction into its request and response halves, and an event has neither.
pub trait ProtocolRule: RuleMeta {
    /// Every finding this rule has about the event; empty means clean. See
    /// [`Rule::findings`] for the contract — everything config-derived
    /// arrives resolved in `ctx`, and the `Vec` return is what lets one
    /// event carry more than one defect.
    fn findings(
        &self,
        event: &crate::protocol_event::ProtocolEvent,
        history: &crate::protocol_event::ProtocolEventHistory,
        ctx: &RuleContext<'_>,
    ) -> Vec<Violation>;
}

/// Every transaction rule, self-registered at link time via
/// `linkme::distributed_slice`. Each rule module appends itself here (see the
/// `REGISTRATION` static at the bottom of each `src/rules/*.rs`), so adding a
/// rule requires no edit to a central list. The link order is unspecified;
/// [`RULES`] sorts a copy by id for deterministic dispatch.
#[distributed_slice]
pub static REGISTERED_RULES: [&'static dyn Rule] = [..];

/// Every protocol-event rule, self-registered at link time. See
/// [`REGISTERED_RULES`]; [`PROTOCOL_RULES`] is the sorted view used by dispatch.
#[distributed_slice]
pub static REGISTERED_PROTOCOL_RULES: [&'static dyn ProtocolRule] = [..];

/// All protocol-event rules, collected from the per-file
/// `#[distributed_slice]` registrations and sorted by id for a
/// deterministic dispatch order independent of link order.
pub static PROTOCOL_RULES: LazyLock<Vec<&'static dyn ProtocolRule>> = LazyLock::new(|| {
    let mut v: Vec<&'static dyn ProtocolRule> = REGISTERED_PROTOCOL_RULES.iter().copied().collect();
    v.sort_by_key(|r| r.id());
    v
});

/// All transaction rules, collected from the per-file `#[distributed_slice]`
/// registrations (see `REGISTERED_RULES`) and sorted by id for a
/// deterministic dispatch order independent of link order.
pub static RULES: LazyLock<Vec<&'static dyn Rule>> = LazyLock::new(|| {
    let mut v: Vec<&'static dyn Rule> = REGISTERED_RULES.iter().copied().collect();
    v.sort_by_key(|r| r.id());
    v
});

/// The whole catalogue — every transaction rule, then every protocol rule — as
/// the metadata face the two kinds share.
///
/// Nothing here is a third catalogue: it chains the two sorted views through
/// the [`RuleMeta`] upcast, so it cannot disagree with them about membership or
/// order. What it retires is the doubled loop. A check phrased against metadata
/// has no reason to know which trait a rule implements, and every such check
/// used to say so twice — a `for` over `RULES` and a second `for` over
/// `PROTOCOL_RULES`, the second free to drift, or to be forgotten entirely when
/// the check was written. Reach for the individual views only when the
/// difference matters: dispatch, `scope`, and the docs index, which groups
/// transaction rules by a scope protocol rules do not have.
pub fn all_rules() -> impl Iterator<Item = &'static dyn RuleMeta> {
    RULES
        .iter()
        .map(|r| *r as &'static dyn RuleMeta)
        .chain(PROTOCOL_RULES.iter().map(|r| *r as &'static dyn RuleMeta))
}

/// Rules that read cross-transaction history, each paired with the state query
/// that builds the history it needs.
///
/// A rule **absent** from this list is dispatched with an empty history (see
/// `lint::lint_transaction`). That is deliberate: it means a history-consuming
/// rule that is forgotten here receives empty history and fails its own
/// history-exercising tests *loudly*, rather than silently receiving a
/// plausible-but-wrong `ByResource` history. There is no silent default.
///
/// This registry is kept separate from `RULES` (and off the `Rule` trait) so
/// the rule library's public surface stays free of the engine's query layer —
/// see the module-level note on `QueryType`.
pub static STATEFUL_RULES: &[(&dyn Rule, QueryType)] = &[
    // ── ByOrigin: history spans an entire origin (all resources) ──
    (
        &authentication_failure_loop::AuthenticationFailureLoop,
        QueryType::ByOrigin,
    ),
    (
        &digest_auth_nonce_handling::DigestAuthNonceHandling,
        QueryType::ByOrigin,
    ),
    // An empty `realm` or `nonce` is the client's to answer for only where
    // the challenge it answers supplied a value, and that challenge is in an
    // earlier response on the origin.
    (&digest_auth_valid::DigestAuthValid, QueryType::ByOrigin),
    // A nonce is compared with the ones earlier responses on the origin
    // delivered, from any resource there: a value fixed in configuration
    // repeats across pages as a cached one repeats on one.
    (
        &content_security_policy_nonce_valid::ContentSecurityPolicyNonceValid,
        QueryType::ByOrigin,
    ),
    // A problem type's title is compared with the titles earlier responses on
    // the origin gave the same type, which any resource there may have sent.
    (
        &problem_details_structure_valid::ProblemDetailsStructureValid,
        QueryType::ByOrigin,
    ),
    // ── ByClient: history spans every origin one client reached ──
    // Both of these compare two hosts, so neither can be answered from one
    // origin's history.
    //
    // A domain mismatch IS the comparison between the host that set a cookie
    // and the host that received it: `cookie_scope_ignored`'s whole subject.
    // Keyed on the exact request URI, the only `Set-Cookie` that could reach
    // this rule was one sent by a response to the very target now carrying the
    // `Cookie` -- and the store it builds from that is not a cookie store.
    (
        &cookie_domain_matching::CookieDomainMatching,
        QueryType::ByClient,
    ),
    // The authorization endpoint and the redirection URI are two different
    // origins, which is what the code flow IS: RFC 6749 § 4.1.1's request goes
    // to the identity provider and § 4.1.2's callback comes back to the
    // client's own domain. Keyed on the exact request URI, the gate asking
    // whether this client was seen starting a flow was false for every
    // callback there can be, and both of this rule's callback entries could
    // fire on no value at all.
    (&oauth2_code_flow::Oauth2CodeFlow, QueryType::ByClient),
    // An HSTS host is known by a policy it sent over https, and the request
    // judged went to http: two origins of one host.
    (
        &strict_transport_security_redirect_present::StrictTransportSecurityRedirectPresent,
        QueryType::ByClient,
    ),
    // A `Cookie` pair that echoes a `Set-Cookie` is the server's octets, and a
    // cookie comes back on any target the host's store matches, not on the
    // one that set it -- so the response that handed it out is in no
    // resource's history but the client's.
    (&cookie_pair_valid::CookiePairValid, QueryType::ByClient),
    // A request target a redirect handed is the server's octets, and so is a
    // `Referer` naming the document it fetched; the `Location` that handed it
    // answered another resource, usually on another origin -- so the response
    // is in no history but the client's.
    (
        &request_uri_percent_encoding_valid::RequestUriPercentEncodingValid,
        QueryType::ByClient,
    ),
    (&referer_uri_valid::RefererUriValid, QueryType::ByClient),
    // A cookie store is a host's, not an origin's. RFC 6265 § 8.5: cookies do
    // not isolate by scheme or port, so the `Set-Cookie` that put a cookie in
    // the store may have answered `https` and the `Cookie` carrying it gone
    // out over `http` -- which is the leak `cookie_secure_ignored` exists to
    // report, and which an origin's history held only one half of. Scoped to
    // the origin, a value replaced over the other scheme or on another port
    // read as the client sending a stale one. The store's own domain, path and
    // channel tests are what decide which cookies apply to a request.
    (&cookie_lifecycle::CookieLifecycle, QueryType::ByClient),
    (
        &cookie_same_site_enforced::CookieSameSiteEnforced,
        QueryType::ByClient,
    ),
    // ── ByResourceAll: history for a resource across all clients ──
    (
        &private_cache_visibility::PrivateCacheVisibility,
        QueryType::ByResourceAll,
    ),
    // These six report the server for an earlier response and a later one
    // that disagree, as two descriptions of one representation. A write from
    // any client replaces it, so the walk must see every client's writes; the
    // responses compared are still this client's own
    // (`helpers::stored_response::own_responses_since_replacement`).
    (&cache_coherence::CacheCoherence, QueryType::ByResourceAll),
    (
        &head_response_headers_match_get::HeadResponseHeadersMatchGet,
        QueryType::ByResourceAll,
    ),
    (
        &head_status_matches_get::HeadStatusMatchesGet,
        QueryType::ByResourceAll,
    ),
    (
        &status_206_required_fields::Status206RequiredFields,
        QueryType::ByResourceAll,
    ),
    (
        &status_304_required_fields::Status304RequiredFields,
        QueryType::ByResourceAll,
    ),
    (&vary_consistent::VaryConsistent, QueryType::ByResourceAll),
    // A strong tag is the origin's claim about the resource, unique across
    // every representation it serves, whoever asked: the gzip body one client
    // accepted and the identity body another did not are the pair § 8.8.1
    // names, and one client, sending one Accept-Encoding, rarely sees both.
    // cite(RFC 9110 § 8.8.1): "A strong validator is unique across all versions of all representations associated with a particular resource over time."
    (
        &etag_and_content_encoding_consistent::EtagAndContentEncodingConsistent,
        QueryType::ByResourceAll,
    ),
    // A grant that follows the request's Origin is the server's
    // configuration, the same for every client, and the cache the finding
    // warns of is one shared between clients: users on different sites asking
    // for one resource is the case, and one client's history held only the
    // pages that one user visited.
    (
        &vary_and_cors_consistent::VaryAndCorsConsistent,
        QueryType::ByResourceAll,
    ),
    // A write's precondition is evaluated against the state any client's
    // write left, and its heuristic half against what this client was sent;
    // see `conditional_request_handling`'s `LastSeen`.
    (
        &conditional_request_handling::ConditionalRequestHandling,
        QueryType::ByResourceAll,
    ),
    // ── ByConnection: history for a single TCP connection ──
    (
        &status_101_switching_protocols::Status101SwitchingProtocols,
        QueryType::ByConnection,
    ),
    // ── ByResource: per-client history for one resource (the common case) ──
    (
        &accept_ranges_on_partial_content::AcceptRangesOnPartialContent,
        QueryType::ByResource,
    ),
    (
        &cached_validators_reused::CachedValidatorsReused,
        QueryType::ByResource,
    ),
    // These two read a request's entity tags for syntax, and decline a tag a
    // response for this resource handed this client: the echo of a malformed
    // `ETag` is the server's defect, reported where it was sent.
    (
        &conditional_etag_syntax::ConditionalEtagSyntax,
        QueryType::ByResource,
    ),
    (
        &conditional_headers_consistent::ConditionalHeadersConsistent,
        QueryType::ByResource,
    ),
    (
        &expect_header_valid::ExpectHeaderValid,
        QueryType::ByResource,
    ),
    (
        &patch_method_content_type_match::PatchMethodContentTypeMatch,
        QueryType::ByResource,
    ),
    // `status_103_early_hints_before_final` was here. Its requirement relates
    // two responses to one request, which a history entry — a different request
    // — cannot supply, so it reads no history and would have paid for one built
    // for nothing.
    (
        &cache_validation_chain::CacheValidationChain,
        QueryType::ByResource,
    ),
    // A 304's representation metadata is compared with the stored response it
    // validates, which an earlier answer for this resource left.
    (
        &status_304_representation_metadata::Status304RepresentationMetadata,
        QueryType::ByResource,
    ),
    // These three read their target's exchanges out of the origin's
    // (`target_and_writes_naming_it`): a write elsewhere naming the target in
    // `Location` or `Content-Location` may have invalidated its entry.
    (
        &immutable_cache_never_stale::ImmutableCacheNeverStale,
        QueryType::ByOrigin,
    ),
    (
        &max_age_directive_valid::MaxAgeDirectiveValid,
        QueryType::ByOrigin,
    ),
    (&no_store_enforced::NoStoreEnforced, QueryType::ByResource),
    (
        &range_request_and_caching::RangeRequestAndCaching,
        QueryType::ByResource,
    ),
    (&s_max_age_enforced::SMaxAgeEnforced, QueryType::ByOrigin),
];

/// Lookup map from rule id to its required `QueryType`, built once from
/// [`STATEFUL_RULES`].
static STATEFUL_QUERY_TYPES: LazyLock<std::collections::HashMap<&'static str, QueryType>> =
    LazyLock::new(|| STATEFUL_RULES.iter().map(|(r, q)| (r.id(), *q)).collect());

/// The state query a rule needs to build its history, or `None` if the rule
/// does not read history (the engine then dispatches it with an empty
/// history). Replaces the former `queries::mapping` table and its silent
/// `ByResource` default.
pub fn query_type_for(rule_id: &str) -> Option<QueryType> {
    STATEFUL_QUERY_TYPES.get(rule_id).copied()
}

/// `RULES` filtered to those that run on a transaction with no response.
/// Built once on first access and preserves the (id-sorted) order of `RULES`,
/// so dispatch order is stable across the has-response / no-response cases.
///
/// Implementation detail of [`rules_for_transaction`]; not part of the public
/// API.
pub(crate) static REQUEST_ONLY_RULES: LazyLock<Vec<&'static dyn Rule>> = LazyLock::new(|| {
    RULES
        .iter()
        .copied()
        .filter(|r| !r.needs_response())
        .collect()
});

/// Returns the rule slice the engine should iterate for a transaction with
/// the given response presence. A rule that [needs one](Rule::needs_response)
/// is excluded when there is none; every other rule runs on every transaction.
/// The returned slice preserves the (id-sorted) order of `RULES`.
pub fn rules_for_transaction(has_response: bool) -> &'static [&'static dyn Rule] {
    if has_response {
        RULES.as_slice()
    } else {
        &REQUEST_ONLY_RULES
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::{enable_rule, enable_rule_with_paths};
    use rstest::rstest;

    // Per-rule config validation lives here, not in `Config::load_from_path`
    // (which only parses). These cases load a structurally-valid config and
    // assert `validate_rules` rejects it — the compose path callers run.
    #[rstest]
    #[case(
        r#"[general]
listen = "127.0.0.1:3000"
captures = "captures.jsonl"

[tls]
enabled = false

[rules.clear_site_data_present]
enabled = true
paths = []  # Invalid: empty array
"#,
        "clear_site_data_present",
        "cannot be empty"
    )]
    #[case(
        r#"[general]
listen = "127.0.0.1:3000"
captures = "captures.jsonl"

[tls]
enabled = false

[rules.clear_site_data_present]
enabled = true
paths = ["/logout", 42, "/signout"]  # Invalid: contains non-string
"#,
        "clear_site_data_present",
        "not a string"
    )]
    #[case(
        r#"[general]
listen = "127.0.0.1:3000"
captures = "captures.jsonl"

[tls]
enabled = false

[rules.clear_site_data_present]
enabled = true
# Missing "paths" field entirely
other_field = "value"
"#,
        "clear_site_data_present",
        "'paths' field"
    )]
    #[case(
        r#"[general]
listen = "127.0.0.1:3000"
captures = "captures.jsonl"

[tls]
enabled = false

[rules.host_header]
enabled = true
severity = "warn"
"#,
        "host_header",
        "severity is configured per violation"
    )]
    #[case(
        r#"[general]
listen = "127.0.0.1:3000"
captures = "captures.jsonl"

[tls]
enabled = false

[rules.some_rule]
"#,
        "some_rule",
        "Missing required 'enabled'"
    )]
    #[case(
        r#"[general]
listen = "127.0.0.1:3000"
captures = "captures.jsonl"

[tls]
enabled = false

[rules.some_rule]
enabled = "true"
"#,
        "some_rule",
        "Invalid 'enabled' for rule"
    )]
    #[tokio::test]
    async fn validate_rejects_invalid_rule_config_cases(
        #[case] toml: &str,
        #[case] rule: &str,
        #[case] expected_substring: &str,
    ) -> anyhow::Result<()> {
        let tmp_toml = std::env::temp_dir().join(format!(
            "lint-http_cfg_invalid_{}.toml",
            uuid::Uuid::new_v4()
        ));
        tokio::fs::write(&tmp_toml, toml).await?;

        // Structural load succeeds; rule validation is the gate.
        let cfg = crate::config::Config::load_from_path(&tmp_toml).await?;
        let res = validate_rules(&cfg);

        assert!(res.is_err());
        let err_msg = res.unwrap_err().to_string();
        assert!(err_msg.contains(rule));
        assert!(err_msg.contains(expected_substring));

        tokio::fs::remove_file(&tmp_toml).await?;
        Ok(())
    }

    #[test]
    fn linkme_collects_full_catalogue() {
        // Every rule self-registers via `distributed_slice`; a linkme/linker
        // failure on this platform would silently drop registrations, which
        // this test turns into a hard failure.
        assert!(
            !REGISTERED_RULES.is_empty(),
            "no transaction rules were collected by linkme",
        );
        assert!(
            !REGISTERED_PROTOCOL_RULES.is_empty(),
            "no protocol rules were collected by linkme",
        );
        // The sorted views must contain exactly what was registered.
        assert_eq!(RULES.len(), REGISTERED_RULES.len());
        assert_eq!(PROTOCOL_RULES.len(), REGISTERED_PROTOCOL_RULES.len());
        assert!(RULES.iter().any(|r| r.id() == "host_header"));
        assert!(PROTOCOL_RULES
            .iter()
            .any(|r| r.id() == "quic_transport_parameters_valid"));
    }

    #[test]
    fn rules_and_protocol_rules_sorted_by_id() {
        // Dispatch order must be deterministic regardless of link order.
        let ids: Vec<&str> = RULES.iter().map(|r| r.id()).collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids, sorted, "RULES must be sorted by id");

        let pids: Vec<&str> = PROTOCOL_RULES.iter().map(|r| r.id()).collect();
        let mut psorted = pids.clone();
        psorted.sort_unstable();
        assert_eq!(pids, psorted, "PROTOCOL_RULES must be sorted by id");
    }

    #[test]
    fn metadata_accessors_are_populated_and_dispatch() {
        // #11c fills real per-rule metadata sourced from `docs/rules/`. Every
        // rule must now report a non-empty description and a specification
        // reference, dispatched through `&dyn RuleMeta`. This doubles as a
        // completeness gate: a future rule added without metadata fails here.
        // Examples are exercised for dispatch only — a handful of docs carry no
        // `http` snippet, so emptiness is not asserted.
        for r in all_rules() {
            assert!(
                !r.description().trim().is_empty(),
                "{} missing description",
                r.id()
            );
            assert!(
                !r.specifications().is_empty(),
                "{} missing specifications",
                r.id()
            );
            // A rule that declares no defect reports none: every finding goes
            // through `report`/`report_with`, and both resolve against this
            // list. The trait has no default for it any more, so this catches
            // the one shape the compiler cannot — an explicit `&[]`.
            assert!(
                !r.violations().is_empty(),
                "{} declares no violation",
                r.id()
            );
            let _ = r.examples();
            let _ = r.title();
        }
    }

    /// A rule builds findings through [`RuleContext::report`] and
    /// [`report_with`](RuleContext::report_with), never a struct literal.
    ///
    /// **What the helper guarantees has grown since this test was written.** It
    /// used to be that `Violation.rule` is the rule's own id, and that a new
    /// field on `Violation` gets a default in one place instead of 600 compile
    /// errors. Now it is also that every finding *names a defect* — the id, the
    /// configured severity and the citation all come off the def, and a literal
    /// would be a finding with none of them.
    ///
    /// Enforced by scanning the sources because privatizing the struct's
    /// fields would break every legitimate read downstream. `-> Violation {` is
    /// a return type and not a literal, which is the one shape the scan
    /// permits.
    #[test]
    fn no_rule_constructs_a_violation_literal() -> anyhow::Result<()> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/rules");
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            if path.extension().is_none_or(|e| e != "rs")
                || path.file_name().is_some_and(|n| n == "mod.rs")
            {
                continue;
            }
            let src = std::fs::read_to_string(&path)?;
            for (i, line) in src.lines().enumerate() {
                if let Some(pos) = line.find("Violation {") {
                    assert!(
                        line[..pos].ends_with("-> "),
                        "{}:{}: findings are built with ctx.report/report_with, not a struct literal",
                        path.display(),
                        i + 1
                    );
                }
            }
        }
        Ok(())
    }

    /// A rule that presumes no party names one at every finding site.
    ///
    /// Textual, and not only the `debug_assert` in [`RuleContext::finding`],
    /// for the reason `no_rule_constructs_a_violation_literal` gives: the site
    /// no test reaches is exactly the site that keeps its `None`, and a runtime
    /// check never runs there. `ctx.by_server().report_with(` does not contain
    /// `ctx.report_with(`, so the token is the whole test.
    ///
    /// It reads the whole file rather than the `findings` body, which is what
    /// makes it reach the private readers a rule splits its work into — they
    /// name their context parameter `ctx` like every other site, so a finding
    /// built inside one is checked exactly as one built in the body. That is
    /// also why [`RuleContext::by`] exists: a reader run over both halves is
    /// handed the *party* and not an already-attributed context, because the
    /// second shape would have hidden its sites from this line.
    ///
    /// **This is the gate the migration's ratchet handed its job to.** While
    /// rules were being read, `party_coverage_does_not_regress` counted the ones
    /// that had been; the count reached 190 of 190 and the ratchet went, along
    /// with the `Unread` state it counted. What is left is a required
    /// [`RuleMeta::party`] — a new rule cannot fail to answer — and this line,
    /// which is what stops the answer being `PerSite` and then nothing.
    #[test]
    fn a_per_site_rule_names_a_party_at_every_finding() -> anyhow::Result<()> {
        let per_site: std::collections::BTreeSet<&str> = all_rules()
            .filter(|rule| rule.party() == RuleParty::PerSite)
            .map(RuleMeta::id)
            .collect();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/rules");
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if path.extension().is_none_or(|e| e != "rs") || !per_site.contains(stem) {
                continue;
            }
            let src = std::fs::read_to_string(&path)?;
            // Only the code that ships: a fixture is not a finding site. The
            // same cut `no_dispatch_skips_the_enabled_table` makes.
            let body = src
                .split("\n#[cfg(test)]")
                .next()
                .unwrap_or(&src)
                .to_string();
            for (i, line) in body.lines().enumerate() {
                assert!(
                    !line.contains("ctx.report(") && !line.contains("ctx.report_with("),
                    "{}:{}: {stem} presumes no party, so every finding names one \
                     — ctx.by_client(), by_server() or by_neither()",
                    path.display(),
                    i + 1,
                );
            }
        }
        Ok(())
    }

    /// **A rule that reads both sections must be able to report both.** The
    /// shape this pins at zero is one section reader applied twice — to the
    /// request, then to the response — inside a body that yields at most one
    /// finding, so that the first call's answer ends the whole body:
    ///
    /// ```ignore
    /// if let Some(v) = check(&tx.request.headers, Party::Client) { return Some(v) }
    /// if let Some(resp) = &tx.response {
    ///     if let Some(v) = check(&resp.headers, Party::Server) { return Some(v) }
    /// }
    /// ```
    ///
    /// A client's defect then stands in for the server's. The response's value
    /// is not judged and found conforming — it is never read, so `--about
    /// server` is silent about a section the report never looked at, and the
    /// silence is indistinguishable from a clean one. Nineteen rules carried it,
    /// and on real traffic `content_type_registered` withheld five findings: a
    /// `git-upload-pack` POST and four protobuf posts whose *responses* named
    /// media types the operator's list does not carry, each masked by the
    /// request's own unlisted type.
    ///
    /// **This line used to test for the token `if let Some(v) = check`, and a
    /// spelling is not a shape.** Fifteen more rules wrote the same body and
    /// none of them contained that token: ten chained the two calls with
    /// `.or_else`, one named its reader `judge` and wrote the `if let` out, one
    /// passed the header map as a third argument. Every one of them reported the
    /// request and left the response unread, and this line said the shape was
    /// gone. What it asks now is the shape itself — a callee with a
    /// request-only call site *and* a response-only call site, in a file that
    /// declares the single-Option body. A call handed **both** sections at once
    /// is one reading of the pair and is not this; so is a rule that collects
    /// into a vector, which no longer declares that body.
    ///
    /// **What this cannot see.** A rule that reads the two sections inline,
    /// without a shared callee between them, is invisible here — the shape has
    /// no name to key on. `a_rule_reading_both_sections_reports_both` below is
    /// the half that asks the property rather than the signature, and the
    /// remaining rules that run a single-Option body over both sections need
    /// their own reading one at a time. A count ratchet over them would assert
    /// that the number is the fact, which it is not.
    /// The behavioural half of
    /// [`a_section_reader_applied_twice_does_not_end_the_body`]. That line is
    /// textual and pins one signature at zero; this one dispatches, and asks
    /// the property the signature was only evidence for: **a transaction whose
    /// request and response both offend one rule draws a finding for each, and
    /// each names the peer whose section it was read from.**
    ///
    /// Every rule below reads one field — or a pair of fields with one meaning
    /// — in both directions, and each ran its section reader over the request
    /// and then, only if that found nothing, over the response. The value in
    /// each column is the rule's own non-compliant published example, so a
    /// column that stops firing is a claim about the example rather than about
    /// this test.
    ///
    /// Each rule is prepared under its own `config_example`, which is what
    /// carries the allowlists three of them read; `enabled` is forced on
    /// afterwards, because `extension_headers_registered` ships off and its
    /// shipped state is not what this asks about.
    ///
    /// Five fixed rules are held elsewhere rather than here, because this
    /// fixture cannot express them: `trailer_fields_valid` needs two trailer
    /// sections, `multipart_content_type_and_body_consistent` and
    /// `form_data_content_disposition_valid` need two bodies (the second is
    /// held by `a_body_in_each_message_is_reported_in_each` beside the rule),
    /// `header_field_names_token_valid` needs a field *name* no `HeaderMap` will
    /// hold, and `no_connection_specific_fields` needs both halves carried by
    /// HTTP/2 or HTTP/3 — at the HTTP/1.1 this fixture builds, there is nothing
    /// for it to report in either section. That one is held by
    /// `a_field_in_each_section_is_reported_in_each_section` beside the rule.
    #[test]
    fn a_rule_reading_both_sections_reports_both() {
        /// One row: the rule, the request's field lines, the response's.
        struct Both {
            rule: &'static str,
            request: &'static [(&'static str, &'static str)],
            response: &'static [(&'static str, &'static str)],
        }
        const fn both(
            rule: &'static str,
            request: &'static [(&'static str, &'static str)],
            response: &'static [(&'static str, &'static str)],
        ) -> Both {
            Both {
                rule,
                request,
                response,
            }
        }
        let cases: &[Both] = &[
            both(
                "accept_encoding_parameter_valid",
                &[("accept-encoding", "gzip;q=1.0000")],
                &[("accept-encoding", "gzip;q=1.0000")],
            ),
            both(
                "accept_header_media_type_syntax",
                &[("accept", "*/json")],
                &[("accept", "*/json")],
            ),
            both(
                "auth_scheme_registered",
                &[("authorization", "X-MyAuth abc")],
                &[("www-authenticate", "NewScheme abc=")],
            ),
            both(
                "charset_registered",
                &[("content-type", "text/plain; charset=unknown-charset")],
                &[("content-type", "text/plain; charset=unknown-charset")],
            ),
            both(
                "content_disposition_parameter_valid",
                &[("content-disposition", "attachment; size=12a")],
                &[("content-disposition", "attachment; size=12a")],
            ),
            both(
                "content_disposition_token_valid",
                &[("content-disposition", "; filename=\"example.txt\"")],
                &[("content-disposition", "; filename=\"example.txt\"")],
            ),
            both(
                "content_encoding_and_type_consistent",
                &[("content-encoding", "gzip, gzip")],
                &[("content-encoding", "gzip, gzip")],
            ),
            both(
                "content_encoding_registered",
                &[("accept-encoding", "x-custom")],
                &[("content-encoding", "x-custom")],
            ),
            both(
                "content_length_valid",
                &[("content-length", "abc")],
                &[("content-length", "abc")],
            ),
            both(
                "content_location_and_uri_consistent",
                &[("content-location", "/foo#frag")],
                &[("content-location", "/foo#frag")],
            ),
            both(
                "content_md5_vs_digest_preference",
                &[
                    ("content-digest", "sha-256=:dGVzdA==:"),
                    ("content-md5", "dGVzdA=="),
                ],
                &[
                    ("content-digest", "sha-256=:dGVzdA==:"),
                    ("content-md5", "dGVzdA=="),
                ],
            ),
            both(
                "content_type_registered",
                &[("content-type", "application/x-git-upload-pack-request")],
                &[("content-type", "application/x-git-upload-pack-result")],
            ),
            both(
                "content_type_valid",
                &[("content-type", "text")],
                &[("content-type", "text")],
            ),
            both(
                "extension_headers_registered",
                &[("acme-request-idd", "7c1f2b")],
                &[("acme-request-idd", "7c1f2b")],
            ),
            both(
                "language_tag_syntax",
                &[("content-language", "en-TooLongSubtag123")],
                &[("content-language", "en-TooLongSubtag123")],
            ),
            both(
                "media_type_suffix_valid",
                &[("accept", "application/bar+nope")],
                &[("content-type", "application/vnd.example+unknown")],
            ),
            both(
                "multipart_boundary_syntax",
                &[("content-type", "multipart/mixed")],
                &[("content-type", "multipart/mixed")],
            ),
            both(
                "transfer_coding_registered",
                &[("transfer-encoding", "x-custom")],
                &[("transfer-encoding", "x-custom")],
            ),
            both(
                "cache_control_directive_valid",
                &[("cache-control", "max-age=abc")],
                &[("cache-control", "s-maxage=1.5")],
            ),
            both(
                "cache_control_token_valid",
                &[("cache-control", "=abc")],
                &[("cache-control", "private=bad@val")],
            ),
            both(
                "context_fields_direction",
                &[("server", "httpd/2.4")],
                &[("user-agent", "curl/8.0")],
            ),
            both(
                "date_and_time_headers_consistent",
                &[("date", "not-a-date")],
                &[("date", "not-a-date")],
            ),
            both(
                "keep_alive_header_valid",
                &[("connection", "keep-alive"), ("keep-alive", "timeout=+30")],
                &[("connection", "keep-alive"), ("keep-alive", "timeout=+30")],
            ),
            both(
                "link_header_valid",
                &[("link", "<https://example.com/>; rel=next; rel=prev")],
                &[("link", "<https://example.com/>; rel=next; rel=prev")],
            ),
            both(
                "retired_field_names",
                &[("cookie2", "$Version=\"1\"")],
                &[("public", "OPTIONS, GET, HEAD, PUT")],
            ),
            both(
                "sec_websocket_extensions_syntax",
                &[("sec-websocket-extensions", "foo/bar")],
                &[("sec-websocket-extensions", "foo/bar")],
            ),
            both(
                "singleton_fields_not_repeated",
                &[("age", "60"), ("age", "120")],
                &[("age", "60"), ("age", "120")],
            ),
            both(
                "upgrade_and_connection_consistent",
                &[("connection", "keep-alive"), ("upgrade", "websocket")],
                &[("connection", "keep-alive"), ("upgrade", "websocket")],
            ),
            both("via_header_syntax", &[("via", "1.1")], &[("via", "1.1")]),
            both(
                "warning_header_syntax",
                &[("warning", "21a host \"text\"")],
                &[("warning", "21a host \"text\"")],
            ),
            both(
                "cache_control_and_pragma_consistent",
                &[("pragma", "no-cache"), ("cache-control", "only-if-cached")],
                &[("pragma", "no-cache")],
            ),
            both(
                "content_transfer_encoding_valid",
                &[("content-transfer-encoding", "base64")],
                &[("content-transfer-encoding", "base64")],
            ),
            both(
                "early_data_header_safe_method",
                &[("early-data", "1"), ("connection", "early-data")],
                &[("early-data", "1")],
            ),
        ];

        let by_id: std::collections::BTreeMap<&str, &&'static dyn Rule> =
            RULES.iter().map(|r| (RuleMeta::id(*r), r)).collect();
        let mut wrong = Vec::new();
        for Both {
            rule: id,
            request,
            response,
        } in cases
        {
            let rule = **by_id.get(id).unwrap_or_else(|| panic!("no rule {id}"));

            let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[id]);
            let mut table: toml::map::Map<String, toml::Value> =
                toml::from_str(rule.config_example())
                    .unwrap_or_else(|e| panic!("{id}: unreadable config_example: {e}"));
            table.insert("enabled".into(), toml::Value::Boolean(true));
            cfg.rules.insert((*id).into(), toml::Value::Table(table));

            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, response);
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(request);

            let found = crate::test_helpers::run_rule_all(
                rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            );
            let parties: Vec<_> = found.iter().filter_map(|v| v.party).collect();
            if found.len() < 2
                || !parties.contains(&crate::lint::Party::Client)
                || !parties.contains(&crate::lint::Party::Server)
            {
                wrong.push(format!(
                    "{id}: {} finding(s), parties {parties:?} — {:?}",
                    found.len(),
                    found.iter().map(|v| &v.message).collect::<Vec<_>>()
                ));
            }
        }
        assert!(
            wrong.is_empty(),
            "a rule reading both sections must report each, and blame the peer \
             whose section carried it:\n  {}",
            wrong.join("\n  ")
        );
    }

    #[test]
    fn a_section_reader_applied_twice_does_not_end_the_body() -> anyhow::Result<()> {
        /// The callee of every call expression in `src`, paired with the text of
        /// its arguments — enough to ask which field section each call was
        /// handed, which a line-level scan cannot answer because a call to a
        /// section reader is routinely written over four lines.
        fn call_sites(src: &str) -> Vec<(String, String)> {
            let bytes = src.as_bytes();
            let mut out = Vec::new();
            for (open, _) in src.match_indices('(') {
                let name_end = src[..open].trim_end().len();
                let name_start = src[..name_end]
                    .rfind(|c: char| !c.is_alphanumeric() && c != '_')
                    .map_or(0, |i| i + 1);
                let name = &src[name_start..name_end];
                if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
                    continue;
                }
                let mut depth = 1usize;
                let mut i = open + 1;
                while i < bytes.len() && depth > 0 {
                    match bytes[i] {
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                    i += 1;
                }
                out.push((
                    name.to_string(),
                    src[open + 1..i.saturating_sub(1)].to_string(),
                ));
            }
            out
        }

        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/rules");
        let mut wrong = Vec::new();
        let mut exempted = std::collections::BTreeSet::new();
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let src = std::fs::read_to_string(&path)?;
            // Only the code that ships: a fixture is not a finding site. The
            // same cut `a_per_site_rule_names_a_party_at_every_finding` makes.
            let body = src.split("\n#[cfg(test)]").next().unwrap_or(&src);
            if !body.contains("Single-finding body behind an Option") {
                continue;
            }
            let mut per_callee: std::collections::BTreeMap<String, (bool, bool)> =
                std::collections::BTreeMap::new();
            for (name, args) in call_sites(body) {
                let request =
                    args.contains("tx.request.headers") || args.contains("request.headers");
                let response = args.contains("resp.headers") || args.contains("response.headers");
                let seen = per_callee.entry(name).or_default();
                // A call handed *both* sections is one reading of the pair, and
                // is not this shape; only a callee with a request-only site and
                // a response-only site was applied once per section.
                match (request, response) {
                    (true, false) => seen.0 = true,
                    (false, true) => seen.1 = true,
                    _ => {}
                }
            }
            for (name, (request, response)) in per_callee {
                if request && response {
                    if ONE_SECTION_IS_THE_OTHERS_INPUT.contains(&stem) {
                        exempted.insert(stem.to_string());
                    } else {
                        wrong.push(format!("{}: `{name}`", path.display()));
                    }
                }
            }
        }
        // An exemption the shape no longer needs is a hole in the gate: the rule
        // it names could take the shape again and nothing would say so. Three
        // names sat here for a shape none of them still had.
        let stale: Vec<_> = ONE_SECTION_IS_THE_OTHERS_INPUT
            .iter()
            .filter(|stem| !exempted.contains(**stem))
            .collect();
        assert!(
            stale.is_empty(),
            "exempted from the section-reader shape but no longer showing it; take \
             them off the list: {stale:?}"
        );
        assert!(
            wrong.is_empty(),
            "a section reader applied once per section, inside a body that yields \
             at most one finding, leaves the second section unread. Collect into a \
             vector and keep the finding each section yields:\n  {}",
            wrong.join("\n  "),
        );
        Ok(())
    }

    /// The rules where one section is *input* to a judgement about the other,
    /// so applying a reader to each is not this shape.
    ///
    /// **Measured, and held:** the test refuses a name here that no longer
    /// shows the shape. `cookie_lifecycle`, `range_and_content_range_consistent`
    /// and `status_101_switching_protocols` were listed for readings they no
    /// longer make, so emptying the list named only the first file below.
    ///
    /// - `authentication_failure_loop` reads the request's `Authorization` to
    ///   know which credentials the run is replaying, and the response's
    ///   `WWW-Authenticate` to know it is the same challenge; the one finding is
    ///   about the run.
    /// - `activate_storage_access_valid` reads the request's `Origin` as the
    ///   value the response's `allowed-origin` String is compared with; the one
    ///   finding is about the response's field.
    /// - `expires_date_syntax` reads the request's `no-store` and the
    ///   response's `no-cache`, two directives, as the reasons a cache does
    ///   nothing with the response's `Expires`; the one finding is about that
    ///   field, and neither section holds an `Expires` of the other's.
    const ONE_SECTION_IS_THE_OTHERS_INPUT: &[&str] = &[
        "activate_storage_access_valid",
        "authentication_failure_loop",
        "expires_date_syntax",
    ];

    /// **A rule walking a list must be able to report every member.** The shape
    /// this pins at zero is a `for` over one of the list-member helpers whose
    /// body `return`s a finding:
    ///
    /// ```ignore
    /// for member in list_members(value) {
    ///     if let Some(defect) = check(member) { return Some(defect) }
    /// }
    /// ```
    ///
    /// RFC 9110 § 5.6.1 has a sender generate a list one element per position,
    /// and each element is written on its own terms — `Allow` names one method
    /// per member, `Accept-Encoding` states one preference, `Vary` names one
    /// selecting field. So a rule reading such a field answers its question once
    /// per member, and one that returns at the first member it has anything to
    /// say about answers it once per value. `Accept-Encoding: gzip;q=x,
    /// br;charset=utf-8, de@flate` is three malformities in three separate
    /// preferences and drew one finding; the operator fixed the qvalue, re-ran,
    /// and met the second. Twenty-four rules carried it.
    ///
    /// **What this does not pin is the empty member**, and the distinction is
    /// the whole reading rather than an exemption. § 5.6.1.1 forbids
    /// *generating* an empty element, so a value written with three gaps is one
    /// list with gaps in it: the emptiness is the list's defect and stays one
    /// finding, while the member checks are the member's and are counted per
    /// member. A walk that sets a flag and `continue`s is that shape and passes
    /// here.
    ///
    /// **Two rules answer per message and are named below rather than
    /// reshaped.** `websocket_handshake_valid` walks `Sec-WebSocket-Extensions`
    /// for an extension the request never offered, and returns at the first —
    /// but its unit is the handshake, not the list. RFC 6455 § 4.1 gives a
    /// client six numbered checks and has it *Fail the WebSocket Connection* at
    /// whichever fails first, and the rule reports that verdict: one finding per
    /// `101`, chosen by that order across all six. Collecting the extension
    /// members there would build a vector the assembly site then truncates to
    /// its head — the same finding, reached by more code, from a file that no
    /// longer looks like it answers once. Whether the handshake or the member is
    /// the right unit for that rule is a question about all six checks rather
    /// than about this list, so it is asked rather than assumed.
    /// `sec_websocket_headers_consistent` is the server half of the same
    /// argument, made about the same numbered list, and it is named here for
    /// the first time — not because it changed, but because until this test
    /// could see a walk over a local binding it was never matched, and naming a
    /// rule the test cannot reach is a claim about coverage that is not true.
    ///
    /// **Three ways of writing this walk used to go past this test, and each
    /// one hid rules.** The iterator had to be a `WALKS` call *in the loop
    /// header*, spelled from a fixed list:
    ///
    /// 1. **A member helper the list did not name.** `Cache-Control` is the most
    ///    repeated list on the web and its two syntax rules walk it through
    ///    `helpers::cache_control`, which had no entry here. The list is now
    ///    checked against the modules it comes from — every `pub fn` in
    ///    `helpers/list.rs` and `helpers/cache_control.rs` is either a walk or
    ///    an argued exclusion — so a new member helper fails this test until
    ///    someone says which it is. **An allowlist nobody is forced to maintain
    ///    is a list that drifts, and its drift is invisible by construction.**
    /// 2. **The helper bound to a local first.** `let members =
    ///    list_members_as_written(v); for m in members` names a helper the list
    ///    already had, one line above the loop. Four rules were written that
    ///    way. Bindings are followed now.
    /// 3. **A splitter the rule defines for itself.** `x_forwarded_consistent`
    ///    has its own `fn members(&str) -> impl Iterator<Item = &str>`, and no
    ///    helper name appears in its loop at all. A file-local function whose
    ///    *return type* yields several borrowed strings is a member reader, so
    ///    it joins the file's walk set — the test reads the shape rather than
    ///    the name.
    ///
    /// **And three more that hid seven walks in three rules.** Each is a way of
    /// reading a list that does not look like reading a list from the outside:
    ///
    /// 4. **No splitter at all.** `for element in value.split(',')` names
    ///    nothing — not a helper, not a local, not a function this file
    ///    defines. The iterated expression *is* the split. Every inline
    ///    splitter is read as a member walk now; there are seven of them in the
    ///    whole of `rules/`, and the three that are not masking pass on their
    ///    own behaviour rather than by exemption.
    /// 5. **Members handed back as owned strings.** The return types above are
    ///    all borrowings of the value, so a splitter answering with
    ///    `Vec<String>` or `Vec<(String, String)>` was not a member reader as
    ///    far as this test was concerned, and neither were the loops over what
    ///    it collected. A tuple counts only where its *first* element is a
    ///    string: `Vec<(&'static ViolationDef, String)>` is a list of findings,
    ///    which is what a fixed rule returns and not a list of members.
    /// 6. **A walk that ends by returning an `Err`.** The two spellings looked
    ///    for were `return Some(` and `return vec![`, which is what a walk
    ///    inside a `findings` body writes. A splitter reporting to its caller
    ///    writes `return Err(` instead, and `?` propagates one out of the loop
    ///    without the word `return` appearing at all. Both end the walk and
    ///    both are looked for.
    ///
    /// **A `for` inside a comment is not a loop.** Widening the iterator test
    /// to a construct rather than a name made prose reachable for the first
    /// time: "standing in for it" in a doc comment is a `for `, an ` in `, and
    /// eight lines of joined text after it in which a `.split(` is easy to
    /// find. Comment lines are skipped.
    /// **The names a member walk can wear inside one rule file.** Two of the
    /// blind spots [`a_list_walk_does_not_end_at_its_first_defective_member`]
    /// had were names rather than shapes: a helper's result put in a local
    /// before the loop, and a splitter the file defines for itself. Both are
    /// collected here so the loop headers can be read for either.
    ///
    /// **Each with where it can be seen.** A splitter the file defines is
    /// callable from every function in it, so its name carries no scope; a
    /// local is visible in the function that binds it and nowhere else, so its
    /// name carries that function's line ([`enclosing_fn`]). Read file-wide, a
    /// `v` one function bound from a walk made `for c in v.chars()` in
    /// another, over a cookie path's own octets, read as a walk over members.
    fn member_walk_names(
        lines: &[&str],
        walks: &[&str],
        statement: &dyn Fn(usize, char) -> (String, usize),
    ) -> Vec<(String, Option<usize>)> {
        let mut local_walks: Vec<(String, Option<usize>)> = Vec::new();
        let scope = enclosing_fn(lines);
        for (i, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            // `fn members(value: &str) -> impl Iterator<Item = &str>` and
            // `-> Vec<&str>`: a function whose return type yields several
            // borrowed strings is reading a value into its parts. The shape
            // is the test, not the name — `x_forwarded_consistent` calls
            // its own `members` and no helper appears in its loop at all.
            if let Some(rest) = trimmed
                .strip_prefix("fn ")
                .or_else(|| trimmed.strip_prefix("pub fn "))
            {
                let (signature, _) = statement(i, '{');
                // A collection of several strings, borrowed or owned. A
                // tuple counts only where its first element is a string:
                // `Vec<(&'static ViolationDef, String)>` is a list of
                // findings, which is what a rule that has been fixed
                // returns rather than a list of members.
                let yields_parts = [
                    "Iterator<Item = &str>",
                    "Iterator<Item = &'a str>",
                    "Iterator<Item = String>",
                    "Vec<&str>",
                    "Vec<&'a str>",
                    "Vec<String>",
                    "Vec<(String",
                    "Vec<(&str",
                    "Vec<(&'a str",
                ]
                .iter()
                .any(|shape| signature.contains(shape));
                if yields_parts {
                    local_walks.push((
                        rest.chars()
                            .take_while(|c| c.is_alphanumeric() || *c == '_')
                            .collect(),
                        None,
                    ));
                }
                continue;
            }
            // `let members = list_members_as_written(&value);` — the helper
            // is named one line above the loop instead of inside it. Four
            // rules were written that way and none was ever matched here.
            if let Some(rest) = trimmed
                .strip_prefix("let ")
                .map(|r| r.strip_prefix("mut ").unwrap_or(r))
            {
                let (assignment, _) = statement(i, ';');
                // A local that came out of a walk is followed by *name*, not
                // by call syntax: `segments.split_first()` hands the parts on
                // without ever writing `segments(`. Matching only the call
                // spelling is the third form of testing a spelling rather
                // than a shape, and it is why `check_metric`'s parameter walk
                // was invisible here while it masked.
                let mentions = |needle: &str| -> bool {
                    assignment
                        .split(|c: char| !c.is_alphanumeric() && c != '_')
                        .any(|t| t == needle)
                };
                let names_a_walk = walks.iter().any(|w| assignment.contains(w))
                    || local_walks.iter().any(|(w, seen)| {
                        !w.is_empty() && (seen.is_none() || *seen == scope[i]) && mentions(w)
                    });
                if names_a_walk {
                    // Every name the binding introduces, not the first.
                    // `let (name, params) = segments.split_first()` puts the
                    // repeated parts in the *second* slot, and a reader that
                    // took only the first registered the one thing that is
                    // not a list.
                    let bound = rest
                        .split_once('=')
                        .map(|(lhs, _)| lhs)
                        .unwrap_or(rest)
                        .trim()
                        .trim_start_matches('(')
                        .trim_end_matches(')');
                    for part in bound.split(',') {
                        let name: String = part
                            .trim()
                            .trim_start_matches("mut ")
                            .trim()
                            .chars()
                            .take_while(|c| c.is_alphanumeric() || *c == '_')
                            .collect();
                        if !name.is_empty() && name != "_" {
                            local_walks.push((name, scope[i]));
                        }
                    }
                }
            }
        }
        local_walks
    }

    /// A local is a walk where it was bound: the same name in the next
    /// function over is another variable, and a splitter the file defines is
    /// a walk in every function that calls it.
    #[test]
    fn a_walk_bound_to_a_local_is_seen_in_its_own_function() {
        let lines = [
            "fn members(value: &str) -> Vec<&str> {",
            "    value.split(',').collect()",
            "}",
            "fn reads(x: &str) {",
            "    let v = list_members(x);",
            "    for m in v {",
            "    }",
            "}",
            "fn other(v: &str) {",
            "    for c in v.chars() {",
            "    }",
            "    for m in members(v) {",
            "    }",
            "}",
            "fn one_line() {}",
        ];
        let statement = |i: usize, _stop: char| (lines[i].to_string(), i);
        let names = member_walk_names(&lines, &["list_members("], &statement);
        let scope = enclosing_fn(&lines);
        assert_eq!(scope[5], Some(3));
        assert_eq!(scope[9], Some(8));
        assert_eq!(scope[14], Some(14));
        assert!(names.contains(&("members".to_string(), None)), "{names:?}");
        assert!(names.contains(&("v".to_string(), Some(3))), "{names:?}");
        let seen = |name: &str, at: usize| {
            names
                .iter()
                .any(|(w, s)| w == name && (s.is_none() || *s == scope[at]))
        };
        assert!(seen("v", 5), "the local, in the function that bound it");
        assert!(
            !seen("v", 9),
            "another function's parameter of the same name"
        );
        assert!(
            seen("members", 11),
            "the file's own splitter, from anywhere"
        );
    }

    /// The line of the function each line sits in, `None` outside every one.
    /// A rustfmt-formatted body closes on a `}` at its `fn`'s own indentation,
    /// and a `fn` written on one line, or declared without a body, closes on
    /// the line that opens it.
    fn enclosing_fn(lines: &[&str]) -> Vec<Option<usize>> {
        let indent = |l: &str| l.len() - l.trim_start().len();
        let mut open: Vec<(usize, usize)> = Vec::new();
        let mut out = Vec::with_capacity(lines.len());
        for (i, line) in lines.iter().enumerate() {
            let t = line.trim();
            let opens_fn = [
                "fn ",
                "pub fn ",
                "pub(crate) fn ",
                "const fn ",
                "pub const fn ",
            ]
            .iter()
            .any(|p| t.starts_with(p));
            if opens_fn {
                open.push((i, indent(line)));
            }
            out.push(open.last().map(|&(at, _)| at));
            let closes = if opens_fn {
                t.ends_with('}') || t.ends_with(';')
            } else {
                t.starts_with('}') && open.last().is_some_and(|&(_, at)| at == indent(line))
            };
            if closes {
                open.pop();
            }
        }
        out
    }

    #[test]
    fn a_list_walk_does_not_end_at_its_first_defective_member() -> anyhow::Result<()> {
        // Answers per message by an argument written at its own assembly site,
        // not per list member. Named here so each carve-out is greppable and
        // has to be re-argued if it grows. Both are the RFC 6455 § 4.1
        // handshake, whose numbered checks are a document's own verdict order
        // rather than an assumption about this engine; Q13 asks about them.
        const ANSWERS_PER_MESSAGE: [&str; 2] = [
            "websocket_handshake_valid.rs",
            "sec_websocket_headers_consistent.rs",
        ];
        // Walks that are a *lookup* rather than a judgement: the loop steps
        // over every part whose name is not the one it came for, so what it
        // returns is one answer about one named part and not a verdict on the
        // repetition.
        //
        // **Empty, and it is a measurement rather than an oversight.** The one
        // entry this ever held was `alt_svc_h3_advertisement_valid.rs`, whose
        // `h3_ma_defect` searched an `alt-value`'s parameters for `ma` and read
        // only that. The lifetime that search was for belongs to the field
        // rather than to HTTP/3, so it moved to `alt_svc_header_syntax`, where
        // it is read inside a walk that collects every parameter -- which is
        // the shape this test asks for, and why the exemption stopped being
        // needed rather than being argued away. The list stays named so that a
        // future lookup-shaped walk is excused here with its own argument
        // instead of being folded into `ANSWERS_PER_MESSAGE`, which says
        // something different.
        //
        // Named per file, which is coarser than the shape and is the cost: a
        // real member walk added to an excused file would be excluded with it.
        const LOOKS_UP_ONE_NAMED_PART: [&str; 0] = [];
        // **The helpers are read too, and excused per function rather than
        // per file.** Until 2026-09-27 this test read `src/rules` alone, and
        // the walk every `WWW-Authenticate`, `Proxy-Authenticate`,
        // `Authorization` and `Proxy-Authorization` goes through lived in
        // `helpers/auth.rs`: it returned at the first defective `auth-param`,
        // the challenge grouping returned at the first empty member, and the
        // parse three Digest readers use returned at the first refused member
        // and took every other member with it. Pointed at `src/helpers`, the
        // test named those three and three more, and the ones left are the
        // functions below -- each answering one question about one value, so
        // that what a second defect would add is not a second repair:
        //
        // - the subtags of one language tag are one tag, and the caller
        //   walks the tags;
        // - RFC 9112 § 6.3 makes an unusable `Content-Length` one framing
        //   error for the message, whichever member made it unusable.
        //
        // A file would have been too coarse here: excusing `auth.rs` whole is
        // how the three walks above would have stayed.
        //
        // - a range set's satisfiability is one verdict about the set: RFC
        //   9110 § 14.1.1 makes it satisfiable when any range-spec is, and
        //   one invalid member makes the whole ranges-specifier invalid,
        //   which is `range_header_syntax`'s finding and not this walk's.
        //
        // - a Structured Field fails to parse at its first defect: RFC 9651
        //   § 4.2 has the whole field ignored, so the parameter whitespace of
        //   one member is one parse failure, reported the way every other
        //   step of the shared parser reports one.
        //
        // The host name's labels left this list when the verdict began naming
        // every label that fails it: one answer for `a_b.c_d.example` named
        // neither label, and the repair is in each.
        const ONE_VALUE_ONE_VERDICT: [(&str, &str); 4] = [
            ("structured_fields.rs", "parameter_whitespace"),
            ("content_range.rs", "range_set_satisfiable"),
            ("language.rs", "validate_language_tag"),
            ("content_length.rs", "validate_content_length"),
        ];
        // The helpers that yield a list's members, and the ones that do not.
        // Every `pub fn` of the two modules these come from is in one list or
        // the other, checked below, so a new member helper cannot be added
        // without deciding which — the previous form was an allowlist nobody
        // was obliged to keep current, and `cache_control::members_of` walked
        // the most repeated list on the web without appearing in it.
        const WALKS: [&str; 17] = [
            "list_members(",
            "sender_list_members(",
            "list_members_as_written(",
            // The same members for `#entity-tag`, whose opaque-tag has no
            // escape.
            "entity_tag_members(",
            "split_commas_respecting_quotes(",
            "split_top_level(",
            // The same pieces as written, for a reader asking about the
            // whitespace beside the separators.
            "split_top_level_as_written(",
            "cache_control::members(",
            "cache_control::members_of(",
            "directives_in(",
            // A member's own parts are a list too, and a walk over them is
            // the same shape one level down: the parameters of a media-range,
            // the pairs of a `Forwarded` element, the attributes of a cookie,
            // the directives of an HSTS policy. This list used to argue these
            // two out with the sentence *"rules walking it collect anyway,
            // they are simply not this test's subject"* — a claim about the
            // code that was false of six rules on the day it was written, and
            // that nothing measured because the test declining to look was
            // the whole of the evidence for it.
            "split_semicolons_respecting_quotes(",
            "parse_semicolon_list(",
            // A `Set-Cookie` line's attributes, which are the same repetition
            // under this document's name for it.
            "split_set_cookie(",
            // The same attributes untrimmed, for the one question about how
            // they were separated.
            "set_cookie_segments_as_written(",
            // And with the pair in front, for what stands beside each part.
            "set_cookie_parts_as_written(",
            // The request field's own pairs: `cookie-string = cookie-pair
            // *( ";" SP cookie-pair )`, which is the same repetition on the
            // other side of the exchange.
            "parse_cookie_header(",
            // The same pairs over every `Cookie` line of a request.
            "pairs_sent(",
        ];
        // The rest of what those two modules export, and none of it yields
        // repeated same-kind parts. Everything here answers a question about
        // the whole field — is this directive present, what lifetime does it
        // state, is the quoting balanced — or is a method on one directive
        // already read.
        //
        // `helpers/cookie.rs` joins the two list modules because a `Set-Cookie`
        // line's attributes and a `Cookie` line's pairs are repetitions under
        // this document's names for them. What it exports besides those
        // splitters is a predicate, a lookup, a sentence, or one whole cookie
        // assembled out of a walk that has already happened.
        const NOT_A_MEMBER_WALK: [&str; 43] = [
            "quoting_is_balanced",
            // Whether one attribute's value is longer than the parser keeps.
            "attribute_value_too_long",
            "channel_allows",
            // Which channel a request travelled, asked of its target and host.
            "retrieval_channel",
            "validate_cookie_path",
            "is_expired_at",
            "domain_matches",
            "path_matches",
            "has_value",
            "set_cookie_name",
            // The cookie-pair `split_set_cookie` already cut, halved at its `=`.
            "set_cookie_pair",
            // The same pair as a user agent stores it.
            "stored_pair",
            "about_cookie",
            // That sentence without its cookie, for a key that groups by what
            // a finding says.
            "without_cookie_named",
            // The same, for a cookie a `Cookie` pair sent, which may have no name.
            "sent_cookie",
            "parse_set_cookie",
            // Every § 5.7 step that ignores one `Set-Cookie` line: a question
            // about the whole line, whose answers the caller reports each of.
            "storage_refusals",
            "find_invalid_cookie_octet",
            "build_cookie_store",
            // Whether a client may hold one value of one cookie: a question
            // about the answers that set it, not a walk of a field.
            "may_hold",
            // The cookie-pair of every `Set-Cookie` line a history carried:
            // the pair `split_set_cookie` already cut, and none of the
            // attributes that are that line's repetition.
            "pairs_handed",
            "cookie_date_is_readable",
            "cookie_date_instant",
            // One attribute's value, read as a user agent reads it.
            "max_age_seconds",
            "read_member",
            "field_lines",
            "has",
            "has_unqualified",
            // Whether a request is the reload pair Fetch writes: a question
            // about two whole fields, asked through `has_unqualified`.
            "bypassed_by_fetch",
            "is",
            "is_unqualified",
            "message",
            "delta_seconds",
            // One `delta-seconds` numeral, read with § 1.2.2's clamp.
            "seconds_read",
            "forbids_storage_or_reuse",
            // Whether a response's `no-store` binds every cache (§ 5.2.2.3).
            "no_store_binds_every_cache",
            "get_cache_control_max_age",
            "get_cache_control_s_maxage",
            "compute_freshness_lifetime",
            // A lifetime, bounded by `s-maxage` when the request came through `Via`.
            "lifetime_for_any_sender",
            "estimated_age",
            "stated_age",
            "fresh_when_observed",
        ];

        // The allowlist is checked against the modules it names, so it cannot
        // silently fall behind them.
        let helpers = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/helpers");
        let mut exported = Vec::new();
        let mut unclassified = Vec::new();
        for module in ["list.rs", "cache_control.rs", "cookie.rs"] {
            let src = std::fs::read_to_string(helpers.join(module))?;
            let body = src
                .split("\n#[cfg(test)]")
                .next()
                .unwrap_or(&src)
                .to_string();
            for line in body.lines() {
                let Some(rest) = line.trim().strip_prefix("pub fn ") else {
                    continue;
                };
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect();
                let walked = WALKS.iter().any(|w| {
                    let path = w.trim_end_matches('(');
                    path.rsplit("::").next() == Some(name.as_str())
                });
                if !walked && !NOT_A_MEMBER_WALK.contains(&name.as_str()) {
                    unclassified.push(format!("helpers/{module}: {name}"));
                }
                exported.push(name);
            }
        }
        assert!(
            unclassified.is_empty(),
            "a `pub fn` of a list-member module is neither in WALKS nor named as not being a \
             member walk. Decide which it is: a helper that yields a list's members belongs in \
             WALKS so a rule walking it is watched here, and one that answers a question about \
             the whole field belongs in NOT_A_MEMBER_WALK:\n  {}",
            unclassified.join("\n  ")
        );
        // The other direction, because a list is only maintained where being
        // wrong costs something: a name here that no longer exports is a
        // classification of nothing, and it makes the count above look larger
        // than the reading behind it.
        let dead: Vec<&&str> = NOT_A_MEMBER_WALK
            .iter()
            .filter(|n| !exported.iter().any(|e| e == *n))
            .collect();
        assert!(
            dead.is_empty(),
            "a name declared not to be a member walk is exported by neither module; \
             delete it:\n  {:?}",
            dead
        );

        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut carrying = Vec::new();
        let mut excused = Vec::new();
        for entry in
            std::fs::read_dir(src.join("rules"))?.chain(std::fs::read_dir(src.join("helpers"))?)
        {
            let path = entry?.path();
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let in_helpers = path.parent().is_some_and(|d| d.ends_with("helpers"));
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if ANSWERS_PER_MESSAGE.contains(&name.as_ref())
                || LOOKS_UP_ONE_NAMED_PART.contains(&name.as_ref())
            {
                continue;
            }
            let src = std::fs::read_to_string(&path)?;
            // Only the code that ships: a fixture is not a finding site. The
            // same cut `a_section_reader_applied_twice_does_not_end_the_body`
            // makes.
            let body = src
                .split("\n#[cfg(test)]")
                .next()
                .unwrap_or(&src)
                .to_string();
            let lines: Vec<&str> = body.lines().collect();

            // A statement, joined across the lines rustfmt wrapped it over, so
            // a helper call and the `for` that reads its result are each looked
            // for in one string rather than in whichever line they start on.
            let statement = |i: usize, stop: char| -> (String, usize) {
                let mut text = lines[i].to_string();
                let mut j = i;
                while !text.contains(stop) && j + 1 < lines.len() && j - i < 8 {
                    j += 1;
                    text.push(' ');
                    text.push_str(lines[j].trim());
                }
                (text, j)
            };

            let local_walks = member_walk_names(&lines, &WALKS, &statement);
            let scope = enclosing_fn(&lines);

            // The splitters a rule writes inline, where the iterated
            // expression is the split itself and names no reader at all.
            const INLINE_SPLITTERS: [&str; 5] = [
                ".split(",
                ".split_terminator(",
                ".split_inclusive(",
                ".split_whitespace()",
                ".split_ascii_whitespace()",
            ];

            for (i, line) in lines.iter().enumerate() {
                // Prose is not a loop. "standing in for it" in a doc comment
                // reads as a `for ` and an ` in `, and the eight lines this
                // test joins after one are enough text to find anything in.
                if line.trim_start().starts_with("//") {
                    continue;
                }
                if !line.contains("for ") || !line.contains(" in ") {
                    continue;
                }
                // The header may be wrapped by rustfmt, so it is read up to its
                // opening brace before the helper is looked for in it.
                let (header, j) = statement(i, '{');
                let Some((_, iterated)) = header.split_once(" in ") else {
                    continue;
                };
                let walks_a_list = WALKS.iter().any(|w| iterated.contains(w))
                    || INLINE_SPLITTERS.iter().any(|s| iterated.contains(s))
                    || local_walks.iter().any(|(w, seen)| {
                        !w.is_empty()
                            && (seen.is_none() || *seen == scope[i])
                            && (iterated.contains(&format!("{w}("))
                                || iterated
                                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                                    .any(|t| t == w))
                    });
                if !walks_a_list {
                    continue;
                }

                // The loop body, by the indentation of its `for`: the closing
                // brace of a rustfmt-formatted block sits at the same column.
                let indent = line.len() - line.trim_start().len();
                let end = ((j + 1)..lines.len())
                    .find(|k| {
                        let l = lines[*k];
                        !l.trim().is_empty()
                            && l.len() - l.trim_start().len() <= indent
                            && l.trim_start().starts_with('}')
                    })
                    .unwrap_or(lines.len());
                // Every spelling of ending the walk, because a rule whose
                // reader already collects regresses by returning a `vec!` and
                // not by returning a `Some`: this test used to name only the
                // shape the rules had before they were fixed, which is the
                // shape they can no longer be written in. `Err` and `?` are the
                // two a splitter uses, which is how seven walks stayed here
                // after the `Some` and `vec!` spellings were both watched. A
                // tuple is the third: the shape a splitter is repaired *into*
                // returns its members beside its defects, and a regression in
                // that shape returns the pair early rather than an `Err`.
                let ends_the_walk = lines[j + 1..end].iter().any(|l| {
                    l.contains("return Some(")
                        || l.contains("return vec![")
                        || l.contains("return Err(")
                        || l.contains("return (")
                        || l.contains("?;")
                });
                if ends_the_walk {
                    // The function the walk is in: the nearest `fn` above it
                    // at a shallower indentation.
                    let within = lines[..i]
                        .iter()
                        .rev()
                        .find(|l| {
                            l.len() - l.trim_start().len() < indent
                                && (l.trim_start().starts_with("fn ")
                                    || l.trim_start().starts_with("pub fn "))
                        })
                        .and_then(|l| l.split("fn ").nth(1))
                        .map(|rest| rest.split(['(', '<']).next().unwrap_or(rest))
                        .unwrap_or("");
                    if in_helpers && ONE_VALUE_ONE_VERDICT.contains(&(name.as_ref(), within)) {
                        excused.push((name.to_string(), within.to_string()));
                    } else {
                        carrying.push(format!("{}:{} ({})", name, i + 1, within));
                    }
                }
            }
        }

        assert!(
            carrying.is_empty(),
            "a walk over a list's members that returns at the first defective one \
             answers for the value where the sender wrote a member. Collect the \
             findings and keep the one each member yields:\n  {}",
            carrying.join("\n  ")
        );
        // Every excuse still stands over a walk that ends early: an entry the
        // walk no longer matches is a permission for nothing, and a reader of
        // this list would count it as a function that was argued.
        let stale: Vec<&(&str, &str)> = ONE_VALUE_ONE_VERDICT
            .iter()
            .filter(|(f, n)| !excused.iter().any(|(ef, en)| ef == f && en == n))
            .collect();
        assert!(
            stale.is_empty(),
            "an excused function no longer ends a member walk early; delete it:\n  {:?}",
            stale
        );
        Ok(())
    }

    /// **A rule reading a table of field names must be able to report every
    /// one of them.** The construct this pins is a `for` over a *constant
    /// table* — a `const` or `static` item, which Rust spells in upper case,
    /// walked directly rather than handed to something else as an argument —
    /// whose body ends the walk with a finding:
    ///
    /// ```ignore
    /// for &name in CONNECTION_SPECIFIC_FIELDS {
    ///     if headers.contains_key(name) { return Some(report(name)) }
    /// }
    /// ```
    ///
    /// It is the sibling of `a_list_walk_does_not_end_at_its_first_defective_member`
    /// and it is a different subject. That one is about the members of one
    /// field, where the sender wrote a repetition the grammar prints. This one
    /// is about a table of *distinct fields*, each with its own definition,
    /// its own subject and its own repair: RFC 9110 § 5.3's MUST NOT is stated
    /// of a field name and there are twelve names in
    /// `singleton_fields_not_repeated`'s table; RFC 9113 § 8.2.2's `MUST
    /// remove` is one removal per field and there are five. Nothing joins the
    /// rows of such a table into a single verdict about the message, and the
    /// finding names the row it read — so a row the walk did not reach has no
    /// sentence anywhere in the report, not even one saying the field is there.
    ///
    /// **The table is not always a constant at the loop.** `misdirected` took
    /// RFC 9110 § 10's two tables as a `&[(&str, &str)]` parameter and walked
    /// that, which no upper-case identifier appears in — the recorded "walk
    /// over a local" blind spot one hop further out, the const having crossed a
    /// call boundary. So a parameter declared as a slice of tuples opening on a
    /// `&str` counts as a table too. A bare `&[&str]` does not: that is any
    /// list of strings, and the one in this tree holds an `alt-value`'s own
    /// parameters, while a table of field names carries the name and something
    /// said about it — the field's grammar, its subject, the kind of thing it
    /// forwards.
    ///
    /// **A constant written as an argument is not the table.**
    /// `headers.get_all(FIELD)` walks the field *lines* of one named field, and
    /// what a repeated field line means is its own question — the const there
    /// says which field to fetch, not which fields to consider. The clause is
    /// the position: a table is iterated, an argument is passed.
    ///
    /// Measured in both directions. Against the rule files as they stood
    /// before this thread it names five sites in four files —
    /// `no_connection_specific_fields`, `singleton_fields_not_repeated`,
    /// `context_fields_direction` and both of `auth_scheme_registered`'s;
    /// against this tree it names none. It carves out no file, and that too is
    /// measured: the one file a reading nominated as a lookup turned out not to
    /// match the construct at all.
    #[test]
    fn a_walk_over_a_table_of_fields_does_not_end_at_the_first_row() -> anyhow::Result<()> {
        // **Nothing is carved out, and the emptiness is measured.** A file was
        // named here first, from a reading rather than from a run:
        // `digest_auth_nonce_handling` walks `AUTH_EXCHANGES` to fetch each
        // field's lines, and that looked like a lookup rather than a verdict on
        // the table. Emptying the list changed nothing — the walk does not end
        // at a `return` at all, so the permission was standing over a file the
        // assertion had never reached. A list written from a prediction is a
        // standing permission for a false positive to pass. If a genuine lookup
        // over a table of field names is written later it goes here, with the
        // emptying measured and the sentence saying which walk and why.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/rules");
        let mut carrying = Vec::new();
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            let src = std::fs::read_to_string(&path)?;
            // Only the code that ships: a fixture is not a finding site.
            let body = src
                .split("\n#[cfg(test)]")
                .next()
                .unwrap_or(&src)
                .to_string();
            let lines: Vec<&str> = body.lines().collect();

            let statement = |i: usize, stop: char| -> (String, usize) {
                let mut text = lines[i].to_string();
                let mut j = i;
                while !text.contains(stop) && j + 1 < lines.len() && j - i < 8 {
                    j += 1;
                    text.push(' ');
                    text.push_str(lines[j].trim());
                }
                (text, j)
            };

            // The parameters of this file declared as a table of names: a slice
            // of tuples opening on a `&str`. A bare `&[&str]` is not enough --
            // it is any list of strings, and the one in this tree holds a
            // member's own parameters -- while a table of field names carries
            // the name and something said about it: the field's grammar, its
            // subject, the kind of thing it forwards.
            let table_parameters: Vec<String> = lines
                .iter()
                .filter(|l| !l.trim_start().starts_with("//"))
                .filter_map(|l| {
                    let (before, after) = l.trim().split_once(": &[")?;
                    after.starts_with("(&str").then(|| {
                        before
                            .rsplit(|c: char| !c.is_alphanumeric() && c != '_')
                            .next()
                            .unwrap_or("")
                            .to_string()
                    })
                })
                .filter(|p| !p.is_empty())
                .collect();

            for (i, line) in lines.iter().enumerate() {
                // Prose is not a loop: a doc comment reads as a `for ` and an
                // ` in ` often enough that this file's own rules would join up.
                if line.trim_start().starts_with("//") {
                    continue;
                }
                if !line.contains("for ") || !line.contains(" in ") {
                    continue;
                }
                let (header, j) = statement(i, '{');
                let Some((_, iterated)) = header.split_once(" in ") else {
                    continue;
                };
                // An upper-case identifier that is iterated rather than passed:
                // the character before it decides which, since an argument is
                // written inside the parentheses of the call that takes it.
                let walks_a_table = iterated
                    .match_indices(|c: char| c.is_ascii_uppercase())
                    .any(|(at, _)| {
                        let token: String = iterated[at..]
                            .chars()
                            .take_while(|c| {
                                c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_'
                            })
                            .collect();
                        if token.len() < 3 || !token.contains('_') {
                            return false;
                        }
                        let ends = at + token.len();
                        if iterated[ends..].starts_with(|c: char| c.is_alphanumeric() || c == '_') {
                            return false;
                        }
                        let before = iterated[..at].trim_end();
                        !before.ends_with('(') && !before.ends_with(',')
                    })
                    || table_parameters.iter().any(|p| {
                        iterated
                            .split(|c: char| !c.is_alphanumeric() && c != '_')
                            .any(|t| t == p)
                    });
                if !walks_a_table {
                    continue;
                }

                // The loop body, by the indentation of its `for`.
                let indent = line.len() - line.trim_start().len();
                let end = ((j + 1)..lines.len())
                    .find(|k| {
                        let l = lines[*k];
                        !l.trim().is_empty()
                            && l.len() - l.trim_start().len() <= indent
                            && l.trim_start().starts_with('}')
                    })
                    .unwrap_or(lines.len());
                // Every spelling of ending the walk, for the reason the list
                // gate records: a reader that already collects regresses by
                // returning a `vec!`, and a helper that yields a sentence
                // regresses by returning a `Some(format!(`.
                let ends_the_walk = lines[j + 1..end].iter().any(|l| {
                    l.contains("return Some(")
                        || l.contains("return vec![")
                        || l.contains("return Err(")
                        || l.contains("?;")
                });
                if ends_the_walk {
                    carrying.push(format!("{}:{}", name, i + 1));
                }
            }
        }

        carrying.sort();
        assert!(
            carrying.is_empty(),
            "a walk over a table of field names that returns at the first row it \
             matches says nothing about the rows behind it, and the finding names \
             the row it read. Collect the findings and keep the one each row \
             yields:\n  {}",
            carrying.join("\n  ")
        );
        Ok(())
    }

    #[test]
    fn every_rule_file_is_registered() {
        // Deleting the hand-maintained `RULES` const removed the single place
        // that enumerated every rule. linkme self-registration has no
        // compile-time guarantee that a rule file actually registers: a file
        // that exists but forgets its `REGISTRATION` static — or a stray
        // non-rule `.rs` dropped into `src/rules/` — would be silently excluded
        // from (or unaccounted for in) the catalogue. This restores that
        // safety net: every `src/rules/*.rs` file must self-register exactly
        // one rule, so the file count equals the collected catalogue size.
        let rules_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/rules");
        let file_count = std::fs::read_dir(&rules_dir)
            .expect("cannot read src/rules")
            .filter_map(|e| e.ok())
            .filter(|e| {
                let p = e.path();
                p.extension().and_then(|x| x.to_str()) == Some("rs")
                    && p.file_stem().and_then(|s| s.to_str()) != Some("mod")
            })
            .count();
        assert_eq!(
            RULES.len() + PROTOCOL_RULES.len(),
            file_count,
            "every src/rules/*.rs file must self-register exactly one rule \
             (catalogue has {} transaction + {} protocol rules, but {} rule \
             files exist) — a file is unregistered or a non-rule file is present",
            RULES.len(),
            PROTOCOL_RULES.len(),
            file_count,
        );
    }

    #[test]
    fn rule_ids_unique_and_non_empty() {
        let mut ids = std::collections::HashSet::new();
        for rule in all_rules() {
            let id = rule.id();
            assert!(!id.is_empty(), "Rule id should not be empty");
            assert!(ids.insert(id), "Duplicate rule id found: {}", id);
        }
    }

    #[test]
    fn request_only_rules_excludes_the_rules_that_need_a_response_and_preserves_order() {
        let needing = RULES.iter().filter(|r| r.needs_response()).count();
        assert_eq!(
            REQUEST_ONLY_RULES.len(),
            RULES.len() - needing,
            "request-only slice should equal RULES minus the {} rules that need a response",
            needing,
        );

        // No rule in REQUEST_ONLY_RULES asked for a response.
        for rule in REQUEST_ONLY_RULES.iter() {
            assert!(
                !rule.needs_response(),
                "rule {} needs a response and leaked into the request-only slice",
                rule.id(),
            );
        }

        // Order preservation: walking RULES and skipping the rules that need a
        // response must match REQUEST_ONLY_RULES element-for-element.
        let expected: Vec<&'static str> = RULES
            .iter()
            .filter(|r| !r.needs_response())
            .map(|r| r.id())
            .collect();
        let actual: Vec<&'static str> = REQUEST_ONLY_RULES.iter().map(|r| r.id()).collect();
        assert_eq!(
            actual, expected,
            "request-only slice must preserve source order of RULES",
        );
    }

    #[test]
    fn full_dispatch_returns_every_rule_when_a_response_is_present() {
        // The has-response path must yield the same id sequence as `RULES` —
        // dispatch order on the production proxy path is unchanged from
        // pre-partitioning iteration.
        let with_response: Vec<&'static str> =
            rules_for_transaction(true).iter().map(|r| r.id()).collect();
        let expected: Vec<&'static str> = RULES.iter().map(|r| r.id()).collect();
        assert_eq!(with_response, expected);
    }

    #[test]
    fn request_only_dispatch_skips_the_rules_that_need_a_response() {
        let without_response = rules_for_transaction(false);
        for rule in RULES.iter() {
            let present = without_response.iter().any(|r| r.id() == rule.id());
            assert_eq!(
                present,
                !rule.needs_response(),
                "rule {} (needs_response {}): expected presence in request-only dispatch = {}",
                rule.id(),
                rule.needs_response(),
                !rule.needs_response(),
            );
        }
    }

    /// A configured name matching no registered rule fails validation, so a
    /// deployment carrying a stale section hears about it at startup rather
    /// than running with the rule silently unconfigured. Renames in this
    /// catalogue are breaking by decision and never aliased, which is what
    /// makes this the load-bearing check rather than a courtesy.
    ///
    /// Both ids below are invented. The test used to assert on a real id the
    /// catalogue had just retired, and on the error naming its replacement —
    /// which tied it to one rename and made it a record of catalogue history.
    /// What is being tested is that an unregistered name fails, and a name that
    /// never existed says that without dating the test.
    #[test]
    fn validate_rules_rejects_a_rule_id_that_does_not_exist() {
        let mut cfg = crate::config::Config::default();
        enable_rule(&mut cfg, "no_such_rule_was_ever_registered");
        let err = validate_rules(&cfg).expect_err("an unknown rule id must fail validation");
        let msg = err.to_string();
        assert!(msg.contains("does not exist"), "{msg}");
        assert!(msg.contains("no_such_rule_was_ever_registered"), "{msg}");
        assert!(msg.contains("docs/rules.md"), "{msg}");

        // A typo in a real id is the same failure.
        let mut cfg = crate::config::Config::default();
        enable_rule(&mut cfg, "cache_control_presnet");
        let msg = validate_rules(&cfg).expect_err("a typo fails").to_string();
        assert!(
            msg.contains("Did you mean 'cache_control_present'?"),
            "{msg}"
        );
        // And an invented name is offered nothing.
        assert!(!validate_rules(&{
            let mut cfg = crate::config::Config::default();
            enable_rule(&mut cfg, "no_such_rule_was_ever_registered");
            cfg
        })
        .expect_err("fails")
        .to_string()
        .contains("Did you mean"));
    }

    /// A violation id one edit from a real one is offered that id, and the
    /// message says where every id is listed on the operator's own machine.
    #[test]
    fn a_mistyped_violation_id_is_offered_the_real_one() {
        let mut cfg = crate::config::Config::default();
        cfg.violations.insert(
            "cache_control_mising".to_string(),
            toml::Value::Table(toml::toml! { severity = "warn" }),
        );
        let msg = validate_rules(&cfg).expect_err("a typo fails").to_string();
        assert!(
            msg.contains("Did you mean 'cache_control_missing'?"),
            "{msg}"
        );
        assert!(msg.contains("lint-http config export"), "{msg}");
    }

    /// The distance, and the two refusals: nothing within two edits, and two
    /// ids equally near.
    #[test]
    fn did_you_mean_offers_one_near_id_or_none() {
        assert_eq!(edit_distance("kitten", "sitting"), 3);
        assert_eq!(edit_distance("", "ab"), 2);
        assert_eq!(
            did_you_mean("abd", ["abc", "xyz"].into_iter()),
            " Did you mean 'abc'?"
        );
        assert_eq!(did_you_mean("abd", ["abc", "abe"].into_iter()), "");
        assert_eq!(did_you_mean("zzzz", ["abc"].into_iter()), "");
    }

    /// Every way a `[violations.<id>]` section can be wrong, in the order they
    /// are judged: a table that is not one, a key that is neither override, a
    /// severity that is not a string or not a name, an `enabled` that is not a
    /// flag, a section that says nothing, and last a name the catalogue does
    /// not have.
    /// A table naming a renamed id says which id to use instead.
    #[test]
    fn a_renamed_violation_id_names_its_new_one() {
        for (was, now) in RENAMED_VIOLATIONS {
            assert!(
                crate::violations::by_id(was).is_none(),
                "{was} is still in the catalogue"
            );
            assert!(
                crate::violations::by_id(now).is_some(),
                "{now} is not in the catalogue"
            );
            let mut cfg = crate::config::Config::default();
            cfg.violations.insert(
                (*was).to_string(),
                toml::Value::Table(toml::toml! { severity = "info" }),
            );
            let msg = validate_rules(&cfg)
                .expect_err("a renamed id must fail")
                .to_string();
            assert!(msg.contains(&format!("renamed to '{now}'")), "{msg}");
        }
    }

    /// A table naming a split id names every id it became.
    #[test]
    fn a_split_violation_id_names_the_ids_it_became() {
        for (was, now) in SPLIT_VIOLATIONS {
            assert!(
                crate::violations::by_id(was).is_none(),
                "{was} is still in the catalogue"
            );
            let mut cfg = crate::config::Config::default();
            cfg.violations.insert(
                (*was).to_string(),
                toml::Value::Table(toml::toml! { severity = "info" }),
            );
            let msg = validate_rules(&cfg)
                .expect_err("a split id must fail")
                .to_string();
            for id in *now {
                assert!(
                    crate::violations::by_id(id).is_some(),
                    "{id} is not in the catalogue"
                );
                assert!(msg.contains(&format!("'{id}'")), "{msg}");
            }
        }
    }

    #[test]
    fn validate_rules_rejects_a_malformed_violation_table() {
        let section = |value: toml::Value| {
            let mut cfg = crate::config::Config::default();
            cfg.violations.insert("some_defect".to_string(), value);
            validate_rules(&cfg)
                .expect_err("a malformed violation table must fail validation")
                .to_string()
        };

        let msg = section(toml::Value::String("error".into()));
        assert!(msg.contains("must be a table"), "{msg}");

        let mut table = toml::map::Map::new();
        table.insert("sevrity".to_string(), toml::Value::String("error".into()));
        let msg = section(toml::Value::Table(table.clone()));
        assert!(msg.contains("Unknown key 'sevrity'"), "{msg}");
        table.remove("sevrity");

        let msg = section(toml::Value::Table(table.clone()));
        assert!(msg.contains("has an empty table"), "{msg}");

        table.insert("severity".to_string(), toml::Value::Boolean(true));
        let msg = section(toml::Value::Table(table.clone()));
        assert!(msg.contains("must be a string"), "{msg}");

        table.insert(
            "severity".to_string(),
            toml::Value::String("shouting".into()),
        );
        let msg = section(toml::Value::Table(table.clone()));
        assert!(msg.contains("Invalid severity 'shouting'"), "{msg}");

        table.insert("severity".to_string(), toml::Value::String("error".into()));
        table.insert("enabled".to_string(), toml::Value::String("no".into()));
        let msg = section(toml::Value::Table(table.clone()));
        assert!(msg.contains("Invalid 'enabled'"), "{msg}");

        table.insert("enabled".to_string(), toml::Value::Boolean(false));
        let msg = section(toml::Value::Table(table));
        assert!(msg.contains("does not exist"), "{msg}");
        assert!(msg.contains("some_defect"), "{msg}");
    }

    /// A section that says only `enabled = false` is complete, which is how
    /// the key would actually be written: an operator switching a defect off
    /// has no opinion about the level it would have reported at.
    ///
    /// **This test used to assert the opposite** — that the key was refused,
    /// and that the error offered `--min-severity` instead. What changed is not
    /// the machinery but the argument: the refusal rested on a rule reporting
    /// its first finding and stopping, which is true and does not imply that
    /// switching one defect off silences another. It silences nothing that was
    /// being said.
    #[test]
    fn a_section_may_switch_a_defect_off_and_say_nothing_else() {
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(false));
        let mut cfg = crate::config::Config::default();
        cfg.violations
            .insert("cookie_path_empty".to_string(), toml::Value::Table(table));
        validate_rules(&cfg).expect("enabled = false is a complete violation section");
    }

    #[test]
    fn validate_rules_ok_when_enabled_rule_has_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        // cache_control_present doesn't require config; enabling should pass
        enable_rule(&mut cfg, "cache_control_present");
        // clear_site_data_present requires paths; enable with valid paths too
        enable_rule_with_paths(&mut cfg, "clear_site_data_present", &["/logout"]);
        validate_rules(&cfg)?;
        Ok(())
    }

    #[test]
    fn stateful_rules_registry_is_consistent() {
        let rule_ids: std::collections::HashSet<&str> = RULES.iter().map(|r| r.id()).collect();
        let mut seen = std::collections::HashSet::new();
        for (rule, _query) in STATEFUL_RULES {
            let id = rule.id();
            // Every entry must correspond to a registered transaction rule, so
            // a typo or a rule dropped from RULES can't leave a dangling entry.
            assert!(
                rule_ids.contains(id),
                "STATEFUL_RULES entry '{}' is not present in RULES",
                id,
            );
            assert!(seen.insert(id), "duplicate id '{}' in STATEFUL_RULES", id,);
            // The lookup must resolve every registered entry.
            assert!(
                query_type_for(id).is_some(),
                "query_type_for('{}') returned None for a registered stateful rule",
                id,
            );
        }
    }

    // Note: there is intentionally no test deriving this table's membership from
    // the catalogue. It used to be phrased against a `stateful_` id prefix, which
    // never answered the question anyway — `websocket_handshake_valid` carried
    // the prefix and read no history, while rules that carried `client_` and
    // `semantic_` did — and now there is no prefix left to phrase it against.
    // Nothing about an id says whether a rule reads history. The real guard is
    // per-rule: a history consumer omitted from STATEFUL_RULES is dispatched with
    // an empty history and fails its own history-exercising tests loudly.

    /// The shipped file has a section for every rule.
    ///
    /// `config_example_matches_generated` in `xtask` says something stronger,
    /// and this is not therefore redundant: that gate needs the generator, and
    /// this crate is the one a `cargo test -p lint-http-rules` runs. It is also
    /// the half that survives a hand-edit of the file, which is the only way
    /// the two can now disagree.
    #[test]
    fn config_example_includes_all_rules() -> anyhow::Result<()> {
        let s = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../lint-http/config_example.toml"),
        )?;

        for rule in all_rules() {
            let id = rule.id();
            let marker = format!("[rules.{}]", id);
            assert!(
                s.contains(&marker),
                "config_example.toml missing example for rule '{}'",
                id
            );
        }

        Ok(())
    }

    #[test]
    fn validate_rules_errors_on_invalid_rule_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        // Enable clear_site_data_present but with invalid empty paths
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(true));
        table.insert("paths".to_string(), toml::Value::Array(vec![]));
        cfg.rules.insert(
            "clear_site_data_present".to_string(),
            toml::Value::Table(table),
        );

        let res = validate_rules(&cfg);
        assert!(res.is_err());
        let msg = res.unwrap_err().to_string();
        assert!(msg.contains("clear_site_data_present"));
        Ok(())
    }

    #[test]
    fn get_rule_enabled_required_not_table_errors() {
        let mut cfg = crate::config::Config::default();
        // Put a non-table value for the rule
        cfg.rules
            .insert("test_rule_nt".into(), toml::Value::String("oops".into()));

        let res = get_rule_enabled_required(&cfg, "test_rule_nt");
        assert!(res.is_err());
        assert!(res
            .unwrap_err()
            .to_string()
            .contains("configuration must be a table"));
    }

    #[test]
    fn validate_rules_enabled_not_bool_errors() {
        let mut cfg = crate::config::Config::default();
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Integer(1));
        cfg.rules
            .insert("r_enabled_bad".into(), toml::Value::Table(table));

        let res = validate_rules(&cfg);
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("Invalid 'enabled'"));
    }

    #[test]
    fn validate_rules_missing_enabled_key_errors() {
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "r_missing_enabled".into(),
            toml::Value::Table(toml::map::Map::new()),
        );

        let res = validate_rules(&cfg);
        assert!(res.is_err());
        assert!(res
            .unwrap_err()
            .to_string()
            .contains("Missing required 'enabled' key"));
    }

    #[test]
    fn a_rule_needs_no_response_unless_it_says_so() {
        struct DummyRule;
        impl RuleMeta for DummyRule {
            fn id(&self) -> &'static str {
                "dummy_rule"
            }

            fn config_example(&self) -> &'static str {
                r#"enabled = true
"#
            }

            // Required of every rule since the flag day, and a fixture is no
            // exception: this one reports nothing, and says so.
            fn violations(&self) -> &'static [&'static ViolationDef] {
                &[]
            }

            // Likewise required, and a rule reporting nothing answers for
            // nothing: a party is said at a finding site, and this one has
            // none.
            fn party(&self) -> RuleParty {
                RuleParty::PerSite
            }
        }

        impl Rule for DummyRule {
            fn findings(
                &self,
                _tx: &crate::http_transaction::HttpTransaction,
                _history: &crate::transaction_history::TransactionHistory,
                _ctx: &crate::rules::RuleContext<'_>,
            ) -> Vec<Violation> {
                Vec::new()
            }
        }

        let r = DummyRule;
        assert!(!crate::rules::Rule::needs_response(&r));

        // Also verify through a trait object (now object-safe).
        let v: &dyn Rule = &r;
        assert!(!v.needs_response());
    }

    /// Every registered rule prepares successfully under the shipped example
    /// config. This is the startup-time replacement for the coverage the
    /// per-transaction `.ok()?` parses used to get incidentally: a rule whose
    /// `prepare` cannot digest its own shipped `[rules.*]` section fails here
    /// by name, and no per-rule test has to remember to ask.
    #[test]
    fn every_rule_prepares_under_the_example_config() -> anyhow::Result<()> {
        let toml_src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../lint-http/config_example.toml"),
        )?;
        let cfg: crate::config::Config = toml::from_str(&toml_src)?;
        for rule in all_rules() {
            rule.prepare(&cfg)
                .map_err(|e| anyhow::anyhow!("rule '{}' failed to prepare: {e}", rule.id()))?;
        }
        Ok(())
    }

    /// The default `prepare` resolves nothing at all now, which is the whole
    /// of what it has to say: it validated a severity and carried it forward
    /// until severity became a violation's, and what is left is the `enabled`
    /// check and a unit state.
    #[test]
    fn default_prepare_resolves_unit_state() -> anyhow::Result<()> {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&["host_header"]);
        let rule = RULES
            .iter()
            .find(|r| r.id() == "host_header")
            .expect("host_header registered");
        let resolved = rule.prepare(&cfg)?;
        let ctx = RuleContext::new(&resolved);
        let _: &() = ctx.state::<()>();
        Ok(())
    }

    /// A rule table with no `enabled` is the one thing the default `prepare`
    /// still refuses. A missing `severity` used to be the other, and a table
    /// carrying one now fails earlier, in `validate_rules`.
    #[test]
    fn default_prepare_rejects_a_table_without_enabled() {
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "host_header".to_string(),
            toml::Value::Table(toml::map::Map::new()),
        );
        let rule = RULES
            .iter()
            .find(|r| r.id() == "host_header")
            .expect("host_header registered");
        assert!(rule.prepare(&cfg).is_err());
    }

    /// A defect that always reads the same way, and cites the sentence it
    /// enforces. `static`, like every def: the address is what
    /// `RuleContext::report` resolves against.
    static FIXED: ViolationDef = ViolationDef {
        id: "test_fixture_defect_fixed",
        title: "A defect with one wording",
        message: "the fixture is malformed",
        default_severity: crate::lint::Severity::Warn,
        spec: &[SpecRef {
            spec: "RFC 0000",
            section: Some("1"),
            url: "https://example.com/",
            note: "",
        }],
        induced: crate::violations::Induced::No,
        unreachable: None,
        quotes_name_the_resource: false,
        strength: crate::lint::Strength::Unstated,
        departure: None,
    };

    /// A defect whose wording names what caused it, so the message is formatted
    /// at the site and the def holds none.
    static PARAMETERISED: ViolationDef = ViolationDef {
        id: "test_fixture_defect_parameterised",
        title: "A defect that names its value",
        message: "",
        default_severity: crate::lint::Severity::Error,
        spec: &[],
        induced: crate::violations::Induced::No,
        unreachable: None,
        quotes_name_the_resource: false,
        strength: crate::lint::Strength::Unstated,
        departure: None,
    };

    /// What a rule's `violations()` returns: a named `static`, because an
    /// array of references to statics is not const-promotable and the inline
    /// form would not typecheck as `'static`.
    static DECLARED: &[&ViolationDef] = &[&FIXED, &PARAMETERISED];

    /// A rule that declares the two above. Nothing in the catalogue declares
    /// any defect yet, and these two are deliberately not registered: what is
    /// under test is the reporting path, not the catalogue's contents.
    struct ReportingRule;

    impl RuleMeta for ReportingRule {
        fn id(&self) -> &'static str {
            "test_fixture_reporting_rule"
        }

        fn config_example(&self) -> &'static str {
            "enabled = true\n"
        }

        fn violations(&self) -> &'static [&'static ViolationDef] {
            DECLARED
        }

        /// The client, so that a test overriding a site with `by_server` is
        /// changing something. Which peer it is decides nothing else here.
        fn party(&self) -> RuleParty {
            RuleParty::Presumed(crate::lint::Party::Client)
        }
    }

    /// Build the context a dispatch would hand `ReportingRule`, with the
    /// table the caller wants to prove was consulted.
    fn reporting_context<'a>(
        resolved: &'a ResolvedRule,
        violations: &'a [ResolvedViolation],
    ) -> RuleContext<'a> {
        RuleContext::new(resolved).with_violations(&ReportingRule, violations)
    }

    /// A rule that answers for all its findings at once, the way the 97 rules
    /// that read a single half of a transaction do. Declares the same two
    /// defects, so the only difference under test is the party.
    struct AnsweringRule;

    impl RuleMeta for AnsweringRule {
        fn id(&self) -> &'static str {
            "test_fixture_answering_rule"
        }

        fn config_example(&self) -> &'static str {
            "enabled = true\n"
        }

        fn violations(&self) -> &'static [&'static ViolationDef] {
            DECLARED
        }

        fn party(&self) -> RuleParty {
            RuleParty::Presumed(crate::lint::Party::Server)
        }
    }

    fn answering_context<'a>(
        resolved: &'a ResolvedRule,
        violations: &'a [ResolvedViolation],
    ) -> RuleContext<'a> {
        RuleContext::new(resolved).with_violations(&AnsweringRule, violations)
    }

    /// A rule that reads both halves and answers one finding at a time — the
    /// state at least 21 rules in the catalogue must reach, since 19
    /// `Server`-scoped rules read the request and 2 `Client`-scoped ones read
    /// the response.
    struct PerSiteRule;

    impl RuleMeta for PerSiteRule {
        fn id(&self) -> &'static str {
            "test_fixture_per_site_rule"
        }

        fn config_example(&self) -> &'static str {
            "enabled = true\n"
        }

        fn violations(&self) -> &'static [&'static ViolationDef] {
            DECLARED
        }

        fn party(&self) -> RuleParty {
            RuleParty::PerSite
        }
    }

    fn per_site_context<'a>(
        resolved: &'a ResolvedRule,
        violations: &'a [ResolvedViolation],
    ) -> RuleContext<'a> {
        RuleContext::new(resolved).with_violations(&PerSiteRule, violations)
    }

    /// A `PerSite` rule's finding carries the party its *site* named, and
    /// nothing else does the naming — there is no rule-level answer behind it
    /// to fall back on. That is the whole difference between the two variants,
    /// and it is why the textual gate below has to exist.
    #[test]
    fn a_per_site_rules_finding_carries_what_its_site_named() {
        let resolved = unit_resolved();
        let table = all_reporting(&[crate::lint::Severity::Warn, crate::lint::Severity::Error]);
        assert_eq!(
            per_site_context(&resolved, &table)
                .by_client()
                .report(&FIXED)
                .party,
            Some(crate::lint::Party::Client),
        );
        assert_ne!(PerSiteRule.party(), ReportingRule.party());
    }

    /// The wrapper composes with the helpers rules already have: twelve rule
    /// files carry a private `fn …(&self, …, ctx: &RuleContext<'_>)` that
    /// builds a finding, and an attributed context reaches them unchanged.
    /// This is the property that made `by_*` return a context rather than a
    /// borrowing wrapper, so it is worth a test rather than only a comment.
    #[test]
    fn an_attributed_context_reaches_a_helper_that_takes_a_plain_one() {
        fn helper(ctx: &RuleContext<'_>) -> Violation {
            ctx.report(&FIXED)
        }
        let resolved = unit_resolved();
        let table = all_reporting(&[crate::lint::Severity::Warn, crate::lint::Severity::Error]);
        let ctx = per_site_context(&resolved, &table);
        assert_eq!(
            helper(&ctx.by_server()).party,
            Some(crate::lint::Party::Server),
        );
    }

    /// The rule's own answer reaches every site in it, which is what makes the
    /// one-line declaration worth having: 297 reporting sites are attributed by
    /// 97 lines rather than by 297 edits.
    #[test]
    fn a_rules_party_reaches_the_sites_that_do_not_override_it() {
        let resolved = unit_resolved();
        let table = all_reporting(&[crate::lint::Severity::Warn, crate::lint::Severity::Error]);
        let ctx = answering_context(&resolved, &table);
        assert_eq!(ctx.report(&FIXED).party, Some(crate::lint::Party::Server));
        assert_eq!(
            ctx.report_with(&PARAMETERISED, "x".into()).party,
            Some(crate::lint::Party::Server),
        );
    }

    /// A site that knows better than its rule wins — the case the wrapper
    /// exists for, since a rule reading both halves has no single answer to
    /// declare. Asserted against a rule that *does* declare one, so what is
    /// under test is the override and not the absence of a default.
    #[test]
    fn a_site_overrides_the_party_its_rule_declared() {
        let resolved = unit_resolved();
        let table = all_reporting(&[crate::lint::Severity::Warn, crate::lint::Severity::Error]);
        let ctx = answering_context(&resolved, &table);
        assert_eq!(
            ctx.by_client().report(&FIXED).party,
            Some(crate::lint::Party::Client),
        );
        assert_eq!(
            ctx.by_neither().report(&FIXED).party,
            Some(crate::lint::Party::Neither),
        );
        // And the same override on the rule that declares nothing, which is
        // where every one of the 217 remaining sites will be written.
        let ctx = reporting_context(&resolved, &table);
        assert_eq!(
            ctx.by_server()
                .report_with(&PARAMETERISED, "x".into())
                .party,
            Some(crate::lint::Party::Server),
        );
    }

    /// Attribution changes who a finding names and nothing else. The severity
    /// still comes from the table, the citation still from the def, the id
    /// still from the def — a wrapper that quietly rebuilt any of those would
    /// pass every test above and be wrong.
    #[test]
    fn attributing_a_finding_changes_only_its_party() {
        let resolved = unit_resolved();
        let table = all_reporting(&[crate::lint::Severity::Info, crate::lint::Severity::Error]);
        let ctx = reporting_context(&resolved, &table);
        let plain = ctx.report(&FIXED);
        let attributed = ctx.by_server().report(&FIXED);
        assert_eq!(plain.rule, attributed.rule);
        assert_eq!(plain.violation, attributed.violation);
        assert_eq!(plain.severity, attributed.severity);
        assert_eq!(plain.message, attributed.message);
        assert_eq!(plain.cite, attributed.cite);
        assert_ne!(plain.party, attributed.party);
    }

    /// An attributed finding is still one an operator can switch off. The drop
    /// happens in `reported`, which reads the defect id — a wrapper that
    /// produced findings the enabled table could not match would make
    /// `[violations.<id>] enabled = false` silently stop working on exactly
    /// the sites this campaign is converting.
    #[test]
    fn an_attributed_finding_is_still_dropped_when_its_defect_is_off() {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::disable_violation(&mut cfg, "test_fixture_defect_fixed");
        let resolved = unit_resolved();
        let table = violations_for(&ReportingRule, &cfg);
        let ctx = reporting_context(&resolved, &table);
        let reported = ctx.reported(vec![
            ctx.by_client().report(&FIXED),
            ctx.by_server().report_with(&PARAMETERISED, "kept".into()),
        ]);
        assert_eq!(reported.len(), 1);
        assert_eq!(reported[0].violation, "test_fixture_defect_parameterised");
        assert_eq!(reported[0].party, Some(crate::lint::Party::Server));
    }

    /// A table of severities, every entry reporting — the shape a
    /// configuration with no `[violations.*]` section resolves to.
    fn all_reporting(severities: &[crate::lint::Severity]) -> Vec<ResolvedViolation> {
        severities
            .iter()
            .map(|&severity| ResolvedViolation {
                severity,
                enabled: true,
            })
            .collect()
    }

    fn unit_resolved() -> ResolvedRule {
        ResolvedRule {
            state: Box::new(()),
        }
    }

    /// A report takes its wording, its citation and its rule from the def and
    /// the context — and its severity from the table, not from the def's
    /// default and not from the rule-wide `ctx.severity`. Those three are
    /// deliberately different values here, which is the whole point of the
    /// split: one rule, one dispatch, two defects at two levels.
    #[test]
    fn report_builds_a_finding_from_the_declared_def() {
        let resolved = unit_resolved();
        let severities =
            all_reporting(&[crate::lint::Severity::Error, crate::lint::Severity::Info]);
        let ctx = reporting_context(&resolved, &severities);

        let v = ctx.report(&FIXED);
        assert_eq!(v.rule, "test_fixture_reporting_rule");
        assert_eq!(v.message, "the fixture is malformed");
        assert_eq!(v.severity, crate::lint::Severity::Error);
        let cite = v.cite.expect("the def's spec is carried onto the finding");
        assert_eq!(cite.spec, "RFC 0000");
        assert_eq!(cite.section.as_deref(), Some("1"));

        let other = ctx.report_with(&PARAMETERISED, "the fixture said 42".to_string());
        assert_eq!(other.message, "the fixture said 42");
        assert_eq!(other.severity, crate::lint::Severity::Info);
        assert!(other.cite.is_none(), "an unread sentence is carried absent");
    }

    /// The identity lookup, from the other side: a def the rule does not
    /// declare has no configured severity, so reporting it is a wiring error
    /// rather than a finding at a guessed level.
    #[test]
    #[should_panic(expected = "may only report a violation the rule declares")]
    fn report_refuses_a_violation_the_rule_does_not_declare() {
        static FOREIGN: ViolationDef = ViolationDef {
            id: "test_fixture_defect_foreign",
            title: "A defect belonging to some other rule",
            message: "not this rule's to report",
            default_severity: crate::lint::Severity::Warn,
            spec: &[],
            induced: crate::violations::Induced::No,
            unreachable: None,
            quotes_name_the_resource: false,
            strength: crate::lint::Strength::Unstated,
            departure: None,
        };
        let resolved = unit_resolved();
        let severities = all_reporting(&[crate::lint::Severity::Warn, crate::lint::Severity::Warn]);
        let _ = reporting_context(&resolved, &severities).report(&FOREIGN);
    }

    /// A context built without a catalogue declares nothing, which is what
    /// makes the same wiring error out of reporting through one.
    ///
    /// Attributed at the site, because such a context presumes nothing and the
    /// party assertion would otherwise fire first and hide the one under test.
    #[test]
    #[should_panic(expected = "may only report a violation the rule declares")]
    fn a_context_without_violations_declares_none() {
        let resolved = unit_resolved();
        let _ = RuleContext::new(&resolved).by_client().report(&FIXED);
    }

    /// Emitting a parameterised def through `report` would emit its empty
    /// message — a finding that says nothing, at the right severity, which is
    /// the failure most likely to survive a test that only counts findings.
    #[test]
    #[should_panic(expected = "holds no message of its own")]
    fn report_refuses_a_def_whose_message_is_formatted_at_the_site() {
        let resolved = unit_resolved();
        let severities = all_reporting(&[crate::lint::Severity::Warn, crate::lint::Severity::Warn]);
        let _ = reporting_context(&resolved, &severities).report(&PARAMETERISED);
    }

    /// And the inverse: a def that holds its whole message is not one a site
    /// may reword, or the catalogue no longer says what the operator reads.
    #[test]
    #[should_panic(expected = "holds its own message")]
    fn report_with_refuses_a_def_that_holds_its_own_message() {
        let resolved = unit_resolved();
        let severities = all_reporting(&[crate::lint::Severity::Warn, crate::lint::Severity::Warn]);
        let _ = reporting_context(&resolved, &severities).report_with(&FIXED, "reworded".into());
    }

    /// A value interpolated raw reaches the finding escaped: %xA0 printed as
    /// itself reads as a space, and a C1 control or a tab not at all.
    #[test]
    fn a_character_nobody_can_see_is_escaped_in_the_finding() {
        let resolved = unit_resolved();
        let severities = all_reporting(&[crate::lint::Severity::Warn, crate::lint::Severity::Warn]);
        let v = reporting_context(&resolved, &severities).report_with(
            &PARAMETERISED,
            "value 'a\u{a0}b\tc\u{80}' is \"wrong\"".into(),
        );
        assert_eq!(v.message, "value 'a\\u{a0}b\\tc\\u{80}' is \"wrong\"");
    }

    /// The table is the defs' own defaults, in declaration order — the order
    /// the index lookup depends on. A configuration that names no violation
    /// resolves the whole catalogue, which is what the defaults are for.
    #[test]
    fn the_table_defaults_to_the_catalogue_in_declaration_order() {
        assert_eq!(
            violations_for(&ReportingRule, &crate::config::Config::default()),
            all_reporting(&[crate::lint::Severity::Warn, crate::lint::Severity::Error]),
        );
    }

    /// One defect of a rule reconfigured, the other left alone — the split the
    /// catalogue exists for. Under the rule-wide severity these two could only
    /// ever have said the same thing.
    #[test]
    fn a_violation_table_overrides_that_defects_default_alone() {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::override_violation_severity(
            &mut cfg,
            "test_fixture_defect_fixed",
            "info",
        );
        assert_eq!(
            violations_for(&ReportingRule, &cfg),
            all_reporting(&[crate::lint::Severity::Info, crate::lint::Severity::Error]),
        );

        let resolved = unit_resolved();
        let severities = violations_for(&ReportingRule, &cfg);
        let v = reporting_context(&resolved, &severities).report(&FIXED);
        assert_eq!(v.severity, crate::lint::Severity::Info);
        assert_eq!(
            v.violation, "test_fixture_defect_fixed",
            "a report names the defect it reports, and that is the name the table used",
        );
    }

    /// The knob this campaign was opened to make possible: one defect of a
    /// rule switched off, the rest of that rule still reporting.
    #[test]
    fn a_violation_table_may_switch_one_defect_off() {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::disable_violation(&mut cfg, "test_fixture_defect_fixed");
        assert_eq!(
            violations_for(&ReportingRule, &cfg),
            vec![
                ResolvedViolation {
                    severity: crate::lint::Severity::Warn,
                    enabled: false,
                },
                ResolvedViolation {
                    severity: crate::lint::Severity::Error,
                    enabled: true,
                },
            ],
        );

        // And the drop happens: a rule reporting both gets one back.
        let resolved = unit_resolved();
        let table = violations_for(&ReportingRule, &cfg);
        let ctx = reporting_context(&resolved, &table);
        let reported = ctx.reported(vec![
            ctx.report(&FIXED),
            ctx.report_with(&PARAMETERISED, "kept".into()),
        ]);
        assert_eq!(
            reported
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec!["test_fixture_defect_parameterised"],
        );
    }

    /// The two keys are independent, and a section carrying both says both.
    #[test]
    fn severity_and_enabled_are_resolved_separately() {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::override_violation_severity(
            &mut cfg,
            "test_fixture_defect_fixed",
            "error",
        );
        crate::test_helpers::disable_violation(&mut cfg, "test_fixture_defect_fixed");
        assert_eq!(
            violations_for(&ReportingRule, &cfg)[0],
            ResolvedViolation {
                severity: crate::lint::Severity::Error,
                enabled: false,
            },
        );
    }

    /// A finding whose defect this rule never declared is passed through
    /// rather than dropped. It is a wiring error either way — `report` says so
    /// in debug — and the safe half of being wrong is reporting it, which is
    /// the same call `severity_for` makes one line away.
    #[test]
    fn a_finding_naming_an_undeclared_defect_survives_the_filter() {
        let resolved = unit_resolved();
        let table = violations_for(&ReportingRule, &crate::config::Config::default());
        let ctx = reporting_context(&resolved, &table);
        let stray = Violation {
            rule: "test_fixture".into(),
            violation: "test_fixture_defect_foreign".into(),
            severity: crate::lint::Severity::Warn,
            message: "from somewhere else".into(),
            cite: None,
            party: None,
            proxy_induced: false,
            strength: crate::lint::Strength::Unstated,
        };
        assert_eq!(ctx.reported(vec![stray]).len(), 1);
    }

    /// Every dispatch path drops the defects an operator switched off, and the
    /// only thing that does the dropping is [`RuleContext::reported`].
    ///
    /// Textual, like `no_rule_constructs_a_violation_literal`, and for the same
    /// reason: what is being refused is a *shape of source*. A `findings()`
    /// call that forgets the wrapper compiles, passes every other gate, and
    /// silently ignores an operator's `enabled = false` — the exact failure the
    /// key was refused for four hundred commits to avoid.
    #[test]
    fn no_dispatch_skips_the_enabled_table() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("the workspace root");
        let mut seen = 0;
        for crate_dir in ["lint-http-rules/src", "lint-http/src", "lint-http-core/src"] {
            let dir = root.join(crate_dir);
            let mut stack = vec![dir];
            while let Some(dir) = stack.pop() {
                let Ok(entries) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries {
                    let path = entry.expect("a directory entry").path();
                    if path.is_dir() {
                        stack.push(path);
                        continue;
                    }
                    if path.extension().is_none_or(|e| e != "rs") {
                        continue;
                    }
                    let src = std::fs::read_to_string(&path).expect("a source file");
                    // Only the code that ships: a test may call `findings`
                    // directly to ask what a rule produced before filtering.
                    let body = src.split("\n#[cfg(test)]").next().unwrap_or(&src);
                    for (i, line) in body.lines().enumerate() {
                        if !line.contains(".findings(") {
                            continue;
                        }
                        seen += 1;
                        assert!(
                            line.contains("reported("),
                            "{}:{}: a dispatch must hand its findings to \
                             RuleContext::reported, or [violations.<id>] enabled = false \
                             does nothing on this path",
                            path.display(),
                            i + 1,
                        );
                    }
                }
            }
        }
        assert!(
            seen >= 4,
            "found only {seen} dispatch sites; the scan is not reading them"
        );
    }

    /// A section naming a defect this rule does not declare changes nothing
    /// about it. Resolution is per violation id, not per rule, so the two
    /// rules that report one defect are configured together and a rule that
    /// does not report it is untouched.
    #[test]
    fn a_section_for_a_defect_the_rule_never_declared_changes_nothing() {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::override_violation_severity(
            &mut cfg,
            "test_fixture_defect_foreign",
            "info",
        );
        assert_eq!(
            violations_for(&ReportingRule, &cfg),
            all_reporting(&[crate::lint::Severity::Warn, crate::lint::Severity::Error]),
        );
    }

    /// Validation refuses a malformed table before an engine exists, so the
    /// resolver never sees one — and if it somehow did, the defect is still
    /// reported at its author's level rather than dropped or guessed.
    #[test]
    fn an_unreadable_override_falls_back_to_the_defs_default() {
        let mut cfg = crate::config::Config::default();
        cfg.violations.insert(
            "test_fixture_defect_fixed".to_string(),
            toml::Value::Boolean(true),
        );
        crate::test_helpers::override_violation_severity(
            &mut cfg,
            "test_fixture_defect_parameterised",
            "shouting",
        );
        assert_eq!(
            violations_for(&ReportingRule, &cfg),
            all_reporting(&[crate::lint::Severity::Warn, crate::lint::Severity::Error]),
        );
    }

    /// A rule may not list the same defect twice. The lookup answers with the
    /// *first* matching index, so a repeat would be a def whose configured
    /// severity is unreachable — the entry is there, the operator's setting
    /// for it is read, and the finding comes out at the other copy's level.
    /// Nothing else would notice.
    ///
    /// Both halves are checked because they fail differently: two entries
    /// pointing at one `static` is the copy-paste, and two defs sharing an id
    /// is the rename that half-landed. The catalogue is empty, so this asserts
    /// nothing yet and starts asserting the moment a rule declares anything.
    #[test]
    fn a_rule_declares_each_violation_once() {
        for rule in all_rules() {
            let declared = rule.violations();
            let mut ids = std::collections::HashSet::new();
            for (i, def) in declared.iter().enumerate() {
                assert!(
                    !declared[..i].iter().any(|d| std::ptr::eq(*d, *def)),
                    "{} declares {} twice",
                    rule.id(),
                    def.id,
                );
                assert!(
                    ids.insert(def.id),
                    "{} declares two violations named {}",
                    rule.id(),
                    def.id,
                );
            }
        }
    }

    /// The defects more than one rule reports, counted and named.
    ///
    /// This is the overlap the split was opened against, measured from the far
    /// side of it. Before the catalogue it could only be counted as *message
    /// templates* — 14 exact strings emitted by two or more rules over 70
    /// sites, one non-UTF-8 `Authorization` header drawing five byte-identical
    /// findings under five rule ids, and nothing in the type system able to say
    /// they were one defect. They share an id now, so the question has an
    /// answer that survives a reworded message, and the answer was **109**:
    /// seven and a half times what the template count could see. It is 103
    /// after Phase 4 — four defects lost a second name to a merge, and two more
    /// to a rule that was parsing a field on its way somewhere else and
    /// reporting the field's grammar while it passed. *That is what coarsening
    /// is worth here*, out of a hundred that never had a second name to lose.
    ///
    /// **The difference is not overlap that appeared; it is overlap that
    /// became visible.** A template count compares strings, so it sees two
    /// rules as duplicating only where they duplicate down to the wording.
    /// Most of these are a *shared reader*: `token_character_forbidden` is
    /// declared by 42 rules because 42 rules parse a token, and each of them
    /// formatted its own sentence about it. That is the split working — one
    /// defect, one id, one severity to tune it with — and those 42 rules read
    /// 42 different fields and will never merge.
    ///
    /// So this is a ceiling and not a countdown. It falls when a merge lands.
    /// It rises only for a rule that reaches for a reader an existing rule
    /// already uses, which is a commit that should have to say so — the number
    /// here is the count of defects an operator can be shown twice for one
    /// seam, and Phase 5's dedup is sized by it.
    /// **104, and the one that moved it was not a new rule.**
    /// `parameter_equals_whitespace_forbidden` was declared by
    /// `expect_header_valid` alone for as long as the rules reading a media type
    /// trimmed the octet and published the leniency in their `description()`.
    /// Ending that leniency in the shared walk gave the id three more declarers
    /// at once — the two rules reading through `media_type_parts_defects` and the
    /// one walking an `Accept` member itself — which is this ceiling doing its
    /// job: an operator can now be shown that defect from four seams, and the
    /// number says so.
    ///
    /// **105, and the one that moved it was a fourth answer from a reader four
    /// rules already share.** `check_imf_fixdate` used to return three, and
    /// every timestamp a strict parser refused arrived as the one that names no
    /// instant — a weekday contradicting its own date included, though that
    /// value derives from the production and names its instant exactly.
    /// `http_date_day_name_conflicting` is that answer, and it is declared
    /// wherever the reader is: the two conditional-date sites, `Last-Modified`
    /// and `Expires`. Four seams for one defect, arrived at by splitting a
    /// verdict rather than by adding a rule.
    ///
    /// **And back to 104, on a declaration that was never real.**
    /// `http_date_whitespace_forbidden` names an `IMF-fixdate` carrying octets
    /// the production never prints, and four rules declared it — but three of
    /// them read a *field line*, where § 5.5 puts the `OWS` outside the value
    /// and the reading excludes it before measuring. No field line could ever
    /// produce that verdict. One rule can, because a `warn-date` arrives quoted
    /// inside a larger value, and it is now the only one that says so. This
    /// ceiling falls on a merge; it also falls when a seam an operator was told
    /// about turns out not to exist.
    ///
    /// **105 again, and for the mirror of that.** `http_date_empty` was
    /// declared by the one rule that asked whether the line was empty before
    /// handing the value on, while `Date`, `Last-Modified`, `Sunset` and a
    /// `warn-date` reported nothing-was-written as a timestamp somebody got
    /// wrong. Moving the question into the shared reader gave the id four more
    /// declarers, and the number counts them because an operator can now be
    /// shown that defect from five seams — which is what is true.
    ///
    /// **112, and this one is a second reader rather than a split verdict.**
    /// § 11.3's `challenge` is the production of two fields, and only one of
    /// them was read: `Proxy-Authenticate: Basic realm="unfinished` on a `407`
    /// drew nothing where the identical value in a `WWW-Authenticate` was an
    /// `error`. `proxy_authenticate_challenge_syntax` closes that, and it
    /// declares the same thirteen its twin does, because a defect list that
    /// differed between the two fields would be claiming the grammar does.
    /// Seven of the thirteen had one declarer and now have two; the other six
    /// are the `quoted_string_*` family and the scheme's own defect, which
    /// several rules already shared. The seams an operator can be shown each
    /// defect from went up by one, and the number says so.
    ///
    /// **113, and it is the same shape one document further out.** RFC 8187's
    /// `ext-value` is the value of any parameter whose name ends in an
    /// asterisk, and `ext_value_malformed` had one declarer: the
    /// `Content-Disposition` rule. RFC 8288 Appendix B.3 step 7.5 is the `Link`
    /// field's own parsing algorithm and decodes such a value the same way, so
    /// `title*=UTF-8''%zz` drew nothing where `filename*=UTF-8''%zz` was an
    /// `error`. `link_header_valid` declares it now. One declarer became two,
    /// and the production did not move — which is the whole test of whether a
    /// second declarer is a seam or a duplication.
    ///
    /// **114 is that entry's sibling arriving beside it.**
    /// `ext_value_charset_forbidden` is RFC 8187 § 3.2.1's other paragraph —
    /// the encoding a producer may choose, rather than the production the value
    /// derives from — and it is declared by the same two rules for the same
    /// reason, because both read an `ext-value` and the choice is made wherever
    /// the value is written. A new id whose declarers are a subset of an
    /// existing shared id's costs one here and buys the seam nothing it did
    /// not already have.
    ///
    /// **122 after it, and the one that left is `credentials_missing`.** It is
    /// RFC 9110 § 11.6.2's -- the field's value consists of credentials -- and
    /// the framework rule reports a bare scheme for every scheme; the `Basic`
    /// and `Bearer` readers mapped their empty token to it as well, so one bare
    /// scheme was two findings. They read only what follows the scheme now, and
    /// the id has one declarer.
    ///
    /// **123, and both are `token68`'s, which the framework reads on both
    /// sides.** § 11.2 writes `token68` for every scheme, and the three rules
    /// reading `challenge` and `credentials` asked only whether a word after
    /// the scheme held a control octet; `bearer_token_syntax` read RFC 6750's
    /// `b64token`, the same alphabet, for one scheme. Asking the alphabet of
    /// every word made `token68_character_forbidden` and
    /// `token68_padding_malformed` the framework's too, beside the
    /// whitespace entry those three already shared with the `Bearer` reader.
    /// The two never reach one value: the credentials side leaves a `Basic`
    /// or `Bearer` credential to its own document's reader.
    ///
    /// **121 is the third of that paragraph's readings.**
    /// `ext_value_utf8_invalid` is § 3.2.1's same sentence read of the octets
    /// rather than the name: a value naming `UTF-8` whose escapes decode to no
    /// UTF-8. Its declarers are exactly `ext_value_malformed`'s three
    /// (`Content-Disposition`, `Link`, Digest's `username*`), so it is the seam
    /// 113 and 114 opened, costing one here for the same reason 114 did.
    ///
    /// **116, and both are `cookie_attribute_consistent` finally reading the
    /// other half of a production it already had one declarer of.**
    /// `cookie_pair_valid` reads `cookie-pair = cookie-name "=" cookie-value`
    /// on the `Cookie` request field; `cookie_attribute_consistent` reads the
    /// same production on `Set-Cookie` and had validated only `cookie-name`
    /// — `cookie-value`'s own grammar, and a `cookie-pair` missing its `=`
    /// entirely, both passed silently on the response side until now.
    /// `cookie_pair_equals_missing` and `cookie_value_character_forbidden`
    /// join `token_empty` and `token_character_forbidden` as the fourth and
    /// fifth ids this exact pair of rules already shares for `cookie-name`,
    /// not two new seams but two old ones the response-side reader had not
    /// reached yet.
    ///
    /// **118, and the new id joined a group that was already here.** § 11.5's
    /// realm is an `auth-param`, so `auth_param_realm_quoting_invalid` is
    /// declared by the same three rules that already share the five other
    /// `auth_param_*` ids — one production, four fields, one reading of it. A
    /// sixth entry over the same seam is not a sixth seam.
    ///
    /// **117, and exactly one id moved.** Fetch § 3.3.4 writes nine
    /// productions and two of them are `method`, so the two rules that read the
    /// CORS block declare `method_case_invalid` beside
    /// `request_method_token_valid` — which had been its only declarer.
    /// § 9.1's case-sensitivity is one claim and a preflight announces a method
    /// under it exactly as a request-line does, so `Access-Control-Allow-Methods:
    /// get` allowed nothing while `get` on the request-line was a finding.
    /// The other eleven entries those two rules declare cost this ceiling
    /// nothing: `token_*`, `list_*` and `delta_seconds_*` were already shared
    /// by thirty-odd rules apiece, and a new declarer of an already-shared id
    /// does not change how many ids are shared. One declarer became three, the
    /// production did not move, and that is the whole test of whether a second
    /// declarer is a seam or a duplication.
    ///
    /// **120, and it is `Host`'s production printed by a second document.**
    /// `uri_host_ip_literal_delimiter_missing` had exactly one declarer until
    /// `Alt-Used` got a reader, because `host_header` is where the unbracketed
    /// IPv6 reading lives. RFC 7838 § 5 writes `Alt-Used = uri-host [ ":" port
    /// ]` — `Host`'s two productions, verbatim, in another document — so the
    /// second declarer is a second *field*, and the two rules cannot reach one
    /// value between them: one reads `host` and the other reads `alt-used`. An
    /// entry is about a value, there are two values, and that is the seam.
    ///
    /// **119 before it, and it was the `challenge_*` seam widening rather than
    /// a new one.** § 11.2's "each parameter name MUST only occur once per challenge"
    /// counts inside a `challenge`, which `WWW-Authenticate` and
    /// `Proxy-Authenticate` are two lists of — § 11.7.1 defines the second in
    /// the first's terms — so `challenge_parameter_duplicated` is declared by
    /// the same two rules that already share the three other `challenge_*` ids.
    /// A fourth entry over that seam is not a fourth seam, and the credentials
    /// side is deliberately not a third declarer: the sentence's scope term is
    /// the challenge, and § 11.4 has no analogue of it.
    ///
    /// **123 again, and it is `transfer-coding` read in the second field that
    /// carries it.** `transfer_coding_parameter_missing` had one declarer,
    /// `te_header_valid`, so `TE: gzip;` drew it and `Transfer-Encoding:
    /// chunked;` drew nothing, though the entry's own doc names both fields.
    /// `transfer_coding_registered` reads `Transfer-Encoding` and now declares
    /// it, asking it of that field alone; the two cannot reach one value
    /// between them, which is the seam `Alt-Used` made at 120.
    ///
    /// **124, and it is one sentence naming a class of values.** RFC 9110
    /// § 4.2.4 forbids a userinfo in an `http` or `https` reference "generated
    /// within a message as a target URI or field value", so
    /// `uri_userinfo_forbidden` is declared by every rule that reads such a
    /// reference: `Location`, `Content-Location`, a `Link` target or anchor, an
    /// HTTP/1.x absolute-form target, `Refresh`, a CSP `report-uri`, a
    /// `Report-To` endpoint and `Reporting-Endpoints`. No two of them can reach
    /// one value between them, which is `uri_host_empty`'s seam on the first
    /// four, and further declarers of one shared id cost this count nothing.
    ///
    /// **126, and it is the `cookie-pair` seam 116 opened, read of the name.**
    /// `cookie_name_empty` and `cookie_name_character_forbidden` are declared
    /// by the same two rules that share `cookie_pair_equals_missing` and
    /// `cookie_value_character_forbidden`, for the same production. The name
    /// had shared `token_empty` and the two `token_*_forbidden` ids instead,
    /// and those state RFC 9110 § 2.2's MUST NOT, which RFC 6265 § 4.1.1
    /// weakens for `Set-Cookie`; the two rules leaving those ids changes no
    /// count, since thirty-odd others share each of them.
    ///
    /// **127, and it is the serialized-origin seam carrying a third entry.**
    /// `origin_path_forbidden` and `origin_malformed` are already declared by
    /// the three rules that call the shared reader — two over `Origin`, one
    /// over a `Timing-Allow-Origin` member — and `origin_port_invalid` is that
    /// reader's third answer no production owns: a port the grammar admits and
    /// no sixteen-bit integer holds. `access_control_allow_origin_valid` is a
    /// fourth declarer because the response field writes the same production;
    /// it reads `access-control-allow-origin` and the others do not, which is
    /// `Alt-Used`'s seam at 120.
    ///
    /// **129, and both are closure rather than reach.** A rule now declares
    /// every id the shared reader it calls can return, whether or not a value
    /// it reads arrives there, so an operator's `[violations.<id>]` resolves
    /// against it rather than being dropped (each `DECLARED` list says which
    /// ids are closure). Two ids gained their second declarer that way:
    /// `credentials_missing`, beside `authorization_credentials_valid`, on the
    /// Basic and Bearer rules that call the same credentials reader, and
    /// `http_date_whitespace_forbidden`, beside `warning_header_syntax`, on
    /// the five rules that read an HTTP-date after an `OWS` trim.
    ///
    /// **131, and it is the encoding's fine readers meeting.** The `Basic`
    /// reader names which of RFC 4648's checks a credential fails, as the
    /// WebSocket key's does, so `base64_character_forbidden`,
    /// `base64_quantum_malformed` and `base64_pad_bits_invalid` each gain their
    /// second declarer, and `base64_malformed` loses one: the `Digest` reader,
    /// which asks only whether a value decodes, is the last that needs it.
    ///
    /// **132, and it is the shared date reader's fifth answer.**
    /// `http_date_calendar_invalid` is a day, time or year outside RFC 5322
    /// § 3.3's bounds, which every one of those values used to be told was no
    /// `HTTP-date` at all. It is declared wherever the reader is, as the
    /// weekday answer beside it is: seven seams for one defect, arrived at by
    /// splitting a verdict rather than by adding a rule.
    ///
    /// **133, and it is a fragment's own alphabet.**
    /// `uri_fragment_character_forbidden` is a `#` inside a fragment, which
    /// only a `URI-reference` can carry: of the readers that share the URI
    /// entries, `Location` and `Link` take one, and `Referer` and
    /// `Content-Location` take no fragment at all. Two declarers, as
    /// `uri_bracket_forbidden` beside it has more.
    ///
    /// **134, and it is the scheme's separator.**
    /// `auth_scheme_separator_malformed` is a tab where `auth-scheme [ 1*SP
    /// ... ]` writes spaces, and the production is the same in a challenge
    /// and in credentials, so it is declared where `auth_scheme_character_forbidden`
    /// beside it is: by the three rules reading the two challenge fields and
    /// the credentials.
    ///
    /// **135, and it is a parameter key given twice.**
    /// `structured_field_parameter_duplicated` is § 4.2.3.2's overwrite, which
    /// the shared Structured Fields rule reports for the fields it reads, and
    /// `cross_origin_opener_policy_valid` for the field it owns, whose
    /// `report-to` is where the repetition costs something. One production,
    /// two readers, as `structured_field_key_duplicated` beside it has.
    ///
    /// **136, and it is a spelling with no requester.**
    /// `access_control_allow_origin_conflicting` is a value the serializer
    /// writes another way, which the pairing rule reports beside the `Origin`
    /// it respells and the field's own rule on every other exchange. The two
    /// readers decline into each other, so one exchange never draws it twice;
    /// two declarers, because one needs the request and one does not.
    ///
    /// **137, and it is the tag's order.** `language_tag_malformed` is RFC
    /// 5646's positional grammar, read past the floor wherever a field carries
    /// a `Language-Tag`, so it is declared by the rules that read one,
    /// `language_tag_syntax` for `Content-Language`, `link_header_valid` for
    /// `hreflang`, and the two rules reading an RFC 8187 `ext-value`'s
    /// language (`Content-Disposition`'s, a Digest `username*`), as the floor's
    /// seven are.
    ///
    /// **138, and it is the userinfo's `@`.** `uri_userinfo_character_forbidden`
    /// is reported where an authority's userinfo is read, which is
    /// `reference_host_defect`, and its three callers -- `Location`,
    /// `Content-Location` and a `Link` target -- each declare it, as they
    /// declare `uri_port_character_forbidden` from the same reader.
    ///
    /// **139, and it is a subtag written twice.**
    /// `language_tag_subtag_duplicated` is RFC 5646's two repeats, read by the
    /// same positional reader as `language_tag_malformed` beside it, so it is
    /// declared by every rule that calls that reader, the same four.
    #[test]
    fn no_violation_is_emitted_by_two_rules() {
        /// Read from what the assertion prints, never incremented.
        const CEILING: usize = 139;

        let mut declarers: std::collections::BTreeMap<&str, Vec<&str>> =
            std::collections::BTreeMap::new();
        for rule in all_rules() {
            for def in rule.violations() {
                declarers.entry(def.id).or_default().push(rule.id());
            }
        }
        let shared: Vec<String> = declarers
            .iter()
            .filter(|(_, rules)| rules.len() > 1)
            .map(|(id, rules)| format!("  {id}: {}", rules.join(", ")))
            .collect();
        assert!(
            shared.len() <= CEILING,
            "{} defects are reported by more than one rule, above the ceiling of {CEILING}:\n{}",
            shared.len(),
            shared.join("\n"),
        );
    }

    /// Two rules that declare the *same set* of defects — the narrowest
    /// reading of overlap this catalogue can take, and the closest thing to a
    /// merge signal that is a measurement rather than a judgment.
    ///
    /// The gate above cannot be that signal: by its number every pair of rules
    /// that parses a token overlaps. Neither can a subset relation — a rule
    /// reporting nothing but token defects is a subset of all 42 that read one,
    /// which is 164 pairs of noise. Equality is what is left, and it says
    /// something the other two do not: everything one rule reports, the other
    /// reports, so nothing an operator can *tune* tells the two apart.
    ///
    /// **It read five pairs when it was written and only two of them were
    /// merges, which was the finding.** Both have landed: the
    /// `If-Match`/`If-None-Match` pair is `conditional_etag_syntax` and the
    /// `If-Modified-Since`/`If-Unmodified-Since` pair is
    /// `conditional_date_syntax`, each a request pair with one grammar between
    /// them and one rule reading both. The three that remain read *different*
    /// fields with the
    /// same reader: `Allow` and `Vary` are both token lists,
    /// `Cache-Control` and `Pragma` both directive lists, `Server` and
    /// `User-Agent` both product assemblies. Merging either of those would put
    /// two fields under one rule id and one `enabled` flag, for no reason
    /// except that the reader they share has nothing further to say about
    /// them. *What distinguishes them is the field the message names, and a
    /// field is a parameter of the message rather than a property of the
    /// defect* — which is why the equality is exact and the conclusion still
    /// is not.
    ///
    /// So this is a ceiling too, and its floor is three rather than zero — and
    /// it is standing on that floor now. What the number is for from here is
    /// the review: a fourth pair is either a merge waiting or a rule written by
    /// copying one that already reported everything it reports, and both want
    /// reading before they land.
    ///
    /// **The fourth arrived and it is neither.**
    /// `last_modified_rfc1123_syntax` and `conditional_date_syntax` read one
    /// production over three fields — `Last-Modified` in a response, the two
    /// `If-*-Since` in a request — and became equal when the empty-value
    /// question moved into the shared reader and the response side had to
    /// declare the id it had always been able to report. It is the same shape
    /// as the three above and one thing more: the two rules sit on opposite
    /// halves of the message and answer to different parties, so merging them
    /// would put a client-side reading and a server-side one behind one
    /// `enabled` flag. The equality is exact; the conclusion is still not a
    /// merge.
    ///
    /// **The fifth is the same shape as the three, and the most explicit of
    /// them.** `www_authenticate_challenge_syntax` and
    /// `proxy_authenticate_challenge_syntax` read § 11.3's `challenge` over
    /// the two fields defined as a list of it — § 11.7.1 defines the second in
    /// § 11.6.1's terms and differs only in who the challenge addresses.
    /// Merging them would put two fields under one `enabled` flag, and these
    /// two more than most: § 11.7.1 limits its field to a single hop, so a
    /// deployment reading proxy legs it does not own has a reason to silence
    /// one grammar and not the other. The equality is exact; the conclusion is
    /// again not a merge.
    #[test]
    fn no_two_rules_declare_the_same_defects() {
        /// **The four it permits are the four that are not merges**, read
        /// above. There is nothing left for this to count down to, which is
        /// what a finished ratchet looks like: it holds against a further pair
        /// appearing and asserts nothing else. Read from what the assertion
        /// prints, never incremented.
        const CEILING: usize = 5;

        let declared: std::collections::BTreeMap<&str, std::collections::BTreeSet<&str>> =
            all_rules()
                .map(|rule| (rule.id(), rule.violations().iter().map(|d| d.id).collect()))
                .collect();
        let rules: Vec<&str> = declared.keys().copied().collect();
        let twins: Vec<String> = rules
            .iter()
            .enumerate()
            .flat_map(|(i, a)| {
                rules[i + 1..]
                    .iter()
                    .filter(|b| declared[a] == declared[**b])
                    .map(move |b| format!("  {a} and {b} declare the same defects"))
            })
            .collect();
        assert!(
            twins.len() <= CEILING,
            "{} rule pairs declare the same defects, above the ceiling of {CEILING}:\n{}",
            twins.len(),
            twins.join("\n"),
        );
    }

    #[test]
    fn rule_context_state_roundtrips_the_prepared_type() {
        let resolved = ResolvedRule {
            state: Box::new(vec!["utf-8".to_string()]),
        };
        let ctx = RuleContext::new(&resolved);
        assert_eq!(ctx.state::<Vec<String>>(), &vec!["utf-8".to_string()]);
    }

    #[test]
    #[should_panic(expected = "rule state wiring")]
    fn rule_context_state_mismatch_panics() {
        let resolved = ResolvedRule {
            state: Box::new(()),
        };
        let ctx = RuleContext::new(&resolved);
        let _ = ctx.state::<Vec<String>>();
    }

    #[test]
    fn protocol_rule_default_prepare_succeeds() -> anyhow::Result<()> {
        let cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["websocket_frame_masking"]);
        let rule = PROTOCOL_RULES
            .iter()
            .find(|r| r.id() == "websocket_frame_masking")
            .expect("websocket_frame_masking registered");
        rule.prepare(&cfg)?;
        Ok(())
    }

    /// A rule table with no `enabled` is refused, and `is_enabled` reads the
    /// missing flag as `false` — so the rule is one `PreparedEngine` refuses to
    /// build over, and would never dispatch even if it did. The test is named
    /// for the table it was written about, which carried a `severity` and
    /// nothing else; that key is refused on sight now, so what is left to be
    /// short of is the flag.
    #[test]
    fn a_table_without_enabled_is_refused_and_never_dispatched() {
        let mut without_enabled = crate::config::Config::default();
        without_enabled.rules.insert(
            "cache_control_present".into(),
            toml::Value::Table(toml::map::Map::new()),
        );
        assert!(validate_rule_table(&without_enabled, "cache_control_present").is_err());
        assert!(!without_enabled.is_enabled("cache_control_present"));

        // A configuration with no table for the rule at all is refused too.
        let empty = crate::config::Config::default();
        assert!(validate_rule_table(&empty, "cache_control_present").is_err());
    }

    #[test]
    fn get_rule_enabled_required_success() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(true));
        cfg.rules
            .insert("test_rule".into(), toml::Value::Table(table));

        assert!(get_rule_enabled_required(&cfg, "test_rule")?);
        Ok(())
    }

    /// A retired key is refused rather than ignored, and the error says where
    /// severity went. An operator whose file still carries one is asking for a
    /// rule to be turned down, and silence would let them believe it was.
    #[test]
    fn a_rule_table_carrying_a_severity_is_refused() {
        // Whatever the value is: the key itself is what no longer exists, so
        // there is nothing left for a type check to be a better error than.
        for value in [
            toml::Value::String("warn".into()),
            toml::Value::String("shouting".into()),
            toml::Value::Integer(1),
        ] {
            let mut cfg = crate::config::Config::default();
            let mut table = toml::map::Map::new();
            table.insert("enabled".to_string(), toml::Value::Boolean(true));
            table.insert("severity".to_string(), value);
            cfg.rules
                .insert("host_header".into(), toml::Value::Table(table));

            let msg = validate_rules(&cfg)
                .expect_err("a retired key must fail validation")
                .to_string();
            assert!(msg.contains("host_header"), "{msg}");
            assert!(
                msg.contains("severity is configured per violation"),
                "{msg}"
            );
            assert!(msg.contains("[violations."), "{msg}");
        }
    }

    /// A DQUOTE one field line leaves open is that line's defect, in every
    /// reader of a list field that joins the lines before it reads them. Joined,
    /// the open quote ran on into the next line and closed on its first DQUOTE:
    /// a reader walking the members reported an unescaped quote in a value on
    /// neither line, and a reader asking the joined value whether its quoting
    /// closes quoted that value back. Each rule runs under its own example
    /// config, so a rule that could not prepare is a failure here rather than a
    /// silence. `-` is a reader that already drew the right entry and quoted the
    /// join.
    #[rstest::rstest]
    #[case(
        "cache_control_token_valid",
        false,
        "cache-control",
        "max-age=60, foo=\"a",
        "bar=\"zz\"",
        "quoted_string_delimiter_missing",
        "quoted_string_quote_escape_missing"
    )]
    #[case(
        "cache_control_token_valid",
        true,
        "cache-control",
        "max-age=60, foo=\"a",
        "bar=\"zz\"",
        "quoted_string_delimiter_missing",
        "quoted_string_quote_escape_missing"
    )]
    #[case(
        "pragma_token_valid",
        true,
        "pragma",
        "no-cache, foo=\"a",
        "bar=\"zz\"",
        "quoted_string_delimiter_missing",
        "quoted_string_quote_escape_missing"
    )]
    #[case(
        "te_header_valid",
        true,
        "te",
        "trailers, gzip;foo=\"a",
        "deflate;bar=\"zz\"",
        "quoted_string_delimiter_missing",
        "quoted_string_quote_escape_missing"
    )]
    #[case(
        "prefer_header_valid",
        true,
        "prefer",
        "respond-async, foo=\"a",
        "bar=\"zz\"",
        "quoted_string_delimiter_missing",
        "quoted_string_quote_escape_missing"
    )]
    #[case(
        "preference_applied_header_valid",
        false,
        "preference-applied",
        "respond-async, foo=\"a",
        "bar=\"zz\"",
        "quoted_string_delimiter_missing",
        "quoted_string_quote_escape_missing"
    )]
    #[case(
        "link_header_valid",
        false,
        "link",
        "</a>; rel=next; title=\"a",
        "</b>; rel=prev; title=\"zz\"",
        "quoted_string_delimiter_missing",
        "quoted_string_quote_escape_missing"
    )]
    #[case(
        "accept_patch_header_valid",
        false,
        "accept-patch",
        "text/plain;foo=\"a",
        "text/x;bar=\"zz\"",
        "quoted_string_delimiter_missing",
        "quoted_string_quote_escape_missing"
    )]
    #[case(
        "keep_alive_header_valid",
        false,
        "keep-alive",
        "timeout=5, foo=\"a",
        "bar=\"zz\"",
        "quoted_string_delimiter_missing",
        "quoted_string_quote_escape_missing"
    )]
    #[case(
        "www_authenticate_challenge_syntax",
        false,
        "www-authenticate",
        "Basic realm=\"a",
        "Bearer realm=\"zz\"",
        "quoted_string_delimiter_missing",
        "quoted_string_quote_escape_missing"
    )]
    #[case(
        "proxy_authenticate_challenge_syntax",
        false,
        "proxy-authenticate",
        "Basic realm=\"a",
        "Basic realm=\"zz\"",
        "quoted_string_delimiter_missing",
        "quoted_string_quote_escape_missing"
    )]
    #[case(
        "conditional_etag_syntax",
        true,
        "if-none-match",
        "\"a",
        "\"zz\"",
        "etag_delimiter_missing",
        "etag_character_forbidden"
    )]
    #[case(
        "warning_header_syntax",
        false,
        "warning",
        "110 - \"a",
        "112 - \"zz\"",
        "quoted_string_delimiter_missing",
        "warning_member_malformed"
    )]
    #[case(
        "expect_header_valid",
        true,
        "expect",
        "foo=\"a",
        "bar=\"zz\"",
        "quoted_string_delimiter_missing",
        "-"
    )]
    #[case(
        "alt_svc_header_syntax",
        false,
        "alt-svc",
        "h2=\":443\"; foo=\"a",
        "h3=\":443\"; bar=\"zz\"",
        "quoted_string_delimiter_missing",
        "-"
    )]
    #[case(
        "server_timing_header_syntax",
        false,
        "server-timing",
        "db;desc=\"a",
        "app;desc=\"zz\"",
        "quoted_string_delimiter_missing",
        "-"
    )]
    #[case(
        "sec_websocket_extensions_syntax",
        false,
        "sec-websocket-extensions",
        "permessage-deflate; foo=\"a",
        "x-ext; bar=\"zz\"",
        "quoted_string_delimiter_missing",
        "-"
    )]
    fn a_quote_left_open_on_one_line_is_that_lines_defect(
        #[case] rule_id: &str,
        #[case] in_request: bool,
        #[case] field: &str,
        #[case] open: &str,
        #[case] next: &str,
        #[case] owed: &str,
        #[case] not_owed: &str,
    ) {
        use hyper::header::{HeaderName, HeaderValue};
        let rule = *RULES
            .iter()
            .find(|r| r.id() == rule_id)
            .expect("a registered rule");
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            rule_id.into(),
            toml::Value::Table(toml::from_str(rule.config_example()).expect("example config")),
        );
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let headers = if in_request {
            &mut tx.request.headers
        } else {
            &mut tx.response.as_mut().unwrap().headers
        };
        let name = HeaderName::from_bytes(field.as_bytes()).unwrap();
        headers.append(name.clone(), HeaderValue::from_str(open).unwrap());
        headers.append(name, HeaderValue::from_str(next).unwrap());

        let found = crate::test_helpers::run_rule_all(
            rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let named: Vec<(&str, &str)> = found
            .iter()
            .map(|v| (v.violation.as_str(), v.message.as_str()))
            .collect();
        // The open line's fragment, closed by the message's own quote: the
        // finding names what the sender wrote on that line and stops there.
        let fragment = format!("{}'", &open[open.rfind('"').unwrap()..]);
        assert!(
            named
                .iter()
                .any(|(id, m)| *id == owed && m.contains(&fragment) && !m.contains("zz")),
            "{named:?}"
        );
        assert!(!named.iter().any(|(id, _)| *id == not_owed), "{named:?}");
    }

    #[test]
    fn get_rule_enabled_required_missing_config_errors() {
        let cfg = crate::config::Config::default();
        let res = get_rule_enabled_required(&cfg, "nope");
        assert!(res.is_err());
        assert!(res
            .unwrap_err()
            .to_string()
            .contains("missing configuration"));
    }

    /// One exchange as a client-side history reading meets it: method, status,
    /// request fields, response fields.
    type Exchange = (
        &'static str,
        u16,
        &'static [(&'static str, &'static str)],
        &'static [(&'static str, &'static str)],
    );

    const fn ex(
        method: &'static str,
        status: u16,
        rq: &'static [(&'static str, &'static str)],
        rs: &'static [(&'static str, &'static str)],
    ) -> Exchange {
        (method, status, rq, rs)
    }

    const FRESH_V1: Exchange = (
        "GET",
        200,
        &[],
        &[
            ("etag", "\"v1\""),
            ("cache-control", "max-age=60"),
            ("vary", "accept-encoding"),
        ],
    );
    const DIGEST_N1: Exchange = (
        "GET",
        401,
        &[],
        &[(
            "www-authenticate",
            "Digest realm=\"r\", nonce=\"n1\", qop=\"auth\", algorithm=SHA-256",
        )],
    );
    const DIGEST_N2: Exchange = (
        "GET",
        401,
        &[],
        &[(
            "www-authenticate",
            "Digest realm=\"r\", nonce=\"n2\", qop=\"auth\", algorithm=SHA-256, stale=true",
        )],
    );
    const CREDENTIAL_N1: Exchange = (
        "GET",
        200,
        &[("authorization", "Digest username=\"u\", realm=\"r\", nonce=\"n1\", uri=\"/r\", response=\"0000000000000000000000000000000000000000000000000000000000000000\", qop=auth, nc=00000001, cnonce=\"c1\", algorithm=SHA-256")],
        &[],
    );
    const CREDENTIAL_N2: Exchange = (
        "GET",
        200,
        &[("authorization", "Digest username=\"u\", realm=\"r\", nonce=\"n2\", uri=\"/r\", response=\"0000000000000000000000000000000000000000000000000000000000000000\", qop=auth, nc=00000001, cnonce=\"c1\", algorithm=SHA-256")],
        &[],
    );

    /// **An answer to a request that left after this one handed it nothing.**
    /// A client-side claim is about what the client could have read before
    /// its request left, and such an answer reached it in no part: neither as
    /// the evidence a finding rests on nor as the reason it is lifted. Each
    /// row is an earlier exchange, then `x`, then the request judged; `x`'s
    /// request leaves a second before the judged one is stamped, and the
    /// judged one either left two seconds before its stamp (before `x`'s
    /// request did) or at it (after `x` was complete). Four rows are an echo
    /// or a supplied value, which only an answer that reached the client
    /// excuses. Two run the other way: a nonce-count first sent by a request
    /// that left later was not replayed by this one, and a 417 to such a
    /// request refused nothing this one could have read.
    #[rstest]
    #[case::put_lifts_the_fresh_entry(
        &["max_age_directive_valid"],
        FRESH_V1,
        ex("PUT", 204, &[("content-type", "text/plain")], &[]),
        ex("GET", 304, &[("if-none-match", "\"v1\"")], &[("etag", "\"v1\""), ("cache-control", "max-age=60"), ("vary", "accept-encoding")]),
        &["conditional_redundant"],
        true
    )]
    #[case::put_hands_the_tag(
        &["max_age_directive_valid", "cache_validation_chain", "conditional_request_handling"],
        FRESH_V1,
        ex("PUT", 204, &[("content-type", "text/plain")], &[("etag", "\"v2\"")]),
        ex("GET", 304, &[("if-none-match", "\"v2\"")], &[("etag", "\"v2\"")]),
        &["conditional_redundant", "conditional_validator_conflicting", "conditional_validator_missing"],
        true
    )]
    #[case::a_bare_200_replaces_the_validator(
        &["cached_validators_reused"],
        ex("GET", 200, &[], &[("etag", "\"v1\""), ("cache-control", "no-cache")]),
        ex("GET", 200, &[("if-none-match", "\"v1\"")], &[("cache-control", "no-cache")]),
        ex("GET", 200, &[], &[("cache-control", "no-cache")]),
        &["conditional_missing"],
        true
    )]
    #[case::a_storable_answer_hands_the_tag(
        &["no_store_enforced"],
        ex("GET", 200, &[], &[("etag", "\"v1\""), ("cache-control", "no-store")]),
        ex("GET", 200, &[], &[("etag", "\"v1\""), ("cache-control", "no-cache")]),
        ex("GET", 304, &[("if-none-match", "\"v1\"")], &[("etag", "\"v1\""), ("cache-control", "no-cache")]),
        &["cache_control_no_store_ignored"],
        true
    )]
    #[case::ranges_advertised_later(
        &["accept_ranges_on_partial_content"],
        ex("GET", 200, &[], &[("accept-ranges", "none")]),
        ex("GET", 200, &[], &[("accept-ranges", "bytes")]),
        ex("GET", 206, &[("range", "bytes=0-0")], &[("content-range", "bytes 0-0/2"), ("accept-ranges", "bytes")]),
        &["accept_ranges_ignored"],
        true
    )]
    #[case::a_write_hands_the_tag(
        &["conditional_request_handling"],
        ex("GET", 200, &[], &[("etag", "\"v1\"")]),
        ex("PUT", 204, &[("content-type", "text/plain")], &[("etag", "\"v2\"")]),
        ex("PUT", 204, &[("content-type", "text/plain"), ("if-match", "\"v2\"")], &[("etag", "\"v3\"")]),
        &["conditional_validator_missing"],
        true
    )]
    #[case::a_new_challenge(
        &["digest_auth_nonce_handling"],
        DIGEST_N1,
        DIGEST_N2,
        CREDENTIAL_N2,
        &["digest_credentials_challenge_missing"],
        true
    )]
    #[case::a_count_first_sent_later(
        &["digest_auth_nonce_handling"],
        DIGEST_N1,
        CREDENTIAL_N1,
        CREDENTIAL_N1,
        &["digest_credentials_nc_invalid"],
        false
    )]
    #[case::a_tag_handed_later(
        &["conditional_etag_syntax"],
        ex("GET", 200, &[], &[("etag", "\"v1\"")]),
        ex("GET", 200, &[], &[("etag", "abc")]),
        ex("GET", 200, &[("if-none-match", "abc")], &[("etag", "\"v2\"")]),
        &["etag_delimiter_missing"],
        true
    )]
    #[case::an_if_range_handed_later(
        &["conditional_headers_consistent"],
        ex("GET", 200, &[], &[("etag", "\"v1\"")]),
        ex("GET", 200, &[], &[("etag", "abc")]),
        ex("GET", 200, &[("range", "bytes=0-0"), ("if-range", "abc")], &[("etag", "\"v2\"")]),
        &["http_date_malformed"],
        true
    )]
    #[case::a_cookie_pair_handed_later(
        &["cookie_pair_valid"],
        ex("GET", 200, &[], &[]),
        ex("GET", 200, &[], &[("set-cookie", "b=a b; Path=/")]),
        ex("GET", 200, &[("cookie", "b=a b")], &[]),
        &["cookie_value_character_forbidden"],
        true
    )]
    #[case::an_empty_nonce_supplied_later(
        &["digest_auth_valid"],
        DIGEST_N1,
        ex("GET", 401, &[], &[("www-authenticate", "Digest realm=\"r\", nonce=\"\", qop=\"auth\", algorithm=SHA-256")]),
        ex("GET", 200, &[("authorization", "Digest username=\"u\", realm=\"r\", nonce=\"\", uri=\"/r\", response=\"0000000000000000000000000000000000000000000000000000000000000000\", qop=auth, nc=00000001, cnonce=\"c1\", algorithm=SHA-256")], &[]),
        &["digest_credentials_parameter_empty"],
        true
    )]
    #[case::a_417_to_a_request_that_left_later(
        &["expect_header_valid"],
        ex("GET", 200, &[], &[]),
        ex("PUT", 417, &[("expect", "100-continue"), ("content-type", "text/plain"), ("content-length", "3")], &[]),
        ex("PUT", 204, &[("expect", "100-continue"), ("content-type", "text/plain"), ("content-length", "3")], &[]),
        &["status_417_ignored"],
        false
    )]
    fn an_answer_to_a_request_that_left_later_hands_the_client_nothing(
        #[case] rules: &[&str],
        #[case] earlier: Exchange,
        #[case] x: Exchange,
        #[case] judged: Exchange,
        #[case] ids: &[&str],
        #[case] owed_when_it_left_first: bool,
    ) {
        let at = jiff::Timestamp::now();
        let exchange = |(method, status, rq, rs): Exchange, stamp, took_ms| {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(status, rs);
            tx.request.method = method.into();
            tx.request.uri = "http://example.com/r".into();
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(rq);
            tx.timestamp = stamp;
            tx.timing.duration_ms = took_ms;
            tx
        };
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            exchange(x, at - jiff::SignedDuration::from_secs(1), 0),
            exchange(earlier, at - jiff::SignedDuration::from_secs(3), 0),
        ]);
        for (took_ms, owed) in [
            (2000, owed_when_it_left_first),
            (0, !owed_when_it_left_first),
        ] {
            let tx = exchange(judged, at, took_ms);
            let drawn: std::collections::BTreeSet<String> = rules
                .iter()
                .flat_map(|id| {
                    let rule = *RULES
                        .iter()
                        .find(|r| r.id() == *id)
                        .expect("a registered rule");
                    crate::test_helpers::run_rule_all(
                        rule,
                        &tx,
                        &history,
                        &crate::test_helpers::make_test_config_with_enabled_rules(&[id]),
                    )
                })
                .map(|v| v.violation)
                .collect();
            for id in ids {
                assert_eq!(
                    drawn.contains(*id),
                    owed,
                    "{id}, the judged request taking {took_ms} ms: {drawn:?}"
                );
            }
        }
    }

    /// One exchange with the client that made it and its target, for the
    /// readings that span clients or URIs.
    type Visit = (u8, &'static str, Exchange);

    /// The same claim as the table above, for the readings that walk past
    /// one client or one target: the later answer lifts a premature
    /// revalidation under `s-maxage` or `immutable`, carries the `state` a
    /// callback names, advertises the format a PATCH sent, or hands this
    /// client the tag another was handed under `private`. Owed when the
    /// judged request left before that answer's request did, lifted when the
    /// answer was complete first.
    #[rstest]
    #[case::s_maxage(
        "s_max_age_enforced",
        (1, "http://example.com/r", ex("GET", 200, &[], &[("etag", "\"v1\""), ("cache-control", "max-age=60, s-maxage=1"), ("age", "3")])),
        (1, "http://example.com/r", ex("PUT", 204, &[("content-type", "text/plain")], &[])),
        (1, "http://example.com/r", ex("GET", 304, &[("if-none-match", "\"v1\"")], &[("etag", "\"v1\"")])),
        "cache_control_s_maxage_ignored"
    )]
    #[case::immutable(
        "immutable_cache_never_stale",
        (1, "http://example.com/r", ex("GET", 200, &[], &[("etag", "\"v1\""), ("cache-control", "max-age=60, immutable")])),
        (1, "http://example.com/r", ex("PUT", 204, &[("content-type", "text/plain")], &[])),
        (1, "http://example.com/r", ex("GET", 304, &[("if-none-match", "\"v1\"")], &[("etag", "\"v1\"")])),
        "cache_control_immutable_ignored"
    )]
    #[case::accept_patch(
        "patch_method_content_type_match",
        (1, "http://example.com/r", ex("GET", 200, &[], &[("accept-patch", "application/json-patch+json")])),
        (1, "http://example.com/r", ex("GET", 200, &[], &[("accept-patch", "text/plain")])),
        (1, "http://example.com/r", ex("PATCH", 415, &[("content-type", "text/plain")], &[])),
        "accept_patch_ignored"
    )]
    #[case::private(
        "private_cache_visibility",
        (2, "http://example.com/r", ex("GET", 200, &[], &[("etag", "\"p1\""), ("cache-control", "private")])),
        (1, "http://example.com/r", ex("GET", 200, &[], &[("etag", "\"p1\""), ("cache-control", "private")])),
        (1, "http://example.com/r", ex("GET", 304, &[("if-none-match", "\"p1\"")], &[("etag", "\"p1\"")])),
        "cache_control_private_ignored"
    )]
    #[case::oauth2_state(
        "oauth2_code_flow",
        (1, "https://idp.example/authorize?response_type=code&client_id=c&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&state=s0", ex("GET", 302, &[], &[])),
        (1, "https://idp.example/authorize?response_type=code&client_id=c&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&state=s1", ex("GET", 302, &[], &[])),
        (1, "https://app.example/cb?code=c1&state=s1", ex("GET", 200, &[], &[])),
        "oauth2_state_conflicting"
    )]
    fn an_answer_to_a_request_that_left_later_hands_the_client_nothing_across_clients(
        #[case] rule_id: &str,
        #[case] earlier: Visit,
        #[case] x: Visit,
        #[case] judged: Visit,
        #[case] id: &str,
    ) {
        let at = jiff::Timestamp::now();
        let visit = |(client, uri, (method, status, rq, rs)): Visit, stamp, took_ms| {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(status, rs);
            tx.client = crate::state::ClientIdentifier::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, client)),
                "an-agent".to_string(),
            );
            tx.request.method = method.into();
            tx.request.uri = uri.into();
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(rq);
            tx.timestamp = stamp;
            tx.timing.duration_ms = took_ms;
            tx
        };
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            visit(x, at - jiff::SignedDuration::from_secs(1), 0),
            visit(earlier, at - jiff::SignedDuration::from_secs(3), 0),
        ]);
        let rule = *RULES
            .iter()
            .find(|r| r.id() == rule_id)
            .expect("a registered rule");
        for (took_ms, owed) in [(2000, true), (0, false)] {
            let drawn: Vec<String> = crate::test_helpers::run_rule_all(
                rule,
                &visit(judged, at, took_ms),
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[rule_id]),
            )
            .into_iter()
            .map(|v| v.violation)
            .collect();
            assert_eq!(
                drawn.iter().any(|d| d == id),
                owed,
                "{id}, the judged request taking {took_ms} ms: {drawn:?}"
            );
        }
    }
}
