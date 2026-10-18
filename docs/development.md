<!--
SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Development Guidelines

How the tree is kept honest, and how a rule is written. The contribution
process itself (forking, branching, what a pull request is held to) is in
[CONTRIBUTING.md](../.github/CONTRIBUTING.md).

## Quality Assurance

We maintain high standards for code quality and testing.

### Requirements

- **Code Coverage**: Minimum **95%** test coverage is required — `just coverage` (the threshold and the `cargo coverage` alias behind it are in `.cargo/config.toml`).
- **Tests**: All tests must pass — `just test`.
- **Linting**: `just lint` — clippy warnings are treated as errors (the `cargo lint` alias is in `.cargo/config.toml`).
- **Formatting**: `just fmt` to format, `just fmt-check` to verify. Use these rather than `cargo fmt`, which cannot reach the rule modules; see [Running QA](#running-qa) below.
- **Citations**: `just citations` (offline: the citations file is current and the ratchet holds) and `just quotes` (every quote still says what the code claims). Neither has a `cargo` spelling.
- **Headers & Docs**: New source, test, and documentation files must include the SPDX header; new rules must carry their prose as metadata (regenerate with `cargo xtask gendocs`) and their example configuration as `config_example()` (regenerate with `cargo xtask genconfig`). Neither `docs/rules/`, `docs/violations/` nor `config_example.toml` is hand-written — and the docs generator deletes any page nothing in the catalogues claims.
- **Minimum Rust version**: `rust-version` in the workspace `Cargo.toml` — currently **1.94**, about three releases behind stable. It is a support window we choose, not the oldest toolchain that happens to compile. The `msrv` CI job builds on exactly that version; raising it is a deliberate edit to the manifest, not something a new API call does silently.
- **Dependencies**: A manifest declares only what its code reads, and a crate used only from tests belongs in `[dev-dependencies]`. `cargo machete` gates this.

### Running QA

The gates live in the `justfile`, in two tiers, and `just` on its own lists every recipe with a
one-line summary of what it asks.

```bash
# The fast tier — formatting, citations, clippy, docs, tests, quotes.
# Cheap enough to run constantly.
just check

# Everything above plus the four slow gates: MSRV, supply chain,
# release build, coverage. Run this before submitting a PR.
just check-all

# Fix formatting, including the rule modules `cargo fmt` cannot reach.
just fmt
```

Prefer these to the bare `cargo` commands, because three of the gates have no
`cargo` spelling at all. `just fmt-check` *checks* the `#[path]`-included rule
modules by invoking `rustfmt` on them directly — `cargo fmt` never visits them,
and `just fmt` is the corresponding fixer — while `just citations` and
`just quotes` are the two citation gates. A PR verified with
`cargo fmt && cargo lint && cargo test` can still fail CI on a rule file nobody
formatted or a quote nobody read.

What `check-all` still cannot answer is what one machine cannot: the macOS and
Windows legs of the build matrix, and the nightly job that re-fetches every
cited document from the network. The `justfile` header names both.

## Rule Creation Guidelines

Adding a new lint rule involves several steps.

### 1. Naming Convention

#### Rule ids

Rule ids are `snake_case` and carry no category prefix. The file stem, the id
returned by `id()`, and the `PascalCase` struct name are the same name in three
spellings — `cache_control_present.rs`, `"cache_control_present"`,
`CacheControlPresent` — and `build.rs` and the citation store both derive from
the stem, so they must agree.

The shape is `<subject>[_<qualifier>]_<predicate>`: name the thing being read,
then the property asserted about it.

| Meaning | Ending | Example |
| --- | --- | --- |
| Conforms to the field's ABNF grammar | `_syntax` | `etag_syntax` |
| Value acceptable beyond grammar (in range, well-formed, permitted) | `_valid` | `link_header_valid` |
| Value appears in an IANA registry | `_registered` | `charset_registered` |
| Field or value must be present | `_present` | `cache_control_present` |
| Two things must agree | `_consistent` | `conditional_headers_consistent` |
| A directive must be honoured | `_enforced` | `no_store_enforced` |

`_syntax` and `_valid` are not alternatives to pick between: `_syntax` is
conformance to the grammar, `_valid` is acceptability past it. A rule checking
only the grammar takes `_syntax`, never `_syntax_valid`.

Do not bolt a predicate onto an id that names a relation, an event, or a subject
area rather than a claim — `status_3xx_vs_request_method`, `cookie_lifecycle`,
`websocket_frame_rsv_bits`, `retry_after_date_or_delay` are correct as they
stand.

Include `_header` only where the subject is also a common noun and would read as
one without it (`host_header`, `prefer_header_valid`); leave it out where the
field name is already unmistakable (`etag_syntax`, `content_type_registered`).

An id must be a valid Rust identifier, because `build.rs` emits `pub mod
<stem>;`. A rule keyed on a status code therefore takes a `status_` subject
rather than leading with the number: `status_426_upgrade_valid`.

Renaming an existing rule is a breaking change for every configuration naming
it, and this catalogue does not alias: `validate_rules` fails at startup on an
id it does not recognise, pointing the operator at `docs/rules.md`.

#### Violation ids

A rule id names a **claim** about the traffic; a violation id names the
**defect** that breaks it, so the predicate vocabulary inverts. The shape is
`<subject>[_<part>]_<defect>`, and it reads as a noun phrase closed by the
adjective that condemns it: `cookie_expires_malformed` is "the cookie's
`Expires` is malformed".

- The **subject** is the field or protocol element, spelled the way the rules
  spell it — `if_match`, `content_type`, `www_authenticate`. It is never the id
  of the rule that reports the defect. Two rules may report one defect and one
  rule may absorb another, and neither event may rename what an operator has
  already configured.
- The **part** is optional, and narrows the subject to the piece of it that is
  wrong: the noun the grammar uses — `member`, `parameter`, `directive`,
  `scheme`, `name`, `value`. Leave it out when the whole field is the defect.
- The **defect** is the last word, and comes from this closed list.

| Meaning | Ending | Claim it breaks |
| --- | --- | --- |
| Does not match the field's ABNF grammar | `_malformed` | `_syntax` |
| Grammatical, but unacceptable past the grammar | `_invalid` | `_valid` |
| Absent from the IANA registry | `_unregistered` | `_registered` |
| Absent from a list the deployment configured | `_unlisted` | — |
| Not written at all where it is required | `_missing` | `_present` |
| Two things that must agree do not | `_conflicting` | `_consistent` |
| A directive was not honoured | `_ignored` | `_enforced` |
| Written, and left with nothing in it | `_empty` | — |
| Appears more times than the grammar allows | `_duplicated` | — |
| Written where the specification prohibits it | `_forbidden` | — |
| Permitted, and almost certainly not what was meant | `_redundant` | — |
| Sent in answer to something the other side never asked for | `_unsolicited` | — |
| Sent in the direction its definition does not describe | `_misdirected` | — |
| Derives from two productions at once, and nothing chooses | `_ambiguous` | — |
| Retired by a later specification | `_obsolete` | — |

`_redundant` is the one ending that condemns nothing: it names work a message
did twice where doing it once was the whole intent, and it exists because the
alternatives lie. `transfer_encoding_coding_redundant` — the same compression
applied to the representation and then again in transit — is not `_duplicated`,
since no definition is being exceeded, and not `_invalid`, since the message is
perfectly decodable. An entry ending this way defaults to `info` unless there is
an argument on the page for more.

`_unlisted` is `_unregistered`'s twin for a list the deployment wrote rather
than one IANA keeps. `alpn_protocol_name_unlisted` and `field_name_unlisted`
compare a name with a configured `allowed` array, so the finding is about this
deployment's inventory and never about the registry; calling them
`_unregistered` told a reader the name was missing from a registry the rule
never consults. They carried that ending until 2026-10-18, and a
`[violations.<old id>]` table now fails validation naming the new one.

`_unsolicited` is the one ending whose evidence is in the *other* message.
`status_206_unsolicited` — a `206 Partial Content` answering a request that
carried no `Range` — is not `_forbidden`, since no sentence prohibits the status
code; not `_invalid`, since no value is being measured past its grammar; and not
`_redundant`, since nothing was done twice. What is wrong is the exchange: the
status code's definition is written in terms of a request that did not happen. A
rule reporting one of these has to read both messages, which is why the subject
is the status code and never the field it is read against.

`_ambiguous` is the one ending that reports no verdict about the message. An
alternation's alternatives are usually told apart by a committing delimiter — a
`quoted-string` opens with a `"`, an `IP-literal` with a `[` — and where one
exists, a value belongs to exactly one alternative and any defect is that
alternative's. Where none exists, a value can derive from two at once, and
`GET example.com:443` is the case worth naming: read as an authority-form it is
CONNECT's request-target used by a method that may not, and read as an
absolute-URI it is a perfectly ordinary proxy request for a resource under a
scheme named `example.com`. Nothing else in the request-line chooses. So it is
not `_malformed` (it derives), not `_invalid` (under one reading it is
acceptable), not `_forbidden` (no sentence prohibits what it may be), and not
`_conflicting` (nothing in the message disagrees with anything else in it — the
message disagrees with itself only in the reading). What the finding says is that
two recipients on one chain may route it two ways, which is why an entry ending
this way defaults to `warn` and never to `error`: **the report is about the
ambiguity and not about a defect the message can be shown to have.**

`_misdirected` is the ending for a field that landed on the wrong side of the
exchange. RFC 9110 §10 sorts nine fields into the ones that say something about
a request and the ones that say something about a response, and attaches no
keyword to either arrival — so a `Server` in a request is not `_forbidden`, and
the line is too well formed to be `_invalid`. What is wrong is that it states
nothing where it was sent. Entries ending this way default to `info`, and the
ending is deliberately narrower than "in the wrong place": a field a sentence
prohibits somewhere is `_forbidden` there, whichever direction it was going.

`_missing` and `_empty` are not alternatives to pick between: `_missing` is a
sender that never wrote the thing, `_empty` is a sender that wrote it and put
nothing in it. Different senders, different fixes, different messages. Same
relation as `_syntax` to `_valid` above.

The list is closed on purpose, and it is what keeps the two catalogues from
colliding — no rule id ends in a defect, so
`violation_ids_are_unique_and_disjoint_from_rule_ids` holds by construction
rather than by luck, and `every_violation_id_names_a_defect` checks the ending
against the same words. Extending it is a reviewed act: the row here and the
word in that test move in one commit.

**One pair is spelled the same way everywhere.** When a subject separates the
octets nobody typed from the ones a sender chose, the two ids are
`<subject>_whitespace_or_control_forbidden` and
`<subject>_character_forbidden`. A control octet or a space inside a value whose
grammar admits neither is something that happened to the value — in transit, or
in whatever assembled it — while a `_` in a host name or an `@` in a token is a
sender being wrong on purpose. Three subjects reached this split independently
before it was written down here; a fourth should not invent a fourth spelling
for it.

**The first used to default a level above the second, and no longer does.**
Blame for the octet is not what sets a level: if the production admits neither,
then neither value derives, and RFC 9110 §2.2 says the same thing about both.
`token` held out longest, on the reading that its `_character_forbidden` half
quoted §5.6.2's list of delimiters — prose describing the alphabet — rather than
the production the value failed. Which sentence an entry quotes is a choice its
author makes, not a property of the value, so the half quotes the production
now and ranks with its pair, as `language_tag` and `token68` do. Where a
field's own document weakens its import of a shared production, the field
reports an entry of its own at that document's level rather than the shared
one at §2.2's: a cookie-name is a `token`, and reports `cookie_name_*`.

An id must be a valid Rust identifier, because the def is a `static` named by
the id in `SCREAMING_SNAKE_CASE` — `IF_MATCH_MEMBER_MALFORMED` — the same
one-name-several-spellings rule the rule files follow. The def lives in
`src/violations/<subject>.rs`, grouped by subject the way `helpers/` is; a
subject file holds every defect of the fields it covers, so the file stem is a
grouping and not required to prefix the id.

Renaming a violation breaks a configuration exactly as renaming a rule does,
and for the same reason: `[violations.<id>]` is refused at startup when the id
names nothing.

#### What a defect's sentence obliges

A def carries a `strength:` — what the sentence it enforces obliges, and of
whom — and that answer fixes its `default_severity`. `Strength::default_severity`
is the mapping and the only copy of it:

| `strength` | The sentence states | `default_severity` |
| --- | --- | --- |
| `Must` | `MUST` / `MUST NOT` / `SHALL` / `SHALL NOT` / `REQUIRED` | `error` |
| `Should` | `SHOULD` / `SHOULD NOT` / `RECOMMENDED` / `NOT RECOMMENDED` | `warn` |
| `May` | `MAY` / `OPTIONAL` | `info` |
| `Grammar` | an ABNF production, obliged by RFC 9110 §2.2 | `error` |
| `Unstated` | nothing that binds this sender | the author's, argued on the entry |

**The keyword alone does not decide it.** A keyword binds somebody, and the only
reading that says anything about a defect is the one binding the **sender of the
message the defect is in**. RFC 9110 §13.1.3 says "a recipient MUST ignore the
`If-Modified-Since` header field if [...] the request method is neither GET nor
HEAD" — an obligation on the server, leaving the client that sent one on a
`POST` having broken nothing. `conditional_date_ignored` cites that sentence,
states `Unstated`, and is `warn`, argued on its page from what the client
loses. Entries of that shape are listed in `READ_AND_UNSTATED`, and a rule
reading the keyword alone would call every one of them an error.

**A recipient-directed keyword can still oblige the sender, and the test is
what it says about the message.** "A recipient MUST ignore `If-Modified-Since`
if the request contains an `If-None-Match`" neutralises an element and blames
nobody: `Unstated`. "A server MUST reject a CONNECT request that targets an
empty or invalid port number" condemns the message, and a sender that writes one
gets a 400: `Must`. So does "is malformed", and so does any sentence naming the
status code the recipient answers with. Ignore and discard are not faults;
reject, refuse and malformed are.

**Sender and recipient, not client and server.** This is deliberately coarser
than the party a *finding* names, because 69 defects are reported by rules of
differing party — the same syntax defect occurs in either half — so "which peer"
has no answer at catalogue level. "Whoever wrote this message" always has one.

**`Grammar` is `Must` with the obligation one level up.** A production states no
keyword; what obliges every production at once is §2.2 — "A sender MUST NOT
generate protocol elements that do not match the grammar defined by the
corresponding ABNF rules". It is a separate word because the *evidence* differs,
not because the level does: a `Must` entry quotes its requirement on itself, a
`Grammar` entry quotes a production and inherits one. Keeping them apart means
that judgement is one line to revisit rather than 147 entries to re-read.

**`Unstated` is the honest answer for half the catalogue** and is the default,
so an entry states only what someone read. Three shapes reach it:

- **No sentence obliges anything.** A value this implementation refuses, a bound
  a deployment configured, a status code whose *definition* is written in terms
  of a request that did not happen.
- **The keyword binds the other side**, as above.
- **The evidence does not establish that this sender is the obliged party.**
  `cache_response_conflicting` quotes a cache's `MUST NOT` about stale
  responses, and its own entry says a proxy "cannot tell a cache serving
  something stale from an origin that reverted a deployment".
  `cache_control_no_store_ignored`, `cache_control_private_ignored` and
  `cookie_scope_ignored` are the same shape — a
  reconstruction of a store nothing here can see — and `referer_empty` is its
  sharpest form: nothing in a message says where the target URI came from, so
  the cited `MUST`'s antecedent is unreachable from a capture.

A fourth shape is worth naming because it looks like a departure and is not:
**an entry whose two reporting sites are governed by different keywords**.
`content_range_missing` is required of a `206` and recommended of a `416`, one
id covers both, and an operator raising the entry raises both — so no single
strength governs it and the weaker level stands.

**A document may weaken its own grammar, and then `Grammar` is the wrong word.**
RFC 6265 writes the whole `Set-Cookie` grammar as "Servers SHOULD NOT send
Set-Cookie headers that fail to conform to the following grammar", deliberately
and for historical reasons. Its grammar entries therefore state `Should` and
cite that sentence beside the production. §2.2 supplies the `MUST` for every
production whose document does not say otherwise; it does not overrule one that
does. The `Cookie` request field imports `cookie-pair` from the same section and
states no keyword of its own, so there §2.2 is the argument, and an entry
reported in both fields is the two-sentence shape above: `cookie_value_character_forbidden`
stands at the weaker `warn`. `no_cookie_entry_claims_the_grammar_rfc_6265_weakened`
holds it.

Two gates hold this, and the split between them is the point:

- `a_stated_strength_sets_the_default_severity` compares the level against the
  mapping. An entry may depart from it, and then `departure:` carries the
  argument — on the entry, where a reader is. Every one is in the cookie
  subject, for the same reason — RFC 6265's grammar is a `SHOULD NOT`, so `warn`
  is what every defect in a `Set-Cookie` inherits from one sentence — and each
  argues what the reading does to the cookie: `cookie_pair_missing` departs
  upward because what is lost is the cookie rather than an attribute, and the
  entries a user agent reads through depart downward. A departure is only as
  good as its argument: `cookie_path_control_character_forbidden` once departed
  to `error` because a control octet smuggles a header boundary, and the one
  control octet that reaches a cookie `Path` is HTAB, which splits no header, so
  it stands at the grammar's `warn` with its non-ASCII sibling.
  `few_defects_depart_from_their_strength` caps how many may exist, in the shape
  `few_defects_blame_the_instrument` established.
- `a_stated_strength_quotes_the_keyword_it_claims` reads the `// cite` comments
  in `src/violations/*.rs`, attaches each to the entry below it, and checks that
  an entry claiming a keyword quotes one. **It is one-directional on purpose.**
  It can say "you claimed a keyword that is not there" and can never say "you
  missed one" — because an entry quoting a `MUST` and stating `Unstated` is the
  recipient case, and a converse gate would fail on every one of them and push
  a maintainer to relabel them rather than keep them right.

The keyword scan is upper-case only, which is RFC 8174's rule and not a
shortcut: 35 entries cite a sentence using "must" or "ought to" descriptively,
and reading those as requirements is the mistake the vocabulary exists to
prevent.

A third gate, `every_defect_that_quotes_a_keyword_states_a_reading`, asks the
question Gate B is forbidden to: **has anybody looked.** `Unstated` is two
claims wearing one word — *nothing binds this sender* and *nobody has read this
yet* — and the whole risk of the vocabulary is the second hiding inside the
first. So the entries where the two can be told apart, the ones with a keyword
or a production in front of them, are enumerated in `READ_AND_UNSTATED`: 37 ids,
each with its reason on its own page. A new defect whose cited sentence carries
a keyword either states what the keyword obliges or gets a line there, which is
a visible diff on a reviewed file — the same mechanism `specs/ratchet.txt` runs
on, and the reason that migration finished. The gate also names a line that is
no longer needed, so the list shrinks rather than merely not growing.

### 2. Implementation

Create a new file in `lint-http-rules/src/rules/<rule_name>.rs`. Every rule
implements two traits: `RuleMeta`, which is everything the rule says about
itself and is shared with `ProtocolRule`, and `Rule`, which is the transaction
it reads. Four members of `RuleMeta` have no default; the prose members
(`title`, `description`, `specifications`, `examples`) do, but a rule that
leaves them out gets an empty documentation page.

```rust
use crate::lint::{Party, Violation};
use crate::rules::{Rule, RuleMeta, RuleParty};
use crate::violations::ViolationDef;

/// The defects this rule can report; see "Violation ids" above.
static DECLARED: &[&ViolationDef] = &[&MY_SUBJECT_MISSING];

pub struct MyRule;

impl RuleMeta for MyRule {
    fn id(&self) -> &'static str {
        "my_rule_name"
    }

    /// Everything under `[rules.my_rule_name]` in `config_example.toml`.
    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// Who is answerable for the findings; see "Two questions" below.
    fn party(&self) -> RuleParty {
        RuleParty::Presumed(Party::Server)
    }
}

impl Rule for MyRule {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Implementation. Findings are built through `ctx.report` /
        // `ctx.report_with` — nothing here reads TOML.
    }
}
```

**Keep the `report_with` on a line that runs whenever the check runs.** Write
the decision as an `if` that returns, rather than handing the call to a closure
body of its own:

```rust
// Yes: the call is on a line reached on every run of the check.
if last_modified > date + skew {
    return Some(ctx.by_server().report_with(&LAST_MODIFIED_CONFLICTING, message));
}
None

// No: the call is on a line reached only when the finding fires.
(last_modified > date + skew).then(|| {
    ctx.by_server().report_with(&LAST_MODIFIED_CONFLICTING, message)
})
```

The two behave identically and the second reads shorter, which is why it gets
written. What it costs is a measurement. Reachability is read out of a
coverage-instrumented build by asking whether an executed region covers the
entry's report site, so a report site the check only reaches on the runs that
report tells you nothing you did not already know from the finding: a check
that ran over a whole corpus and correctly stayed quiet stops being
distinguishable from a check no input ever reached. Two entries here lost
exactly that when these arms were first written with `bool::then`, and got it
back as `if`.

Measured, so state the boundary rather than guessing at it: the single-line
`(cond).then(|| ctx.report_with(..))` keeps the call on the deciding line and
does not lose the reading — `method_connect_content_forbidden` is written that
way and measures as evaluated. It is the multi-line closure body that costs it.

Configuration is resolved **once, when the engine is built**, by `RuleMeta`'s
`prepare` hook. The default validates the one required key (`enabled`) and
resolves nothing; a rule with its own options overrides `prepare`, parses them into
a typed value, and returns it as the `state` of its `ResolvedRule` — the check
gets it back with `ctx.state::<MyConfig>()`. Validation *is* successful
preparation: a malformed section fails engine construction by rule name, so
there is no separate `validate` hook to keep in sync.

#### How many findings

`findings` returns a `Vec`, and the number is a judgment about the specification
rather than about the code. Ask what the sentence is addressed to:

- **Independent defects are separate findings.** Two configured fields, two
  Dictionary members, two field sections, the request and the response: each is
  something a sender did on its own and something an operator fixes on its own.
  Returning at the first hides the rest, and the one reported is the only one the
  next run will show — fixing it reveals the next.
- **One contradiction is one finding, however many values it names.** A message
  that says `Accept-Ranges` advertises `bytes` and `pages` beside `none` describes
  a single response saying two things at once. Splitting it would report the same
  contradiction twice.
- **A whole-field failure is one finding and the only one.** Where a parse failure
  discards the field, nothing else in it survived to be described, and the scan
  stops. Where a member is ignored on its own, the rest of the field is still in
  force and the scan carries on.

A rule with one finding keeps a `?`-shaped body behind a private `Option` adapter
and collects it — `Vec::from_iter(finding())`. Tests read one finding through
`run_rule` and several through `run_rule_all`.

#### Citing the sentence

Findings are built with `ctx.report(&DEF)` — or `ctx.report_with(&DEF, message)`
where the wording names the value that caused it — and the sentence comes off
the def, along with the id and the configured severity. A def's `spec` names one
of the rule's own `specifications()`, which live as named consts above the impl
or on the violation subject the def belongs to:

```rust
const RFC_9112_6_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9112",
    section: Some("6.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9112.html#section-6.1",
    note: "Transfer-Encoding — chunked at most once, and chunked last",
};
```

`specifications()` is built from exactly those consts, so a citation and the
generated docs cannot come to name different text. The
`every_violation_spec_is_declared_by_its_rule` gate rejects a def naming a
reference one of its declaring rules does not.

The `.html` in that URL is not a style preference, and
`spec_refs_use_the_source_registry` insists on it: it is the document apysource
fetches and checks every `// cite` quote against. The link a reader clicks and
the document the quote was verified in are the same string, which is the whole
reason the gate can be strict about it.

Attachment is per **def** and opt-in. The `// cite` comment beside the entry is
the oracle: name the reference that comment names, and leave the def's `spec`
empty when the answer needs a decision — where no sentence states what the entry
reports, or where two documents state it once each and no one of them governs.
A def naming several sentences is deliberate too: a finding carries a citation
only when exactly one is named, because picking among them at the site would put
one protocol version's reference on another's finding. An un-cited entry is
complete; a *wrongly* cited one is worse than none, and
`every_violation_declares_a_spec` ratchets the count upward so the direction only
moves one way.

#### Which documents may be cited

**Any published specification, drafts included.** The catalogue already cites at
every level of stability and always has: RFCs, WHATWG living standards (`Fetch`,
`HTML`, `URL`), W3C working drafts (`CSP3`, `Permissions Policy`,
`Server Timing`), an adopted IETF working-group draft
(`draft-ietf-httpbis-rfc6265bis`, which is the document in force for `SameSite`
because RFC 6265 predates the attribute), and one expired individual draft
quoted for what it was (`draft-thomson-hybi-http-timeout-03`, the only thing
`Keep-Alive` was ever written down in). A living standard is edited between one
release of this linter and the next exactly as an Internet-Draft is, so a rule
admitting the first and refusing the second would be drawing the line somewhere
other than where the instability is.

The line that *is* drawn is **published and quotable**: the document has a
stable URL apysource can fetch, and the sentence is there to be found in it.
`just quotes` re-verifies every quote against the live document on every run,
so text that moves under an entry is caught rather than assumed away — which is
what makes an unstable source usable at all, and is the same gate that catches
an RFC's errata.

Two conventions follow from that, and the two draft URLs above show both:

- **Track the document, not the revision, while it is in force.** The
  `rfc6265bis` reference names no `-NN`, so it resolves to the current revision
  and the quote gate re-verifies against it. Pinning a revision would buy
  silence by citing a document that has stopped being the one in force — the
  same trade `Document supersession` warns about for a superseded RFC.
- **Pin the revision once the document has stopped moving.** The `Keep-Alive`
  reference pins `-03` and its `note` says outright that the draft was never
  adopted and expired in 2013, because there the fixed text *is* the subject:
  the entry reports what a field means to the deployments that implement it,
  and no later revision exists to mean anything else.

What a draft's status never licenses is a stronger obligation than its text
carries. An entry's severity is read off the keyword as it binds the sender
(above), and a `MUST` in a working-group draft is that draft's `MUST` — the
paragraph above about leaving `spec` empty applies with more force, not less,
where the sentence may still be edited.

#### Two questions a rule answers about the halves of a transaction

They look like one question and they are not, which is why they were one method
for a long time and are two now.

**Does this rule need a response?** `Rule::needs_response()` is a dispatch
precondition. `false` — the default, and what most rules take — means the rule
runs even when the upstream never answered, which is exactly what a
request-only lint or a failed exchange gives it. Return `true` only when every
finding the rule can make is read out of a response; the engine then skips the
rule on a response-less transaction, and the body may assume `tx.response` is
`Some`.

```rust
impl Rule for AgeHeaderNumeric {
    fn needs_response(&self) -> bool { true }

    fn findings(/* … */) -> Vec<Violation> { /* … */ }
}
```

**Who is answerable for its findings?** `RuleMeta::party()` has no default and
every rule declares it. It is the peer that wrote the message the evidence was
found in, which is what a report names and what `--about client|server|any`
filters on.

- `RuleParty::Presumed(Party::Client)` / `Presumed(Party::Server)` — one answer
  for every finding in the file, and no reporting site writes anything.
- `RuleParty::Presumed(Party::Neither)` — the defect is in the exchange rather
  than in a message. `authentication_failure_loop` is the shape: a run of 401s,
  no one of which is remarkable alone.
- `RuleParty::PerSite` — the rule reports defects in both halves and names a
  peer at each finding, through `ctx.by_client()`, `by_server()`,
  `by_neither()`, or `ctx.by(party)` where a reader was run over both halves and
  was handed the answer. A textual gate refuses a bare `ctx.report` in such a
  file, so declaring this costs exactly what attributing the rule costs.

**Do not derive one from the other.** Scope, the enum these replaced, conflated
them and was read as a claim about whose rule this is for as long as it existed:
nineteen `Server`-scoped rules read the request, and two `Client`-scoped ones
read the response. A rule often reaches for the other half as a *yardstick* —
`status_405_allow_valid` reads the request method to judge the server's
`Allow` — and the yardstick is never the evidence.


### 3. Registration

Nothing to edit. `build.rs` lists `src/rules/*.rs` and emits a `pub mod` for each
stem, and the rule registers itself into the catalogue with a `linkme`
distributed slice at the bottom of its own file:

```rust
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &MyRule;
```

Use `REGISTERED_PROTOCOL_RULES` and `&dyn ProtocolRule` for a rule that reads
protocol events rather than transactions. Creating the file is the whole of the
registration.

### 4. Testing

You must include unit tests in your rule file covering:
- **Positive case**: The rule triggers a violation when expected.
- **Negative case**: The rule does NOT trigger when the traffic is compliant.

Dispatch through `crate::test_helpers::run_rule`, which prepares the rule under a
config the way the engine does and hands back the first finding. A rule that can
report several — see [How many findings](#how-many-findings) — needs
`run_rule_all` for the case where it does, so that the split is asserted rather
than assumed: a test reading only the first finding passes just as well when the
rest were swallowed.

### 5. Documentation

`docs/rules/<rule_name>.md` and the `docs/rules.md` index are **generated** — do
not write them by hand. Put the prose on the rule itself, in `description()`,
`specifications()` and `examples()`, covering:

- What the rule checks.
- Why it is important (best practice justification).
- Examples of compliant and non-compliant headers/behavior.

Then regenerate:

```bash
cargo xtask gendocs
```

`docs/violations/<violation_id>.md` and the `docs/violations.md` index are
generated the same way, from the `defects!` entry itself — its `title`, its
`message` where the message is fixed, its `default_severity` and its `spec`.
There is no page to write for a new defect either, and no prose field on a def
to write it in: the argument for the rule's page holds here too, and what a
defect's page adds beyond its entry is the list of rules that report it, which
is inverted from their declarations rather than stored.

The rule's page lists the defects it declares, each linking to that defect's
page. That list is what `validate_rules` points an operator at when it refuses
a `[rules.*] severity` key, and `every_rule_page_lists_the_defects_it_declares`
is what keeps the two agreeing.

The `docs_match_generated` test diffs both checked-in trees against freshly
rendered output, so a rule or a def whose metadata changed without a
regeneration fails CI. The index places a rule by its `party()` and a defect by
its id, so there is no link to add in either.

That test lives in `xtask` alongside the generator, so `cargo test -p
lint-http-rules` will not run it: a targeted run can come back green on a rule
whose docs are stale. `just test` and a bare `cargo test` are workspace-wide and
do run it, as does CI.

### 6. Configurable Rules Guidelines

- Do not use hardcoded defaults in rule implementations. If a rule requires configuration, it should require an explicit TOML table under `[rules.<rule_id>]` and parse its values in `prepare`.
- **The exceptions are a violation's severity and whether it reports at all.** A `ViolationDef` carries a `default_severity` and reports unless switched off; `[violations.<id>]` overrides either with `severity` or `enabled`. A rule *option* is policy about the traffic and nobody but the operator can choose it; a severity is a preference, and a defect reporting at all is the reason it was written down — a catalogue with one entry per defect cannot be made to run at all if every entry must be answered first. Nothing else on a def or a rule gets a default by this argument.
- **`enabled = false` on a violation drops that defect's findings and leaves the rest of the rule reporting.** What it cannot do is bring a *different* defect of the same rule into view on a transaction where the switched-off one fired: most rules report their first finding and stop, so the rule never looked further, and that truncation was there before anything was switched off. The drop happens in `RuleContext::reported`, which every dispatch path calls and `no_dispatch_skips_the_enabled_table` proves they do.
- On missing or invalid configuration, `prepare` must return an `Err(...)` so engine construction fails fast, by rule name. Do not silently fall back to a default unless this behavior is explicitly documented and desired.
- A required list of case-insensitive names (the `allowed`/`headers` shape) is parsed by `helpers::rule_config::parse_lowercased_list`; the citation licensing the case-fold stays in the rule's `prepare`, beside the call.
- Tests should cover both `prepare` errors for invalid/missing config and the runtime behavior when valid configs are provided (including edge cases like negative numbers, invalid types, and boundary values). Dispatch a rule in tests through `test_helpers::run_rule` / `run_protocol_rule`, which prepare and then check the way the engine does.
- Every registered rule must prepare successfully under `config_example.toml` — the `every_rule_prepares_under_the_example_config` test enforces it, so a new configurable rule needs its example section in the same commit.
- That example section is `config_example()`, a required `RuleMeta` member returning everything under the `[rules.<id>]` header: `enabled`, the rule's own options, and the comment explaining them. **No `severity`** — a rule table carrying one is rejected at startup, because severity is a violation's. It is required for the same reason the options above have no defaults — an example nobody chose is still an example someone will copy.
- `config_example.toml` is **generated** from those bodies, plus one `[violations.<id>]` section per catalogue entry rendered from its `default_severity`. Do not edit it; edit the rule or the def and run:

```bash
cargo xtask genconfig
```

The `config_example_matches_generated` test diffs the checked-in file against a fresh render, the same way `docs_match_generated` does for the docs, and it lives in `xtask` for the same reason — a targeted `cargo test -p lint-http-rules` will not run it.
