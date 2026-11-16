# SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
#
# SPDX-License-Identifier: ISC

# Local mirror of the CI gates, in two tiers. `just check` is the fast one, run
# constantly; `just check-all` adds the four slow gates it leaves out, and is
# what to run before pushing. Each recipe's own comment says which CI job it
# mirrors and where it stops short. `just fmt` fixes the formatting that
# `cargo fmt` alone cannot reach. Run bare `just` to list recipes. Enable the
# commit-time guard once with `just install-hooks`.
#
# **Two CI answers no local recipe can give**, and naming them is the point of
# saying "mirror" at all: the `build` job compiles on macOS and Windows as well
# as Linux, and the nightly `verify` job re-fetches every cited document from
# the network. One machine has one OS, and `quotes` reads the cache on purpose
# — see its comment. Everything else CI rejects a PR for is reachable from here.

# rustfmt does not follow the build.rs `#[path]` include into the rule modules,
# so `cargo fmt` never formats them. They are formatted directly here, exactly as
# the CI fmt job does — this is the drift the guard exists to stop.
rule-modules := "lint-http-rules/src/rules/*.rs"

# List available recipes.
default:
    @just --list

# Format the whole workspace, including the rule modules cargo fmt cannot reach.
fmt:
    cargo fmt --all
    rustfmt --edition 2021 {{rule-modules}}

# Check formatting exactly as the CI fmt job does (workspace + rule modules).
fmt-check:
    cargo fmt --all -- --check
    rustfmt --edition 2021 --check {{rule-modules}}

# Clippy across the workspace, warnings as errors (the `cargo lint` alias).
lint:
    cargo lint

# The docs build with no warnings — dead intra-doc links included. The comments
# here are the design record, so this checks the artifact they render into.
#
# The output directory is emptied first, and that is not tidiness. Rustdoc
# writes one content-hashed part per crate into `doc/search.index/` and prunes
# nothing, then reads every part back to merge the index it ships. So the parts
# accumulate across builds — 591 of them, 263 MB, in a tree that had been
# documented all week — and each rustdoc process loads the whole pile. Three of
# them run at once here, and measured against that directory they peaked at
# 9.8 GB apiece and took the machine's memory with them; against an empty one,
# 0.42 GB. The cost of starting clean is the HTML, not the compilation: the
# artifacts this reuses live under `debug/`, so the run stays a couple of
# seconds. `CARGO_TARGET_DIR` is honoured because CI sets it.
#
# Rustdoc builds clean, warnings as errors.
doc:
    rm -rf "${CARGO_TARGET_DIR:-target}/doc"
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features

# Workspace tests with all features.
test:
    cargo test --workspace --all-features

# Build .venv from the pinned citation toolchain. The pin lives in
# specs/requirements.txt because the bytes of specs/specs_generated.yaml depend
# on it; a .venv built by hand is how a local `extract` and CI's disagree about a
# file neither of them edited.
#
# One-time setup: build .venv from specs/requirements.txt.
install-citations:
    python3 -m venv .venv
    .venv/bin/pip install --quiet --upgrade pip
    .venv/bin/pip install --quiet -r specs/requirements.txt
    @.venv/bin/apycite --help >/dev/null && echo "✓ citation toolchain installed from specs/requirements.txt"

# Citations file is current and the ratchet holds — offline, from the .venv.
#
# This says nothing about whether a quote is *in* its document: `extract` reads
# the tree and `ratchet` counts files. The recipe that opens the documents is
# `quotes` below, and the two are separate because only one of them needs the
# network.
#
# Offline: the citations file is current and the ratchet holds.
citations:
    #!/usr/bin/env bash
    set -euo pipefail
    apy=.venv/bin/apycite; [ -x "$apy" ] || apy=apycite
    "$apy" extract --frozen
    "$apy" ratchet

# Every quote still says what the code claims it says.
#
# **This is the gate that catches a sentence nobody read.** A cite comment is
# ordinary source text: a quote recalled from memory rather than copied out of
# the document compiles, formats, passes clippy, passes `citations` above, and
# fails only here — which is exactly what happened to an RFC 9651 § 4.2 quote
# that turned two answers into one. Nothing cheaper can find it, because
# everything cheaper is reading the same wrong string this file is.
#
# Slower than the rest of `check` put together (~80s) and the only recipe in it
# that touches the network. It reads through the HTTP cache in `data/cache/`,
# where CI runs `apycite verify --refresh --strict-redirects` and re-fetches
# every source — so a green run here means the quotes match the documents *as
# this machine last saw them*, and CI is what says they still match the
# documents as published. That difference is why the flag is not copied here:
# re-fetching forty documents on every local check would buy an answer the
# push already gets.
#
# Document supersession is a WARN and stays one: six of the RFCs this catalogue
# quotes have successors that deleted the thing being linted, which the CI job's
# own comment explains at length.
#
# Reads the documents: the gate that catches a quote nobody read.
quotes:
    #!/usr/bin/env bash
    set -euo pipefail
    apy=.venv/bin/apycite; [ -x "$apy" ] || apy=apycite
    "$apy" verify

# Regenerate both documentation trees — docs/rules/ with docs/rules.md from rule
# metadata, and docs/violations/ with docs/violations.md from the defect
# catalogue. The fixer for the `docs_match_generated` and `docs_have_no_orphans`
# gates. Not part of `check`: it writes into the tree, and deletes the pages
# nothing in either catalogue claims any more.
#
# Writes the tree: regenerate docs/rules/ and docs/violations/ with their indexes.
gendocs:
    cargo xtask gendocs

# Regenerate config_example.toml from rule metadata — the fixer for the
# `config_example_matches_generated` gate. Not part of `check` for the same
# reason as `gendocs`: it writes into the tree.
#
# Writes the tree: regenerate config_example.toml.
genconfig:
    cargo xtask genconfig

# Regenerate the IANA registry snapshots in lint-http-rules/src/registries/ from
# the registries' own CSVs. Three rules ask whether a name is registered, and a
# short shipped list standing in for the answer reported registered names as
# unregistered, so the answer is the registry and this is how it is kept. A
# fourth asks which Structured Type a field was registered with, which is the
# `field_type` RFC 9651 § 4.2 parses it as.
#
# Each file is headed with the date IANA says the registry was last updated,
# never today's, so a run against an unchanged registry rewrites nothing and
# `git diff` after this recipe is the whole question of whether the snapshot is
# current. Not part of `check`: it reads the network and writes the tree.
#
# Every failure is loud rather than a thin file. A CSV URL that moved answers an
# HTML page with a 200, so each body is checked for the header its registry
# prints; a quoted cell holds line breaks, so the CSV is parsed as CSV; a count
# below the floor the registry cannot shrink under stops the write.
#
# Writes the tree: regenerate the registry snapshots from iana.org.
genregistries:
    #!/usr/bin/env python3
    import csv, io, json, pathlib, re, subprocess, urllib.request

    BASE = "https://www.iana.org/assignments/"
    OUT = pathlib.Path("lint-http-rules/src/registries")

    def fetch(path):
        req = urllib.request.Request(BASE + path, headers={"User-Agent": "lint-http genregistries"})
        with urllib.request.urlopen(req) as r:
            return r.read().decode("utf-8")

    # IANA moved the date in 2026: the `.xhtml` page now redirects to one that
    # prints it as an `<h3>` and a one-item list instead of a `<dt>`/`<dd>`
    # pair. Both are read, so a page served either way still dates the file.
    def updated(index):
        m = re.search(
            r"<dt>Last Updated</dt>\s*<dd>(\d{4}-\d{2}-\d{2})</dd>"
            r"|Last Updated</h3>\s*<ul[^>]*>\s*<li>(\d{4}-\d{2}-\d{2})</li>",
            fetch(index),
        )
        if not m:
            raise SystemExit(f"{BASE}{index}: no 'Last Updated' date")
        return m.group(1) or m.group(2)

    def rows(path, header):
        body = fetch(path)
        if not body.startswith(header):
            raise SystemExit(f"{BASE}{path}: expected a CSV opening {header!r}, got {body[:60]!r}")
        return list(csv.DictReader(io.StringIO(body)))

    # The head every generated file opens with: the licence, which registry
    # and when IANA last updated it, what the file holds, and where it came from.
    def head(title, index, sources, what, cite):
        # The markers keep `reuse lint` from reading the generated file's SPDX
        # tag as a (malformed) one for this justfile.
        return [
            # REUSE-IgnoreStart
            "// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>",
            "//",
            "// SPDX-License-Identifier: ISC",
            # REUSE-IgnoreEnd
            "",
            f"//! The IANA \"{title}\" registry, as last updated on {updated(index)}.",
            "//!",
            f"//! {what}.",
            "//!",
            "//! Generated by `just genregistries` from what IANA publishes below, which",
            "//! is the only way this file should change:",
            "//!",
        ] + [f"//! - <{BASE}{s}>" for s in sources] + [
            "",
            f"// cite({cite[0]}): \"{cite[1]}\"",
        ]

    # Every file `write` wrote, formatted at the end: a list naming them by
    # hand left the next registry's file unformatted, and the next run of
    # `just fmt` rewrote it.
    WRITTEN = []

    # `groups` is one `(CONST, names, floor)` per list the file carries.
    def write(stem, title, index, sources, what, cite, groups):
        consts = []
        for const, names, floor in groups:
            names = sorted(set(names))
            if len(names) < floor:
                raise SystemExit(f"{stem}: {len(names)} {const}, fewer than the {floor} the registry holds")
            bad = [n for n in names if not re.fullmatch(r"[!-~]+", n) or '"' in n or "\\" in n]
            if bad:
                raise SystemExit(f"{stem}: names outside visible ASCII or needing an escape: {bad}")
            consts.append((const, names))
        lines = head(title, index, sources, f"{what}, folded to lowercase and sorted", cite)
        for i, (const, names) in enumerate(consts):
            lines += ([""] if i else []) + [f"pub(super) const {const}: &[&str] = &["]
            lines += [f"    \"{n}\"," for n in names] + ["];"]
        (OUT / f"{stem}.rs").write_text("\n".join(lines + [""]))
        WRITTEN.append(OUT / f"{stem}.rs")
        print(f"{stem}.rs: " + ", ".join(f"{len(names)} {const}" for const, names in consts))

    TYPES = ["application", "audio", "font", "haptics", "image", "message", "model", "multipart", "text", "video"]
    media = []
    for t in TYPES:
        media += [r["Template"].strip().lower() for r in rows(f"media-types/{t}.csv", "Name,Template,Reference")]
    write("media_types", "Media Types", "media-types/media-types.xhtml",
          [f"media-types/{t}.csv" for t in TYPES],
          "Every `type/subtype` its top-level tables list",
          ("RFC 9110 § 8.3.1", "Media types ought to be registered with IANA according to the procedures defined in [BCP13]."),
          [("NAMES", media, 2000)])

    # The standards tree's other list: a type a standards body is still
    # developing, published by IANA apart from the Media Types tables until it
    # is approved or abandoned.
    provisional = [r["Media Type"].strip().lower()
                   for r in rows("provisional-standard-media-types/provisional-standard-types.csv",
                                 "Media Type,Organization,Reference")]
    write("provisional_media_types", "Provisional Standard Media Types",
          "provisional-standard-media-types/provisional-standard-media-types.xhtml",
          ["provisional-standard-media-types/provisional-standard-types.csv"],
          "Every `type/subtype` it lists",
          ("RFC 6838 § 5.2.1", "Upon receipt of a provisional registration, IANA will check the name and contact information, then publish the registration in a distinct publicly visible provisional registration list."),
          [("NAMES", provisional, 20)])

    charsets = []
    for r in rows("character-sets/character-sets-1.csv", "Preferred MIME Name,Name,MIBenum"):
        cells = [r["Preferred MIME Name"], r["Name"]] + r["Aliases"].split("\n")
        # One Aliases cell carries a sentence about the aliases rather than
        # an alias, and no charset name holds whitespace.
        charsets += [c.strip().lower() for c in cells if c.strip() and not re.search(r"\s", c.strip())]
    write("charsets", "Character Sets", "character-sets/character-sets.xhtml",
          ["character-sets/character-sets-1.csv"],
          "Every name, preferred MIME name and alias",
          ("RFC 9110 § 8.3.2", "Charset names ought to be registered in the IANA \"Character Sets\" registry (<https://www.iana.org/assignments/character-sets>) according to the procedures defined in Section 2 of [RFC2978]."),
          [("NAMES", charsets, 800)])

    schemes = [r["Authentication Scheme Name"].strip().lower()
               for r in rows("http-authschemes/authschemes.csv", "Authentication Scheme Name,Reference")]
    write("auth_schemes", "HTTP Authentication Schemes", "http-authschemes/http-authschemes.xhtml",
          ["http-authschemes/authschemes.csv"],
          "Every scheme name",
          ("RFC 9110 § 16.4.1", "The \"Hypertext Transfer Protocol (HTTP) Authentication Scheme Registry\" defines the namespace for the authentication schemes in challenges and credentials."),
          [("NAMES", schemes, 10)])

    # RFC 9651 § 4.2 is run with one of three `field_type`s, so a cell naming
    # anything else names no algorithm, and the field is left untyped.
    typed = {"Item": [], "List": [], "Dictionary": []}
    for r in rows("http-fields/field-names.csv", "Field Name,Status,Structured Type"):
        t = r["Structured Type"].strip()
        if t in typed:
            typed[t].append(r["Field Name"].strip().lower())
        elif t:
            print(f"structured_types.rs: {r['Field Name']} is typed {t!r}, which is no field_type; left untyped")
    write("structured_types", "HTTP Field Name", "http-fields/http-fields.xhtml",
          ["http-fields/field-names.csv"],
          "Every field name whose Structured Type column names a `field_type`, one list per type",
          ("RFC 9651 § 5", "The \"Structured Type\" column indicates the type of the field (per RFC 9651), if any, and may be \"Dictionary\", \"List\", or \"Item\"."),
          [("ITEMS", typed["Item"], 15), ("LISTS", typed["List"], 6), ("DICTIONARIES", typed["Dictionary"], 8)])

    # The same table's Status column. "permanent" and "provisional" retire
    # nothing, and are the rows not kept; a status the section does not name
    # is refused rather than read as either.
    retired = {"deprecated": [], "obsoleted": []}
    for r in rows("http-fields/field-names.csv", "Field Name,Status,Structured Type"):
        s = r["Status"].strip().lower()
        if s in retired:
            retired[s].append(r["Field Name"].strip().lower())
        elif s not in ("permanent", "provisional"):
            raise SystemExit(f"field_statuses.rs: {r['Field Name']} has status {r['Status']!r}, which RFC 9110 § 16.3.1 does not name")
    write("field_statuses", "HTTP Field Name", "http-fields/http-fields.xhtml",
          ["http-fields/field-names.csv"],
          "Every field name whose Status column says the field is retired, one list per status",
          ("RFC 9110 § 16.3.1", "Status: \"permanent\", \"provisional\", \"deprecated\", or \"obsoleted\"."),
          [("DEPRECATED", retired["deprecated"], 5), ("OBSOLETED", retired["obsoleted"], 30)])

    # The digest fields' algorithm keys, one list per Status. A key is a
    # Dictionary key and so already lowercase; a status RFC 9530 § 5's
    # template does not offer is refused rather than read as any of the three.
    algorithms = {"active": [], "provisional": [], "deprecated": []}
    for r in rows("http-digest-hash-alg/digest-fields.csv", "Algorithm Key,Status,Description"):
        s = r["Status"].strip().lower()
        if s not in algorithms:
            raise SystemExit(f"digest_algorithms.rs: {r['Algorithm Key']} has status {r['Status']!r}, which RFC 9530 § 5 does not offer")
        algorithms[s].append(r["Algorithm Key"].strip())
    write("digest_algorithms", "Hash Algorithms for HTTP Digest Fields", "http-digest-hash-alg/http-digest-hash-alg.xhtml",
          ["http-digest-hash-alg/digest-fields.csv"],
          "Every algorithm key, one list per status",
          ("RFC 9530 § 5", "An initial set of algorithms will be registered with IANA in the \"Hash Algorithms for HTTP Digest Fields\" registry; see Section 7.2."),
          [("ACTIVE", algorithms["active"], 2), ("PROVISIONAL", algorithms["provisional"], 0), ("DEPRECATED", algorithms["deprecated"], 6)])

    # The Digest authentication scheme's algorithm names, which are another
    # registry in the same category as the digest fields' keys: RFC 7616
    # § 6.1 lists the hash, and the "-sess" form of each is its variant, not
    # a row of its own.
    hashes = [r["Hash Algorithm"].strip().lower()
              for r in rows("http-dig-alg/hash-alg.csv", "Hash Algorithm,Digest Size,Reference")]
    write("digest_auth_algorithms", "Hash Algorithms for HTTP Digest Authentication", "http-dig-alg/http-dig-alg.xhtml",
          ["http-dig-alg/hash-alg.csv"],
          "Every hash algorithm name",
          ("RFC 7616 § 6.1", "This registry lists the hash algorithms that can be used in HTTP Digest Authentication."),
          [("NAMES", hashes, 3)])

    # The status code registry's Description column, which is the phrase it
    # recommends for each code: kept as written, since a phrase is compared as
    # a whole and not as a name. A range is unassigned, "(Unused)" recommends
    # no phrase, and a parenthetical closing a description is a note on the
    # registration -- "(OBSOLETED)", "(TEMPORARY - registered ...)" -- and not
    # part of the phrase.
    phrases = {}
    for r in rows("http-status-codes/http-status-codes-1.csv", "Value,Description,Reference"):
        code, phrase = r["Value"].strip(), " ".join(r["Description"].split())
        if not re.fullmatch(r"[1-5][0-9][0-9]", code) or phrase in ("Unassigned", "(Unused)"):
            continue
        phrase = re.sub(r"\s*\([^)]*\)$", "", phrase)
        if not re.fullmatch(r"[ -~]+", phrase) or '"' in phrase or "\\" in phrase:
            raise SystemExit(f"status_phrases.rs: {code} has a phrase outside visible ASCII or needing an escape: {phrase!r}")
        phrases[int(code)] = phrase
    if len(phrases) < 60:
        raise SystemExit(f"status_phrases.rs: {len(phrases)} phrases, fewer than the 60 the registry holds")
    lines = head("HTTP Status Codes", "http-status-codes/http-status-codes.xhtml",
                 ["http-status-codes/http-status-codes-1.csv"],
                 "Every assigned code and the phrase its Description recommends, sorted by code",
                 ("RFC 9110 § 16.2", "The \"Hypertext Transfer Protocol (HTTP) Status Code Registry\", maintained by IANA at <https://www.iana.org/assignments/http-status-codes>, registers status code numbers."))
    lines += ["pub(super) const PHRASES: &[(u16, &str)] = &["]
    lines += [f"    ({code}, \"{phrase}\")," for code, phrase in sorted(phrases.items())] + ["];"]
    (OUT / "status_phrases.rs").write_text("\n".join(lines + [""]))
    WRITTEN.append(OUT / "status_phrases.rs")
    print(f"status_phrases.rs: {len(phrases)} PHRASES")

    # The Encoding Standard's label table, which is no IANA registry: a user
    # agent decodes by it, and a charset name it labels names an encoding to
    # every one of them whether IANA holds the name or not. Each label beside
    # the encoding it gets, as the standard publishes the table for tools.
    ENCODING = "https://encoding.spec.whatwg.org/"
    def fetch_url(url):
        req = urllib.request.Request(url, headers={"User-Agent": "lint-http genregistries"})
        with urllib.request.urlopen(req) as r:
            return r.read().decode("utf-8")
    m = re.search(r"Last Updated\s*<time[^>]*>([^<]+)</time>", fetch_url(ENCODING))
    if not m:
        raise SystemExit(f"{ENCODING}: no 'Last Updated' date")
    labels = {}
    for group in json.loads(fetch_url(ENCODING + "encodings.json")):
        for encoding in group["encodings"]:
            for label in encoding["labels"]:
                labels[label.lower()] = encoding["name"]
    if len(labels) < 200:
        raise SystemExit(f"encoding_labels: {len(labels)} labels, fewer than the 200 the table holds")
    bad = [n for n in list(labels) + list(labels.values())
           if not re.fullmatch(r"[!-~]+", n) or '"' in n or "\\" in n]
    if bad:
        raise SystemExit(f"encoding_labels: names outside visible ASCII or needing an escape: {bad}")
    lines = [
        # REUSE-IgnoreStart
        "// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>",
        "//",
        "// SPDX-License-Identifier: ISC",
        # REUSE-IgnoreEnd
        "",
        f"//! The Encoding Standard's table of encodings and labels, as last updated on {m.group(1)}.",
        "//!",
        "//! Every label, folded to lowercase and sorted, beside the name of the encoding it gets.",
        "//!",
        "//! Generated by `just genregistries` from what the standard publishes below, which",
        "//! is the only way this file should change:",
        "//!",
        f"//! - <{ENCODING}encodings.json>",
        "",
        "// cite(Encoding § 4.2): \"The table below lists all encodings and their labels user agents must support.\"",
        "pub(super) const LABELS: &[(&str, &str)] = &[",
    ] + [f"    (\"{label}\", \"{labels[label]}\")," for label in sorted(labels)] + ["];"]
    (OUT / "encoding_labels.rs").write_text("\n".join(lines + [""]))
    WRITTEN.append(OUT / "encoding_labels.rs")
    print(f"encoding_labels.rs: {len(labels)} LABELS")

    subprocess.run(["rustfmt", "--edition", "2021"] + [str(p) for p in WRITTEN], check=True)

# The workspace still builds on the oldest Rust it claims to support.
#
# The version is read out of the workspace manifest rather than written here,
# because a floor spelled in two places is a floor that drifts — which is the
# same argument `rust-version`'s own comment makes for having the job at all.
# The CI job pins `dtolnay/rust-toolchain@1.94` literally and is the one copy
# left; if this recipe and that job ever disagree, the manifest is right.
#
# `cargo check`, not `cargo build`: this asks whether the code *compiles* on
# that floor, and the stable jobs already own whether it links and runs.
#
# Slow gate: the workspace compiles on the Rust the manifest declares.
msrv:
    #!/usr/bin/env bash
    set -euo pipefail
    v=$(sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml | head -1)
    [ -n "$v" ] || { echo "could not read rust-version from Cargo.toml" >&2; exit 1; }
    # Probe by *resolving* the toolchain, not by string-matching the installed
    # list: `rustup toolchain list` prints whatever spelling it was installed
    # under, so a tree declaring 1.94 against an installed `1.94.0` reads as
    # missing when it is right there. `rustup run` resolves the name the same
    # way `cargo +$v` is about to, which makes this probe agree with the
    # command it is guarding by construction.
    rustup run "$v" rustc --version >/dev/null 2>&1 || {
        echo "toolchain $v is not usable — run: rustup toolchain install $v" >&2
        exit 1
    }
    echo "checking against the declared minimum: $v"
    cargo "+$v" check --workspace --all-targets --all-features

# First- and third-party supply chain, exactly as the CI job runs it.
#
# Three questions, not two, and the third was missing here long enough to be
# worth naming: `reuse` asks whether our own files carry their SPDX metadata,
# `cargo deny` asks about the licences and advisories of the tree we pull, and
# `cargo machete` asks whether we *declared* what we pull — a manifest may only
# name what the code reads.
#
# Needs three tools CI installs for itself. To match it locally:
#   pipx install reuse && cargo install cargo-deny cargo-machete
# `reuse` is looked for in the project .venv first, the way `citations` and
# `quotes` look for apycite, so `.venv/bin/pip install reuse` is enough and
# `check-all` does not stop here on a machine with nothing on PATH.
#
# Slow gate: SPDX metadata, dependency licences and advisories, unused deps.
supply-chain:
    #!/usr/bin/env bash
    set -euo pipefail
    reuse=.venv/bin/reuse; [ -x "$reuse" ] || reuse=reuse
    "$reuse" lint
    cargo deny check advisories licenses
    cargo machete

# Coverage under the 95% floor in `.cargo/config.toml` (the `cargo coverage`
# alias). Kept out of `check` and slow enough (~15 min) to plan around.
#
# **Do not edit source while this runs.** Tarpaulin reads the tree as it goes,
# so a save mid-run produces a report of a tree that never existed.
#
# The llvm engine leaves one `.profraw` per test process at the repository
# root, and `--skip-clean` keeps them; several thousand had accumulated,
# ignored by git and seen by nothing else. They are removed whether the gate
# passed or not, and the gate's own exit status is kept.
#
# Slow gate (~15 min): coverage against the 95% floor. Do not edit while it runs.
coverage:
    cargo coverage; rc=$?; rm -f ./*.profraw; exit $rc

# Release build, this platform only.
#
# The CI job runs the same command across ubuntu, macOS and windows; one machine
# can answer for one of them, and this is that one. It is also the only gate
# that compiles in release mode — `test` and `lint` are debug — so it is where a
# `debug_assert`-shaped assumption or an optimisation-only warning surfaces.
#
# Slow gate: release build for this platform (CI also does macOS and Windows).
build:
    cargo build --workspace --release

# Everything CI rejects a PR for that this machine can answer, cheapest checks
# first so failures surface early — which puts `quotes` last, since it is the
# only one that reads the sources.
#
# **This is the fast tier, and it is not all of CI.** It omits `msrv`,
# `supply-chain`, `coverage` and `build` — the four slow ones — each of which is
# its own recipe above and all of which `check-all` runs. That omission is a
# choice about how often this is run, not a claim that the four do not matter:
# this one is cheap enough to sit behind every commit, and a fifteen-minute
# coverage run is not.
#
# The fast tier: run this constantly. `check-all` is the one to run before pushing.
check: fmt-check citations lint doc test quotes

# Every gate `check` skips, after `check` itself. Run this before pushing.
#
# Ordered by cost again, so the four extra failures also surface cheapest-first.
# What is still left over after this is only what one machine cannot do: the
# macOS and Windows legs of `build`, and the nightly `verify` refresh. Both are
# named at the top of this file.
#
# The full tier: `check` plus the four slow gates. Run before pushing.
check-all: check msrv supply-chain build coverage

# Enable the versioned pre-commit hook (points core.hooksPath at .githooks).
install-hooks:
    git config core.hooksPath .githooks
    @echo "✓ pre-commit hook enabled — formatting + citations checked on every commit."
