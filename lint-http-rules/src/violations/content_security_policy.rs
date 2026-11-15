// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Content-Security-Policy` defects — the policy and its directive names.
//!
//! CSP3 writes a policy as a semicolon-delimited series of directives, and this
//! part of the subject holds what can be wrong at that level: a field carrying
//! no policy, a position that names no directive, and a directive whose name
//! holds a character the production does not admit.
//!
//! **The bracketing is what makes two of those different findings.**
//! `serialized-policy` puts the *first* `serialized-directive` outside any
//! optional group and every later one inside one, so `script-src 'self';` and
//! `a;;b` are conforming — a trailing or doubled semicolon is a zero-directive
//! repetition, exactly the way `text/plain;` is a zero-parameter one in
//! [`parameter`](crate::violations::parameter). A policy that *opens* with a
//! semicolon is the case the grammar does not bracket. The rule reading this
//! reported every empty position, which is one of the two shapes a `;` has and
//! the wrong one.
//!
//! **The character-class pair is deliberately not drawn here, and the reason is
//! a derivation rather than a preference.** `docs/development.md` asks a
//! subject that separates the octets nobody typed from the ones a sender chose
//! to spell them `_whitespace_or_control_forbidden` and `_character_forbidden`.
//! A CSP directive is cut apart on `required-ascii-whitespace`, which is what a
//! recipient splits on too — so every octet a recipient would read as
//! whitespace is already a separator by the time a name exists to check. What
//! is left inside a name is by construction a character the sender put there,
//! which is the half the second id names, and the first half has no case to
//! report.

use crate::lint::Severity;
use crate::lint::Strength;
use crate::rules::SpecRef;
use crate::violations::defects;

/// Policies: the serialization of one, whose later directives are bracketed
/// and whose first is not.
pub const CSP3_2_2: SpecRef = SpecRef {
    spec: "CSP3",
    section: Some("2.2"),
    url: "https://www.w3.org/TR/CSP3/#framework-policy",
    note: "Policies: `serialized-policy = serialized-directive *( optional-ascii-whitespace \";\" [ optional-ascii-whitespace serialized-directive ] )` — one unbracketed directive and any number of bracketed ones, which is what decides whether a given `;` names anything",
};

/// The report-only field: the same `1#serialized-policy` as § 3.1's, delivered
/// so a developer can watch a policy before enforcing it.
///
/// It is named here rather than left to § 3.1 because every defect this module
/// declares is a defect of a policy, not of the field that carried one — and
/// the field that carries one without enforcing it is where a policy the user
/// agent cannot parse produces no symptom at all.
pub const CSP3_3_2: SpecRef = SpecRef {
    spec: "CSP3",
    section: Some("3.2"),
    url: "https://www.w3.org/TR/CSP3/#cspro-header",
    note: "The `Content-Security-Policy-Report-Only` field — `1#serialized-policy`, the same production § 3.1 gives the enforced field, delivered for monitoring rather than enforcement",
};

/// Source Lists: the source expressions a directive value is made of, and the
/// two of them whose single quotes are part of the production.
pub const CSP3_2_3_1: SpecRef = SpecRef {
    spec: "CSP3",
    section: Some("2.3.1"),
    url: "https://www.w3.org/TR/CSP3/#framework-directive-source-list",
    note: "Source Lists: `source-expression`, the `nonce-source` and `hash-source` productions whose single quotes are written *inside* them, and the `base64-value` both of them carry",
};

/// `frame-ancestors`, and the sentence that makes it the authority when an
/// `X-Frame-Options` says something else.
pub const CSP3_6_4_2: SpecRef = SpecRef {
    spec: "CSP3",
    section: Some("6.4.2"),
    url: "https://www.w3.org/TR/CSP3/#directive-frame-ancestors",
    note: "`frame-ancestors` — which URLs may embed the resource, the rough equivalences between its source expressions and `X-Frame-Options`' values, and § 6.4.2.2's statement that an enforced `frame-ancestors` overrides that header outright",
};

/// Directives: the name production, which is narrower than the HTTP `token`.
pub const CSP3_2_3: SpecRef = SpecRef {
    spec: "CSP3",
    section: Some("2.3"),
    url: "https://www.w3.org/TR/CSP3/#framework-directives",
    note: "Directives: `directive-name = 1*( ALPHA / DIGIT / \"-\" )`, letters, digits and a hyphen and nothing else — where an HTTP `token` also admits `_`, `.` and a dozen other marks",
};

/// `report-to`: the one token naming the endpoint group violation reports go
/// to, and the note that a `report-uri` beside it is the documented thing to do.
pub const CSP3_6_5_2: SpecRef = SpecRef {
    spec: "CSP3",
    section: Some("6.5.2"),
    url: "https://www.w3.org/TR/CSP3/#directive-report-to",
    note: "`report-to` — `directive-value = token`, one token naming a reporting endpoint group declared elsewhere in the response, where the deprecated `report-uri` takes URI-references instead",
};

/// Parsing a serialized CSP: how a directive value is cut up, and the earlier
/// occurrence that wins where a name is written twice.
/// Where the document that once defined `block-all-mixed-content` says it no
/// longer does.
pub const MIXED_CONTENT_6_1: SpecRef = SpecRef {
    spec: "Mixed Content",
    section: Some("6.1"),
    url: "https://www.w3.org/TR/mixed-content/#strict-checking",
    note: "Strict Mixed Content Checking, under Obsolescences: the `block-all-mixed-content` directive an earlier version defined, obsolete because a user agent now blocks all mixed content it cannot upgrade",
};

pub const CSP3_2_2_1: SpecRef = SpecRef {
    spec: "CSP3",
    section: Some("2.2.1"),
    url: "https://www.w3.org/TR/CSP3/#parse-serialized-policy",
    note: "Parse a serialized CSP — a directive value is the token split on ASCII whitespace, directive names are case-insensitive, and a name already in the directive set makes the later occurrence be skipped",
};

/// Nonce Reuse: the server's obligations for every nonce it delivers, and
/// why they matter.
pub const CSP3_7_1: SpecRef = SpecRef {
    spec: "CSP3",
    section: Some("7.1"),
    url: "https://www.w3.org/TR/CSP3/#security-nonces",
    note: "Nonce Reuse — a nonce overrides the other restrictions of its directive, so the server generates a unique value each time it transmits a policy, of at least 128 bits before encoding",
};

defects! {
    /// A `Content-Security-Policy` field written and left blank.
    ///
    /// `serialized-policy` opens with a `serialized-directive` that nothing
    /// brackets, and a `directive-name` is one character or more — so a policy
    /// with nothing in it derives from the production not at all.
    ///
    /// **`error`, from the production, level with the two entries below it.**
    /// A blank `Content-Security-Policy` is also a security control that is
    /// present in the response, visible to anyone auditing the headers, and
    /// enforcing nothing whatsoever.
    ///
    /// It used to rank *above* them on exactly that — the other two leave a
    /// policy that still restricts something — and then kept `error` on that
    /// reason alone while they took theirs from their productions. The value
    /// fails the same grammar theirs do, so the three agree by one route.
    ///
    // cite(CSP3 § 2.2): "A serialized CSP is an ASCII string consisting of a semicolon-delimited series of serialized directives, adhering to the following ABNF grammar [RFC5234]:"
    CONTENT_SECURITY_POLICY_EMPTY = {
        id: "content_security_policy_empty",
        title: "Content-Security-Policy is written with no policy in it",
        message: "",
        default_severity: Severity::Error,
        spec: &[CSP3_2_2],
        strength: Strength::Grammar,
    }

    /// A policy that opens with a semicolon, so its first position names no
    /// directive.
    ///
    /// **Only the first**, and that is the whole content of this entry.
    /// `serialized-policy = serialized-directive *( optional-ascii-whitespace
    /// ";" [ optional-ascii-whitespace serialized-directive ] )` brackets every
    /// directive after the first, so a trailing `;`, a doubled `;;` and a `; ;`
    /// are all zero-directive repetitions the grammar produces. Only the
    /// opening one has no bracket around it.
    ///
    /// The same reading [`link`](crate::violations::link) made from the other
    /// side, where a `Link` writes two separators answering to two documents:
    /// what a `;` means is decided by whether the production brackets what
    /// follows it, and nothing else.
    ///
    /// `error`, from `serialized-policy`, which writes a `serialized-directive`
    /// before the first `;` it prints. The policy still enforces every
    /// directive it does name, and a user agent parsing it discards the empty
    /// position exactly as the grammar says it may — so what is left for a
    /// person to read is a stray character, and what the level reports is a
    /// value nothing generates.
    ///
    // cite(CSP3 § 2.2, label: serialized-policy grammar): "serialized-policy = serialized-directive *( optional-ascii-whitespace ";" [ optional-ascii-whitespace serialized-directive ] )"
    CONTENT_SECURITY_POLICY_DIRECTIVE_EMPTY = {
        id: "content_security_policy_directive_empty",
        title: "A policy opens with a semicolon and names no first directive",
        message: "",
        default_severity: Severity::Error,
        spec: &[CSP3_2_2],
        strength: Strength::Grammar,
    }

    /// A character in a `directive-name` that the production does not admit:
    /// `default_src`, `script–src` with an en dash, a name carrying an
    /// `obs-text` octet.
    ///
    /// **`directive-name` is narrower than the HTTP `token`, which is the trap
    /// this entry exists for.** `_` is a perfectly good `tchar`, so a check
    /// borrowed from [`token`](crate::violations::token) calls `default_src`
    /// well formed — and a user agent that does not recognise the name ignores
    /// the directive, so the policy silently drops whatever that line was
    /// supposed to restrict.
    ///
    /// `error`, from `directive-name = 1*( ALPHA / DIGIT / "-" )`. The finding
    /// is still about a restriction that is not being applied with nothing in
    /// the response saying so, which is what makes it worth reporting rather
    /// than what ranks it.
    ///
    // cite(CSP3 § 2.3): "directive-name = 1*( ALPHA / DIGIT / "-" )"
    CONTENT_SECURITY_POLICY_DIRECTIVE_NAME_CHARACTER_FORBIDDEN = {
        id: "content_security_policy_directive_name_character_forbidden",
        title: "A CSP directive name holds a character the production does not admit",
        message: "",
        default_severity: Severity::Error,
        spec: &[CSP3_2_3],
        strength: Strength::Grammar,
    }

    /// One policy naming the same directive twice: `script-src 'self';
    /// script-src https://cdn.example`, or `Script-Src` beside `script-src`.
    ///
    /// **The second one enforces nothing.** § 2.2.1 lower-cases each directive
    /// name and skips a directive whose name the policy already holds, so
    /// whatever the operator wrote second — often the line added later, to
    /// allow a new CDN or to tighten an old one — is read and thrown away,
    /// and the response carries no sign of it.
    ///
    /// **Not a finding: the same directive in two policies.** Two field
    /// lines, or two comma-separated members of one, are two policies, and
    /// § 8.1 enforces each, so a request has to pass both: the repeat narrows
    /// and nothing is dropped. Only a repeat inside one `;`-separated policy is
    /// dropped, and only a repeat after an ASCII directive: § 2.2.1 skips a
    /// token that is not ASCII before it records the name.
    ///
    /// `warn`, and `Unstated`: the grammar admits the repeat and the keyword
    /// beside the skip binds the user agent. The level is the specification's
    /// own call — it asks the user agent to tell developers the directive was
    /// ignored — and it is not `error` because the first directive still
    /// enforces, so nothing is lost unless the second one was meant.
    ///
    // cite(CSP3 § 2.2.1): "If policy’s directive set contains a directive whose name is directive name, continue."
    // cite(CSP3 § 2.2.1, label: notify developers): "In this case, the user agent SHOULD notify developers that a duplicate directive was ignored."
    // cite(CSP3 § 2.2.1, label: names compared lower-cased): "Set directive name to be the result of running ASCII lowercase on directive name."
    CONTENT_SECURITY_POLICY_DIRECTIVE_DUPLICATED = {
        id: "content_security_policy_directive_duplicated",
        title: "A CSP policy names one directive twice, and the second is ignored",
        message: "",
        default_severity: Severity::Warn,
        spec: &[CSP3_2_2_1],
    }

    /// A policy carrying `block-all-mixed-content`.
    ///
    /// **The directive asks for what a user agent now does unasked.** Mixed
    /// Content defined it to block every insecure subresource on a secure
    /// page, and its current version retires it: a user agent blocks all mixed
    /// content it cannot upgrade, so the directive changes nothing. Only this
    /// one directive is the entry's: its retirement is the one a cited
    /// document records.
    ///
    /// **`upgrade-insecure-requests` is not this.** The same section says that
    /// directive is not obsolete, since it upgrades content a user agent would
    /// otherwise block, and a policy carrying both keeps the second.
    ///
    /// `info`, with the obsolete fields: nothing is broken and nothing is lost,
    /// and the line can be deleted.
    ///
    // cite(Mixed Content § 6.1): "An earlier version of this specification defined the block-all-mixed-content CSP directive."
    // cite(Mixed Content § 6.1): "It is now obsolete, because all mixed content is now blocked if it can’t be autoupgraded."
    CONTENT_SECURITY_POLICY_DIRECTIVE_OBSOLETE = {
        id: "content_security_policy_directive_obsolete",
        title: "A CSP policy carries a directive its specification retired",
        message: "",
        default_severity: Severity::Info,
        spec: &[MIXED_CONTENT_6_1],
    }

    /// A nonce or hash source written without the single quotes the production
    /// prints, where what is left derives from no source expression:
    /// `sha256-abc+def=`, `nonce-ab_c`, and `'nonce-abc123` with only the
    /// opening one.
    ///
    /// **The quotes are inside the production, not around it.**
    /// `nonce-source = "'nonce-" base64-value "'"` opens with a literal that
    /// includes the quote, and `hash-source` prints one on each side of the
    /// algorithm and digest. Without them, a value whose characters are all
    /// `host-char` is a `host-source` and derives —
    /// [`CONTENT_SECURITY_POLICY_HOST_SOURCE_AMBIGUOUS`] is that one. A `+`, an
    /// `_` or an `=` is no `host-char`, so `sha256-abc+def=` is no source
    /// expression at all.
    ///
    /// The unterminated case is the same defect from the other end and shares
    /// the id: a value that opens with `'` and never closes derives from no
    /// source expression at all.
    ///
    // cite(CSP3 § 2.3.1, label: nonce-source grammar): "nonce-source  = "'nonce-" base64-value "'""
    // cite(CSP3 § 2.3.1, label: hash-source grammar): "hash-source    = "'" hash-algorithm "-" base64-value "'""
    CONTENT_SECURITY_POLICY_SOURCE_DELIMITER_MISSING = {
        id: "content_security_policy_source_delimiter_missing",
        title: "A nonce or hash source is written without its single quotes",
        message: "",
        default_severity: Severity::Error,
        spec: &[CSP3_2_3_1],
        strength: Strength::Grammar,
    }

    /// A single-quoted source closed before the source ends: `'self'x`,
    /// `'nonce-abc'x`, and `'self''unsafe-inline'`, two sources with no
    /// whitespace between them.
    ///
    /// **Both quotes are there**, so the defect is not
    /// [`CONTENT_SECURITY_POLICY_SOURCE_DELIMITER_MISSING`], which was
    /// reported for the first two and said the source was unterminated; the
    /// third drew nothing, read as one quoted keyword. No keyword, `nonce-`
    /// value or digest holds a `'`, so the second one closes the source, and
    /// the finding names what follows it, as the other
    /// `_trailing_character_forbidden` entries do for their productions'
    /// closing delimiters.
    ///
    /// `error` with the source-expression entries: what is left derives from
    /// no source expression, and a browser parsing the list ignores a source
    /// it cannot read.
    ///
    // cite(CSP3 § 2.3.1, label: one source-expression per position): "source-expression      = scheme-source / host-source / keyword-source / nonce-source / hash-source"
    // cite(CSP3 § 2.3.1, label: nonce-source ends at its quote): "nonce-source  = "'nonce-" base64-value "'""
    CONTENT_SECURITY_POLICY_SOURCE_TRAILING_CHARACTER_FORBIDDEN = {
        id: "content_security_policy_source_trailing_character_forbidden",
        title: "A single-quoted source is followed by something after its closing quote",
        message: "",
        default_severity: Severity::Error,
        spec: &[CSP3_2_3_1],
        strength: Strength::Grammar,
    }

    /// A `host-source` spelled like a nonce, hash or keyword source with its
    /// single quotes left off: `nonce-abc123`, `sha256-abc`, `nonce-`, `self`,
    /// `unsafe-inline`, `none`.
    ///
    /// **The value derives, from the alternative its sender probably did not
    /// mean.** `host-char` is `ALPHA / DIGIT / "-"`, so `nonce-abc123` is a
    /// `host-part` and the source a `host-source` naming a host called
    /// `nonce-abc123`. A user agent parses it as one, nothing it loads comes
    /// from such a host, and the inline script the nonce was minted for is
    /// blocked. No production is broken, which is why this is not
    /// [`CONTENT_SECURITY_POLICY_SOURCE_DELIMITER_MISSING`]: that one keeps the
    /// unquoted nonce or hash no source expression derives.
    ///
    /// **A keyword is the same reading.** `self` and `unsafe-inline` are
    /// `host-part`s too, so `script-src self` names a host called `self` and
    /// allows nothing from the page's own origin, which is what `'self'` was
    /// written for.
    ///
    /// `warn`, and no keyword: nothing obliges a host not to be called
    /// `nonce-…`, `sha256-…` or `self`, and the finding is a reading of what the sender
    /// meant. A single-label host so named is improbable where a nonce is
    /// common, and if the reading is right the policy blocks what it was
    /// written to allow.
    ///
    // cite(CSP3 § 2.3.1): "host-part   = "*" / [ "*." ] 1*host-char *( "." 1*host-char ) [ "." ]"
    // cite(CSP3 § 2.3.1): "host-char   = ALPHA / DIGIT / "-""
    CONTENT_SECURITY_POLICY_HOST_SOURCE_AMBIGUOUS = {
        id: "content_security_policy_host_source_ambiguous",
        title: "A host-source is spelled like a nonce, hash or keyword source missing its quotes",
        message: "",
        default_severity: Severity::Warn,
        spec: &[CSP3_2_3_1],
    }

    /// A source expression in a source list that no alternative of
    /// `source-expression` derives: a quoted word that is no keyword, nonce or
    /// hash (`'wasm-eval'`, `'slef'`), or an unquoted one
    /// that is no host or scheme (`exa'mple.com`, `a!b.example`, `x'self'`).
    ///
    /// **A user agent matches nothing against it.** CSP3's matching algorithms
    /// walk the alternatives and end in "Does Not Match", so the source allows
    /// nothing, and what its sender wrote it to allow is blocked unless another
    /// source in the list allows it. `'wasm-eval'` is the name a violation
    /// report gives a blocked WebAssembly compilation, never a keyword: a
    /// policy wanting compilation allowed writes `'wasm-unsafe-eval'`.
    ///
    /// In `frame-ancestors` the list is `ancestor-source`'s, whose one quoted
    /// source is `'self'`, so a nonce, a hash or `'unsafe-inline'` there
    /// matches no ancestor.
    ///
    /// Read only in the directives whose value is a source list.
    /// `report-uri`'s values are URI references, `sandbox`'s tokens, and
    /// `require-trusted-types-for 'script'` and `trusted-types
    /// 'allow-duplicates'` are quoted words of their own grammars.
    ///
    // cite(CSP3 § 2.3.1, label: source-expression alternatives): "source-expression      = scheme-source / host-source / keyword-source / nonce-source / hash-source"
    // cite(CSP3 § 2.3.1, label: keyword-source): "keyword-source = "'self'" / "'unsafe-inline'" / "'unsafe-eval'""
    CONTENT_SECURITY_POLICY_SOURCE_MALFORMED = {
        id: "content_security_policy_source_malformed",
        title: "A source expression derives from no alternative of source-expression",
        message: "",
        default_severity: Severity::Warn,
        spec: &[CSP3_2_3_1],
        strength: Strength::Grammar,
        departure: "`keyword-source` is a list other documents extend: CSP3's own editor's \
                    draft has added four keywords since its candidate recommendation, and the \
                    Speculation Rules draft adds `'inline-speculation-rules'`, so a quoted word \
                    this list lacks may be a keyword a newer document defines. And a source no \
                    alternative derives allows nothing, which narrows a policy and never opens \
                    it: `warn`, where the grammar convention says `error`.",
    }

    /// `'none'` written beside a source expression that allows something:
    /// `script-src 'none' https://cdn.example`.
    ///
    /// A source list is `'none'` alone or a list of source expressions, and
    /// `'none'` is no `source-expression`, so the list derives from neither
    /// alternative. A user agent matches the other expressions and ignores the
    /// `'none'`: the directive allows what they name, where `'none'` says it
    /// allows nothing. A list whose only other expressions shape a violation
    /// report (`'report-sample'`, `'report-sha256'`) is not reported, since it
    /// still matches nothing.
    ///
    // cite(CSP3 § 2.3.1): "serialized-source-list = ( source-expression *( required-ascii-whitespace source-expression ) ) / "'none'""
    // cite(CSP3 § 6.7.2.7): "Note: The 'none' keyword has no effect when other source expressions are present."
    CONTENT_SECURITY_POLICY_NONE_IGNORED = {
        id: "content_security_policy_none_ignored",
        title: "'none' is written beside a source expression that allows something",
        message: "",
        default_severity: Severity::Error,
        spec: &[CSP3_2_3_1],
        strength: Strength::Grammar,
    }

    /// A quoted source expression with nothing between the quotes: `''`.
    ///
    /// Every quoted form the grammar has puts something inside the quotes — a
    /// keyword, `nonce-` and a value, an algorithm and a digest — so two
    /// quotes with nothing between them derive from none of them. Separate
    /// from [`CONTENT_SECURITY_POLICY_SOURCE_DELIMITER_MISSING`] for the reason
    /// `docs/development.md` gives for every `_missing`/`_empty` pair: one
    /// sender never wrote the delimiter and the other wrote it and put nothing
    /// in it.
    ///
    // cite(CSP3 § 2.3.1, label: source-expression alternatives): "source-expression      = scheme-source / host-source / keyword-source / nonce-source / hash-source"
    CONTENT_SECURITY_POLICY_SOURCE_EMPTY = {
        id: "content_security_policy_source_empty",
        title: "A quoted source expression is written with nothing in it",
        message: "",
        default_severity: Severity::Error,
        spec: &[CSP3_2_3_1],
        strength: Strength::Grammar,
    }

    /// A nonce or hash source naming no value: `'nonce-'`, `'sha256-'`.
    ///
    /// **One entry over both, because one production fails.** `base64-value`
    /// is written once and carried by `nonce-source` and all three
    /// `hash-source` algorithms, and `1*( ALPHA / DIGIT / "+" / "/" / "-" /
    /// "_" )` has a one-character floor — so a nonce with no nonce in it and a
    /// `sha256-` with no digest after it are the same arithmetic. The rule
    /// reporting this had four messages for it, one per algorithm and one for
    /// the nonce; the message still names which was written.
    ///
    /// **Not where the quotes are missing too.** An unquoted `nonce-` is a
    /// `host-source` (`host-char` admits the hyphen), so it derives and is
    /// [`CONTENT_SECURITY_POLICY_HOST_SOURCE_AMBIGUOUS`]'s, whose message says
    /// the value is missing as well as the quotes.
    ///
    // cite(CSP3 § 2.3.1, label: base64-value grammar): "base64-value  = 1*( ALPHA / DIGIT / "+" / "/" / "-" / "_" )*2( "=" )"
    CONTENT_SECURITY_POLICY_BASE64_VALUE_EMPTY = {
        id: "content_security_policy_base64_value_empty",
        title: "A nonce or hash source names no value",
        message: "",
        default_severity: Severity::Error,
        spec: &[CSP3_2_3_1],
        strength: Strength::Grammar,
    }

    /// A nonce whose value does not derive from `base64-value`: a character
    /// outside its alphabet, an octet like %xA0 or ASCII like `!` (a source list
    /// is cut apart on ASCII whitespace, so a space never reaches the inside of
    /// one), an `=` before its end, or a third `=` there.
    ///
    /// `_malformed` rather than a `_character_forbidden` half: what the finding
    /// says is that the value does not derive, which is as true of a third `=`
    /// as of a stray character, and the message names what stopped it. A hash
    /// source's value is read for emptiness alone, not against this alphabet.
    ///
    // cite(CSP3 § 2.3.1, label: base64-value grammar): "base64-value  = 1*( ALPHA / DIGIT / "+" / "/" / "-" / "_" )*2( "=" )"
    CONTENT_SECURITY_POLICY_BASE64_VALUE_MALFORMED = {
        id: "content_security_policy_base64_value_malformed",
        title: "A nonce value holds a character base64-value does not admit",
        message: "",
        default_severity: Severity::Error,
        spec: &[CSP3_2_3_1],
        strength: Strength::Grammar,
    }

    /// A response whose `X-Frame-Options` and whose `frame-ancestors` say
    /// different things about who may embed it: `DENY` beside `'self'`, an
    /// `ALLOW-FROM` naming an origin the policy does not list.
    ///
    /// **One entry over four shapes, because the claim, the sender, the
    /// repair and the cost are one.** A server wrote two framing policies into one response
    /// and they disagree; the fix is to make them agree, whichever way. The
    /// message says which pair was in front of it.
    ///
    /// **The disagreement is real even though the specification resolves it**,
    /// which is the whole reason the entry is worth having. § 6.4.2.2 says an
    /// enforced `frame-ancestors` overrides `X-Frame-Options`, so a modern user
    /// agent is never confused — it reads the CSP and ignores the other header.
    /// What the finding reports is the *deployment*: two policies maintained in
    /// one response, one of which is dead on arrival at every browser that
    /// implements CSP and live at every one that does not. An operator reading
    /// the headers cannot tell which is in force without knowing that sentence.
    ///
    /// **On the answer to a subresource request the finding stands and the
    /// framing consequence does not.** Both headers are read only where the
    /// response becomes a Document, so where `Sec-Fetch-Dest` names a script,
    /// an image or a `fetch()` neither frames anything; the two policies still
    /// disagree for a navigation to the same URL, and the message says no
    /// browser reads either here, as the opener and embedder policy entries do.
    ///
    /// `warn`, and the direction of the mistake is why it is not `info`: the
    /// header that loses is the legacy one, so a `DENY` that a policy overrides
    /// is a framing restriction the deployment believes it has and does not.
    /// The other direction, a `SAMEORIGIN` beside `'none'`, loses nothing at a
    /// browser that implements the directive, and is the entry below.
    ///
    /// **Not a finding: `DENY` beside a policy naming any origin but
    /// `'self'`.** HTML § 7.7 gives the older header two conforming values,
    /// `DENY` and `SAMEORIGIN`, and `ALLOW-FROM` is "not to be implemented" —
    /// so no `X-Frame-Options` states a policy that lists a partner, and the
    /// only way left to agree is to drop the header, after which a user agent
    /// that predates `frame-ancestors` permits embedding by anyone. `DENY`
    /// there is the fallback that permits that user agent nothing the policy
    /// forbids, which is the backwards-compatible deployment § 6.4.2.2 names
    /// as the reason the override exists. `SAMEORIGIN` beside such a policy is
    /// not reported either, for the same reason.
    ///
    /// **`Unstated`, though a production is quoted.** The `X-Frame-Options`
    /// ABNF is cited for the decline above, not for the finding: both fields
    /// are well formed, and no sentence obliges a server to make two
    /// well-formed framing policies agree.
    ///
    // cite(HTML Speculative Loading § 7.7, label: two conforming X-Frame-Options values): "For web developers and conformance checkers, its value ABNF is:"
    // cite(CSP3 § 6.4.2): "The frame-ancestors directive restricts the URLs which can embed the resource using frame, iframe, object, or embed."
    // cite(CSP3 § 6.4.2.2, label: frame-ancestors overrides X-Frame-Options): "In order to allow backwards-compatible deployment, the frame-ancestors directive overrides the"
    CONTENT_SECURITY_POLICY_FRAME_ANCESTORS_CONFLICTING = {
        id: "content_security_policy_frame_ancestors_conflicting",
        title: "frame-ancestors and X-Frame-Options state different framing policies",
        message: "",
        default_severity: Severity::Warn,
        spec: &[CSP3_6_4_2],
    }

    /// `X-Frame-Options: SAMEORIGIN` beside an enforced `frame-ancestors
    /// 'none'`: the legacy header permits same-origin frames the directive
    /// refuses.
    ///
    /// **The disagreement above, in the direction that costs a current browser
    /// nothing.** § 6.4.2.2 has the directive override the header, so every
    /// browser that implements it refuses every frame, as `'none'` says. The
    /// `SAMEORIGIN` is read only by a user agent predating the directive, and
    /// to that user agent it permits framing by the response's own origin,
    /// which the policy refuses: the fallback is weaker than the policy it
    /// stands in for, where `DENY` would state it. On the counted wire this is
    /// Cloudflare's and Wikipedia's REST API's pairing.
    ///
    /// **Its own entry because the level differs, not the claim.** The entry
    /// above is `warn` because a `DENY` that a policy overrides is a
    /// restriction lost at every current browser; here none is lost there, and
    /// what remains is a same-origin frame at a user agent old enough not to
    /// know the directive. That is the argument `x_frame_options_allow_from_redundant`
    /// is `info` on, a framing header that speaks only past the directive, so
    /// this is `info`. Stated by no keyword:
    /// both fields are well formed, as above. On the answer to a subresource
    /// request the message says no browser reads either header, as the entry
    /// above does.
    ///
    // cite(CSP3 § 6.4.2.2, label: frame-ancestors overrides X-Frame-Options): "In order to allow backwards-compatible deployment, the frame-ancestors directive overrides the"
    CONTENT_SECURITY_POLICY_FRAME_ANCESTORS_FALLBACK_CONFLICTING = {
        id: "content_security_policy_frame_ancestors_fallback_conflicting",
        title: "X-Frame-Options permits a user agent predating frame-ancestors the same-origin frames the directive refuses",
        message: "",
        default_severity: Severity::Info,
        spec: &[CSP3_6_4_2],
    }

    /// A `report-to` directive whose value is not the single token § 6.5.2
    /// gives it.
    ///
    /// **The policy still enforces, and every violation it catches is
    /// discarded.** § 5.5 looks the value up as the *name* of a reporting
    /// endpoint group declared elsewhere in the response; a value that is no
    /// token names no group, and there is nowhere to send the report. Nothing
    /// in the response says so and nothing arrives at the endpoint to say so
    /// either, so a deployment watching an empty report stream reads it as a
    /// policy nobody violates.
    ///
    /// **What a real origin writes here is a URL**, which is the *other*
    /// directive's value: § 6.5.1 gives `report-uri` a
    /// `uri-reference *( required-ascii-whitespace uri-reference )` and § 6.5.2
    /// gives this one a bare `token`, and the two are one line apart in the
    /// same subsection. **The mistake costs more than it looks**, because
    /// § 5.5 skips `report-uri` entirely whenever a `report-to` is present —
    /// so an origin that pasted its URL into both has disabled the directive
    /// that would have worked by writing the one that does not.
    ///
    /// **Not a finding: a `report-uri` beside a well-formed `report-to`.**
    /// § 6.5.1 asks for exactly that — *"To ensure backwards compatibility, we
    /// suggest specifying both"* — so the pairing is the documented deployment
    /// and reporting it would contradict the sentence this entry rests on.
    ///
    /// **One entry for the three shapes, because there is one repair**: write
    /// the group's name. A value of no tokens, of two, and of one that is not a
    /// token are all "this directive names no endpoint group", and the message
    /// says which of them was written — the half only the reading knows.
    ///
    /// `error`, level with the entries above it. Those leave a policy that
    /// enforces less than it says; this one leaves a policy that enforces
    /// everything it says and reports none of it, which is the failure a
    /// `Content-Security-Policy-Report-Only` consists *entirely* of.
    ///
    /// `Grammar`: § 6.5.2 writes the production, and a value deriving from it
    /// is one token.
    ///
    // cite(CSP3 § 6.5.2, label: report-to grammar): "directive-value = token"
    // cite(CSP3 § 6.5.2): "The report-to directive defines a reporting endpoint to which violation reports ought to be sent"
    // cite(CSP3 § 2.2.1): "Let directive value be the result of splitting token on ASCII whitespace"
    CONTENT_SECURITY_POLICY_REPORT_TO_MALFORMED = {
        id: "content_security_policy_report_to_malformed",
        title: "A report-to directive names no endpoint group, so violation reports go nowhere",
        message: "",
        default_severity: Severity::Error,
        spec: &[CSP3_6_5_2, CSP3_2_2_1],
        strength: Strength::Grammar,
    }
    /// A nonce an earlier response from the same origin already carried.
    ///
    /// **§ 7.1 binds the server to a new value per transmission**, because a
    /// nonce overrides the other restrictions of the directive it is in: a
    /// script carrying it runs whatever else the policy forbids. A value sent
    /// twice is one a requester can read before the response it protects is
    /// sent, so it no longer keeps anything out.
    ///
    /// **The deployed shape is a shared cache.** Every repeat on the counted
    /// wire is a `public` page a CDN answered from storage, its `Age` growing
    /// between the copies: the origin generated the nonce once and the cache
    /// handed it to everyone who asked. The cure is the origin's, which is
    /// why the party is the server whichever hop answered.
    ///
    /// **Not compared: a `304`, a `206`, or an answer to `HEAD`.** Each speaks
    /// for a response already stored -- a cache updates a stored response
    /// with a `304`'s or a `HEAD` response's header fields, and a `206` is part
    /// of one -- and the markup inside it carries the nonce it was sent with,
    /// so a fresh value there would break the page, not protect it.
    ///
    /// **`_duplicated`**: the value is written in two transmissions where § 7.1
    /// allows it one. `error`, from the MUST.
    ///
    // cite(CSP3 § 7.1): "If a server delivers a nonce-source expression as part of a policy, the server MUST generate a unique value each time it transmits a policy."
    // cite(CSP3 § 7.1): "Nonces override the other restrictions present in the directive in which they’re delivered."
    CONTENT_SECURITY_POLICY_NONCE_DUPLICATED = {
        id: "content_security_policy_nonce_duplicated",
        title: "A CSP nonce repeats one an earlier response carried",
        message: "",
        default_severity: Severity::Error,
        spec: &[CSP3_7_1],
        strength: Strength::Must,
    }

    /// A nonce too short to hold the 128 bits § 7.1 asks for.
    ///
    /// **The bound is the alphabet, so no encoding is assumed.** A
    /// `base64-value` character is one of 64, so it carries at most six bits
    /// whatever wrote it -- base64 of random bytes, hex, a counter -- and a
    /// value of fewer than 22 such characters (`=` padding carries none) holds
    /// fewer than 128 bits however it was made. A longer value is not read:
    /// 32 hex digits are 128 bits, and nothing on the wire says how a value of
    /// that length was produced.
    ///
    /// **`_length_invalid`**: the value derives and is too short, as a
    /// `Sec-WebSocket-Key` decoding to other than 16 bytes is. `warn`, from
    /// the SHOULD.
    ///
    // cite(CSP3 § 7.1): "The generated value SHOULD be at least 128 bits long (before encoding), and SHOULD be generated via a cryptographically secure random number generator in order to ensure that the value is difficult for an attacker to predict."
    // cite(CSP3 § 2.3.1, label: base64-value grammar): "base64-value  = 1*( ALPHA / DIGIT / "+" / "/" / "-" / "_" )*2( "=" )"
    CONTENT_SECURITY_POLICY_NONCE_LENGTH_INVALID = {
        id: "content_security_policy_nonce_length_invalid",
        title: "A CSP nonce is too short to hold 128 bits",
        message: "",
        default_severity: Severity::Warn,
        spec: &[CSP3_7_1],
        strength: Strength::Should,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The three used to be three different amounts of security policy, and a
    /// stray semicolon was the least of them.
    ///
    /// `serialized-policy` derives neither an empty header nor an empty first
    /// directive, so both are values the grammar does not generate and both
    /// carry the level that reading carries. "How much policy is left" is a
    /// consequence, and the entries still say it — in their titles, where a
    /// reader triaging a report is looking.
    #[test]
    fn a_policy_that_enforces_nothing_ranks_with_the_stray_semicolon() {
        assert_eq!(
            CONTENT_SECURITY_POLICY_DIRECTIVE_EMPTY.default_severity,
            CONTENT_SECURITY_POLICY_EMPTY.default_severity,
        );
        assert_eq!(
            CONTENT_SECURITY_POLICY_DIRECTIVE_NAME_CHARACTER_FORBIDDEN.default_severity,
            CONTENT_SECURITY_POLICY_EMPTY.default_severity
        );
    }
}
