// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! RFC 5322's `mailbox` — one address, not a list of them.
//!
//! RFC 9110 § 10.1.2 gives `From` a value of `mailbox` and imports the
//! production by reference, so the grammar this module walks belongs to a
//! different document than the field that uses it. That matters twice over.
//!
//! It is `mailbox` and not `mailbox-list`. RFC 5322 § 3.4 writes both, one under
//! the other, and only the first is imported: a comma at the top level of a
//! `From` value is the separator of a production this field does not have.
//!
//! And the whitespace rules are RFC 5322's. `CFWS` — folding whitespace and
//! parenthesised comments — may sit around nearly every token here, which is why
//! this is a parser rather than a scan for delimiters. HTTP's own `comment`
//! (RFC 9110 § 5.6.5, transcribed at [`crate::helpers::comment`]) looks like the
//! same production and is not: it admits `obs-text` and RFC 5322's `ctext` stops
//! at %x7E, so reusing the HTTP scanner would accept `(caf\xE9)` in a field
//! whose grammar is written in US-ASCII. The tell is the same one that kept
//! `keepalive-param` out of `parse_token_bws_word` — check the terminals before
//! reusing a lookalike.
//!
//! `FWS` prints a `CRLF` and none is reachable here: an HTTP field value is
//! `*field-content` over `field-vchar = VCHAR / obs-text`, so the folding half of
//! the production cannot appear and `FWS` reduces to `1*WSP`.
//!
//! Only § 3's grammar is accepted. Every `obs-` alternative is refused, and the
//! sentence licensing that is § 4's, which forbids *generating* them while
//! requiring a receiver to parse them — this crate reports on senders.
//!
// cite(RFC 9110 § 10.1.2): "mailbox = <mailbox, see [RFC5322], Section 3.4>"
// cite(RFC 5322 § 3.4): "mailbox = name-addr / addr-spec"
// cite(RFC 5322 § 3.4): "mailbox-list = (mailbox *("," mailbox)) / obs-mbox-list"
// cite(RFC 5322 § 3.2.2): "FWS = ([*WSP CRLF] 1*WSP) / obs-FWS"
// cite(RFC 5322 § 4): "Though these syntactic forms MUST NOT be generated according to the grammar in section 3, they MUST be accepted and parsed by a conformant receiver."

use crate::helpers::shown::describe_char;

/// What a `From` value turned out to be, for the checks that only apply to one
/// of the alternatives.
pub struct Mailbox {
    /// The `domain` half of the `addr-spec`, when the sender wrote it as a
    /// `dot-atom` rather than a `domain-literal`.
    ///
    /// Returned rather than judged here, because the two forms are answerable by
    /// different documents: a `dot-atom` domain is *"interpreted as an Internet
    /// domain name"* and so has a host-name syntax behind it as well as this
    /// one, and a bracketed literal has an address inside it instead.
    ///
    // cite(RFC 5322 § 3.4.1): "In the dot-atom form, this is interpreted as an Internet domain name (either a host name or a mail exchanger name) as described in [RFC1034], [RFC1035], and [RFC1123]."
    pub domain_name: Option<String>,
}

/// Why a value is not a `mailbox`.
pub enum MailboxDefect {
    /// A comma outside every `quoted-string`, `comment` and `angle-addr`.
    ///
    /// **Found by the reader below and not by a splitter, and that is why there
    /// is no shared bracket-aware splitter in `helpers::headers`.** The one
    /// other bracketed member list in the tree — `Link`'s
    /// `link-value = "<" URI-Reference ">" …` — has a flat, private one, and the
    /// two cannot be the same function: `comment` names itself, so what a comma
    /// can hide inside here is balanced and recursive. A flat scanner would
    /// report `Alice (a, b) <alice@example.com>`, which is one conforming
    /// mailbox.
    ///
    /// Kept apart from every other syntax defect because it is the one whose
    /// answer is a *neighbouring production*: the value derives from
    /// `mailbox-list`, which is defined two lines below `mailbox` in the same
    /// section and is not what this field imports. A caller that flattened it
    /// into "malformed" would be telling an operator to fix a comma, when what
    /// happened is that a list was written where one address goes.
    ListSeparator,
    /// Any other departure from § 3's grammar, named by the production that
    /// refused the value.
    Syntax(MailboxSyntaxDefect),
}

/// Where § 3's grammar stopped, and in which production.
///
/// Typed rather than rendered, for the reason the whole catalogue is being
/// split: a caller that receives a sentence can only report one thing about a
/// value, and these are seventeen things — a `ctext` refusing an octet nobody
/// typed, an atom with a doubled dot, a comment nobody closed. The sentence
/// each of them is answered by is a different line of RFC 5322, and an operator
/// tuning one is not tuning the others.
///
/// The wording of every one is [`MailboxSyntaxDefect::message`]'s, so a caller
/// embedding it says what this reader found and not what it guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailboxSyntaxDefect {
    /// An octet inside a `comment` that `ctext` does not admit.
    CommentCharacter(char),
    /// A `comment` opened and never closed.
    CommentUnterminated,
    /// An octet inside a `quoted-string` that `qtext` does not admit.
    QuotedStringCharacter(char),
    /// A `quoted-string` opened and never closed.
    QuotedStringUnterminated,
    /// An octet inside a `domain-literal` that `dtext` does not admit.
    DomainLiteralCharacter(char),
    /// A `domain-literal` opened and never closed.
    DomainLiteralUnterminated,
    /// A backslash with nothing after it to quote, in the named construct.
    QuotedPairAtEnd {
        /// The construct holding the backslash — `comment` or `quoted-string`.
        inside: &'static str,
    },
    /// A backslash quoting an octet that is neither `VCHAR` nor `WSP`.
    QuotedPairCharacter {
        /// The construct holding the pair — `comment` or `quoted-string`.
        inside: &'static str,
        /// What it tried to quote.
        character: char,
    },
    /// An octet in a run of `atext` that `atext` does not admit.
    AtomCharacter {
        /// Which run: the `local-part` or the `domain` of an `addr-spec`, or
        /// the `display-name`, whose `phrase` is words built on the same class.
        what: &'static str,
        /// The octet.
        character: char,
    },
    /// A `.` in a `dot-atom` with no `atext` after it: a trailing or a doubled
    /// one, either way an atom the `1*atext` floor has nothing to fill.
    AtomEmpty {
        /// Which `dot-atom` — `local-part` or `domain`.
        what: &'static str,
    },
    /// Nothing that can begin a `local-part` is where the `addr-spec` has one:
    /// a character that opens neither a `dot-atom` nor a `quoted-string`, or a
    /// value that ends before either.
    LocalPartMissing(Option<char>),
    /// The `addr-spec`'s `"@"` is not where the production puts it.
    AtSignMissing(Option<char>),
    /// Nothing that can begin a `domain` is where the `addr-spec` has one: a
    /// character that opens neither a `dot-atom` nor a `domain-literal`, or a
    /// value that ends before either.
    DomainMissing(Option<char>),
    /// The `angle-addr`'s `"<"` is not where the `name-addr` puts it, and is
    /// nowhere else either: a display-name beside a *bare* `addr-spec`, or a
    /// value that ends. It is never the reading for a value that carries one —
    /// see `Reader::display_name_stop`.
    AngleAddrMissing(Option<char>),
    /// The `angle-addr`'s closing `">"` is not where the production puts it.
    AngleAddrUnterminated(Option<char>),
    /// A display-name was opened and holds no `word`.
    DisplayNameWordMissing(Option<char>),
    /// A production that completed, with something after it the grammar has no
    /// room for. `after` names which production: the whole `mailbox` at the top
    /// level, or -- inside an `angle-addr` -- the part the reading had just
    /// finished when the next part was due.
    TrailingCharacter {
        /// The character.
        character: char,
        /// What it follows.
        after: &'static str,
    },
}

impl MailboxSyntaxDefect {
    /// The finding fragment. Every caller embeds this after naming the field
    /// the value came out of.
    pub fn message(self) -> String {
        match self {
            Self::CommentCharacter(c) => format!(
                "a comment holds {}, which no ctext admits",
                describe_char(c)
            ),
            Self::CommentUnterminated => "a comment is opened and never closed".to_string(),
            Self::QuotedStringCharacter(c) => format!(
                "a quoted-string holds {}, which no qtext admits",
                describe_char(c)
            ),
            Self::QuotedStringUnterminated => {
                "a quoted-string is opened and never closed".to_string()
            }
            Self::DomainLiteralCharacter(c) => format!(
                "a domain-literal holds {}, which no dtext admits",
                describe_char(c)
            ),
            Self::DomainLiteralUnterminated => {
                "a domain-literal is opened and never closed".to_string()
            }
            Self::QuotedPairAtEnd { inside } => {
                format!("a {inside} ends on a backslash with nothing after it to quote")
            }
            Self::QuotedPairCharacter { inside, character } => format!(
                "a {inside} quotes {}, where quoted-pair admits only VCHAR and WSP",
                describe_char(character)
            ),
            Self::AtomCharacter { what, character } => format!(
                "the {what} holds {}, which no atext admits",
                describe_char(character)
            ),
            Self::AtomEmpty { what } => {
                format!("the {what} has a \".\" with no atext after it")
            }
            Self::LocalPartMissing(at) => {
                format!("{} where the addr-spec has a local-part", stopped_at(at))
            }
            Self::AtSignMissing(at) => {
                format!("{} where the addr-spec has its \"@\"", stopped_at(at))
            }
            Self::DomainMissing(at) => {
                format!("{} where the addr-spec has a domain", stopped_at(at))
            }
            Self::AngleAddrMissing(at) => format!(
                "{} where the mailbox has the \"<\" of its angle-addr",
                stopped_at(at)
            ),
            Self::AngleAddrUnterminated(at) => {
                format!("{} where the angle-addr has its \">\"", stopped_at(at))
            }
            Self::DisplayNameWordMissing(at) => {
                format!("{} where the display-name has a word", stopped_at(at))
            }
            Self::TrailingCharacter { character, after } => {
                format!("{} follows a complete {after}", describe_char(character))
            }
        }
    }
}

/// What a construct stopped at, as the subject of a finding's sentence.
///
/// One rendering for both endings — a character the grammar has no room for,
/// and the value running out — so the six defects that carry a position state
/// what they wanted once each instead of twice.
fn stopped_at(at: Option<char>) -> String {
    match at {
        Some(c) => describe_char(c),
        None => "the value ends".to_string(),
    }
}

/// Parse one `mailbox`.
///
/// The input is a field value read one `char` per octet — the octets a sender
/// wrote, not a decoded string — so every character class below is an octet
/// range and an octet outside it is named as one.
pub fn parse_mailbox(value: &str) -> Result<Mailbox, MailboxDefect> {
    let chars: Vec<char> = value.chars().collect();

    // `name-addr` is the alternative that carries an `angle-addr`, and `<` is a
    // `special`: it appears in no `atext`, so nothing in an `addr-spec` or a
    // display-name's atoms can produce one. It *can* appear inside a
    // `quoted-string` (`qtext` runs %d35-91) and inside a `comment` (`ctext` runs
    // %d42-91), which is why choosing the alternative means stepping over both
    // rather than searching the value for the character.
    //
    // cite(RFC 5322 § 3.4): "name-addr = [display-name] angle-addr"
    // cite(RFC 5322 § 3.4): "angle-addr = [CFWS] "<" addr-spec ">" [CFWS] / obs-angle-addr"
    // cite(RFC 5322 § 3.2.3): "specials = "(" / ")" / ; Special characters that do "<" / ">" / ; not appear in atext "[" / "]" / ":" / ";" / "@" / "\" / "," / "." / DQUOTE"
    let is_name_addr = Reader { c: &chars, i: 0 }
        .has_top_level_angle()
        .map_err(MailboxDefect::Syntax)?;

    let mut r = Reader { c: &chars, i: 0 };
    let parsed = if is_name_addr {
        r.name_addr()
    } else {
        r.addr_spec(false)
            .map(|domain_name| Mailbox { domain_name })
    };
    let parsed = parsed.map_err(MailboxDefect::Syntax)?;

    match r.peek() {
        None => Ok(parsed),
        Some(',') => Err(MailboxDefect::ListSeparator),
        Some(c) => Err(MailboxDefect::Syntax(
            MailboxSyntaxDefect::TrailingCharacter {
                character: c,
                after: "mailbox",
            },
        )),
    }
}

/// cite(RFC 5322 § 3.2.3): "atext = ALPHA / DIGIT / ; Printable US-ASCII "!" / "#" / ; characters not including "$" / "%" / ; specials. Used for atoms. "&" / "'" / "*" / "+" / "-" / "/" / "=" / "?" / "^" / "_" / "`" / "{" / "|" / "}" / "~""
fn is_atext(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            '!' | '#'
                | '$'
                | '%'
                | '&'
                | '\''
                | '*'
                | '+'
                | '-'
                | '/'
                | '='
                | '?'
                | '^'
                | '_'
                | '`'
                | '{'
                | '|'
                | '}'
                | '~'
        )
}

/// cite(RFC 5322 § 3.2.4): "qtext = %d33 / ; Printable US-ASCII %d35-91 / ; characters not including %d93-126 / ; "\" or the quote character obs-qtext"
fn is_qtext(c: char) -> bool {
    let b = c as u32;
    b == 33 || (35..=91).contains(&b) || (93..=126).contains(&b)
}

/// cite(RFC 5322 § 3.2.2): "ctext = %d33-39 / ; Printable US-ASCII %d42-91 / ; characters not including %d93-126 / ; "(", ")", or "\" obs-ctext"
fn is_ctext(c: char) -> bool {
    let b = c as u32;
    (33..=39).contains(&b) || (42..=91).contains(&b) || (93..=126).contains(&b)
}

/// cite(RFC 5322 § 3.4.1): "dtext = %d33-90 / ; Printable US-ASCII %d94-126 / ; characters not including obs-dtext ; "[", "]", or "\""
fn is_dtext(c: char) -> bool {
    let b = c as u32;
    (33..=90).contains(&b) || (94..=126).contains(&b)
}

/// The octet a backslash may quote.
///
/// cite(RFC 5322 § 3.2.1): "quoted-pair = ("\" (VCHAR / WSP)) / obs-qp"
fn is_quotable(c: char) -> bool {
    let b = c as u32;
    (0x21..=0x7e).contains(&b) || c == ' ' || c == '\t'
}

/// `WSP` — `FWS` as an HTTP field value can spell it, the `CRLF` half being
/// unreachable.
///
/// The one terminal set in this file that is honestly the same two octets as an
/// HTTP one: `WSP` is a core rule both documents include by reference, so this
/// admits exactly what [`crate::helpers::headers::trim_ows`] trims. It is still
/// written here rather than borrowed, because the four classes above it look
/// just as alike and are not — and a reader checking one has to be able to
/// check them all in the same place.
///
/// cite(RFC 5234 § B.1): "WSP            =  SP / HTAB ; white space"
fn is_wsp(c: char) -> bool {
    c == ' ' || c == '\t'
}

struct Reader<'a> {
    c: &'a [char],
    i: usize,
}

impl<'a> Reader<'a> {
    fn peek(&self) -> Option<char> {
        self.c.get(self.i).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let next = self.peek();
        if next.is_some() {
            self.i += 1;
        }
        next
    }

    /// Whether a `<` appears where `angle-addr` would put one.
    ///
    /// Walks with the same three methods the real parse uses rather than a
    /// second scanner of its own: `quoted-pair`, comment nesting and the
    /// bracketed run are each written once, so a correction to one of them
    /// cannot reach the parse and miss the dispatch. The bracketed arm is the
    /// one that is easy to leave out and is not optional — `dtext` runs %d33-90,
    /// so a `domain-literal` may hold a `<`, and `alice@[a<b]` is a whole
    /// `addr-spec` that a scan without it reads as a display-name followed by an
    /// angle-addr.
    ///
    /// **The scan ends at a top-level comma.** What follows one is the next
    /// member of a `mailbox-list`, and its `<` is not this mailbox's: no
    /// display-name holds a comma outside a quoted-string or a comment, so the
    /// first member of `a@example.com, Bob <b@example.com>` is an `addr-spec`,
    /// and the comma after it is the list separator. Read past it, the second
    /// member's `<` sent the first down the `name-addr` path, where its `@` was
    /// a character the display-name could not hold.
    ///
    /// **A construct the scan cannot step over is the answer.** It used to be
    /// discarded as "no angle-addr", on the argument that the `addr-spec` path
    /// would report the same defect against the production it belongs to. That
    /// holds only where the construct opens the value: in `Alice "Bob
    /// <a@example.com>` the path reads `Alice` as a local-part and reports the
    /// DQUOTE as a character it cannot hold, when the defect is a quoted-string
    /// that never closes.
    ///
    /// cite(RFC 5322 § 3.4): "mailbox-list = (mailbox *("," mailbox)) / obs-mbox-list"
    /// cite(RFC 5322 § 3.2.5): "phrase = 1*word / obs-phrase"
    fn has_top_level_angle(&mut self) -> Result<bool, MailboxSyntaxDefect> {
        while let Some(c) = self.peek() {
            match c {
                '<' => return Ok(true),
                ',' => return Ok(false),
                '"' => self.quoted_string()?,
                '(' => self.comment()?,
                '[' => self.domain_literal()?,
                _ => self.i += 1,
            }
        }
        Ok(false)
    }

    /// Consume `[CFWS]`.
    ///
    /// cite(RFC 5322 § 3.2.2): "CFWS = (1*([FWS] comment) [FWS]) / FWS"
    fn skip_cfws(&mut self) -> Result<(), MailboxSyntaxDefect> {
        loop {
            while matches!(self.peek(), Some(c) if is_wsp(c)) {
                self.i += 1;
            }
            if self.peek() != Some('(') {
                return Ok(());
            }
            self.comment()?;
        }
    }

    /// cite(RFC 5322 § 3.2.2): "comment = "(" *([FWS] ccontent) [FWS] ")""
    /// cite(RFC 5322 § 3.2.2): "ccontent = ctext / quoted-pair / comment"
    fn comment(&mut self) -> Result<(), MailboxSyntaxDefect> {
        self.i += 1;
        // `comment` names itself, so the count is the production and not a
        // convenience: `(a (b) c)` ends at the last parenthesis and a single
        // "seen an open paren" flag would end it at the first.
        let mut depth = 1usize;
        while let Some(ch) = self.bump() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(());
                    }
                }
                '\\' => {
                    self.quoted_pair("comment")?;
                }
                c if is_ctext(c) || is_wsp(c) => {}
                c => return Err(MailboxSyntaxDefect::CommentCharacter(c)),
            }
        }
        Err(MailboxSyntaxDefect::CommentUnterminated)
    }

    /// The octet after a backslash, in whichever construct is quoting it.
    fn quoted_pair(&mut self, inside: &'static str) -> Result<char, MailboxSyntaxDefect> {
        match self.bump() {
            None => Err(MailboxSyntaxDefect::QuotedPairAtEnd { inside }),
            Some(c) if is_quotable(c) => Ok(c),
            Some(c) => Err(MailboxSyntaxDefect::QuotedPairCharacter {
                inside,
                character: c,
            }),
        }
    }

    /// cite(RFC 5322 § 3.2.4): "quoted-string = [CFWS] DQUOTE *([FWS] qcontent) [FWS] DQUOTE [CFWS]"
    /// cite(RFC 5322 § 3.2.4): "qcontent = qtext / quoted-pair"
    fn quoted_string(&mut self) -> Result<(), MailboxSyntaxDefect> {
        self.i += 1;
        while let Some(ch) = self.bump() {
            match ch {
                '"' => return Ok(()),
                '\\' => {
                    self.quoted_pair("quoted-string")?;
                }
                c if is_qtext(c) || is_wsp(c) => {}
                c => return Err(MailboxSyntaxDefect::QuotedStringCharacter(c)),
            }
        }
        Err(MailboxSyntaxDefect::QuotedStringUnterminated)
    }

    /// cite(RFC 5322 § 3.2.3): "dot-atom = [CFWS] dot-atom-text [CFWS]"
    /// cite(RFC 5322 § 3.2.3): "dot-atom-text = 1*atext *("." 1*atext)"
    /// Returns the characters consumed. Borrowed rather than collected: only
    /// the `domain` caller keeps the text, and the local-part — which every
    /// well-formed `From` has — would otherwise pay for a string it drops on
    /// the next statement.
    fn dot_atom_text(&mut self, what: &'static str) -> Result<&'a [char], MailboxSyntaxDefect> {
        let start = self.i;
        loop {
            let run = self.i;
            while matches!(self.peek(), Some(c) if is_atext(c)) {
                self.i += 1;
            }
            // Both `1*atext` floors, read as one branch: the one before the first
            // dot and the one after every later dot. A character-class scan would
            // pass an empty run at either, which is how a trailing or doubled `.`
            // derives from nothing and reads as clean.
            //
            // An empty run on the *first* pass is unreachable: both callers enter
            // only on an `atext`, so that pass always consumes one. Every empty
            // run left is one the `.` this loop just consumed was promising, and
            // it reads the same whether the value ends there or carries on.
            if self.i == run {
                return Err(MailboxSyntaxDefect::AtomEmpty { what });
            }
            if self.peek() == Some('.') {
                self.i += 1;
                continue;
            }
            return Ok(&self.c[start..self.i]);
        }
    }

    /// cite(RFC 5322 § 3.4.1): "domain-literal = [CFWS] "[" *([FWS] dtext) [FWS] "]" [CFWS]"
    fn domain_literal(&mut self) -> Result<(), MailboxSyntaxDefect> {
        self.i += 1;
        while let Some(ch) = self.bump() {
            match ch {
                ']' => return Ok(()),
                c if is_dtext(c) || is_wsp(c) => {}
                c => return Err(MailboxSyntaxDefect::DomainLiteralCharacter(c)),
            }
        }
        Err(MailboxSyntaxDefect::DomainLiteralUnterminated)
    }

    /// cite(RFC 5322 § 3.4.1): "addr-spec = local-part "@" domain"
    /// cite(RFC 5322 § 3.4.1): "local-part = dot-atom / quoted-string / obs-local-part"
    /// cite(RFC 5322 § 3.4.1): "domain = dot-atom / domain-literal / obs-domain"
    fn addr_spec(&mut self, in_angle_addr: bool) -> Result<Option<String>, MailboxSyntaxDefect> {
        self.skip_cfws()?;
        // The alternation is decided by one character, and the sentence beside
        // the grammar says which: a quoted-string can only open on a DQUOTE, and
        // no `atext` is one.
        //
        // Both arms are entered on a character that can actually begin them, so
        // a value positioned on neither has no `local-part` here at all —
        // whether it ends or carries on. Entering `dot-atom` on any character
        // instead reported the very delimiter that follows an empty local-part
        // as a character the local-part *holds*.
        //
        // cite(RFC 5322 § 3.4.1): "The locally interpreted string is either a quoted-string or a dot-atom."
        match self.peek() {
            Some('"') => self.quoted_string()?,
            Some(c) if is_atext(c) => {
                self.dot_atom_text("local-part")?;
            }
            at => return Err(MailboxSyntaxDefect::LocalPartMissing(at)),
        }

        self.skip_cfws()?;
        // cite(RFC 5322 § 3.4.1): "An addr-spec is a specific Internet identifier that contains a locally interpreted string followed by the at-sign character ("@", ASCII value 64) followed by an Internet domain."
        if self.peek() != Some('@') {
            return Err(self.local_part_stop(in_angle_addr));
        }
        self.i += 1;

        self.skip_cfws()?;
        let domain_name = match self.peek() {
            Some('[') => {
                self.domain_literal()?;
                None
            }
            Some(c) if is_atext(c) => Some(self.dot_atom_text("domain")?.iter().collect()),
            at => return Err(MailboxSyntaxDefect::DomainMissing(at)),
        };
        self.skip_cfws()?;
        Ok(domain_name)
    }

    /// What ended the `local-part`, for a value whose next character is not the
    /// `"@"`.
    ///
    /// **The at-sign is usually still there.** `dot_atom_text` stops at the
    /// first character `atext` does not admit and returns what it read, so
    /// `no[body]@example.com` arrives here positioned on the `[` with its `"@"`
    /// four characters further on. Blaming the stop on a missing at-sign says
    /// something the value contradicts — and says it as `mailbox_at_sign_missing`,
    /// where the character that really broke the reading is another entry's.
    /// So the stop is described rather than attributed to the thing the
    /// reader happened to be about to look for.
    ///
    /// **So the absence is checked before it is reported**, which is the whole
    /// correction: the old reading named a defect it had not looked for. When
    /// no `"@"` remains the entry is right and keeps its message — `<not-an-email>`
    /// really has none, and the `">"` the reading stopped at is the `angle-addr`
    /// closing legitimately rather than a character in the `local-part`.
    ///
    /// When one *does* remain, what stopped the reading is reported instead:
    ///
    /// - a character `atext` does not admit ended the `local-part`;
    /// - an `atext` character means `skip_cfws` consumed the whitespace between
    ///   two words. Outside an `angle-addr` that is a display-name beside a bare
    ///   `addr-spec` — `Someone a@example.com` — so what is missing is the `"<"`
    ///   the `name-addr` wants. Inside one there is no such reading available,
    ///   and the `"@"` is not where the production puts it.
    ///
    // cite(RFC 5322 § 3.4.1): "addr-spec = local-part "@" domain"
    // cite(RFC 5322 § 3.4): "mailbox = name-addr / addr-spec"
    fn local_part_stop(&self, in_angle_addr: bool) -> MailboxSyntaxDefect {
        // The question the entry asks, asked. An `"@"` inside a later comment or
        // quoted-string would answer it too generously, and the cost of that is
        // reporting the character the reading actually stopped at — which is
        // true of the value either way. The cost of not asking is a sentence
        // that is false.
        if !self.c[self.i..].contains(&'@') {
            return MailboxSyntaxDefect::AtSignMissing(self.peek());
        }
        match self.peek() {
            Some(c) if !is_atext(c) => MailboxSyntaxDefect::AtomCharacter {
                what: "local-part",
                character: c,
            },
            Some(c) if !in_angle_addr => MailboxSyntaxDefect::AngleAddrMissing(Some(c)),
            // Inside an `angle-addr` there is no display-name reading to offer,
            // and the at-sign is not the answer either: this arm is reached only
            // with one still in the value. What is true of `<a ice@example.com>`
            // is that the `local-part` finished -- at the CFWS `dot-atom` admits
            // around it, or at a `quoted-string`'s closing DQUOTE -- and a word
            // follows it where the production writes the `"@"`.
            Some(c) => MailboxSyntaxDefect::TrailingCharacter {
                character: c,
                after: "local-part",
            },
            // Unreachable: the value ending is the `@` being absent, which the
            // test above already answered. Written rather than asserted, for the
            // reason the two stops below are.
            None => MailboxSyntaxDefect::AtSignMissing(None),
        }
    }

    /// What stopped the `display-name`, for a `name-addr` whose next character
    /// is not the `"<"`.
    ///
    /// **The `angle-addr` is always still there.** `has_top_level_angle` is what
    /// chose this alternative of `mailbox`, and it found a `<` outside every
    /// quoted-string, comment and domain-literal; nothing between that test and
    /// here consumes one. So a reading that stops short of it has not found a
    /// mailbox with no `angle-addr` -- which is what the entry says in as many
    /// words -- it has found a character the `phrase` before the `angle-addr`
    /// cannot hold. `John Q. Public <jqp@example.com>` is the shape that makes
    /// this plain: an `obs-phrase`'s bare dot, with an angle-addr two words
    /// along that the finding used to deny.
    ///
    /// The character is always one `atext` refuses, because the loop that reads
    /// the phrase consumes every `atext`, every `quoted-string` and every
    /// `CFWS`, and stops only at what none of the three admits.
    ///
    /// The value running out is the one ending where the `<` really is absent.
    /// It cannot happen, and it is rendered rather than asserted for the reason
    /// the caller states: a parser that panics on its own invariant is worse
    /// than one that reports a sentence nobody reads.
    // cite(RFC 5322 § 3.2.5): "phrase = 1*word / obs-phrase"
    fn display_name_stop(&self) -> MailboxSyntaxDefect {
        match self.peek() {
            Some(character) => MailboxSyntaxDefect::AtomCharacter {
                what: "display-name",
                character,
            },
            None => MailboxSyntaxDefect::AngleAddrMissing(None),
        }
    }

    /// What stopped the `angle-addr`, for a value whose next character is not
    /// the closing `">"`.
    ///
    /// **The `">"` is usually still there**, and for the same reason the
    /// at-sign usually is: `dot_atom_text` stops at the first character `atext`
    /// does not admit and returns what it read, so `<alice@e\xample.com>`
    /// arrives here positioned on the backslash with its `>` eight characters
    /// further on. Calling the `angle-addr` never closed says something the
    /// value contradicts, under an entry whose title is exactly that sentence.
    ///
    /// **So the absence is checked before it is reported.** When no `">"`
    /// remains the entry is right and keeps its message. When one does, what
    /// stopped the reading is reported instead:
    ///
    /// - a character `atext` does not admit ended the `domain`, where the
    ///   domain was a `dot-atom` -- which `domain_was_an_atom` is asked for,
    ///   since a `domain-literal` is read against `dtext` and holds no atom to
    ///   name;
    /// - otherwise the `addr-spec` is complete and something follows it inside
    ///   the brackets: the `CFWS` a `dot-atom` admits around itself with a
    ///   second atom after it, or a literal with anything at all after it.
    ///
    // cite(RFC 5322 § 3.4): "angle-addr = [CFWS] "<" addr-spec ">" [CFWS] / obs-angle-addr"
    // cite(RFC 5322 § 3.4.1): "addr-spec = local-part "@" domain"
    fn angle_addr_stop(&self, domain_was_an_atom: bool) -> MailboxSyntaxDefect {
        // The question the entry asks, asked. A `>` inside a later comment or
        // quoted-string would answer it too generously, and the cost of that is
        // reporting the character the reading actually stopped at -- which is
        // true of the value either way. The cost of not asking is a title that
        // is false.
        if !self.c[self.i..].contains(&'>') {
            return MailboxSyntaxDefect::AngleAddrUnterminated(self.peek());
        }
        match self.peek() {
            Some(character) if domain_was_an_atom && !is_atext(character) => {
                MailboxSyntaxDefect::AtomCharacter {
                    what: "domain",
                    character,
                }
            }
            Some(character) => MailboxSyntaxDefect::TrailingCharacter {
                character,
                after: "addr-spec",
            },
            // Unreachable, as above: the value ending is the `>` being absent.
            None => MailboxSyntaxDefect::AngleAddrUnterminated(None),
        }
    }

    fn name_addr(&mut self) -> Result<Mailbox, MailboxSyntaxDefect> {
        self.skip_cfws()?;
        // The display-name is optional, so `<user@example.com>` is a whole
        // `name-addr` and the branch below is not entered for it.
        if self.peek() != Some('<') {
            self.display_name()?;
        }
        // The value cannot run out here — `has_top_level_angle` found a `<`
        // outside every quoted-string, comment and domain-literal, and nothing
        // above consumes one — but the ending is rendered rather than asserted,
        // because a parser that panics on its own invariant is worse than one
        // that reports a sentence nobody reads.
        if self.peek() != Some('<') {
            return Err(self.display_name_stop());
        }
        self.i += 1;

        let domain_name = self.addr_spec(true)?;

        if self.peek() != Some('>') {
            return Err(self.angle_addr_stop(domain_name.is_some()));
        }
        self.i += 1;
        self.skip_cfws()?;
        Ok(Mailbox { domain_name })
    }

    /// cite(RFC 5322 § 3.4): "display-name = phrase"
    /// cite(RFC 5322 § 3.2.5): "phrase = 1*word / obs-phrase"
    /// cite(RFC 5322 § 3.2.5): "word = atom / quoted-string"
    /// cite(RFC 5322 § 3.2.3): "atom = [CFWS] 1*atext [CFWS]"
    fn display_name(&mut self) -> Result<(), MailboxSyntaxDefect> {
        let mut saw_a_word = false;
        loop {
            self.skip_cfws()?;
            match self.peek() {
                Some('"') => {
                    self.quoted_string()?;
                    saw_a_word = true;
                }
                Some(c) if is_atext(c) => {
                    while matches!(self.peek(), Some(c) if is_atext(c)) {
                        self.i += 1;
                    }
                    saw_a_word = true;
                }
                _ => break,
            }
        }
        if !saw_a_word {
            return Err(MailboxSyntaxDefect::DisplayNameWordMissing(self.peek()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn ok(v: &str) -> Mailbox {
        match parse_mailbox(v) {
            Ok(m) => m,
            Err(MailboxDefect::ListSeparator) => panic!("{v:?} read as a mailbox-list"),
            Err(MailboxDefect::Syntax(e)) => panic!("{v:?} rejected: {}", e.message()),
        }
    }

    fn err(v: &str) -> String {
        match parse_mailbox(v) {
            Ok(_) => panic!("{v:?} accepted"),
            Err(MailboxDefect::ListSeparator) => "list separator".to_string(),
            Err(MailboxDefect::Syntax(e)) => e.message(),
        }
    }

    #[rstest]
    #[case("alice@example.com")]
    #[case("Alice <alice@example.com>")]
    #[case("<alice@example.com>")]
    #[case("\"Doe, John\" <john@example.com>")]
    #[case("\"a\\\"b\"@example.com")]
    #[case("alice@[192.0.2.1]")]
    #[case("alice+tag@example.com")]
    #[case("first.last@sub.example.com")]
    fn section_3_mailboxes_are_accepted(#[case] value: &str) {
        ok(value);
    }

    /// `dtext` admits `<`, so the pass that decides which of `mailbox`'s two
    /// alternatives this is has to step over a `domain-literal` as well as over
    /// the quoted and commented text. Without it this whole `addr-spec` reads as
    /// a display-name with an angle-addr after it.
    #[test]
    fn an_angle_bracket_inside_a_domain_literal_is_data() {
        assert_eq!(ok("alice@[a<b]").domain_name, None);
    }

    /// The comma is the whole premise of this module, so it is asserted as the
    /// distinct answer rather than as "some error".
    #[test]
    fn a_top_level_comma_is_a_mailbox_list_and_says_so() {
        assert_eq!(err("alice@example.com, bob@example.org"), "list separator");
        assert_eq!(
            err("Alice <alice@example.com>, bob@example.org"),
            "list separator"
        );
    }

    /// The second member's `<` is not the first member's. Read past the comma,
    /// it sent `alice@example.com` down the `name-addr` path, where its `@` was
    /// a character no display-name holds.
    #[rstest]
    #[case("alice@example.com, Bob <bob@example.org>")]
    #[case("alice@example.com, <bob@example.org>")]
    #[case("alice@example.com (Alice), \"Bob, Jr.\" <bob@example.org>")]
    fn a_list_whose_second_member_has_an_angle_addr_is_still_a_list(#[case] value: &str) {
        assert_eq!(err(value), "list separator");
    }

    /// A construct the dispatch cannot step over is the defect, wherever in
    /// the display-name it opens: read as an `addr-spec` instead, the value's
    /// first word became a local-part and the construct's opening character
    /// the finding.
    #[rstest]
    #[case(
        "Alice \"Bob <alice@example.com>",
        "a quoted-string is opened and never closed"
    )]
    #[case(
        "Alice (Bob <alice@example.com>",
        "a comment is opened and never closed"
    )]
    #[case(
        "\"Alice <alice@example.com>",
        "a quoted-string is opened and never closed"
    )]
    fn an_unclosed_construct_in_a_display_name_is_named(
        #[case] value: &str,
        #[case] expected: &str,
    ) {
        let message = err(value);
        assert!(message.contains(expected), "{value:?}: {message}");
    }

    /// A comma inside a `quoted-string` is data, and inside a `comment` too.
    /// Both are `mailbox`es, and a splitter that counted commas would cut each in
    /// half.
    #[test]
    fn a_quoted_or_commented_comma_is_not_a_separator() {
        ok("\"Doe, John\" <john@example.com>");
        ok("john@example.com (Doe, John)");
    }

    /// `CFWS` is why this is a parser. Every one of these is a conforming
    /// `mailbox` that a delimiter scan reports.
    #[rstest]
    #[case("alice@example.com (Alice)")]
    #[case("(who) alice@example.com")]
    #[case("Alice (the robot) <alice@example.com>")]
    #[case("alice (a (nested) comment) @ example.com")]
    fn comments_and_folding_whitespace_are_part_of_the_grammar(#[case] value: &str) {
        ok(value);
    }

    #[rstest]
    #[case("", "ends where the addr-spec has a local-part")]
    #[case("not-an-email", "ends where the addr-spec has its \"@\"")]
    // Neither of these is a local-part that *holds* the character named: the
    // production never began, so what the reading stopped on is what is said.
    #[case("@example.com", "'@' where the addr-spec has a local-part")]
    #[case("alice@", "ends where the addr-spec has a domain")]
    #[case(".alice@example.com", "'.' where the addr-spec has a local-part")]
    #[case(
        "alice.@example.com",
        "the local-part has a \".\" with no atext after it"
    )]
    #[case(
        "al..ice@example.com",
        "the local-part has a \".\" with no atext after it"
    )]
    #[case("alice@example.com.", "the domain has a \".\" with no atext after it")]
    #[case("Alice <alice@example.com", "ends where the angle-addr has its \">\"")]
    #[case("alice@example.com>", "'>' follows a complete mailbox")]
    // The angle-addr closes at the end of each of these, so what stopped the
    // reading is what is named. The first two are the domain's `dot-atom`
    // refusing an octet; the third is a domain-literal, which is read against
    // `dtext` and holds no atom to name, so what is true of it is that the
    // addr-spec finished and something follows it; the fourth is that same
    // sentence about a `dot-atom` domain whose CFWS has a second atom after it.
    #[case(
        "Alice <alice@e\\xample.com>",
        "the domain holds '\\', which no atext admits"
    )]
    #[case(
        "Alice <a@ice@example.com>",
        "the domain holds '@', which no atext admits"
    )]
    #[case("Alice <a@[192.0.2.1]x>", "'x' follows a complete addr-spec")]
    #[case("Alice <alice@exa mple.com>", "'m' follows a complete addr-spec")]
    #[case("a@b.com (unclosed", "a comment is opened and never closed")]
    #[case("\"unclosed@example.com", "a quoted-string is opened and never closed")]
    #[case("alice@[192.0.2.1", "a domain-literal is opened and never closed")]
    // An `obs-phrase`'s bare dot. The angle-addr is two words along, so the
    // finding used to deny an `<` the value carries; what the `phrase` cannot
    // hold is the dot.
    #[case(
        "John Q. Public <jqp@example.com>",
        "the display-name holds '.', which no atext admits"
    )]
    // A `group`, which RFC 9110's `From = mailbox` has no alternative for. The
    // `:` is what ends the local-part and the finding says so; it used to say
    // the at-sign was missing, from a value that plainly carries one.
    #[case(
        "Team: a@example.com;",
        "the local-part holds ':', which no atext admits"
    )]
    #[case("alice@exa mple.com", "'m' follows a complete mailbox")]
    // The four productions whose refusal nothing above reaches: `dtext`,
    // either half of a `quoted-pair`, and a display-name opened on something
    // that is no `word`. Each names a defect of its own, so each is worded
    // once and asserted here rather than trusted to the parse it shares.
    #[case("alice@[a\u{e9}b]", "a domain-literal holds 0xE9")]
    #[case(
        "a@example.com (x\\",
        "a comment ends on a backslash with nothing after it to quote"
    )]
    #[case(
        "\"a\\\u{e9}b\"@example.com",
        "a quoted-string quotes 0xE9, where quoted-pair admits only VCHAR and WSP"
    )]
    #[case(". <alice@example.com>", "'.' where the display-name has a word")]
    fn section_4_and_worse_is_refused(#[case] value: &str, #[case] expected: &str) {
        let e = err(value);
        assert!(e.contains(expected), "{value:?} was rejected as {e:?}");
    }

    /// **A value that carries its at-sign is never reported as missing one.**
    ///
    /// `dot_atom_text` returns what it read at the first character `atext` does
    /// not admit, so every value here arrived at the `"@"` test positioned on
    /// something else while its at-sign sat further along. Each used to be
    /// reported as `mailbox_at_sign_missing` — `warn`, and a sentence the value
    /// contradicts — instead of the `error` the character that really ended the
    /// reading carries. The shapes are the ones a probe run against a local sink
    /// actually produced, not invented ones.
    ///
    /// The last two are the pair that keeps `AtSignMissing` honest: a value that
    /// really has no at-sign, and one where the reading has nowhere better to go.
    #[rstest]
    #[case(
        "no[body]@example.com",
        "the local-part holds '[', which no atext admits"
    )]
    #[case(
        "user\"quoted\"@example.com",
        "the local-part holds '\"', which no atext admits"
    )]
    #[case(
        "user,other@example.com",
        "the local-part holds ',', which no atext admits"
    )]
    #[case(
        "user;x@example.com",
        "the local-part holds ';', which no atext admits"
    )]
    // Not a counter-example to the name: `\x40` is the TEXT of an escape and
    // the value holds no at-sign at all, so this is the entry saying something
    // true. It sits here because it is the shape most likely to be mistaken for
    // one of the rows above.
    #[case("user\\x40example.com", "'\\' where the addr-spec has its \"@\"")]
    #[case(
        "Someone a@example.com",
        "'a' where the mailbox has the \"<\" of its angle-addr"
    )]
    #[case("nobody", "the value ends where the addr-spec has its \"@\"")]
    // Inside an `angle-addr` the at-sign was the last reading available and the
    // value carries one anyway. What is true is that the local-part finished at
    // the CFWS a `dot-atom` admits around it, and a word follows.
    #[case("<Someone a@example.com>", "'a' follows a complete local-part")]
    fn an_at_sign_that_is_present_is_not_reported_missing(
        #[case] value: &str,
        #[case] expected: &str,
    ) {
        let e = err(value);
        assert!(e.contains(expected), "{value:?} was rejected as {e:?}");
    }

    /// **A production that never began is not one that holds a character.**
    ///
    /// `local-part` and `domain` are each an alternation of two forms, and
    /// entering one of them on any character at all meant a value positioned on
    /// neither still read as a `dot-atom` — an empty one, whose first `1*atext`
    /// run stopped on the very character that was supposed to follow it. So
    /// `@example.com` was reported as a local-part *holding* the at-sign that
    /// delimits it, under `mailbox_atom_character_forbidden`, while
    /// `mailbox_local_part_missing` — the entry whose sentence is the true one
    /// — could not be reached by the shape that most plainly deserves it.
    ///
    /// The arms are entered on a character that can begin them now, so a value
    /// that has neither says so and names what it stopped on. The last two rows
    /// keep the pair honest: a value that really does run out, and one whose
    /// production began and then met a character `atext` excludes, which is
    /// still the entry it always was.
    #[rstest]
    #[case("@example.com", "'@' where the addr-spec has a local-part")]
    #[case("<@example.com>", "'@' where the addr-spec has a local-part")]
    #[case(".a@b.com", "'.' where the addr-spec has a local-part")]
    #[case("a@@example.com", "'@' where the addr-spec has a domain")]
    #[case("a@,b.com", "',' where the addr-spec has a domain")]
    #[case("a@.b.com", "'.' where the addr-spec has a domain")]
    #[case(
        "(only-a-comment)",
        "the value ends where the addr-spec has a local-part"
    )]
    #[case("a@", "the value ends where the addr-spec has a domain")]
    #[case(
        "no[body]@example.com",
        "the local-part holds '[', which no atext admits"
    )]
    fn a_production_that_never_began_is_not_one_that_holds_a_character(
        #[case] value: &str,
        #[case] expected: &str,
    ) {
        let e = err(value);
        assert!(e.contains(expected), "{value:?} was rejected as {e:?}");
    }

    /// An octet a US-ASCII grammar has no room for is named as an octet, not
    /// folded into "not valid UTF-8" — and the two places it is *not* a defect
    /// are the two the document writes as octet ranges stopping at %x7E.
    /// The pass that picks `mailbox`'s alternative walks with the same three
    /// parsers the real one does, and discards their errors. So a value whose
    /// quoted-string is defective *before* an otherwise well-formed angle-addr
    /// is read as an `addr-spec` — and the finding still names the defect, at
    /// the production that holds it.
    #[test]
    fn a_defective_construct_before_the_angle_bracket_still_names_itself() {
        assert!(err("\"alic\u{e9}\" <a@example.com>").contains("no qtext admits"));
        assert!(err("(caf\u{e9}) <a@example.com>").contains("no ctext admits"));
    }

    #[test]
    fn obs_text_is_named_at_the_production_that_excludes_it() {
        assert!(err("alic\u{e9}@example.com").contains("0xE9"));
        assert!(err("\"alic\u{e9}\"@example.com").contains("0xE9"));
        assert!(err("a@example.com (caf\u{e9})").contains("0xE9"));
    }

    /// The `domain` alternative the caller has to tell apart, because only one
    /// of the two has a host-name syntax behind it.
    #[test]
    fn only_a_dot_atom_domain_comes_back() {
        assert_eq!(
            ok("a@example.com").domain_name.as_deref(),
            Some("example.com")
        );
        assert_eq!(ok("a@[192.0.2.1]").domain_name, None);
        assert_eq!(
            ok("Alice <a@ex.example> (x)").domain_name.as_deref(),
            Some("ex.example")
        );
    }

    /// HTAB is `WSP`, so it is `FWS` and admitted wherever the grammar prints
    /// one — a check that refuses every non-visible octet reports a conforming
    /// value.
    #[test]
    fn htab_is_folding_whitespace() {
        ok("Alice\t<alice@example.com>");
    }
}
