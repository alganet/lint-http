// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! The `quoted-string` production: whether a value is one, and what is inside it.
//!
//! **One walk, exposed three ways.** [`quoted_string_interior_chars`] is the
//! walk — it yields the octet each `quoted-pair` stands for and stops at the
//! first defect. [`validate_quoted_string`] asks it only whether it finished;
//! [`unescape_quoted_string`] keeps what it produced. A test here holds the
//! three to that agreement, because they were once three walks.
//!
//! [`QuotedStringDefect`] is why the walk reports rather than returns a bool:
//! six distinct ways the production fails, each carrying the sentence that
//! makes it one, and a `message` that renders the finding. It is the model the
//! other typed defect enums in this tree follow, and
//! [`check_quoted_string`]/[`validate_quoted_string`] are that model's two
//! faces: the type, and the type rendered.
//!
//! **This module owns the escape rule, and the list splitters deliberately do
//! not.** `quoted-pair` is defined as part of `quoted-string` and nowhere else,
//! so outside one a backslash is an ordinary octet. The splitters in
//! `helpers::headers` track quote parity themselves and do not honour a
//! top-level escape — not duplication but the two productions disagreeing, and
//! honouring it out there once let a stray backslash swallow every later member.

use crate::helpers::shown::shown_in_finding;

/// The index of the DQUOTE that closes the `quoted-string` starting at `s[0]`,
/// or `None` when nothing closes it.
///
/// Grammars that put a `quoted-string` in the middle of a construct --
/// `expectation`'s value with `parameters` behind it, `Warning`'s `warn-text`
/// with a `warn-date` behind it -- have to know where the construct ends before
/// they can look at what follows. [`validate_quoted_string`] judges a slice
/// someone else has already cut, which is the question after this one.
///
/// The escape rule is the splitters' and [`quoting_is_balanced`](crate::helpers::list::quoting_is_balanced)'s: a backslash
/// inside the string suppresses the next octet. Both call sites had transcribed
/// this loop by hand, identically, which is two copies of a decision that has to
/// agree with three other functions in this file.
///
/// Returns `None` when `s` does not open with a DQUOTE either -- there is no
/// `quoted-string` to find the end of.
///
/// cite(RFC 9110 § 5.6.4): "quoted-string  = DQUOTE *( qdtext / quoted-pair ) DQUOTE"
/// cite(RFC 9110 § 5.6.4): "quoted-pair    = "\" ( HTAB / SP / VCHAR / obs-text )"
pub fn quoted_string_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'"') {
        return None;
    }
    let mut i = 1usize;
    let mut prev_backslash = false;
    while i < bytes.len() {
        let b = bytes[i];
        if prev_backslash {
            prev_backslash = false;
        } else if b == b'\\' {
            prev_backslash = true;
        } else if b == b'"' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// The first character of a value that opens a whole `quoted-string` later
/// than its start, or `None` when it opens one at once or holds none.
///
/// **A value that does not begin with a DQUOTE can still carry a whole
/// `quoted-string`.** `x"t"` and `h":443"` carry both delimiters and what
/// they enclose with something written before them, and a reader whose
/// grammar admits only the `quoted-string` there answered both as missing a
/// DQUOTE. What derives from nothing is the text before the opening one, so
/// the finding is its first character, the mirror of a `quoted-string` closed
/// before the value ends. The `quoted-string` is found the way
/// [`quoted_string_end`] finds one, escapes and all; a DQUOTE nothing closes
/// encloses nothing, and the value is missing its delimiter after all.
// cite(RFC 9110 § 5.6.4): "quoted-string  = DQUOTE *( qdtext / quoted-pair ) DQUOTE"
pub fn quoted_string_opened_late(s: &str) -> Option<char> {
    let first = s.chars().next().filter(|&c| c != '"')?;
    let open = s.find('"')?;
    quoted_string_end(&s[open..])?;
    Some(first)
}

/// The `*( qdtext / quoted-pair )` between a `quoted-string`'s two DQUOTEs,
/// with nothing inside it examined.
///
/// The five paragraphs that used to stand above this line described
/// [`validate_quoted_string`] — its two octet sets, its `chars`-not-`as_bytes`
/// walk — and were separated from it by two other items, so `rustdoc` published
/// them against a function that strips two characters and reads none. They now
/// live on [`quoted_string_interior_chars`], which is where that walk went.
///
/// A lone DQUOTE strips its prefix and then has no suffix left to strip, so the
/// one-character string is `None` rather than an empty interior — which is the
/// distinction the production draws, `DQUOTE DQUOTE` being the shortest value it
/// generates. [`validate_quoted_string`] and [`unescape_quoted_string`] both ask
/// this rather than each slicing the ends off, because "is this quoted at all"
/// has to be one answer for the pair of them.
///
/// **A backslash escapes the octet after it, and the DQUOTE this function strips
/// is an octet.** `quoted-pair = "\" ( HTAB / SP / VCHAR / obs-text )` admits a
/// DQUOTE, so `"a\"` is a string whose only closing quote was escaped — it never
/// closes, and the interior it pretends to hand back (`a\`) ends in a backslash
/// that was never dangling. Reading that backslash as a trailing escape reported
/// a valid `quoted-pair` as a malformed one and let the real defect, the missing
/// delimiter, go unnamed. An even run of trailing backslashes pairs them up and
/// leaves the final DQUOTE a genuine delimiter; an odd run means the last
/// backslash escaped it, and the value is `NotQuoted` rather than an interior.
// cite(RFC 9110 § 5.6.4): "quoted-string  = DQUOTE *( qdtext / quoted-pair ) DQUOTE"
// cite(RFC 9110 § 5.6.4): "quoted-pair    = "\" ( HTAB / SP / VCHAR / obs-text )"
pub fn quoted_string_interior(val: &str) -> Option<&str> {
    let inner = val.strip_prefix('"')?.strip_suffix('"')?;
    let trailing = inner.bytes().rev().take_while(|&b| b == b'\\').count();
    if trailing % 2 == 1 {
        return None;
    }
    Some(inner)
}

/// What a `quoted-string` can fail to be.
///
/// Data rather than a sentence for the same reason [`WordDefect`](crate::helpers::word::WordDefect) is: the two
/// functions that read this interior word their failures against the whole
/// value, and the walk sees only the inside of it.
///
/// [`NotQuoted`](Self::NotQuoted) is the one variant the walk never yields,
/// because it is the answer to the question asked before the walk — whether
/// there is an interior at all. It lives here rather than beside the walk so
/// that [`check_quoted_string`] can say *everything* this production fails at
/// with one type; while it was a bare `String` in
/// [`validate_quoted_string`]'s body, a caller wanting the typed answer got the
/// four it could name and a sentence for the fifth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotedStringDefect {
    /// Not a `quoted-string` at all: no opening DQUOTE, or nothing closing it.
    /// The production is its two DQUOTEs and what they enclose, so a value
    /// missing one of them has no interior to examine rather than a bad one.
    NotQuoted,
    /// An octet after a backslash that `quoted-pair` does not admit. A backslash
    /// does not make anything quotable: the escaped octet has its own set, and
    /// it is not `qdtext`'s.
    BadQuotedPair,
    /// A DQUOTE inside the interior that no backslash introduced. The interior
    /// runs between the production's two DQUOTEs, so a third one closes the
    /// value early and what follows derives from nothing.
    UnescapedQuote,
    /// A control octet `qdtext` excludes. HTAB is not one of them — it is in
    /// both alphabets.
    ControlCharacter,
    /// A backslash with nothing after it. `quoted-pair` is two octets.
    TrailingEscape,
    /// A whole `quoted-string`, closed before the value ends, with this
    /// character after its closing DQUOTE. Both delimiters are there, so it is
    /// not [`NotQuoted`](Self::NotQuoted).
    TrailingCharacter(char),
}

impl QuotedStringDefect {
    /// The finding, worded against the whole `quoted-string` rather than against
    /// the interior the walk was given — which is what every caller embedding
    /// this in its own message expects to read.
    pub fn message(self, val: &str) -> String {
        // Escaped, always. Three of the four defects below are *about* an octet
        // that would corrupt the sentence carrying it — a control character, a
        // lone backslash, an unescaped DQUOTE — so a message that pasted the
        // value in raw put the thing it was reporting into its own text, where a
        // reader saw a truncated line or an escape nobody wrote. The fourth is
        // no different: `qdtext` admits HTAB and `obs-text`.
        let shown = shown_in_finding(val);
        match self {
            Self::NotQuoted => format!("Quoted-string not properly quoted: '{}'", shown),
            Self::BadQuotedPair => {
                format!("Invalid quoted-pair in quoted-string: '{}'", shown)
            }
            Self::UnescapedQuote => format!("Unescaped quote in quoted-string: '{}'", shown),
            Self::ControlCharacter => format!("Control character in quoted-string: '{}'", shown),
            Self::TrailingEscape => {
                format!("Quoted-string ends with escape character: '{}'", shown)
            }
            Self::TrailingCharacter(c) => format!(
                "{} follows the DQUOTE that closes the quoted-string: '{}'",
                crate::helpers::shown::describe_char(c),
                shown
            ),
        }
    }
}

/// The one walk over a `quoted-string`'s interior, yielding each character of
/// the value it stands for.
///
/// **This pair used to be two walks and the cost was visible from outside.**
/// [`validate_quoted_string`] measured the interior and [`unescape_quoted_string`]
/// called it and then measured the interior again to substitute, so every caller
/// that wanted the content paid for two passes and the second one needed an
/// `expect` to throw away an `Err` the first had already ruled out. Two owners
/// for one production is also how they drift: a `quoted-pair` fix had to be made
/// in both, in lockstep, and nothing but attention held them together.
///
/// The walk is over `chars` and not over `as_bytes`, and the difference is the
/// whole of `obs-text`. A caller reading a value through
/// [`combined_field_value_as_written`](crate::helpers::headers::combined_field_value_as_written) holds one `char` per octet, so %xE9 in it
/// is `U+00E9` — which `as_bytes` re-encodes as the *two* octets %xC3 %xA9, a
/// pair the sender did not write. `to_str` callers cannot tell the two walks
/// apart, because that reader admits no octet at or above %x80 at all.
///
/// The two octet sets are worth reading side by side, because the difference
/// between them is the whole of this function. `qdtext` is what may appear bare;
/// `quoted-pair` is what may appear after a backslash. HTAB and `obs-text` are in
/// both — HTTP is not Structured Fields, and the same-looking helper in
/// `structured_fields.rs` is right to reject exactly what this one accepts.
///
/// Substitution is unconditional and there is no escape table here, nor should
/// there ever be: the sentence is about the octet *following* the backslash and
/// not about any interpretation of it, so `\n` in a `quoted-string` is the
/// letter n.
///
/// The iterator stops at the first defect, which is what makes a caller
/// collecting it and a caller draining it report the same thing.
///
/// **It yields the character and not `(char, was_escaped)`**, which is what the
/// handover asking for this scanner specified. Nothing in the tree distinguishes
/// an octet a backslash introduced from the same octet written bare, and neither
/// does the production: a `quoted-pair` *is* the octet after the backslash, by
/// the recipient sentence below. The two functions here differ in whether they
/// keep the character, not in whether they know how it got there, so a flag no
/// caller reads would be a second answer to a question nobody asks. It goes in
/// when a caller needs it, like every other shared answer in this module.
///
// cite(RFC 9110 § 5.6.4): "quoted-string  = DQUOTE *( qdtext / quoted-pair ) DQUOTE"
// cite(RFC 9110 § 5.6.4): "qdtext         = HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text"
// cite(RFC 9110 § 5.6.4): "quoted-pair    = "\" ( HTAB / SP / VCHAR / obs-text )"
// cite(RFC 9110 § 5.6.4): "Recipients that process the value of a quoted-string MUST handle a quoted-pair as if it were replaced by the octet following the backslash."
pub fn quoted_string_interior_chars(inner: &str) -> QuotedStringChars<'_> {
    QuotedStringChars {
        chars: inner.chars(),
        stopped: false,
    }
}

/// [`quoted_string_interior_chars`]'s iterator.
pub struct QuotedStringChars<'a> {
    chars: std::str::Chars<'a>,
    stopped: bool,
}

impl Iterator for QuotedStringChars<'_> {
    type Item = Result<char, QuotedStringDefect>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.stopped {
            return None;
        }
        let c = self.chars.next()?;

        if c == '\\' {
            let Some(escaped) = self.chars.next() else {
                self.stopped = true;
                return Some(Err(QuotedStringDefect::TrailingEscape));
            };
            if !(escaped == '\t' || ('\u{20}'..='\u{7e}').contains(&escaped) || escaped >= '\u{80}')
            {
                self.stopped = true;
                return Some(Err(QuotedStringDefect::BadQuotedPair));
            }
            return Some(Ok(escaped));
        }
        if c == '"' {
            self.stopped = true;
            return Some(Err(QuotedStringDefect::UnescapedQuote));
        }
        if (c < '\u{20}' && c != '\t') || c == '\u{7f}' {
            self.stopped = true;
            return Some(Err(QuotedStringDefect::ControlCharacter));
        }
        Some(Ok(c))
    }
}

/// Whether the value is a well-formed `quoted-string`, with nothing kept.
///
/// The walk is [`quoted_string_interior_chars`]'s and is run once; a caller that
/// also wants the content asks [`unescape_quoted_string`] instead of asking
/// both.
///
/// **The `String` is a convenience and not the only way to reach the answer.**
/// The defect is [`QuotedStringDefect`] and [`check_quoted_string`] is where it
/// comes from; this function is that answer rendered. A caller that wants to
/// word the finding in its own field's terms — the way `Alt-Svc`'s parameter
/// reader words `WordDefect` — asks the typed one and matches the variant.
/// Most of the thirty-odd callers today embed this sentence in its own, so the
/// flattening costs them nothing.
pub fn validate_quoted_string(val: &str) -> Result<(), String> {
    check_quoted_string(val).map_err(|defect| defect.message(val))
}

/// Whether the value is a well-formed `quoted-string`, answered as a
/// [`QuotedStringDefect`] rather than as a sentence.
///
/// This is [`validate_quoted_string`] before it renders, and the two cannot
/// disagree because that one is this one plus [`QuotedStringDefect::message`].
/// A caller that puts the failure inside a finding of its own — auth-params
/// name the parameter the bad value belonged to — carries the variant to where
/// its own message is built instead of carrying a `String` it would have to
/// splice.
pub fn check_quoted_string(val: &str) -> Result<(), QuotedStringDefect> {
    let inner = closed_interior(val)?;
    for step in quoted_string_interior_chars(inner) {
        step?;
    }
    Ok(())
}

/// Check whether a quoted-string's unescaped inner content, after trimming,
/// is empty. Returns `Ok(true)` if the inner content is empty after trimming,
/// `Ok(false)` if it contains any non-whitespace character, or the
/// [`QuotedStringDefect`] that stopped the walk. This is useful for treating
/// quoted-empty values (e.g., `""` or `"   "`) as empty for presence checks.
///
/// **The `Err` is the defect and not a sentence**, for the reason
/// [`unescape_quoted_string`] gives: a caller reporting through the catalogue
/// answers with the `quoted_string_*` def the variant maps to, and one that
/// wants the prose asks [`QuotedStringDefect::message`] for it. This wrapper
/// used to render on the way out, which put a rendered `String` between the
/// only reporter and the four defects the production has.
///
/// **The trim is `OWS` and the choice is a reading of `qdtext`.** A
/// `quoted-string` admits `obs-text` between its quotes, so `"%xA0"` holds a
/// character the production generates and is *not* an empty value; `SP` and
/// `HTAB` are the only whitespace this question can have meant. A Unicode-aware
/// trim answered that `"%xA0"` and `""` are the same value, which is the
/// difference between a parameter that names nothing and one that names an
/// octet.
///
/// The empty verdict itself belongs to no def: a `quoted-string` holding
/// nothing derives from § 5.6.4 exactly as written, so what an empty one means
/// is the *field's* question and each caller answers it. That is the same line
/// drawn between `charset=`, a parameter value that does not exist and
/// `content_type_valid`'s finding, and `charset=""`, a well-formed pair of
/// DQUOTEs around no name and `charset_registered`'s.
pub fn quoted_string_inner_trimmed_is_empty(val: &str) -> Result<bool, QuotedStringDefect> {
    // Reuse `unescape_quoted_string` to perform unescaping and validation
    unescape_quoted_string(val).map(|s| crate::helpers::headers::trim_ows(&s).is_empty())
}

/// Unescape a well-formed HTTP `quoted-string` value and return its inner contents.
/// - Input must include surrounding DQUOTE characters (e.g., `"a\"b"`).
/// - Returns `Ok(inner_string)`, or the [`QuotedStringDefect`] that stopped the
///   walk.
///
/// **One pass.** This used to call [`validate_quoted_string`] and then walk the
/// interior a second time to substitute, which is two readings of one production
/// and needed an `expect` to discard an `Err` the first reading had already ruled
/// out. Both functions now drain [`quoted_string_interior_chars`], which measures
/// and substitutes in the same step, so the pair cannot disagree and neither pays
/// for the other.
///
/// **The `Err` is the defect and not a sentence**, which is the same shape
/// [`check_quoted_string`] has and the opposite of what this returned while
/// thirty callers spliced its prose into their own. Rendering it is
/// [`QuotedStringDefect::message`] at the call site — one method, and the value
/// it words the finding against is the one the caller was reading. What the
/// change buys is that the four defects this production has are *nameable* by a
/// caller: a rule reporting through the catalogue answers with the
/// `quoted_string_*` def the variant maps to instead of one id for every way a
/// value failed to be quoted.
pub fn unescape_quoted_string(val: &str) -> Result<String, QuotedStringDefect> {
    let inner = closed_interior(val)?;
    let mut out = String::with_capacity(inner.len());
    for step in quoted_string_interior_chars(inner) {
        out.push(step?);
    }
    Ok(out)
}

/// Why a value [`quoted_string_interior`] found no interior in is not a
/// `quoted-string`.
///
/// **A DQUOTE before the end can have closed it.** `"x"y` is a whole
/// `quoted-string` with `y` after it, and answering
/// [`NotQuoted`](QuotedStringDefect::NotQuoted) told its sender that a
/// delimiter was missing from a value carrying both. So the end is found the
/// way [`quoted_string_end`] finds it, escapes and all, and what follows it is
/// the defect; a defect inside the string comes earlier in the value and is
/// answered first. With no closing DQUOTE at all, or no DQUOTE to open one,
/// nothing closed and the value is `NotQuoted`.
///
/// A value that does end in an unescaped DQUOTE reaches this only when
/// [`closed_interior`] found whitespace after an earlier one; otherwise that
/// final DQUOTE is read as the closing one, so a DQUOTE before it is inside
/// the string and the walk names it
/// [`UnescapedQuote`](QuotedStringDefect::UnescapedQuote).
fn no_interior(val: &str) -> QuotedStringDefect {
    let Some(end) = quoted_string_end(val) else {
        return QuotedStringDefect::NotQuoted;
    };
    if let Some(Err(defect)) = quoted_string_interior_chars(&val[1..end]).find(Result::is_err) {
        return defect;
    }
    match val[end + 1..].chars().next() {
        Some(c) => QuotedStringDefect::TrailingCharacter(c),
        None => QuotedStringDefect::NotQuoted,
    }
}

/// The interior of a value that is one whole `quoted-string`, or why it is
/// not: [`quoted_string_interior`] when the value's final DQUOTE closes it,
/// and [`no_interior`]'s answer otherwise.
///
/// **A DQUOTE followed by whitespace closed the string, whatever the value
/// ends in.** `realm="a" charset="UTF-8"` is two parameters with their comma
/// left out, and reading its final DQUOTE as the close put the space and the
/// second parameter inside the first: an unescaped DQUOTE, whose sender was
/// told to escape it into a realm of `a" charset="UTF-8`. The same value with
/// `charset=UTF-8` was already read as a space after the close, so the
/// reading of one parameter turned on the spelling of the next. Whitespace is
/// where a separator went missing, and the close before it is the one every
/// recipient reads; `"a"b"`, with nothing between the two, keeps its final
/// DQUOTE as the close.
fn closed_interior(val: &str) -> Result<&str, QuotedStringDefect> {
    let space_after_close = quoted_string_end(val)
        .is_some_and(|end| matches!(val.as_bytes().get(end + 1), Some(b' ' | b'\t')));
    match quoted_string_interior(val) {
        Some(inner) if !space_after_close => Ok(inner),
        _ => Err(no_interior(val)),
    }
}

/// `value` written as a `quoted-string`: wrapped in DQUOTEs, with each DQUOTE
/// and backslash in it escaped as a `quoted-pair`; `None` when it holds a
/// character neither `qdtext` nor a `quoted-pair` admits (a control other than
/// HTAB, or DEL), which no quoting can carry.
///
/// The repair a finding offers for a value whose bare form refuses a
/// character the quoted form admits, as a SP in a token.
// cite(RFC 9110 § 5.6.4): "qdtext         = HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text"
// cite(RFC 9110 § 5.6.4): "quoted-pair    = "\" ( HTAB / SP / VCHAR / obs-text )"
pub fn as_quoted_string(value: &str) -> Option<String> {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\t' | ' '..='~' | '\u{80}'..='\u{ff}' => out.push(c),
            _ => return None,
        }
    }
    out.push('"');
    Some(out)
}

/// `value` spelled so that RFC 9110's escape reads every backslash inside a
/// quoted-string as the octet it is, or `None` when no quoted-string in it
/// holds one.
///
/// **RFC 2616's grammar has two derivations where RFC 9110's has one.** Its
/// `qdtext` is any `TEXT` but the DQUOTE, which admits the backslash, and its
/// `quoted-pair` starts with one, so `"C:\tmp\"` derives with the last
/// backslash as `qdtext` and the DQUOTE after it as the delimiter. RFC 2068's
/// ABNF has no `quoted-pair` inside the production at all, only prose allowing
/// one. RFC 9110 § 5.6.4 took the backslash out of `qdtext`, and every reader
/// in this module holds that escape — so for a field written in either older
/// notation, a value they refuse may be one its own grammar derives.
///
/// Spelled rather than walked: inside a quoted-string each backslash is
/// doubled, a `quoted-pair` standing for itself, and every DQUOTE is a
/// delimiter because no backslash before it escapes anything. The readers
/// that already hold the escape then read the other derivation without a mode
/// of their own. The result is a value to *judge*, never one to quote in a
/// finding, since its backslashes are not the sender's.
// cite(RFC 2616 § 2.2): "quoted-string  = ( <"> *(qdtext | quoted-pair ) <"> )"
// (Its `qdtext` line, any `TEXT` except the DQUOTE, writes that DQUOTE unpaired
// and cannot be quoted here; `TEXT` is what admits the backslash.)
// cite(RFC 2616 § 2.2): "TEXT           = <any OCTET except CTLs, but including LWS>"
// cite(RFC 2068 § 2.2): "quoted-string  = ( <"> *(qdtext) <"> )"
pub fn backslashes_as_qdtext(value: &str) -> Option<String> {
    let mut out = String::with_capacity(value.len() + 4);
    let mut in_quote = false;
    let mut doubled = false;
    for c in value.chars() {
        match c {
            '"' => in_quote = !in_quote,
            '\\' if in_quote => {
                out.push('\\');
                doubled = true;
            }
            _ => {}
        }
        out.push(c);
    }
    doubled.then_some(out)
}

/// The most mixed spellings [`mixed_backslash_spellings`] writes. A value
/// with more backslashes before a DQUOTE or a backslash than this admits is
/// read by the first spellings only, which loses a withdrawal and never makes
/// a finding.
const MIXED_SPELLINGS: usize = 64;

/// `value` spelled in RFC 9110's escape for each way RFC 2616 derives it with
/// some of its backslashes inside a quoted-string as `qdtext` and the rest as
/// a `quoted-pair`, up to [`MIXED_SPELLINGS`].
///
/// **Only a backslash before a DQUOTE or another backslash has two readings
/// that differ.** Before any other octet the backslash and its octet are the
/// same two characters either way, and the string ends where it ended; before
/// a DQUOTE one reading escapes the quote and the other closes the string on
/// it, and before a backslash one reading pairs the two and the other leaves
/// the second to pair with what follows. So the spellings branch there alone:
/// a backslash read as `qdtext` is doubled, one read as an escape is kept with
/// its octet.
fn mixed_backslash_spellings(value: &str) -> Vec<String> {
    fn walk(rest: &[char], in_quote: bool, out: &mut String, found: &mut Vec<String>) {
        if found.len() >= MIXED_SPELLINGS {
            return;
        }
        let Some((&c, tail)) = rest.split_first() else {
            found.push(out.clone());
            return;
        };
        let len = out.len();
        match (c, tail.first()) {
            ('\\', Some(&next)) if in_quote && (next == '"' || next == '\\') => {
                out.push('\\');
                out.push(next);
                walk(&tail[1..], in_quote, out, found);
                out.truncate(len);
                out.push_str("\\\\");
                walk(tail, in_quote, out, found);
            }
            ('\\', Some(&next)) if in_quote => {
                out.push('\\');
                out.push(next);
                walk(&tail[1..], in_quote, out, found);
            }
            ('"', _) => {
                out.push('"');
                walk(tail, !in_quote, out, found);
            }
            _ => {
                out.push(c);
                walk(tail, in_quote, out, found);
            }
        }
        out.truncate(len);
    }
    let chars: Vec<char> = value.chars().collect();
    let mut found = Vec::new();
    walk(
        &chars,
        false,
        &mut String::with_capacity(value.len() + 8),
        &mut found,
    );
    found
}

/// Every reading of `value` RFC 2616 admits besides RFC 9110's, spelled in
/// RFC 9110's escape: [`backslashes_as_qdtext`]'s, and the mixed ones, without
/// repeats. Empty where no backslash inside a quoted-string has two readings.
pub fn other_backslash_readings(value: &str) -> Vec<String> {
    let mut readings: Vec<String> = Vec::new();
    for other in backslashes_as_qdtext(value)
        .into_iter()
        .chain(mixed_backslash_spellings(value))
    {
        if other != value && !readings.contains(&other) {
            readings.push(other);
        }
    }
    readings
}

/// What `judge` finds in a value written in RFC 2616's or RFC 2068's
/// notation: its findings under RFC 9110's escape, or none where any
/// derivation RFC 2616 admits draws none.
///
/// **Any derivation is the value deriving**, so a clean other reading
/// withdraws every finding of the first: they were about a production the
/// field is not written in. A value defective under all keeps the first
/// reading's findings, because § 5.6.4's escape is the one a recipient applies
/// today and another reading's findings would quote a value the sender did
/// not write. The readings are [`backslashes_as_qdtext`]'s, every backslash as
/// `qdtext`, and the mixed ones: `filename="a\"b\"` escapes its first quote
/// and closes on its second, a derivation neither single spelling reads.
pub fn judged_with_backslash_as_qdtext<T>(value: &str, judge: impl Fn(&str) -> Vec<T>) -> Vec<T> {
    let found = judge(value);
    if found.is_empty() {
        return found;
    }
    let derives = other_backslash_readings(value)
        .iter()
        .any(|other| judge(other).is_empty());
    if derives {
        Vec::new()
    } else {
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A value quoted for a repair: SP and obs-text stand as written, DQUOTE
    /// and the backslash are escaped, and a control no quoting carries is
    /// refused.
    #[rstest::rstest]
    #[case("Bitbucket.org HTTP", Some("\"Bitbucket.org HTTP\""))]
    #[case("a\"b\\c", Some("\"a\\\"b\\\\c\""))]
    #[case("b\u{a0}c\td", Some("\"b\u{a0}c\td\""))]
    #[case("a\u{1}b", None)]
    #[case("a\u{7f}", None)]
    fn a_value_is_quoted_where_quoting_can_carry_it(
        #[case] value: &str,
        #[case] expected: Option<&str>,
    ) {
        assert_eq!(as_quoted_string(value).as_deref(), expected, "{value:?}");
    }

    /// A value is judged clean where any derivation RFC 2616 admits reads it:
    /// every backslash escaping, every one `qdtext`, or a mix, which
    /// `"a\"b\"` alone needs. A string no reading closes keeps its finding.
    #[rstest::rstest]
    #[case::escapes_alone(r#""a\"b""#, true)]
    #[case::qdtext_alone(r#""C:\tmp\""#, true)]
    #[case::an_escape_then_a_backslash_before_the_close(r#""a\"b\""#, true)]
    #[case::a_pair_then_a_backslash_before_the_close(r#""a\\b\""#, true)]
    #[case::no_reading_closes_it(r#""a\"b"#, false)]
    fn a_value_derives_where_any_reading_of_its_backslashes_does(
        #[case] value: &str,
        #[case] derives: bool,
    ) {
        let judged = judged_with_backslash_as_qdtext(value, |v| {
            check_quoted_string(v).err().into_iter().collect::<Vec<_>>()
        });
        assert_eq!(judged.is_empty(), derives, "{value:?}: {judged:?}");
    }

    /// The mixed spellings branch at a backslash before a DQUOTE or a
    /// backslash inside a quoted-string, and nowhere else: once the first is
    /// read as `qdtext` its quote closes the string, and the second backslash
    /// is outside one.
    #[test]
    fn the_mixed_spellings_branch_where_the_readings_differ() {
        assert_eq!(
            mixed_backslash_spellings(r#"x="a\"b\""#),
            vec![
                r#"x="a\"b\""#.to_string(),
                r#"x="a\"b\\""#.to_string(),
                r#"x="a\\"b\""#.to_string(),
            ]
        );
        assert_eq!(
            mixed_backslash_spellings(r#"x="a\b""#),
            vec![r#"x="a\b""#.to_string()]
        );
    }

    /// The backslash before a closing DQUOTE closes the string in the second
    /// spelling, and one outside a quoted-string is left as the sender wrote it.
    #[rstest::rstest]
    #[case::closing_quote_after_a_backslash(r#"x="C:\tmp\""#, Some(r#"x="C:\\tmp\\""#))]
    #[case::the_next_parameter_is_its_own(r#"x="a\", y="b""#, Some(r#"x="a\\", y="b""#))]
    #[case::an_escaped_quote_ends_the_string(r#"x="a\"b""#, Some(r#"x="a\\"b""#))]
    #[case::outside_a_quoted_string(r"x=a\b", None)]
    #[case::no_backslash(r#"x="a", y="b""#, None)]
    fn backslashes_inside_quotes_are_doubled(#[case] value: &str, #[case] want: Option<&str>) {
        assert_eq!(backslashes_as_qdtext(value).as_deref(), want);
    }

    /// The second spelling withdraws a finding only when it draws none itself.
    #[rstest::rstest]
    #[case::derives_only_with_the_backslash_as_qdtext(r#""C:\tmp\""#, 0)]
    #[case::derives_under_rfc_9110(r#""a\"b""#, 0)]
    #[case::derives_under_neither(r#""a\"b"#, 1)]
    fn a_clean_second_reading_withdraws_the_first(#[case] value: &str, #[case] want: usize) {
        let judge = |v: &str| check_quoted_string(v).err().into_iter().collect::<Vec<_>>();
        assert_eq!(judged_with_backslash_as_qdtext(value, judge).len(), want);
    }

    /// An `obs-text` octet between the quotes is content, so the value is not
    /// an empty one — the reading the `OWS` trim makes.
    #[test]
    fn an_obs_text_octet_is_not_an_empty_quoted_string() {
        let val: String = std::iter::once('"')
            .chain(std::iter::once('\u{a0}'))
            .chain(std::iter::once('"'))
            .collect();
        assert_eq!(quoted_string_inner_trimmed_is_empty(&val), Ok(false));
        assert_eq!(quoted_string_inner_trimmed_is_empty("\" \t\""), Ok(true));
    }

    /// `qdtext` and `quoted-pair` allow different octets after their respective
    /// positions, and a backslash does not widen the set to "anything".
    #[test]
    fn quoted_pair_octet_is_constrained() {
        // HTAB / SP / VCHAR / obs-text may follow a backslash.
        assert!(validate_quoted_string("\"\\\t\"").is_ok());
        assert!(validate_quoted_string("\"\\ \"").is_ok());
        assert!(validate_quoted_string("\"\\a\"").is_ok());
        assert!(validate_quoted_string("\"\\\u{80}\"").is_ok());
        // The other controls may not, escaped or otherwise.
        assert!(validate_quoted_string("\"\\\u{1}\"").is_err());
        assert!(validate_quoted_string("\"\\\n\"").is_err());
        assert!(validate_quoted_string("\"\\\u{7f}\"").is_err());
    }

    /// HTTP's `qdtext` admits HTAB and obs-text, which is the opposite of the
    /// Structured Fields String rule -- same shape, different document.
    #[test]
    fn qdtext_admits_htab_and_obs_text() {
        assert!(validate_quoted_string("\"a\tb\"").is_ok());
        assert!(validate_quoted_string("\"caf\u{e9}\"").is_ok());
        assert!(validate_quoted_string("\"a\u{1}b\"").is_err());
    }

    #[test]
    fn validate_quoted_string_control_char_reports_violation() {
        let s = "\"bad\x01str\"";
        let res = validate_quoted_string(s);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("Control character"));
    }

    #[test]
    fn validate_quoted_string_unterminated_reports_violation() {
        let s = "\"unfinished";
        let res = validate_quoted_string(s);
        assert!(res.is_err());
        assert!(res
            .unwrap_err()
            .contains("Quoted-string not properly quoted"));
    }

    /// Both delimiters are there, so the sentence names what follows the
    /// second one and not a missing DQUOTE.
    #[test]
    fn validate_quoted_string_extra_chars_reports_violation() {
        let s = "\"abc\"x";
        let res = validate_quoted_string(s);
        assert!(res.is_err());
        assert!(res
            .unwrap_err()
            .contains("'x' follows the DQUOTE that closes the quoted-string"));
    }

    #[test]
    fn validate_quoted_string_with_escaped_quote_is_valid() {
        let s = "\"a\\\"b\""; // "a\"b"
        let res = validate_quoted_string(s);
        assert!(res.is_ok());
    }

    #[test]
    fn validate_quoted_string_unescaped_quote_reports_violation() {
        // inner unescaped quote before the terminating quote
        let s = "\"a\"b\""; // "a"b"
        let res = validate_quoted_string(s);
        assert!(res.is_err());
        assert!(res.unwrap_err().contains("Unescaped quote"));
    }

    #[test]
    fn validate_quoted_string_escaped_final_quote_is_unterminated() {
        // The final DQUOTE is escaped by the backslash before it, so the value
        // never closes. `\"` is a valid quoted-pair; what is missing is the
        // delimiter, and that is the finding rather than a dangling escape.
        let s = "\"abc\\\"";
        let res = validate_quoted_string(s);
        assert!(res.is_err());
        let m = res.unwrap_err();
        assert!(m.contains("not properly quoted"), "{m}");
        assert!(m.contains("\\\\"), "{m}");
    }

    #[test]
    fn quoted_string_inner_trimmed_is_empty_true_cases() {
        assert!(quoted_string_inner_trimmed_is_empty("\"\"").unwrap());
        assert!(quoted_string_inner_trimmed_is_empty("\"   \"").unwrap());
    }

    /// The one walk, read directly: each character of the value the interior
    /// stands for.
    #[test]
    fn quoted_string_interior_chars_yields_the_octet_the_quoted_pair_stands_for() {
        let read = |inner: &str| quoted_string_interior_chars(inner).collect::<Vec<_>>();
        assert_eq!(
            read("a\\\"b"),
            vec![Ok('a'), Ok('"'), Ok('b')],
            "an escaped DQUOTE is a quoted-pair and the value it stands for is the DQUOTE"
        );
        // Substitution is unconditional: the octet following the backslash, not
        // an interpretation of it. `\n` is the letter n.
        assert_eq!(read("\\n"), vec![Ok('n')]);
        // HTAB is in both alphabets, bare and escaped.
        assert_eq!(read("\t"), vec![Ok('\t')]);
        assert_eq!(read("\\\t"), vec![Ok('\t')]);
    }

    /// Each defect, and that the walk stops on the first one — which is what
    /// makes a caller draining it and a caller collecting it report the same
    /// thing.
    #[test]
    fn quoted_string_interior_chars_stops_at_the_first_defect() {
        let first = |inner: &str| {
            quoted_string_interior_chars(inner)
                .find(|step| step.is_err())
                .map(|step| step.unwrap_err())
        };
        assert_eq!(first("a\"b"), Some(QuotedStringDefect::UnescapedQuote));
        assert_eq!(first("a\u{1}b"), Some(QuotedStringDefect::ControlCharacter));
        assert_eq!(first("a\u{7f}"), Some(QuotedStringDefect::ControlCharacter));
        assert_eq!(first("a\\"), Some(QuotedStringDefect::TrailingEscape));
        assert_eq!(first("a\\\u{1}"), Some(QuotedStringDefect::BadQuotedPair));
        assert_eq!(first("plain"), None);

        // Nothing is yielded after the defect, so a collector cannot see past it.
        let after: Vec<_> = quoted_string_interior_chars("a\"bcd").collect();
        assert_eq!(after.len(), 2, "the 'a', then the defect, then nothing");
    }

    /// The pair used to be two walks and could disagree; now one drains the
    /// scanner and the other collects it, so every value they are given gets one
    /// verdict. `obs-text` is the case that matters: `qdtext` admits it, and a
    /// byte walk would have split it into two octets nobody sent.
    #[test]
    fn validate_and_unescape_agree_on_every_value_because_they_are_one_walk() {
        let cases = [
            "\"\"",
            "\"a\"",
            "\"a\\\"b\"",
            "\"a\\\\b\"",
            "\"\t\"",
            "\"a\"b\"",
            "\"a\u{1}\"",
            "\"a\\\"",
            "\"unterminated",
            "a\"",
            "\"",
            "",
        ];
        for case in cases {
            assert_eq!(
                validate_quoted_string(case).is_ok(),
                unescape_quoted_string(case).is_ok(),
                "the two disagreed on {:?}",
                case
            );
            if let Err(v) = validate_quoted_string(case) {
                // Both answer with the same defect, and one of them renders it:
                // the rendering is the comparison, because that is the half a
                // caller embedding either of these into a finding reads.
                assert_eq!(
                    Some(v),
                    unescape_quoted_string(case)
                        .err()
                        .map(|defect| defect.message(case)),
                    "same value, two messages, for {:?}",
                    case
                );
            }
        }
    }

    /// The typed answer and the rendered one are one function and its rendering,
    /// so the variant a caller matches on is the variant the sentence was
    /// written from. `NotQuoted` is the case that could not be asserted before:
    /// it was a `format!` in the validator's body, reachable only as prose.
    #[test]
    fn the_typed_answer_is_what_the_sentence_was_rendered_from() {
        let cases = [
            ("\"ok\"", None),
            ("\"unterminated", Some(QuotedStringDefect::NotQuoted)),
            ("no quotes", Some(QuotedStringDefect::NotQuoted)),
            ("\"", Some(QuotedStringDefect::NotQuoted)),
            // Closed before the value ends: both delimiters are there.
            ("\"a\"x", Some(QuotedStringDefect::TrailingCharacter('x'))),
            ("\"a\" ", Some(QuotedStringDefect::TrailingCharacter(' '))),
            // An escaped DQUOTE closes nothing, so the close is the later one.
            (
                "\"a\\\"b\"c",
                Some(QuotedStringDefect::TrailingCharacter('c')),
            ),
            // A defect inside comes first in the value and is answered first.
            ("\"a\u{1}\"x", Some(QuotedStringDefect::ControlCharacter)),
            ("\"a\"b\"", Some(QuotedStringDefect::UnescapedQuote)),
            // Whitespace after a DQUOTE: that one closed, and a second
            // parameter followed with its separator left out.
            (
                "\"r\" nonce=\"n\"",
                Some(QuotedStringDefect::TrailingCharacter(' ')),
            ),
            (
                "\"a\"\tb\"",
                Some(QuotedStringDefect::TrailingCharacter('\t')),
            ),
            // An escaped DQUOTE before the space closes nothing.
            ("\"a\\\" b\"", None),
            ("\"a\u{1}\"", Some(QuotedStringDefect::ControlCharacter)),
            // The final DQUOTE is escaped by the backslash before it, so the
            // value never closes — NotQuoted, not a trailing escape.
            ("\"a\\\"", Some(QuotedStringDefect::NotQuoted)),
            ("\"\\\u{1}\"", Some(QuotedStringDefect::BadQuotedPair)),
            // A doubled backslash is a quoted-pair that stands for a backslash,
            // so the final DQUOTE is a genuine delimiter and the interior is `a\`.
            ("\"a\\\\\"", None),
        ];
        for (case, want) in cases {
            assert_eq!(check_quoted_string(case).err(), want, "for {:?}", case);
            assert_eq!(
                validate_quoted_string(case).err(),
                want.map(|defect| defect.message(case)),
                "the sentence is the variant rendered, for {:?}",
                case
            );
        }
    }

    #[test]
    fn unescape_quoted_string_basic_cases() {
        assert_eq!(unescape_quoted_string("\"\"").unwrap(), "");
        assert_eq!(unescape_quoted_string("\"a\"").unwrap(), "a");
        assert_eq!(unescape_quoted_string("\"a\\\"b\"").unwrap(), "a\"b");
        assert_eq!(unescape_quoted_string("\"a\\\\b\"").unwrap(), "a\\b");
    }

    /// `qdtext` admits `obs-text`, so an octet at or above %x80 inside a
    /// `quoted-string` is conforming and has to come back out as itself. Both
    /// functions used to walk `as_bytes`, which re-encoded the one `char` per
    /// octet a caller reading through `combined_field_value_as_written` holds:
    /// %xE9 went in and %xC3 %xA9 came out, so a finding naming the octet named
    /// a pair the sender never wrote.
    #[test]
    fn an_obs_text_octet_survives_the_round_trip_as_one_octet() {
        let as_written: String = [b'"', 0xE9, b'x', b'"']
            .iter()
            .map(|&b| b as char)
            .collect();
        assert!(validate_quoted_string(&as_written).is_ok());
        let inner = unescape_quoted_string(&as_written).expect("qdtext admits obs-text");
        assert_eq!(inner.chars().count(), 2);
        assert_eq!(inner.chars().next().map(|c| c as u32), Some(0xE9));

        // The same octet after a backslash: `quoted-pair` admits it too.
        let escaped: String = [b'"', b'\\', 0xE9, b'"']
            .iter()
            .map(|&b| b as char)
            .collect();
        let inner = unescape_quoted_string(&escaped).expect("quoted-pair admits obs-text");
        assert_eq!(inner.chars().map(|c| c as u32).collect::<Vec<_>>(), [0xE9]);
    }

    #[test]
    fn unescape_quoted_string_invalid_cases() {
        assert!(unescape_quoted_string("\"unterminated").is_err());
        assert!(unescape_quoted_string("\"bad\x01\"").is_err()); // control char
        assert!(unescape_quoted_string("\"a\"b\"").is_err()); // unescaped quote
    }

    #[test]
    fn quoted_string_inner_trimmed_is_empty_false_and_invalid_cases() {
        assert!(!quoted_string_inner_trimmed_is_empty("\"a\"").unwrap());
        // escaped quote inside is a non-empty inner
        assert!(!quoted_string_inner_trimmed_is_empty("\"\\\"\"").unwrap());
        // unterminated quoted-string is an error
        assert!(quoted_string_inner_trimmed_is_empty("\"unterminated").is_err());
    }

    #[test]
    fn quoted_string_inner_unescaped_quote_reports_error() {
        let s = "\"a\"b\""; // inner unescaped quote before terminating quote
        let r = quoted_string_inner_trimmed_is_empty(s);
        // The variant, not its prose: what the caller names the finding after
        // is the defect, and the sentence is one method away from it.
        assert_eq!(r.unwrap_err(), QuotedStringDefect::UnescapedQuote);
        assert!(QuotedStringDefect::UnescapedQuote
            .message(s)
            .contains("Unescaped quote"));
    }

    /// Two of the four `quoted-string` defects are about an octet that would
    /// corrupt the sentence reporting it. Each message names the octet instead
    /// of carrying it.
    ///
    /// **It used to say three, and the third was the DQUOTE.** The octets that
    /// have to be named rather than pasted are the ones that damage the message
    /// — a control octet truncates the line a reader sees, and a lone backslash
    /// reads as an escape nobody wrote. A DQUOTE does neither: the message
    /// delimits the value with an apostrophe, so a quote inside it closes
    /// nothing, and escaping it made the shown value differ from the wire in
    /// exactly the fields whose grammar *requires* a quote. So the quote is now
    /// shown as written, and this test pins which of the two claims survived.
    #[test]
    fn a_quoted_string_finding_does_not_paste_in_the_octet_it_is_about() {
        // A control octet: raw, it truncated the line a reader saw.
        let m = validate_quoted_string("\"a\u{1}b\"").expect_err("a control octet is reported");
        assert_eq!(m, "Control character in quoted-string: '\"a\\u{1}b\"'");
        assert!(!m.contains('\u{1}'), "{m}");

        // A final DQUOTE escaped by the backslash before it: the value never
        // closes, and the message reports that without pasting the escape.
        let m = validate_quoted_string("\"a\\\"").expect_err("an escaped final quote is reported");
        assert!(m.contains("not properly quoted"), "{m}");
        assert!(m.contains("\\\\"), "{m}");

        // A DQUOTE that closes the value early is shown where it was written,
        // so the string in the message is the string in the response.
        let m = validate_quoted_string("\"a\"b\"").expect_err("an unescaped quote is reported");
        assert!(m.contains("Unescaped quote"), "{m}");
        assert!(m.contains("\"a\"b\""), "{m}");

        // An unquoted value is escaped by the same rule, and `obs-text` stays
        // legible: naming the octet is `describe_octet`'s job, not this one's.
        assert_eq!(
            validate_quoted_string("caf\u{e9}").expect_err("not a quoted-string"),
            "Quoted-string not properly quoted: 'café'"
        );
    }

    #[test]
    fn validate_quoted_string_cases() {
        // valid
        assert!(validate_quoted_string("\"ok\"").is_ok());
        // not quoted
        assert!(validate_quoted_string("noquotes").is_err());
        // unescaped quote inside
        assert!(validate_quoted_string("\"bad\"inner\"").is_err());
        // control character inside
        assert!(validate_quoted_string("\"a\x01b\"").is_err());
        // ends with escape char
        assert!(validate_quoted_string("\"abc\\\"").is_err());
    }

    /// Something before a whole `quoted-string` is named by its first
    /// character; a value that opens with the DQUOTE, holds none, or holds one
    /// nothing closes is not opened late.
    #[test]
    fn a_quoted_string_opened_late_names_what_precedes_it() {
        for (value, expected) in [
            ("x\"t\"", Some('x')),
            (" \"t\"", Some(' ')),
            ("h\":443\"", Some('h')),
            ("x\"a\\\"b\"", Some('x')),
            ("\"t\"", None),
            ("gunzipped", None),
            ("x\"t", None),
            ("x\"t\\\"", None),
            ("", None),
        ] {
            assert_eq!(quoted_string_opened_late(value), expected, "{value}");
        }
    }
}
