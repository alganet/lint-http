// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! The `parameters` production: `*( OWS ";" OWS [ parameter ] )`.
//!
//! General, and shelved as such rather than under the grammar that reads it
//! most. A `media-type` carries parameters, and so does `Content-Disposition`,
//! and so does `Expect` — [`parameters`] takes any `;`-separated tail and knows
//! nothing about what preceded it. Filing it under `media_type` would have named
//! it for its busiest caller and left `expect_header_valid` importing a media
//! type to read an `Expect` parameter.
//!
//! [`ParameterDefect`] is the typed defect: a parameter can fail as a whole
//! segment, as a name, or as a value, and each carries the borrowed text that
//! failed so the caller can name it without re-splitting. Splitting is
//! `helpers::headers`' quote-aware splitter, because a parameter value may be a
//! `quoted-string` holding the very `;` that would otherwise end it.
//!
// cite(RFC 9110 § 5.6.6): "parameters      = *( OWS ";" OWS [ parameter ] )"

use crate::helpers::headers::trim_ows;
use crate::helpers::list::split_semicolons_respecting_quotes;

/// One `parameter` of a `parameters` group, split but not judged.
///
/// `value` is **as written** — a `quoted-string` still carries its DQUOTEs.
/// Whether this field's value half is § 5.6.6's `( token / quoted-string )`, a
/// narrower production, or one literal is the caller's grammar and not this
/// walk's, and [`token_or_quoted_string`](crate::helpers::word::token_or_quoted_string) is what reads it where it is the
/// former.
pub struct Parameter<'a> {
    /// The `parameter-name` as written. Case folding is the caller's — § 5.6.6
    /// makes the name case-insensitive, but a rule reporting *what a sender
    /// wrote* often wants the spelling back.
    pub name: &'a str,
    /// The `parameter-value` as written, DQUOTEs included.
    pub value: &'a str,
    /// Whether whitespace sat beside the `=`.
    ///
    /// **Every caller of § 5.6.6's own production reports it, and this flag is
    /// why they could — but only a caller that asks.** § 5.6.6's
    /// Note forbids whitespace there in as many words — *"not even 'bad'
    /// whitespace"* — but for a while only `expect_header_valid` acted on it
    /// and the rules reading a media type trimmed it and published a "Known
    /// leniency" paragraph instead. A walk that trimmed silently would have
    /// settled that question for all of them and left no branch to change; a
    /// walk that hands back what it found let the answer be revisited where it
    /// was made. That is how `Content-Disposition` came to leave it unreported:
    /// RFC 6266 is written under RFC 2616's implied whitespace, and its § 4.1
    /// admits padding beside the `=` that this production refuses.
    pub whitespace_beside_equals: bool,
}

/// Why a segment of a `parameters` group is not a `parameter`.
pub enum ParameterDefect<'a> {
    /// The segment carries no `=`. `parameter = parameter-name "="
    /// parameter-value` makes neither the delimiter nor the value optional, so a
    /// bare token among the parameters is not a valueless flag — it is not a
    /// `parameter` at all. Carries the segment as written.
    NoEquals(&'a str),
}

/// Walk `parameters = *( OWS ";" OWS [ parameter ] )`.
///
/// Four decisions, and they are the four every hand copy of this production in
/// the tree had to make: split at the top-level semicolons only (a `;` inside a
/// `quoted-string` parameter value starts no new parameter), drop the `OWS` the
/// production prints beside them, **skip an empty segment** — `[ parameter ]` is
/// bracketed, so `text/plain; charset=utf-8;` is a conforming zero-parameter
/// repetition rather than a defect — and cut each remaining segment at its
/// **first** `=`, because `parameter-name` is a `token` and `=` is no `tchar`,
/// so no name can hold one and every later `=` belongs to the value.
///
/// What is *not* decided here: whether the name is a `token`, whether the value
/// derives from this field's value production, whether an empty name is a
/// finding, and what whitespace beside the `=` means. Those are four different
/// answers across the callers, which is why the walk stops where it does.
///
/// The input is the run *after* the media type — what [`parse_media_type`](crate::helpers::media_type::parse_media_type) puts
/// in `params` — not the whole field value.
///
// cite(RFC 9110 § 5.6.6): "parameters      = *( OWS ";" OWS [ parameter ] )"
// cite(RFC 9110 § 5.6.6): "parameter       = parameter-name "=" parameter-value"
// cite(RFC 9110 § 5.6.6): "parameter-name  = token"
// cite(RFC 9110 § 5.6.3, label: OWS grammar): "OWS            = *( SP / HTAB )"
pub fn parameters(
    params: &str,
) -> impl Iterator<Item = Result<Parameter<'_>, ParameterDefect<'_>>> {
    split_semicolons_respecting_quotes(params)
        .into_iter()
        .filter_map(parameter_of)
        .collect::<Vec<_>>()
        .into_iter()
}

/// One already-split segment of a `parameters` group, read as a `parameter`.
///
/// `None` for an empty segment: `[ parameter ]` is bracketed, so a repetition
/// that generated a semicolon and nothing after it has still conformed.
///
/// Separate from [`parameters`] because two rules reach their parameters through
/// a split they have already made for another reason — `media-range` and
/// `expectation` both put the thing the field is *about* in the first segment
/// and the parameters in the rest — and joining the tail back together only to
/// split it again would be a second parse of a value already parsed.
///
/// The cut is at the **first** `=`: `parameter-name` is a `token` and `=` is no
/// `tchar`, so no name can hold one and every later `=` belongs to the value.
///
// cite(RFC 9110 § 5.6.6): "parameter       = parameter-name "=" parameter-value"
// cite(RFC 9110 § 5.6.6): "parameter-name  = token"
pub fn parameter_of(segment: &str) -> Option<Result<Parameter<'_>, ParameterDefect<'_>>> {
    if segment.is_empty() {
        return None;
    }
    Some(match segment.find('=') {
        None => Err(ParameterDefect::NoEquals(segment)),
        Some(eq) => {
            let (name_written, rest) = segment.split_at(eq);
            let value_written = &rest[1..];
            let name = trim_ows(name_written);
            let value = trim_ows(value_written);
            Ok(Parameter {
                name,
                value,
                whitespace_beside_equals: name.len() != name_written.len()
                    || value.len() != value_written.len(),
            })
        }
    })
}

// ── `transfer-parameter`, the parameter a transfer coding takes ──────
//
// The same pair with `BWS` printed around its `=`, and the `=` mandatory as in
// § 5.6.6. `TE` and `Transfer-Encoding` both write `transfer-coding`, so one
// reading serves both; what differs is `TE`'s `q`, which is a
// `weight` and not a `transfer-parameter`, and which its own rule asks about
// between the name and the value.

/// One `transfer-parameter` whose name half derives, with the value as
/// written.
pub struct TransferParameter<'a> {
    /// The `token` before the `=`, `BWS` removed.
    pub name: &'a str,
    /// What follows the `=`, `BWS` removed and DQUOTEs kept.
    pub value: &'a str,
    /// Whether `BWS` sat on either side of the `=`.
    pub whitespace_around_equals: bool,
}

/// Why a segment after a transfer coding's name is no `transfer-parameter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferParameterDefect<'a> {
    /// No `=`: the production does not bracket it.
    EqualsMissing,
    /// Nothing before the `=`: `token = 1*tchar`.
    NameEmpty,
    /// A character no `tchar` admits in the name, carried with the name.
    NameCharacter(&'a str, char),
    /// Whitespace beside the `=`, which is `BWS` here.
    Bws,
    /// Nothing after the `=`: neither alternative derives the empty string.
    ValueEmpty,
    /// An unquoted value holding a character no `tchar` admits.
    ValueCharacter(char),
    /// A value opening with a DQUOTE that is no `quoted-string`.
    ValueQuotedString(crate::helpers::quoted_string::QuotedStringDefect),
}

impl TransferParameterDefect<'_> {
    /// The clause a finding states after naming the parameter; `value` is the
    /// parameter's value half, which a `quoted-string` defect describes.
    pub fn clause(&self, value: &str) -> String {
        use crate::helpers::shown::describe_char;
        match self {
            Self::EqualsMissing => "has no '='; a transfer-parameter is a name, an '=' and a value".to_string(),
            Self::NameEmpty => "names no parameter; a transfer-parameter's name is a token".to_string(),
            Self::NameCharacter(_, c) => format!("holds {} in its name, which a token does not admit", describe_char(*c)),
            Self::Bws => "writes whitespace around its '='; the production admits it there as BWS, which a sender must not generate".to_string(),
            Self::ValueEmpty => "has an empty value; the alternatives are a token and a quoted-string, and neither is empty".to_string(),
            Self::ValueCharacter(c) => format!("holds {} in its value, which is then neither a token nor a quoted-string", describe_char(*c)),
            Self::ValueQuotedString(d) => format!("has a value that is no quoted-string: {}", d.message(value)),
        }
    }
}

/// Read the name half of one `transfer-parameter` segment, already split
/// from its neighbours: the `=`, then the name as a `token`.
///
/// What follows the name is [`TransferParameter::defect`]'s, asked
/// separately because `TE` reads a `q` there as a weight first.
///
// cite(RFC 9110 § A): "transfer-parameter = token BWS "=" BWS ( token / quoted-string )"
pub fn transfer_parameter(
    segment: &str,
) -> Result<TransferParameter<'_>, TransferParameterDefect<'_>> {
    let (raw_name, raw_value) = segment
        .split_once('=')
        .ok_or(TransferParameterDefect::EqualsMissing)?;
    let name = trim_ows(raw_name);
    let value = trim_ows(raw_value);
    if name.is_empty() {
        return Err(TransferParameterDefect::NameEmpty);
    }
    if let Some(c) = crate::helpers::token::find_invalid_token_char(name) {
        return Err(TransferParameterDefect::NameCharacter(name, c));
    }
    Ok(TransferParameter {
        name,
        value,
        whitespace_around_equals: name.len() != raw_name.len() || value.len() != raw_value.len(),
    })
}

impl<'a> TransferParameter<'a> {
    /// The rest of the production: the `BWS`, then `( token / quoted-string )`.
    ///
    // cite(RFC 9110 § 5.6.3): "The BWS rule is used where the grammar allows optional whitespace only for historical reasons.  A sender MUST NOT generate BWS in messages.  A recipient MUST parse for such bad whitespace and remove it before interpreting the protocol element."
    pub fn defect(&self) -> Option<TransferParameterDefect<'a>> {
        if self.whitespace_around_equals {
            return Some(TransferParameterDefect::Bws);
        }
        if self.value.starts_with('"') {
            return crate::helpers::quoted_string::check_quoted_string(self.value)
                .err()
                .map(TransferParameterDefect::ValueQuotedString);
        }
        if self.value.is_empty() {
            return Some(TransferParameterDefect::ValueEmpty);
        }
        crate::helpers::token::find_invalid_token_char(self.value)
            .map(TransferParameterDefect::ValueCharacter)
    }
}

// ── `ext-value`, the other form a parameter value takes ──────────────
//
// RFC 8187's `filename*=UTF-8''...`. Not a separate question and so not a
// separate module: it is what a parameter value may be when the parameter name
// ends in `*`, and every reader of it is already reading parameters.

/// Validate an RFC 8187 `ext-value` (e.g. `UTF-8''%e2%82%ac%20rates`).
/// Returns Ok(()) if the value matches the expected pattern and contains
/// only allowed characters/percent-escapes, or Err(msg) describing the
/// problem.
///
/// This said RFC 5987, which RFC 8187 obsoletes and moved to Historic. The
/// pointer is worth correcting and worth not overstating: the two documents'
/// `ext-value`, `value-chars`, `pct-encoded` and `attr-char` productions are
/// byte-for-byte identical, so nothing here changed meaning when the reference
/// did. What 8187 changed is elsewhere -- the ISO-8859-1 requirement is gone,
/// and it stopped trying to define a generic `parameter` rule.
///
/// The `charset` is `"UTF-8" / mime-charset`, and both alternatives are read
/// here as the second one: `mime-charset = 1*mime-charsetc` derives `UTF-8`
/// itself, so one walk answers the production. This said the charset was
/// checked "only for being ASCII and quote-free, which is far looser than
/// `mime-charset`", and it was -- `UTF-8.1''x` and `iso 8859-1''x` passed a
/// reader that then quoted every other production in the value. What the walk
/// does *not* decide is which charset a producer may choose, because that is
/// not the grammar: `iso-8859-1` derives from `mime-charset` and § 3.2.1
/// forbids a producer to use it in the next paragraph, which is a different
/// claim about a value this function calls well-formed.
///
// cite(RFC 8187 § 3.2.1): "ext-value = charset  "'" [ language ] "'" value-chars"
pub fn validate_ext_value(val: &str) -> Result<(), String> {
    // Said in its own words, because the first separator's absence would be
    // true of it and would describe a value with a charset and no quote.
    if val.is_empty() {
        return Err("ext-value is empty, where it has a charset and two single quotes".into());
    }
    // Must contain at least two single quotes separating charset, optional language, and value-chars
    let first_quote = val
        .find('\'')
        .ok_or_else(|| "ext-value missing charset separator".to_string())?;
    let rest = &val[first_quote + 1..];
    let second_quote = rest
        .find('\'')
        .ok_or_else(|| "ext-value missing language separator".to_string())?
        + first_quote
        + 1;

    let charset = &val[..first_quote];
    if charset.is_empty() {
        return Err("charset in ext-value must not be empty".into());
    }
    // `1*mime-charsetc`, transcribed. The production is RFC 2978 § 2.3's with
    // the single quote taken out -- which the section says in as many words,
    // and which the delimiter above already made true here -- and it is
    // narrower than `token` in both directions: it admits `{` and `}`, which
    // `tchar` does not, and refuses `.`, `*`, `|` and `'`, which `tchar`
    // admits. So a charset is not "a word that is not the delimiter", and
    // `UTF-8.1` is not one.
    //
    // cite(RFC 8187 § 3.2.1, label: mime-charset): "mime-charset  = 1*mime-charsetc"
    // cite(RFC 8187 § 3.2.1, label: mime-charsetc): "mime-charsetc = ALPHA / DIGIT"
    // cite(RFC 8187 § 3.2.2): "The <mime-charset> ABNF defined here differs from the one in Section 2.3 of [RFC2978] in that it does not allow the single quote character"
    if let Some(c) = charset.chars().find(|c| {
        !(c.is_ascii_alphanumeric()
            || matches!(
                c,
                '!' | '#' | '$' | '%' | '&' | '+' | '-' | '^' | '_' | '`' | '{' | '}' | '~'
            ))
    }) {
        return Err(format!(
            "charset '{charset}' in ext-value holds {}, which mime-charset does not admit",
            crate::helpers::shown::describe_char(c)
        ));
    }

    // The language between the two separators is RFC 5646's production and
    // not this one's, so it is read by [`ext_value_language`] and the tag reader
    // every other field carrying a `Language-Tag` uses.
    let value_chars = &val[second_quote + 1..];
    if value_chars.is_empty() {
        // empty value is allowed
        return Ok(());
    }

    // By `char` and not by byte, because every caller hands over a value read
    // one `char` per octet: an octet above %x7F is two bytes here, and a byte
    // walk named the first of them -- %xE2 came out as 'Ã', and so did every
    // octet from %xC0 up, where the neighbouring `token` reader names the same
    // octet as it is. What is named is the octet, by the helper every other
    // reader of an as-written value uses.
    let mut chars = value_chars.chars();
    // cite(RFC 8187 § 3.2.1): "value-chars   = *( pct-encoded / attr-char )"
    while let Some(c) = chars.next() {
        // This branch is why `%` is absent from the attr-char table below rather
        // than merely unreachable in it: a `%` here is always the start of an
        // escape, and the two productions do not overlap.
        //
        // cite(RFC 8187 § 3.2.1): "pct-encoded   = "%" HEXDIG HEXDIG"
        if c == '%' {
            let (Some(hi), Some(lo)) = (chars.next(), chars.next()) else {
                return Err("incomplete percent-encoding in ext-value".into());
            };
            if !(hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit()) {
                return Err("invalid percent-encoding in ext-value".into());
            }
            continue;
        }
        // The table carried a `'%'` for as long as it has existed, under a comment
        // claiming it was RFC 5987's attr-char. It was not: both documents spell
        // this production identically and both exclude `%`, along with `*` and `'`.
        // It was dead as well as wrong -- the branch above consumes every `%` before
        // this arm is reached -- so removing it moved no test.
        //
        // cite(RFC 8187 § 3.2.1): "attr-char     = ALPHA / DIGIT / "!" / "#" / "$" / "&" / "+" / "-" / "." / "^" / "_" / "`" / "|" / "~" ; token except ( "*" / "'" / "%" )"
        if c.is_ascii_alphanumeric()
            || matches!(
                c,
                '!' | '#' | '$' | '&' | '+' | '-' | '.' | '^' | '_' | '`' | '|' | '~'
            )
        {
            continue;
        }
        return Err(format!(
            "invalid character {} in ext-value",
            crate::helpers::shown::describe_char(c)
        ));
    }

    Ok(())
}

/// The `language` an `ext-value` names, when it names one.
///
/// `language` is RFC 5646's `Language-Tag`, which is why [`validate_ext_value`]
/// does not read it and why this hands it back rather than judging it: the
/// tag's defects are [`crate::helpers::language::validate_language_tag`]'s, and
/// the same tag in `Content-Language` or in `Link`'s `hreflang` is reported by
/// the entries that reader names. That walk said "we don't strictly validate
/// language tags here" and nothing else did either, so `UTF-8'en_US'a.txt`
/// drew nothing wherever an `ext-value` is read: `Content-Disposition`, `Link`
/// and Digest's `username*`. (RFC 8187 Appendix B names a fourth field using
/// the encoding, RFC 8053's `Authentication-Control`, which no rule reads.)
///
/// Asked only of a value the grammar has accepted, like the charset question
/// below: both separators are there, so what lies between them is the whole of
/// what the sender wrote. Nothing between them is `[ language ]` left out,
/// which the production allows, and is `None`.
///
// cite(RFC 8187 § 3.2.1, label: language): "language      = <Language-Tag, see [RFC5646], Section 2.1>"
pub fn ext_value_language(val: &str) -> Option<&str> {
    let (_, rest) = val.split_once('\'')?;
    let (language, _) = rest.split_once('\'')?;
    (!language.is_empty()).then_some(language)
}

/// What a recipient built to RFC 8187 does with an `ext-value` in `charset`,
/// a reserved encoding: the clause a finding against it ends with.
///
/// The document requires UTF-8 of a recipient and no other encoding, and then
/// encourages ISO-8859-1 for legacy senders, since RFC 5987 had required it.
/// This said such a recipient "decodes UTF-8 alone", which the encouragement
/// beside the requirement does not support, and Chromium's decodes every
/// legacy encoding in its filename table.
// cite(RFC 8187 § 3.2, label: recipients): "Thus, recipients implementing this specification MUST support the "UTF-8" character encoding [RFC3629]."
// cite(RFC 8187 § 3.2.2, label: ISO-8859-1): "for compatibility with legacy code, recipients are encouraged to support this encoding as well."
pub fn reserved_charset_cost(charset: &str) -> &'static str {
    if charset.eq_ignore_ascii_case("iso-8859-1") {
        "a recipient built to that document must decode UTF-8 and is encouraged to decode \
         ISO-8859-1 as well, so this one is read where that encouragement was taken"
    } else {
        "a recipient built to that document must decode UTF-8 and need decode nothing else"
    }
}

/// The `charset` an `ext-value` names, when it is not `UTF-8`.
///
/// The second of § 3.2.1's two claims about the value, and it is asked only of
/// a value [`validate_ext_value`] has accepted: the sentence forbidding an
/// encoding is about a *choice* the producer made, and a value that derives
/// from no `ext-value` chose nothing. Callers judge in that order for the same
/// reason.
///
/// Folded, because the section says character encoding names are matched
/// case-insensitively — so `utf-8` is `UTF-8` and neither is reported.
///
// cite(RFC 8187 § 3.2.1, label: producers): "Producers MUST use the "UTF-8" ([RFC3629]) character encoding."
// cite(RFC 8187 § 3.2.1, label: folding): "Note that both character encoding names and language tags are restricted to the US-ASCII coded character set and are matched case-insensitively"
pub fn ext_value_charset_reserved(val: &str) -> Option<&str> {
    let charset = &val[..val.find('\'')?];
    (!charset.eq_ignore_ascii_case("UTF-8")).then_some(charset)
}

/// The first run of percent-escapes in an `ext-value` naming `UTF-8` that
/// decodes to no UTF-8, as written: `%FF`, the `%C0` of an overlong `%C0%AF`,
/// or the `%E2%82` of a sequence cut short.
///
/// The third of § 3.2.1's claims about a value, asked after the grammar has
/// accepted it: each `%` is then followed by two hex digits and everything else
/// is an ASCII `attr-char`, so the escapes decode without a question left. A
/// value naming another charset is `None` -- its octets are that encoding's,
/// and naming the encoding is [`ext_value_charset_reserved`]'s finding.
///
// cite(RFC 8187 § 3.2.1, label: encoded): "Inside the value part, characters not contained in attr-char are encoded into an octet sequence using the specified character encoding."
// cite(RFC 8187 § 3.2.1, label: producers): "Producers MUST use the "UTF-8" ([RFC3629]) character encoding."
pub fn ext_value_utf8_invalid(val: &str) -> Option<&str> {
    let (charset, rest) = val.split_once('\'')?;
    if !charset.eq_ignore_ascii_case("UTF-8") {
        return None;
    }
    let (_, value_chars) = rest.split_once('\'')?;
    let text = value_chars.as_bytes();
    // Each decoded octet, beside where the text that wrote it starts.
    let mut octets = Vec::with_capacity(text.len());
    let mut starts = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        starts.push(i);
        if text[i] == b'%' {
            octets.push(u8::from_str_radix(value_chars.get(i + 1..i + 3)?, 16).ok()?);
            i += 3;
        } else {
            octets.push(text[i]);
            i += 1;
        }
    }
    let bad = std::str::from_utf8(&octets).err()?;
    let from = bad.valid_up_to();
    let to = bad.error_len().map_or(octets.len(), |n| from + n);
    let end = starts.get(to).copied().unwrap_or(text.len());
    value_chars.get(starts[from]..end)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The clause a reserved encoding draws says what RFC 8187 has a
    /// recipient do: UTF-8 required, ISO-8859-1 encouraged, nothing else.
    #[rstest::rstest]
    #[case("ISO-8859-1", "encouraged to decode ISO-8859-1")]
    #[case("iso-8859-1", "encouraged to decode ISO-8859-1")]
    #[case("windows-1252", "need decode nothing else")]
    #[case("EUC-JP", "need decode nothing else")]
    fn a_reserved_encoding_costs_what_the_document_says(#[case] charset: &str, #[case] said: &str) {
        let cost = reserved_charset_cost(charset);
        assert!(cost.contains(said), "{cost}");
        assert!(!cost.contains("UTF-8 alone"), "{cost}");
    }

    /// `transfer-parameter`: the name half refuses, then the value half, and
    /// `BWS` is reported before the value is read.
    #[test]
    fn a_transfer_parameter_is_read_in_two_halves() {
        use TransferParameterDefect as D;
        fn whole(seg: &str) -> Option<TransferParameterDefect<'_>> {
            match transfer_parameter(seg) {
                Err(d) => Some(d),
                Ok(p) => p.defect(),
            }
        }
        assert_eq!(whole("a"), Some(D::EqualsMissing));
        assert_eq!(whole("=b"), Some(D::NameEmpty));
        assert_eq!(whole("a@b=c"), Some(D::NameCharacter("a@b", '@')));
        assert_eq!(whole("a = b"), Some(D::Bws));
        assert_eq!(whole("a="), Some(D::ValueEmpty));
        assert_eq!(whole("a=x\"b\""), Some(D::ValueCharacter('"')));
        assert!(matches!(whole("a=\"x"), Some(D::ValueQuotedString(_))));
        assert_eq!(whole("a=\"x y\""), None);
        assert_eq!(whole("a=b"), None);
        let read = transfer_parameter("q = 1").ok().unwrap();
        assert_eq!(
            (read.name, read.value, read.whitespace_around_equals),
            ("q", "1", true)
        );
    }

    /// The four decisions the walk makes, and the one it deliberately does not.
    #[test]
    fn parameters_splits_skips_and_cuts_at_the_first_equals() {
        let read: Vec<_> = parameters("charset=utf-8; foo=\"a;b\"")
            .map(|p| p.ok().map(|p| (p.name, p.value)))
            .collect();
        assert_eq!(
            read,
            vec![Some(("charset", "utf-8")), Some(("foo", "\"a;b\""))],
            "a `;` inside a quoted-string starts no new parameter, and the value keeps its DQUOTEs"
        );

        // `[ parameter ]` is bracketed, so a trailing or doubled semicolon is a
        // conforming zero-parameter repetition and yields nothing at all.
        assert_eq!(parameters("a=b;").count(), 1);
        assert_eq!(parameters("a=b;;c=d").count(), 2);
        assert_eq!(parameters(";").count(), 0);

        // The first `=` is the delimiter: `parameter-name` is a `token` and `=`
        // is no `tchar`, so no name holds one.
        let base64ish: Vec<_> = parameters("v=a=b=")
            .map(|p| p.ok().map(|p| (p.name, p.value)))
            .collect();
        assert_eq!(base64ish, vec![Some(("v", "a=b="))]);

        // A segment with no `=` is a defect and not a valueless flag -- named,
        // so each caller can decide whether it is its finding.
        assert!(matches!(
            parameters("charset").next(),
            Some(Err(ParameterDefect::NoEquals("charset")))
        ));
    }

    /// § 5.6.6's Note forbids whitespace beside the `=` and six rules tolerate
    /// it anyway. The walk reports the fact rather than picking a side, which is
    /// what lets `expect_header_valid` enforce the Note while the media
    /// type readers keep the leniency their descriptions publish.
    #[test]
    fn parameters_returns_the_whitespace_beside_the_equals_rather_than_deciding_it() {
        let ws = |s: &str| {
            parameters(s)
                .next()
                .expect("one parameter")
                .ok()
                .expect("well formed")
                .whitespace_beside_equals
        };
        assert!(!ws("a=b"));
        assert!(ws("a =b"));
        assert!(ws("a= b"));
        assert!(ws("a =\tb"));
        // The name and value still come back trimmed, so a caller that drops the
        // flag reads exactly what it read before the flag existed.
        let p = parameters("a = b").next().unwrap().ok().unwrap();
        assert_eq!((p.name, p.value), ("a", "b"));
    }

    /// `%` is not an attr-char. It reaches this function only as the opening of a
    /// `pct-encoded`, and the branch handling that runs first -- so a `%` that is
    /// not two hex digits is an incomplete escape, never a literal.
    #[test]
    fn percent_is_only_ever_an_escape() {
        assert!(validate_ext_value("UTF-8''%41").is_ok());
        assert!(validate_ext_value("UTF-8''a%20b").is_ok());
        assert!(validate_ext_value("UTF-8''%").is_err());
        assert!(validate_ext_value("UTF-8''a%b").is_err());
        assert!(validate_ext_value("UTF-8''100%").is_err());
    }

    /// The three characters `token` has and `attr-char` does not.
    #[test]
    fn attr_char_excludes_star_quote_and_percent() {
        assert!(validate_ext_value("UTF-8''a*b").is_err());
        assert!(validate_ext_value("UTF-8''a{b").is_err());
        assert!(validate_ext_value("UTF-8''ok-name.ext~1").is_ok());
    }

    /// The charset a value names, and the fold § 3.2.1 requires of the
    /// comparison. `None` is the answer for `UTF-8` in any case, and for a
    /// value with no separator at all — which is not this reader's verdict to
    /// give, since the grammar refused it first.
    #[test]
    fn the_reserved_charset_is_read_case_insensitively() {
        assert_eq!(ext_value_charset_reserved("UTF-8''x"), None);
        assert_eq!(ext_value_charset_reserved("utf-8'en'x"), None);
        assert_eq!(
            ext_value_charset_reserved("iso-8859-1'en'%A3"),
            Some("iso-8859-1")
        );
        assert_eq!(
            ext_value_charset_reserved("Shift_JIS''x"),
            Some("Shift_JIS")
        );
        assert_eq!(ext_value_charset_reserved("UTF-8x"), None);
    }

    /// `mime-charset` crosses `token` rather than sitting inside it, and each
    /// row is one of the four places the two productions disagree. The last is
    /// the one this reader used to admit: `UTF-8.1` is a `token`, is ASCII, and
    /// carries no quote, so every test the charset had passed on it.
    #[test]
    fn mime_charset_is_not_the_token_production() {
        // Registered spellings, which is what the alternation is for.
        assert!(validate_ext_value("UTF-8''x").is_ok());
        assert!(validate_ext_value("iso-8859-1''x").is_ok());
        // `{` and `}` are `mime-charsetc` and no `tchar`.
        assert!(validate_ext_value("a{b}''x").is_ok());
        // `.`, `*` and `|` are `tchar` and no `mime-charsetc`.
        assert!(validate_ext_value("UTF-8.1''x").is_err());
        assert!(validate_ext_value("UTF*8''x").is_err());
        assert!(validate_ext_value("UTF|8''x").is_err());
        // And a charset is one word: the space is nothing either production
        // admits, and it was the plainest of the values that used to pass.
        assert!(validate_ext_value("iso 8859-1''x").is_err());
    }

    /// The text between the two separators, and `None` where there is none --
    /// either because the sender left `[ language ]` out or because the value
    /// has no second separator for the grammar to have accepted.
    #[rstest::rstest]
    #[case::none_written("UTF-8''a.txt", None)]
    #[case::a_tag("UTF-8'en'a.txt", Some("en"))]
    #[case::read_as_written("UTF-8'en_US'a.txt", Some("en_US"))]
    #[case::not_the_value("UTF-8'de-CH-1996'%27", Some("de-CH-1996"))]
    #[case::one_separator("UTF-8'en", None)]
    fn the_language_is_what_the_two_separators_enclose(
        #[case] value: &str,
        #[case] language: Option<&str>,
    ) {
        assert_eq!(ext_value_language(value), language);
    }

    /// The escapes that break the sequence, as written, and nothing for a
    /// value that decodes or names another charset.
    #[rstest::rstest]
    #[case::begins_nothing("UTF-8''%FF.txt", Some("%FF"))]
    #[case::overlong("utf-8''%C0%AF", Some("%C0"))]
    #[case::cut_short_at_the_end("UTF-8''a%E2%82", Some("%E2%82"))]
    #[case::cut_short_by_ascii("UTF-8'en'%E2%82b", Some("%E2%82"))]
    #[case::lone_continuation("UTF-8''ok%80", Some("%80"))]
    #[case::three_octets("UTF-8''%e2%82%ac%20rates", None)]
    #[case::four_octets("UTF-8''%F0%9F%98%80", None)]
    #[case::ascii_only("UTF-8''a.txt", None)]
    #[case::another_charset("iso-8859-1''%E9", None)]
    fn escapes_that_decode_to_no_utf8_are_named(#[case] value: &str, #[case] bad: Option<&str>) {
        assert_eq!(ext_value_utf8_invalid(value), bad);
    }

    /// An octet above %x7F is named as the octet. The value arrives one `char`
    /// per octet, so %xE2 is `'\u{e2}'` here and two bytes long; the walk read
    /// bytes and printed the first, which is 'Ã' for every octet from %xC0 up.
    #[rstest::rstest]
    #[case::euro_first_octet("UTF-8''\u{e2}\u{82}\u{ac}", "0xE2")]
    #[case::latin1_e_acute("UTF-8''caf\u{e9}", "0xE9")]
    #[case::c1_control("UTF-8''a\u{85}", "0x85")]
    #[case::ascii_still_quoted("UTF-8''a@b", "'@'")]
    fn an_octet_outside_attr_char_is_named_as_itself(#[case] value: &str, #[case] named: &str) {
        let why = validate_ext_value(value).unwrap_err();
        assert_eq!(why, format!("invalid character {named} in ext-value"));
    }

    #[test]
    fn test_validate_ext_value() {
        // Valid ext-values
        assert!(validate_ext_value("UTF-8''%e2%82%ac%20rates").is_ok());
        assert!(validate_ext_value("iso-8859-1'en'%A3%20rates").is_ok());
        assert!(validate_ext_value("UTF-8''simple-ascii").is_ok());
        assert!(validate_ext_value("UTF-8''").is_ok()); // empty value-chars allowed

        // Invalid: missing quotes
        assert!(validate_ext_value("UTF-8%e2%82%ac").is_err());
        // Invalid: nothing at all, named as nothing
        assert_eq!(
            validate_ext_value(""),
            Err("ext-value is empty, where it has a charset and two single quotes".to_string())
        );
        // Invalid: incomplete percent
        assert!(validate_ext_value("UTF-8''%e2%2").is_err());
        // Invalid: bad hex
        assert!(validate_ext_value("UTF-8''%ZZ").is_err());
        // Invalid: invalid attr-char
        assert!(validate_ext_value("UTF-8''hello@world").is_err());
    }
}
