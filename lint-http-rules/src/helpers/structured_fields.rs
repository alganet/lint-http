// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Conservative parsing helpers for Structured Fields and related header grammars.
//!
//! These helpers are shared across multiple rules that need to parse or
//! split tokens, lists, dictionaries and quoted/parenthesized parts while
//! ignoring separators inside quoted-strings or nested parentheses.
//!
//! The predicates below cite RFC 9651 § 4.2's parsing algorithms, and a reader
//! looking for the compact form of what they check -- `sf-integer = ["-"]
//! 1*15DIGIT` and its neighbours -- will not find it cited anywhere here. That
//! ABNF is Appendix C, which is non-normative, says the algorithms take
//! precedence over it where the two disagree, and disclaims itself for this
//! exact use: it cannot be used to validate syntax, because it does not capture
//! all the requirements. `is_byte_sequence` is where the disagreement turns out
//! to be real rather than theoretical.
//!
//! One shape difference is worth stating once. The § 4.2 algorithms consume a
//! prefix and hand the rest back, so they stop at the first character they do
//! not recognise rather than rejecting the input. These are whole-string
//! predicates, called on a value whose bounds the caller has already found, so
//! where an algorithm says "return output_string" they answer false.
//!
//! Every part these readers cut is trimmed with `trim_ows`, never `str::trim`.
//! A caller reading the line as written hands in one `char` per octet, and
//! `str::trim` also takes U+00A0 and U+0085, which there are the `obs-text`
//! octets %xA0 and %x85: `same-origin` with %xA0 before it parsed as that token,
//! and a key or parameter with the octet beside it as a valid one. Over the
//! ASCII a field value can hold, SP and HTAB, the two trims agree.

use crate::helpers::headers::trim_ows;

/// Whether the character a scan has reached is outside a quoted-string.
///
/// The four scanners below each need this and each used to answer it with a
/// lone `in_quote` toggle, which gets `"a\",b"` wrong: inside a String a "\"
/// escapes the character after it, so that DQUOTE does not end the String and
/// the comma after it is not a separator. Reading it as one cuts a conforming
/// member in half and reports both halves -- a false finding assembled out of a
/// correct header. `is_quoted_string` has always known this, which is how the
/// disagreement stayed invisible: it called the member's value a valid String
/// while the splitter never handed it the whole value.
///
/// Fed bytes rather than characters by three of the four callers, which is safe
/// in either direction: no byte of a multi-byte UTF-8 character can be DQUOTE
/// or "\".
///
// cite(RFC 9651 § 4.2.5): "If char is a backslash ("\"):"
// cite(RFC 9651 § 4.2.5): "Let next_char be the result of consuming the first character of input_string."
///
/// **That escape is a String's and not a Display String's.** A Display String
/// opens with `%"`, and § 4.2.10 escapes with percent-encoding instead: every
/// character but "%" and DQUOTE is appended as itself, so a "\" there is data
/// and the DQUOTE after it ends the value. Carrying the String's escape into
/// one read `x=(%"\"), y=1` as a quote that never closed, swallowing the
/// inner list's ")" and the member after it, and reported a conforming
/// Dictionary as malformed. A "%" right before the opening DQUOTE, outside any
/// quote, is what marks the kind; inside one, "%" is never followed by a
/// DQUOTE that the value keeps.
// cite(RFC 9651 § 4.2.10): "Let unicode_sequence be the result of decoding byte_array as a UTF-8 string (Section 3 of [UTF8])."
// cite(RFC 9651 § 4.2.10): "Otherwise, if char is not "%" or DQUOTE:"
#[derive(Default)]
struct QuoteScan {
    in_quote: bool,
    display: bool,
    after_percent: bool,
    escaped: bool,
}

impl QuoteScan {
    fn outside(&mut self, c: char) -> bool {
        if self.escaped {
            self.escaped = false;
            return false;
        }
        match c {
            '\\' if self.in_quote && !self.display => {
                self.escaped = true;
                false
            }
            // A DQUOTE is never itself a delimiter, so the answer is false
            // whichever way it moved the state.
            // cite(RFC 9651 § 4.2.5): "Else, if char is DQUOTE, return output_string."
            '"' => {
                self.display = !self.in_quote && self.after_percent;
                self.in_quote = !self.in_quote;
                self.after_percent = false;
                false
            }
            _ => {
                self.after_percent = !self.in_quote && c == '%';
                !self.in_quote
            }
        }
    }
}

/// Split at every `delimiter` that is at the top level: outside a
/// quoted-string, and outside an Inner List.
///
/// **The parenthesis depth is the reason this is not the splitter in
/// [`crate::helpers::headers`].** That one reads an HTTP `#rule`, where the
/// only thing that can hide a comma is a quoted-string; here an Inner List can
/// hold delimiters too, and the `\` that escapes inside an HTTP
/// `quoted-string` is not an escape in a Structured Fields String either —
/// [`QuoteScan`] owns that difference. Two grammars, two walks, and each says
/// which grammar it is walking.
///
/// The comma and the semicolon were separate copies of the walk below,
/// identical but for the byte compared — the shape that lets a fix to one be a
/// silent non-fix in the other. [`split_spaces_outside_quotes`] stays its own
/// function: it collapses runs of its delimiter and has its own rule for a
/// value ending in one, so it is not this function with a different byte.
fn split_top_level(s: &str, delimiter: u8) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut paren_depth = 0i32;
    let mut scan = QuoteScan::default();
    for (i, &b) in s.as_bytes().iter().enumerate() {
        if !scan.outside(b as char) {
            continue;
        }
        match b {
            b'(' => paren_depth += 1,
            b')' if paren_depth > 0 => paren_depth -= 1,
            _ if b == delimiter && paren_depth == 0 => {
                parts.push(trim_ows(&s[start..i]));
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(trim_ows(&s[start..]));
    parts
}

/// The value § 4.2 parses for a field in one section: every line of its name,
/// an empty one included, joined with ", ", one `char` per octet. `None` where
/// the section has no line of it.
///
/// Not [`combined_field_value_as_written`], which leaves an empty line out
/// because a `#rule` list's empty line is that list with no element (RFC 9110
/// § 5.6.1.1). A Structured Field has no `#rule`: § 4.2 parses the join, and an
/// empty line between two others joins to two commas with nothing between them,
/// which fails parsing. `Sec-CH-UA` written as `"A";v="1"`, an empty line and
/// `"B";v="2"` passed that way while `Priority` written the same way was
/// reported.
///
/// [`combined_field_value_as_written`]: crate::helpers::headers::combined_field_value_as_written
// cite(RFC 9651 § 4.2): "When generating input_bytes, parsers MUST combine all field lines in the same section (header or trailer) that case-insensitively match the field name into one comma-separated field-value, as per Section 5.2 of [HTTP]; this assures that the entire field value is processed correctly."
pub(crate) fn joined_input_string(headers: &hyper::HeaderMap, name: &str) -> Option<String> {
    let lines: Vec<String> = headers
        .get_all(name)
        .iter()
        .map(crate::helpers::headers::field_line_as_written)
        .collect();
    (!lines.is_empty()).then(|| lines.join(", "))
}

/// The members of a Structured Fields List or Dictionary.
// cite(RFC 9651 § 4.2.1): "Given an ASCII string as input_string, return an array of (item_or_inner_list, parameters) tuples."
pub(crate) fn split_commas_outside_quotes(s: &str) -> Vec<&str> {
    split_top_level(s, b',')
}

/// The parameters hanging off a Structured Fields Item or Inner List.
pub(crate) fn split_semicolons_outside_quotes(s: &str) -> Vec<&str> {
    split_top_level(s, b';')
}

pub(crate) fn split_spaces_outside_quotes(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let bytes = s.as_bytes();
    let mut scan = QuoteScan::default();
    for (i, &b) in bytes.iter().enumerate() {
        if !scan.outside(b as char) {
            continue;
        }
        if b == b' ' {
            if start <= i {
                parts.push(trim_ows(&s[start..i]));
            }
            start = i + 1;
            while start < bytes.len() && bytes[start] == b' ' {
                start += 1;
            }
        }
    }
    if start >= bytes.len() {
        parts.push("");
    } else {
        parts.push(trim_ows(&s[start..]));
    }
    parts
}

/// Byte offset of the first `ch` outside a quoted-string, or `None`.
///
/// `char_indices`, not `chars().enumerate()`: every caller feeds the answer to
/// `split_at`, which counts bytes. The two agree on the ASCII that § 4.2 step 1
/// admits and disagree the moment anything else reaches here, and disagreeing
/// with `split_at` is a panic rather than a wrong answer.
pub(crate) fn find_char_outside_quotes(s: &str, ch: char) -> Option<usize> {
    let mut scan = QuoteScan::default();
    for (i, c) in s.char_indices() {
        if scan.outside(c) && c == ch {
            return Some(i);
        }
    }
    None
}

pub(crate) fn is_quoted_string(s: &str) -> bool {
    let bytes = s.as_bytes();
    // cite(RFC 9651 § 4.2.5): "If the first character of input_string is not DQUOTE, fail parsing."
    if bytes.len() < 2 || bytes[0] != b'"' {
        return false;
    }
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 1;
                // cite(RFC 9651 § 4.2.5): "If next_char is not DQUOTE or "\", fail parsing."
                if i >= bytes.len() || (bytes[i] != b'"' && bytes[i] != b'\\') {
                    return false;
                }
            }
            // cite(RFC 9651 § 4.2.5): "Else, if char is DQUOTE, return output_string."
            b'"' => return i == bytes.len() - 1,
            // cite(RFC 9651 § 4.2.5): "Else, if char is in the range %x00-1f or %x7f-ff (i.e., it is not in VCHAR or SP), fail parsing."
            b if !(0x20..=0x7e).contains(&b) => return false,
            _ => {}
        }
        i += 1;
    }
    // cite(RFC 9651 § 4.2.5): "Reached the end of input_string without finding a closing DQUOTE; fail parsing."
    false
}

/// The `b64_content` between a Byte Sequence's colons, if the text gets past
/// § 4.2.7's delimiters and its alphabet; `None` otherwise.
///
/// The steps before the decoding, apart, for a caller that decodes the content
/// itself and names how the decoding failed: a digest's value says which
/// quantum is malformed, where [`is_byte_sequence`] can only say it is no Byte
/// Sequence.
pub(crate) fn byte_sequence_content(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    // cite(RFC 9651 § 4.2.7): "If the first character of input_string is not ":", fail parsing."
    // cite(RFC 9651 § 4.2.7): "If there is not a ":" character before the end of input_string, fail parsing."
    if bytes.len() < 2 || bytes[0] != b':' || bytes[bytes.len() - 1] != b':' {
        return None;
    }
    let inner = &s[1..s.len() - 1];
    // Nothing above requires `inner` to be non-empty, and nothing below rejects it
    // for being empty: `::` is a Byte Sequence carrying zero bytes.
    //
    // cite(RFC 9651 § 4.2.7): "If b64_content contains a character not included in ALPHA, DIGIT, "+", "/", and "=", fail parsing."
    inner
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
        .then_some(inner)
}

pub(crate) fn is_byte_sequence(s: &str) -> bool {
    let Some(inner) = byte_sequence_content(s) else {
        return false;
    };
    // The alphabet is not the last step. The next one decodes, and a decoding
    // that fails fails the parse; RFC 4648's "=" pads the end of the encoding
    // and nothing else, so `=aGVsbG8=` and `a=GVsbG8=` decode in no
    // implementation. This used to stop at the alphabet, reading the sentence
    // above as admitting "=" anywhere. What § 4.2.7 asks parsers to tolerate is
    // the padding's *amount* -- absent, or a decoder that cannot refuse the
    // wrong count -- so a run of "=" at the end is accepted however long, which
    // is Appendix C's `*( ALPHA / DIGIT / "+" / "/" ) *"="` exactly.
    //
    // cite(RFC 9651 § 4.2.7): "Let binary_content be the result of base64-decoding [RFC4648] b64_content, synthesizing padding if necessary (note the requirements about recipient behavior below). If base64 decoding fails, parsing fails."
    // cite(RFC 4648 § 4): "When fewer than 24 input bits are available in an input group, bits with value zero are added (on the right) to form an integral number of 6-bit groups. Padding at the end of the data is performed using the '=' character."
    !inner.trim_end_matches('=').contains('=')
}

/// Validate an SF `key` -- a parameter key or a Dictionary member key.
///
/// `lcalpha` is spelled `is_ascii_lowercase` here. The RFC only expands the term
/// in Appendix C's ABNF, so what is cited for it instead is § 3.1.2's statement
/// of the consequence, which is the half a reader of this code needs.
pub(crate) fn is_valid_sf_key(k: &str) -> bool {
    let mut chars = k.chars();
    let first = match chars.next() {
        Some(c) => c,
        None => return false,
    };
    // cite(RFC 9651 § 3.1.2): "Note that parameters are ordered, and parameter keys cannot contain uppercase letters."
    // cite(RFC 9651 § 4.2.3.3): "If the first character of input_string is not lcalpha or "*", fail parsing."
    if !(first.is_ascii_lowercase() || first == '*') {
        return false;
    }
    // cite(RFC 9651 § 4.2.3.3): "If the first character of input_string is not one of lcalpha, DIGIT, "_", "-", ".", or "*", return output_string."
    for c in chars {
        if !(c.is_ascii_lowercase()
            || c.is_ascii_digit()
            || c == '_'
            || c == '-'
            || c == '.'
            || c == '*')
        {
            return false;
        }
    }
    true
}

/// Why a value is no SF key, and what to write instead where one change makes
/// it one; `None` when it is a key.
///
/// **The repair is offered only where it is true.** A key is lowercase, and
/// the deployed shape of this is an algorithm or a directive spelled in its
/// registry's capitals, `SHA-256` for `sha-256`, so lowercasing is the repair
/// worth naming. But lowercasing changes no character outside ASCII letters,
/// and a key holding one was told to "try" the very value that failed; such a
/// key is told which character no key holds instead.
// cite(RFC 9651 § 4.2.3.3): "If the first character of input_string is not lcalpha or "*", fail parsing."
pub(crate) fn sf_key_refusal(k: &str) -> Option<String> {
    if is_valid_sf_key(k) {
        return None;
    }
    let lower = k.to_ascii_lowercase();
    if is_valid_sf_key(&lower) {
        return Some(format!(
            "keys are lowercase: write '{}'",
            crate::helpers::shown::shown_in_finding(&lower)
        ));
    }
    let mut chars = lower.chars();
    let Some(first) = chars.next() else {
        return Some("a key holds at least one character, and this one holds none".into());
    };
    if !(first.is_ascii_lowercase() || first == '*') {
        return Some(format!(
            "a key begins with a lowercase letter or '*', and this one begins with {}",
            crate::helpers::shown::describe_char(first)
        ));
    }
    chars
        .find(|&c| {
            !(c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | '.' | '*'))
        })
        .map(|c| {
            format!(
                "{} is no character a key holds: past its first, each is a lowercase letter, a digit, '_', '-', '.' or '*'",
                crate::helpers::shown::describe_char(c)
            )
        })
}

/// Validate an SF Integer or Decimal.
///
/// § 4.2.4 parses both with one algorithm and decides which it has by whether a
/// "." arrives, which is why one predicate answers for both types here.
pub(crate) fn is_number(s: &str) -> bool {
    // cite(RFC 9651 § 4.2.4): "If the first character of input_string is "-", consume it and set sign to -1."
    let magnitude = s.strip_prefix('-').unwrap_or(s);
    match magnitude.split_once('.') {
        Some((integer, fractional)) => {
            // cite(RFC 9651 § 4.2.4): "If input_number contains more than 12 characters, fail parsing."
            // cite(RFC 9651 § 4.2.4): "If the final character of input_number is ".", fail parsing."
            // cite(RFC 9651 § 4.2.4): "If the number of characters after "." in input_number is greater than three, fail parsing."
            !integer.is_empty()
                && integer.len() <= 12
                && integer.chars().all(|c| c.is_ascii_digit())
                && (1..=3).contains(&fractional.len())
                && fractional.chars().all(|c| c.is_ascii_digit())
        }
        None => {
            // cite(RFC 9651 § 4.2.4): "If the first character of input_string is not a DIGIT, fail parsing."
            // cite(RFC 9651 § 4.2.4): "If type is "integer" and input_number contains more than 15 characters, fail parsing."
            !magnitude.is_empty()
                && magnitude.len() <= 15
                && magnitude.chars().all(|c| c.is_ascii_digit())
        }
    }
}

/// Validate an SF Integer specifically -- a § 4.2.4 number with no "." in it.
///
/// `is_number` answers for the Integer and the Decimal together because the
/// algorithm parses both and only decides which it has at the ".". Callers for
/// whom the two are different things -- a field that defines a member as an
/// Integer, so a Decimal there is a value of unexpected type -- ask this instead.
///
// cite(RFC 9651 § 3.3.2): "Decimals are numbers with an integer and a fractional component."
pub(crate) fn is_integer(s: &str) -> bool {
    !s.contains('.') && is_number(s)
}

/// Validate an SF Token.
///
/// This cannot simply ask `is_tchar`, and the sentence below is why: an SF Token
/// is narrower than RFC 9110's `token` at the front and wider than it afterwards.
/// The tchar set it names is the same one `helpers::token::is_tchar` transcribes,
/// which is what licenses the call.
///
// cite(RFC 9651 § 3.3.4): "Tokens are short textual words that begin with an alphabetic character or "*", followed by zero to many token characters, which are the same as those allowed by the "token" ABNF rule defined in [HTTP] plus the ":" and "/" characters."
pub(crate) fn is_valid_token_like(v: &str) -> bool {
    !v.is_empty() && sf_token_refusal(v).is_none()
}

/// Why a non-empty value is no SF Token, naming the first character that
/// stops it; `None` when it is one.
///
/// **Two alphabets, and the position decides which one is asked.** The first
/// character is ALPHA or `*`, and every later one is a `tchar`, `:` or `/`. So
/// `document/x` is a Token and `-image` is not, where RFC 9110's `token` says
/// the reverse of each. A field defined as a Token, read with
/// `find_invalid_token_char`, refuses the one and admits the other.
///
/// An empty value is the caller's own finding, as it is for every reader that
/// takes a member already cut, and answers `None` here.
// cite(RFC 9651 § 4.2.6): "If the first character of input_string is not ALPHA or "*", fail parsing."
// cite(RFC 9651 § 4.2.6): "If the first character of input_string is not in tchar, ":", or "/", return output_string."
pub(crate) fn sf_token_refusal(v: &str) -> Option<String> {
    let mut chars = v.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '*') {
        return Some(format!(
            "an sf-token begins with a letter or '*', and this one begins with {}",
            crate::helpers::shown::describe_char(first)
        ));
    }
    chars
        .find(|&c| !(crate::helpers::token::is_tchar(c) || c == ':' || c == '/'))
        .map(|c| {
            format!(
                "{} is no character an sf-token holds: past its first, each is a tchar, ':' or '/'",
                crate::helpers::shown::describe_char(c)
            )
        })
}

/// Validate an SF Date.
///
/// A Date is an Integer with a leading "@" and no fractional part, so the
/// bound on its magnitude is § 4.2.4's, which `is_number` already carries.
/// § 3.3.7's "all days in years 1 to 9999" is a floor under what a parser must
/// accept, not a range to enforce -- fifteen digits reach well past it.
///
// cite(RFC 9651 § 3.3.7): "Dates have a data model that is similar to Integers, representing a (possibly negative) delta in seconds from 1970-01-01T00:00:00Z, excluding leap seconds."
pub(crate) fn is_date(s: &str) -> bool {
    // cite(RFC 9651 § 4.2.9): "If the first character of input_string is not "@", fail parsing."
    let Some(rest) = s.strip_prefix('@') else {
        return false;
    };
    // cite(RFC 9651 § 4.2.9): "If output_date is a Decimal, fail parsing."
    is_integer(rest)
}

/// Validate an SF Display String.
///
/// Percent-encoding is the escape here, where a String uses "\", and the two
/// are not interchangeable: a "\" is an ordinary character in a Display String
/// and a bare DQUOTE ends one. The bytes are decoded rather than merely
/// counted because the last step is a UTF-8 check on what they spell, and
/// `%c3` alone is well-formed percent-encoding of an ill-formed sequence.
///
// cite(RFC 9651 § 3.3.8): "In textual HTTP fields, Display Strings are represented in a manner similar to Strings, except that non-ASCII characters are percent-encoded; there is a leading "%" to distinguish them from Strings."
pub(crate) fn is_display_string(s: &str) -> bool {
    // cite(RFC 9651 § 4.2.10): "If the first two characters of input_string are not "%" followed by DQUOTE, fail parsing."
    let Some(rest) = s.strip_prefix("%\"") else {
        return false;
    };
    let bytes = rest.as_bytes();
    let mut decoded: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        // cite(RFC 9651 § 4.2.10): "If char is in the range %x00-1f or %x7f-ff (i.e., it is not in VCHAR or SP), fail parsing."
        if !(0x20..=0x7e).contains(&c) {
            return false;
        }
        if c == b'%' {
            // cite(RFC 9651 § 4.2.10): "Let octet_hex be the result of consuming two characters from input_string."
            if i + 2 >= bytes.len() {
                return false;
            }
            // Read as bytes, never as a `&str` slice: the two positions after a
            // "%" are only known to be ASCII once they have been checked, and
            // slicing `rest` at an offset inside a multi-byte character panics
            // rather than answering false.
            let mut octet = 0u8;
            for &b in &bytes[i + 1..i + 3] {
                // cite(RFC 9651 § 4.2.10): "If octet_hex contains characters outside the range %x30-39 or %x61-66 (i.e., it is not in 0-9 or lowercase a-f), fail parsing."
                let nibble = match b {
                    b'0'..=b'9' => b - b'0',
                    b'a'..=b'f' => b - b'a' + 10,
                    _ => return false,
                };
                octet = (octet << 4) | nibble;
            }
            decoded.push(octet);
            i += 3;
            continue;
        }
        if c == b'"' {
            // cite(RFC 9651 § 4.2.10): "Let unicode_sequence be the result of decoding byte_array as a UTF-8 string (Section 3 of [UTF8])."
            return i == bytes.len() - 1 && std::str::from_utf8(&decoded).is_ok();
        }
        decoded.push(c);
        i += 1;
    }
    false
}

/// Validate a bare Item -- any of the seven types § 4.2.3.1 dispatches on.
///
/// The algorithm chooses by first character and the seven leading characters
/// are disjoint, so asking each predicate in turn answers the same question
/// the dispatch does. What it buys is that a caller cannot enumerate six of
/// them: every place a bare Item is admitted -- a parameter value, an Item's
/// head, an Inner List member -- names this one function.
///
// cite(RFC 9651 § 4.2.3.1): "Otherwise, the item type is unrecognized; fail parsing."
pub(crate) fn is_bare_item(s: &str) -> bool {
    is_number(s)
        || is_quoted_string(s)
        || is_valid_token_like(s)
        || is_byte_sequence(s)
        || is_boolean(s)
        || is_date(s)
        || is_display_string(s)
}

/// The type a bare Item's text has, by RFC 9651's names for them, and the
/// Inner List besides; `None` for text no type derives.
///
/// § 4.2.3.1 tells the types apart by their first character, and so does
/// this, except that a number is an Integer or a Decimal by whether a "."
/// arrives. A caller holding a member a definition gives one type asks this
/// to say which type was written instead.
// cite(RFC 9651 § 4.2.3.1): "If the first character of input_string is a "-" or a DIGIT, return the result of running Parsing an Integer or Decimal (Section 4.2.4) with input_string."
pub(crate) fn bare_item_type(s: &str) -> Option<&'static str> {
    if s.starts_with('(') {
        return Some("Inner List");
    }
    if is_integer(s) {
        Some("Integer")
    } else if is_number(s) {
        Some("Decimal")
    } else if is_quoted_string(s) {
        Some("String")
    } else if is_valid_token_like(s) {
        Some("Token")
    } else if is_byte_sequence(s) {
        Some("Byte Sequence")
    } else if is_boolean(s) {
        Some("Boolean")
    } else if is_date(s) {
        Some("Date")
    } else if is_display_string(s) {
        Some("Display String")
    } else {
        None
    }
}

/// How a policy field's sentence names a bare item that is none of the
/// Tokens the field's processing acts on: a Token as a token, and any other
/// type as the type it parsed as, since being that type and not a Token is
/// why a browser ignores it. `"same-origin"` is a String holding the right
/// word, which WPT's COOP and COEP parsing tests both require a browser to
/// refuse; calling it a token named the one thing it is not.
pub(crate) fn policy_item_named(item: &str) -> String {
    let shown = crate::helpers::shown::shown_in_finding(item);
    match bare_item_type(item) {
        Some(kind) if kind != "Token" => {
            // "Integer" and "Inner List" are the two type names a vowel opens.
            let article = if kind.starts_with('I') { "an" } else { "a" };
            format!("item '{shown}', {article} {kind} and not a Token,")
        }
        _ => format!("token '{shown}'"),
    }
}

/// The word a String holds when it holds no escape, for a sentence that
/// tells a sender to write that word as a Token instead.
pub(crate) fn string_item_content(item: &str) -> Option<&str> {
    (bare_item_type(item) == Some("String"))
        .then(|| &item[1..item.len() - 1])
        .filter(|inner| !inner.contains('\\'))
}

/// Validate an SF Boolean.
// cite(RFC 9651 § 4.2.8): "If the first character of input_string is not "?", fail parsing."
// cite(RFC 9651 § 4.2.8): "No value has matched; fail parsing."
pub(crate) fn is_boolean(s: &str) -> bool {
    s == "?1" || s == "?0"
}

/// § 4.2 steps 1 and 2 -- what a field value must be before any type applies.
///
/// Two checks that precede the choice of Dictionary, List or Item, so they
/// belong to neither and are asked once by whoever is about to parse. `None`
/// means the bytes are admissible; the message names which half failed.
pub(crate) fn sf_field_bytes_invalid(s: &str) -> Option<&'static str> {
    // cite(RFC 9651 § 4.2): "Convert input_bytes into an ASCII string input_string; if conversion fails, fail parsing."
    if !s.is_ascii() {
        return Some("contains a byte outside ASCII");
    }
    // HTAB survives, and it is the one control character that should: joining
    // field lines is where one appears, and § 4.2 says so in as many words.
    // Everything else has no production that admits it -- a String rejects it
    // (§ 4.2.5), a Token has no tchar for it, and the whitespace the algorithms
    // discard is SP or OWS at named points, never inside a value.
    // cite(RFC 9651 § 4.2): "The parsing algorithms for both types allow tab characters, since these might be used to combine field lines by some implementations."
    if s.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Some("contains control characters");
    }
    None
}

/// What a Structured Field failed to be, and which of the catalogue's entries
/// answers for it.
///
/// **A struct rather than a bare enum, because the algorithms nest.** § 4.2.2
/// reads a member, which reads an Item or an Inner List, which reads an Item,
/// which reads its Parameters — and each level words the failure below it into
/// its own frame: `invalid inner-list member '(1abc)': invalid item '1abc'`.
/// The prose is what a caller prints and every one of them prints it; the
/// [`kind`](SfDefect::kind) is the failure at the *bottom* of that chain, which
/// is the one a defect id names. The wrapping constructor is private to this
/// module and changes the wording without touching the kind.
///
/// The alternative — an enum per level, matched by the caller — is what this
/// funnel had before, spelled as `String`, and it is why the two rules reading
/// it could report only "something did not parse".
#[derive(Debug, Clone)]
pub struct SfDefect {
    /// The failure at the bottom of the chain: what a defect id names.
    pub kind: SfDefectKind,
    /// The composed message, worded by every level that framed it.
    pub message: String,
}

/// The four ways a Structured Field stops deriving, each already a member of
/// the catalogue's production subject.
///
/// Deliberately coarser than the algorithms: § 4.2.3.1 dispatches on seven
/// types and fails all of them at one step, so "the item type is unrecognized"
/// is one defect however the value was spelled. What the sender needs to know
/// apart is whether a *name*, a *value* or a *separator* was the thing that did
/// not derive, and whether the value was written wrong or left out — which is
/// the split the closed vocabulary already draws.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SfDefectKind {
    /// A separator with nothing to separate: `a=1,,b=2`, a trailing comma, or
    /// a `;` with no parameter after it.
    MemberEmpty,
    /// A member name or a parameter name that is not a `key`.
    KeyMalformed,
    /// A value slot written and left with nothing in it: `a=`, or a member
    /// that opens on its first `;`.
    ValueEmpty,
    /// A value that derives from none of the seven bare item types.
    ValueMalformed,
    /// An Inner List that opened and never closed.
    InnerListMalformed,
}

impl SfDefect {
    /// A failure at this level.
    fn at(kind: SfDefectKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// The same failure, worded by the level above it. The kind is the inner
    /// one because that is what a recipient's parser stopped on, and it is
    /// what the message's own tail already says.
    fn within(self, message: String) -> Self {
        Self { message, ..self }
    }
}

/// One § 4.2.2 Dictionary member.
///
/// The parameters are not carried, and that is the point rather than an
/// omission: a member's parameters are not part of its value, so a caller
/// asking what `u` was set to gets `3` from `u=3` and from `u=3;foo=bar`
/// alike. `parse_dictionary` has already judged them.
pub(crate) struct DictMember<'a> {
    pub(crate) key: &'a str,
    /// `None` where the member carried no "=", which § 4.2.2 reads as Boolean
    /// true -- a distinct thing from a member whose value is the Boolean `?1`,
    /// and only because both spell the same value does the distinction not
    /// matter to a caller that only wants the value.
    pub(crate) value: Option<&'a str>,
}

/// § 4.2.2 -- comma-separated `key` or `key=value` members, each parameterizable.
///
/// The members come back in the order they were written, duplicates included:
/// § 4.2.2 resolves a repeated key in favour of the last, and a caller that
/// knows its field is a Dictionary is the only one in a position to say that a
/// dropped earlier member was meant to do something.
pub(crate) fn parse_dictionary(s: &str) -> Result<Vec<DictMember<'_>>, SfDefect> {
    // cite(RFC 9651 § 4.2): "Discard any leading SP characters from input_string."
    let s = trim_ows(s);
    // An empty field value is an empty Dictionary, not a failure -- the
    // algorithm's last step says so, and it is why a bare `Priority:` costs
    // nothing rather than discarding a policy that was never there.
    // cite(RFC 9651 § 4.2.2): "No structured data has been found; return dictionary (which is empty)."
    if s.is_empty() {
        return Ok(Vec::new());
    }
    let mut members = Vec::new();
    let split = split_commas_outside_quotes(s);
    for (at, m) in split.iter().enumerate() {
        let m = trim_ows(m);
        // cite(RFC 9651 § 4.2.2): "If input_string is empty, there is a trailing comma; fail parsing."
        if m.is_empty() {
            return Err(empty_member("dictionary", s, at, split.len()));
        }
        // The key is read first and the "=" has to be the character right after
        // it, which is why the head is isolated before looking for one. Reading
        // the member's first "=" instead finds the one in `flag;p=1` and blames
        // a key of `flag;p`, which is not a key and not what is wrong.
        // cite(RFC 9651 § 4.2.2): "Let this_key be the result of running Parsing a Key (Section 4.2.3.3) with input_string."
        if let Some(defect) = parameter_whitespace(m) {
            return Err(defect);
        }
        let parts = split_semicolons_outside_quotes(m);
        let head = parts.first().map(|p| trim_ows(p)).unwrap_or("");
        // cite(RFC 9651 § 4.2.2): "If the first character of input_string is "=":"
        let (key, value) = match find_char_outside_quotes(head, '=') {
            Some(eq) => {
                let (k, v) = head.split_at(eq);
                if let Some(defect) = whitespace_beside_equals(k, &v[1..]) {
                    return Err(defect);
                }
                (trim_ows(k), Some(trim_ows(&v[1..])))
            }
            // cite(RFC 9651 § 4.2.2): "Let value be Boolean true."
            None => (head, None),
        };
        if !is_valid_sf_key(key) {
            return Err(SfDefect::at(
                SfDefectKind::KeyMalformed,
                format!("invalid dictionary key '{}'", key),
            ));
        }
        if let Some(value) = value {
            // cite(RFC 9651 § 4.2.2): "Let member be the result of running Parsing an Item or Inner List (Section 4.2.1.1) with input_string."
            if let Some(defect) = parse_member_value(value) {
                let message = format!("invalid value for key '{}': {}", key, defect.message);
                return Err(defect.within(message));
            }
        }
        if let Some(defect) = parse_parameters(&parts[1..]) {
            let message = format!("{} on member '{}'", defect.message, key);
            return Err(defect.within(message));
        }
        members.push(DictMember { key, value });
    }
    Ok(members)
}

/// An empty member of a List or Dictionary, named with the value it is in and
/// the comma that made it.
///
/// The member is empty, so it has nothing of its own to show, and the sentence
/// was the same for every field value that drew it; the value and which comma
/// it is -- the first, the last, or one beside another -- are where the line
/// is and what to delete.
fn empty_member(structure: &str, value: &str, at: usize, of: usize) -> SfDefect {
    let comma = if at == 0 {
        "a leading comma"
    } else if at + 1 == of {
        "a trailing comma"
    } else {
        "two commas with nothing between them"
    };
    SfDefect::at(
        SfDefectKind::MemberEmpty,
        format!(
            "empty {structure} member in '{}', from {comma}",
            crate::helpers::shown::shown_in_finding(trim_ows(value))
        ),
    )
}

/// § 4.2.1 -- a comma-separated sequence of Items or Inner Lists.
pub(crate) fn parse_list(s: &str) -> Option<SfDefect> {
    let s = trim_ows(s);
    // An empty field value is an empty List, as it is an empty Dictionary
    // below. Every caller but one guarded it before asking, and the one that
    // did not reported `Sec-CH-UA:` as a list with an empty member.
    // cite(RFC 9651 § 4.2.1): "No structured data has been found; return members (which is empty)."
    if s.is_empty() {
        return None;
    }
    let split = split_commas_outside_quotes(s);
    for (at, m) in split.iter().enumerate() {
        let m = trim_ows(m);
        // Step 2.6 names the common way to reach this: a trailing comma leaves
        // an empty string where a member was expected. A doubled comma is the
        // same shape one step earlier.
        // cite(RFC 9651 § 4.2.1): "If input_string is empty, there is a trailing comma; fail parsing."
        if m.is_empty() {
            return Some(empty_member("list", s, at, split.len()));
        }
        // cite(RFC 9651 § 4.2.1): "Append the result of running Parsing an Item or Inner List (Section 4.2.1.1) with input_string to members."
        if let Some(defect) = parse_item_or_inner_list(m) {
            let message = format!("invalid list member '{}': {}", m, defect.message);
            return Some(defect.within(message));
        }
    }
    None
}

/// § 4.2.1.1 -- an Item or an Inner List, either of them parameterized.
pub(crate) fn parse_item_or_inner_list(s: &str) -> Option<SfDefect> {
    if let Some(defect) = parameter_whitespace(s) {
        return Some(defect);
    }
    let parts = split_semicolons_outside_quotes(s);
    let head = parts.first().map(|p| trim_ows(p)).unwrap_or("");
    parse_member_value(head).or_else(|| parse_parameters(&parts[1..]))
}

/// The head of a § 4.2.1.1 member: a bare Item, or an Inner List.
// cite(RFC 9651 § 4.2.1.1): "If the first character of input_string is "(", return the result of running Parsing an Inner List (Section 4.2.1.2) with input_string."
pub(crate) fn parse_member_value(head: &str) -> Option<SfDefect> {
    if head.is_empty() {
        return Some(SfDefect::at(SfDefectKind::ValueEmpty, "empty value"));
    }
    if head.starts_with('(') {
        return parse_inner_list(head);
    }
    if !is_bare_item(head) {
        return Some(SfDefect::at(
            SfDefectKind::ValueMalformed,
            format!(
                "invalid item '{}'",
                crate::helpers::shown::shown_in_finding(head)
            ),
        ));
    }
    None
}

/// The first character after the `)` that closes an Inner List, when the
/// member goes on past it.
///
/// **A `)` before the end closed the list, and § 4.2.1.2 returned there.**
/// `(a)x` is a whole Inner List with `x` after it, and what fails is the
/// member's caller: § 4.2.1 discards OWS after a member and fails on anything
/// but a comma, the sentence `a x` already fails. Reporting it as a list that
/// never closed named the one delimiter it has. A `)` inside a String is
/// data, so the close is found outside quotes; the whitespace § 4.2.1
/// discards is skipped, so the character named is the one that failed.
// cite(RFC 9651 § 4.2.1.2): "If the first character of input_string is ")":"
// cite(RFC 9651 § 4.2.1): "Consume the first character of input_string; if it is not ",", fail parsing."
fn after_inner_list_close(head: &str) -> Option<char> {
    let mut scan = QuoteScan::default();
    let close = head
        .char_indices()
        .skip(1)
        .find(|&(_, c)| scan.outside(c) && c == ')')?
        .0;
    trim_ows(&head[close + 1..]).chars().next()
}

/// § 4.2.1.2 -- space-separated Items between parentheses.
pub(crate) fn parse_inner_list(head: &str) -> Option<SfDefect> {
    // cite(RFC 9651 § 4.2.1.2): "The end of the Inner List was not found; fail parsing."
    if head.len() < 2 || !head.ends_with(')') {
        if let Some(c) = after_inner_list_close(head) {
            return Some(SfDefect::at(
                SfDefectKind::ValueMalformed,
                format!(
                    "{} follows the ')' that closes the inner list '{}'",
                    crate::helpers::shown::describe_char(c),
                    head
                ),
            ));
        }
        return Some(SfDefect::at(
            SfDefectKind::InnerListMalformed,
            format!("unterminated inner list '{}'", head),
        ));
    }
    let inner = &head[1..head.len() - 1];

    // Space is the member separator here, but not every space separates. Where
    // one follows a ";" it belongs to the parameters of the member before it --
    // `("foo"; a=1;b=2)` is one String with two parameters, and it is the RFC's
    // own example -- so that part is rejoined rather than started as a member.
    // cite(RFC 9651 § 4.2.3.2): "Discard any leading SP characters from input_string."
    let mut members: Vec<String> = Vec::new();
    for part in split_spaces_outside_quotes(inner) {
        let part = trim_ows(part);
        // A run of spaces, or a space before the closing paren, leaves an empty
        // string here and means nothing: the loop discards leading SP before
        // deciding whether the list has ended, so `(a  b)`, `( a)` and `(a )`
        // are all the same list. This used to report each of them.
        // cite(RFC 9651 § 4.2.1.2): "Discard any leading SP characters from input_string."
        if part.is_empty() {
            continue;
        }
        match members.last_mut() {
            Some(prev) if prev.ends_with(';') => prev.push_str(part),
            _ => members.push(part.to_string()),
        }
    }

    for m in &members {
        // An Item, not an Item-or-Inner-List: Inner Lists do not nest, and the
        // bare-item dispatch has no branch for "(".
        // cite(RFC 9651 § 4.2.1.2): "Let item be the result of running Parsing an Item (Section 4.2.3) with input_string."
        if let Some(defect) = parse_item(m) {
            let message = format!("invalid inner-list member '{}': {}", m, defect.message);
            return Some(defect.within(message));
        }
    }
    // The members derive, and the splitter that cut them trimmed SP and HTAB
    // from each, which is the top-level structure's OWS and not this one's:
    // inside an Inner List only SP is discarded, and a tab after a member is a
    // character that is neither SP nor ")". `(1\t 42)` read as `(1 42)`.
    // cite(RFC 9651 § 4.2.1.2): "If the first character of input_string is not SP or ")", fail parsing."
    if find_char_outside_quotes(inner, '\t').is_some() {
        return Some(SfDefect::at(
            SfDefectKind::ValueMalformed,
            format!(
                "a tab inside the inner list '{}', where only spaces separate its members",
                crate::helpers::shown::shown_in_finding(head)
            ),
        ));
    }
    None
}

/// An Item cut into its bare item and its parameters, with the first defect in
/// the parameters.
///
/// **This is the reader for a field defined as a bare type.** A specification
/// that says its field's value "is a token" or "is a boolean" has defined an
/// Item, and an Item carries parameters whether or not the field names any, so
/// what the definition constrains is the bare item alone. A reader comparing
/// the whole value against the bare item's alphabet takes a parameter's `;` for
/// a character the token may not hold, and a reader counting commas takes one
/// inside a parameter's String for a second value. Neither is anything the
/// sender wrote wrong.
///
/// The bare item comes back unjudged, since its type is the caller's question
/// and the field's definition is what names it, and untrimmed: § 4.2.3 reads
/// the parameters from the octet after the bare item, so nothing stands
/// between the two, and a trim here would hand back a value the sender did not
/// write — `str::trim` takes %xA0 read as U+00A0, which no Item prints.
// cite(RFC 9651 § 2.3): "Fields that erroneously defined as another type (e.g., Integer) are assumed to be Items (i.e., they allow Parameters)."
pub(crate) fn split_item(s: &str) -> (&str, Option<SfDefect>) {
    split_item_raw(s)
}

/// [`split_item`] for a caller that judges the bare item and then the
/// parameters, in § 4.2.3's order: a space or tab between the bare item and
/// its `;` is not part of the bare item, which parsing has finished by then,
/// but the parameters' defect, which `split_item` already returns. Judged on
/// the untrimmed piece, `Origin-Agent-Cluster: ?1 ;a` was "'?1 ' is not a
/// structured-field boolean" and `Sec-Fetch-Dest: document ;a` "' ' is no
/// character an sf-token holds", where the boolean and the token parse and
/// the space before the `;` is what does not. Sec-Fetch-User, which asks the
/// parameters first, already said that.
// cite(RFC 9651 § 4.2.3): "Let bare_item be the result of running Parsing a Bare Item (Section 4.2.3.1) with input_string."
pub(crate) fn split_item_as_parsed(s: &str) -> (&str, Option<SfDefect>) {
    match split_item_raw(s) {
        (bare, Some(defect)) if bare.ends_with([' ', '\t']) => {
            (bare.trim_end_matches([' ', '\t']), Some(defect))
        }
        item => item,
    }
}

fn split_item_raw(s: &str) -> (&str, Option<SfDefect>) {
    match find_char_outside_quotes(s, ';') {
        None => (s, None),
        Some(at) => {
            let parts = split_semicolons_outside_quotes(&s[at..]);
            let defect = parameter_whitespace(s).or_else(|| parse_parameters(&parts[1..]));
            (&s[..at], defect)
        }
    }
}

/// The bare item an Item field line states, for a rule that consumes the
/// field rather than judging it; `None` when its parameters do not parse.
///
/// **A rule reading which token a field names, to decide something else,
/// reads the same bare item the field's value rule does.** `Sec-Fetch-Mode:
/// navigate;x=1` is the mode `navigate` to the rule that judges the field, and
/// a rule comparing the whole line against `"navigate"` read it as no mode at
/// all, so the two disagreed about one value: the CORS check was said to read
/// a navigation's response, and a Lax cookie on a cross-site navigation was
/// said to be sent where it may not go.
///
/// Parameters that do not parse fail the field (RFC 9651 § 4.2), and a field
/// that failed is ignored, so it states no bare item at all. The value is
/// trimmed of `OWS` first, as a field line's own reader would.
// cite(RFC 9651 § 2.3): "Fields that erroneously defined as another type (e.g., Integer) are assumed to be Items (i.e., they allow Parameters)."
// cite(RFC 9651 § 4.2): "If parsing fails, either the entire field value MUST be ignored (i.e., treated as if the field were not present in the section), or alternatively the complete HTTP message MUST be treated as malformed."
pub(crate) fn item_bare(line: &str) -> Option<&str> {
    match split_item(trim_ows(line)) {
        (bare, None) => Some(bare),
        (_, Some(_)) => None,
    }
}

/// The value an Item's parameter named `key` holds, as written; `None` when no
/// parameter has that key.
///
/// For an Item that parsed, cut where `split_item` cuts it. A key written
/// twice holds its last value, and a key written bare holds the Boolean true,
/// which is the text `?1` here: a caller asking for a parameter's type asks it
/// of what the parse produced, not of what the line spelled.
// cite(RFC 9651 § 4.2.3.2): "If parameters already contains a key param_key (comparing character for character), overwrite its value with param_value."
pub(crate) fn item_parameter<'a>(item: &'a str, key: &str) -> Option<&'a str> {
    let at = find_char_outside_quotes(item, ';')?;
    split_semicolons_outside_quotes(&item[at..])
        .into_iter()
        .skip(1)
        .rev()
        .find_map(|parameter| match find_char_outside_quotes(parameter, '=') {
            Some(eq) => (trim_ows(&parameter[..eq]) == key).then(|| trim_ows(&parameter[eq + 1..])),
            None => (trim_ows(parameter) == key).then_some("?1"),
        })
}

/// The repair for a parameter `key` a definition types as a String, written
/// as the bare-item type `written` with the text `value`: the same text
/// quoted, when it is a Token, since every character a Token holds is one a
/// String holds unescaped; otherwise only the type to write, since the
/// value's text is not the String meant.
// cite(RFC 9651 § 3.3.3): "Strings are zero or more printable ASCII [RFC0020] characters (i.e., the range %x20 to %x7E)."
pub(crate) fn string_repair(key: &str, written: &str, value: &str) -> String {
    if written == "Token" {
        format!("; write {key}=\"{value}\"")
    } else {
        format!("; write {key} as a String")
    }
}

/// § 4.2.3 -- a bare Item and its Parameters.
pub(crate) fn parse_item(s: &str) -> Option<SfDefect> {
    if let Some(defect) = parameter_whitespace(s) {
        return Some(defect);
    }
    let parts = split_semicolons_outside_quotes(s);
    let head = parts.first().map(|p| trim_ows(p)).unwrap_or("");
    if head.is_empty() {
        return Some(SfDefect::at(SfDefectKind::ValueEmpty, "empty item"));
    }
    // cite(RFC 9651 § 4.2.3): "Let bare_item be the result of running Parsing a Bare Item (Section 4.2.3.1) with input_string."
    if !is_bare_item(head) {
        return Some(SfDefect::at(
            SfDefectKind::ValueMalformed,
            format!(
                "invalid item '{}'",
                crate::helpers::shown::shown_in_finding(head)
            ),
        ));
    }
    // cite(RFC 9651 § 4.2.3): "Let parameters be the result of running Parsing Parameters (Section 4.2.3.2) with input_string."
    parse_parameters(&parts[1..])
}

/// The whitespace § 4.2.3.2 does not skip around a member's parameters,
/// read from the member as written: before a `;`, a tab after one (only
/// spaces are discarded there), and beside a parameter's `=`. The member was
/// trimmed by the walk that cut it, so whitespace at a piece's end can only
/// stand before a `;`.
// cite(RFC 9651 § 4.2.3.2): "If the first character of input_string is not ";", exit the loop."
// cite(RFC 9651 § 4.2.3.2): "Discard any leading SP characters from input_string."
fn parameter_whitespace(member: &str) -> Option<SfDefect> {
    let pieces = crate::helpers::list::split_top_level_as_written(member, b";");
    let last = pieces.len().checked_sub(1)?;
    for (at, piece) in pieces.iter().enumerate() {
        if at < last && piece.ends_with([' ', '\t']) {
            return Some(SfDefect::at(
                SfDefectKind::ValueMalformed,
                format!(
                    "whitespace before the ';' after '{}', where the next parameter follows it directly",
                    trim_ows(piece)
                ),
            ));
        }
        if at == 0 {
            continue;
        }
        let after_sp = piece.trim_start_matches(' ');
        if after_sp.starts_with('\t') {
            return Some(SfDefect::at(
                SfDefectKind::KeyMalformed,
                "a tab after a ';', where only spaces may stand before the parameter's key",
            ));
        }
        if let Some(eq) = find_char_outside_quotes(after_sp, '=') {
            if let Some(defect) = whitespace_beside_equals(&after_sp[..eq], &after_sp[eq + 1..]) {
                return Some(defect);
            }
        }
    }
    None
}

/// Whitespace beside a key's `=`, in a parameter or a Dictionary member,
/// which neither algorithm skips: the `=` is the character right after the
/// key, and the value is parsed from the character right after the `=`.
// cite(RFC 9651 § 4.2.3.2): "If the first character of input_string is "=":"
fn whitespace_beside_equals(key: &str, value: &str) -> Option<SfDefect> {
    if key.ends_with([' ', '\t']) {
        return Some(SfDefect::at(
            SfDefectKind::KeyMalformed,
            format!("whitespace between the key '{}' and its '='", trim_ows(key)),
        ));
    }
    value.starts_with([' ', '\t']).then(|| {
        SfDefect::at(
            SfDefectKind::ValueMalformed,
            format!("whitespace after the '=' of the key '{}'", trim_ows(key)),
        )
    })
}

/// The finding for an Item field written on more than one line: the shared
/// singleton sentence, and what the join costs a recipient. The lines recombine
/// with a comma, an Item's parse stops before it, and § 4.2 fails a parse that
/// leaves input behind, so a recipient discards the whole field, not one line.
///
/// **Unless the comma lands inside a String.** A line that leaves a String open
/// and a later line that closes it join into one Item whose String holds the
/// comma the join wrote: `require-corp; report-to="data:` and `"` are
/// `require-corp; report-to="data:, "`, which parses, and WPT's
/// Cross-Origin-Embedder-Policy parsing tests require a browser to enforce it.
/// The sentence used to say every such field was discarded.
// cite(RFC 9651 § 4.2): "If input_string is not empty, fail parsing."
// cite(RFC 9651 § 4.2): "If parsing fails, either the entire field value MUST be ignored (i.e., treated as if the field were not present in the section), or alternatively the complete HTTP message MUST be treated as malformed."
// cite(RFC 9651 § 4.2): "When generating input_bytes, parsers MUST combine all field lines in the same section (header or trailer) that case-insensitively match the field name into one comma-separated field-value"
pub(crate) fn repeated_item_field_sentence(
    headers: &hyper::HeaderMap,
    field: &str,
    lines: usize,
) -> String {
    let name = field.to_ascii_lowercase();
    let joined = crate::helpers::headers::field_lines_as_written(headers, &name)
        .iter()
        .map(|line| trim_ows(line))
        .collect::<Vec<_>>()
        .join(", ");
    let cost = if parse_item(&joined).is_none() {
        "Parsed as the Item the field is, the joined value is one Item only because a String \
         left open on one line closes on a later one, so a recipient reads the comma the join \
         wrote as part of that String, a value no single line states: write the one line"
    } else {
        "Parsed as the Item the field is, the joined value fails at its comma, so a \
         recipient discards the whole field: write the one line"
    };
    format!(
        "{}. {cost}",
        crate::helpers::headers::singleton_field_preamble(
            field,
            lines,
            &crate::helpers::headers::joined_field_lines_shown(headers, &name),
            "the field is one Structured Field Item, not a List",
        )
    )
}

/// The parameter keys written more than once on the one Item a field line
/// holds, for the fields whose value is an Item and whose own rule reads it:
/// `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`, the two
/// `Sec-Fetch-*` Items and `Origin-Agent-Cluster`. Each of those rules asked
/// it with the same eight lines, and the three that had not yet left
/// `Sec-Fetch-Dest: image;a=1;a=2` unread.
///
/// Nothing for a field written on several lines, which is its own defect, or
/// for a line that does not parse as an Item, which is the reader's other
/// finding: the keys of a value a recipient discards are not keys it kept.
pub(crate) fn item_line_repeated_parameter_keys(
    headers: &hyper::HeaderMap,
    name: &str,
) -> Vec<String> {
    let mut lines = headers.get_all(name).iter();
    let (Some(hv), None) = (lines.next(), lines.next()) else {
        return Vec::new();
    };
    let line = crate::helpers::headers::field_line_as_written(hv);
    let val = trim_ows(&line);
    if parse_item(val).is_some() {
        return Vec::new();
    }
    repeated_parameter_keys(val)
        .into_iter()
        .map(str::to_string)
        .collect()
}

/// The parameter keys one member writes more than once, each once, in the
/// order of their second appearance. The member has parsed; an Inner List's
/// own items carry parameters of their own, so only the ones after its `)`
/// are the member's.
// cite(RFC 9651 § 4.2.3.2): "If parameters already contains a key param_key (comparing character for character), overwrite its value with param_value."
pub(crate) fn repeated_parameter_keys(member: &str) -> Vec<&str> {
    let member = trim_ows(member);
    let tail = if member.starts_with('(') {
        match find_char_outside_quotes(member, ')') {
            Some(close) => &member[close + 1..],
            None => return Vec::new(),
        }
    } else {
        member
    };
    let mut seen: Vec<&str> = Vec::new();
    let mut repeated: Vec<&str> = Vec::new();
    for part in split_semicolons_outside_quotes(tail).into_iter().skip(1) {
        let key = trim_ows(part.split('=').next().unwrap_or(""));
        if key.is_empty() {
            continue;
        }
        if seen.contains(&key) {
            if !repeated.contains(&key) {
                repeated.push(key);
            }
        } else {
            seen.push(key);
        }
    }
    repeated
}

/// § 4.2.3.2 -- `;key` or `;key=value`, where a value is any bare Item.
///
/// Every one of the seven types is admitted here, and the four that used to be
/// is the shorter list. A byte sequence was rejected outright, so `foo;bar=:YWJj:`
/// -- an ordinary parameterized token -- was reported as invalid.
///
// cite(RFC 9651 § 3.1.2): "The keys are unique within the scope of the Parameters they occur within, and the values are bare items (i.e., they themselves cannot be parameterized; see Section 3.3)."
pub(crate) fn parse_parameters(parts: &[&str]) -> Option<SfDefect> {
    for p in parts {
        let p = trim_ows(p);
        if p.is_empty() {
            // A `;` with nothing after it, which the algorithm reaches by a
            // different door than a `,` does: § 4.2.3.2 consumes the ";" and
            // then runs Parsing a Key on what is left, so it is § 4.2.3.3 that
            // refuses an empty string. What the sender wrote is still a
            // separator with nothing to separate, which is the entry that
            // names it.
            return Some(SfDefect::at(SfDefectKind::MemberEmpty, "empty parameter"));
        }
        match find_char_outside_quotes(p, '=') {
            Some(eq) => {
                let (k, v) = p.split_at(eq);
                let (k, v) = (trim_ows(k), trim_ows(&v[1..]));
                // cite(RFC 9651 § 4.2.3.2): "Let param_key be the result of running Parsing a Key (Section 4.2.3.3) with input_string."
                if !is_valid_sf_key(k) {
                    return Some(SfDefect::at(
                        SfDefectKind::KeyMalformed,
                        format!(
                            "invalid parameter key '{}'",
                            crate::helpers::shown::shown_in_finding(k)
                        ),
                    ));
                }
                // cite(RFC 9651 § 4.2.3.2): "Let param_value be the result of running Parsing a Bare Item (Section 4.2.3.1) with input_string."
                if !is_bare_item(v) {
                    return Some(SfDefect::at(
                        SfDefectKind::ValueMalformed,
                        format!(
                            "invalid parameter value '{}' for key '{}'",
                            crate::helpers::shown::shown_in_finding(v),
                            crate::helpers::shown::shown_in_finding(k)
                        ),
                    ));
                }
            }
            // A parameter with no "=" is the Boolean true, spelled the way § 3.1.2
            // requires it be spelled, so only the key is left to check.
            // cite(RFC 9651 § 4.2.3.2): "Let param_value be Boolean true."
            None => {
                if !is_valid_sf_key(p) {
                    return Some(SfDefect::at(
                        SfDefectKind::KeyMalformed,
                        format!("invalid parameter '{}'", p),
                    ));
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// An empty member names the value it is in and which comma made it, in a
    /// List and in a Dictionary alike: "empty list member" was the sentence
    /// for every value that drew it.
    #[rstest]
    #[case::list_trailing(true, "a, b,", "in 'a, b,', from a trailing comma")]
    #[case::list_leading(true, ",a", "in ',a', from a leading comma")]
    #[case::list_doubled(true, "a,,b", "in 'a,,b', from two commas with nothing between them")]
    #[case::dict_trailing(false, "u=1,", "in 'u=1,', from a trailing comma")]
    #[case::dict_doubled(
        false,
        "u=1, ,i",
        "in 'u=1, ,i', from two commas with nothing between them"
    )]
    fn an_empty_member_names_its_value_and_its_comma(
        #[case] list: bool,
        #[case] value: &str,
        #[case] said: &str,
    ) {
        let defect = if list {
            parse_list(value)
        } else {
            parse_dictionary(value).err()
        }
        .unwrap_or_else(|| panic!("{value:?} parsed"));
        assert_eq!(defect.kind, SfDefectKind::MemberEmpty, "{value:?}");
        assert!(
            defect.message.contains(said),
            "{value:?}: {}",
            defect.message
        );
    }

    /// An empty value is an empty List, not a List with an empty member.
    #[rstest]
    #[case::empty("")]
    #[case::whitespace("  ")]
    fn an_empty_value_is_an_empty_list(#[case] value: &str) {
        assert!(parse_list(value).is_none(), "{value:?}");
        assert!(
            matches!(parse_dictionary(value), Ok(m) if m.is_empty()),
            "{value:?}"
        );
    }

    /// Lowercasing is offered exactly where it makes a key, and a key it
    /// cannot repair is told which character stops it: `\u{a0}sha-256` was
    /// told to "try" itself.
    #[rstest]
    #[case::a_key("sha-256", None)]
    #[case::registry_capitals("SHA-256", Some("write 'sha-256'"))]
    #[case::obs_text_first("\u{a0}sha-256", Some("begins with 0xA0"))]
    #[case::capitals_and_a_bad_octet("SHA\u{a0}256", Some("0xA0 is no character a key holds"))]
    #[case::digit_first("1sha", Some("begins with '1'"))]
    #[case::empty("", Some("holds none"))]
    fn a_key_is_offered_the_repair_that_makes_it_one(
        #[case] key: &str,
        #[case] said: Option<&str>,
    ) {
        let refusal = sf_key_refusal(key);
        match said {
            None => assert_eq!(refusal, None, "{key:?}"),
            Some(said) => {
                let refusal = refusal.unwrap_or_else(|| panic!("{key:?} is no key"));
                assert!(refusal.contains(said), "{key:?}: {refusal}");
            }
        }
    }

    /// A list closed before the member ends goes on past its `)`, which is the
    /// comma § 4.2.1 wants and not the parenthesis § 4.2.1.2 does; a `)` inside
    /// a String is data and closes nothing. One that never closes is still the
    /// Inner List's own defect.
    #[rstest]
    #[case("(a)x", Some((SfDefectKind::ValueMalformed, "'x' follows the ')'")))]
    #[case("(a) x", Some((SfDefectKind::ValueMalformed, "'x' follows the ')'")))]
    #[case("(\"a)\")x", Some((SfDefectKind::ValueMalformed, "'x' follows the ')'")))]
    #[case("(a", Some((SfDefectKind::InnerListMalformed, "unterminated inner list")))]
    #[case("(\"a)\"", Some((SfDefectKind::InnerListMalformed, "unterminated inner list")))]
    #[case("(a b)", None)]
    fn an_inner_list_closed_before_its_member_ends_is_not_unterminated(
        #[case] head: &str,
        #[case] expected: Option<(SfDefectKind, &str)>,
    ) {
        let found = parse_inner_list(head);
        match (found, expected) {
            (None, None) => {}
            (Some(d), Some((kind, said))) => {
                assert_eq!(d.kind, kind, "{head:?}: {}", d.message);
                assert!(d.message.contains(said), "{head:?}: {}", d.message);
            }
            (found, _) => panic!("{head:?}: {:?}", found.map(|d| d.message)),
        }
    }

    /// Only SP separates the members of an Inner List. The first row is the
    /// httpwg suite's "wrong whitespace list of lists", which read as `(1 42)`.
    #[rstest]
    #[case::beside_the_space("(1\t 42)", true)]
    #[case::alone("(1\t42)", true)]
    #[case::leading("(\t1)", true)]
    #[case::before_the_close("(1\t)", true)]
    #[case::spaces("(1  42)", false)]
    fn a_tab_inside_an_inner_list_fails_it(#[case] head: &str, #[case] fails: bool) {
        let found = parse_inner_list(head);
        assert_eq!(
            found.is_some(),
            fails,
            "{head:?}: {:?}",
            found.map(|d| d.message)
        );
    }

    /// An Item's bare item is the text before its first `;` outside a String,
    /// as written: a trailing %xA0, read as U+00A0, is an octet the sender put
    /// in the value, and `str::trim` would have handed back the value without
    /// it -- `empty` and `?1` for a value that is neither.
    #[rstest]
    #[case("empty", "empty", false)]
    #[case("empty\u{a0}", "empty\u{a0}", false)]
    #[case("?1\u{a0};x=1", "?1\u{a0}", false)]
    #[case("empty;x=\"a, b;c\"", "empty", false)]
    #[case("empty;X=1", "empty", true)]
    #[case(";x=1", "", false)]
    fn an_item_is_cut_at_its_parameters_and_nowhere_else(
        #[case] input: &str,
        #[case] bare: &str,
        #[case] defective: bool,
    ) {
        let (item, parameters) = split_item(input);
        assert_eq!((item, parameters.is_some()), (bare, defective), "{input:?}");
    }

    /// What a consumer of the field reads: the bare item, with `OWS` off the
    /// line and the parameters set aside, and nothing where they fail.
    #[rstest]
    #[case("navigate", Some("navigate"))]
    #[case(" navigate\t", Some("navigate"))]
    #[case("navigate;x=1", Some("navigate"))]
    #[case("navigate;x=\"a, b;c\"", Some("navigate"))]
    // § 4.2.3.2 looks for the `;` at the very next character, so a space
    // before it fails the parameters, and the field states no bare item.
    #[case("navigate ;x=1", None)]
    #[case("navigate;X=1", None)]
    #[case("navigate\u{a0}", Some("navigate\u{a0}"))]
    fn a_consumer_reads_the_bare_item(#[case] line: &str, #[case] bare: Option<&str>) {
        assert_eq!(item_bare(line), bare, "{line:?}");
    }

    /// § 4.2.3.2 skips the spaces after a `;` and nothing else, and § 4.2.2
    /// reads a Dictionary member's value from the character after its `=`.
    #[rstest]
    #[case::space_before_semicolon(
        "same-origin ; report-to=\"d\"",
        Some(SfDefectKind::ValueMalformed)
    )]
    #[case::tab_after_semicolon("same-origin;\treport-to=\"d\"", Some(SfDefectKind::KeyMalformed))]
    #[case::space_before_equals("same-origin; report-to =\"d\"", Some(SfDefectKind::KeyMalformed))]
    #[case::space_after_equals("same-origin; report-to= \"d\"", Some(SfDefectKind::ValueMalformed))]
    #[case::space_between_parameters("a;x=1 ;y=2", Some(SfDefectKind::ValueMalformed))]
    #[case::spaces_after_semicolon("same-origin;  report-to=\"d\"", None)]
    fn whitespace_the_parameters_algorithm_does_not_skip(
        #[case] item: &str,
        #[case] kind: Option<SfDefectKind>,
    ) {
        assert_eq!(parse_item(item).map(|d| d.kind), kind, "{item:?}");
    }

    #[rstest]
    #[case::spaced_key("u = 1", Some(SfDefectKind::KeyMalformed))]
    #[case::spaced_value("u= 1", Some(SfDefectKind::ValueMalformed))]
    #[case::conforming("u=1, i", None)]
    #[case::member_spacing("u=1,   i", None)]
    fn a_dictionary_value_follows_its_equals_directly(
        #[case] dict: &str,
        #[case] kind: Option<SfDefectKind>,
    ) {
        assert_eq!(
            parse_dictionary(dict).err().map(|d| d.kind),
            kind,
            "{dict:?}"
        );
    }

    #[rstest]
    #[case("same-origin", None)]
    #[case("same-origin; report-to=\"coop\"", Some("\"coop\""))]
    #[case("same-origin;report-to=coop", Some("coop"))]
    #[case("same-origin; report-to", Some("?1"))]
    #[case("same-origin; report-to=\"a;b=c\"; x=1", Some("\"a;b=c\""))]
    #[case("same-origin; x=\"report-to=a\"", None)]
    #[case("same-origin; report-to=a; report-to=\"b\"", Some("\"b\""))]
    #[case("same-origin; report-to=\"b\"; report-to=a", Some("a"))]
    #[case("same-origin; report-toe=1", None)]
    fn a_parameter_holds_its_last_value(#[case] item: &str, #[case] value: Option<&str>) {
        assert_eq!(item_parameter(item, "report-to"), value, "{item:?}");
    }

    /// %xA0 and %x85 beside a delimiter are octets the sender wrote, and each
    /// reader refuses them where it refuses %xA4: `str::trim` took the first two
    /// as whitespace, so the key, parameter or token beside them parsed. The
    /// control is the value with the octet removed: SP and HTAB are not one,
    /// since § 4.2.3.2 skips neither beside a parameter's `=`.
    #[rstest]
    #[case::item_head("\u{a0}same-origin")]
    #[case::item_tail("same-origin\u{85}")]
    #[case::parameter_key("same-origin;\u{a0}report-to=\"e\"")]
    #[case::parameter_value("same-origin;report-to=\u{a0}\"e\"")]
    #[case::reference("same-origin;\u{a4}report-to=\"e\"")]
    fn an_obs_text_octet_at_an_item_edge_is_not_trimmed(#[case] input: &str) {
        assert!(parse_item(input).is_some(), "{input:?}");
        assert!(parse_item(&input.replace(['\u{a0}', '\u{85}', '\u{a4}'], "")).is_none());
    }

    #[rstest]
    #[case::key_head("\u{a0}sha-256=:AAAA:", SfDefectKind::KeyMalformed)]
    #[case::after_comma("a=1,\u{85} sha-256=:AAAA:", SfDefectKind::KeyMalformed)]
    #[case::value_head("sha-256=\u{a0}:AAAA:", SfDefectKind::ValueMalformed)]
    #[case::reference("\u{a4}sha-256=:AAAA:", SfDefectKind::KeyMalformed)]
    fn an_obs_text_octet_at_a_member_edge_is_not_trimmed(
        #[case] input: &str,
        #[case] kind: SfDefectKind,
    ) {
        let defect = parse_dictionary(input).err();
        assert_eq!(defect.map(|d| d.kind), Some(kind), "{input:?}");
    }

    /// A DQUOTE that a "\" escaped does not end the String, so no delimiter
    /// after it separates anything until the real closing DQUOTE arrives.
    #[rstest]
    // The value is one String holding `a",b`, so there is one member.
    #[case(r#"x="a\",b""#, 1)]
    // `"a\\"` closes after the escaped backslash, so this really is two.
    #[case(r#"x="a\\",y=1"#, 2)]
    #[case(r#"x="a,b""#, 1)]
    #[case("x=1,y=2", 2)]
    fn commas_survive_an_escaped_dquote(#[case] input: &str, #[case] members: usize) {
        assert_eq!(
            split_commas_outside_quotes(input).len(),
            members,
            "{input:?} -> {:?}",
            split_commas_outside_quotes(input)
        );
    }

    /// The same defect, seen from the parser that the splitter feeds: this is a
    /// conforming Dictionary and used to be reported as invalid.
    #[test]
    fn an_escaped_dquote_in_a_dictionary_value_parses() {
        assert!(parse_dictionary(r#"x="a\",b""#).is_ok());
        assert!(parse_dictionary(r#"x="a";p="b\";c""#).is_ok());
        assert!(parse_inner_list(r#"("a\" b" "c")"#).is_none());
    }

    /// A Display String escapes with percent-encoding, so a "\" inside one is
    /// data and the DQUOTE after it closes the value. Every walk reaches the
    /// quote through the one scan, so each place a Display String can sit is a
    /// case: an inner-list member, a dictionary value, a parameter value. The
    /// String beside each keeps its escape, and a `%` that is part of a token
    /// before the quote is not the Display String's marker once a separator
    /// stands between them.
    #[rstest]
    #[case(r#"x=(%"\"), y=1"#, 2)]
    #[case(r#"x=%"\", y=1"#, 2)]
    #[case(r#"x;p=%"\";q=1, y=1"#, 2)]
    #[case(r#"x=%"a\"b", y=1"#, 1)]
    #[case(r#"x="\", y=1""#, 1)]
    #[case(r#"x=%, y="\", z=1""#, 2)]
    fn a_backslash_in_a_display_string_is_data(#[case] input: &str, #[case] members: usize) {
        assert_eq!(
            split_commas_outside_quotes(input).len(),
            members,
            "{input:?} -> {:?}",
            split_commas_outside_quotes(input)
        );
    }

    /// The same values through the parsers the splitter feeds: each is a
    /// conforming Dictionary, and each was reported as malformed.
    #[test]
    fn a_dictionary_holding_a_backslash_in_a_display_string_parses() {
        assert!(parse_dictionary(r#"x=(%"\"), y=1"#).is_ok());
        assert!(parse_dictionary(r#"x=%"\", y=1"#).is_ok());
        assert!(parse_dictionary(r#"x;p=%"\";q=1, y=1"#).is_ok());
        assert!(parse_inner_list(r#"(%"\" "c")"#).is_none());
    }

    /// A "=" inside a String is not the one that separates key from value.
    #[test]
    fn find_char_skips_an_escaped_dquote() {
        assert_eq!(find_char_outside_quotes(r#""a\"=b""#, '='), None);
        assert_eq!(find_char_outside_quotes(r#""a\"=b"=c"#, '='), Some(7));
    }

    #[rstest]
    #[case(":cHJldGVuZCB0aGlzIGlzIGJpbmFyeSBjb250ZW50Lg==:", true)]
    #[case(":YWJj:", true)]
    #[case("::", true)]
    #[case(":", false)]
    #[case(":YWJj", false)]
    #[case(":YW Jj:", false)]
    // The httpwg suite's two must_fail paddings, and two of its can_fail ones,
    // which § 4.2.7 has a parser tolerate.
    #[case::padding_at_beginning(":=aGVsbG8=:", false)]
    #[case::padding_in_middle(":a=GVsbG8=:", false)]
    #[case::unpadded(":aGVsbG8:", true)]
    #[case::extra_padding(":aGVsbG8==:", true)]
    fn byte_sequence(#[case] input: &str, #[case] valid: bool) {
        assert_eq!(is_byte_sequence(input), valid, "{input:?}");
    }

    #[rstest]
    #[case("42", true)]
    #[case("999999999999999", true)]
    #[case("-999999999999999", true)]
    #[case("9999999999999999", false)]
    #[case("4.5", true)]
    #[case("123456789012.123", true)]
    #[case("1234567890123.1", false)]
    #[case("1.1234", false)]
    fn number(#[case] input: &str, #[case] valid: bool) {
        assert_eq!(is_number(input), valid, "{input:?}");
    }

    #[rstest]
    #[case("\"hello world\"", true)]
    #[case("\"\"", true)]
    #[case("\"a\\\"b\"", true)]
    #[case("\"a\tb\"", false)]
    #[case("\"é\"", false)]
    #[case("\"a\\b\"", false)]
    #[case("\"a\"b\"", false)]
    fn quoted_string(#[case] input: &str, #[case] valid: bool) {
        assert_eq!(is_quoted_string(input), valid, "{input:?}");
    }

    #[rstest]
    #[case("@1659578233", true)]
    #[case("@-62135596800", true)]
    #[case("@0", true)]
    #[case("@1659578233.5", false)]
    #[case("@", false)]
    #[case("1659578233", false)]
    fn date(#[case] input: &str, #[case] valid: bool) {
        assert_eq!(is_date(input), valid, "{input:?}");
    }

    #[rstest]
    #[case("%\"This is intended for display to %c3%bcsers.\"", true)]
    #[case("%\"\"", true)]
    #[case("%\"a\\b\"", true)]
    #[case("%\"unterminated", false)]
    #[case("%\"%C3%BC\"", false)]
    #[case("%\"%c3\"", false)]
    #[case("%\"%c\"", false)]
    #[case("\"plain\"", false)]
    #[case("%\"a\"b\"", false)]
    // A "%" whose next two bytes straddle a multi-byte character: answered,
    // not panicked on.
    #[case("%\"%a\u{e9}\"", false)]
    #[case("%\"%\u{e9}\"", false)]
    fn display_string(#[case] input: &str, #[case] valid: bool) {
        assert_eq!(is_display_string(input), valid, "{input:?}");
    }

    #[rstest]
    #[case("60", Some("Integer"))]
    #[case("-1", Some("Integer"))]
    #[case("60.0", Some("Decimal"))]
    #[case("\"60\"", Some("String"))]
    #[case("sixty", Some("Token"))]
    #[case(":YQ==:", Some("Byte Sequence"))]
    #[case("?1", Some("Boolean"))]
    #[case("@60", Some("Date"))]
    #[case("%\"sixty\"", Some("Display String"))]
    #[case("(a b)", Some("Inner List"))]
    #[case("6O", None)]
    fn bare_item_type_names_the_type_written(#[case] input: &str, #[case] expected: Option<&str>) {
        assert_eq!(bare_item_type(input), expected);
    }

    #[rstest]
    #[case("42", true)]
    #[case("\"s\"", true)]
    #[case("tok", true)]
    #[case(":YWJj:", true)]
    #[case("?1", true)]
    #[case("@1659578233", true)]
    #[case("%\"x\"", true)]
    #[case("(a b)", false)]
    #[case("", false)]
    fn bare_item(#[case] input: &str, #[case] valid: bool) {
        assert_eq!(is_bare_item(input), valid, "{input:?}");
    }

    /// A space or tab before an Item's `;` belongs to neither the bare item
    /// nor anything § 4.2.3 parses: the bare item comes back without it, and
    /// the defect is the parameters'. Without parameters, nothing changes.
    #[rstest]
    #[case::space("?1 ;a", "?1", true)]
    #[case::tab("document\t;a", "document", true)]
    #[case::both("@1688169599 \t;a=1", "@1688169599", true)]
    #[case::none("?1;a", "?1", false)]
    #[case::bare_only("?1", "?1", false)]
    #[case::inside_string("\"a ;b\"", "\"a ;b\"", false)]
    fn a_space_before_the_semicolon_is_the_parameters_defect(
        #[case] value: &str,
        #[case] bare: &str,
        #[case] defect: bool,
    ) {
        let (got, parameters) = split_item_as_parsed(value);
        assert_eq!(got, bare, "{value:?}");
        assert_eq!(parameters.is_some(), defect, "{value:?}: {parameters:?}");
        if defect {
            assert!(
                parameters.is_some_and(|d| d.message.contains("whitespace before the ';'")),
                "{value:?}"
            );
        }
    }

    /// What the join of an Item field's lines costs depends on where the
    /// comma lands: outside a String the parse fails at it, and inside one
    /// (a String opened on one line and closed on the next) the joined value
    /// is an Item a recipient keeps, as WPT's COEP parsing tests require.
    #[rstest]
    #[case::two_items(&["require-corp", "require-corp"], "fails at its comma")]
    #[case::empty_first(&["", "require-corp"], "fails at its comma")]
    #[case::empty_last(&["require-corp", ""], "fails at its comma")]
    #[case::string_split(&["require-corp; report-to=\"data:", "\""], "closes on a later one")]
    #[case::string_split_bare(&["\"a", "b\""], "closes on a later one")]
    #[case::string_opened_twice(&["\"a", "\"b"], "fails at its comma")]
    fn the_join_cost_follows_the_comma(#[case] lines: &[&str], #[case] expected: &str) {
        let mut headers = hyper::HeaderMap::new();
        for line in lines {
            headers.append(
                "cross-origin-embedder-policy",
                hyper::header::HeaderValue::from_str(line).expect("a field value"),
            );
        }
        let sentence =
            repeated_item_field_sentence(&headers, "Cross-Origin-Embedder-Policy", lines.len());
        assert!(sentence.contains(expected), "{lines:?}: {sentence}");
    }
}
