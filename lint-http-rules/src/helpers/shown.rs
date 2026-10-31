// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! How a protocol element is shown to whoever reads the finding.
//!
//! A finding names the thing that stopped a parse, and that thing is by
//! definition one the grammar did not admit — very often a control octet. Every
//! function here exists because writing such a value straight into a message
//! *corrupts the message instead of describing it*: a raw CR ends the line a
//! reader is looking at, a lone backslash reads as an escape nobody wrote, and
//! a NUL simply vanishes.
//!
//! The three answers are one question at three widths — a whole value, one
//! `char`, one octet — and they already knew it, which is why they lived
//! interleaved among the field-reading functions in `headers.rs` while
//! referring to each other across three hundred lines. [`shown_in_finding`]
//! renders a value and deliberately leaves printable `obs-text` alone;
//! [`describe_octet`] names a single offending byte, which is the case that
//! needs the hex; [`describe_char`] is the cast between them, made in one place
//! because two rules had written it out privately and disagreed about the
//! out-of-range arm.
//!
//! What is not here: [`singleton_field_preamble`] and the other message
//! *templates*. Those compose a sentence for a particular defect and take an
//! already-rendered value — they are a finding's wording, not its escaping, and
//! the boundary is exactly the `shown_value` parameter one of them takes.
//!
//! [`singleton_field_preamble`]: crate::helpers::headers::singleton_field_preamble

/// Render an octet for a finding message without letting a raw control or
/// `obs-text` byte into the output.
///
/// A finding names the octet that stopped a parse, and that octet is by
/// definition one the grammar did not admit -- often a control character, which
/// written through would corrupt the message rather than describe it.
///
/// The split at `0x20..0x7f` is SP plus VCHAR: everything below is a control
/// octet and everything above is `obs-text`. Printing the second group as hex
/// rather than as characters is the sentence below applied to a message — an
/// octet a recipient is told to treat as opaque is not one to render as though
/// it meant something, and %xE9 is a byte here, not `é`.
// cite(RFC 9110 § 5.5): "A recipient SHOULD treat other allowed octets in field content (i.e., obs-text) as opaque data."
pub fn describe_octet(b: u8) -> String {
    if (0x20..0x7f).contains(&b) {
        format!("'{}'", b as char)
    } else {
        format!("0x{:02X}", b)
    }
}

/// Render a value -- a field value, one member of it, or any other protocol
/// element read back from a capture -- into a finding.
///
/// A value read through [`combined_field_value_as_written`](crate::helpers::headers::combined_field_value_as_written) carries one `char`
/// per octet, so it can hold octets that would corrupt the message rather than
/// appear in it -- an HTAB inside a `quoted-string` is legal and reachable, and
/// a lone backslash reads as an escape to whoever sees the finding next.
///
/// It is not the answer for `obs-text`: `escape_debug` leaves a printable code
/// point alone, so %xE9 arrives in the message as `é`. That is legible and
/// deliberate -- naming the offending octet is [`describe_octet`]'s job, and the
/// findings that turn on one call it.
///
/// **A run of those octets that spells a UTF-8 character is shown as that
/// character.** A value read one `char` per octet holds the two octets of a
/// UTF-8 `é` as `Ã©`, which is neither what the sender wrote nor what an
/// operator can grep for: `nosniff` followed by UTF-8 `é` read as
/// `'nosniffÃ©'`. So where every `char` of `s` is at most U+00FF, the value is
/// re-read as the octets it stands for, and each well-formed UTF-8 sequence
/// among them is shown as its character; an octet in none, such as a lone
/// %xE9, stays the one `char` it was. A value holding any wider `char` was
/// decoded by its reader already and is shown as it is. What this cannot tell
/// apart is decoded text made only of characters below U+0100 that happen to
/// spell UTF-8 (the two letters `Ã©` meant as written), which is shown as the
/// one character instead.
///
/// **Both quotes are shown as written, and they are the two characters
/// `escape_debug` gets wrong here.** That function renders a Rust *literal*,
/// where a quote has to be escaped because it would otherwise end the literal —
/// the DQUOTE ends a string literal and the apostrophe ends a `char` one. A
/// finding is neither: it is a sentence quoting octets an operator is about to
/// go and grep the response for, and there is no literal for a quote to end. So
/// escaping them bought nothing and cost the only thing the rendering is for --
/// `ETag`, `alt-authority`, every auth-param and every media-type parameter are
/// written in a production that *requires* DQUOTE, and a `Report-To` or a `P3P`
/// is a value made of almost nothing else, so the string the message showed was
/// reliably not the string in the response.
///
/// **The apostrophe is the same argument and was left for a second reading,
/// which measured it.** A field whose value is JSON is written with DQUOTE by
/// every serializer that emits JSON and with `'` by every hand that writes one
/// out, and the second is common enough on the web to reach three entries on
/// one origin: a `NEL` and a `Report-To` spelled `{'report_to':'default'}` drew
/// `nel_malformed` and `report_to_malformed`, whose whole finding is *that the
/// apostrophes belong to no JSON string* — and the sentence naming them wrote a
/// backslash before each one, so the value an operator was told to go and fix
/// was shown as carrying octets nobody sent, and the defect it was shown as
/// carrying was stray backslashes.
///
/// A message's own punctuation is not an argument against this. The sentences
/// that wrap a value delimit it with apostrophes, so an apostrophe inside one
/// blurs where the value ends — and that was already true of the DQUOTE for
/// every sentence that delimits with DQUOTE, and is true of SP and `,` for all
/// of them. Prose punctuation is not a grammar, and a reader who cannot tell
/// where the value ends is better served than one who is shown a value that is
/// not the one on the wire.
///
/// **The backslash still is escaped, and that is why the split below is on the
/// quotes alone.** A lone `\` in a message reads as an escape nobody wrote,
/// which is the case the paragraphs above argue and is untouched; so is every
/// control octet. What that leaves is a rendering that round-trips: a backslash
/// the sender wrote comes back doubled, so a quote behind an even run of them is
/// a quote the wire carried behind a real backslash, and a quote behind an odd
/// run cannot occur at all.
///
/// **Keep the quote, hand the runs between quotes to [`str::escape_debug`]
/// unchanged**, rather than escaping each `char` and skipping the quotes. The
/// two are not the same function: a `char` walk would have to re-derive the
/// leading grapheme-extended rule that `escape_debug` applies to the front of a
/// string, and the run form applies it to the front of each run, which is what
/// the single-quote split did before this and is unchanged by widening it to
/// two.
pub fn shown_in_finding(s: &str) -> String {
    let utf8 = utf8_runs_decoded(s);
    let s: &str = &utf8;
    let shown_as_written = |c: char| c == '"' || c == '\'';
    let mut out = String::with_capacity(s.len());
    let mut run = 0;
    for (i, c) in s.char_indices() {
        if shown_as_written(c) {
            out.push_str(&s[run..i].escape_debug().to_string());
            out.push(c);
            run = i + c.len_utf8();
        }
    }
    out.push_str(&s[run..].escape_debug().to_string());
    out
}

/// `s` with each well-formed UTF-8 sequence among the octets it stands for
/// shown as its character, where `s` is one `char` per octet (nothing above
/// U+00FF) and holds an octet above %x7F; `s` itself otherwise.
fn utf8_runs_decoded(s: &str) -> std::borrow::Cow<'_, str> {
    if s.is_ascii() || s.chars().any(|c| u32::from(c) > 0xFF) {
        return std::borrow::Cow::Borrowed(s);
    }
    // Every `char` is below U+0100, so the cast is the octet it stands for.
    let octets: Vec<u8> = s.chars().map(|c| c as u8).collect();
    let mut out = String::with_capacity(s.len());
    let mut rest = &octets[..];
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(e) => {
                let (valid, after) = rest.split_at(e.valid_up_to());
                out.push_str(std::str::from_utf8(valid).unwrap_or_default());
                let bad = e.error_len().unwrap_or(after.len());
                out.extend(after[..bad].iter().copied().map(char::from));
                rest = &after[bad..];
            }
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Whether a character printed in a finding is one its reader cannot see:
/// what [`str::escape_debug`] would escape, less the three it escapes for a
/// Rust literal's sake ([`shown_in_finding`] says why the quotes are shown as
/// written, and a backslash it doubles is still a backslash on the page).
///
/// Every finding passes through [`unseen_escaped`], so the class is the
/// octets the readers carry:
/// a value read one `char` per octet holds %xA0 as U+00A0, and printed raw it
/// is a space the sender did not write. `Invalid character ' ' in
/// Authorization auth-scheme` was a wire 0xA0, at the one place a space is the
/// separator. A printable character outside ASCII, `é`, is not in it: that is
/// legible, and naming the octet is [`describe_char`]'s job where the finding
/// is about one.
pub fn is_unseen(c: char) -> bool {
    !matches!(c, ' ' | '"' | '\'' | '\\') && c.escape_debug().nth(1).is_some()
}

/// A finding's message with every [`is_unseen`] character written as
/// [`char::escape_debug`] writes it, and nothing else touched: a value a site
/// already rendered through [`shown_in_finding`] holds none, and the
/// backslash is left alone so that rendering is not escaped twice.
pub fn unseen_escaped(message: String) -> String {
    if !message.chars().any(is_unseen) {
        return message;
    }
    let mut out = String::with_capacity(message.len() + 8);
    for c in message.chars() {
        if is_unseen(c) {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
    }
    out
}

/// A long value cut down to the stretch around one position, for a finding
/// about the character there.
///
/// A request target is printed whole in the report's heading for its record,
/// and a sentence quoting it again before naming one character ran to 3,582
/// characters on an ad server's URL. So a value longer than [`EXCERPT_OVER`]
/// is shown as the [`EXCERPT_RADIUS`] characters either side of `at`, with an
/// ellipsis where it was cut, and a shorter one is shown whole. `at` is a byte
/// offset of a character boundary in `s`; the result is
/// [`shown_in_finding`]'s, so it may be quoted as it stands.
pub fn shown_around(s: &str, at: usize) -> String {
    if s.chars().count() <= EXCERPT_OVER || !s.is_char_boundary(at) {
        return shown_in_finding(s);
    }
    let before: Vec<(usize, char)> = s[..at].char_indices().collect();
    let start = before
        .len()
        .checked_sub(EXCERPT_RADIUS)
        .map_or(0, |i| before[i].0);
    let end = s[at..]
        .char_indices()
        .nth(EXCERPT_RADIUS + 1)
        .map_or(s.len(), |(i, _)| at + i);
    format!(
        "{}{}{}",
        if start > 0 { "…" } else { "" },
        shown_in_finding(&s[start..end]),
        if end < s.len() { "…" } else { "" },
    )
}

/// A long value the report prints elsewhere, shown by its two ends.
///
/// For a sentence that mentions a value about which it says nothing finer
/// than what it is: a request target, which the report already prints whole
/// in the heading for its record. A value longer than [`EXCERPT_OVER`] keeps
/// [`EXCERPT_RADIUS`] characters at each end around an ellipsis. Never for
/// values a sentence compares with each other: two that differ only in the
/// middle would read as one.
pub fn shown_elided(s: &str) -> String {
    let n = s.chars().count();
    if n <= EXCERPT_OVER {
        return shown_in_finding(s);
    }
    let head: String = s.chars().take(EXCERPT_RADIUS).collect();
    let tail: String = s.chars().skip(n - EXCERPT_RADIUS).collect();
    format!("{}…{}", shown_in_finding(&head), shown_in_finding(&tail))
}

/// The length past which [`shown_around`] cuts a value, in characters.
pub const EXCERPT_OVER: usize = 100;

/// How many characters [`shown_around`] keeps either side of the one it is
/// about.
pub const EXCERPT_RADIUS: usize = 40;

/// [`describe_octet`] for a `char` that came from an octet.
///
/// Every input to [`parse_token_bws_word`](crate::helpers::word::parse_token_bws_word)
/// is one `char` per octet, so the cast
/// is exact; the fallback exists only so a caller that decoded some other way
/// still gets a finding rather than a panic.
///
/// Public because every rule reading a value through
/// [`combined_field_value_as_written`](crate::helpers::headers::combined_field_value_as_written) and naming the octet a parse stopped on
/// needs exactly this cast, and two of them had written it out privately -- with
/// the same doc comment and a `debug_assert` plus a truncating `as u8`, which
/// answers the out-of-range case differently from this one. The cast is one
/// decision, so it is made in one place.
pub fn describe_char(c: char) -> String {
    match u8::try_from(c as u32) {
        Ok(b) => describe_octet(b),
        Err(_) => format!("'{}'", c),
    }
}

/// Where a field line first leaves US-ASCII: the octet, rendered by
/// [`describe_octet`], and the text the line carried before it.
///
/// For a field whose parse fails at the first octet above %x7F, where the
/// finding is about that octet and not the line: a Structured Field fails at
/// its conversion to ASCII, before anything else in it is read. The line is not
/// shown whole, because the octet would be shown as the character it is not,
/// and nothing after it was read; what comes before it is ASCII by
/// construction and is how an operator finds the place.
///
/// Every caller asks after `HeaderValue::to_str` refused the line, and a line a
/// `HeaderValue` holds is refused for an octet above %x7F and nothing else, so
/// one is always there. A line without one is answered in the words the
/// sentence used before it named the octet, rather than with a panic.
pub fn first_octet_outside_ascii(line: &[u8]) -> String {
    let Some(at) = line.iter().position(|b| !b.is_ascii()) else {
        return "an octet outside US-ASCII".to_string();
    };
    let before: String = line[..at].iter().copied().map(char::from).collect();
    if before.is_empty() {
        format!("{}, its first octet", describe_octet(line[at]))
    } else {
        format!(
            "{} after '{}'",
            describe_octet(line[at]),
            shown_in_finding(&before)
        )
    }
}

#[cfg(test)]
mod tests {
    /// A short value is shown whole, and a long one by its two ends.
    #[test]
    fn a_long_value_is_shown_by_its_ends() {
        assert_eq!(super::shown_elided("/a?b"), "/a?b");
        let long = format!("{}{}{}", "a".repeat(60), "m".repeat(60), "z".repeat(60));
        assert_eq!(
            super::shown_elided(&long),
            format!("{}…{}", "a".repeat(40), "z".repeat(40))
        );
    }

    /// A short value is shown whole; a long one is cut to the stretch around
    /// the character, marked where it was cut, and keeps that character.
    #[test]
    fn a_long_value_is_shown_around_its_character() {
        assert_eq!(super::shown_around("/a{b", 2), "/a{b");
        let long = format!("/{}{{{}", "a".repeat(200), "b".repeat(200));
        let at = long.find('{').expect("a brace");
        let shown = super::shown_around(&long, at);
        assert_eq!(shown, format!("…{}{{{}…", "a".repeat(40), "b".repeat(40)));
        // At the very start nothing is cut before it.
        let head = format!("{{{}", "b".repeat(200));
        assert!(super::shown_around(&head, 0).starts_with('{'));
        // Multi-byte characters are counted as characters, not octets.
        let wide = format!("{}é{}", "ü".repeat(120), "ö".repeat(120));
        let at = wide.find('é').expect("an e");
        assert_eq!(
            super::shown_around(&wide, at),
            format!("…{}é{}…", "ü".repeat(40), "ö".repeat(40))
        );
    }

    use super::*;
    use rstest::rstest;

    /// The octet is named in hex and never printed as the character it would
    /// decode to, and the ASCII before it is what locates it.
    #[rstest]
    #[case(b"u=1\xa0", "0xA0 after 'u=1'")]
    #[case(b"\xc3\xa9", "0xC3, its first octet")]
    #[case(
        b"camera=(self \"https://ex\xe4mple\")",
        "0xE4 after 'camera=(self \"https://ex'"
    )]
    #[case(b"geolocation=()", "an octet outside US-ASCII")]
    fn the_first_octet_outside_ascii_is_named_with_what_precedes_it(
        #[case] line: &[u8],
        #[case] shown: &str,
    ) {
        assert_eq!(first_octet_outside_ascii(line), shown);
    }

    /// What a reader cannot see is what `escape_debug` escapes, less the
    /// quotes and the backslash: the space-shaped octets obs-text carries, the
    /// controls a quoted-string may hold, and the separators.
    #[rstest]
    #[case('\u{a0}', true)]
    #[case('\u{85}', true)]
    #[case('\t', true)]
    #[case('\u{1}', true)]
    #[case('\u{ad}', true)]
    #[case('\u{2028}', true)]
    #[case(' ', false)]
    #[case('"', false)]
    #[case('\'', false)]
    #[case('\\', false)]
    #[case('é', false)]
    #[case('a', false)]
    fn a_character_nobody_can_see_is_the_one_escape_debug_escapes(
        #[case] c: char,
        #[case] unseen: bool,
    ) {
        assert_eq!(is_unseen(c), unseen, "{c:?}");
    }

    /// A quote is the thing this rendering exists to get right, and each row is
    /// a production that requires one: an `entity-tag`, an `alt-authority`, an
    /// `auth-param`, and a field whose value is JSON — written with DQUOTE by
    /// anything that serializes JSON, and with the apostrophe by the hands that
    /// write one out, which is the shape three entries meet on the counted web.
    #[rstest]
    #[case("\"abc\"", "\"abc\"")]
    #[case("W/\"abc\"", "W/\"abc\"")]
    #[case("h3=\":443\"; ma=2592000", "h3=\":443\"; ma=2592000")]
    #[case("Basic realm=\"simple\"", "Basic realm=\"simple\"")]
    #[case("{\"group\":\"default\"}", "{\"group\":\"default\"}")]
    #[case("{'group':'default'}", "{'group':'default'}")]
    #[case(
        "{'report_to':'default','max_age': 604800,'failure_fraction':0.01}",
        "{'report_to':'default','max_age': 604800,'failure_fraction':0.01}"
    )]
    #[case("it's", "it's")]
    fn a_quote_the_sender_wrote_is_shown_as_the_sender_wrote_it(
        #[case] wire: &str,
        #[case] shown: &str,
    ) {
        assert_eq!(shown_in_finding(wire), shown);
    }

    /// A value read one `char` per octet shows each UTF-8 sequence among its
    /// octets as the character, and every octet outside one as it was; a value
    /// holding a `char` wider than an octet was decoded by its reader and is
    /// left alone.
    #[rstest]
    // `nosniff` then UTF-8 `é`, read one char per octet.
    #[case("nosniff\u{c3}\u{a9}", "nosniffé")]
    #[case("caf\u{c3}\u{a9}; v=\"\u{e2}\u{82}\u{ac}\"", "café; v=\"€\"")]
    // A lone %xE9 is no UTF-8 sequence and stays one char.
    #[case("caf\u{e9}", "caf\u{e9}")]
    // A sequence cut short at the end, and one broken in the middle.
    #[case("a\u{e2}\u{82}", "a\u{e2}\\u{82}")]
    #[case("\u{c3}x\u{c3}\u{a9}", "\u{c3}xé")]
    // A UTF-8 sequence for a character `escape_debug` escapes is escaped as it.
    #[case("a\u{e2}\u{80}\u{8b}b", "a\\u{200b}b")]
    // Decoded already: a char above U+00FF anywhere leaves the value as it is.
    #[case("\u{c3}\u{a9}€", "\u{c3}\u{a9}€")]
    fn a_utf8_run_among_the_octets_is_shown_as_its_character(
        #[case] wire: &str,
        #[case] shown: &str,
    ) {
        assert_eq!(shown_in_finding(wire), shown);
    }

    /// The other half, and the reason the split is on the quote alone: the
    /// cases the doc argues are unchanged. A lone backslash still reads as an
    /// escape nobody wrote unless it is doubled, and a control octet still
    /// cannot corrupt the message it is named in.
    #[rstest]
    #[case("a\\b", "a\\\\b")]
    #[case("a\tb", "a\\tb")]
    #[case("a\nb", "a\\nb")]
    #[case("a\u{1}b", "a\\u{1}b")]
    fn a_backslash_or_a_control_octet_is_still_escaped(#[case] wire: &str, #[case] shown: &str) {
        assert_eq!(shown_in_finding(wire), shown);
    }

    /// **Neither quote is escaped, and this is the assertion that says which
    /// characters that covers.** The apostrophe was pinned as escaped for one
    /// reading, on the ground that changing one character at a time is how a
    /// rendering stays reviewable -- and the pin is what made the question
    /// answerable: it named the apostrophe as the remaining case, which then
    /// turned out to be nine findings on the counted web rather than a
    /// hypothetical. The rendering escapes what would corrupt or mislead, which
    /// is the backslash and the control octets, and nothing else.
    #[rstest]
    #[case("it's", "it's")]
    #[case("'", "'")]
    #[case("''", "''")]
    #[case("a\"b'c", "a\"b'c")]
    fn neither_quote_is_escaped(#[case] wire: &str, #[case] shown: &str) {
        assert_eq!(shown_in_finding(wire), shown);
    }

    /// **The parity argument holds for the apostrophe exactly as for the
    /// DQUOTE**, and it is what lets a reader tell a wire backslash before a
    /// quote from a quote the renderer escaped: the first comes back doubled and
    /// the second cannot be produced at all.
    #[rstest]
    #[case("a\\'b", "a\\\\'b")]
    #[case("'\\'", "'\\\\'")]
    fn a_wire_backslash_before_an_apostrophe_comes_back_doubled(
        #[case] wire: &str,
        #[case] shown: &str,
    ) {
        assert_eq!(shown_in_finding(wire), shown);
    }

    /// **The rendering round-trips, so a reader can tell the two apart.** A
    /// backslash the sender wrote comes back doubled, so a quote
    /// standing behind an even run of backslashes carried one on the wire and a
    /// quote behind an odd run cannot be produced at all. A reader counting
    /// that parity can tell an escaped quote from a quoted backslash, and
    /// before this change it could not: both were `\"`.
    #[rstest]
    #[case("\"a\\\"b\"", "\"a\\\\\"b\"")]
    #[case("a\\\"", "a\\\\\"")]
    fn a_wire_backslash_before_a_quote_comes_back_doubled(#[case] wire: &str, #[case] shown: &str) {
        assert_eq!(shown_in_finding(wire), shown);
        // No quote in the output stands behind an odd run of backslashes.
        let mut run = 0usize;
        for c in shown.chars() {
            match c {
                '\\' => run += 1,
                '"' => {
                    assert_eq!(
                        run % 2,
                        0,
                        "a quote behind an odd run of backslashes: {shown}"
                    );
                    run = 0;
                }
                _ => run = 0,
            }
        }
    }
}
