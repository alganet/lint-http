// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

/// The ways a language tag fails, named rather than described.
///
/// Seven variants for the floor's seven branches, an eighth,
/// [`Misplaced`](Self::Misplaced), for the order only a tag is held to, and a
/// ninth, [`Repeated`](Self::Repeated), for the two repeats RFC 5646 forbids
/// beside its grammar. The split matters because they are
/// not all the same strength. [`Empty`](Self::Empty),
/// [`WhitespaceOrControl`](Self::WhitespaceOrControl) and
/// [`BadCharacter`](Self::BadCharacter) are the character set. The hyphen and
/// subtag variants come from one sentence — a tag is a sequence of subtags
/// separated by hyphens — read three ways, so a leading hyphen, a doubled one
/// and a trailing one are each a subtag that is not there.
/// [`FirstSubtagNotLetters`](Self::FirstSubtagNotLetters) is the one thing
/// RFC 4647's `language-range` and RFC 5646's `language` agree on where they
/// otherwise disagree: the first subtag is letters alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanguageTagDefect<'a> {
    /// Nothing there. Note that nothing is trimmed first — see the function.
    Empty,
    /// A control octet or whitespace inside the tag.
    WhitespaceOrControl,
    /// An octet outside ASCII alphanumerics and `-`, carrying the character.
    BadCharacter(char),
    /// A leading or trailing `-`, which describes a subtag that is not there.
    HyphenPlacement,
    /// The first subtag holds something other than a letter — at its start,
    /// as in `123-US`, or after letters, as in `e1-US` — carrying the subtag.
    FirstSubtagNotLetters(&'a str),
    /// Two adjacent hyphens: an empty subtag.
    EmptySubtag,
    /// A subtag over eight characters, carrying the subtag itself.
    SubtagTooLong(&'a str),
    /// A subtag the floor admits and RFC 5646's `langtag` has no place for
    /// where it is written, carrying the subtag and why: a one-letter primary
    /// language, a second region, a singleton with nothing after it.
    Misplaced { subtag: &'a str, why: &'static str },
    /// A variant or a singleton written a second time, carrying the subtag
    /// and which of the two it is. The ABNF repeats both freely; RFC 5646's
    /// § 2.2.5 and § 2.2.6 each forbid the repeat in a sentence of their own,
    /// and use these very tags as their examples.
    Repeated { subtag: &'a str, kind: Repeat },
}

/// Which subtag a [`LanguageTagDefect::Repeated`] repeats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repeat {
    /// `de-DE-1901-1901`.
    Variant,
    /// `en-a-bbb-a-ccc`: the second extension opened by the same singleton.
    Singleton,
}

impl LanguageTagDefect<'_> {
    /// What the tag is, said before [`message`](Self::message) by a caller
    /// that names the production: every defect but one is a tag the ABNF does
    /// not generate, and [`Repeated`](Self::Repeated) is one it does, which
    /// RFC 5646 forbids in a sentence beside it.
    pub fn verdict(self) -> &'static str {
        match self {
            Self::Repeated { .. } => "derives from Language-Tag and is not a valid tag",
            _ => "does not derive from Language-Tag",
        }
    }

    /// The finding fragment. Callers embed this after naming the field the tag
    /// was read from, which is why it does not name one.
    pub fn message(self) -> String {
        match self {
            Self::Empty => "empty language tag".to_string(),
            Self::WhitespaceOrControl => {
                "language tag contains control characters or whitespace".to_string()
            }
            Self::BadCharacter(c) => format!(
                "invalid character {} in language tag",
                crate::helpers::shown::describe_char(c)
            ),
            Self::HyphenPlacement => "invalid hyphen placement in language tag".to_string(),
            // Two sentences for one defect, because `e1` begins with a letter
            // and was told it did not: what the first subtag holds that it
            // should not is the finding, and where it holds it says which.
            Self::FirstSubtagNotLetters(sub) => {
                match sub.chars().find(|c| !c.is_ascii_alphabetic()) {
                    Some(c) if !sub.starts_with(c) => format!(
                        "language tag's first subtag '{sub}' holds {}, and the first subtag is \
                     letters alone",
                        crate::helpers::shown::describe_char(c)
                    ),
                    _ => format!(
                        "language tag does not begin with a letter: its first subtag is '{sub}'"
                    ),
                }
            }
            Self::EmptySubtag => "empty subtag in language tag".to_string(),
            Self::SubtagTooLong(sub) => format!("subtag '{sub}' is too long (max 8 chars)"),
            Self::Misplaced { subtag, why } => format!("subtag '{subtag}' {why}"),
            Self::Repeated {
                subtag,
                kind: Repeat::Variant,
            } => format!(
                "variant subtag '{subtag}' is written twice, and a tag may use each variant once"
            ),
            Self::Repeated {
                subtag,
                kind: Repeat::Singleton,
            } => format!(
                "singleton '{subtag}' opens a second extension, and a tag may use each \
                 singleton once: write both extensions' subtags after the first '{subtag}'"
            ),
        }
    }
}

/// Conservative BCP 47 language tag validator used by rules.
///
/// This validator is intentionally permissive compared to full RFC 5646 grammar
/// but rejects common mistakes: invalid characters, empty subtags, overly long
/// subtags (>8), and invalid hyphen placement (leading, trailing, consecutive).
/// It accepts private-use tags (e.g., "x-custom") and registered tags such as
/// "en", "en-US", "zh-Hant", etc.
///
/// What is cited below is § 2.1's prose and not its ABNF, and the permissiveness
/// is the whole reason. The ABNF is normative here -- § 2.1 presents it as the
/// syntax of a language tag, with none of the disclaiming RFC 9651 attaches to
/// its own -- but it says far more than this function checks: `language =
/// 2*3ALPHA / 4ALPHA / 5*8ALPHA`, a `region` of exactly 2ALPHA or 3DIGIT, a fixed
/// list of grandfathered tags. Quoting any of that here would claim a check that
/// is not performed. The prose states the few properties that are actually
/// enforced -- subtags are alphanumeric, hyphen-separated, at most eight
/// characters, and no whitespace -- and each sits on the line that enforces it.
///
/// **Nothing is trimmed here, and the line that used to do it silenced the line
/// below it.** `let s = tag.trim()` removed every character `char::is_whitespace`
/// admits — and the next branch exists to *report* exactly those. On an ASCII
/// space the two cancelled out into a wrong-but-harmless silence; on U+00A0,
/// which is how the octet %xA0 reaches this function, it meant `en-US<%xA0>` was
/// validated as `en-US`. The list's own `OWS` is
/// the caller's to strip (§ 5.6.1.1 puts it outside the element), and inside the
/// element the sentence below admits no whitespace at all — so the honest answer
/// is to measure what was passed.
///
/// **And measuring it is not the same as classifying it.** With the trim gone,
/// %xA0 reached the branch below and that branch asked `char::is_whitespace`,
/// which is true of it — so the octet was reported as whitespace, under an
/// entry whose title says so. It is `obs-text`. What the branch tests now is
/// [`crate::helpers::headers::is_ows_or_ctl`], so an `obs-text` octet falls
/// through to `BadCharacter` one line further down, where the entry's claim is
/// about the alphabet and true of it.
///
/// Returns `Ok(())` if the tag looks like a valid language tag, or the named
/// [`LanguageTagDefect`] otherwise.
pub fn validate_language_tag(tag: &str) -> Result<(), LanguageTagDefect<'_>> {
    let s = tag;
    if s.is_empty() {
        return Err(LanguageTagDefect::Empty);
    }

    // Reject control chars or whitespace inside tag -- HTTP's two classes and
    // not Rust's. `char::is_control` is true of U+0080-U+009F and
    // `char::is_whitespace` of U+0085 and U+00A0, which as octets are
    // `obs-text`: a character the sender chose, not one something between the
    // peers put there. Those fall through to the `BadCharacter` branch below,
    // whose entry says "outside letters, digits and hyphen" and is true of them.
    // cite(RFC 5646 § 2.1): "Whitespace is not permitted in a language tag."
    if s.chars().any(crate::helpers::headers::is_ows_or_ctl) {
        return Err(LanguageTagDefect::WhitespaceOrControl);
    }

    // Only allow ASCII alphanumerics and hyphen
    // cite(RFC 5646 § 2.1): "Subtags, in turn, are a sequence of alphanumeric characters (letters and digits), distinguished and separated from other subtags in a tag by a hyphen ("-", [Unicode] U+002D)."
    if let Some(c) = s.chars().find(|c| !c.is_ascii_alphanumeric() && *c != '-') {
        return Err(LanguageTagDefect::BadCharacter(c));
    }

    // Hyphen placement checks: leading or trailing hyphens are invalid here;
    // consecutive hyphens are rejected below as empty subtags in the split loop.
    //
    // The sentence does not say "no leading hyphen" anywhere -- it says a tag is
    // made of one or more subtags and that a hyphen is what separates them, which
    // leaves a leading, trailing or doubled hyphen describing a subtag that is not
    // there. That is the whole basis for these two checks and the empty-subtag one
    // below, so it is quoted rather than the stronger sentence we might prefer.
    //
    // cite(RFC 5646 § 2.1): "A language tag is composed from a sequence of one or more "subtags", each of which refines or narrows the range of language identified by the overall tag."
    if s.starts_with('-') || s.ends_with('-') {
        return Err(LanguageTagDefect::HyphenPlacement);
    }

    // The first subtag is letters, in both of the productions this function is
    // asked about. RFC 4647's `language-range` opens with `1*8ALPHA`; RFC 5646's
    // `language` opens with `2*3ALPHA / 4ALPHA / 5*8ALPHA`. They disagree about
    // the length and about what may follow, which is why neither is quoted here
    // as the shape of the whole tag — but they agree that a tag or range cannot
    // begin with a digit, so `123-US` is neither, and this function used to
    // accept it as both.
    //
    // cite(RFC 4647 § 2.1): "language-range   = (1*8ALPHA *("-" 1*8alphanum)) / "*""
    // (The production line is quoted with its trailing comment: without it the
    // snippet falls one character under apycite's 20-character floor.)
    // cite(RFC 5646 § 2.1): "language      = 2*3ALPHA            ; shortest ISO 639 code"
    let first = s.split('-').next().unwrap_or_default();
    if !first.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err(LanguageTagDefect::FirstSubtagNotLetters(first));
    }

    for sub in s.split('-') {
        if sub.is_empty() {
            return Err(LanguageTagDefect::EmptySubtag);
        }
        // cite(RFC 5646 § 2.1): "All subtags have a maximum length of eight characters."
        if sub.len() > 8 {
            return Err(LanguageTagDefect::SubtagTooLong(sub));
        }
    }

    Ok(())
}

/// RFC 5646 § 2.1's `Language-Tag` read by position, past
/// [`validate_language_tag`]'s floor: a `langtag`'s language (two to eight
/// letters, a two- or three-letter one followed by up to three extlangs),
/// then at most one script, at most one region, any variants, extensions each
/// opened by a singleton with a subtag after it, and private use; or a
/// `privateuse` tag; or one of the grandfathered tags. For a field carrying a
/// tag, not a range: RFC 4647's `language-range` is the floor alone.
// cite(RFC 5646 § 2.1): "script        = 4ALPHA              ; ISO 15924 code"
// cite(RFC 5646 § 2.1): "region        = 2ALPHA              ; ISO 3166-1 code"
// cite(RFC 5646 § 2.1): "variant       = 5*8alphanum         ; registered variants"
// cite(RFC 5646 § 2.1): "extension     = singleton 1*("-" (2*8alphanum))"
pub fn validate_language_tag_grammar(tag: &str) -> Result<(), LanguageTagDefect<'_>> {
    validate_language_tag(tag)?;
    const GRANDFATHERED: [&str; 26] = [
        "en-gb-oed",
        "i-ami",
        "i-bnn",
        "i-default",
        "i-enochian",
        "i-hak",
        "i-klingon",
        "i-lux",
        "i-mingo",
        "i-navajo",
        "i-pwn",
        "i-tao",
        "i-tay",
        "i-tsu",
        "sgn-be-fr",
        "sgn-be-nl",
        "sgn-ch-de",
        "art-lojban",
        "cel-gaulish",
        "no-bok",
        "no-nyn",
        "zh-guoyu",
        "zh-hakka",
        "zh-min",
        "zh-min-nan",
        "zh-xiang",
    ];
    if GRANDFATHERED.contains(&tag.to_ascii_lowercase().as_str()) {
        return Ok(());
    }
    let subtags: Vec<&str> = tag.split('-').collect();
    let alpha = |s: &str, n: std::ops::RangeInclusive<usize>| {
        n.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphabetic())
    };
    let alnum = |s: &str, n: std::ops::RangeInclusive<usize>| {
        n.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
    };
    let misplaced = |subtag, why| Err(LanguageTagDefect::Misplaced { subtag, why });
    let private_use = |rest: &[&'_ str]| rest.iter().all(|s| alnum(s, 1..=8)) && !rest.is_empty();

    let first = subtags[0];
    if first.eq_ignore_ascii_case("x") {
        return if private_use(&subtags[1..]) {
            Ok(())
        } else {
            misplaced(first, "opens a private-use tag with no subtag after it")
        };
    }
    if !alpha(first, 2..=8) {
        return misplaced(
            first,
            "is the primary language, which RFC 5646 writes as two to eight letters",
        );
    }
    let mut i = 1;
    // Up to three extlangs, after a two- or three-letter language only.
    if first.len() <= 3 {
        let mut extlangs = 0;
        while extlangs < 3 && subtags.get(i).is_some_and(|s| alpha(s, 3..=3)) {
            i += 1;
            extlangs += 1;
        }
    }
    if subtags.get(i).is_some_and(|s| alpha(s, 4..=4)) {
        i += 1;
    }
    if subtags
        .get(i)
        .is_some_and(|s| alpha(s, 2..=2) || (s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit())))
    {
        i += 1;
    }
    // Each variant once, and each singleton once. Subtags compare without
    // regard to case, so `1901` and a second `1901` are one variant however
    // they are written.
    // cite(RFC 5646 § 2.2.5): "The same variant subtag MUST NOT be used more than once within a language tag."
    // cite(RFC 5646 § 2.2.6): "Each singleton subtag MUST appear at most one time in each tag (other than as a private use subtag)."
    let repeated =
        |seen: &[&str], subtag: &str| seen.iter().any(|s| s.eq_ignore_ascii_case(subtag));
    let mut variants: Vec<&str> = Vec::new();
    while let Some(variant) = subtags.get(i).copied().filter(|s| {
        alnum(s, 5..=8) || (s.len() == 4 && s.as_bytes()[0].is_ascii_digit() && alnum(s, 4..=4))
    }) {
        if repeated(&variants, variant) {
            return Err(LanguageTagDefect::Repeated {
                subtag: variant,
                kind: Repeat::Variant,
            });
        }
        variants.push(variant);
        i += 1;
    }
    let mut singletons: Vec<&str> = Vec::new();
    while let Some(singleton) = subtags
        .get(i)
        .copied()
        .filter(|s| s.len() == 1 && !s.eq_ignore_ascii_case("x"))
    {
        if repeated(&singletons, singleton) {
            return Err(LanguageTagDefect::Repeated {
                subtag: singleton,
                kind: Repeat::Singleton,
            });
        }
        singletons.push(singleton);
        let start = i + 1;
        let mut end = start;
        while subtags.get(end).is_some_and(|s| alnum(s, 2..=8)) {
            end += 1;
        }
        if end == start {
            return misplaced(
                singleton,
                "opens an extension with no subtag of two to eight characters after it",
            );
        }
        i = end;
    }
    if let Some(x) = subtags
        .get(i)
        .copied()
        .filter(|s| s.eq_ignore_ascii_case("x"))
    {
        return if private_use(&subtags[i + 1..]) {
            Ok(())
        } else {
            misplaced(x, "opens private use with no subtag after it")
        };
    }
    match subtags.get(i) {
        None => Ok(()),
        Some(extra) => misplaced(
            extra,
            "has no place where it is written: a langtag is a language, then at most one script, \
             one region, any variants, extensions and private use, in that order",
        ),
    }
}

/// Whether a language tag names English: its primary language subtag is
/// `en`, whatever region, script or variant follows. Tags are compared without
/// regard to case.
// cite(RFC 5646 § 2.1.1): "At all times, language tags and their subtags, including private use and extensions, are to be treated as case insensitive: there exist conventions for the capitalization of some of the subtags, but these MUST NOT be taken to carry meaning."
pub fn names_english(tag: &str) -> bool {
    tag.split('-')
        .next()
        .is_some_and(|primary| primary.eq_ignore_ascii_case("en"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[test]
    fn names_english_reads_the_primary_subtag() {
        for tag in ["en", "EN", "en-US", "en-Latn-GB"] {
            assert!(names_english(tag), "{tag}");
        }
        for tag in ["de", "eng", "fr-EN", "", "x-en"] {
            assert!(!names_english(tag), "{tag}");
        }
    }

    #[test]
    fn valid_tags() {
        let good = [
            "en",
            "en-US",
            "zh-Hant",
            "sr-Latn-RS",
            "i-klingon",
            "x-custom",
        ];
        for t in &good {
            assert!(validate_language_tag(t).is_ok(), "{} should be valid", t);
        }
    }

    /// Both productions open with letters — `1*8ALPHA` in RFC 4647's range,
    /// `2*3ALPHA / 4ALPHA / 5*8ALPHA` in RFC 5646's tag. They disagree about
    /// nearly everything after that, and agree about this, so it is the one
    /// shape check this permissive validator can make without choosing between
    /// them. `123-US` used to pass as both.
    #[test]
    fn first_subtag_is_letters() {
        for bad in ["123", "123-US", "1", "9x", "1a-BB"] {
            assert!(
                validate_language_tag(bad).is_err(),
                "{bad} does not begin with a letter"
            );
        }
        // A digit later in the tag is fine: `alphanum` allows it, and `es-419`
        // is one of RFC 9110's own examples.
        for good in ["es-419", "en-US", "x-pig-latin", "i-klingon", "de-1901"] {
            assert!(
                validate_language_tag(good).is_ok(),
                "{good} should be valid"
            );
        }
    }

    #[test]
    fn invalid_chars() {
        assert!(validate_language_tag("en_US").is_err());
        assert!(validate_language_tag("en@US").is_err());
    }

    /// The octet %xA0 is `obs-text`, and both directions of that are here.
    /// `char::is_whitespace` is true of it and HTTP's `OWS` is not, so a reader
    /// asking Rust reported a character the sender chose under an entry whose
    /// title says whitespace. It is a `BadCharacter` — the alphabet is what it
    /// is outside — and the ASCII cases beside it are what stop a fix that
    /// answers `BadCharacter` for everything.
    ///
    /// Every `char` here stands for one octet, which is what
    /// `field_line_as_written` produces; U+0085 is %x85 and U+00A0 is %xA0.
    #[test]
    fn an_obs_text_octet_is_a_character_the_sender_chose_and_not_whitespace() {
        use LanguageTagDefect as D;
        for c in ['\u{85}', '\u{a0}', '\u{90}'] {
            assert_eq!(
                validate_language_tag(&format!("en{c}US")),
                Err(D::BadCharacter(c)),
                "{c:?} is obs-text: outside the alphabet, not whitespace or a CTL"
            );
        }
        for c in [' ', '\t', '\u{1}', '\u{7f}'] {
            assert_eq!(
                validate_language_tag(&format!("en{c}US")),
                Err(D::WhitespaceOrControl),
                "{c:?} is SP, HTAB or a CTL"
            );
        }
    }

    #[test]
    fn invalid_hyphen_placement() {
        assert!(validate_language_tag("-en").is_err());
        assert!(validate_language_tag("en-").is_err());
        assert!(validate_language_tag("en--US").is_err());
    }

    #[test]
    fn empty_subtag_reports_error() {
        assert_eq!(
            validate_language_tag("en--US"),
            Err(LanguageTagDefect::EmptySubtag)
        );
    }

    /// The seven defects are seven answers, and a doubled hyphen must not be
    /// reported as bad hyphen *placement* — that variant is the leading and
    /// trailing case, and a `String` could not hold the two apart.
    #[test]
    fn each_branch_reports_its_own_defect() {
        use LanguageTagDefect as D;
        assert_eq!(validate_language_tag(""), Err(D::Empty));
        assert_eq!(validate_language_tag("en US"), Err(D::WhitespaceOrControl));
        assert_eq!(
            validate_language_tag("en\u{1}US"),
            Err(D::WhitespaceOrControl)
        );
        assert_eq!(validate_language_tag("en_US"), Err(D::BadCharacter('_')));
        assert_eq!(validate_language_tag("-en"), Err(D::HyphenPlacement));
        assert_eq!(validate_language_tag("en-"), Err(D::HyphenPlacement));
        assert_eq!(validate_language_tag("en--US"), Err(D::EmptySubtag));
        assert_eq!(
            validate_language_tag("123-US"),
            Err(D::FirstSubtagNotLetters("123"))
        );
        assert_eq!(
            validate_language_tag("e1-US"),
            Err(D::FirstSubtagNotLetters("e1"))
        );
        assert_eq!(
            validate_language_tag("en-abcdefghi"),
            Err(D::SubtagTooLong("abcdefghi"))
        );
    }

    #[test]
    fn subtag_length() {
        let long = "en-abcdefghijkl"; // subtag > 8
        assert!(validate_language_tag(long).is_err());
    }

    #[test]
    fn empty_tag() {
        assert!(validate_language_tag("").is_err());
    }

    #[test]
    fn whitespace_and_control_characters_are_rejected() {
        assert!(validate_language_tag("en us").is_err());
        // ASCII BEL control char
        assert!(validate_language_tag("en\x07US").is_err());
    }

    #[test]
    fn non_ascii_characters_are_rejected() {
        assert!(validate_language_tag("en-ç").is_err());
    }

    /// RFC 5646 § 2.1's positional grammar, past the floor: the forms a tag
    /// takes, and the orders it does not.
    #[rstest]
    #[case("en", None)]
    #[case("en-US", None)]
    #[case("zh-Hant-TW", None)]
    #[case("sr-Latn-RS", None)]
    #[case("es-419", None)]
    #[case("zh-yue-HK", None)]
    #[case("de-CH-1996", None)]
    #[case("sl-rozaj-biske", None)]
    #[case("en-US-u-islamcal", None)]
    #[case("en-a-bbb-x-a-ccc", None)]
    #[case("x-whatever", None)]
    #[case("qaa-Qaaa-QM-x-southern", None)]
    #[case("i-klingon", None)]
    #[case("zh-min-nan", None)]
    #[case("e-US", Some("e"))]
    #[case("en-US-GB", Some("GB"))]
    #[case("en-US-Latn", Some("Latn"))]
    #[case("en-a", Some("a"))]
    #[case("en-x", Some("x"))]
    #[case("x", Some("x"))]
    #[case("en-a-b", Some("a"))]
    fn a_tag_is_read_by_position(#[case] tag: &str, #[case] misplaced: Option<&str>) {
        match (validate_language_tag_grammar(tag), misplaced) {
            (Ok(()), None) => {}
            (Err(LanguageTagDefect::Misplaced { subtag, .. }), Some(expected)) => {
                assert_eq!(subtag, expected, "{tag}")
            }
            (other, _) => panic!("{tag}: {other:?}"),
        }
    }

    /// RFC 5646's two repeats, each the RFC's own example, and the spellings
    /// beside them that repeat nothing: two different variants, two different
    /// singletons, and a singleton inside private use.
    #[rstest]
    #[case("de-DE-1901-1901", Some(("1901", Repeat::Variant)))]
    #[case("de-1901-1996-1901", Some(("1901", Repeat::Variant)))]
    #[case("sl-Rozaj-rozaj", Some(("rozaj", Repeat::Variant)))]
    #[case("en-a-bbb-a-ccc", Some(("a", Repeat::Singleton)))]
    #[case("en-a-bbb-A-ccc", Some(("A", Repeat::Singleton)))]
    #[case("sl-rozaj-biske", None)]
    #[case("en-a-bbb-b-ccc", None)]
    #[case("en-a-bbb-x-a-a", None)]
    #[case("x-a-a", None)]
    fn a_variant_or_a_singleton_is_written_once(
        #[case] tag: &str,
        #[case] repeated: Option<(&str, Repeat)>,
    ) {
        match (validate_language_tag_grammar(tag), repeated) {
            (Ok(()), None) => {}
            (Err(LanguageTagDefect::Repeated { subtag, kind }), Some(expected)) => {
                assert_eq!((subtag, kind), expected, "{tag}")
            }
            (other, _) => panic!("{tag}: {other:?}"),
        }
    }
}
