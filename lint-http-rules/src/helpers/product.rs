// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! The `product *( RWS ( product / comment ) )` grammar, shared by `Server` and
//! `User-Agent`.
//!
//! RFC 9110 gives the two fields the same production and defines `product`
//! itself only once, under `User-Agent`; the `Server` section points back at it
//! rather than restating it. One implementation here follows the specification's
//! own structure -- and is the reason `Server` and `User-Agent` cannot drift
//! apart the way two hand-written copies of the same grammar did.
//!
// cite(RFC 9110 § A): "Server = product *( RWS ( product / comment ) )"
// cite(RFC 9110 § A): "User-Agent = product *( RWS ( product / comment ) )"
// cite(RFC 9110 § 10.2.4): "Each product identifier consists of a name and optional version, as defined in Section 10.1.5."

use crate::helpers::comment::{scan_comment, CommentDefect};
use crate::helpers::shown::describe_octet as describe;
use crate::helpers::token::is_tchar_byte;

/// Which half of a member the reader had just finished when the value stopped
/// deriving — the half a finding names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The `token` a product opens with.
    Name,
    /// The `token` after the slash.
    Version,
    /// A parenthesised comment.
    Comment,
}

impl Part {
    /// The words a finding calls this half.
    fn label(self) -> &'static str {
        match self {
            Self::Name => "product token",
            Self::Version => "product version",
            Self::Comment => "comment",
        }
    }
}

/// Why a value is not `product *( RWS ( product / comment ) )`.
///
/// The list is longer than most readers' because the production is an assembly
/// of three things, and only one of them — the `token` both halves of a
/// `product` are — has a subject in the catalogue. What separates the arms is
/// therefore not severity but ownership: `NameEmpty`, `VersionEmpty` and
/// `Character` are `token = 1*tchar` failing, and the rest is this production
/// saying how its parts are put together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProductDefect {
    /// The whole field value, once trimmed, is empty.
    ValueEmpty,
    /// The value opens with something that is no `product` and no octet of
    /// one: a comment, which the repetition only reaches *after* a product, or
    /// the `/` a name comes before.
    DoesNotOpenWithProduct,
    /// A product identifier due and no name written: the `/` that follows a
    /// name, with none before it, carried as the octet that was there (`None`
    /// at end of value). Any other octet no `tchar` admits is the first one
    /// the sender wrote *of* the name, and is a
    /// [`Character`](Self::Character).
    NameEmpty(Option<u8>),
    /// A slash with no `product-version` after it, carrying the octet of the
    /// list's own structure that followed it -- the `RWS` or a comment's `(`
    /// -- or `None` at end of value. Any other octet is the first one the
    /// sender wrote of the version, and is a [`Character`](Self::Character).
    VersionEmpty(Option<u8>),
    /// An octet no `tchar` admits, in the half named. Only ever a `Name` or a
    /// `Version`: an octet after a *comment* is in no token at all, and
    /// [`OctetAfterComment`](Self::OctetAfterComment) is that one.
    Character {
        /// The half the octet stopped.
        part: Part,
        /// The octet.
        byte: u8,
    },
    /// An octet after a comment that closed, opening no element and separating
    /// nothing: the production writes `RWS` there or ends.
    OctetAfterComment(u8),
    /// Two elements with no `RWS` between them, the second being a comment.
    SeparatorMissingBeforeComment(Part),
    /// Two elements with no `RWS` between them, the second being a product.
    SeparatorMissingBeforeProduct(Part),
    /// The comment reader's verdict, carried out whole.
    Comment(CommentDefect),
}

impl ProductDefect {
    /// The finding fragment. Callers name the field the value came from and put
    /// this after it.
    pub fn message(self) -> String {
        match self {
            Self::ValueEmpty => "value is empty".to_string(),
            Self::DoesNotOpenWithProduct => {
                "value does not begin with a product identifier".to_string()
            }
            Self::NameEmpty(None) => {
                "expected a product identifier, found end of value".to_string()
            }
            Self::NameEmpty(Some(b)) => {
                format!("expected a product identifier, found {}", describe(b))
            }
            Self::VersionEmpty(None) => "product version is empty".to_string(),
            Self::VersionEmpty(Some(b)) => format!(
                "product version is empty, with {} after the slash",
                describe(b)
            ),
            Self::Character { part, byte } => format!(
                "{} contains invalid character: {}",
                part.label(),
                describe(byte)
            ),
            Self::SeparatorMissingBeforeComment(part) => format!(
                "missing required whitespace before a comment, after the {}",
                part.label()
            ),
            Self::SeparatorMissingBeforeProduct(part) => format!(
                "missing required whitespace before a product identifier, after the {}",
                part.label()
            ),
            Self::OctetAfterComment(b) => format!(
                "expected whitespace or the end of the value after a comment, found {}",
                describe(b)
            ),
            Self::Comment(defect) => defect.message(),
        }
    }
}

impl ProductDefect {
    /// [`message`](Self::message), and for a missing separator the value to
    /// write instead: the deployed shape is a version run into its comment,
    /// `Jetty(9.4.28)`, and the sentence naming the missing whitespace left the
    /// operator to work out where it goes. The repair is the value with one SP
    /// put wherever a comment opens or closes against something at comment
    /// depth zero, offered only when the product reader accepts it.
    ///
    /// Two verdicts also say what they cost, which the entries' prose states
    /// and no sentence did: a list that opens with no product leaves the place
    /// a recipient looks for the software's name empty, and a missing separator
    /// is read by a recipient splitting on whitespace as one word.
    ///
    // cite(RFC 9110 § 10.2.4): "By convention, the product identifiers are listed in decreasing order of their significance for identifying the origin server software."
    pub fn sentence(self, value: &[u8]) -> String {
        let message = self.message();
        if self == Self::DoesNotOpenWithProduct {
            return format!(
                "{message}, so the first element, where by convention the most significant \
                 product goes, names none"
            );
        }
        // A character no `tchar` admits in a product's name or version: the
        // word holding it derives from no `product`, so a reader of the field's
        // products finds none there. The word is named because the value often
        // holds several, and the character alone does not say which to fix.
        // cite(RFC 9110 § A): "product = token [ "/" product-version ] product-version = token"
        if let Self::Character {
            part: Part::Name | Part::Version,
            byte,
        } = self
        {
            let word = value
                .split(|b| *b == b' ' || *b == b'\t')
                .find(|w| w.contains(&byte))
                .map(|w| w.iter().copied().map(char::from).collect::<String>());
            if let Some(word) = word {
                return format!(
                    "{message}, so '{}' is no product",
                    crate::helpers::shown::shown_in_finding(&word)
                );
            }
        }
        if !matches!(
            self,
            Self::SeparatorMissingBeforeComment(_) | Self::SeparatorMissingBeforeProduct(_)
        ) {
            return message;
        }
        let Ok(text) = std::str::from_utf8(value) else {
            return message;
        };
        let spaced = spaced_around_comments(text.trim_matches([' ', '\t']));
        if check_product_list(spaced.as_bytes()).is_err() {
            return message;
        }
        // The spaced repair keeps what the parentheses hold a comment, and a
        // comment is no version: `Jetty (9.4.28)` names the product and no
        // `product-version`, which is what the sentence says the run-together
        // value loses. Where the parentheses hold one token that opens with a
        // digit, the version form is offered beside it, since that is the
        // place § 10.2.4 gives a version; a word like `(Ubuntu)` keeps the
        // one repair.
        // cite(RFC 9110 § 10.2.4): "Each product identifier consists of a name and optional version, as defined in Section 10.1.5."
        let repair = match versioned(text.trim_matches([' ', '\t'])) {
            Some(versioned) if self == Self::SeparatorMissingBeforeComment(Part::Name) => format!(
                "write '{}' to give the product that version, or '{}' to keep it a comment",
                crate::helpers::shown::shown_in_finding(&versioned),
                crate::helpers::shown::shown_in_finding(&spaced),
            ),
            _ => format!(
                "write '{}'",
                crate::helpers::shown::shown_in_finding(&spaced)
            ),
        };
        format!(
            "{message}: {repair}{}",
            self.read_as_one_word(text, &spaced)
        )
    }

    /// What a recipient splitting the value on whitespace makes of the first
    /// word the repair splits, or nothing when no word differs. A comment
    /// holding a space is split by that recipient too, so the word is the one
    /// it reads, not the element the sender meant.
    fn read_as_one_word(self, text: &str, spaced: &str) -> String {
        let words: Vec<&str> = spaced.split([' ', '\t']).collect();
        let Some(word) = text
            .split([' ', '\t'])
            .find(|w| !w.is_empty() && !words.contains(w))
        else {
            return String::new();
        };
        let shown = crate::helpers::shown::shown_in_finding(word);
        match self {
            Self::SeparatorMissingBeforeComment(Part::Version) => {
                let version = word.split_once('/').map_or(word, |(_, v)| v);
                format!(
                    "; a recipient splitting the value on whitespace reads '{shown}' as one \
                     product, whose version is '{}'",
                    crate::helpers::shown::shown_in_finding(version)
                )
            }
            Self::SeparatorMissingBeforeComment(Part::Name) => format!(
                "; a recipient splitting the value on whitespace reads '{shown}' as one \
                 product name, with no version and no comment"
            ),
            _ => format!(
                "; a recipient splitting the value on whitespace reads '{shown}' as one word, \
                 and finds no product in it"
            ),
        }
    }
}

/// `value` with its first `name(version)` word written `name/version`, when
/// the parentheses hold one token opening with a digit and the result is a
/// product list; `None` otherwise.
fn versioned(value: &str) -> Option<String> {
    let word = value.split([' ', '\t']).find(|w| w.contains('('))?;
    let (name, rest) = word.split_once('(')?;
    let version = rest.strip_suffix(')')?;
    let is_token = |t: &str| !t.is_empty() && t.chars().all(crate::helpers::token::is_tchar);
    if !is_token(name) || !is_token(version) || !version.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let out = value.replacen(word, &format!("{name}/{version}"), 1);
    check_product_list(out.as_bytes()).is_ok().then_some(out)
}

/// `value` with one SP before every comment that opens against an element and
/// after every comment that closes against one, at comment depth zero; a `(`
/// or `)` inside a comment, or escaped by a `quoted-pair`, is the comment's.
fn spaced_around_comments(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 4);
    let mut depth = 0usize;
    let mut escaped = false;
    let mut closed = false;
    for c in value.chars() {
        if closed && !matches!(c, ' ' | '\t') {
            out.push(' ');
        }
        closed = false;
        if escaped {
            escaped = false;
        } else if depth > 0 && c == '\\' {
            escaped = true;
        } else if c == '(' {
            if depth == 0 && !out.is_empty() && !out.ends_with([' ', '\t']) {
                out.push(' ');
            }
            depth += 1;
        } else if c == ')' && depth > 0 {
            depth -= 1;
            closed = depth == 0;
        }
        out.push(c);
    }
    out
}

/// Consume the `product` starting at `start`.
///
/// Returns the offset just past it and whether a `product-version` was present,
/// so the caller can name the half a trailing invalid octet belongs to.
fn scan_product(v: &[u8], start: usize) -> Result<(usize, bool), ProductDefect> {
    // cite(RFC 9110 § A): "product = token [ "/" product-version ] product-version = token"
    let mut i = start;
    while i < v.len() && is_tchar_byte(v[i]) {
        i += 1;
    }
    if i == start {
        // The octets that end a name before any of it is written are the
        // product's own slash and the end of the value; a comment's `(` never
        // reaches here. Every other octet is one the sender wrote as the
        // name's first, and one position later the same octet is read as the
        // name's character -- so it is that here too, and not a name that was
        // never written.
        return Err(match v.get(start) {
            None | Some(b'/') => ProductDefect::NameEmpty(v.get(start).copied()),
            Some(&byte) => ProductDefect::Character {
                part: Part::Name,
                byte,
            },
        });
    }

    if i < v.len() && v[i] == b'/' {
        let version_start = i + 1;
        let mut j = version_start;
        while j < v.len() && is_tchar_byte(v[j]) {
            j += 1;
        }
        // `product-version = token` and `token = 1*tchar`, so the slash cannot
        // be the last octet of a product and cannot be followed by a delimiter.
        // Which octet follows it says which: the `RWS` that separates
        // elements, or a comment's `(`, ends a version none of which was
        // written; any other is the version's first octet, read as the
        // version's character the way the octet after it would be.
        if j == version_start {
            return Err(match v.get(j) {
                None => ProductDefect::VersionEmpty(None),
                Some(&b) if matches!(b, b' ' | b'\t' | b'(') => {
                    ProductDefect::VersionEmpty(Some(b))
                }
                Some(&b) => ProductDefect::Character {
                    part: Part::Version,
                    byte: b,
                },
            });
        }
        return Ok((j, true));
    }

    Ok((i, false))
}

/// Validate a whole `product *( RWS ( product / comment ) )` field value.
///
/// Takes the raw octets rather than a `&str`: `ctext` admits `obs-text`
/// (%x80-FF), so a conforming value need not be visible US-ASCII, and decoding
/// the value before parsing it would reject `Server: Apache (Ünix)` -- valid --
/// while saying nothing about where the octet actually sat.
pub fn check_product_list(value: &[u8]) -> Result<(), ProductDefect> {
    // cite(RFC 9110 § 5.5): "A field value does not include leading or trailing whitespace."
    let mut v = value;
    while let [b' ' | b'\t', rest @ ..] = v {
        v = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = v {
        v = rest;
    }

    if v.is_empty() {
        return Err(ProductDefect::ValueEmpty);
    }

    // The field value begins with a `product`; a comment is only reachable
    // through the repetition that follows one. So a value that opens with a
    // comment -- or holds nothing else -- does not match the grammar, however
    // much of a product identifier it appears to describe. A value opening
    // with the slash has written a version and no name. Any other octet opens
    // the name, and the product reader names it as the name's character.
    // cite(RFC 9110 § 10.2.4): "The Server header field value consists of one or more product identifiers, each followed by zero or more comments (Section 5.6.5), which together identify the origin server software and its significant subproducts."
    // cite(RFC 9110 § 10.1.5): "The User-Agent field value consists of one or more product identifiers, each followed by zero or more comments (Section 5.6.5), which together identify the user agent software and its significant subproducts."
    if v[0] == b'(' || v[0] == b'/' {
        return Err(ProductDefect::DoesNotOpenWithProduct);
    }
    let (mut i, mut previous) = match scan_product(v, 0)? {
        (end, true) => (end, Part::Version),
        (end, false) => (end, Part::Name),
    };

    while i < v.len() {
        // Every element after the first is introduced by whitespace, so the
        // octet that stopped the previous element is an error either way -- but
        // which error depends on the octet. One that could open an element is a
        // missing separator; one that could not was never a separator question
        // and belongs to the element it interrupted.
        // cite(RFC 9110 § 5.6.3): "The RWS rule is used when at least one linear whitespace octet is required to separate field tokens."
        // cite(RFC 9110 § 5.6.3): "RWS = 1*( SP / HTAB )"
        if v[i] != b' ' && v[i] != b'\t' {
            return Err(if v[i] == b'(' {
                ProductDefect::SeparatorMissingBeforeComment(previous)
            } else if is_tchar_byte(v[i]) {
                ProductDefect::SeparatorMissingBeforeProduct(previous)
            } else if previous == Part::Comment {
                // The comment closed at its `)`, so this octet is outside it and
                // the message must not say the comment holds it. What the
                // production writes here is `RWS` or nothing at all.
                ProductDefect::OctetAfterComment(v[i])
            } else {
                ProductDefect::Character {
                    part: previous,
                    byte: v[i],
                }
            });
        }
        while i < v.len() && (v[i] == b' ' || v[i] == b'\t') {
            i += 1;
        }
        // Trailing whitespace was removed above, so RWS is always followed by
        // an element here.
        debug_assert!(i < v.len());

        if v[i] == b'(' {
            i = scan_comment(v, i).map_err(ProductDefect::Comment)?;
            previous = Part::Comment;
        } else {
            let (end, version) = scan_product(v, i)?;
            i = end;
            previous = if version { Part::Version } else { Part::Name };
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A missing separator names the value to write; one whose spaced form is
    /// still no product list does not.
    #[rstest::rstest]
    #[case::version_into_comment(
        "Jetty(9.4.28.v20200408)",
        Some("write 'Jetty/9.4.28.v20200408' to give the product that version, or 'Jetty (9.4.28.v20200408)' to keep it a comment")
    )]
    #[case::version_beside_another_product(
        "Jetty(12.1.14) extra/1",
        Some("write 'Jetty/12.1.14 extra/1' to give the product that version, or 'Jetty (12.1.14) extra/1' to keep it a comment")
    )]
    #[case::name_into_comment("nginx(Ubuntu)", Some("write 'nginx (Ubuntu)'"))]
    #[case::comment_into_product("a/1 (x)b/2", Some("write 'a/1 (x) b/2'"))]
    #[case::nested_parens_kept("a(b (c) d)", Some("write 'a (b (c) d)'"))]
    #[case::still_broken("a(b)@", None)]
    fn a_missing_separator_names_the_value_to_write(
        #[case] value: &str,
        #[case] said: Option<&str>,
    ) {
        let defect = check_product_list(value.as_bytes()).expect_err(value);
        let sentence = defect.sentence(value.as_bytes());
        match said {
            Some(said) => assert!(sentence.contains(said), "{value}: {sentence}"),
            None => assert!(!sentence.contains("write"), "{value}: {sentence}"),
        }
    }
    use rstest::rstest;

    #[rstest]
    // The two examples RFC 9110 prints for these fields.
    #[case("CERN-LineMode/2.15 libwww/2.17b3")]
    #[case("CERN/3.0 libwww/2.17")]
    #[case("nginx")]
    #[case("nginx/1.18.0")]
    #[case("Apache/2.4.41 (Ubuntu)")]
    #[case("Mozilla/5.0 (compatible; Bot/1.0; +http://example.com)")]
    #[case("A/1 (outer (inner) still-outer) B/2")]
    #[case("A/1 (escaped \\) paren)")]
    #[case("A/1 (a)\t(b) C/3")]
    fn accepts_conforming_values(#[case] v: &str) {
        assert_eq!(check_product_list(v.as_bytes()), Ok(()), "{v}");
    }

    #[rstest]
    #[case("", "value is empty")]
    #[case("   ", "value is empty")]
    #[case("/1.0", "does not begin with a product identifier")]
    #[case("(Apache)", "does not begin with a product identifier")]
    #[case("(test) nginx/1.18.0", "does not begin with a product identifier")]
    #[case("Bad@Srv/1.0", "product token contains invalid character: '@'")]
    #[case("Srv/1@0", "product version contains invalid character: '@'")]
    #[case("Srv//1.0", "product version contains invalid character: '/'")]
    #[case("Srv/", "product version is empty")]
    // Whitespace after the slash is the `RWS` before another element, and a
    // `(` opens a comment: the version was not written, and holds neither.
    #[case("nginx/ 1.0", "product version is empty, with ' ' after the slash")]
    #[case("nginx/\t1.0", "product version is empty, with")]
    #[case("nginx/(Ubuntu)", "product version is empty, with '(' after the slash")]
    #[case("nginx/{1.0", "product version contains invalid character: '{'")]
    #[case("Agent  /1.0", "expected a product identifier, found '/'")]
    #[case("Bad (unbalanced", "unterminated parenthesized comment")]
    #[case("Bad )extra", "product token contains invalid character: ')'")]
    // An octet written where a name begins is the name's, at the first
    // product and after `RWS` alike, as it is one position later.
    #[case("{nginx/1.0", "product token contains invalid character: '{'")]
    #[case("\"nginx\"", "product token contains invalid character: '\"'")]
    #[case("nginx/1.0 {apache/2", "product token contains invalid character: '{'")]
    #[case("A/1 (x) @b", "product token contains invalid character: '@'")]
    #[case(
        "nginx/1.0(Ubuntu)",
        "missing required whitespace before a comment, after the product version"
    )]
    #[case(
        "nginx(Ubuntu)",
        "missing required whitespace before a comment, after the product token"
    )]
    #[case(
        "nginx/1.0 (Ubuntu)mod_x/2",
        "missing required whitespace before a product identifier, after the comment"
    )]
    #[case("Agent\\(1.0\\)", "product token contains invalid character: '\\'")]
    fn rejects_non_conforming_values(#[case] v: &str, #[case] expected: &str) {
        let err = check_product_list(v.as_bytes()).expect_err(v).message();
        assert!(err.contains(expected), "{v}: got {err}");
    }

    /// The sentence says what the defect costs a recipient, in the value's own
    /// words: the one word a whitespace splitter reads, or the empty place the
    /// most significant product goes.
    #[rstest]
    #[case(
        "nginx/1.0(Ubuntu)",
        "reads 'nginx/1.0(Ubuntu)' as one product, whose version is '1.0(Ubuntu)'"
    )]
    #[case(
        "Jetty(9.4.28.v20200408)",
        "reads 'Jetty(9.4.28.v20200408)' as one product name, with no version and no comment"
    )]
    // A comment holding a space is split too: the word is the one read.
    #[case(
        "nginx/1.0(Ubuntu Linux)",
        "reads 'nginx/1.0(Ubuntu' as one product, whose version is '1.0(Ubuntu'"
    )]
    #[case(
        "nginx/1.0 (Ubuntu)mod_x/2",
        "reads '(Ubuntu)mod_x/2' as one word, and finds no product in it"
    )]
    #[case(
        "(null)",
        "so the first element, where by convention the most significant product goes, names none"
    )]
    // A character a token does not admit names the word that is therefore no
    // product, which a value of several words otherwise leaves to be found.
    #[case(
        "Srv/1@0",
        "product version contains invalid character: '@', so 'Srv/1@0' is no product"
    )]
    #[case(
        "MT3 2559 config_version:\"3573\"",
        "product token contains invalid character: ':', so 'config_version:\"3573\"' is no product"
    )]
    fn the_sentence_says_what_a_recipient_reads(#[case] v: &str, #[case] said: &str) {
        let sentence = check_product_list(v.as_bytes())
            .expect_err(v)
            .sentence(v.as_bytes());
        assert!(sentence.ends_with(said), "{v}: got {sentence}");
    }

    /// `ctext` admits `obs-text`, so a comment may legally hold octets that are
    /// not visible US-ASCII -- and the same octet outside a comment is not a
    /// `tchar` and must still be reported.
    #[test]
    fn obs_text_is_a_comment_only_licence() {
        let mut inside = b"Apache (U".to_vec();
        inside.push(0xdc);
        inside.extend_from_slice(b"nix)");
        assert_eq!(check_product_list(&inside), Ok(()));

        let mut outside = b"Apac".to_vec();
        outside.push(0xdc);
        outside.extend_from_slice(b"he");
        assert!(check_product_list(&outside)
            .expect_err("obs-text is not a tchar")
            .message()
            .contains("0xDC"));
    }

    /// A backslash is a `quoted-pair` inside a comment and an ordinary octet
    /// outside one, where it is not a `tchar` -- the two constructs §5.6.4 names
    /// are the whole of the escape's reach.
    #[test]
    fn backslash_escapes_only_inside_a_comment() {
        assert_eq!(check_product_list(b"A/1 (\\(unclosed-looking)"), Ok(()));
        assert!(check_product_list(b"Agent\\ Foo")
            .expect_err("a backslash outside a comment is not an escape")
            .message()
            .contains("invalid character: '\\'"));
    }

    /// A CTL is not `ctext`, so a comment cannot launder one into a field value.
    #[test]
    fn control_characters_are_rejected_inside_comments() {
        assert!(check_product_list(b"A/1 (a\x00b)")
            .expect_err("NUL is not ctext")
            .message()
            .contains("0x00"));
    }
}
