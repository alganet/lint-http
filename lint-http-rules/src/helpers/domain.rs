// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Domain-name validation.
//!
//! Two questions live here, and they are not the same one. A cookie's `Domain`
//! attribute has rules of its own — a tolerated leading dot, no address literal
//! — and underneath them sits RFC 1035's *preferred name syntax*, which any
//! reader holding an Internet domain name asks. The second is
//! [`preferred_name_syntax_defect`], and its callers are not all cookie rules:
//! `from_header_email_syntax` reaches it through RFC 5322 § 3.4.1,
//! which hands the `dot-atom` form of an `addr-spec`'s domain to RFC 1034,
//! RFC 1035 and RFC 1123 by name.

/// The ways RFC 1035's *preferred name syntax* is not met.
///
/// Typed because this function has two callers reading two different documents
/// — a cookie's `Domain` attribute and the `dot-atom` half of an `addr-spec` —
/// and a shared answer that hands back prose forces both to embed a sentence
/// written for neither. Naming the defects lets each caller word its own
/// finding while agreeing about what went wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreferredNameDefect {
    /// More than 255 octets in the name as a whole.
    // cite(RFC 1035 § 2.3.4): "names 255 octets or less"
    TooLong,
    /// A `.` with nothing between it and its neighbour.
    EmptyLabel,
    /// A single label over 63 octets, with the label.
    // cite(RFC 1035 § 2.3.1): "Labels must be 63 characters or less."
    LabelTooLong(String),
    /// Labels opening or closing on `-`, every one of them. Only the hyphen is
    /// checked at the ends: § 2.3.1 wanted a letter first, and RFC 1123 § 2
    /// relaxed that to a letter *or a digit*, so `1.example.com` is not this
    /// function's to refuse.
    LabelHyphenAtEdge(Vec<String>),
    /// Labels holding an octet outside letters, digits and hyphen, every one of
    /// them, each with the first such octet.
    LabelBadCharacter(Vec<(String, char)>),
}

impl PreferredNameDefect {
    /// The finding fragment. Every caller embeds this after naming the field it
    /// read the name out of.
    ///
    /// **A label defect names its labels.** A name can fail in more than one
    /// label, and "domain label contains invalid character" was one sentence for
    /// `a_b.example` and `a_b.c_d.example` alike, naming neither the label nor
    /// the octet an operator has to find.
    pub fn message(&self) -> String {
        let quoted = |label: &str| format!("'{}'", crate::helpers::shown::shown_in_finding(label));
        match self {
            Self::TooLong => "domain total length exceeds 255 characters".to_string(),
            Self::EmptyLabel => "domain contains empty label".to_string(),
            Self::LabelTooLong(label) => format!(
                "domain label {} is {} characters, past 63",
                quoted(label),
                label.len()
            ),
            Self::LabelHyphenAtEdge(labels) => format!(
                "domain label{} {} must not start or end with '-'",
                if labels.len() > 1 { "s" } else { "" },
                labels
                    .iter()
                    .map(|l| quoted(l))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::LabelBadCharacter(labels) => match labels.as_slice() {
                [(label, c)] => format!(
                    "domain label {} holds {}, which is not a letter, a digit or '-'",
                    quoted(label),
                    crate::helpers::shown::describe_char(*c)
                ),
                _ => format!(
                    "domain labels {} hold characters that are not letters, digits or '-'",
                    labels
                        .iter()
                        .map(|(l, c)| format!(
                            "{} ({})",
                            quoted(l),
                            crate::helpers::shown::describe_char(*c)
                        ))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            },
        }
    }
}

/// The ways a cookie `Domain` attribute fails.
///
/// The first five are this attribute's own rules; [`PreferredName`](Self::PreferredName)
/// is the shared syntax underneath, kept as a distinct variant so a caller can
/// tell "you sent an IP address, which a `Domain` may never be" apart from "this
/// is a domain name and it is malformed".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CookieDomainDefect {
    /// Nothing there after trimming.
    Empty,
    /// Only the tolerated leading dot was there.
    EmptyAfterLeadingDot,
    /// Whitespace or a control character anywhere in the value.
    WhitespaceOrControl,
    /// A bracketed IPv6 literal.
    Ipv6Literal,
    /// Four or more dot-separated all-digit labels — an IPv4 address. The
    /// four-label floor is what keeps `1.2` from being read as one.
    Ipv4Address,
    /// A well-formed-looking domain that fails the preferred name syntax.
    PreferredName(PreferredNameDefect),
}

impl CookieDomainDefect {
    /// The finding fragment.
    pub fn message(&self) -> String {
        match self {
            Self::Empty => "empty domain".to_string(),
            Self::EmptyAfterLeadingDot => {
                // § 5.3 sets the host-only flag for an empty domain-attribute.
                // cite(RFC 6265 § 5.3): "Set the cookie's host-only-flag to true."
                "domain empty after removing leading dot, which leaves the cookie host-only, as though Domain were not written".to_string()
            }
            Self::WhitespaceOrControl => {
                "domain contains whitespace or control characters".to_string()
            }
            Self::Ipv6Literal => "domain must not be an IPv6 literal".to_string(),
            Self::Ipv4Address => "domain must not be an IPv4 address".to_string(),
            Self::PreferredName(defect) => defect.message(),
        }
    }
}

/// Validate a domain name suitable for a cookie `Domain` attribute.
/// Returns Ok(()) when syntactically valid, or the named defect.
pub fn validate_cookie_domain(s: &str) -> Result<(), CookieDomainDefect> {
    let s = crate::helpers::headers::trim_ows(s);
    if s.is_empty() {
        return Err(CookieDomainDefect::Empty);
    }

    // Leading dot is historically allowed; tolerate and remove it for validation
    let s = if let Some(stripped) = s.strip_prefix('.') {
        stripped
    } else {
        s
    };

    if s.is_empty() {
        return Err(CookieDomainDefect::EmptyAfterLeadingDot);
    }

    // No whitespace or control characters -- HTTP's two classes and not Rust's.
    // `char::is_control` is true of U+0080-U+009F and `char::is_whitespace` of
    // U+0085 and U+00A0, and a `Domain` read as written carries one `char` per
    // octet, so those are `obs-text`: octets a sender chose. They are no more
    // legal in a name than a space is, but the entry here names whitespace and
    // a `CTL` in as many words, and an `obs-text` octet is neither. Letting
    // them through leaves them to `preferred_name_syntax_defect` below, whose
    // label reader reports the character under the label's own entry.
    if s.chars().any(crate::helpers::headers::is_ows_or_ctl) {
        return Err(CookieDomainDefect::WhitespaceOrControl);
    }

    // Reject bracketed IPv6 literal
    if s.starts_with('[') && s.ends_with(']') {
        return Err(CookieDomainDefect::Ipv6Literal);
    }

    // Quick IPv4-like check: only digits and dots and at least one dot
    let maybe_ipv4 = s.chars().all(|c| c.is_ascii_digit() || c == '.') && s.contains('.');
    if maybe_ipv4 {
        // To avoid false positives like '1.2', require at least 4 dot-separated labels
        if s.split('.').count() >= 4 {
            return Err(CookieDomainDefect::Ipv4Address);
        }
    }

    match preferred_name_syntax_defect(s) {
        Some(defect) => Err(CookieDomainDefect::PreferredName(defect)),
        None => Ok(()),
    }
}

/// RFC 1035's *preferred name syntax* for an Internet domain name, as a defect
/// or `None`.
///
/// Split out of [`validate_cookie_domain`] on its second caller. The labels of a
/// host name are one question however the name reached the reader — a cookie's
/// `Domain` attribute, or the `dot-atom` half of an `addr-spec`, which RFC 5322
/// § 3.4.1 says *"is interpreted as an Internet domain name … as described in
/// \[RFC1034], \[RFC1035], and \[RFC1123]"*. The second caller had a hand copy of
/// the same four checks with neither cite and without either length bound, so a
/// 300-character domain was clean there and reported here.
///
/// What is *not* here is anything about how the name was delimited or what it
/// must not be: a leading dot, an IPv4 address and a bracketed literal each mean
/// something to one caller and nothing to the other, so those stay at the site
/// that has a sentence about them.
///
/// The strength of this differs by caller too, and the callers say so rather
/// than this function: RFC 1035 § 2.3.1 offers the syntax as the one that *"will
/// result in fewer problems"*, so a name outside it can still be a conforming
/// `dot-atom`.
pub fn preferred_name_syntax_defect(s: &str) -> Option<PreferredNameDefect> {
    // cite(RFC 1035 § 2.3.4): "names 255 octets or less"
    if s.len() > 255 {
        return Some(PreferredNameDefect::TooLong);
    }

    // The two whole-name answers stop the walk; the label answers are gathered,
    // so a finding names every label that fails the check it reports. The
    // checks keep their order: an empty label, then a long one, then an edge
    // hyphen, then an octet.
    let labels: Vec<&str> = s.split('.').collect();
    if labels.iter().any(|label| label.is_empty()) {
        return Some(PreferredNameDefect::EmptyLabel);
    }
    // cite(RFC 1035 § 2.3.1): "Labels must be 63 characters or less."
    if let Some(label) = labels.iter().find(|label| label.len() > 63) {
        return Some(PreferredNameDefect::LabelTooLong(label.to_string()));
    }
    // Only the hyphen is checked at the ends, not "starts with a letter". That is
    // not an oversight: § 2.3.1's rule was letter-first, and RFC 1123 changed it.
    // A label may open with a digit, and `1.example.com` is not our business to
    // reject — so the quote below is deliberately the clause about the *end* and
    // the interior, which is the part this branch actually enforces.
    // cite(RFC 1035 § 2.3.1): "end with a letter or digit, and have as interior characters only letters, digits, and hyphen."
    // cite(RFC 1123 § 2): "the restriction on the first character is relaxed to allow either a letter or a digit."
    let edges: Vec<String> = labels
        .iter()
        .filter(|label| label.starts_with('-') || label.ends_with('-'))
        .map(|label| label.to_string())
        .collect();
    if !edges.is_empty() {
        return Some(PreferredNameDefect::LabelHyphenAtEdge(edges));
    }
    let bad: Vec<(String, char)> = labels
        .iter()
        .filter_map(|label| {
            label
                .chars()
                .find(|c| !(c.is_ascii_alphanumeric() || *c == '-'))
                .map(|c| (label.to_string(), c))
        })
        .collect();
    if !bad.is_empty() {
        return Some(PreferredNameDefect::LabelBadCharacter(bad));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case("example.com", true)]
    #[case(".example.com", true)]
    #[case("sub.domain.example", true)]
    #[case("", false)]
    #[case(" ", false)]
    #[case(".", false)]
    #[case("ex ample.com", false)]
    #[case("192.168.0.1", false)]
    #[case("[::1]", false)]
    #[case("exa_mple.com", false)]
    #[case("-badlabel.example", false)]
    #[case(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example",
        false
    )]
    fn domain_cases(#[case] input: &str, #[case] expected_ok: bool) {
        let res = validate_cookie_domain(input);
        if expected_ok {
            assert!(res.is_ok(), "expected '{}' to be valid", input);
        } else {
            assert!(res.is_err(), "expected '{}' to be invalid", input);
        }
    }

    /// Both directions of the octet class, at the branch that sorts them. A
    /// `Domain` read as written carries one `char` per octet, so U+00A0 here is
    /// the octet %xA0 — `obs-text`, which HTTP calls neither `OWS` nor a `CTL`.
    /// It is still no name: the honest answer is the label's, one delegation
    /// on, because the entry this branch reports names whitespace and a control
    /// character in as many words.
    #[rstest]
    #[case('\u{85}', false)]
    #[case('\u{a0}', false)]
    #[case('\u{90}', false)]
    #[case(' ', true)]
    #[case('\t', true)]
    #[case('\u{1}', true)]
    #[case('\u{7f}', true)]
    fn the_whitespace_branch_is_http_s_two_classes_and_not_rust_s(
        #[case] octet: char,
        #[case] expected_whitespace_or_control: bool,
    ) {
        let got = validate_cookie_domain(&format!("exa{octet}mple.com"));
        assert_eq!(
            got == Err(CookieDomainDefect::WhitespaceOrControl),
            expected_whitespace_or_control,
            "{octet:?}: got {got:?}"
        );
        assert!(got.is_err(), "{octet:?} is in no name either way");
        if !expected_whitespace_or_control {
            assert_eq!(
                got,
                Err(CookieDomainDefect::PreferredName(
                    PreferredNameDefect::LabelBadCharacter(vec![(
                        format!("exa{octet}mple"),
                        octet
                    )])
                )),
                "an obs-text octet is the label's defect, under the label's entry"
            );
        }
    }

    /// The shared half, asked directly: the two length bounds are the ones the
    /// second caller's hand copy did not have.
    #[rstest]
    #[case("example.com", true)]
    #[case("1.example.com", true)]
    #[case("exa_mple.com", false)]
    #[case("-bad.example", false)]
    #[case("bad-.example", false)]
    fn preferred_name_syntax_cases(#[case] input: &str, #[case] expected_ok: bool) {
        assert_eq!(preferred_name_syntax_defect(input).is_none(), expected_ok);
    }

    #[test]
    fn a_label_over_63_characters_is_a_defect() {
        let long = format!("{}.example", "a".repeat(64));
        assert_eq!(
            preferred_name_syntax_defect(&long),
            Some(PreferredNameDefect::LabelTooLong("a".repeat(64)))
        );
    }

    /// A label defect names every label that fails it, with the octet; one
    /// sentence for `a_b.example` and `a_b.c_d.example` named neither.
    #[rstest]
    #[case(
        "a_b.example",
        "domain label 'a_b' holds '_', which is not a letter, a digit or '-'"
    )]
    #[case("a_b.c_d.example", "domain labels 'a_b' ('_'), 'c_d' ('_') hold characters that are not letters, digits or '-'")]
    #[case(
        "-a.b-.example",
        "domain labels '-a', 'b-' must not start or end with '-'"
    )]
    fn a_label_defect_names_its_labels(#[case] name: &str, #[case] says: &str) {
        let defect = preferred_name_syntax_defect(name).expect(name);
        assert_eq!(defect.message(), says, "{name}");
    }

    #[test]
    fn domain_total_length_exceeds_255_is_error() {
        // Build a domain with multiple labels each under 64 chars, but total > 255
        let label = "a".repeat(50);
        let parts: Vec<String> = (0..6).map(|_| label.clone()).collect();
        let domain = parts.join("."); // length = 6*50 + 5 = 305 > 255
        let res = validate_cookie_domain(&domain);
        assert!(res.is_err(), "expected long domain to be invalid");
    }
}
