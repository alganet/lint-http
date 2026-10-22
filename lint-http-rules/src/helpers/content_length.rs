// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! How long the body is, and what in the message says so.
//!
//! Two questions that look like one. [`validate_content_length`] asks whether
//! the field derives from its production and agrees with itself across every
//! line that carries it — repeated `Content-Length: 5` lines and a single
//! `Content-Length: 5, 5` frame the message alike, and used to get opposite
//! answers. Framing is all that answer covers: whether the sender may write the
//! second line is RFC 9110 § 5.3's question, and `content_length_valid` asks
//! it of an `Ok`. [`content_evidence`] asks the different question of *which*
//! mechanism frames this body at all, since `Transfer-Encoding` outranks the
//! field and a body may be framed by connection close.
//!
//! [`ContentLengthError`] is one of the typed defect enums in this tree: the
//! four ways the field fails are four different findings, and a caller that
//! got a `String` could not tell them apart to word them differently.
//!
//! **The field lines are read as octets, and there is no encoding verdict among
//! those four.** `Content-Length = 1*DIGIT` is ten characters of visible
//! US-ASCII, so every octet a `HeaderValue::to_str` would refuse is an octet the
//! production refuses first — the string reader was not a gate here but a
//! second, worse copy of the alphabet check, answering "this value is not valid
//! UTF-8" where the value holds a `-`, a `.` or a %xFF that `DIGIT` does not
//! admit. Reading the line one `char` per octet collapses the two, which is why
//! the enum below has an alphabet variant and no encoding one.

use crate::helpers::headers::field_line_as_written;
use crate::helpers::list::list_members;
use hyper::HeaderMap;

/// Errors returned by `validate_content_length`.
#[derive(Debug, PartialEq, Eq)]
pub enum ContentLengthError {
    /// A field line carrying no numeral at all: an empty value, or one written
    /// as nothing but the commas of a list. `1*DIGIT` has a floor of one.
    Empty,
    /// The first octet of a member that `DIGIT` does not admit, and the field
    /// line it sat in.
    InvalidCharacter(char, String),
    TooLarge(String),
    /// The first length the field states, and the first member stating
    /// another.
    MultipleValuesDiffer(String, String),
}

/// Validate `Content-Length` headers in a `HeaderMap`.
///
/// Checks:
/// 1. Values must be digits, read as the octets the sender wrote.
/// 2. Values must be parseable as u128.
/// 3. If multiple values are present, they must be identical.
///
/// Returns `Ok(None)` if no Content-Length header is present,
/// `Ok(Some(n))` if valid, or `Err(ContentLengthError)`.
pub fn validate_content_length(headers: &HeaderMap) -> Result<Option<u128>, ContentLengthError> {
    let entries: Vec<_> = headers
        .get_all(hyper::header::CONTENT_LENGTH)
        .iter()
        .collect();

    if entries.is_empty() {
        return Ok(None);
    }

    let mut first_val: Option<u128> = None;
    let mut first_raw: String = String::new();

    for hv in entries.iter() {
        // One `char` per octet: the production admits ten characters and this
        // walk names whichever one the sender wrote instead, so nothing is
        // gained by asking first whether the whole line is text.
        let s = field_line_as_written(hv);
        let s = s.as_str();

        // A single field line may itself carry a comma-separated list, and that is
        // not automatically a framing failure. The sentence below has a recipient
        // process `5, 5` as one value, 5. Splitting here is what keeps this
        // function's answer the same for a message however its field lines were
        // merged -- two `Content-Length: 5` lines and one `Content-Length: 5, 5`
        // line frame alike once § 5.3 recombines them, and used to get opposite
        // answers. Whether the sender could write them is not this answer's.
        //
        // cite(RFC 9112 § 6.3): "If a message is received without Transfer-Encoding and with an invalid Content-Length header field, then the message framing is invalid and the recipient MUST treat it as an unrecoverable error, unless the field value can be successfully parsed as a comma-separated list (Section 5.6.1 of [HTTP]), all values in the list are valid, and all values in the list are the same (in which case, the message is processed with that single value used as the Content-Length field value)."
        let mut saw_value = false;
        for t in list_members(s) {
            saw_value = true;

            // cite(RFC 9110 § 8.6, label: Content-Length grammar): "Content-Length = 1*DIGIT"
            if let Some(c) = t.chars().find(|c| !c.is_ascii_digit()) {
                return Err(ContentLengthError::InvalidCharacter(c, s.to_string()));
            }

            // A digit run too long for `u128` is still valid `1*DIGIT` — the grammar
            // sets no ceiling and, unlike `delta-seconds`, nothing here tells a
            // recipient to clamp an unrepresentable value. So this rejection is a
            // tolerance rather than a quoted requirement, and it is left in place on
            // the reasoning that a length no recipient can represent cannot frame a
            // message either: §6.3 makes an unusable Content-Length a framing error.
            // It takes a 39-digit value to reach.
            let n = t
                .parse::<u128>()
                .map_err(|_| ContentLengthError::TooLarge(s.to_string()))?;

            match first_val {
                // The members, not the lines they sit in: `3, 4` on one line
                // differs from itself only member by member, and naming the
                // line twice said nothing about which two lengths disagree.
                None => {
                    first_val = Some(n);
                    first_raw = t.to_string();
                }
                Some(f) if f != n => {
                    return Err(ContentLengthError::MultipleValuesDiffer(
                        first_raw,
                        t.to_string(),
                    ));
                }
                _ => {}
            }
        }

        // An empty field line has no values to be "all the same", and one is not a
        // list of none: `Content-Length:` is simply not `1*DIGIT`.
        if !saw_value {
            return Err(ContentLengthError::Empty);
        }
    }

    Ok(first_val)
}

/// What a captured message shows of its own content, for the rules whose
/// sentence is about content rather than about framing.
#[derive(Debug, PartialEq, Eq)]
pub enum ContentEvidence {
    /// Octets that streamed through, counted after framing was removed.
    Captured(u64),
    /// No body was captured, so the sender's own declaration is what is left.
    Declared(u128),
}

impl std::fmt::Display for ContentEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContentEvidence::Captured(n) => write!(f, "{n} octets captured"),
            ContentEvidence::Declared(n) => write!(f, "Content-Length: {n}"),
        }
    }
}

/// Whether a message carries content, and on what evidence.
///
/// Content is the octet stream left once framing has been taken off, so a
/// framing field is not itself an answer: a chunked message whose only chunk is
/// the terminator carries none, and over HTTP/2 and HTTP/3 content arrives with
/// no framing field at all.
// cite(RFC 9110 § 6.4): "HTTP messages often transfer a complete or partial representation as the message "content": a stream of octets sent after the header section, as delineated by the message framing."
// cite(RFC 9110 § 6.4): "For example, an HTTP/1.1 message body (Section 6 of [HTTP/1.1]) might consist of a stream of data encoded with the chunked transfer coding -- a sequence of data chunks, one zero-length chunk, and a trailer section -- whereas the content of that same message includes only the data stream after the transfer coding has been decoded; it does not include the chunk lengths, chunked framing syntax, nor the trailer fields (Section 6.5)."
//
// The captured count is that stream measured directly, so it answers first; a
// coded representation of nothing is still nothing, which is why a
// `Content-Encoding` does not disturb the comparison against zero.
//
// `body_interrupted` says the counting stopped where the reading stopped rather
// than where the body did, which makes the count a lower bound. A lower bound
// above zero still settles the question -- octets were seen, so content
// existed -- but a lower bound *of* zero settles nothing, and reading it as
// "no content" turns a download nobody waited for into a message that carried
// none. So that one case falls through to the sender's own declaration, which
// is exactly the evidence an uncaptured body already relies on.
pub fn content_evidence(
    headers: &HeaderMap,
    body_length: Option<u64>,
    body_interrupted: bool,
) -> Option<ContentEvidence> {
    match body_length {
        Some(n) if n > 0 => Some(ContentEvidence::Captured(n)),
        // A zero the reading never got past is not a zero the body had.
        Some(_) if !body_interrupted => None,
        _ => declared_content_length(headers)
            .filter(|n| *n > 0)
            .map(ContentEvidence::Declared),
    }
}

/// Whether a message shows that it carries no content: the other direction of
/// [`content_evidence`], and not its negation.
///
/// No evidence of content is not evidence of none. The two part where the
/// count was interrupted at zero and the sender declared no length: a chunked
/// or HTTP/2 upload the server refused before its body was sent shows nothing
/// either way, and only a rule asking about *presence* may read that silence
/// as its answer. A declared `Content-Length: 0` still settles it, since a
/// body of zero octets has nothing left to interrupt.
///
/// A message with no captured count keeps the sender's framing as its only
/// evidence, and what that framing can say depends on the version. Over
/// HTTP/1.x a request signals its body by `Content-Length` or
/// `Transfer-Encoding`, so one carrying neither has none and one declaring a
/// zero length has none; a `Transfer-Encoding` says a body follows and not how
/// long it is, so it says nothing about whether there was content. Over HTTP/2
/// and HTTP/3 content arrives in frames and no field signals it, so only a
/// declared zero answers. A response's body is decided by more than its fields
/// (§ 6.3), which is why this is a request's question.
// cite(RFC 9110 § 10.1.1): "This allows the client to wait for an indication that it is worthwhile to send the content before actually doing so, which can improve efficiency when the data is huge or when the client anticipates that an error is likely (e.g., when sending a state-changing method, for the first time, without previously verified authentication credentials)."
// cite(RFC 9112 § 6): "The presence of a message body in a request is signaled by a Content-Length or Transfer-Encoding header field."
// cite(RFC 9113 § 8.1.1): "A request or response that includes message content can include a content-length header field."
pub fn content_absent(
    headers: &HeaderMap,
    version: &str,
    body_length: Option<u64>,
    body_interrupted: bool,
) -> bool {
    match body_length {
        Some(n) if n > 0 => false,
        Some(_) if !body_interrupted => true,
        Some(_) => declared_content_length(headers) == Some(0),
        // The major digit decides whether a framing field signals the body at
        // all; `http_version` owns the production that reads it.
        None if matches!(crate::http_version::major(version), Some(2 | 3)) => {
            declared_content_length(headers) == Some(0)
        }
        None => {
            !headers.contains_key("transfer-encoding")
                && declared_content_length(headers).is_none_or(|n| n == 0)
        }
    }
}

/// The sender's own claim about how much content it enclosed, where that claim
/// parses.
///
/// A value that does not parse leaves no number and `content_length_valid`
/// reports it; a declared length that disagrees with the captured octets is
/// `request_body_length_accuracy`'s finding.
// cite(RFC 9110 § 8.6): "When transferring a representation as content, Content-Length refers specifically to the amount of data enclosed so that it can be used to delimit framing"
pub fn declared_content_length(headers: &HeaderMap) -> Option<u128> {
    validate_content_length(headers).ok().flatten()
}

/// What a `Content-Length` that disagrees with the octets a message carried
/// costs, by which way it disagrees: the clause a finding appends.
///
/// Fewer octets than declared leave a recipient waiting for the rest, and an
/// HTTP/1.1 one considers the message incomplete. More than declared are
/// octets a recipient framing by the field reads past the message's end, which
/// is how a disagreement becomes another message downstream.
// cite(RFC 9112 § 6.3): "If the sender closes the connection or the recipient times out before the indicated number of octets are received, the recipient MUST consider the message to be incomplete and close the connection."
// cite(RFC 9110 § 8.6): "If the message is forwarded by a downstream intermediary, a Content-Length field value that is inconsistent with the received message framing might cause a security failure due to request smuggling or response splitting."
pub fn mismatch_cost(declared: u128, counted: u128) -> String {
    if counted < declared {
        format!(
            ": a recipient framing by the field waits for {} octets that never come, and \
             considers the message incomplete",
            declared - counted
        )
    } else {
        format!(
            ": a recipient framing by the field reads the last {} octets past the message's \
             end, which downstream can be request smuggling or response splitting",
            counted - declared
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each direction names its own cost and its own count.
    #[test]
    fn a_mismatch_says_which_way_it_costs() {
        assert!(mismatch_cost(10, 4).contains("waits for 6 octets"));
        assert!(mismatch_cost(4, 10).contains("reads the last 6 octets past the message's end"));
    }

    /// A count that stopped early is a lower bound: above zero it still proves
    /// content existed, and at zero it proves nothing, so the sender's own
    /// declaration answers instead. A complete zero keeps meaning what it meant.
    #[test]
    fn an_interrupted_zero_is_not_evidence_of_an_empty_body() {
        let declared = crate::test_helpers::make_headers_from_pairs(&[("content-length", "4000")]);
        let bare = crate::test_helpers::make_headers_from_pairs(&[]);

        // Read to the end, zero octets is an empty body whatever the header said.
        assert!(content_evidence(&declared, Some(0), false).is_none());

        // The same zero from a reading that never reached the body's end falls
        // through to what the sender declared.
        assert!(matches!(
            content_evidence(&declared, Some(0), true),
            Some(ContentEvidence::Declared(4000))
        ));
        // With nothing declared either, there is still no evidence of content --
        // the fallback does not invent any.
        assert!(content_evidence(&bare, Some(0), true).is_none());

        // A non-zero count settles it on its own, interrupted or not.
        assert!(matches!(
            content_evidence(&bare, Some(7), true),
            Some(ContentEvidence::Captured(7))
        ));
    }

    /// Absence asks for evidence of its own. An interrupted zero is none, unless
    /// the sender declared a length of zero; a complete zero always is.
    #[test]
    fn an_interrupted_zero_is_not_evidence_of_absent_content_either() {
        let zero = crate::test_helpers::make_headers_from_pairs(&[("content-length", "0")]);
        let chunked =
            crate::test_helpers::make_headers_from_pairs(&[("transfer-encoding", "chunked")]);
        let bare = crate::test_helpers::make_headers_from_pairs(&[]);

        assert!(!content_absent(&chunked, "HTTP/1.1", Some(0), true));
        assert!(!content_absent(&bare, "HTTP/1.1", Some(0), true));
        assert!(content_absent(&zero, "HTTP/1.1", Some(0), true));

        assert!(content_absent(&chunked, "HTTP/1.1", Some(0), false));
        assert!(!content_absent(&bare, "HTTP/1.1", Some(7), true));

        // No count at all: the framing fields are the only evidence.
        assert!(content_absent(&bare, "HTTP/1.1", None, false));
        assert!(content_absent(&zero, "HTTP/1.1", None, false));
        let declared = crate::test_helpers::make_headers_from_pairs(&[("content-length", "4")]);
        assert!(!content_absent(&declared, "HTTP/1.1", None, false));
    }

    /// With no count, what the framing fields can say depends on the version.
    /// Over HTTP/1.x a `Transfer-Encoding` signals a body without saying how
    /// long it is, and a request carrying neither field has none. Over HTTP/2
    /// and HTTP/3 no field signals a body, so only a declared zero answers.
    #[rstest::rstest]
    #[case("HTTP/1.1", &[], true)]
    #[case("HTTP/1.0", &[], true)]
    #[case("HTTP/1.1", &[("content-length", "0")], true)]
    #[case("HTTP/1.1", &[("transfer-encoding", "chunked")], false)]
    #[case("HTTP/1.1", &[("transfer-encoding", "chunked"), ("content-length", "0")], false)]
    #[case("HTTP/2.0", &[], false)]
    #[case("HTTP/3.0", &[], false)]
    #[case("HTTP/2.0", &[("content-length", "0")], true)]
    #[case("HTTP/3.0", &[("content-length", "4")], false)]
    fn with_no_count_the_framing_fields_answer_by_version(
        #[case] version: &str,
        #[case] headers: &[(&str, &str)],
        #[case] absent: bool,
    ) {
        let headers = crate::test_helpers::make_headers_from_pairs(headers);
        assert_eq!(content_absent(&headers, version, None, false), absent);
    }

    // Quoted-string helper tests
    /// Two `Content-Length: 5` field lines and one `Content-Length: 5, 5` line
    /// frame alike -- § 5.3 lets a recipient combine the former into the
    /// latter -- so they must get the same framing answer. They used to get opposite ones.
    #[test]
    fn content_length_comma_list_matches_repeated_field_lines() {
        fn one(raw: &str) -> Result<Option<u128>, ContentLengthError> {
            let mut h = HeaderMap::new();
            h.append(
                "content-length",
                raw.parse::<hyper::header::HeaderValue>().unwrap(),
            );
            validate_content_length(&h)
        }
        fn many(raws: &[&str]) -> Result<Option<u128>, ContentLengthError> {
            let mut h = HeaderMap::new();
            for r in raws {
                h.append(
                    "content-length",
                    r.parse::<hyper::header::HeaderValue>().unwrap(),
                );
            }
            validate_content_length(&h)
        }

        assert_eq!(one("5, 5"), Ok(Some(5)));
        assert_eq!(one("5,5"), Ok(Some(5)));
        assert_eq!(one("5, 5"), many(&["5", "5"]));

        // Differing values are an unrecoverable error either way round.
        assert!(matches!(
            one("5, 6"),
            Err(ContentLengthError::MultipleValuesDiffer(_, _))
        ));
        assert!(matches!(
            many(&["5", "6"]),
            Err(ContentLengthError::MultipleValuesDiffer(_, _))
        ));

        // Still not a list of digits.
        assert_eq!(one(""), Err(ContentLengthError::Empty));
        assert!(one("5, x").is_err());
        assert!(one("abc").is_err());
    }

    /// The alphabet answers the octet, and it always could have. A line holding
    /// %xFF came back as an encoding verdict about the whole value; `DIGIT` is
    /// ten characters of visible US-ASCII, so the production had already refused
    /// that octet and the only question left is which one it was.
    #[test]
    fn an_octet_outside_us_ascii_is_the_alphabets_defect_and_not_an_encodings() {
        let mut h = HeaderMap::new();
        h.append(
            "content-length",
            hyper::header::HeaderValue::from_bytes(&[b'1', 0xFF]).expect("a field line"),
        );
        assert_eq!(
            validate_content_length(&h),
            Err(ContentLengthError::InvalidCharacter(
                '\u{FF}',
                "1\u{FF}".into()
            )),
        );
    }

    /// A value of nothing but commas declares no length either, and it is the
    /// same defect as an empty line rather than a member-level one: the
    /// recipient's walk drops the empty members, so what is left is a field
    /// line with no numeral in it.
    #[test]
    fn a_line_of_commas_declares_no_length() {
        let mut h = HeaderMap::new();
        h.append(
            "content-length",
            ", ,"
                .parse::<hyper::header::HeaderValue>()
                .expect("a field line"),
        );
        assert_eq!(validate_content_length(&h), Err(ContentLengthError::Empty));
    }
}
