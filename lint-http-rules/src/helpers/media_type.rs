// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! The `media-type` production: `type "/" subtype parameters`.
//!
//! Built on `helpers::parameter`, which is the tail of this grammar and is its
//! own module because `Content-Disposition` and `Expect` carry parameters
//! without carrying a media type. What is left here is what makes a media type
//! one: the slash, the two halves either side of it, the `+suffix` convention
//! on the subtype, and the `boundary` parameter a `multipart/*` body is framed
//! by.
//!
//! [`parse_media_type`] returns the parts as written and refuses only what the
//! shape refuses — an absent slash, an empty half. Whether those halves are
//! *good tokens* is [`media_type_parts_defects`]'s separate question, kept
//! separate because a caller reporting on a registered type and a caller
//! reporting on a malformed one want different sentences from the same value.

use crate::helpers::headers::trim_ows;
use crate::helpers::parameter::{parameters, ParameterDefect};
use crate::helpers::word::{token_or_quoted_string, WordDefect};

/// Represents a parsed Media Type (e.g. "text/html; charset=utf-8").
#[derive(Debug, PartialEq, Eq)]
pub struct ParsedMediaType<'a> {
    pub type_: &'a str,
    pub subtype: &'a str,
    pub params: Option<&'a str>,
}

/// Why a value is not a `media-type` at all, as data rather than as prose.
///
/// Three shapes, and every caller but one treats all three the same way: the
/// rules that *read* a media type use this reader as a gate and return `None`
/// on any of them, because a value that is not a media type is
/// `content_type_valid`'s finding and not theirs. That one caller is why the
/// verdict is typed — the wording belongs where the field name is known, and
/// the id belongs to the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaTypeError {
    /// Nothing there once the field's own `OWS` comes off.
    Empty,
    /// No `/` at all, so there is no place where the type ends.
    SlashMissing,
    /// A `/` with nothing on one side of it.
    PartEmpty,
}

/// Parse a Media Type string into type, subtype, and optional params.
///
/// This does NOT fully validate the tokens (e.g. wildcards or invalid chars),
/// but it separates the structure. [`media_type_parts_defects`] below is the
/// other half.
/// Returns an error message if the structure is invalid (missing slash, empty parts).
///
/// Every trim here is [`trim_ows`] and none of them is `str::trim`, which trims
/// Unicode whitespace: a caller reading a field through
/// [`combined_field_value_as_written`](crate::helpers::headers::combined_field_value_as_written) hands this one `char` per octet, so %xA0
/// arrives as U+00A0 and %x85 as U+0085 — both `obs-text`, which no part of
/// `media-type` admits and both of which `str::trim` silently removed. That
/// erased the one unambiguous defect in `application/example%xA0`, which came
/// back as a clean `subtype` of `example`. The same reasoning is written out at
/// [`split_semicolons_respecting_quotes`](crate::helpers::list::split_semicolons_respecting_quotes), which had already been fixed.
///
/// The two halves of `type "/" subtype` are **not** trimmed at all, because the
/// production prints no `OWS` between them: `application / example` derives from
/// nothing, and trimming each side handed the character scan two clean tokens.
/// What is trimmed is the whole value (§ 5.5) and the run before the first
/// semicolon, where `parameters` does print `OWS`.
///
// cite(RFC 9110 § 5.6.6): "parameters      = *( OWS ";" OWS [ parameter ] )"
// cite(RFC 9110 § 5.5): "A field value does not include leading or trailing whitespace.  When a specific version of HTTP allows such whitespace to appear in a message, a field parsing implementation MUST exclude such whitespace prior to evaluating the field value."
pub fn parse_media_type(val: &str) -> Result<ParsedMediaType<'_>, MediaTypeError> {
    let trimmed = trim_ows(val);
    if trimmed.is_empty() {
        return Err(MediaTypeError::Empty);
    }

    let mut parts = trimmed.splitn(2, ';');
    let media = trim_ows(
        parts
            .next()
            .expect("splitn always yields at least one element"),
    );
    let params = parts.next().map(trim_ows).filter(|p| !p.is_empty());

    // cite(RFC 9110 § 8.3.1, label: media-type grammar): "media-type = type "/" subtype parameters"
    if !media.contains('/') {
        return Err(MediaTypeError::SlashMissing);
    }

    let mut ts = media.splitn(2, '/');
    let type_ = ts.next().unwrap_or("");
    let subtype = ts.next().unwrap_or("");

    if type_.is_empty() || subtype.is_empty() {
        return Err(MediaTypeError::PartEmpty);
    }

    Ok(ParsedMediaType {
        type_,
        subtype,
        params,
    })
}

/// Why a `media-type`'s parts do not derive from the production, as data.
///
/// Every variant names a part and carries what was found there, and none of
/// them names a field: the same defect is read out of a `Content-Type` and out
/// of a member of `Accept-Patch`'s `1#media-type`, and each caller says which.
/// The wording is [`message`](MediaTypeDefect::message)'s, kept beside the
/// variants because the values it interpolates — a parameter's name, its value
/// as written — are the walk's and reach no caller otherwise.
///
/// **Nothing here belongs to `media-type`.** A type and a subtype are `token`s,
/// a parameter name is a `token`, a parameter value is `( token /
/// quoted-string )`, and the delimiter between the two halves is § 5.6.6's.
/// So every variant below is one of three other productions' defects noticed
/// while reading this one, which is what
/// [`media_type_defect`](crate::violations::token::media_type_defect) says in
/// the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaTypeDefect<'a> {
    /// A non-`token` octet in the `type`, carrying the character.
    TypeCharacter(char),
    /// A non-`token` octet in the `subtype`, carrying the character.
    SubtypeCharacter(char),
    /// A segment among the parameters with no `=` in it, carrying the segment
    /// as written. The delimiter is not optional, so this is not a valueless
    /// flag — it derives from `parameter` not at all.
    ParameterMissingEquals(&'a str),
    /// Whitespace beside a parameter's `=`, carrying the `parameter-name` as
    /// written. `parameter = parameter-name "=" parameter-value` prints no
    /// `OWS` anywhere inside itself, and § 5.6.6 says so a second time in prose
    /// — refusing even the "bad" whitespace HTTP tolerates elsewhere — so a
    /// value carrying one derives from nothing.
    ///
    /// The name arrives already trimmed, because naming the parameter is what
    /// makes the finding actionable and the octet being reported is the one
    /// that was trimmed off it.
    ParameterEqualsWhitespace(&'a str),
    /// A parameter whose name half is empty: `;=value`, which has a value and
    /// nothing it belongs to. `token = 1*tchar` has a one-character floor, and
    /// a scan for an invalid character cannot see this — the empty string holds
    /// none. Carries the value as written, which is the only thing that tells
    /// two of them in one field apart.
    ParameterNameEmpty {
        /// The `parameter-value` the missing name was written before.
        value: &'a str,
    },
    /// A non-`token` octet in a `parameter-name`, carrying the character and
    /// the name it was found in.
    ParameterNameCharacter {
        /// The `parameter-name` as written.
        name: &'a str,
        /// The octet no `tchar` admits.
        character: char,
    },
    /// A `parameter-value` deriving from neither alternative, carrying the
    /// parameter's name, the value as written and the alternation's own defect.
    ///
    /// Nested rather than rendered, the shape every typed defect in this tree
    /// takes over another's: `( token / quoted-string )` is the same production
    /// wherever it is read, and a media type's parameter adds nothing to it.
    ParameterValue {
        /// The `parameter-name` whose value failed.
        name: &'a str,
        /// The value as written, DQUOTEs included.
        value: &'a str,
        /// What it failed to be.
        defect: WordDefect,
    },
}

impl MediaTypeDefect<'_> {
    /// The finding, phrased as a clause a caller prints after naming its own
    /// field — which is what lets the two rules measuring a `media-type` share
    /// one transcription of § 8.3.1 and § 5.6.6 while each says where the
    /// defect was found.
    ///
    /// **Every value interpolated here is escaped for display**, and it has to
    /// be: the octets a `tchar` test rejects include the ones that print as
    /// nothing, so a raw HTAB or CR reaching a finding breaks the line it is
    /// printed on rather than appearing in it. `escape_debug` is not the
    /// `obs-text` answer — a printable code point survives it, so %xC9 still
    /// shows as `É` — and naming an octet is
    /// [`describe_octet`](crate::helpers::shown::describe_octet)'s job; the
    /// `#token` walks in this tree that do name it are measuring a value whose
    /// every octet is one `char`, which a `media-type` reaching this function
    /// is not guaranteed to be.
    pub fn message(self) -> String {
        match self {
            Self::TypeCharacter(c) => format!("invalid character '{}' in type", c.escape_debug()),
            Self::SubtypeCharacter(c) => {
                format!("invalid character '{}' in subtype", c.escape_debug())
            }
            Self::ParameterMissingEquals(segment) => {
                format!("parameter '{}' missing '='", segment.escape_debug())
            }
            Self::ParameterEqualsWhitespace(name) => format!(
                "parameter '{}' writes whitespace beside its '=', which parameters do not allow, not even \"bad\" whitespace",
                name.escape_debug()
            ),
            Self::ParameterNameEmpty { value } => format!(
                "empty parameter name before the value '{}'",
                value.escape_debug()
            ),
            Self::ParameterNameCharacter { name, character } => format!(
                "invalid character '{}' in parameter name '{}'",
                character.escape_debug(),
                name.escape_debug()
            ),
            // `parameters` yields the value as written and does not judge it, so
            // an empty one arrives here. It derives from neither alternative.
            Self::ParameterValue {
                name,
                defect: WordDefect::Empty,
                ..
            } => format!(
                "parameter '{}' has an empty value, and a parameter-value is a token or a quoted-string",
                name.escape_debug()
            ),
            Self::ParameterValue {
                value,
                defect: WordDefect::NotToken(c),
                ..
            } => format!(
                "invalid character '{}' in parameter value '{}'",
                c.escape_debug(),
                value.escape_debug()
            ),
            // The reason arrives rendered, so it is interpolated and not escaped
            // again. [`QuotedStringDefect::message`] says so in its own first
            // line -- "Escaped, always" -- and it means it for the reason this
            // arm cared about: a control octet inside the `quoted-string` is
            // exactly what those defects are about, and the callee is where that
            // octet is made safe.
            //
            // **This arm used to escape the whole clause, on the stated premise
            // that the value inside it "arrived raw".** It did not, and the
            // second pass escaped the callee's own quoting: `charset="ut"f8"`
            // rendered as `\'\\\"ut\\\"f8\\\"\'`, where the neighbouring
            // rule reading the same parameter showed `'\"ut\"f8\"'`. A value
            // shown twice is not the value, whatever one thinks of showing it
            // once -- an operator grepping the response for what the message
            // printed finds nothing either way, and here they cannot even read
            // it.
            Self::ParameterValue {
                name,
                value,
                defect: WordDefect::NotQuotedString(defect),
            } => format!(
                "parameter '{}' has invalid quoted-string: {}",
                name.escape_debug(),
                defect.message(value)
            ),
        }
    }
}

/// The half of `media-type` that `parse_media_type` above deliberately leaves:
/// having separated the parts, what each of them must *be*.
///
/// Empty where the parts derive from the production; otherwise one
/// [`MediaTypeDefect`] for every part that failed, in the order written. Written
/// when the second caller arrived; before that these four checks lived inside
/// the first rule, where a second copy was the only way to ask the same question
/// of another field.
///
/// **Every part, not the first that fails.** The type, the subtype and each
/// parameter are separate constructs a sender writes separately, so a value can
/// carry a defect in each and each is a separate thing to correct. This answered
/// with the first and stopped, which hid every later one: in `text/plain; a=b@;
/// c=` the empty `c` was reported by nothing, and in `text/plain; a=b@;
/// charset="x` the charset's unclosed quote was said only by the rule that reads
/// the charset's *name*, which re-read the parameter's form on its way there.
///
/// **Within one parameter the reading is a chain, and answers once.** The `=`,
/// the name and the value are three readings of one `parameter`, and a value
/// whose parameter is already condemned is text the first finding has claimed.
/// The `Accept` rule reads its media-range parameters the same way, and the two
/// readers of § 5.6.6 have to agree about one value.
///
/// **The asterisk is not judged here.** `*` is a `tchar`, so `*/plain` and
/// `*/*` both derive from `media-type`; what an asterisk *means* is each
/// field's own question — `Content-Type` states one representation's media
/// type, while `Accept-Patch` is a list of them with no `media-range` anywhere
/// in its grammar — and the two rules answer it separately, at different
/// strengths, from different sentences.
///
/// **One inherited leniency, and it is gone.** `parameter` is `parameter-name
/// "=" parameter-value` with no `OWS` anywhere in it, and § 5.6.6 says so again
/// in prose — *"Parameters do not allow whitespace (not even 'bad' whitespace)
/// around the '=' character"* — so `text/example; charset = utf-8` derives from
/// nothing and is reported here. [`parameters`] hands back
/// `whitespace_beside_equals` rather than trimming in silence, and this function
/// now acts on it.
///
/// It was dropped for as long as the answer was thought to be each rule's, and
/// three rules published a "Known leniency" paragraph saying so. The answer was
/// never theirs: `parameter` is one production, the two other ways it fails to
/// derive — `parameter_equals_missing` and `parameter_value_empty` — were
/// already reported from this function at `error`, and a reader that enforced
/// two thirds of one sentence was making a claim about the third it could not
/// support. `expect_header_valid` had been the only reporter in the tree.
///
/// cite(RFC 9110 § 8.3.1): "type       = token subtype    = token"
/// cite(RFC 9110 § 8.3.1): "The type and subtype tokens are case-insensitive."
pub fn media_type_parts_defects<'a>(parsed: &ParsedMediaType<'a>) -> Vec<MediaTypeDefect<'a>> {
    let mut defects = Vec::new();

    // Case is not checked because there is nothing to check: both halves are
    // case-insensitive, so no spelling of them is wrong.
    if let Some(c) = crate::helpers::token::find_invalid_token_char(parsed.type_) {
        defects.push(MediaTypeDefect::TypeCharacter(c));
    }

    // Same production, other half; the quote above covers both lines of it.
    if let Some(c) = crate::helpers::token::find_invalid_token_char(parsed.subtype) {
        defects.push(MediaTypeDefect::SubtypeCharacter(c));
    }

    // A media type with no parameters is a media type: the term is `parameters`,
    // whose whole expansion is starred, so a value that stops after the subtype
    // has satisfied it and there is nothing below to run.
    // cite(RFC 9110 § 8.3.1): "The type/subtype MAY be followed by semicolon-delimited parameters (Section 5.6.6) in the form of name/value pairs."
    let Some(params) = parsed.params else {
        return defects;
    };

    // Quote-aware, because a `;` inside a `quoted-string` parameter value does
    // not start the next parameter. Each segment comes back already trimmed of
    // the `OWS` the production prints beside its semicolons -- re-trimming it
    // with `str::trim` here undid that helper's own fix and put %xA0 and %x85
    // back out of reach.
    // The walk is `parameters`, which owns the split, the bracketed-empty skip
    // and the cut at the first `=`. Everything below is this function's: what a
    // name and a value have to be, and what its callers are told when they are
    // not.
    for parameter in parameters(params) {
        let parameter = match parameter {
            Ok(p) => p,
            // The "=" is not optional inside `parameter`, so a bare token among
            // the parameters is not a valueless flag.
            Err(ParameterDefect::NoEquals(segment)) => {
                defects.push(MediaTypeDefect::ParameterMissingEquals(segment));
                continue;
            }
        };

        // Read before the name, which is the order `expect_header_valid` has
        // always read these two in: the octet sits between the constructs and a
        // sender put it there on purpose, while an empty or non-`token` name is
        // a defect of one construct alone. Each `continue` below ends the one
        // parameter's chain and goes on to the next parameter.
        // cite(RFC 9110 § 5.6.6): "Note: Parameters do not allow whitespace (not even "bad" whitespace) around the "=" character."
        if parameter.whitespace_beside_equals {
            defects.push(MediaTypeDefect::ParameterEqualsWhitespace(parameter.name));
            continue;
        }

        if parameter.name.is_empty() {
            defects.push(MediaTypeDefect::ParameterNameEmpty {
                value: parameter.value,
            });
            continue;
        }
        // cite(RFC 9110 § 5.6.6): "parameter-name  = token"
        if let Some(c) = crate::helpers::token::find_invalid_token_char(parameter.name) {
            defects.push(MediaTypeDefect::ParameterNameCharacter {
                name: parameter.name,
                character: c,
            });
            continue;
        }

        // `parameter-value = ( token / quoted-string )`, read by the function
        // that owns the alternation. This site was an eighth copy of it and was
        // missed when the other seven were converted, for the reason every stale
        // count in this campaign has had: the list was of *rules*, and this is a
        // helper.
        // cite(RFC 9110 § 5.6.6): "parameter-value = ( token / quoted-string )"
        if let Err(defect) = token_or_quoted_string(parameter.value) {
            defects.push(MediaTypeDefect::ParameterValue {
                name: parameter.name,
                value: parameter.value,
                defect,
            });
        }
    }

    defects
}

/// Extract the value of a `boundary` parameter from a `multipart/*` Content-Type header.
/// - Returns `Some(boundary)` unquoted/unescaped when present and well-structured, `None` otherwise.
/// - This helper is intentionally conservative: it returns `None` when the Content-Type cannot be
///   parsed or the boundary parameter is missing or not well-formed (e.g., invalid quoted-string).
///
/// **That contract used to hold for one alternative only.** "Not well-formed"
/// was honoured for a `quoted-string` and not for a `token`: an unquoted value
/// went back to the caller whatever octets it held, so `boundary=a b` — which
/// derives from no `parameter-value`, since SP is no `tchar` — was handed on as
/// the boundary `a b`, and the caller hunted a body for `--a b` delimiters on
/// the strength of a value the grammar does not generate. Both alternatives now
/// go through [`token_or_quoted_string`], so the function does what its own
/// second bullet says. What the sender meant by a malformed boundary is not
/// recoverable, and `content_type_valid` is the rule that reports it.
pub fn extract_multipart_boundary(val: &str) -> Option<String> {
    let parsed = parse_media_type(val).ok()?;
    if !parsed.type_.eq_ignore_ascii_case("multipart") {
        return None;
    }
    let params = parsed.params?;
    // The second `parameters` walk this module used to hold, and it disagreed
    // with the first in two places: it split with the same quote-aware splitter
    // but then re-trimmed each segment with `str::trim`, putting the %xA0 and
    // %x85 that splitter had deliberately left alone back out of reach, and it
    // read a segment with no `=` as something to skip rather than as a defect
    // -- which is right *here*, because a value that names no boundary is this
    // function's `None` rather than a finding.
    for parameter in parameters(params) {
        // A malformed segment names no boundary, and reporting is not this
        // function's job: `content_type_valid` reads the same
        // value through `media_type_parts_defects` and says so there.
        let Ok(parameter) = parameter else { continue };

        // cite(RFC 9110 § 5.6.6): "Parameter names are case-insensitive."
        if !parameter.name.eq_ignore_ascii_case("boundary") {
            continue;
        }

        // Deliberately conservative in one direction: every answer below that is
        // not a boundary is `None`, because a caller hunting a body for
        // `--<boundary>` delimiters must not be handed a guess.
        return match token_or_quoted_string(parameter.value) {
            Err(_) => None,
            Ok(content) => {
                let unquoted = content.into_owned();
                // A boundary of nothing delimits nothing. `trim_ows` and not
                // `str::trim`: RFC 2046's `bcharsnospace` admits no whitespace
                // of any kind, so an `obs-text` octet here is a defect the
                // boundary rule reports rather than padding to be removed.
                if trim_ows(&unquoted).is_empty() {
                    None
                } else {
                    Some(unquoted)
                }
            }
        };
    }
    None
}

/// The names RFC 9239 registers for JavaScript, lowercase: `text/javascript`
/// and the historic `text/ecmascript`, and every deprecated alias name each
/// registration template lists under it.
///
/// **Bounded by the registrations rather than by what a browser runs**, because
/// every caller rests on one of RFC 9239's sentences: `text/x-javascript` is a
/// name MIME Sniffing counts as JavaScript and RFC 9239 does not list, so
/// nothing that document says about the `charset` parameter is said of it.
// cite(RFC 9239 § 6.1.1): "Deprecated alias names for this type: application/javascript, application/x-javascript, text/javascript1.0, text/javascript1.1, text/javascript1.2, text/javascript1.3, text/javascript1.4, text/javascript1.5, text/jscript, text/livescript"
// cite(RFC 9239 § 6.2.1): "Deprecated alias names for this type: application/ecmascript, application/x-ecmascript, text/x-ecmascript"
const JAVASCRIPT_ESSENCES: &[&str] = &[
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "text/javascript1.0",
    "text/javascript1.1",
    "text/javascript1.2",
    "text/javascript1.3",
    "text/javascript1.4",
    "text/javascript1.5",
    "text/jscript",
    "text/livescript",
    "text/ecmascript",
    "application/ecmascript",
    "application/x-ecmascript",
    "text/x-ecmascript",
];

/// The essences MIME Sniffing calls a *JavaScript MIME type*: RFC 9239's
/// names and `text/x-javascript`, which browsers run and nothing registers.
/// Wider than RFC 9239's list by that one name, and the set HTML means
/// when it asks a server to use no JavaScript MIME type but one.
// cite(MIME Sniffing § 4.6): "A JavaScript MIME type is any MIME type whose essence is one of the following:"
pub const JAVASCRIPT_MIME_TYPE_ESSENCES: &[&str] = &[
    "application/ecmascript",
    "application/javascript",
    "application/x-ecmascript",
    "application/x-javascript",
    "text/ecmascript",
    "text/javascript",
    "text/javascript1.0",
    "text/javascript1.1",
    "text/javascript1.2",
    "text/javascript1.3",
    "text/javascript1.4",
    "text/javascript1.5",
    "text/jscript",
    "text/livescript",
    "text/x-ecmascript",
    "text/x-javascript",
];

/// Whether `essence` is a JavaScript MIME type, compared without regard to
/// case, which is how its two tokens compare.
// cite(RFC 9110 § 8.3.1): "The type and subtype tokens are case-insensitive."
pub fn is_javascript_mime_type(essence: &str) -> bool {
    JAVASCRIPT_MIME_TYPE_ESSENCES
        .iter()
        .any(|known| known.eq_ignore_ascii_case(essence))
}

/// Whether `type_/subtype` is one of the names RFC 9239 registers for
/// JavaScript. Compared without regard to case, which is how the two tokens
/// compare.
// cite(RFC 9110 § 8.3.1): "The type and subtype tokens are case-insensitive."
pub fn is_javascript(parsed: &ParsedMediaType<'_>) -> bool {
    JAVASCRIPT_ESSENCES.iter().any(|essence| {
        essence.split_once('/').is_some_and(|(t, s)| {
            parsed.type_.eq_ignore_ascii_case(t) && parsed.subtype.eq_ignore_ascii_case(s)
        })
    })
}

/// Whether the type or the subtype is the asterisk, which in a `media-range`
/// names every type or every subtype: a set of media types, where a
/// `media-type` names one. `*` is a `tchar`, so `*/plain` still parses here.
// cite(RFC 9110 § 12.5.1): "The asterisk "*" character is used to group media types into ranges, with "*/*" indicating all media types and "type/*" indicating all subtypes of that type."
pub fn names_a_range(parsed: &ParsedMediaType<'_>) -> bool {
    parsed.type_ == "*" || parsed.subtype == "*"
}

/// Every `charset` parameter a `media-type`'s parameters carry, as the name it
/// holds: a `quoted-string` unescaped, a `token` as written.
///
/// **A value that is no `parameter-value` names no charset**, and is passed
/// over rather than reported: `charset=` with nothing after it, a
/// `quoted-string` that never closes, an unquoted value holding an octet no
/// `tchar` admits. Each is the media type reader's finding about the same
/// line. A `quoted-string` holding nothing is kept, as the empty name it is.
///
/// `token` is not the charset production, and the two sets are
/// *incomparable*: `mime-charset` (RFC 2978 § 2.3) admits `{` and `}`, which
/// `token` does not, and `token` admits `*`, `.` and `|`, which `mime-charset`
/// does not. So a name read here is one the `parameter` grammar lets through,
/// and `charset=utf.8` reaches a caller instead of being called malformed.
///
/// Quote-aware, because a `;` inside a quoted parameter value does not separate
/// parameters: `boundary="x; charset=bogus"` carries no charset parameter.
// cite(RFC 9110 § 5.6.6): "Parameter names are case-insensitive."
// cite(RFC 9110 § 5.6.6): "The quoted and unquoted values are equivalent."
pub fn charset_names(params: &str) -> Vec<String> {
    parameters(params)
        .filter_map(Result::ok)
        .filter(|parameter| parameter.name.eq_ignore_ascii_case("charset"))
        .filter_map(|parameter| {
            let value = parameter.value;
            if value.is_empty() {
                None
            } else if value.starts_with('"') {
                crate::helpers::quoted_string::unescape_quoted_string(value).ok()
            } else {
                crate::helpers::token::find_invalid_token_char(value)
                    .is_none()
                    .then(|| value.to_string())
            }
        })
        .collect()
}

/// Return the structured-syntax suffix part of a subtype if present (the part after the last `+`).
/// For example, `ld+json` -> `json`. This is a small helper for rules that need to inspect
/// subtype suffixes. Returns `None` for subtypes with no `+`.
pub fn media_type_subtype_suffix(subtype: &str) -> Option<&str> {
    if let Some(pos) = subtype.rfind('+') {
        Some(&subtype[pos + 1..])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_media_type() {
        let res = parse_media_type("text/html; charset=utf-8").unwrap();
        assert_eq!(res.type_, "text");
        assert_eq!(res.subtype, "html");
        assert_eq!(res.params, Some("charset=utf-8"));

        let res = parse_media_type(" application/json ").unwrap();
        assert_eq!(res.type_, "application");
        assert_eq!(res.subtype, "json");
        assert_eq!(res.params, None);

        assert!(parse_media_type("text").is_err());
        assert!(parse_media_type("/html").is_err());
        assert!(parse_media_type("text/").is_err());
    }

    #[test]
    fn test_media_type_subtype_suffix() {
        // No suffix
        assert_eq!(media_type_subtype_suffix("html"), None);
        // Common suffix
        assert_eq!(media_type_subtype_suffix("ld+json"), Some("json"));
        // Vendor with suffix
        assert_eq!(media_type_subtype_suffix("vnd.foo+xml"), Some("xml"));
        // Trailing plus (empty suffix)
        assert_eq!(media_type_subtype_suffix("foo+"), Some(""));
        // Multiple plus (take last)
        assert_eq!(media_type_subtype_suffix("a+b+json"), Some("json"));
    }

    #[test]
    fn extract_multipart_boundary_basic() {
        assert_eq!(
            extract_multipart_boundary("multipart/mixed; boundary=gc0p4Jq0M2Yt08j34c0p"),
            Some("gc0p4Jq0M2Yt08j34c0p".to_string())
        );
        assert_eq!(
            extract_multipart_boundary("multipart/mixed; boundary=\"a b\""),
            Some("a b".to_string())
        );
        assert_eq!(extract_multipart_boundary("text/plain; boundary=abc"), None);
        assert_eq!(extract_multipart_boundary("multipart/mixed"), None);
    }

    #[test]
    fn extract_multipart_boundary_edge_cases() {
        // quoted empty boundary -> treated as missing
        assert_eq!(
            extract_multipart_boundary("multipart/mixed; boundary=\"\""),
            None
        );
        // unquoted empty boundary -> treated as missing
        assert_eq!(
            extract_multipart_boundary("multipart/mixed; boundary="),
            None
        );
        // malformed quoted-string -> treated as missing
        assert_eq!(
            extract_multipart_boundary("multipart/mixed; boundary=\"unterminated"),
            None
        );
        // multiple params and surrounding whitespace
        assert_eq!(
            extract_multipart_boundary("multipart/mixed; foo=bar; boundary=abc ; baz=1"),
            Some("abc".to_string())
        );
        // A `;` inside a quoted value is not a parameter separator, so there is
        // no boundary parameter here. Returning one made the caller look for
        // delimiters the message never declared.
        assert_eq!(
            extract_multipart_boundary("multipart/mixed; foo=\"a; boundary=abc; b=1\""),
            None
        );
        // A quoted value carrying a `;` does not hide the real boundary after it.
        assert_eq!(
            extract_multipart_boundary("multipart/mixed; foo=\"a;b\"; boundary=abc"),
            Some("abc".to_string())
        );
    }

    /// A reason built by a callee is interpolated, never rendered a second time.
    ///
    /// Written against the *relationship* and not against a spelling: the arm
    /// must hand back exactly what [`QuotedStringDefect::message`] wrote, so a
    /// caller that escapes it again fails here whatever the escaping happens to
    /// spell today, and so does one that renders the value itself instead of
    /// asking the callee. Both halves are asserted, because a test that only
    /// checked the second could be passed by dropping the reason altogether.
    ///
    /// The value is the one the field found it on: `charset="ut"f8"` used to
    /// render as `\'\\\"ut\\\"f8\\\"\'` here while the rule reading the same
    /// parameter showed `'\"ut\"f8\"'`.
    #[test]
    fn a_reason_from_the_callee_is_shown_once() {
        let value = "\"ut\"f8\"";
        let reason =
            crate::helpers::quoted_string::QuotedStringDefect::UnescapedQuote.message(value);
        let message = MediaTypeDefect::ParameterValue {
            name: "charset",
            value,
            defect: WordDefect::NotQuotedString(
                crate::helpers::quoted_string::QuotedStringDefect::UnescapedQuote,
            ),
        }
        .message();

        assert!(
            message.ends_with(&reason),
            "the reason was rendered again: {message}"
        );
        assert!(
            !message.contains("\\\\"),
            "a doubled backslash is the tell of a second escape: {message}"
        );
    }
}
