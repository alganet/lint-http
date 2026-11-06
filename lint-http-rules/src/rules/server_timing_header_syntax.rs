// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::headers::{
    combined_field_value_as_written, first_line_left_open, response_field_sections, trim_ows,
};
use crate::helpers::list::{
    list_members_as_written, quoting_is_balanced, split_semicolons_respecting_quotes,
};
use crate::helpers::quoted_string::quoted_string_end;
use crate::helpers::shown::{describe_char, shown_in_finding};
use crate::helpers::token::find_invalid_token_char;
use crate::helpers::word::{token_or_quoted_string, WordDefect};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::list::{LIST_MEMBER_EMPTY, RFC_9110_5_6_1_1};
use crate::violations::quoted_pair::QUOTED_PAIR_MALFORMED;
use crate::violations::quoted_string::QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN;
use crate::violations::quoted_string::{
    quoted_string_defect, QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    QUOTED_STRING_DELIMITER_MISSING, QUOTED_STRING_QUOTE_ESCAPE_MISSING, RFC_9110_5_6_4,
};
use crate::violations::server_timing::{
    SERVER_TIMING_2, SERVER_TIMING_DUR_INVALID, SERVER_TIMING_PARAM_DUPLICATED,
    SERVER_TIMING_PARAM_EMPTY, SERVER_TIMING_PARAM_EQUALS_MISSING, SERVER_TIMING_PARAM_VALUE_EMPTY,
    SERVER_TIMING_PARAM_VALUE_MALFORMED,
};
use crate::violations::token::{
    token_character, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN, TOKEN_EMPTY,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::ViolationDef;

/// The two `server-timing-param-name`s this specification establishes, spelled
/// as the two getters that read them spell their lookups.
///
/// Standing modal-subject step, run over the whole document: nine BCP 14
/// keywords, seven of them addressed to the user agent, one a MAY permitting a
/// response to repeat a metric name, and one -- § 2's SHOULD NOT on a repeated
/// parameter name -- the only sentence measuring what a server wrote. Which is
/// why every grammar finding in this file rests on RFC 9110 § 2.2 instead.
///
/// Compared ignoring case. § 2's parsing algorithm builds `params` as an ordered map keyed by the
/// name as written and § 3.2 and § 3.3 index it with these strings, which read
/// alone would make `DUR` a name no getter finds -- and a finding once said so.
/// Every engine compares the two names ignoring case, and the specification's
/// own parsing tests require `metric;DuR=123.4;DeSc=description` to surface a
/// duration of 123.4 and a description, so `DUR` is `dur` wherever it is read.
/// Everything else about a name a user agent does not recognise is settled one
/// paragraph above: it is ignored, without error.
// cite(Server Timing § 3.3): "The description getter steps are to return this’s params["desc"] if it exists, otherwise the empty string."
// cite(Server Timing § 2): "This specification establishes the server-timing-params for server-timing-param-names "dur" for duration and "desc" for description, both optional."
// cite(Server Timing § 2): "A user agent that does not recognize particular server-timing-param-name in the Server-Timing header field of a response MUST ignore those tokens and continue processing instead of signaling an error."
const ESTABLISHED_PARAM_NAMES: [&str; 2] = ["dur", "desc"];

/// Whether `s` is HTML's *valid floating-point number*, which is the production
/// `dur` is measured against and is not `f64::from_str`.
///
/// The two disagree in both directions, and each disagreement is a finding the
/// old check got backwards. Rust accepts `inf`, `infinity` and `NaN` in any
/// case, which the sentence below excludes by name; it accepts a leading `+`,
/// which appears nowhere in the production and which the parsing algorithm calls
/// non-conforming while ignoring it; and it refuses `53abc`, which is indeed not
/// a valid floating-point number but which the parsing algorithm reads as 53
/// rather than as an error -- so a finding phrased *"is not a number"* was
/// wrong about what the recipient does with it.
///
/// This is the authoring half of a pair HTML keeps deliberately apart: the
/// *valid floating-point number* is what a conforming author writes, and the
/// *rules for parsing floating-point number values* are what a user agent runs
/// over whatever arrived. A rule measuring a sender wants the first.
///
/// **Written privately, and that is a decision rather than a deferral.** It has
/// one caller. The tree's other five WHATWG transcriptions are all in
/// `refresh_header_syntax` -- the URL Standard's *URL code points*
/// and *URL units*, Infra's *ASCII whitespace*, HTML's *valid non-negative
/// integer* and its two-form authoring requirement for the field -- and each of
/// those has one caller too. Four documents, six transcriptions, no two of them
/// the same question and none a subroutine of another: a shared module holding
/// them would be filed by which publisher they came from, which is the one thing
/// `helpers/` is not shelved by. The rule that would move this is unchanged and
/// is written at `helpers/mod.rs`: a shared answer moves on the second caller
/// *asking the same question*.
// cite(HTML Common Microsyntaxes § 2.3.4.3): "A string is a valid floating-point number if it consists of:"
// cite(HTML Common Microsyntaxes § 2.3.4.3): "The Infinity and Not-a-Number (NaN) values are not valid floating-point numbers."
// cite(HTML Common Microsyntaxes § 2.3.4.3): "The valid floating-point number concept is typically only used to restrict what is allowed for authors, while the user agent requirements use the rules for parsing floating-point number values below"
fn is_valid_floating_point_number(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0usize;

    // "Optionally, a U+002D HYPHEN-MINUS character (-)." -- and only that one.
    // A U+002B PLUS SIGN is not part of the production; the parsing algorithm
    // below says in a parenthesis that it is ignored and not conforming, which
    // is the same answer said twice.
    // cite(HTML Common Microsyntaxes § 2.3.4.3): "Advance position to the next character. (The "+" is ignored, but it is not conforming.)"
    if b.first() == Some(&b'-') {
        i += 1;
    }

    let digits = |i: &mut usize| {
        let start = *i;
        while b.get(*i).is_some_and(u8::is_ascii_digit) {
            *i += 1;
        }
        *i > start
    };

    // "One or both of the following, in the given order: A series of one or more
    // ASCII digits. / Both of the following, in the given order: A single U+002E
    // FULL STOP character (.). A series of one or more ASCII digits." -- so
    // `5`, `.5` and `5.5` derive and `5.` does not, the FULL STOP being
    // available only as the first half of a pair.
    let integral = digits(&mut i);
    let mut fractional = false;
    if b.get(i) == Some(&b'.') {
        i += 1;
        fractional = digits(&mut i);
        if !fractional {
            return false;
        }
    }
    if !integral && !fractional {
        return false;
    }

    // "Optionally: Either a U+0065 LATIN SMALL LETTER E character (e) or a
    // U+0045 LATIN CAPITAL LETTER E character (E). Optionally, a U+002D
    // HYPHEN-MINUS character (-) or U+002B PLUS SIGN character (+). A series of
    // one or more ASCII digits." The PLUS SIGN is in the production here and
    // nowhere else, which is why the two sign branches above and below are not
    // the same branch.
    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'-' | b'+')) {
            i += 1;
        }
        if !digits(&mut i) {
            return false;
        }
    }

    // The production is the whole string. The *parsing* algorithm stops at the
    // first character that is not part of a number and returns what it has; the
    // conformance definition has no such step, and this function is the
    // conformance definition.
    i == b.len()
}

/// What HTML's *rules for parsing floating-point number values* make of `s`: the
/// number a user agent reads, or `None` for the algorithm's error.
///
/// The user agent's half of the pair the function above keeps apart, written
/// so a finding can say what the getter surfaces rather than one sentence for
/// every value. The two disagree in both directions: `1.`, `+1` and `53abc`
/// are not valid floating-point numbers, and the algorithm reads them as 1, 1
/// and 53. The steps collect the sign and the three digit runs the algorithm
/// collects, and the decimal they spell is converted once, so the rounding is
/// the nearest double's, which is what the conversion step asks for.
// cite(HTML Common Microsyntaxes § 2.3.4.3): "The rules for parsing floating-point number values are as given in the following algorithm."
// cite(HTML Common Microsyntaxes § 2.3.4.3): "If the character indicated by position is not an ASCII digit, then return an error."
fn parsed_floating_point_value(s: &str) -> Option<f64> {
    let b = s
        .trim_start_matches(|c: char| c.is_ascii_whitespace())
        .as_bytes();
    let mut i = 0usize;
    let mut sign = "";
    match b.first() {
        None => return None,
        Some(b'-') => {
            sign = "-";
            i += 1;
        }
        Some(b'+') => i += 1,
        Some(_) => {}
    }
    let run = |i: &mut usize| {
        let start = *i;
        while b.get(*i).is_some_and(u8::is_ascii_digit) {
            *i += 1;
        }
        &s[s.len() - b.len() + start..s.len() - b.len() + *i]
    };
    // A FULL STOP opens the number only with a digit after it; otherwise a
    // digit has to be there.
    let leading_fraction = b.get(i) == Some(&b'.') && b.get(i + 1).is_some_and(u8::is_ascii_digit);
    if !leading_fraction && !b.get(i).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let integral = run(&mut i);
    let mut fraction = "";
    if b.get(i) == Some(&b'.') {
        i += 1;
        fraction = run(&mut i);
    }
    let mut exponent = String::new();
    if matches!(b.get(i), Some(b'e' | b'E')) {
        let mut j = i + 1;
        let exponent_sign = match b.get(j) {
            Some(b'-') => {
                j += 1;
                "-"
            }
            Some(b'+') => {
                j += 1;
                ""
            }
            _ => "",
        };
        let digits = run(&mut j);
        if !digits.is_empty() {
            exponent = format!("e{exponent_sign}{digits}");
        }
    }
    let integral = if integral.is_empty() { "0" } else { integral };
    let fraction = if fraction.is_empty() { "0" } else { fraction };
    // An infinite result is the algorithm's error: it rounds to 2^1024 and returns one.
    format!("{sign}{integral}.{fraction}{exponent}")
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite())
        .map(|value| if value == 0.0 { 0.0 } else { value })
}

/// `Server-Timing` carries the server's own account of the request-response
/// cycle, and this rule asks whether the account is written in the grammar
/// § 2 prints.
pub struct ServerTimingHeaderSyntax;

/// Fifteen defects over four subjects, and the field's own document defines
/// seven of them.
///
/// § 2 prints `Server-Timing = #server-timing-metric` and then a sentence
/// naming where the notation comes from: *See [RFC7230] for definitions of #,
/// \*, OWS, token, and quoted-string.* Every one of those carried forward into
/// RFC 9110 unchanged, so the list around the metrics, the `token` a
/// `metric-name` and a `server-timing-param-name` are, and the `quoted-string`
/// a value may be, are all productions other fields in this catalogue already
/// report through.
///
/// **What the document adds is its own**, and the four entries in
/// `violations/server_timing.rs` are the assembly half of it: a repetition that
/// generates no bare semicolon, a parameter written as a bare name, a value
/// half that derives no empty string, and one that derives nothing past the
/// alternative it started in. That is the residue a borrowed construct leaves,
/// for the fourth and fifth time.
///
/// **The fifth is § 2's SHOULD NOT**, the only sentence in the document
/// measuring a server, and it is the one entry here that is not assembly.
///
/// **The last two are the getters', and they are the two entries here that name
/// no sentence**: a `dur` that is not a valid floating-point number, and a name
/// spelled in a case that surfaces nothing. § 3.2 and § 3.3 state what an
/// attribute returns, which is a consequence and not a requirement, so a
/// reference on either entry would dress the one as the other. Both are `info`
/// for the same reason — a diagnostic reading zero costs nobody a request.
///
/// **`parameter_equals_missing` is deliberately not among these**, and the
/// reason is written at the site: this parameter is not § 5.6.6's. Its value is
/// mandatory where § 5.6.6's is optional and its production *prints* the `OWS`
/// § 5.6.6's Note forbids, so the def's sentence answers a different question
/// from the one this field asks — a sentence in another document is not the
/// same sentence, read here at a document that is not even an RFC.
///
/// **The modal is this rule's rather than any entry's.** Every one of those
/// four names § 2, the section printing the production it fails, and none names
/// RFC 9110 § 2.2 — the sentence that makes a grammar defect reportable when a
/// document addresses every keyword it has to the recipient. An entry naming
/// both would carry a citation onto no finding at all.
///
/// Three of the four `quoted_string_*` defs are declared and unreachable
/// through this rule, and the fourth is reached before any metric is read: a
/// value whose quoting never closes. What the interior walk could report is
/// already excluded — `hyper::HeaderValue` refuses the controls, both `qdtext`
/// and `quoted-pair` admit HTAB and `obs-text`, and an unescaped DQUOTE or a
/// trailing backslash unbalances the quoting the check above catches. The
/// mapping is exhaustive because the grammar's reader is where the grammar's
/// question is answered, which is the same reasoning the arm itself carries.
static DECLARED: &[&ViolationDef] = &[
    &SERVER_TIMING_PARAM_EMPTY,
    &SERVER_TIMING_PARAM_EQUALS_MISSING,
    &SERVER_TIMING_PARAM_VALUE_EMPTY,
    &SERVER_TIMING_PARAM_VALUE_MALFORMED,
    &SERVER_TIMING_PARAM_DUPLICATED,
    &SERVER_TIMING_DUR_INVALID,
    &LIST_MEMBER_EMPTY,
    &TOKEN_EMPTY,
    &TOKEN_CHARACTER_FORBIDDEN,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &QUOTED_STRING_DELIMITER_MISSING,
    &QUOTED_PAIR_MALFORMED,
    &QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    &QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    // Closure, not reach: a shared reader this rule calls can return the ids
    // below, and no value it reads arrives at them. Declared so an operator's
    // `[violations.<id>]` resolves against this rule rather than being dropped,
    // and so this list is not read as a claim about inputs. The narrowing:
    // QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN: a quoted value is cut at
    //   quoted_string_end before token_or_quoted_string is asked, and content after
    //   the close returns SERVER_TIMING_PARAM_VALUE_MALFORMED first, so the reader
    //   is only ever handed a value ending at its closing DQUOTE.
    &QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN,
];

/// One finding from the reading, and the entry it reports as.
///
/// The shape `expect_header_valid` settled and `warning_header_syntax`
/// generalised — **without the `Option` now**, since every arm of the four
/// nested judges names an entry. [`Defect::in_context`] is where the section's
/// name goes on the front, so the wording is byte-identical to what it was.
struct Defect {
    def: &'static ViolationDef,
    message: String,
}

impl Defect {
    /// A defect the catalogue names.
    fn named(def: &'static ViolationDef, message: String) -> Self {
        Self { def, message }
    }

    /// The same defect with its message read from further out — which field
    /// section it was found in.
    fn in_context(self, context: impl FnOnce(String) -> String) -> Self {
        Self {
            def: self.def,
            message: context(self.message),
        }
    }
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const SERVER_TIMING_3_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "Server Timing",
    section: Some("3.2"),
    url: "https://www.w3.org/TR/server-timing/#dom-performanceservertiming-duration",
    note: "The `duration` attribute: `params[\"dur\"]` parsed with HTML's rules for parsing floating-point number values, returning 0 on error. This is what a non-numeric `dur` costs, and it is a consequence rather than a requirement — the lookup is by the exact string, which is why a differently-cased name surfaces nothing",
};
const SERVER_TIMING_3_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "Server Timing",
    section: Some("3.3"),
    url: "https://www.w3.org/TR/server-timing/#dom-performanceservertiming-description",
    note: "The `description` attribute: `params[\"desc\"]` if it exists, otherwise the empty string. The same exact-string lookup as § 3.2's",
};
const IANA_HTTP_FIELD_NAME_REGISTRY: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "IANA HTTP Field Name Registry",
    section: None,
    url: "https://www.iana.org/assignments/http-fields/http-fields.xhtml",
    note: "Where the claim above is checkable: `Server-Timing` is listed `permanent`, with the W3C Working Draft as its only reference. No branch of this rule consults the registry — the field's grammar comes from the document, not from an entry — but the footing does, and an operator asked to trust a work in progress should be able to see that IANA does",
};
const HTML_COMMON_MICROSYNTAXES_2_3_4_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "HTML Common Microsyntaxes",
    section: Some("2.3.4.3"),
    url: "https://html.spec.whatwg.org/multipage/common-microsyntaxes.html#floating-point-numbers",
    note: "Floating-point numbers: the *valid floating-point number* production a conforming author writes, kept deliberately apart from the *rules for parsing floating-point number values* a user agent runs. `dur` is measured against the first. Neither is `f64::from_str`, which admits Infinity, NaN and a leading `+`",
};
const RFC_9110_2_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-2.2",
    note: "Conformance and Error Handling: \"A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules.\" The Server Timing specification states no requirement on a server, so every grammar finding here rests on this sentence",
};
const RFC_9110_5_6_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("5.6.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1",
    note: "Lists (#rule ABNF Extension): `#element => [ 1#element ]` is why an empty `Server-Timing` field value is zero metrics and not a defect. Why a comma with nothing between it and the next one *is* one is § 5.6.1.1's, which `list_member_empty` carries",
};
const RFC_9110_6_5_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("6.5.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-6.5.1",
    note: "Limitations on Use of Trailers: the sentence that decides whether this field may sit in a trailer section at all. Not asked here — `trailer_fields_valid` owns it — but it is why the second section this rule reads is worth naming: the Server Timing specification puts the field there only in a section marked non-normative",
};

impl RuleMeta for ServerTimingHeaderSyntax {
    fn id(&self) -> &'static str {
        "server_timing_header_syntax"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Server Server-Timing Header Syntax")
    }

    fn description(&self) -> &'static str {
        "Checks that a `Server-Timing` response field derives from the grammar the Server Timing specification prints in § 2: `Server-Timing = #server-timing-metric`, each metric a `metric-name` (a `token`) followed by `*( OWS \";\" OWS server-timing-param )`, each parameter a `token` name, an `=` with `OWS` either side, and a value that is a `token` or a `quoted-string`.\n\n**The requirement is RFC 9110 § 2.2's, not this document's.** The Server Timing specification holds nine BCP 14 keywords. Seven are addressed to the *user agent*: it MUST process and expose repeated metric names, it MAY surface them in any order, it MUST ignore a parameter name it does not recognise, it MUST ignore every occurrence of a repeated parameter after the first, it MUST ignore extraneous characters in two named places — all without signalling an error — and § 4 lets it MAY keep the same-origin restriction anyway. The eighth is a MAY permitting a response to repeat a metric name. Exactly one measures what a server wrote, and it is the SHOULD NOT below. So a rule that reports a server has to reach out of the document for its modal, and \"A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules\" is it. A recipient being told to tolerate something is not the sender being told it may write it.\n\n**A `quoted-string` may hold a comma and a semicolon, and both are separators here.** `Server-Timing: cache;desc=\"Cache Read, DB\"` is one metric with one parameter. This rule splits both levels quote-aware; the value used to be split on bare `,` and `;`, which reported that field for an unterminated `quoted-string` it does not have.\n\n**The one sentence the document does address to the field's content is reported.** \"To avoid any possible ambiguity, individual server-timing-param-names SHOULD NOT appear multiple times within a server-timing-metric.\" A repeated parameter name is a finding, and it is the only advice-shaped one that comes from this document rather than from the grammar. The rule used to implement the user agent's *ignore the rest* MUST as its own silence, which made the SHOULD NOT the one thing in the document nothing enforced.\n\n**Both field sections are read.** The specification's only worked exchange announces `Trailer: Server-Timing` and writes a fourth metric after the content. The lines of one section are joined into one list, in order; the two sections are not joined to each other. Whether the field may sit in a trailer section at all is RFC 9110 § 6.5.1's question and `trailer_fields_valid`'s to ask.\n\n**`dur` is measured against HTML's *valid floating-point number*, and the finding is advice.** No sentence anywhere requires `dur` to be a number: § 3.2 parses it with HTML's rules for parsing floating-point number values and returns 0 if that is an error, which is a consequence and not a violation. The production is not `f64::from_str` either — that one accepts `inf`, `NaN` and a leading `+`, none of which HTML admits, and refuses `53abc`, which HTML's parser reads as 53. The rule's own doc comment used to state a SHOULD that appears in no document.\n\n**A parameter name that is `dur` or `desc` in another case is that name.** § 2's parsing algorithm keys its map by the name as written and § 3.2 and § 3.3 index it with the lowercase string, which read alone would make `db;DUR=53` a duration no getter finds, and this rule used to report it so. Every engine compares the two names ignoring case, and the specification's own parsing tests require `metric;DuR=123.4;DeSc=description` to surface both, so `DUR=abc` is judged as a `dur` and `dur=1;DUR=2` as one name written twice. Any other name is compared as written, since nothing reads it.\n\n**What is not reported.** An empty field value: `#server-timing-metric` has no floor, so `Server-Timing:` is zero metrics rather than an empty one — an empty *element* between commas is reported, on § 5.6.1.1's sender MUST NOT. Repeated `metric-name`s across metrics: § 2 grants a response a MAY to send them and requires the user agent to expose all of them. The order of metrics: the user agent MAY surface them in any order. An unregistered parameter name, which the document establishes exactly two of and tells recipients to ignore the rest of. And whether the numbers are true, which no capture can answer."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            SERVER_TIMING_2,
            SERVER_TIMING_3_2,
            SERVER_TIMING_3_3,
            IANA_HTTP_FIELD_NAME_REGISTRY,
            HTML_COMMON_MICROSYNTAXES_2_3_4_3,
            RFC_9110_2_2,
            RFC_9110_5_6_1,
            RFC_9110_5_6_1_1,
            RFC_9110_5_6_2,
            RFC_9110_5_6_4,
            RFC_9110_6_5_1,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("The specification's own worked exchange, including the trailer line"),
                snippet: "Server-Timing: miss, db;dur=53, app;dur=47.2\nServer-Timing: customView, dc;desc=atl\nServer-Timing: cache;desc=\"Cache Read\";dur=23.2\nTrailer: Server-Timing\nServer-Timing: total;dur=123.4",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("A comma and a semicolon inside a quoted-string are data, not separators"),
                snippet: "Server-Timing: cache;desc=\"Cache Read, DB Write\", db;dur=.5e1",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("An established parameter name in another case is that name, as every user agent reads it"),
                snippet: "Server-Timing: metric;DuR=123.4;DeSc=description",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("An empty field value is zero metrics, which the list production allows"),
                snippet: "Server-Timing:",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("Grammar: an empty list element, a metric-name that is not a token, a parameter with no value, and a value that is neither a token nor a quoted-string"),
                snippet: "Server-Timing: ,miss\nServer-Timing: b@d;dur=5\nServer-Timing: db;desc\nServer-Timing: db;desc=Cache Read\nServer-Timing: db;desc=\"abc\"x",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("One metric, two defective parameters: they sit beside each other in the repetition, so both are reported"),
                snippet: "Server-Timing: db;dur=x;desc",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("Advice: a repeated parameter name, in either case, and a `dur` that is not a valid floating-point number"),
                snippet: "Server-Timing: db;dur=50;dur=51\nServer-Timing: db;dur=50;DUR=51\nServer-Timing: db;dur=NaN\nServer-Timing: db;dur=+5",
            },
        ]
    }
}

impl Rule for ServerTimingHeaderSyntax {
    /// The field is a response field, and every finding here is about what a
    /// server wrote. RFC 9110 § 3.7 is why a capture of a gateway's answer is
    /// measured by the same sentences.
    // cite(Server Timing § 2): "The Server-Timing header field is used to communicate one or more metrics and descriptions for the given request-response cycle."
    // cite(RFC 9110 § 3.7): "All HTTP requirements applicable to an origin server also apply to the outbound communication of a gateway."
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // One finding per metric, and both field sections read. A defective
        // metric in the header section used to end the body before the trailer
        // section -- the one the specification's own worked exchange uses -- was
        // looked at.
        let findings = || -> Vec<Violation> {
            let Some(resp) = tx.response.as_ref() else {
                return Vec::new();
            };
            let mut out = Vec::new();

            // Both field sections, because the specification's own worked exchange
            // uses both: § 6 announces `Trailer: Server-Timing` and then writes
            // `Server-Timing: total;dur=123.4` after the content. Reading the header
            // section alone left the last line of the only example this document
            // publishes measured by nobody.
            //
            // Whether the field belongs in a trailer section at all is a different
            // question and not this rule's: RFC 9110 § 6.5.1 asks the sender to know
            // its own field's definition, § 6 here is marked non-normative, and
            // `trailer_fields_valid` owns that question and declines it
            // by name for every field whose definition this tree does not hold.
            // What is asked here is the same thing of both sections -- that what the
            // server wrote derives from § 2's grammar. The walk is the shared one;
            // the permission is what differs per field, and this rule's is the one
            // it does not have.
            //
            // cite(RFC 9110 § 6.5.1): "A sender MUST NOT generate a trailer field unless the sender knows the corresponding header field name's definition permits the field to be sent in trailers."
            for (section, headers) in response_field_sections(resp) {
                // One `char` per octet, and the lines of this section joined into
                // the one list they are. `to_str` folds a field carrying any octet
                // at or above %x80 into "no such field here" -- and `qdtext` admits
                // `obs-text`, so the old reader turned a conforming `desc` into a
                // finding that named UTF-8, a property of the reader rather than of
                // the grammar. Where such an octet is genuinely inadmissible it is
                // inside a `token`, and the finding that owns it names the octet.
                //
                // cite(RFC 9110 § 5.3): "A recipient MAY combine multiple field lines within a field section that have the same field name into one field line, without changing the semantics of the message, by appending each subsequent field line value to the initial field line value in order, separated by a comma (",") and optional whitespace (OWS, defined in Section 5.6.3)."
                // cite(RFC 9110 § 5.5): "A recipient SHOULD treat other allowed octets in field content (i.e., obs-text) as opaque data."
                // A line that leaves a DQUOTE open is read on its own: joined, its
                // quote closes on the next line's, and the value quoted back is on
                // neither line.
                let Some(value) = first_line_left_open(headers, "server-timing")
                    .or_else(|| combined_field_value_as_written(headers, "server-timing"))
                else {
                    continue;
                };
                // The section names itself at the front of the sentence rather than
                // in a parenthesis at the back: several of these findings already
                // end in an `(advice: …)` clause, and a second parenthetical after
                // it reads as an afterthought about the first.
                out.extend(check_field_value(&value).into_iter().map(|defect| {
                    let defect = defect
                        .in_context(|message| format!("In the response {section}: {message}"));
                    ctx.report_with(defect.def, defect.message)
                }));
            }

            out
        };
        findings()
    }
}

/// One field section's combined value, measured against `#server-timing-metric`.
fn check_field_value(value: &str) -> Vec<Defect> {
    // Asked before anything is split, because a DQUOTE that never closes makes
    // every separator after it a guess: the splitters collapse the rest of the
    // value into one member, so a claim about how many metrics there are, or
    // about which of them is empty, would be a claim about a reading that never
    // happened. The `quoted-string` is the finding, and it is the honest one.
    //
    // cite(RFC 9110 § 5.6.4): "quoted-string  = DQUOTE *( qdtext / quoted-pair ) DQUOTE"
    if !quoting_is_balanced(value) {
        // The production is its two delimiters and what they enclose, so the
        // one missing DQUOTE is the whole defect — which is what the def says,
        // and it is reached here rather than from the interior walk below.
        return vec![Defect::named(
            &QUOTED_STRING_DELIMITER_MISSING,
            format!(
                "Server-Timing '{}' opens a quoted-string that never closes, so the rest of the value cannot be read as metrics: a server-timing-param-value that is a quoted-string is DQUOTE-delimited at both ends",
                shown_in_finding(value)
            ),
        )];
    }

    // `#element => [ 1#element ]`: the whole list is optional, so a field value
    // holding nothing is zero metrics rather than one empty metric. The
    // whitespace-only spelling is the same value, because excluding that
    // whitespace is a MUST on the parser rather than a choice.
    //
    // This branch is why the old rule reported `Server-Timing:` -- it split the
    // empty string on a comma, got one empty piece back, and called it a
    // trailing comma.
    //
    // cite(RFC 9110 § 5.6.1, label: hash rule expansion): "#element => [ 1#element ]"
    // cite(RFC 9110 § 5.5): "A field value does not include leading or trailing whitespace."
    if trim_ows(value).is_empty() {
        return Vec::new();
    }

    // One finding per metric. `#server-timing-metric` names one measurement per
    // position, each with its own name, duration and description -- so a value
    // carrying three metrics the client cannot read is three measurements the
    // operator has to correct, and a walk that returned at the first named one.
    //
    // The gap stays one finding for the value: § 5.6.1.1 forbids generating an
    // empty *element*, and a value written with three of them is one list with
    // gaps in it, which is why that message quotes the value and not a member.
    let mut out = Vec::new();
    let mut saw_an_empty_member = false;

    // cite(Server Timing § 2, label: Server-Timing grammar): "Server-Timing = #server-timing-metric"
    // cite(Server Timing § 2): "See [RFC7230] for definitions of #, *, OWS, token, and quoted-string."
    // The empty-preserving walk, because the empty member *is* the finding below
    // -- and the `OWS` trim in it is `trim_ows` rather than `str::trim`, because
    // this value carries one `char` per octet and %xA0 in it is `obs-text` a
    // sender wrote inside the member.
    for metric in list_members_as_written(value) {
        // A sender's empty list element, which is a different party's rule from
        // the recipient's *parse and ignore* and is why the two older list
        // readers cannot answer this: by the time either answers, the evidence
        // is gone.
        //
        // cite(RFC 9110 § 5.6.1.1): "In any production that uses the list construct, a sender MUST NOT generate empty list elements."
        if metric.is_empty() {
            saw_an_empty_member = true;
            continue;
        }

        out.extend(check_metric(metric));
    }

    if saw_an_empty_member {
        out.push(Defect::named(
            &LIST_MEMBER_EMPTY,
            format!(
                "Server-Timing '{}' holds an empty list element, which no sender may generate: two commas with nothing between them, or a comma at either end of the value",
                shown_in_finding(value)
            ),
        ));
    }

    out
}

/// One `server-timing-metric`.
// cite(Server Timing § 2, label: server-timing-metric grammar): "server-timing-metric = metric-name *( OWS ";" OWS server-timing-param )"
// cite(Server Timing § 2, label: metric-name grammar): "*( OWS ";" OWS server-timing-param ) metric-name = token"
fn check_metric(metric: &str) -> Vec<Defect> {
    // Quote-aware, and the segments come back `OWS`-trimmed: the semicolon
    // splitter trims where the comma splitter does not. A bare `split(';')`
    // here cut `desc="a;b"` in half.
    let segments = split_semicolons_respecting_quotes(metric);
    // `split_first` rather than `first()` plus `&segments[1..]`: the invariant
    // that there is always a first segment is returned as data instead of
    // asserted in two places that could drift apart.
    let (name, params) = segments
        .split_first()
        .expect("the splitter yields at least one segment");

    // `token = 1*tchar` has a floor of one, so a metric that opens with its
    // first semicolon names nothing.
    // cite(RFC 9110 § 5.6.2): "token = 1*tchar tchar = "!" / "#" / "$" / "%" / "&" / "'" / "*" / "+" / "-" / "." / "^" / "_" / "`" / "|" / "~" / DIGIT / ALPHA"
    //
    // A metric-name that is not one ends the metric, where the parameter
    // readings below do not: `server-timing-metric = metric-name *( OWS ";"
    // OWS server-timing-param )` puts the name *before* the repetition, and a
    // measurement with no name to carry them is not a measurement whose
    // parameters are worth correcting one by one.
    if name.is_empty() {
        return vec![Defect::named(
            &TOKEN_EMPTY,
            format!(
                "Server-Timing metric '{}' has an empty metric-name: `metric-name = token` and a token is one character or more",
                shown_in_finding(metric)
            ),
        )];
    }
    if let Some(c) = find_invalid_token_char(name) {
        return vec![Defect::named(
            token_character(c),
            format!(
                "Server-Timing metric-name '{}' holds {}, which no token admits: every character of a token is visible US-ASCII and not a delimiter",
                shown_in_finding(name),
                describe_char(c)
            ),
        )];
    }

    // The names seen so far in *this* metric, as written. The comparison is
    // exact because the sentence is about a name appearing twice, and the map a
    // user agent builds is keyed by the string -- `dur` and `DUR` are two names
    // to it, and the finding for the second of those is the case one below.
    let mut seen: Vec<&str> = Vec::new();

    // One finding per parameter. `*( OWS ";" OWS server-timing-param )` writes
    // them beside each other rather than inside each other, so a metric naming
    // three of them badly is three things to correct — and a walk that stopped
    // at the first named one. This is the repetition one level below
    // `#server-timing-metric`, and closing that walk did not close this one.
    let mut out = Vec::new();
    let mut saw_an_empty_parameter = false;
    for &param in params {
        // The repetition's own shape rather than a parameter's: `*( OWS ";"
        // OWS server-timing-param )` generates no bare semicolon, and the
        // sentence for it names the metric. Stated once per metric for the
        // reason the empty list element is stated once per field — a metric
        // written with three gaps in it would otherwise carry three copies of
        // one sentence, which tells an operator nothing the first copy did not.
        if param.is_empty() {
            saw_an_empty_parameter = true;
            continue;
        }
        out.extend(check_param(metric, param, &mut seen));
    }
    if saw_an_empty_parameter {
        out.push(Defect::named(
            &SERVER_TIMING_PARAM_EMPTY,
            format!(
                "Server-Timing metric '{}' has a ';' with no server-timing-param behind it: the repetition `*( OWS \";\" OWS server-timing-param )` generates no bare semicolon",
                shown_in_finding(metric)
            ),
        ));
    }

    out
}

/// One `server-timing-param`, and what the two established names mean for it.
///
/// **The third hand-written copy of `token <ws> "=" <ws> ( token /
/// quoted-string )`, and P2 answered it by splitting the walk rather than by
/// folding it.** `helpers::headers::parse_token_bws_word` owns
/// `token [ BWS "=" BWS word ]`; `alt_svc_header_syntax::check_parameter`
/// owns RFC 7838's `parameter = token "=" ( token / quoted-string )`; and this
/// one is that second production with `OWS` printed either side of the `=`.
/// The three differ on exactly the two axes `BWS` has been the tell for all
/// campaign: **whether the value is optional** (the helper's is, neither of the
/// other two is, so a bare `db;desc` is a finding here and a valueless name
/// there) and **what whitespace beside the `=` means** (a tolerated historical
/// artefact reported separately in the helper, a *defect* in Alt-Svc, and part
/// of the production here). Those two axes are the *left* half of the walk, and
/// they stay at each site: a flag naming the difference would be a parameter
/// whose only job is to say which document the caller is reading, which is what
/// `BWS` has been the tell against in either direction.
///
/// What did fold is the *right* half. `( token / quoted-string )` is one
/// production all three import from RFC 9110 unchanged, so the alternation and
/// its two measurements are now `helpers::headers::token_or_quoted_string`'s,
/// and this rule's three sentences about the answers are below. That reader was
/// the **seventh** copy in the tree when it was made, not the sixth: the count
/// this comment used to carry came from
/// `keep_alive_header_valid::validate_param_value`'s list of five and
/// added one, and the list had not been extended when Alt-Svc's audit wrote the
/// sixth. **A copy count quoted from a neighbour is a copy count one short.**
// cite(Server Timing § 2, label: server-timing-param grammar): "server-timing-param = server-timing-param-name OWS "=" OWS server-timing-param-value"
// cite(Server Timing § 2, label: server-timing-param-name grammar): "server-timing-param-name = token"
fn check_param<'a>(metric: &str, param: &'a str, seen: &mut Vec<&'a str>) -> Option<Defect> {
    // The first `=` is the production's, whatever follows it: a
    // `server-timing-param-name` is a `token`, and `=` is not a `tchar`, so no
    // name can contain one and no earlier `=` exists to be confused with it.
    //
    // **`parameter_equals_missing` does not answer for this and is not
    // borrowed.** That def carries § 5.6.6's `parameter = parameter-name "="
    // parameter-value`, whose value is *optional* in the constructs reading it
    // and around whose `=` the section's Note forbids the whitespace this
    // production prints. Reporting it here would name a sentence that does not
    // describe this parameter, which is the same refusal `Sec-WebSocket-
    // Extensions` made about a list construct one document over. The two
    // productions genuinely share `token` and `quoted-string`, and those are
    // borrowed below.
    let Some((raw_name, raw_value)) = param.split_once('=') else {
        // Still the first instance of its name: § 2 considers only the first
        // "even if the server-timing-param is incomplete or invalid", so in
        // `db;dur;dur=53` the 53 is the repetition a user agent drops, and every
        // engine surfaces that metric with a duration of 0. Leaving the bare name
        // out of `seen` kept the dropped value from being reported at all.
        let name = trim_ows(param);
        seen.push(established_name(name).unwrap_or(name));
        return Some(Defect::named(
            &SERVER_TIMING_PARAM_EQUALS_MISSING,
            format!(
                "Server-Timing metric '{}' has a parameter '{}' with no '=': a server-timing-param is a name, an '=', and a value, and the value is not optional",
                shown_in_finding(metric),
                shown_in_finding(param)
            ),
        ));
    };
    // The `OWS` either side of the `=` is printed in the production, so taking
    // it off is reading the grammar rather than tolerating a sender.
    // cite(RFC 9110 § 5.6.3, label: OWS grammar): "OWS            = *( SP / HTAB )"
    let name = trim_ows(raw_name);
    let value = trim_ows(raw_value);

    // `server-timing-param-name = token`, and `token = 1*tchar`. The old rule
    // skipped this one too, on the parsing algorithm's *"If paramName is an
    // empty string or params[paramName] exists, continue"* -- a step in the
    // user agent's error recovery, quoted below at the branch it belongs to.
    if name.is_empty() {
        return Some(Defect::named(
            &TOKEN_EMPTY,
            format!(
                "Server-Timing metric '{}' has a parameter '{}' with an empty server-timing-param-name: `server-timing-param-name = token` and a token is one character or more",
                shown_in_finding(metric),
                shown_in_finding(param)
            ),
        ));
    }
    if let Some(c) = find_invalid_token_char(name) {
        return Some(Defect::named(
            token_character(c),
            format!(
                "Server-Timing metric '{}' has a server-timing-param-name '{}' holding {}, which no token admits",
                shown_in_finding(metric),
                shown_in_finding(name),
                describe_char(c)
            ),
        ));
    }

    // The document's one sentence about what a server writes. A user agent's
    // answer to the same fact is to take the first occurrence and ignore the
    // rest without signalling anything -- which is precisely why nothing else
    // will ever tell the server it wrote an ambiguity. The rule used to
    // implement the user agent's half and call the question answered.
    //
    // cite(Server Timing § 2): "To avoid any possible ambiguity, individual server-timing-param-names SHOULD NOT appear multiple times within a server-timing-metric."
    // cite(Server Timing § 2): "If any server-timing-param-name is specified more than once, only the first instance is to be considered, even if the server-timing-param is incomplete or invalid."
    // cite(Server Timing § 2): "All subsequent occurrences MUST be ignored without signaling an error or otherwise altering the processing of the server-timing-metric."
    //
    // One of the two established names is one name in any case, since that is
    // how it is read: `dur=1;DUR=2` surfaces 1 and drops 2. Any other name is
    // compared as written, because nothing reads it and the parsing algorithm's map keeps `x`
    // and `X` apart.
    let key = established_name(name).unwrap_or(name);
    if seen.contains(&key) {
        // The document's own sentence, and the only one it addresses to a
        // server. It is *this field's* entry rather than a shared
        // `parameter_duplicated`: the four fields reporting a repeated
        // parameter were read together and no two of them share a production, a
        // document or a modal, which the def records.
        return Some(Defect::named(
            &SERVER_TIMING_PARAM_DUPLICATED,
            format!(
            "Server-Timing metric '{}' names the server-timing-param '{}' more than once; a user agent takes the first occurrence and ignores the rest without signalling anything, so the later values are silently discarded (advice: the specification says SHOULD NOT, to avoid any possible ambiguity)",
                shown_in_finding(metric),
                shown_in_finding(name)
            ),
        ));
    }
    seen.push(key);

    // Where a leading `quoted-string` ends decides whether anything follows it,
    // and something following it is the case § 2 has a user agent ignore. Being
    // told to ignore a thing is not being told one may write it -- the value
    // still has to derive from one of the two alternatives, and `"abc"x` derives
    // from neither. Asked here rather than left to the shared reader, which
    // reports an unbalanced or trailing-content value as one defect: this field
    // has a sentence about exactly the trailing-content half and says what a
    // recipient does with it, which the generic message cannot.
    //
    // cite(Server Timing § 2): "User agents MUST ignore extraneous characters found after a server-timing-param-value but before the next server-timing-param and before the end of the current server-timing-metric."
    if value.starts_with('"') {
        let end = quoted_string_end(value).expect("the field value's quoting is balanced");
        if end + 1 != value.len() {
            // The `quoted-string` itself is well formed and closed where it
            // says; what derives from nothing is the *alternation* having
            // content after one of its alternatives finished. That is `word`'s
            // statement, and `word` owns no defect — the same `None` 2.17
            // settled, reached from the other end.
            return Some(Defect::named(
                &SERVER_TIMING_PARAM_VALUE_MALFORMED,
                format!(
                    "Server-Timing metric '{}' has a parameter '{}' with {} after the closing DQUOTE of its quoted-string; a user agent ignores those characters without signalling anything, but the value as written derives from neither alternative of `server-timing-param-value`",
                    shown_in_finding(metric),
                    shown_in_finding(name),
                    shown_in_finding(&value[end + 1..])
                ),
            ));
        }
    }

    // `server-timing-param-value = token / quoted-string` is the shared reader's
    // alternation under this document's name for it, so the reading is its and
    // the three sentences below are this field's. The value a user agent stores
    // is the unescaped one -- it collects the quoted string with the
    // extract-value flag set -- which is what the reader returns.
    //
    // **The malformed-quoted-string arm is a boundary rather than a live
    // finding, and saying so is the point.** Every value reaching this rule
    // crossed a `hyper::HeaderValue`, whose own predicate is `b >= 32 && b != 127
    // || b == b'\t'` -- so no octet that could fail the interior walk is in the
    // string at all: the controls are refused at the door, HTAB and every
    // `obs-text` octet are admitted by both `qdtext` and `quoted-pair`, an
    // unescaped DQUOTE before the end was found by `quoted_string_end` above, and
    // a trailing backslash would have unbalanced the quoting. The arm stays
    // because the grammar's reader is where the grammar's question is answered; a
    // rule that decided it by omission would be one capture format away from
    // being wrong.
    //
    // cite(Server Timing § 2, label: server-timing-param-value grammar): "server-timing-param-value = token / quoted-string"
    let text = match token_or_quoted_string(value) {
        Ok(content) => content,
        // Neither alternative derives the empty string: `token = 1*tchar`, and
        // the shortest `quoted-string` is the two DQUOTEs.
        // ...which is this field's verdict on an alternation that derives no
        // empty string, and stays this field's: `word_defect` answers `None`
        // here because the six fields reading the production answered it four
        // ways, and two of them tolerate the value outright.
        Err(WordDefect::Empty) => {
            return Some(Defect::named(
                &SERVER_TIMING_PARAM_VALUE_EMPTY,
                format!(
                    "Server-Timing metric '{}' has a parameter '{}' with an empty value: a server-timing-param-value is a token or a quoted-string, and neither of those is nothing",
                    shown_in_finding(metric),
                    shown_in_finding(param)
                ),
            ))
        }
        Err(WordDefect::NotToken(c)) => {
            return Some(Defect::named(
                token_character(c),
                format!(
                    "Server-Timing metric '{}' has a server-timing-param-value '{}' holding {}, and the value is not quoted: a bare value is a token, whose characters are all visible US-ASCII and not delimiters",
                    shown_in_finding(metric),
                    shown_in_finding(value),
                    describe_char(c)
                ),
            ))
        }
        Err(WordDefect::NotQuotedString(defect)) => {
            let message = defect.message(value);
            return Some(Defect::named(
                quoted_string_defect(defect),
                format!(
                    "Server-Timing metric '{}' has a parameter '{}' with a malformed quoted-string value: {message}",
                    shown_in_finding(metric),
                    shown_in_finding(name)
                ),
            ))
        }
    };

    established_param_advice(metric, name, &text)
}

/// Which of the two established names `name` is, in whatever case it was
/// written.
fn established_name(name: &str) -> Option<&'static str> {
    ESTABLISHED_PARAM_NAMES
        .into_iter()
        .find(|established| name.eq_ignore_ascii_case(established))
}

/// What the two names § 2 establishes mean, for a parameter that is already a
/// well-formed `server-timing-param`.
///
/// The finding below is advice and says so. Nothing here is a grammar violation
/// and no modal is broken -- the document establishes two names and tells a user
/// agent to ignore every other one without error. What is worth reporting is
/// that a server wrote a value the getter will not surface as meant. A name
/// matching neither is a name the document has a user agent ignore, and there
/// is nothing further to say.
fn established_param_advice(metric: &str, name: &str, value: &str) -> Option<Defect> {
    let established = established_name(name)?;

    // `desc` is whatever the server wrote and § 3.3 returns it unexamined, so
    // only `dur` has a value question. Not a MUST and not a SHOULD: the getter's
    // own answer to a `dur` it cannot parse is to return zero. The rule's doc
    // comment used to invent a SHOULD for this, and its check used to be
    // `f64::from_str`, which is a different production in both directions.
    //
    // cite(Server Timing § 3.2): "Let dur be the result of parsing this’s params["dur"] using the rules for parsing floating-point number values."
    // cite(Server Timing § 3.2): "If dur is an error, return 0; Otherwise return dur."
    if established == "dur" && !is_valid_floating_point_number(value) {
        return Some(Defect::named(
            &SERVER_TIMING_DUR_INVALID,
            format!(
            "Server-Timing metric '{}' has a 'dur' of '{}', which is not a valid floating-point number; {} (advice: no sentence requires 'dur' to be a number)",
                shown_in_finding(metric),
                shown_in_finding(value),
                match parsed_floating_point_value(value) {
                    Some(read) => format!(
                        "the rules for parsing floating-point number values read it as {read}, ignoring what is not part of a valid one, and that is the duration the getter surfaces"
                    ),
                    None => "the rules for parsing floating-point number values return an error for it, and the getter surfaces a duration of 0".to_owned(),
                }
            ),
        ));
    }

    None
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ServerTimingHeaderSyntax;

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;
    use hyper::HeaderMap;
    use rstest::rstest;

    /// **Every metric the response reported is answered.**
    /// `#server-timing-metric` names one measurement per position, so a value
    /// carrying two the client cannot read is two measurements to correct — and
    /// the gap beside them is the list's own defect, counted once.
    #[test]
    fn every_defective_metric_is_reported_beside_the_gap() {
        let rule = ServerTimingHeaderSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "server_timing_header_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("server-timing", "m;dur=x,,n@me,,ok;dur=1")],
        );
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert!(ids.contains(&"server_timing_dur_invalid"), "{ids:?}");
        assert!(ids.contains(&"token_character_forbidden"), "{ids:?}");
        assert_eq!(
            ids.iter().filter(|i| **i == "list_member_empty").count(),
            1,
            "the gaps are one list defect: {ids:?}"
        );
    }

    /// **Every defective parameter of one metric is answered too.**
    /// `*( OWS ";" OWS server-timing-param )` writes the parameters beside
    /// each other, so a metric naming two badly is two things to correct.
    /// Closing the walk over `#server-timing-metric` did not close this one.
    #[test]
    fn every_defective_parameter_of_one_metric_is_reported() {
        let found = all("db;dur=x;desc");
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec![
                "server_timing_dur_invalid",
                "server_timing_param_equals_missing",
            ],
            "{found:?}"
        );
    }

    /// The gap between two parameters is the *metric's* defect and is stated
    /// once, however many gaps there are — the sentence names the metric, so a
    /// second copy of it would be the same sentence written twice.
    #[test]
    fn the_gaps_between_parameters_are_one_finding() {
        let found = all("db;;;");
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec!["server_timing_param_empty"],
            "{found:?}"
        );
    }

    /// A parameter defect and a gap in the same metric are both reported: the
    /// flag steps over the gap rather than ending the walk at it.
    #[test]
    fn a_gap_does_not_hide_the_parameter_beside_it() {
        let found = all("db;;desc");
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec![
                "server_timing_param_equals_missing",
                "server_timing_param_empty",
            ],
            "{found:?}"
        );
    }

    /// A metric-name that is not one ends its metric. The name comes before
    /// the repetition in the production, and a measurement with no name to
    /// carry them is not one whose parameters are worth listing.
    #[test]
    fn a_defective_metric_name_ends_its_own_metric() {
        let found = all("n@me;dur=x;desc");
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec!["token_character_forbidden"],
            "{found:?}"
        );
    }

    /// Two metrics writing the same defective parameter are two sentences that
    /// can be told apart, because each names the metric it is about. Before the
    /// parameter sentences carried one, `a;x, b;x` was one sentence printed
    /// twice with nothing in it to say which measurement to go and look at.
    #[test]
    fn two_metrics_with_the_same_bad_parameter_name_their_own() {
        let found = all("a;x, b;x");
        assert_eq!(found.len(), 2, "{found:?}");
        assert_ne!(found[0].message, found[1].message);
        assert!(
            found[0].message.contains("metric 'a;x'"),
            "{:?}",
            found[0].message
        );
        assert!(
            found[1].message.contains("metric 'b;x'"),
            "{:?}",
            found[1].message
        );
    }

    /// A parameter written without `=` is still the first instance of its name,
    /// so a complete one after it is the repetition a user agent drops: every
    /// engine surfaces `metric;dur;dur=123.4` with a duration of 0. Both
    /// defects are reported; a lone bare name is the missing `=` alone.
    #[rstest]
    #[case::dur("metric;dur;dur=123.4", 2)]
    #[case::desc("metric;desc;desc=description", 2)]
    #[case::dur_in_another_case("metric;DUR;dur=1", 2)]
    #[case::other_name("metric;x;x=1", 2)]
    #[case::alone("metric;dur", 1)]
    #[case::two_names("metric;dur;desc=x", 1)]
    fn an_incomplete_parameter_is_the_first_instance(#[case] value: &str, #[case] count: usize) {
        let found = all(value);
        assert_eq!(found.len(), count, "{found:?}");
        assert_eq!(found[0].violation, "server_timing_param_equals_missing");
        if count == 2 {
            assert_eq!(found[1].violation, "server_timing_param_duplicated");
            assert!(
                found[1].message.contains("silently discarded"),
                "{:?}",
                found[1].message
            );
        }
    }

    /// The other direction: a conforming metric with several parameters stays
    /// silent, so the walk collecting is not the walk reporting.
    #[test]
    fn a_conforming_metric_with_several_parameters_is_silent() {
        assert!(all("tls;desc=\"new\";dur=6").is_empty());
    }

    /// Every finding one `Server-Timing` value draws. `run` below takes the
    /// first of however many, which is exactly what a case about a walk
    /// cannot ask with.
    fn all(value: &str) -> Vec<Violation> {
        crate::test_helpers::run_rule_all(
            &ServerTimingHeaderSyntax,
            &crate::test_helpers::make_test_transaction_with_response(
                200,
                &[("server-timing", value)],
            ),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "server_timing_header_syntax",
            ]),
        )
    }

    fn section(lines: &[&[u8]]) -> HeaderMap {
        let mut hm = HeaderMap::new();
        for line in lines {
            hm.append(
                "server-timing",
                HeaderValue::from_bytes(line).expect("a field value"),
            );
        }
        hm
    }

    fn response(headers: &[&[u8]], trailers: &[&[u8]]) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: section(headers),
            body_length: None,
            body_interrupted: false,
            trailers: (!trailers.is_empty()).then(|| section(trailers)),
        });
        tx
    }

    fn run(tx: &crate::http_transaction::HttpTransaction) -> Option<Violation> {
        crate::test_helpers::run_rule(
            &ServerTimingHeaderSyntax,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "server_timing_header_syntax",
            ]),
        )
    }

    fn header(line: &[u8]) -> Option<Violation> {
        run(&response(&[line], &[]))
    }

    /// The specification's own worked exchange, every field line of it,
    /// including the one written after the content.
    #[test]
    fn the_specifications_own_example_is_clean() {
        let v = run(&response(
            &[
                b"miss, db;dur=53, app;dur=47.2",
                b"customView, dc;desc=atl",
                b"cache;desc=\"Cache Read\";dur=23.2",
            ],
            &[b"total;dur=123.4"],
        ));
        assert!(v.is_none(), "the example is a finding: {v:?}");
    }

    #[rstest]
    // A quoted-string is data, and both separators may sit inside one.
    #[case::comma_in_quotes(b"cache;desc=\"Cache Read, DB Write\"")]
    #[case::semicolon_in_quotes(b"cache;desc=\"a;b\";dur=1")]
    #[case::escaped_dquote(b"db;desc=\"a\\\"b\"")]
    // `#element => [ 1#element ]` -- the whole list is optional.
    #[case::empty_value(b"")]
    #[case::whitespace_only(b"   ")]
    // `OWS` is printed around the `;` and around the `=`.
    #[case::ows_everywhere(b"db ; dur = 53 ; desc = \"x\"")]
    // Every spelling the valid floating-point number production generates.
    #[case::fraction_only(b"db;dur=.5")]
    #[case::exponent(b"db;dur=5e-3")]
    #[case::exponent_plus(b"db;dur=5E+3")]
    #[case::negative(b"db;dur=-1.5")]
    // `qdtext` admits `obs-text`, so a high octet inside a quoted value is not
    // a defect -- and the old reader folded the whole field into a finding
    // about UTF-8 for exactly this.
    #[case::obs_text_in_quoted_value(b"db;desc=\"caf\xe9\"")]
    // § 2 grants the response a MAY for a repeated metric-name.
    #[case::repeated_metric_name(b"db;dur=1, db;dur=2")]
    // An unrecognised parameter name is to be ignored without error.
    #[case::unknown_param(b"db;cache=hit")]
    // Every user agent reads `dur` and `desc` ignoring case, and the
    // specification's parsing tests require it.
    #[case::dur_in_another_case(b"db;DUR=53")]
    #[case::desc_in_another_case(b"db;Desc=x")]
    #[case::both_in_mixed_case(b"metric;DuR=123.4;DeSc=description")]
    // A name nothing reads is compared as written: the parsing algorithm's
    // map keeps these two apart.
    #[case::unknown_param_in_two_cases(b"db;cache=hit;Cache=miss")]
    fn conforming(#[case] line: &[u8]) {
        let v = header(line);
        assert!(v.is_none(), "unexpected finding for {line:?}: {v:?}");
    }

    /// Every finding this rule makes, with the sentence it says it in and the
    /// defect it reports as.
    ///
    /// The third column splits the table in three, and no cell in it is empty
    /// any more. Most ids name a production the field borrowed — the list
    /// around the metrics, the `token` three positions are, the `quoted-string`
    /// a value may be — and an operator tunes those once for every field in
    /// this catalogue written out of the same production. Four name this
    /// document's own assembly, which no borrowed production can fail. Three
    /// name what only this field can say: § 2's SHOULD NOT, and the two things
    /// the getters do with what they are handed. There is nothing in the
    /// middle, which is the claim.
    #[rstest]
    #[case::leading_comma(b",miss", "empty list element", "list_member_empty")]
    #[case::trailing_comma(b"miss,", "empty list element", "list_member_empty")]
    #[case::double_comma(b"miss,,db", "empty list element", "list_member_empty")]
    #[case::empty_metric_name(b";dur=23", "empty metric-name", "token_empty")]
    #[case::metric_name_not_a_token(
        b"b@d;dur=5",
        "which no token admits",
        "token_character_forbidden"
    )]
    #[case::obs_text_in_metric_name(b"d\xe9b;dur=5", "0xE9", "token_character_forbidden")]
    #[case::param_name_not_a_token(
        b"db;d@r=5",
        "which no token admits",
        "token_character_forbidden"
    )]
    #[case::empty_param_name(b"db;=5", "empty server-timing-param-name", "token_empty")]
    #[case::bare_semicolon(
        b"db; ;dur=5",
        "with no server-timing-param behind it",
        "server_timing_param_empty"
    )]
    #[case::trailing_semicolon(
        b"db;dur=5;",
        "with no server-timing-param behind it",
        "server_timing_param_empty"
    )]
    #[case::param_without_equals(
        b"db;desc",
        "has a parameter 'desc' with no '='",
        "server_timing_param_equals_missing"
    )]
    #[case::empty_param_value(b"db;desc=", "empty value", "server_timing_param_value_empty")]
    #[case::value_not_a_token(
        b"db;desc=Cache Read",
        "and the value is not quoted",
        "token_whitespace_or_control_forbidden"
    )]
    #[case::value_not_a_token_visible(
        b"db;desc=a@b",
        "and the value is not quoted",
        "token_character_forbidden"
    )]
    #[case::unterminated_quote(
        b"db;desc=\"unfinished",
        "never closes",
        "quoted_string_delimiter_missing"
    )]
    #[case::junk_after_quote(
        b"db;desc=\"abc\"x",
        "after the closing DQUOTE",
        "server_timing_param_value_malformed"
    )]
    // Advice, and every one of these was silence before.
    #[case::repeated_param(
        b"db;dur=50;dur=51",
        "more than once",
        "server_timing_param_duplicated"
    )]
    #[case::repeated_param_second_invalid(
        b"db;dur=50;dur=abc",
        "more than once",
        "server_timing_param_duplicated"
    )]
    // Which spellings the production admits is the table at the bottom of this
    // module; these two cases are here for the wiring -- that the branch is
    // reached, and that it is reached through the quoted alternative too, where
    // `""` is a value the empty-value branch above cannot see.
    #[case::dur_not_a_number(
        b"db;dur=abc",
        "not a valid floating-point number",
        "server_timing_dur_invalid"
    )]
    #[case::dur_quoted_empty(
        b"db;dur=\"\"",
        "not a valid floating-point number",
        "server_timing_dur_invalid"
    )]
    #[case::dur_quoted_not_a_number(
        b"db;dur=\"abc\"",
        "not a valid floating-point number",
        "server_timing_dur_invalid"
    )]
    // An established name in another case is that name, so its value is
    // judged as one and a second spelling of it is a repetition.
    #[case::dur_in_another_case_not_a_number(
        b"db;DUR=abc",
        "not a valid floating-point number",
        "server_timing_dur_invalid"
    )]
    #[case::repeated_param_in_two_cases(
        b"db;dur=50;DUR=51",
        "more than once",
        "server_timing_param_duplicated"
    )]
    #[case::repeated_desc_in_two_cases(
        b"db;Desc=a;desc=b",
        "more than once",
        "server_timing_param_duplicated"
    )]
    fn reported(#[case] line: &[u8], #[case] expected: &str, #[case] violation: &str) {
        let v = header(line).unwrap_or_else(|| panic!("expected a finding for {line:?}"));
        assert!(
            v.message.contains(expected),
            "message for {line:?} was {:?}, which does not contain {expected:?}",
            v.message
        );
        assert_eq!(v.violation, violation, "{line:?}");
    }

    /// The same octet in a `metric-name` here and in a field name, a method, a
    /// transfer coding or a `Vary` member elsewhere is one defect with one name.
    /// Nothing but the catalogue makes the two rules below agree: they share no
    /// code, no document and no field.
    #[test]
    fn a_metric_name_is_a_token_like_any_other() {
        let here = header(b"b@d;dur=5").expect("a finding");
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &[("vary", "b@d")]);
        let elsewhere = crate::test_helpers::run_rule(
            &crate::rules::vary_header_valid::VaryHeaderValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["vary_header_valid"]),
        )
        .expect("a finding");

        assert_eq!(here.violation, elsewhere.violation);
        assert_ne!(here.message, elsewhere.message);
    }

    /// The `dur` value a user agent stores is the unescaped one -- it collects
    /// the quoted string with the extract-value flag set -- so a `quoted-pair`
    /// inside it must not reach the number production as a backslash.
    #[test]
    fn a_quoted_dur_is_unescaped_before_it_is_measured() {
        assert!(header(b"db;dur=\"23.5\"").is_none());
        // `\5` is the digit 5, so this is a duration and not a finding.
        assert!(header(b"db;dur=\"\\5\"").is_none());
        // And the value a finding names is the unescaped one, not what was on
        // the wire.
        let v = header(b"db;dur=\"a\\b\"").expect("a finding");
        assert!(
            v.message.contains("'ab'"),
            "the finding names the unescaped value: {:?}",
            v.message
        );
    }

    /// A control octet other than HTAB never reaches this rule: it cannot enter
    /// a `HeaderValue`. The finding for one exists because the grammar has one,
    /// and this pins the boundary that keeps it unreachable.
    #[test]
    fn a_control_octet_cannot_reach_the_rule() {
        assert!(HeaderValue::from_bytes(b"db;desc=\"bad\x01str\"").is_err());
        assert!(HeaderValue::from_bytes(b"db;desc=\"bad\x7fstr\"").is_err());
        assert!(HeaderValue::from_bytes(b"db;desc=\"tab\there\"").is_ok());
        assert!(crate::helpers::quoted_string::unescape_quoted_string("\"bad\u{1}str\"").is_err());
    }

    /// The lines of one section are one list, so a metric may be split across
    /// them and a member a line wrote empty at its end is found across the join.
    /// A line holding nothing is a list of no metrics, not an empty member: the
    /// comma § 5.2 puts beside it is the recipient's.
    #[test]
    fn the_lines_of_one_section_are_one_list() {
        assert!(run(&response(&[b"miss, db;dur=53", b"app;dur=47.2"], &[])).is_none());
        assert!(run(&response(&[b"miss", b""], &[])).is_none());
        let v = run(&response(&[b"miss,", b"db;dur=53"], &[])).expect("a finding");
        assert!(v.message.contains("empty list element"), "{:?}", v.message);
    }

    /// A trailer section is read, and its findings say which section they came
    /// from -- the two sections are never joined into one list.
    #[test]
    fn a_trailer_section_is_read_and_named() {
        let v = run(&response(&[b"db;dur=1"], &[b"b@d;dur=5"])).expect("a finding");
        assert!(
            v.message.starts_with("In the response trailer section:"),
            "{:?}",
            v.message
        );

        // And the header section names itself too, so a finding never leaves a
        // reader to guess which half of the message it is about.
        let v = run(&response(&[b"b@d;dur=5"], &[])).expect("a finding");
        assert!(
            v.message.starts_with("In the response header section:"),
            "{:?}",
            v.message
        );

        // The two sections are not joined, and this is the fixture that can tell
        // the difference: an empty header-section value is zero metrics on its
        // own, while `"" + "," + "miss"` would be an empty list element. A pair
        // of separately-clean sections proves nothing here -- joined or not,
        // `miss` beside `db;dur=1` is a conforming list either way.
        assert!(run(&response(&[b""], &[b"miss"])).is_none());
    }

    /// The rule says nothing about a response that carries no such field, and
    /// nothing about a request.
    #[test]
    fn silence_where_there_is_nothing_to_measure() {
        assert!(run(&response(&[], &[])).is_none());
        assert!(run(&crate::test_helpers::make_test_transaction()).is_none());
    }

    /// The premise: `f64::from_str` and HTML's production disagree in both
    /// directions, and this is the table of where.
    #[rstest]
    #[case("53", true)]
    #[case("47.2", true)]
    #[case(".5", true)]
    #[case("-1.5e10", true)]
    #[case("5E+3", true)]
    #[case("0", true)]
    // Rust accepts every one of these and HTML admits none.
    #[case("NaN", false)]
    #[case("nan", false)]
    #[case("inf", false)]
    #[case("infinity", false)]
    #[case("-Infinity", false)]
    #[case("+5", false)]
    // Neither accepts these, but the reasons differ and the message does too.
    #[case("53abc", false)]
    #[case("5.", false)]
    #[case("", false)]
    #[case(" 53", false)]
    #[case("53 ", false)]
    #[case("0x10", false)]
    #[case("5e", false)]
    fn the_valid_floating_point_number_production(#[case] s: &str, #[case] valid: bool) {
        assert_eq!(
            is_valid_floating_point_number(s),
            valid,
            "valid floating-point number: {s:?}"
        );
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "server_timing_header_syntax");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// The user agent's reading, beside the author's production: what the
    /// parsing rules return for each value, the error included.
    #[rstest]
    #[case("53", Some(53.0))]
    #[case("53abc", Some(53.0))]
    #[case("1.", Some(1.0))]
    #[case("+1", Some(1.0))]
    #[case("-.5x", Some(-0.5))]
    #[case("1e", Some(1.0))]
    #[case("1.5e2x", Some(150.0))]
    #[case("2E-1", Some(0.2))]
    #[case("  7", Some(7.0))]
    #[case("abc", None)]
    #[case(".", None)]
    #[case("+", None)]
    #[case("-", None)]
    #[case("", None)]
    #[case("1e400", None)]
    fn the_parsing_rules_read_what_they_read(#[case] value: &str, #[case] read: Option<f64>) {
        assert_eq!(parsed_floating_point_value(value), read, "{value}");
    }

    /// A `dur` that is no valid floating-point number is advice, and the
    /// sentence says what the getter surfaces for that value.
    #[rstest]
    #[case("1.", "read it as 1,")]
    #[case("53abc", "read it as 53,")]
    #[case(
        "abc",
        "return an error for it, and the getter surfaces a duration of 0"
    )]
    fn the_dur_finding_names_what_the_getter_surfaces(#[case] dur: &str, #[case] says: &str) {
        let v = established_param_advice("db", "dur", dur).expect("advice");
        assert!(v.message.contains(says), "{dur}: {}", v.message);
    }
}
