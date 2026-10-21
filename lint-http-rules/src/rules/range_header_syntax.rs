// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::list::{
    LIST_MEMBER_EMPTY, LIST_MEMBER_MISSING, RFC_9110_5_6_1_1, RFC_9110_5_6_1_2,
};
use crate::violations::range::{
    ranges_specifier_defect, RANGE_EQUALS_MISSING, RANGE_POSITIONS_CONFLICTING,
    RANGE_POSITION_MALFORMED, RANGE_SPEC_CHARACTER_FORBIDDEN, RANGE_SPEC_MALFORMED,
    RFC_9110_14_1_1, RFC_9110_14_1_2,
};
use crate::violations::token::{
    RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN, TOKEN_EMPTY, TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::ViolationDef;

pub struct RangeHeaderSyntax;

/// The one production this field borrows, read at both of its floors.
///
/// `range-set = 1#range-spec` is RFC 9110's list construct, so a range-set with
/// no element in it and a range-set holding an empty one are the two things
/// that construct says about any field written with it — and this rule reports
/// them with the ids an `Accept-Ranges`, a `Warning` or an `Accept-Patch`
/// reports them with.
///
/// **The unit before the `=` is a `token` written unmodified**, so an empty one
/// and one holding a character `tchar` does not admit report with
/// [`token`](crate::violations::token)'s ids — the same ids seventy-odd other
/// sites report them with. Only the delimiter between the two halves is this
/// field's, and it is the one entry the specifier reading adds.
///
/// **Everything else here is the [`range`](crate::violations::range) subject's,
/// including the arithmetic that looks shared.** `last-pos` below `first-pos` is
/// stated twice in this document, once for this field and once for
/// `Content-Range`, and the catalogue holds the other one as
/// `content_range_positions_conflicting`: two sections, two sentences, two
/// fields, and neither id is the other's to borrow. The three positions are one
/// entry between them — one production written three times, and a sender that
/// put a sign in one of them made one mistake — while the octets and the
/// withdrawn `other-range` are two, because the first is true of every unit and
/// the second only of `bytes`.
static DECLARED: &[&ViolationDef] = &[
    &LIST_MEMBER_MISSING,
    &LIST_MEMBER_EMPTY,
    &RANGE_SPEC_CHARACTER_FORBIDDEN,
    &RANGE_SPEC_MALFORMED,
    &RANGE_POSITION_MALFORMED,
    &RANGE_POSITIONS_CONFLICTING,
    &RANGE_EQUALS_MISSING,
    &crate::violations::range::RANGE_EQUALS_WHITESPACE_FORBIDDEN,
    &TOKEN_EMPTY,
    &TOKEN_CHARACTER_FORBIDDEN,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
];

/// One finding from the reading, and the entry it reports as.
///
/// The shape `expect_header_valid` settled, carried here while two of this
/// rule's eight verdicts were the list construct's and the other six had no
/// subject — **and the `Option` is gone now that the specifier has one**, which
/// is what a rule does when its last arm is named.
struct Defect {
    def: &'static ViolationDef,
    message: String,
}

impl Defect {
    /// A defect the catalogue names.
    fn named(def: &'static ViolationDef, message: String) -> Self {
        Self { def, message }
    }
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
///
/// § 14.1.1 and § 14.1.2 are not written here: they are the sentences the
/// [`range`](crate::violations::range) entries enforce, so both references live
/// beside those entries and are imported back.
const RFC_9110_14_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("14.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-14.2",
    note: "`Range`: the field is a `ranges-specifier` on a GET request. A server MUST ignore one received with a method for which range handling is not defined, an origin server MUST ignore one whose range unit it does not understand, and a server that supports range requests MAY ignore or reject an invalid one — which is what a finding here costs. The ascending-order requirement is a SHOULD carrying an exception about the client's own needs, which a request does not record",
};
const RFC_9110_14_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("14.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1",
    note: "Range Units: `range-unit = token`, case-insensitive, an open registry, \"intended to be extensible\" — which is why a unit other than `bytes` is not a finding",
};

impl RuleMeta for RangeHeaderSyntax {
    fn id(&self) -> &'static str {
        "range_header_syntax"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Checks that a `Range` request header field is a well-formed `ranges-specifier`: a range-unit token, an `=`, and a non-empty comma-separated list of range specifiers.\n\n**The unit decides how much can be checked.** RFC 9110 §14.1.1 says the specifier grammar is generic on purpose — \"each range unit is expected to specify requirements on when int-range, suffix-range, and other-range are allowed\" — and range unit names are an open IANA registry. So for a unit other than `bytes` this rule checks only what holds whatever the unit: that the list has at least one element, that no element is empty (§5.6.1.1 makes an empty list element a sender's MUST NOT), and that each element is one run of visible non-comma characters, which every alternative of `range-spec` is. `Range: items=0-1` is not reported. What an `items` specifier may hold is defined by whoever defined `items`, and an origin server that does not understand a unit is told by §14.2 to ignore the field, not to treat it as malformed.\n\n**For `bytes` it also checks the two forms that unit defines**: `first-pos \"-\" [ last-pos ]` and `\"-\" suffix-length`, every position `1*DIGIT`, the last position not below the first, and no third form — §14.1.2 says \"Byte ranges do not use the other-range specifier\". Positions are compared as decimal numerals rather than parsed into an integer, because the same section requires recipients to \"anticipate potentially large decimal numerals\" without failing on overflow.\n\n**Each field line is one ranges-specifier.** `Range = ranges-specifier` prints no `#` at its top — the list is one level down, inside `range-set`, behind a unit and an `=` a second line repeats — so RFC 9110 §5.3 forbids a second line, and `singleton_fields_not_repeated` reports it. Each line is judged as the value it holds: `bytes=0-1` on one line and `bytes=2-3` on the next draw nothing here, and `bytes=5-3` on either is named for itself.\n\n**What it does not report.** Whether a range is *satisfiable* — that depends on the length of the selected representation, which no request carries. A `Range` on a method other than GET — the requirement there is on the server, which must ignore such a field; nothing addresses the client that sent it. Overlapping or descending ranges — §14.2 asks for ascending order with a SHOULD that ends \"unless there is a specific need to request a later part earlier\", and a request records the ranges rather than the need.\n\n**What a finding costs.** §14.2 lets a server that supports range requests \"ignore or reject\" a field carrying an invalid ranges-specifier, so the price of one is the range request rather than the request — a client that asked for part of a representation is answered with all of it."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_14_1_1,
            RFC_9110_14_1_2,
            RFC_9110_14_2,
            RFC_9110_14_1,
            RFC_9110_5_6_1_1,
            RFC_9110_5_6_1_2,
            RFC_9110_5_6_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// `Range` is defined on a request and nothing defines it on a response, so
    /// this rule reads `tx.request.headers` and nothing else.
    ///
    /// cite(RFC 9110 § 14.2): "The "Range" header field on a GET request modifies the method semantics to request transfer of only one or more subranges of the selected representation data (Section 8.1), rather than the entire selected representation."
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "GET /big-file HTTP/1.1\nHost: example.com\nRange: bytes=0-499\n\nGET /big-file HTTP/1.1\nHost: example.com\nRange: bytes=500-999,1000-1499\n\nGET /big-file HTTP/1.1\nHost: example.com\nRange: bytes=-500\n\nGET /big-file HTTP/1.1\nHost: example.com\nRange: bytes=9500-",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a range unit this rule does not model)"),
                snippet: "GET /catalogue HTTP/1.1\nHost: example.com\nRange: items=0-1",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "GET /big-file HTTP/1.1\nHost: example.com\nRange: bytes=abc\n\nGET /big-file HTTP/1.1\nHost: example.com\nRange: bytes=5-3",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(whitespace between the unit and the '=', which ranges-specifier does not print)"),
                snippet: "GET /big-file HTTP/1.1\nHost: example.com\nRange: bytes = 0-499",
            },
        ]
    }
}

impl Rule for RangeHeaderSyntax {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // A body behind an Option down to the point the range-set is reached:
        // everything above it is a verdict on the field value as a whole, and
        // `?` ends the reading early where there is no value to walk. The
        // specifiers themselves are a list, and each is a range the client
        // asked for on its own terms.
        let judge = || -> Vec<Violation> {
            use hyper::header::RANGE;

            // A request that names no range is every other request. The absence is
            // not a finding and not an oversight either -- the whole feature is
            // optional, and a recipient is meant to be able to ignore it.
            //
            // cite(RFC 9110 § 14): "Range requests are an OPTIONAL feature of HTTP, designed so that recipients not implementing this feature (or not supporting it for the target resource) can respond as if it is a normal GET request without impacting interoperability."
            let hdrs = tx.request.headers.get_all(RANGE);
            if hdrs.iter().next().is_none() {
                return Vec::new();
            }

            // `to_str` refuses every octet outside visible US-ASCII, and the shared
            // reader below folds that refusal into the same `None` it returns for an
            // absent field. This rule owns the difference -- one of the two is a
            // finding about the message on the wire -- so the question the helper does
            // not report on is asked here, before it is asked to read anything.
            //
            // The message used to call such a value "non-UTF8", which was wrong twice:
            // `to_str` rejects a perfectly good UTF-8 `é` as readily as a lone 0xFF,
            // and neither is the reason it is a finding. The reason is that no part of
            // a ranges-specifier -- a token, `=`, or a range-spec -- is built from
            // anything but visible US-ASCII.
            //
            // cite(RFC 9110 § 5.6.2): "Delimiters are chosen from the set of US-ASCII visual characters not allowed in a token (DQUOTE and "(),/:;<=>?@[\]{}")."
            // cite(RFC 9110 § 14.1.1, label: other-range grammar): "other-range   = 1*( %x21-2B / %x2D-7E )"
            for hv in hdrs.iter() {
                if hv.to_str().is_err() {
                    // The same entry the members below report, asked of the
                    // whole value because the octet is what stops the value
                    // being cut into members at all. The alphabet it names is
                    // the widest in the production, so an octet outside it is
                    // outside the unit's `token` and is not the `=` either.
                    return vec![ctx.report_with(
                        &RANGE_SPEC_CHARACTER_FORBIDDEN,
                        "Range header holds an octet no part of a ranges-specifier admits".into(),
                    )];
                }
            }

            // Each field line is one ranges-specifier, judged as the value it is.
            // `Range = ranges-specifier` prints no `#` at its top: the list is one
            // level down, inside `range-set`, behind a unit and an `=` that a second
            // line repeats. So § 5.3's exception does not reach it, a second line is
            // the repetition `singleton_fields_not_repeated` reports, and the value
            // each line holds is what a recipient taking either line acts on.
            // Joining them judged the comma the join wrote: `bytes=0-1` beside
            // `bytes=2-3` was one range-set whose second element is `bytes=2-3`,
            // a specifier no line held.
            //
            // cite(RFC 9110 § 5.3): "a sender MUST NOT generate multiple field lines with the same name in a message (whether in the headers or trailers) or append a field line when a field line of the same name already exists in the message, unless that field's definition allows multiple field line values to be recombined as a comma-separated list"
            // cite(RFC 9110 § 14.2, label: Range grammar): "Range = ranges-specifier"
            let out: Vec<Violation> = hdrs
                .iter()
                .filter_map(|hv| hv.to_str().ok())
                .flat_map(|line| specifier_findings(crate::helpers::headers::trim_ows(line), ctx))
                .collect();

            // Three things a well-formed ranges-specifier can still be, none of them
            // reported here, all of them named so the silence is not read as an
            // oversight.
            //
            // *Unsatisfiable* is not *invalid*: the sentence below asks after a valid
            // range-spec, and the answer turns on the length of the selected
            // representation, which no request carries.
            //
            // *On a method other than GET* is a requirement on the server, which must
            // ignore such a field. Nothing there is addressed to the client that sent
            // it, so the rule has nothing to measure the request against.
            //
            // *Descending or overlapping* is a SHOULD with an escape clause about a
            // client's own needs -- "unless there is a specific need to request a
            // later part earlier" -- and a request records the ranges, not the need.
            //
            // cite(RFC 9110 § 14.1.2): "For a GET request, a valid bytes range-spec is satisfiable if it is either:"
            // cite(RFC 9110 § 14.2): "A server MUST ignore a Range header field received with a request method that is unrecognized or for which range handling is not defined.  For this specification, GET is the only method for which range handling is defined."
            // cite(RFC 9110 § 14.2): "A client that is requesting multiple ranges SHOULD list those ranges in ascending order (the order in which they would typically be received in a complete representation) unless there is a specific need to request a later part earlier."
            out
        };
        judge()
    }
}

/// One field line's ranges-specifier: the split into a unit and a range-set,
/// then every specifier in the set.
fn specifier_findings(value: &str, ctx: &crate::rules::RuleContext<'_>) -> Vec<Violation> {
    // The split is the shared one, not a second copy of it: the unit is a
    // token, so the first `=` is the separator whatever follows it, and the
    // same function answers this question for `Content-Range`.
    //
    // cite(RFC 9110 § 14.1.1, label: ranges-specifier grammar): "ranges-specifier = range-unit "=" range-set"
    //
    // Three ways for it to fail and only one of them is this field's:
    // the unit is a `token` written unmodified, so an empty one and one
    // holding a character `tchar` does not admit are that production's
    // verdicts, and the reader names which it saw.
    let (unit, range_set) = match crate::helpers::content_range::split_ranges_specifier(value) {
        Ok(split) => split,
        Err(defect) => {
            return vec![ctx.report_with(
                ranges_specifier_defect(defect),
                format!("Invalid Range header '{}': {}", value, defect.message()),
            )]
        }
    };

    // The reader trims beside the `=`, as a server that reads the value
    // anyway would; the production prints none between the unit and the `=`,
    // so the value as written is asked there, and the range-set is still
    // read. After the `=` is § 14.1.2's own example spelling, and left alone.
    // cite(RFC 9110 § 14.1.1, label: ranges-specifier grammar): "ranges-specifier = range-unit "=" range-set"
    let mut out = Vec::new();
    if crate::helpers::content_range::whitespace_before_equals(value) {
        out.push(ctx.report_with(
            &crate::violations::range::RANGE_EQUALS_WHITESPACE_FORBIDDEN,
            format!(
                "Invalid Range header '{}': whitespace before the '=', where `ranges-specifier = range-unit \"=\" range-set` prints none: write '{}={}'",
                crate::helpers::shown::shown_in_finding(value),
                crate::helpers::shown::shown_in_finding(&unit),
                crate::helpers::shown::shown_in_finding(range_set)
            ),
        ));
    }

    // The one sentence that makes any of the checks below mean something. It
    // is also what bounds them: invalidity is decided per range-unit, and this
    // rule knows one range-unit.
    //
    // cite(RFC 9110 § 14.1.1): "A ranges-specifier is invalid if it contains any range-spec that is invalid or undefined for the indicated range-unit."
    out.extend(
        validate_range_set(&unit, range_set)
            .into_iter()
            .map(|defect| {
                let message = format!("Invalid Range header '{}': {}", value, defect.message);
                ctx.report_with(defect.def, message)
            }),
    );
    out
}

/// Walk a range-set, checking first what holds for every range unit and then, if
/// the unit is one whose specifiers this rule knows, what holds for that unit.
///
/// **Every specifier is judged.** The walk used to `?` out at the first
/// defective one, so a client asking for three ranges and getting two of them
/// wrong was answered about one, and met the second only after fixing the first
/// and re-running. `range-set = 1#range-spec` and the multi-range request is
/// what the construct is for -- a media player asks for several at a time, and
/// § 14.1.2 prints `bytes= 0-999, 4500-5499, -1000` as its own example.
///
/// **Each finding names the specifier it is about**, by position and by value.
/// Without that, `bytes=a-1, a-2` is the sentence *"first-pos 'a' is not
/// 1*DIGIT"* written twice, and an operator cannot tell how many ranges they
/// have to fix or which -- the position readers name the part of the specifier
/// that failed and not the specifier, which is exactly enough when one is
/// reported and not enough when several are.
///
/// The empty member is the exception, and it is the list's defect rather than a
/// specifier's: § 5.6.1.1 forbids a sender to *generate* an empty element, so a
/// range-set written with gaps is one list with gaps, stated once.
///
/// The two halves used to be one: the rule accepted `bytes` and reported every
/// other unit as an unsupported one, so `Range: items=0-1` -- a conforming
/// request to a resource that partitions itself into items -- was published as
/// this rule's own example of bad syntax. Range units are an open registry and
/// the specifier grammar is deliberately generic; what an `items` range-spec may
/// hold is defined by whoever defined `items`, and nothing on the wire tells this
/// rule. A recipient that does not know the unit is told to *ignore* the field,
/// not to treat it as malformed.
///
/// What survives for an unknown unit is what the generic grammar says: the
/// field's list structure, and that each range-spec is drawn from `other-range`'s
/// octets -- which every alternative of `range-spec` is, so a space inside a
/// specifier is outside the grammar for `bytes` and `items` alike.
///
/// One leniency arrives from the shared split, which trims the range-set: a
/// space after the `=` is accepted, and `1#range-spec` does not generate one.
/// The specification's own example of a valid bytes range specifier has it --
/// `bytes= 0-999, 4500-5499, -1000` -- so the document disagrees with its list
/// production, and following the example is the reading that reports nobody for
/// writing down what the section printed.
///
// cite(RFC 9110 § 14.1): "All range unit names are case-insensitive and ought to be registered within the "HTTP Range Unit Registry", as defined in Section 16.5.1."
// cite(RFC 9110 § 14.1): "Range units are intended to be extensible, as described in Section 16.5."
// cite(RFC 9110 § 14.1.1): "The range unit name determines what kinds of range-spec are applicable to its own specifiers.  Hence, the following grammar is generic: each range unit is expected to specify requirements on when int-range, suffix-range, and other-range are allowed."
// cite(RFC 9110 § 14.2): "An origin server MUST ignore a Range header field that contains a range unit it does not understand.  A proxy MAY discard a Range header field that contains a range unit it does not understand."
// cite(RFC 9110 § 14.1.2, label: a bytes range-set the section prints with a leading space): "bytes= 0-999, 4500-5499, -1000"
fn validate_range_set(unit: &str, range_set: &str) -> Vec<Defect> {
    // The `1` in `1#` -- a range-set with no element in it is not a range-set,
    // and the floor is the list construct's rather than this field's: what
    // `1#range-spec` says here is what `1#entity-tag` says at `If-Match` and
    // what `1#media-type` says at `Accept-Patch`.
    // cite(RFC 9110 § 14.1.1, label: range-set grammar): "range-set        = 1#range-spec"
    let mut out = Vec::new();
    if range_set.is_empty() {
        out.push(Defect::named(
            &LIST_MEMBER_MISSING,
            "no range-spec found".into(),
        ));
        return out;
    }

    // Stated once for the whole range-set, however many gaps it has: the
    // emptiness is the list's, and § 5.6.1.1 is one sentence about how the
    // sender wrote it, where each specifier below is a range the client asked
    // for on its own terms.
    let mut said_empty = false;

    for (index, spec) in range_set.split(',').enumerate() {
        let n = index + 1;
        // The list construct puts OWS on either side of each comma, and OWS is
        // SP / HTAB. `trim` reaches further than that in general and no further
        // than that here: `to_str` has already refused every octet outside
        // visible US-ASCII, of which SP and HTAB are the only whitespace.
        //
        // cite(RFC 9110 § 5.6.1.1): "1#element => element *( OWS "," OWS element )"
        // cite(RFC 9110 § 5.6.3, label: OWS grammar): "OWS            = *( SP / HTAB )"
        let spec = spec.trim();

        // Not `list_members`, which drops empty elements: that is the right
        // reading for the recipients that call it and the wrong one here, because
        // the empty element is this rule's evidence. By the time that function
        // answers, what a sender must not have generated is gone.
        //
        // cite(RFC 9110 § 5.6.1.1): "In any production that uses the list construct, a sender MUST NOT generate empty list elements."
        if spec.is_empty() {
            if !said_empty {
                said_empty = true;
                out.push(Defect::named(&LIST_MEMBER_EMPTY, "empty range-spec".into()));
            }
            continue;
        }

        // What is left to say about a unit this rule does not model. Every
        // alternative of `range-spec` fits inside `other-range`'s octets -- the
        // int-range and suffix-range forms are digits and a hyphen -- so a space
        // or a control character inside a specifier is outside all three.
        //
        // `is_ascii_graphic` is `%x21-7E`, one octet wider than the production:
        // it admits the comma at `%x2C`. That is exact here and only here,
        // because the split above consumed every comma in the range-set, so the
        // difference between the two sets cannot reach this predicate. Anything
        // reading a range-spec it did not split for itself needs the narrower one.
        //
        // cite(RFC 9110 § 14.1.1, label: other-range grammar): "other-range   = 1*( %x21-2B / %x2D-7E )"
        if let Some(c) = spec.chars().find(|c| !c.is_ascii_graphic()) {
            out.push(Defect::named(
                &RANGE_SPEC_CHARACTER_FORBIDDEN,
                format!(
                    "range-spec {n} '{}' holds {:?}, which no range-spec admits",
                    spec, c
                ),
            ));
            continue;
        }

        // The one unit whose specifiers this rule can go on to read. The name is
        // compared against a lowercase literal because the shared split has
        // already folded it, which is the sentence above about case.
        //
        // cite(RFC 9110 § 14.1.2): "The "bytes" range unit is used to express subranges of a representation data's octet sequence."
        if unit == "bytes" {
            out.extend(validate_bytes_range_spec(spec).err().map(|defect| {
                Defect::named(
                    defect.def,
                    format!("range-spec {n} '{spec}': {}", defect.message),
                )
            }));
        }
    }
    out
}

/// Check one range-spec against the two forms the `bytes` unit defines.
///
/// Both forms are digits and one hyphen, so the whole of the check is which side
/// of the hyphen the digits are on and how many of them there are. Neither
/// production leaves room for whitespace between the two -- there is nothing
/// between `first-pos` and `"-"` to put it in. Two `trim` calls used to sit on
/// either side of the hyphen and spend that room anyway, so `bytes=0 - 499`
/// passed: a value no sender may generate, accepted by the only rule that reads
/// this field. They are gone rather than tightened, because a range-spec's
/// octets are settled before this function is reached.
///
/// A specifier that is neither form is not an `other-range` fallback here: for
/// this unit and no other, the specification withdraws that alternative outright.
///
// cite(RFC 9110 § 14.1.2): "Each byte range is expressed as an integer range at some offset, relative to either the beginning (int-range) or end (suffix-range) of the representation data.  Byte ranges do not use the other-range specifier."
fn validate_bytes_range_spec(spec: &str) -> Result<(), Defect> {
    // `1*DIGIT` is digits and nothing else, and at least one of them. Every
    // position in both forms is this production.
    //
    // cite(RFC 9110 § 14.1.1, label: int-range position grammar): "first-pos     = 1*DIGIT last-pos      = 1*DIGIT"
    let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());

    // cite(RFC 9110 § 14.1.1, label: suffix-range grammar): "suffix-range  = "-" suffix-length"
    // cite(RFC 9110 § 14.1.1, label: suffix-length grammar): "suffix-length = 1*DIGIT"
    // A suffix-length of zero is inside the production and outside the set of
    // satisfiable specifiers, which is a question about the representation rather
    // than the field, and so not this rule's to answer.
    // cite(RFC 9110 § 14.1.2): "A client can refer to the last N bytes (N > 0) of the selected representation using a suffix-range."
    if let Some(suffix_length) = spec.strip_prefix('-') {
        return if is_digits(suffix_length) {
            Ok(())
        } else {
            Err(Defect::named(
                &RANGE_POSITION_MALFORMED,
                "a suffix-range whose suffix-length is not 1*DIGIT".into(),
            ))
        };
    }

    // cite(RFC 9110 § 14.1.1, label: int-range grammar): "int-range     = first-pos "-" [ last-pos ]"
    let Some((first, last)) = spec.split_once('-') else {
        return Err(Defect::named(
            &RANGE_SPEC_MALFORMED,
            "neither an int-range nor a suffix-range".into(),
        ));
    };
    if !is_digits(first) {
        return Err(Defect::named(
            &RANGE_POSITION_MALFORMED,
            format!("first-pos '{}' is not 1*DIGIT", first),
        ));
    }

    // The square brackets. A `first-pos` with no `last-pos` after it is the whole
    // remainder of the representation, which is what a client asks for when it
    // does not know how long the representation is -- so the empty half is a form
    // of the production and not a truncated value.
    //
    // cite(RFC 9110 § 14.1.2): "A client can limit the number of bytes requested without knowing the size of the selected representation.  If the last-pos value is absent, or if the value is greater than or equal to the current length of the representation data, the byte range is interpreted as the remainder of the representation"
    if last.is_empty() {
        return Ok(());
    }
    if !is_digits(last) {
        return Err(Defect::named(
            &RANGE_POSITION_MALFORMED,
            format!("last-pos '{}' is not 1*DIGIT", last),
        ));
    }

    // cite(RFC 9110 § 14.1.1): "An int-range is invalid if the last-pos value is present and less than the first-pos."
    if is_less_than(last, first) {
        return Err(Defect::named(
            &RANGE_POSITIONS_CONFLICTING,
            format!("last-pos {} is less than first-pos {}", last, first),
        ));
    }
    Ok(())
}

/// Compare two `1*DIGIT` numerals as numerals, without turning them into
/// integers.
///
/// This comparison used to parse both sides into `u128` and report `first
/// byte-pos overflow` when that failed, so a 39-digit `first-pos` -- which
/// `1*DIGIT` admits without qualification -- was reported as invalid syntax,
/// with a test pinning it. The section that defines byte ranges says the
/// opposite in as many words: there is no predefined limit to the length of
/// content, so recipients must anticipate potentially large decimal numerals and
/// prevent parsing errors due to integer conversion overflows. The rule was
/// failing on precisely the input that sentence tells it to expect.
///
/// Length first, then digit order. With leading zeros stripped the longer
/// numeral is the larger one, and two of equal length compare as ASCII does.
/// Stripping them is not a tidy-up either: `1*DIGIT` permits `007`, so `007` and
/// `7` have to come out equal.
///
// cite(RFC 9110 § 14.1.2): "In the byte-range syntax, first-pos, last-pos, and suffix-length are expressed as decimal number of octets.  Since there is no predefined limit to the length of content, recipients MUST anticipate potentially large decimal numerals and prevent parsing errors due to integer conversion overflows."
fn is_less_than(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim_start_matches('0'), b.trim_start_matches('0'));
    (a.len(), a) < (b.len(), b)
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &RangeHeaderSyntax;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::make_test_transaction;
    use hyper::header::HeaderValue;
    use rstest::rstest;

    fn judge_all(tx: &crate::http_transaction::HttpTransaction) -> Vec<Violation> {
        let rule = RangeHeaderSyntax;
        crate::test_helpers::run_rule_all(
            &rule,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
    }

    /// The cases below are values stating one defect, and this says so rather
    /// than taking the first of however many were reported: a fixture that
    /// silently drops a second finding cannot see this walk regress.
    fn judge(tx: &crate::http_transaction::HttpTransaction) -> Option<Violation> {
        let mut found = judge_all(tx);
        assert!(
            found.len() <= 1,
            "this fixture is for values stating one defect; got {:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        found.pop()
    }

    /// A client asking for three ranges and getting two of them wrong is
    /// answered about both, and each finding names the specifier it is about --
    /// by position and by value, because the position readers name the half of
    /// the specifier that failed and not the specifier.
    #[test]
    fn every_defective_range_spec_is_answered_about() {
        let mut tx = make_test_transaction();
        tx.request.headers.insert(
            hyper::header::RANGE,
            HeaderValue::from_static("bytes=0-499, 500-100, abc"),
        );
        let found = judge_all(&tx);
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            vec!["range_positions_conflicting", "range_spec_malformed"],
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        assert!(
            found[0].message.contains("range-spec 2 '500-100'"),
            "{}",
            found[0].message
        );
        assert!(
            found[1].message.contains("range-spec 3 'abc'"),
            "{}",
            found[1].message
        );
    }

    /// Two specifiers whose *only* difference is which one they are: without a
    /// subject on the finding this is one sentence written twice.
    #[test]
    fn two_range_specs_failing_alike_are_still_two_findings() {
        let mut tx = make_test_transaction();
        tx.request.headers.insert(
            hyper::header::RANGE,
            HeaderValue::from_static("bytes=a-1, a-2"),
        );
        let found = judge_all(&tx);
        assert_eq!(found.len(), 2, "{:?}", found);
        assert_ne!(found[0].message, found[1].message);
    }

    /// The emptiness is the list's and not a specifier's, so a range-set
    /// written with three gaps states it once -- while the specifiers' own
    /// defects beside it are still counted per specifier.
    #[test]
    fn a_range_set_written_with_gaps_states_its_emptiness_once() {
        let mut tx = make_test_transaction();
        tx.request.headers.insert(
            hyper::header::RANGE,
            HeaderValue::from_static("bytes=0-1, , , abc"),
        );
        let found = judge_all(&tx);
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            vec!["list_member_empty", "range_spec_malformed"],
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
    }

    #[rstest]
    #[case("bytes=0-499", false)]
    #[case("bytes=500-999,1000-1499", false)]
    #[case("bytes=-500", false)]
    #[case("bytes=9500-", false)]
    #[case("bytes=0-0,-1", false)]
    // Every bytes range specifier § 14.1.2 prints, including the one whose
    // leading space its own list production does not generate, and the two it
    // labels valid but not canonical.
    #[case("bytes= 0-999, 4500-5499, -1000", false)]
    #[case("bytes=500-600,601-999", false)]
    // Whitespace before the `=`, which the production does not print and no
    // example does either.
    #[case("bytes = 0-1", true)]
    #[case("bytes\t=0-1", true)]
    #[case("bytes=500-700,601-999", false)]
    // Inside `suffix-length = 1*DIGIT` and outside the satisfiable specifiers,
    // which is a question about the representation and not about the field.
    #[case("bytes=-0", false)]
    // The unit name is case-insensitive, so the `bytes` checks reach these two.
    #[case("Bytes=0-1", false)]
    #[case("BYTES=5-3", true)]
    // A range unit whose specifiers this rule does not know: the generic grammar
    // still holds, and nothing beyond it can be asked.
    #[case("items=0-1", false)]
    #[case("items=chapter-3", false)]
    #[case("items=0 1", true)]
    #[case("items=", true)]
    #[case("items=1-2,,3-4", true)]
    // Not a ranges-specifier at all, whatever the unit would have meant.
    #[case("bytes 0-499", true)]
    #[case("by(tes=0-1", true)]
    #[case("=0-1", true)]
    #[case("bytes=abc", true)]
    #[case("bytes=5-3", true)]
    #[case("bytes=", true)]
    #[case("bytes= ,1-2", true)]
    #[case("bytes=-", true)]
    #[case("bytes=500", true)]
    #[case("bytes=1-2,", true)]
    #[case("bytes=5-a", true)]
    #[case("bytes=a-5", true)]
    #[case("bytes=0-1-2", true)]
    #[case("bytes=0 - 499", true)]
    // `1*DIGIT` bounds neither position, and leading zeros are part of it.
    #[case("bytes=007-8", false)]
    #[case("bytes=8-007", true)]
    #[case(
        "bytes=340282366920938463463374607431768211456-340282366920938463463374607431768211457",
        false
    )]
    #[case(
        "bytes=340282366920938463463374607431768211457-340282366920938463463374607431768211456",
        true
    )]
    fn check_range_cases(
        #[case] value: &str,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let mut tx = make_test_transaction();
        tx.request.headers.insert("range", value.parse()?);

        let v = judge(&tx);

        if expect_violation {
            assert!(v.is_some(), "expected violation for '{}', got none", value);
        } else {
            assert!(
                v.is_none(),
                "didn't expect violation for '{}', got some: {:?}",
                value,
                v
            );
        }
        Ok(())
    }

    /// The two floors of `1#range-spec`, answering with the ids every other
    /// list-valued field answers with, and the verdicts that are this section's
    /// own. The last row is the one worth reading twice: the arithmetic is
    /// `Content-Range`'s too and the sentence is not, so that field's id is not
    /// borrowed here — the two run in opposite directions and cite different
    /// sections.
    #[rstest]
    #[case("bytes=", "list_member_missing")]
    #[case("items=", "list_member_missing")]
    #[case("bytes=1-2,,3-4", "list_member_empty")]
    #[case("bytes=1-2,", "list_member_empty")]
    #[case("items=0 1", "range_spec_character_forbidden")]
    #[case("bytes=abc", "range_spec_malformed")]
    #[case("bytes=-", "range_position_malformed")]
    #[case("bytes=a-5", "range_position_malformed")]
    #[case("bytes=5-a", "range_position_malformed")]
    #[case("bytes=5-3", "range_positions_conflicting")]
    // The specifier's own three: the delimiter is this field's, the unit is a
    // `token` and answers with that production's two.
    #[case("bytes 0-499", "range_equals_missing")]
    #[case("=0-1", "token_empty")]
    #[case("by(tes=0-1", "token_character_forbidden")]
    #[case("by tes=0-1", "token_whitespace_or_control_forbidden")]
    fn the_list_construct_is_borrowed_and_the_specifier_is_not(
        #[case] value: &str,
        #[case] id: &str,
    ) -> anyhow::Result<()> {
        let mut tx = make_test_transaction();
        tx.request.headers.insert("range", value.parse()?);

        let v = judge(&tx).expect("a finding");
        assert_eq!(v.violation, id, "{value}");
        Ok(())
    }

    /// This used to append `bytes=0-1` and `items=0-1` and rest on the second one
    /// being reported for its unit -- so it asserted a defect, not the claim in
    /// its name. Each line is one ranges-specifier here, and the name says so:
    /// the repetition is `singleton_fields_not_repeated`'s, and what is judged is
    /// what each line holds, named by that line.
    #[rstest]
    // Two well-formed specifiers. Joined, `bytes=0-1, bytes=2-3` had a second
    // element no line held, and drew range_position_malformed for it.
    #[case(&["bytes=0-1", "bytes=2-3"], &[])]
    #[case(&["bytes=0-1", "bytes=5-3"], &[("range_positions_conflicting", "'bytes=5-3'")])]
    // A line with no unit is no ranges-specifier, whatever a join would have made
    // of it beside the first.
    #[case(&["bytes=0-1", "2-3"], &[("range_equals_missing", "'2-3'")])]
    #[case(&["bytes=5-3", "bytes=7-6"], &[
        ("range_positions_conflicting", "'bytes=5-3'"),
        ("range_positions_conflicting", "'bytes=7-6'"),
    ])]
    fn each_field_line_is_one_ranges_specifier(
        #[case] lines: &[&str],
        #[case] expected: &[(&str, &str)],
    ) -> anyhow::Result<()> {
        let mut tx = make_test_transaction();
        for line in lines {
            tx.request
                .headers
                .append("range", line.parse::<HeaderValue>()?);
        }

        let found = judge_all(&tx);
        let joined = lines.join(", ");
        assert_eq!(found.len(), expected.len(), "{lines:?}: {found:?}");
        for (v, (id, named)) in found.iter().zip(expected) {
            assert_eq!(v.violation, *id, "{}", v.message);
            assert!(v.message.contains(named), "{}", v.message);
            assert!(!v.message.contains(&joined), "{}", v.message);
        }
        Ok(())
    }

    /// Nothing else runs a rule's published examples through it, so a snippet
    /// that is not a message at all reads as documentation to its author and
    /// publishes as HTTP: three of these blocks used to carry a `# non-numeric`
    /// line where a field line belongs. Every block here is one request, and the
    /// verdict on it has to be the one the label promises.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::Compliance;

        let mut saw_a_finding = false;
        for ex in RangeHeaderSyntax.examples() {
            for block in ex.snippet.split("\n\n") {
                let mut lines = block.lines();
                let request_line = lines.next().expect("a request has a request line");
                assert!(
                    request_line.ends_with(" HTTP/1.1"),
                    "not a request line: {request_line:?}"
                );

                let mut tx = make_test_transaction();
                tx.request.headers.clear();
                for line in lines {
                    let (name, value) = line
                        .split_once(": ")
                        .unwrap_or_else(|| panic!("not a field line: {line:?}"));
                    tx.request.headers.append(
                        hyper::header::HeaderName::from_bytes(name.as_bytes())
                            .unwrap_or_else(|_| panic!("not a field name: {name:?}")),
                        value
                            .parse::<HeaderValue>()
                            .unwrap_or_else(|_| panic!("not a field value: {value:?}")),
                    );
                }

                let found = judge(&tx);
                match ex.compliance {
                    Compliance::Compliant => assert!(
                        found.is_none(),
                        "rule reports its Compliant example {block:?}: {found:?}"
                    ),
                    Compliance::NonCompliant => {
                        assert!(
                            found.is_some(),
                            "rule accepts its NonCompliant example {block:?}"
                        );
                        saw_a_finding = true;
                    }
                }
            }
        }
        assert!(saw_a_finding, "the guard ran without exercising a finding");
    }

    #[test]
    fn header_absent_no_violation() -> anyhow::Result<()> {
        let tx = make_test_transaction();
        let v = judge(&tx);
        assert!(v.is_none());
        Ok(())
    }

    /// `0xFF` is not UTF-8 and `0xC3 0xA9` is -- the `é` a client might put in a
    /// field value by accident. Both are outside every production this field is
    /// built from, and neither is readable, so the finding is the same one.
    #[rstest]
    #[case(&[0xff])]
    #[case("bytes=0-\u{e9}".as_bytes())]
    fn an_octet_outside_the_grammar_is_reported(#[case] bad: &[u8]) -> anyhow::Result<()> {
        let mut tx = make_test_transaction();
        let bad = HeaderValue::from_bytes(bad).expect("should construct the header value");
        tx.request.headers.insert("range", bad);

        let v = judge(&tx);
        let msg = v.expect("expected a violation").message;
        assert!(
            msg.contains("no part of a ranges-specifier admits"),
            "reported for another reason: {msg}"
        );
        Ok(())
    }

    #[test]
    fn needs_no_response() {
        let rule = RangeHeaderSyntax;
        assert!(!rule.needs_response());
    }
}
