// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::content_range::{
    content_range_defect, CONTENT_RANGE_COMPLETE_LENGTH_CONFLICTING, CONTENT_RANGE_EMPTY,
    CONTENT_RANGE_FORBIDDEN, CONTENT_RANGE_FORM_INVALID, CONTENT_RANGE_INCL_RANGE_MALFORMED,
    CONTENT_RANGE_LENGTH_CONFLICTING, CONTENT_RANGE_MISSING, CONTENT_RANGE_NUMERAL_INVALID,
    CONTENT_RANGE_NUMERAL_MALFORMED, CONTENT_RANGE_POSITIONS_CONFLICTING,
    CONTENT_RANGE_SLASH_MISSING, CONTENT_RANGE_SPEC_MISSING,
    CONTENT_RANGE_SPEC_WHITESPACE_FORBIDDEN, CONTENT_RANGE_UNIT_MALFORMED,
    CONTENT_RANGE_UNSATISFIED_RANGE_MALFORMED, RFC_9110_14_1, RFC_9110_14_1_2, RFC_9110_14_4,
    RFC_9110_15_3_7_1, RFC_9110_15_3_7_2,
};
use crate::violations::if_range::{IF_RANGE_IGNORED, RFC_9110_13_1_5};
use crate::violations::status::{
    RFC_9110_15_3_7, RFC_9110_15_5_17, STATUS_206_MULTIPART_FORBIDDEN, STATUS_206_UNSOLICITED,
    STATUS_416_MISSING, STATUS_416_UNSOLICITED,
};
use crate::violations::ViolationDef;

pub struct RangeAndContentRangeConsistent;

/// `u128::MAX + 1` in decimal: the length of a range from 0 to the widest
/// position the reader holds, which is the one count its integer cannot.
const U128_PAST_MAX: &str = "340282366920938463463374607431768211456";

/// The defects this rule reports so far. Eleven of them are the ways
/// `Content-Range = range-unit SP ( range-resp / unsatisfied-range )` is not
/// that, read out of the value. They are the *field's* rather than this rule's
/// — five other rules parse the same value, and the four that only ask whether
/// it parsed will report these same ids when they say why.
///
/// Four more are the same field's without being read out of it: whether it is
/// due, prohibited, written in the form the other status code uses, or counting
/// octets its neighbour counts differently. § 14.4 gives the field one meaning
/// per status code that describes a semantic for it, so the status is the
/// condition and the field stays the subject.
///
/// The last four are not a field's at all, and the rule declares nothing
/// outside these three groups. A 206 and a 416 are each defined in terms of the
/// request's `Range`, so one sent where that field was never written describes
/// an exchange that did not happen; a multipart 206 answering a request for one
/// range is a response the client asked for and may be unable to read; and a
/// 206 answering an `If-Range` its own validator says was false sent a range
/// the condition had turned back into a request for the whole. Three are the
/// status code's and the fourth is `If-Range`'s own, the recipient's half of
/// that field — every one of them is read out of the request and the response
/// at once, and neither range field is at fault in any.
///
/// **The two groups are reported beside each other, never instead.** They are
/// claims about different subjects, and for as long as the status group was
/// checked first and returned, the eleven grammar entries and the four
/// consistency ones were unreachable on any message that had one — the client
/// was told its 206 answered no range request and nothing about the
/// `complete-length` it would reassemble against. `status_defects` is that
/// group under its own name.
static DECLARED: &[&ViolationDef] = &[
    &STATUS_206_UNSOLICITED,
    &STATUS_416_UNSOLICITED,
    &STATUS_416_MISSING,
    &STATUS_206_MULTIPART_FORBIDDEN,
    &IF_RANGE_IGNORED,
    &CONTENT_RANGE_MISSING,
    &CONTENT_RANGE_FORBIDDEN,
    &CONTENT_RANGE_FORM_INVALID,
    &CONTENT_RANGE_LENGTH_CONFLICTING,
    &CONTENT_RANGE_EMPTY,
    &CONTENT_RANGE_UNIT_MALFORMED,
    &CONTENT_RANGE_SPEC_MISSING,
    &CONTENT_RANGE_SPEC_WHITESPACE_FORBIDDEN,
    &CONTENT_RANGE_SLASH_MISSING,
    &CONTENT_RANGE_UNSATISFIED_RANGE_MALFORMED,
    &CONTENT_RANGE_INCL_RANGE_MALFORMED,
    &CONTENT_RANGE_NUMERAL_MALFORMED,
    &CONTENT_RANGE_NUMERAL_INVALID,
    &CONTENT_RANGE_POSITIONS_CONFLICTING,
    &CONTENT_RANGE_COMPLETE_LENGTH_CONFLICTING,
];

pub struct RangeConsistencyConfig {
    /// Range units whose positions this rule may read as octet offsets.
    pub units: Vec<String>,
}

fn parse_units_config(
    config: &crate::config::Config,
    rule_id: &str,
) -> anyhow::Result<RangeConsistencyConfig> {
    let rule_cfg = config.get_rule_config(rule_id).ok_or_else(|| {
        anyhow::anyhow!(
            "rule '{}' requires configuration and a named 'units' array listing the range units whose lengths may be checked against Content-Length. Example in config_example.toml",
            rule_id
        )
    })?;
    let table = rule_cfg
        .as_table()
        .ok_or_else(|| anyhow::anyhow!("Configuration for rule '{}' must be a table", rule_id))?;

    let units_val = table.get("units").ok_or_else(|| {
        anyhow::anyhow!(
            "Rule '{}' requires a 'units' array listing range units to check (e.g., ['bytes'])",
            rule_id
        )
    })?;

    let arr = units_val
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("'units' must be an array of strings (e.g., ['bytes'])"))?;

    if arr.is_empty() {
        return Err(anyhow::anyhow!("'units' array cannot be empty"));
    }

    let mut out = Vec::new();
    for (i, item) in arr.iter().enumerate() {
        let s = item
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("'units' array item at index {} must be a string", i))?;
        // Unit names are case-insensitive, so the configured names are folded once
        // here and compared against an already-folded parse result.
        // cite(RFC 9110 § 14.1): "All range unit names are case-insensitive and ought to be registered within the "HTTP Range Unit Registry", as defined in Section 16.5.1."
        out.push(s.to_ascii_lowercase());
    }

    Ok(RangeConsistencyConfig { units: out })
}

/// The first `Content-Range` field line, one `char` per octet.
///
/// The field's grammar is inside visible US-ASCII, so an octet above %x7F is a
/// defect of whichever production it lands in, and the parser names it there.
/// `get_header_str` answered `None` for such a line, and both statuses that
/// give the field a meaning then reported it as missing.
fn content_range_as_written(headers: &hyper::HeaderMap) -> Option<String> {
    crate::helpers::headers::first_field_line_as_written(headers, "content-range")
}

/// Whether the response declares the media type § 15.3.7.2 requires of a 206
/// that carries multiple parts. Only the first `Content-Type` field line is
/// read; a message carrying more than one is `content_type_valid`'s
/// finding, and the parameters (the boundary among them) belong to
/// `multipart_boundary_syntax`.
///
/// The comparison is case-insensitive because the production says so, not
/// because it is being kind: `multipart/byteranges` and `Multipart/ByteRanges`
/// are one media type.
// cite(RFC 9110 § 8.3.1): "The type and subtype tokens are case-insensitive."
fn response_is_multipart_byteranges(headers: &hyper::HeaderMap) -> bool {
    // As written: a parameter beside `boundary` may carry `obs-text` in a
    // quoted-string, and a line `to_str` refused read as no Content-Type at all,
    // so the response was judged single-part and reported for lacking the one
    // field this form must not carry.
    let Some(ct) = crate::helpers::headers::first_field_line_as_written(headers, "content-type")
    else {
        return false;
    };
    match crate::helpers::media_type::parse_media_type(&ct) {
        Ok(mt) => {
            mt.type_.eq_ignore_ascii_case("multipart")
                && mt.subtype.eq_ignore_ascii_case("byteranges")
        }
        Err(_) => false,
    }
}

impl RuleMeta for RangeAndContentRangeConsistent {
    fn id(&self) -> &'static str {
        "range_and_content_range_consistent"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
# Range units whose first-pos/last-pos may be read as octet offsets and checked
# against Content-Length. Units are an extensible token set (RFC 9110 14.1); a
# Content-Range naming a unit not listed here is still parsed and structurally
# validated, but its length is not compared to Content-Length.
# Only "bytes" is licensed by the specification: RFC 9110 14.1.2 defines its
# positions as inclusive, zero-based octet offsets, which is what makes
# last - first + 1 an octet count. Adding another unit here is you asserting
# the same of it.
units = ["bytes"]
"#
    }

    fn prepare(&self, cfg: &crate::config::Config) -> anyhow::Result<crate::rules::ResolvedRule> {
        let config = parse_units_config(cfg, self.id())?;
        // The two standard keys, **after** this rule's own options, so a config
        // naming a bad option still fails on that option.
        crate::rules::validate_rule_table(cfg, self.id())?;
        Ok(crate::rules::ResolvedRule {
            state: Box::new(config),
        })
    }

    fn description(&self) -> &'static str {
        "Validate the semantics and syntax of `Range` (request) and `Content-Range` (response) interactions.\n\n**A 206 carrying a single part** MUST include a `Content-Range` describing the enclosed range, and `Content-Length` (when present) must equal that range's length.\n\n**A 206 carrying multiple parts** is the opposite case, and RFC 9110 §15.3.7.2 is explicit about it: the parts each carry their own `Content-Range` and the header section MUST NOT carry one. A response whose `Content-Type` is `multipart/byteranges` is therefore checked for the *presence* of the field rather than its absence — and, since a client that asked for one range may not be able to read a multipart response, for having been sent to a request that asked for more than one. What is inside the parts is message content, which this rule does not read.\n\n**A 416** (Range Not Satisfiable) is the rejection of the ranges in the request's `Range` field. To a *byte*-range request it should carry `Content-Range: bytes */<complete-length>`; both sentences asking for that field say SHOULD and both say it of byte ranges only, so its absence is not reported for other units. A `Content-Range` the server did send is checked whatever the unit: a 416 encloses no part, so the satisfied form cannot be what it means.\n\nA 206 or a 416 that answers a `Range` in a unit other than the one asked (`items=0-9` answered `bytes 0-9/13060`) is reported the same way: a server that understood the unit would answer in it, and §14.2 has an origin server ignore a `Range` whose unit it does not understand. A 206 or a 416 whose request carried no `Range` at all contradicts the status code's own definition, and so does one whose request carried a `Range` on a method other than `GET`: RFC 9110 §14.2 defines range handling for `GET` alone and says a server MUST ignore the field on any other method, `HEAD` included, so there was no range request to answer. That is a finding about the status code, and it is reported *beside* whatever the response's `Content-Range` says rather than in place of it: the two are claims about different subjects, and a client handed `Content-Range: bytes 42-1233/1000` still has to read it to know what it was given.\n\n**A 206 answering an `If-Range` that was false** sent the range the condition had withdrawn. RFC 9110 §13.1.5 has the recipient evaluate the field against the selected representation's own validator — an entity tag by the strong comparison against `ETag`, a date by exact match against `Last-Modified` — and MUST ignore the `Range` when the condition is false, sending the whole representation; the validator compared is the one the 206 itself carries. A client resuming a download from such a response joins a part of one representation to a copy of another, or, where only a weak mark kept two equal opaque-tags apart, to a copy the tag promises equivalent and not identical. Only a false the two messages prove is reported: nothing is said where the 206 carries no validator of the kind the `If-Range` holds, where either field is written twice or unreadably, or where a date matches, since a matching date is true only if it is also a strong validator. A 416 is not asked: §13.2.1 has a server ignore every precondition where the same request without them would not have been answered 2xx or 412, and an unsatisfiable range is a 416 either way.\n\nA 416 answering a *partial PUT* is the exception: such a request names its range in its own `Content-Range`, and RFC 9110 §14.5 leaves that exchange to private agreement between the parties, so there is no sentence here to measure it against.\n\n**Not this rule's findings:** a malformed `Content-Length` belongs to `content_length_valid`, which owns that field's syntax on both sides — this rule declines rather than reporting it a second time; a `Range` value that is not a `ranges-specifier` belongs to `range_header_syntax`, and leaves this rule knowing less rather than guessing.\n\n**A 206 answering a range set none of which is satisfiable** is reported too: RFC 9110 §14.1.2 makes a `bytes` range satisfiable when it starts under the representation's length or is a suffix of at least one octet, and §14.2 asks a server to send 416 for a set with none. The length read is the complete length the 206's own `Content-Range` states, so no history is needed; a length of `*` and a multipart 206 state none, and are declined."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_15_3_7,
            RFC_9110_15_3_7_1,
            RFC_9110_15_3_7_2,
            RFC_9110_14_4,
            RFC_9110_14_1,
            RFC_9110_14_1_2,
            RFC_9110_15_5_17,
            crate::violations::accept_ranges::RFC_9110_14_2,
            RFC_9110_13_1_5,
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
                label: None,
                snippet: "GET /resource HTTP/1.1\nHost: example.com\nRange: bytes=0-499\n\nHTTP/1.1 206 Partial Content\nContent-Range: bytes 0-499/1234\nContent-Length: 500\nContent-Type: application/octet-stream\n\n...500 bytes...",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "GET /resource HTTP/1.1\nHost: example.com\nRange: bytes=0-499\n\nHTTP/1.1 206 Partial Content\nContent-Length: 500\n\n...500 bytes but missing Content-Range in headers...",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "GET /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 206 Partial Content\nContent-Range: bytes 0-1/10\n\n# 206 must not be sent if the request did not include a Range header",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— the representation is 2 octets, so no range starting at 5 is satisfiable, and §14.2 asks for a 416"),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\nRange: bytes=5-9\n\nHTTP/1.1 206 Partial Content\nContent-Range: bytes 0-1/2\nContent-Length: 2\n\nok",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— range handling is defined for GET alone, so a HEAD's Range is one the server ignores"),
                snippet: "HEAD /resource HTTP/1.1\nHost: example.com\nRange: bytes=0-1\n\nHTTP/1.1 206 Partial Content\nContent-Range: bytes 0-1/10\nContent-Length: 2",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— the If-Range names a tag this representation no longer has, so the whole was owed"),
                snippet: "GET /file HTTP/1.1\nHost: example.com\nRange: bytes=500-999\nIf-Range: \"v1\"\n\nHTTP/1.1 206 Partial Content\nETag: \"v2\"\nContent-Range: bytes 500-999/8000\nContent-Length: 500\n\n...500 bytes of \"v2\", to be joined to the client's copy of \"v1\"...",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the same request, answered with the whole representation)"),
                snippet: "GET /file HTTP/1.1\nHost: example.com\nRange: bytes=500-999\nIf-Range: \"v1\"\n\nHTTP/1.1 200 OK\nETag: \"v2\"\nContent-Length: 8000\n\n...all 8000 bytes of \"v2\"...",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(multiple parts: each body part carries its own Content-Range)"),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\nRange: bytes=500-999,7000-7999\n\nHTTP/1.1 206 Partial Content\nContent-Type: multipart/byteranges; boundary=THIS_STRING_SEPARATES\nContent-Length: 1741\n\n...the parts, each with its own Content-Range...",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a multipart 206 must not carry Content-Range in its header section"),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\nRange: bytes=500-999,7000-7999\n\nHTTP/1.1 206 Partial Content\nContent-Type: multipart/byteranges; boundary=THIS_STRING_SEPARATES\nContent-Range: bytes 500-999/8000\n\n...the parts...",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— 416 uses the \"*/complete-length\" unsatisfied-range form"),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\nRange: bytes=99999-\n\nHTTP/1.1 416 Range Not Satisfiable\nContent-Range: bytes 0-1/10\n\n# the form above describes an enclosed range, and a 416 encloses none",
            },
        ]
    }
}

impl Rule for RangeAndContentRangeConsistent {
    /// Every finding here is about a response: the field this rule is named for
    /// is meaningful in exactly two status codes, and a status code is something
    /// only a response has. The request's `Range` is read as *context* for those
    /// findings, never judged — its syntax belongs to
    /// `range_header_syntax`. `Server` says that in the one place
    /// the engine reads, and costs nothing: it only skips transactions with no
    /// response, which the first line of the check already returned `None` for.
    // cite(RFC 9110 § 14.4): "The Content-Range header field has no meaning for status codes that do not explicitly describe its semantic.  For this specification, only the 206 (Partial Content) and 416 (Range Not Satisfiable) status codes describe a meaning for Content-Range."
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let Some(resp) = tx.response.as_ref() else {
            return Vec::new();
        };
        // What the request asked for, read from its first `Range` field line: the
        // unit it named and the range-set it named it over. A value that is not a
        // `ranges-specifier` at all is `range_header_syntax`'s
        // finding, and leaves this rule knowing less rather than guessing.
        let requested = crate::helpers::headers::get_header_str(&tx.request.headers, "range")
            .and_then(|v| crate::helpers::content_range::split_ranges_specifier(v).ok());

        // The status code's own defects come first and are *collected*. What the
        // field says is read after them and beside them.
        let mut out = status_defects(tx, resp, requested.as_ref(), ctx);

        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) joins the vector above.
        let finding = || -> Option<Violation> {
            let config: &RangeConsistencyConfig = ctx.state();

            let status = resp.status;

            // 206 Partial Content rules. What the field means in this status --
            // and in the 416 below, which is the only other one that gives it a
            // meaning -- is § 14.4's opening sentence, and it is quoted on
            // `content_range_form_invalid`, the entry that enforces it.
            if status == 206 {
                // As written, so a field holding an octet above %x7F is the
                // malformed value it is and not the absent one it was read as.
                let cr = content_range_as_written(&resp.headers);
                let cr = cr.as_deref();

                // Which half of § 15.3.7 governs is decided by the response's own
                // Content-Type, and the two halves want opposite things of this header
                // section. The rule knew only the single-part half -- it required a
                // Content-Range of every 206 -- so a conforming multipart response was
                // reported for obeying a MUST NOT, and that MUST NOT went unenforced.
                // The § 15.3.7 SpecRef note has said "single-part" since the rule was
                // written; the code never had the condition.
                // cite(RFC 9110 § 15.3.7.2): "If multiple parts are being transferred, the server generating the 206 response MUST generate "multipart/byteranges" content, as defined in Section 14.6, and a Content-Type header field containing the "multipart/byteranges" media type and its required boundary parameter."
                if response_is_multipart_byteranges(&resp.headers) {
                    if cr.is_some() {
                        return Some(ctx.report_with(&CONTENT_RANGE_FORBIDDEN, "multipart/byteranges 206 response must not carry a Content-Range header field in its header section (each body part carries its own)".into()));
                    }

                    // Each part's own Content-Range is in the message content, which
                    // this rule does not read. The requirement below is therefore
                    // neither checked nor waived here. Whether a request for one
                    // range may be answered with multipart at all is the status
                    // code's question and is asked in `status_defects`.
                    // cite(RFC 9110 § 15.3.7.2): "Within the header area of each body part in the multipart content, the server MUST generate a Content-Range header field corresponding to the range being enclosed in that body part."
                    return None;
                }

                // Single part: the field is required, and this is the finding the
                // rule has been reporting all along -- with its opening condition
                // gone. The sentence asking for it is on the id, which the 416 half
                // below reports too.
                let cr = match cr {
                    Some(v) => v,
                    None => {
                        return Some(ctx.report_with(
                            &CONTENT_RANGE_MISSING,
                            "206 Partial Content response missing Content-Range header, so a recipient holding its content has nothing saying which range of the representation it is, nor how long the whole is".into(),
                        ))
                    }
                };
                match crate::helpers::content_range::parse_content_range(cr) {
                    Ok(crate::helpers::content_range::ContentRange::Satisfied {
                        ref unit,
                        first,
                        last,
                        ..
                    }) => {
                        // Everything above holds whatever the unit is. What follows does not:
                        // first-pos and last-pos count units, Content-Length counts octets, and
                        // the two are the same number only for `bytes`. For any other unit this
                        // is not a violation we are declining to report -- it is an equation we
                        // have no basis to write down.
                        //
                        // The first sentence is where the equation comes from, and it is
                        // stated of one unit: for `bytes` the positions are octet offsets,
                        // inclusive and zero-based, so a range spans `last - first + 1` of
                        // them. Nothing says that of any other unit, and a configured one
                        // is the operator asserting it rather than the spec. The second is
                        // the specification stopping at the same place for its own reason:
                        // where a recipient does not understand the unit, it is told not to
                        // act on the value.
                        // cite(RFC 9110 § 14.1.2): "The first-pos value in a bytes int-range gives the offset of the first byte in a range.  The last-pos value gives the offset of the last byte in the range; that is, the byte positions specified are inclusive.  Byte offsets start at zero."
                        // cite(RFC 9110 § 14.4): "If a 206 (Partial Content) response contains a Content-Range header field with a range unit (Section 14.1) that the recipient does not understand, the recipient MUST NOT attempt to recombine it with a stored representation."
                        if !config.units.iter().any(|u| u == unit) {
                            return None;
                        }

                        // What makes the comparison mean anything is on the id: in a
                        // 206 the Content-Length counts the octets of *this* message's
                        // content, which for a single part is the enclosed range. What
                        // is quoted here is the half of that the entry does not carry
                        // -- a content coding does not put the two numbers on different
                        // scales, because byte ranges are calculated over the encoded
                        // octets, which are the ones being counted.
                        // cite(RFC 9110 § 14.1.2): "If the representation data has a content coding applied, each byte range is calculated with respect to the encoded sequence of bytes, not the sequence of underlying bytes that would be obtained after decoding."
                        //
                        // The value is read through the field's owner rather than
                        // re-parsed here. The private copy this replaces had already
                        // diverged from it: `parse::<u128>()` on the whole value
                        // rejected `Content-Length: 500, 500`, which § 6.3 makes valid,
                        // and its "Invalid Content-Length value" finding duplicated
                        // `content_length_valid`'s word for word. A value that does
                        // not parse leaves nothing to compare, so this rule declines
                        // and its owner reports.
                        match crate::helpers::content_length::validate_content_length(&resp.headers)
                        {
                            Ok(Some(cl_v)) => {
                                // The count is `last - first + 1`, and only the `+ 1` can
                                // leave the integer: the reader refuses a `first-pos` past
                                // its `last-pos`, and at exactly one range -- 0 to the
                                // widest value it holds -- the count is one past that.
                                // Summed, it wrapped to 0 and agreed with a
                                // `Content-Length: 0`. Compared one lower, no count is
                                // computed that cannot be held, and the one that cannot is
                                // written out for the sentence.
                                let span = last - first;
                                if cl_v.checked_sub(1) != Some(span) {
                                    let expected = span.checked_add(1).map_or_else(
                                        || U128_PAST_MAX.to_string(),
                                        |n| n.to_string(),
                                    );
                                    return Some(ctx.report_with(&CONTENT_RANGE_LENGTH_CONFLICTING, format!("Content-Length ({}) does not match Content-Range length ({}), so the message frames a different number of octets than the range it says it encloses", cl_v, expected)));
                                }
                            }
                            Ok(None) => {}
                            Err(_) => return None,
                        }
                    }
                    Ok(crate::helpers::content_range::ContentRange::Unsatisfiable { .. }) => {
                        // In a 206 the field says which part of the representation is
                        // enclosed; the unsatisfied-range form says only how long the
                        // whole thing is, which is what a 416 has to say and a 206
                        // never does -- the 416 site below is the same defect written
                        // from the other end. The message used to call this form
                        // `byte-range-resp-spec`, RFC 7233's name for a production
                        // RFC 9110 splits into `range-resp` and `unsatisfied-range`.
                        return Some(ctx.report_with(&CONTENT_RANGE_FORM_INVALID, "206 response uses the unsatisfied-range form ('*/complete-length'), which describes no enclosed range (that form belongs in a 416)".into()));
                    }
                    Err(e) => {
                        return Some(ctx.report_with(
                            content_range_defect(e),
                            format!(
                                "Invalid Content-Range header '{}': {}",
                                crate::helpers::shown::shown_in_finding(cr),
                                e.message()
                            ),
                        ));
                    }
                }
            }

            // 416 Range Not Satisfiable rules
            if status == 416 {
                let cr = content_range_as_written(&resp.headers);
                let cr = cr.as_deref();
                if cr.is_none() {
                    // Both sentences asking for the field say SHOULD, and both say it
                    // of a *byte*-range request only. For any other unit nothing asks
                    // for a Content-Range here, so its absence is not a finding this
                    // rule can make -- what a `pages` range set makes unsatisfiable,
                    // and what a server ought to say about it, is the unit's business.
                    // The rule used to require the field of every 416.
                    // cite(RFC 9110 § 15.5.17): "A server that generates a 416 response to a byte-range request SHOULD generate a Content-Range header field specifying the current length of the selected representation (Section 14.4)."
                    // cite(RFC 9110 § 14.4): "A server generating a 416 (Range Not Satisfiable) response to a byte-range request SHOULD send a Content-Range header field with an unsatisfied-range value, as in the following example:"
                    // The finding names the range set it answers, and what the
                    // client is left without: told that its set was refused, and
                    // not the length every range it may ask next is measured
                    // against. Refused, and not "unsatisfiable": § 15.5.17 gives a
                    // 416 two reasons, and the other is a set of too many small or
                    // overlapping ranges, which a satisfiable set may be.
                    // cite(RFC 9110 § 15.5.17): "The 416 (Range Not Satisfiable) status code indicates that the set of ranges in the request's Range header field (Section 14.2) has been rejected either because none of the requested ranges are satisfiable or because the client has requested an excessive number of small or overlapping ranges (a potential denial of service attack)."
                    if let Some((_, set)) = requested.as_ref().filter(|(unit, _)| unit == "bytes") {
                        return Some(ctx.report_with(
                            &CONTENT_RANGE_MISSING,
                            format!(
                                "416 Range Not Satisfiable answers Range 'bytes={}' with no Content-Range, so \
                                 the client is told that its range set was refused and not how long the \
                                 representation now is; \u{a7}15.5.17 has the server name the current length: \
                                 send Content-Range: bytes */<length>",
                                crate::helpers::shown::shown_in_finding(set)
                            ),
                        ));
                    }
                    return None;
                }
                let cr = cr.unwrap();
                match crate::helpers::content_range::parse_content_range(cr) {
                    Ok(crate::helpers::content_range::ContentRange::Unsatisfiable { .. }) => {
                        // ok
                    }
                    Ok(crate::helpers::content_range::ContentRange::Satisfied { .. }) => {
                        // A 416 encloses no part of the representation, so the only
                        // thing its Content-Range has to say is how long the
                        // representation currently is -- which is the unsatisfied-range
                        // form and nothing else -- the 206 site above is this same
                        // defect with the two forms exchanged. This is checked whatever
                        // the unit, because it is about a field the server chose to
                        // send rather than about one the spec asked it for.
                        // cite(RFC 9110 § 14.4): "The complete-length in a 416 response indicates the current length of the selected representation."
                        return Some(ctx.report_with(&CONTENT_RANGE_FORM_INVALID, "416 response should use the '*/complete-length' form in Content-Range"
                                    .into()));
                    }
                    Err(e) => {
                        return Some(ctx.report_with(
                            content_range_defect(e),
                            format!(
                                "Invalid Content-Range header '{}': {}",
                                crate::helpers::shown::shown_in_finding(cr),
                                e.message()
                            ),
                        ));
                    }
                }
            }

            None
        };
        out.extend(finding());
        out
    }
}

/// What the *status code* has to answer for, given the request it answers.
///
/// Separated from the reading of `Content-Range` below it, and the separation is
/// the whole of what this function is for. RFC 9110 § 14.4 gives the field a
/// meaning per status code and conditions its grammar on nothing else, so a
/// status a request contradicts is one finding and a value that derives from no
/// `Content-Range` is another one about a different subject. They used to be the
/// same `return`: the status check was reached first, so the fifteen entries
/// about the field's value -- ten of them `error` -- were unreachable on every
/// message that had one of these. A client handed `bytes 42-1233/1000` still has
/// to read it to know what it was given, whatever provoked the 206.
/// The sentence for a `206` answering a `bytes` range set none of whose
/// range-specs is satisfiable against the complete length the `206` states;
/// `None` when one is, when the set is not a valid ranges-specifier (that is
/// `range_header_syntax`'s), or when the response states no length and the
/// set holds a range-spec some length would satisfy.
///
/// § 14.1.2 makes an `int-range` satisfiable when its first-pos is under the
/// current length and a `suffix-range` when its suffix-length is not zero; a
/// set is satisfiable when any member is.
fn unsatisfiable_range_set(
    requested: Option<&(String, &str)>,
    resp: &lint_http_core::http_transaction::ResponseInfo,
) -> Option<String> {
    let (unit, set) = requested?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    // A set of suffixes of no octets is unsatisfiable at every length, so it
    // needs none from the response: Cloudflare answered `bytes=-0` with
    // `bytes 4884-4883/4884`, a Content-Range that names no range at all.
    // cite(RFC 9110 § 14.1.2): "a suffix-range with a non-zero suffix-length."
    if crate::helpers::content_range::range_set_satisfiable(set, u128::MAX) == Some(false) {
        return Some(format!(
            "206 Partial Content answers Range 'bytes={}', every range-spec in which asks for a \
             suffix of no octets, which \u{a7}14.1.2 makes unsatisfiable at any length, and \
             \u{a7}14.2 has a server send 416 (Range Not Satisfiable) for such a set",
            crate::helpers::shown::shown_in_finding(set)
        ));
    }
    let cr = content_range_as_written(&resp.headers)?;
    let crate::helpers::content_range::ContentRange::Satisfied {
        instance_length: Some(length),
        ..
    } = crate::helpers::content_range::parse_content_range(&cr).ok()?
    else {
        return None;
    };
    if crate::helpers::content_range::range_set_satisfiable(set, length)? {
        return None;
    }
    Some(format!(
        "206 Partial Content answers Range 'bytes={}', and no range in it is satisfiable \
             against the complete length {length} this response states: each starts at or past \
             it, or asks for a suffix of no octets, and \u{a7}14.2 has a server send 416 (Range \
             Not Satisfiable) for such a set",
        crate::helpers::shown::shown_in_finding(set)
    ))
}

fn status_defects(
    tx: &crate::http_transaction::HttpTransaction,
    resp: &lint_http_core::http_transaction::ResponseInfo,
    requested: Option<&(String, &str)>,
    ctx: &crate::rules::RuleContext<'_>,
) -> Vec<Violation> {
    let mut out = Vec::new();
    let has_range_request = tx.request.headers.get("range").is_some();
    let method = tx.request.method.as_str();

    // A `Range` is a range request only where range handling is defined, and
    // RFC 9110 defines it for GET alone: on any other method the server is to
    // ignore the field, so a 206 or 416 answering one answered a request that,
    // for that method, is not there. Compared exactly, because the method token
    // is case-sensitive and `get` defines no range handling either. A method
    // another document gives range handling would be declined here, and none
    // the tree cites does.
    // cite(RFC 9110 § 14.2): "A server MUST ignore a Range header field received with a request method that is unrecognized or for which range handling is not defined."
    // cite(RFC 9110 § 14.2): "For this specification, GET is the only method for which range handling is defined."
    let ignored_range = has_range_request && method != "GET";
    let why = |status: &str, no_range: &str| {
        if ignored_range {
            format!(
                "{status} answers a {method} request's Range, which RFC 9110 \u{a7}14.2 has a \
                 server ignore: GET is the only method range handling is defined for"
            )
        } else {
            no_range.to_string()
        }
    };

    // A 206 is *defined* as the answer to a range request, so one returned to a
    // request that asked for no range contradicts its own status code -- the
    // status is the defect and neither range field is, which is why the id is
    // the status code's.
    if resp.status == 206 && (!has_range_request || ignored_range) {
        out.push(ctx.report_with(
            &STATUS_206_UNSOLICITED,
            why(
                "206 Partial Content",
                "206 Partial Content response received but request did not include a Range header; \
             RFC 9110 \u{a7}15.3.7 defines 206 as the answer to a range request",
            ),
        ));
    }

    // A part, or a rejection, in a unit the request did not ask in. A server
    // that understood the unit asked would answer in it, so one answering in
    // another does not, and § 14.2 has an origin ignore such a Range and send
    // the whole: the 206 or 416 answers a range request that was not made.
    // Unit names compare case-insensitively (the reader lowercases both).
    // cite(RFC 9110 § 14.2): "An origin server MUST ignore a Range header field that contains a range unit it does not understand."
    if matches!(resp.status, 206 | 416) && has_range_request && !ignored_range {
        if let Some(((asked, set), answered)) = requested.zip(
            content_range_as_written(&resp.headers)
                .and_then(|cr| crate::helpers::content_range::parse_content_range(&cr).ok()),
        ) {
            if answered.unit() != asked {
                let (entry, status, what) = if resp.status == 206 {
                    (
                        &STATUS_206_UNSOLICITED,
                        "206 Partial Content",
                        "sends a part",
                    )
                } else {
                    (
                        &STATUS_416_UNSOLICITED,
                        "416 Range Not Satisfiable",
                        "rejects the range",
                    )
                };
                out.push(ctx.report_with(
                    entry,
                    format!(
                        "{status} answers 'Range: {}={}' and {what} in '{}', another unit: a \
                         server answering in another unit does not understand the one asked, \
                         and RFC 9110 \u{a7}14.2 has an origin server ignore a Range whose unit \
                         it does not understand and send the whole representation",
                        crate::helpers::shown::shown_in_finding(asked),
                        crate::helpers::shown::shown_in_finding(crate::helpers::headers::trim_ows(
                            set
                        )),
                        crate::helpers::shown::shown_in_finding(answered.unit())
                    ),
                ));
            }
        }
    }

    // A range the request's `If-Range` had turned back into a request for the
    // whole. The condition is evaluated against the validator this `206`
    // carries, and only where that says "false"; a `416` is left alone, since
    // § 13.2.1 has a server ignore the precondition ahead of one.
    // cite(RFC 9110 § 13.2.1): "A server MUST ignore all received preconditions if its response to the same request without those conditions, prior to processing the request content, would have been a status code other than a 2xx (Successful) or 412 (Precondition Failed)."
    if resp.status == 206 && has_range_request && !ignored_range {
        if let Some(message) = if_range_found_false(&tx.request.headers, resp) {
            out.push(ctx.report_with(&IF_RANGE_IGNORED, message));
        }
        if let Some(message) = unsatisfiable_range_set(requested, resp) {
            out.push(ctx.report_with(&STATUS_416_MISSING, message));
        }
    }

    // One requested range may not be answered with a multipart response at all.
    // The count is exact rather than a guess: a range-set is a `#`-list, whose
    // separator is the comma, and no range-spec may contain one. Empty elements
    // are not elements, so the shared list splitter is the one that counts them
    // -- and a `Range` this rule could not split into a specifier leaves
    // `requested` empty, which reports nothing.
    // cite(RFC 9110 § 5.6.1.2): "Empty elements do not contribute to the count of elements present."
    if let Some((unit, set)) = requested.filter(|(_, set)| {
        resp.status == 206
            && response_is_multipart_byteranges(&resp.headers)
            && crate::helpers::list::list_members(set).count() == 1
    }) {
        // The section's own reason is the cost: the client asked for one part,
        // and may not read the multipart form at all.
        out.push(ctx.report_with(
            &STATUS_206_MULTIPART_FORBIDDEN,
            format!(
                "206 Partial Content answers 'Range: {}={}', a request for a single range, with \
                 multipart/byteranges, which a client that asked for one part might not support: \
                 send the part alone, with its Content-Range",
                crate::helpers::shown::shown_in_finding(unit),
                crate::helpers::shown::shown_in_finding(crate::helpers::headers::trim_ows(set))
            ),
        ));
    }

    // The status names the request field it is about, the same way 206's
    // definition does, so a 416 to a request carrying no Range announces the
    // rejection of nothing -- the status code's own defect, and the entry beside
    // the 206 one.
    //
    // Unless the range is in the other field. A partial PUT names the range it is
    // writing in the request's own Content-Range, so a server answering "that
    // range is not satisfiable" has something to be about even with no Range
    // field in sight. § 14.5 leaves that whole exchange to private agreement
    // between the two parties, which means there is no sentence here to measure
    // it against -- and a rule that reported it would be supplying one. The 206
    // side above keeps its finding: nothing in § 14.5 gives a response to a PUT
    // an enclosed part to describe, which is the only thing a 206 says.
    // cite(RFC 9110 § 14.5): "Some origin servers support PUT of a partial representation when the user agent sends a Content-Range header field (Section 14.4) in the request, though such support is inconsistent and depends on private agreements with user agents."
    if resp.status == 416
        && (!has_range_request || ignored_range)
        && tx.request.headers.get("content-range").is_none()
    {
        out.push(ctx.report_with(
            &STATUS_416_UNSOLICITED,
            why(
                "416 Range Not Satisfiable",
                "416 Range Not Satisfiable response sent to a request with no Range header; \
                 RFC 9110 \u{a7}15.5.17 defines 416 as the rejection of the ranges in the \
                 request's Range field",
            ),
        ));
    }

    out
}

/// The request's `If-Range`, evaluated as § 13.1.5 has the recipient evaluate
/// it, against the validator of the response that answered it — `Some` with
/// the sentence to report when the condition is false, `None` when it is true
/// or when nothing here can say.
///
/// **Only a false that the two messages prove.** The field is a singleton,
/// and a request writing it twice, or a response writing its validator twice,
/// leaves no one value to compare; a tag either message wrote that is no
/// `entity-tag`, or a date that is no `HTTP-date`, is that field's own finding
/// and not a condition anyone evaluated. A date that matches is not read as
/// true either: step 1 also asks that the date be a strong validator, which
/// is the origin's knowledge of its own clock, so a match is silence and only
/// a mismatch is a finding. The match is of the instants the two dates name,
/// so two spellings of one instant are not reported as differing.
///
/// **The tag is read in either field section.** § 8.8.3 lets a sender write
/// `ETag` after the content, and the tag is the one the server evaluated the
/// condition against wherever it wrote it; this reading stands in for that
/// server and not for a cache, which may discard a trailer section. A tag in
/// both sections is two field lines of a singleton, and leaves no one value.
// cite(RFC 9110 § 13.1.5): "A valid entity-tag can be distinguished from a valid HTTP-date by examining the first three characters for a DQUOTE."
// cite(RFC 9110 § 13.1.5): "If the entity-tag validator provided exactly matches the ETag field value for the selected representation using the strong comparison function (Section 8.8.3.2), the condition is true."
// cite(RFC 9110 § 8.8.3.2): "two entity tags are equivalent if both are not weak and their opaque-tags match character-by-character."
// cite(RFC 9110 § 13.1.5): "If the HTTP-date validator provided exactly matches the Last-Modified field value for the selected representation, the condition is true."
// cite(RFC 9110 § 8.8.3): "A sender MAY send the ETag field in a trailer section"
fn if_range_found_false(
    request: &hyper::HeaderMap,
    resp: &lint_http_core::http_transaction::ResponseInfo,
) -> Option<String> {
    use crate::helpers::headers::{field_lines_as_written, trim_ows};
    use crate::helpers::shown::shown_in_finding;
    use crate::helpers::validator::check_entity_tag;

    let only = |lines: Vec<String>| -> Option<String> {
        match lines.as_slice() {
            [line] => Some(trim_ows(line).to_string()),
            _ => None,
        }
    };
    let asked = only(field_lines_as_written(request, "if-range"))?;
    if asked.chars().take(3).any(|c| c == '"') {
        check_entity_tag(&asked).ok()?;
        let current = only(
            crate::helpers::headers::response_field_sections(resp)
                .flat_map(|(_, section)| field_lines_as_written(section, "etag"))
                .collect(),
        )?;
        check_entity_tag(&current).ok()?;
        let weak = asked.starts_with("W/") || current.starts_with("W/");
        if !weak && asked == current {
            return None;
        }
        let why = if weak {
            "the two are compared by the strong function, which a weak tag never satisfies"
        } else {
            "the two tags differ"
        };
        // Where only a weak mark kept the tags apart, the weak comparison
        // still passes: the client's copy is one the tag promises equivalent,
        // not one it says differs, so the octets may or may not line up.
        let joined = if crate::helpers::validator::normalize_etag(&asked)
            == crate::helpers::validator::normalize_etag(&current)
        {
            "a copy the tag promises only equivalent to this one, not the same octets"
        } else {
            "a copy of another"
        };
        return Some(format!(
            "206 Partial Content sends a range although the request's If-Range {} does not \
             match this response's ETag {} ({why}); RFC 9110 \u{a7}13.1.5 has the recipient \
             ignore the Range when the condition is false and send the whole representation, \
             so the client joins this part to {joined}",
            shown_in_finding(&asked),
            shown_in_finding(&current)
        ));
    }
    let asked_at = crate::http_date::parse_http_date_to_datetime(&asked).ok()?;
    let current = only(field_lines_as_written(&resp.headers, "last-modified"))?;
    let current_at = crate::http_date::parse_http_date_to_datetime(&current).ok()?;
    if asked_at == current_at {
        return None;
    }
    Some(format!(
        "206 Partial Content sends a range although the request's If-Range date '{}' is not \
         this response's Last-Modified '{}'; RFC 9110 \u{a7}13.1.5 matches a date only \
         exactly, has the recipient ignore the Range when the condition is false and send the \
         whole representation, so the client joins this part to a copy of another",
        shown_in_finding(&asked),
        shown_in_finding(&current)
    ))
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &RangeAndContentRangeConsistent;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// Every shape `Content-Range` can fail in reaches a finding through the
    /// rule and not only through its reader, one row per entry: the reader's
    /// own tests say which defect it returns, and these say the rule reports it.
    #[rstest]
    #[case(b"", "content_range_empty")]
    #[case(b"bytes 0/10", "content_range_incl_range_malformed")]
    #[case(
        b"bytes 0-10/9999999999999999999999999999999999999999",
        "content_range_numeral_invalid"
    )]
    #[case(b"bytes", "content_range_spec_missing")]
    #[case(b"bytes  0-9/10", "content_range_spec_whitespace_forbidden")]
    #[case(b"bytes **/10", "content_range_unsatisfied_range_malformed")]
    fn each_content_range_defect_is_reported_by_the_rule(#[case] value: &[u8], #[case] id: &str) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(206, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_octet_pairs(&[("content-range", value)]);
        tx.request
            .headers
            .insert("range", "bytes=0-9".parse().unwrap());
        let found = crate::test_helpers::run_rule_all(
            &RangeAndContentRangeConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        let drawn: Vec<&str> = found.iter().map(|v| v.violation.as_ref()).collect();
        assert!(
            drawn.contains(&id),
            "{:?} drew {drawn:?}, not {id}",
            String::from_utf8_lossy(value)
        );
    }

    /// The rule's config with an explicit `units` list. `["bytes"]` is what
    /// `config_example.toml` ships; a test wanting another unit says so.
    fn cfg_with_units(units: &[&str]) -> crate::config::Config {
        let mut cfg = crate::config::Config::default();
        let mut t = toml::map::Map::new();
        t.insert("enabled".into(), toml::Value::Boolean(true));
        t.insert(
            "units".into(),
            toml::Value::Array(
                units
                    .iter()
                    .map(|s| toml::Value::String(s.to_string()))
                    .collect(),
            ),
        );
        cfg.rules.insert(
            "range_and_content_range_consistent".into(),
            toml::Value::Table(t),
        );
        cfg
    }

    #[rstest]
    fn valid_206_with_matching_length() {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            206,
            &[
                ("content-range", "bytes 0-499/1234"),
                ("content-length", "500"),
            ],
        );
        // add Range header to request to make 206 valid
        let mut tx = tx;
        tx.request
            .headers
            .insert("range", "bytes=0-499".parse().unwrap());

        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_none());
    }

    /// The count is `last - first + 1`, and for a range from 0 to the widest
    /// position the reader holds it is one past that integer. Summed, it
    /// wrapped to 0: `Content-Length: 0` agreed with 2^128 octets, and `5` was
    /// told the range was 0 long. The row below the widest fits, and the last
    /// two are a one-octet range either way.
    #[rstest]
    #[case(
        "bytes 0-340282366920938463463374607431768211455/*",
        "0",
        Some("340282366920938463463374607431768211456")
    )]
    #[case(
        "bytes 0-340282366920938463463374607431768211455/*",
        "5",
        Some("340282366920938463463374607431768211456")
    )]
    #[case(
        "bytes 1-340282366920938463463374607431768211455/*",
        "340282366920938463463374607431768211455",
        None
    )]
    #[case("bytes 0-0/1", "1", None)]
    #[case("bytes 0-0/1", "0", Some("1"))]
    fn a_range_count_is_compared_without_leaving_its_integer(
        #[case] content_range: &str,
        #[case] content_length: &str,
        #[case] counted: Option<&str>,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            206,
            &[
                ("content-range", content_range),
                ("content-length", content_length),
            ],
        );
        tx.request
            .headers
            .insert("range", "bytes=0-".parse().unwrap());
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &RangeAndContentRangeConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        )
        .into_iter()
        .filter(|v| v.violation == "content_range_length_conflicting")
        .collect();
        match counted {
            None => assert!(
                found.is_empty(),
                "{content_range} / {content_length}: {found:?}"
            ),
            Some(n) => {
                assert_eq!(
                    found.len(),
                    1,
                    "{content_range} / {content_length}: {found:?}"
                );
                assert!(
                    found[0]
                        .message
                        .contains(&format!("Content-Range length ({n})")),
                    "{}",
                    found[0].message
                );
            }
        }
    }

    #[rstest]
    fn test_206_missing_content_range_reports_violation() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(206, &[]);
        tx.request
            .headers
            .insert("range", "bytes=0-1".parse().unwrap());
        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_some());
        assert!(v
            .unwrap()
            .message
            .contains("missing Content-Range header, so a recipient holding its content has nothing saying which range"));
    }

    #[rstest]
    fn test_206_with_invalid_content_range_reports_violation() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            206,
            &[("content-range", "bytes 5-3/10")],
        );
        tx.request
            .headers
            .insert("range", "bytes=5-3".parse().unwrap());
        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_some());
    }

    #[rstest]
    fn test_206_without_range_in_request_reports_violation() {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            206,
            &[("content-range", "bytes 0-1/10")],
        );
        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_some());
        assert!(v
            .unwrap()
            .message
            .contains("request did not include a Range"));
    }

    #[rstest]
    fn content_length_mismatch_reports_violation() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            206,
            &[
                ("content-range", "bytes 0-499/1234"),
                ("content-length", "400"),
            ],
        );
        tx.request
            .headers
            .insert("range", "bytes=0-499".parse().unwrap());
        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("Content-Length"));
    }

    /// A 416 to a byte-range request. Every case here carries the `Range` the
    /// status code is about -- without it the request that provoked the 416 does
    /// not exist, and each of these would be reported for that instead, which is
    /// what the fixtures used to do while asserting something else.
    fn tx_416(
        range: &str,
        resp_headers: &[(&str, &str)],
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(416, resp_headers);
        tx.request.headers.insert("range", range.parse().unwrap());
        tx
    }

    #[rstest]
    fn test_416_requires_unsatisfiable_content_range() {
        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx_416("bytes=0-499", &[("content-range", "bytes */1234")]),
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_none(), "conforming 416 reported: {:?}", v);

        let v2 = crate::test_helpers::run_rule(
            &rule,
            &tx_416("bytes=0-499", &[("content-range", "bytes 0-0/1234")]),
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v2.unwrap().message.contains("'*/complete-length' form"));

        let v3 = crate::test_helpers::run_rule(
            &rule,
            &tx_416("bytes=0-499", &[]),
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert_eq!(
            v3.unwrap().message,
            "416 Range Not Satisfiable answers Range 'bytes=0-499' with no Content-Range, so the \
             client is told that its range set was refused and not how long the \
             representation now is; \u{a7}15.5.17 has the server name the current length: send \
             Content-Range: bytes */<length>"
        );
    }

    /// The SHOULD that asks for a Content-Range on a 416 is stated for a
    /// byte-range request, so a 416 to `pages=1-2` is not measured against it.
    #[rstest]
    fn missing_content_range_on_a_non_byte_range_416_is_not_reported() {
        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx_416("pages=1-2", &[]),
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_none(), "unlicensed 416 finding: {:?}", v);

        // ...but a form the status cannot mean is still reported, because the
        // server chose to send that field.
        let v2 = crate::test_helpers::run_rule(
            &rule,
            &tx_416("pages=1-2", &[("content-range", "pages 1-2/9")]),
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v2.is_some());
    }

    /// A partial PUT names its range in the request's own Content-Range, and
    /// § 14.5 leaves that exchange to private agreement -- so a 416 answering one
    /// is not measured against a sentence about the `Range` field. The response's
    /// Content-Range is still read: that field's meaning in a 416 is stated
    /// without conditions.
    #[rstest]
    fn a_416_answering_a_partial_put_is_not_reported_for_the_missing_range() {
        let rule = RangeAndContentRangeConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            416,
            &[("content-range", "bytes */47022")],
        );
        tx.request.method = "PUT".into();
        tx.request
            .headers
            .insert("content-range", "bytes 100-199/*".parse().unwrap());
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_none(), "partial PUT 416 reported: {v:?}");

        // ...and the form of what it did send is still judged.
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            416,
            &[("content-range", "bytes 100-199/47022")],
        );
        tx.request.method = "PUT".into();
        tx.request
            .headers
            .insert("content-range", "bytes 100-199/*".parse().unwrap());
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.unwrap().message.contains("'*/complete-length' form"));
    }

    /// § 14.2 defines range handling for GET alone and has a server ignore a
    /// `Range` on any other method, so a 206 or 416 answering one answered a
    /// range request that is not there. The partial-PUT exclusion still holds.
    #[rstest]
    #[case("POST", 206, &[], true)]
    #[case("HEAD", 206, &[], true)]
    #[case("get", 206, &[], true)]
    #[case("GET", 206, &[], false)]
    #[case("POST", 416, &[], true)]
    #[case("GET", 416, &[], false)]
    #[case("PUT", 416, &[("content-range", "bytes 100-199/*")], false)]
    fn a_range_on_a_method_without_range_handling_is_ignored(
        #[case] method: &str,
        #[case] status: u16,
        #[case] extra: &[(&str, &str)],
        #[case] reported: bool,
    ) {
        let content_range = if status == 206 {
            "bytes 0-1/10"
        } else {
            "bytes */10"
        };
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            status,
            &[("content-range", content_range)],
        );
        tx.request.method = method.into();
        let mut pairs = vec![("range", "bytes=0-1")];
        pairs.extend_from_slice(extra);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&pairs);
        let all = crate::test_helpers::run_rule_all(
            &RangeAndContentRangeConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        let id = if status == 206 {
            "status_206_unsolicited"
        } else {
            "status_416_unsolicited"
        };
        let found: Vec<_> = all.iter().filter(|v| v.violation == id).collect();
        assert_eq!(
            found.len(),
            usize::from(reported),
            "{method} -> {status}: {all:?}"
        );
        if let Some(v) = found.first() {
            assert!(
                v.message
                    .contains(&format!("answers a {method} request's Range")),
                "{v:?}"
            );
        }
    }

    /// § 13.1.5's recipient half, evaluated against the validator the answer
    /// itself carries: a stale tag, a weak tag on either side, and a date that
    /// is not the `Last-Modified` are false conditions answered with a range.
    /// Everything else is silence -- a true condition, the same instant in
    /// another spelling, nothing of the kind asked for to compare with, a value
    /// that is no validator, a field written twice, a `416` (§ 13.2.1 ignores
    /// the precondition ahead of it), the whole representation, and a `Range`
    /// on a method that has no range handling, which is another entry's.
    #[rstest]
    #[case::tag_differs("GET", 206, &[("if-range", "\"v0\"")], &[("etag", "\"v1\"")], true)]
    #[case::weak_asked("GET", 206, &[("if-range", "W/\"v1\"")], &[("etag", "W/\"v1\"")], true)]
    #[case::weak_current("GET", 206, &[("if-range", "\"v1\"")], &[("etag", "W/\"v1\"")], true)]
    #[case::date_differs("GET", 206, &[("if-range", "Sat, 26 Sep 2026 10:00:00 GMT")], &[("last-modified", "Sun, 27 Sep 2026 10:00:00 GMT")], true)]
    #[case::tag_matches("GET", 206, &[("if-range", "\"v1\"")], &[("etag", "\"v1\"")], false)]
    #[case::date_matches("GET", 206, &[("if-range", "Sun, 27 Sep 2026 10:00:00 GMT")], &[("last-modified", "Sun, 27 Sep 2026 10:00:00 GMT")], false)]
    #[case::date_matches_as_rfc850("GET", 206, &[("if-range", "Sunday, 27-Sep-26 10:00:00 GMT")], &[("last-modified", "Sun, 27 Sep 2026 10:00:00 GMT")], false)]
    #[case::no_validator("GET", 206, &[("if-range", "\"v0\"")], &[], false)]
    #[case::tag_against_a_date("GET", 206, &[("if-range", "\"v0\"")], &[("last-modified", "Sun, 27 Sep 2026 10:00:00 GMT")], false)]
    #[case::date_against_a_tag("GET", 206, &[("if-range", "Sat, 26 Sep 2026 10:00:00 GMT")], &[("etag", "\"v1\"")], false)]
    #[case::unquoted_current("GET", 206, &[("if-range", "\"v0\"")], &[("etag", "v1")], false)]
    #[case::unclosed_asked("GET", 206, &[("if-range", "\"v0")], &[("etag", "\"v1\"")], false)]
    #[case::asked_twice("GET", 206, &[("if-range", "\"v0\""), ("if-range", "\"v0\"")], &[("etag", "\"v1\"")], false)]
    #[case::answered_416("GET", 416, &[("if-range", "\"v0\"")], &[("etag", "\"v1\"")], false)]
    #[case::answered_200("GET", 200, &[("if-range", "\"v0\"")], &[("etag", "\"v1\"")], false)]
    #[case::tag_twice("GET", 206, &[("if-range", "\"v0\"")], &[("etag", "\"v1\""), ("etag", "\"v1\"")], false)]
    #[case::head("HEAD", 206, &[("if-range", "\"v0\"")], &[("etag", "\"v1\"")], false)]
    fn a_range_sent_where_if_range_was_false_is_reported(
        #[case] method: &str,
        #[case] status: u16,
        #[case] request: &[(&str, &str)],
        #[case] response: &[(&str, &str)],
        #[case] reported: bool,
    ) {
        let content_range = if status == 416 {
            "bytes */2"
        } else {
            "bytes 0-1/2"
        };
        let mut pairs = vec![("content-range", content_range)];
        pairs.extend_from_slice(response);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &pairs);
        tx.request.method = method.into();
        let mut asked = vec![("range", "bytes=0-1")];
        asked.extend_from_slice(request);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&asked);
        let all = crate::test_helpers::run_rule_all(
            &RangeAndContentRangeConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        let found: Vec<_> = all
            .iter()
            .filter(|v| v.violation == "if_range_ignored")
            .collect();
        assert_eq!(
            found.len(),
            usize::from(reported),
            "{request:?} -> {status} {response:?}: {all:?}"
        );
        // The sentence names both validators, as written.
        if let Some(v) = found.first() {
            for (_, value) in request.iter().chain(response) {
                assert!(v.message.contains(value), "{value} not in {:?}", v.message);
            }
        }
    }

    /// A part or a rejection in a unit the request did not ask in answers a
    /// range request that was not made, since a server that understood the
    /// unit would answer in it. Unit names compare case-insensitively, and a
    /// 416 with no Content-Range names no unit.
    #[rstest]
    #[case::part_in_bytes(
        "items=0-9",
        206,
        Some("bytes 0-9/100"),
        Some("status_206_unsolicited")
    )]
    #[case::rejection_in_bytes(
        "items=0-9",
        416,
        Some("bytes */100"),
        Some("status_416_unsolicited")
    )]
    #[case::bytes_asked_in_items(
        "bytes=0-9",
        206,
        Some("items 0-9/100"),
        Some("status_206_unsolicited")
    )]
    #[case::unit_in_capitals("bytes=0-9", 206, Some("Bytes 0-9/100"), None)]
    #[case::asked_in_capitals("Bytes=0-9", 206, Some("bytes 0-9/100"), None)]
    #[case::same_unit("items=0-9", 206, Some("items 0-9/100"), None)]
    #[case::rejection_naming_none("items=0-9", 416, None, None)]
    fn a_range_answered_in_another_unit_was_not_asked_for(
        #[case] range: &str,
        #[case] status: u16,
        #[case] content_range: Option<&str>,
        #[case] reported: Option<&str>,
    ) {
        let mut pairs = vec![];
        if let Some(cr) = content_range {
            pairs.push(("content-range", cr));
        }
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &pairs);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("range", range)]);
        let all = crate::test_helpers::run_rule_all(
            &RangeAndContentRangeConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes", "items"]),
        );
        let found: Vec<_> = all
            .iter()
            .filter(|v| {
                matches!(
                    v.violation.as_str(),
                    "status_206_unsolicited" | "status_416_unsolicited"
                )
            })
            .collect();
        match reported {
            Some(id) => {
                assert_eq!(found.len(), 1, "{all:?}");
                assert_eq!(found[0].violation, id);
                assert!(
                    found[0].message.contains("another unit"),
                    "{}",
                    found[0].message
                );
            }
            None => assert!(found.is_empty(), "{all:?}"),
        }
    }

    /// The cost names what the client's copy is: another representation where
    /// the opaque-tags differ, and only an equivalent one where a weak mark is
    /// all that kept two equal opaque-tags apart.
    #[rstest]
    #[case::tags_differ("\"v0\"", "\"v1\"", "a copy of another")]
    #[case::weak_on_both_differ("W/\"v0\"", "W/\"v1\"", "a copy of another")]
    #[case::weak_asked_same("W/\"v1\"", "\"v1\"", "promises only equivalent")]
    #[case::weak_current_same("\"v1\"", "W/\"v1\"", "promises only equivalent")]
    #[case::weak_on_both_same("W/\"v1\"", "W/\"v1\"", "promises only equivalent")]
    fn the_cost_says_what_the_copy_is(
        #[case] asked: &str,
        #[case] current: &str,
        #[case] cost: &str,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            206,
            &[("content-range", "bytes 0-1/2"), ("etag", current)],
        );
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("range", "bytes=0-1"),
            ("if-range", asked),
        ]);
        let all = crate::test_helpers::run_rule_all(
            &RangeAndContentRangeConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        let found: Vec<_> = all
            .iter()
            .filter(|v| v.violation == "if_range_ignored")
            .collect();
        assert_eq!(found.len(), 1, "{all:?}");
        assert!(found[0].message.contains(cost), "{:?}", found[0].message);
    }

    /// § 8.8.3 lets the tag follow the content, and it is still the tag the
    /// server evaluated the condition against. Written in both sections it is
    /// a singleton written twice, and no one value is compared.
    #[rstest]
    #[case::trailer_only(&[], true)]
    #[case::both_sections(&[("etag", "\"v1\"")], false)]
    fn a_tag_sent_after_the_content_is_the_one_compared(
        #[case] header: &[(&str, &str)],
        #[case] reported: bool,
    ) {
        let mut pairs = vec![("content-range", "bytes 0-1/2")];
        pairs.extend_from_slice(header);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(206, &pairs);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("range", "bytes=0-1"),
            ("if-range", "\"v0\""),
        ]);
        tx.response.as_mut().unwrap().trailers = Some(
            crate::test_helpers::make_headers_from_pairs(&[("etag", "\"v1\"")]),
        );
        let all = crate::test_helpers::run_rule_all(
            &RangeAndContentRangeConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        let found = all
            .iter()
            .filter(|v| v.violation == "if_range_ignored")
            .count();
        assert_eq!(found, usize::from(reported), "{all:?}");
    }

    /// A 416 answers a Range request. Without one there is no rejected range set
    /// for the status code to be about.
    #[rstest]
    fn a_416_without_a_request_range_is_reported() {
        let rule = RangeAndContentRangeConsistent;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            416,
            &[("content-range", "bytes */1234")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.unwrap().message.contains("no Range header"));
    }

    #[rstest]
    fn test_206_with_unsatisfiable_content_range_reports_violation() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            206,
            &[("content-range", "bytes */1234")],
        );
        tx.request
            .headers
            .insert("range", "bytes=0-1".parse().unwrap());
        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("unsatisfied-range form"));
    }

    /// A Content-Length that does not parse leaves no number to compare against
    /// the range, and the field's syntax belongs to `content_length_valid`.
    /// This rule used to report it too, in the owner's own words.
    #[rstest]
    fn malformed_content_length_is_left_to_its_owner() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            206,
            &[("content-range", "bytes 0-1/10"), ("content-length", "abc")],
        );
        tx.request
            .headers
            .insert("range", "bytes=0-1".parse().unwrap());
        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(
            v.is_none(),
            "reported a field this rule does not own: {v:?}"
        );

        let owner = crate::rules::content_length_valid::ContentLengthValid;
        let found = crate::test_helpers::run_rule(
            &owner,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                crate::rules::RuleMeta::id(&owner),
            ]),
        );
        assert!(
            found.is_some(),
            "the owner must report what this rule declines"
        );
    }

    /// `Content-Length: 500, 500` is one value, 500, by § 6.3. The private
    /// `parse::<u128>()` this rule used to run rejected it -- a conforming 206
    /// reported twice, once for a length that was never wrong.
    #[rstest]
    fn comma_list_content_length_is_read_as_its_single_value() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            206,
            &[
                ("content-range", "bytes 0-499/1234"),
                ("content-length", "500, 500"),
            ],
        );
        tx.request
            .headers
            .insert("range", "bytes=0-499".parse().unwrap());
        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_none(), "conforming Content-Length reported: {v:?}");
    }

    /// An example here is a whole transaction: a request block, a blank line,
    /// then a response block. Both blocks go through this one function, and each
    /// is checked to be the shape it claims -- a request block whose first line
    /// is a status line, or field lines that are not field lines, would put an
    /// example's headers where the rule cannot see them, and a `NonCompliant`
    /// example would then satisfy the guard below by being invisible to it.
    fn transaction_from_example(snippet: &str) -> crate::http_transaction::HttpTransaction {
        fn field_lines<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<(&'a str, &'a str)> {
            lines
                .filter(|l| !l.trim().is_empty() && !l.starts_with('#') && !l.starts_with("..."))
                .map(|l| {
                    l.split_once(": ")
                        .unwrap_or_else(|| panic!("not a field line: {l:?}"))
                })
                .collect()
        }

        let mut blocks = snippet.split("\n\n");
        let request_block = blocks.next().expect("an example has a request block");
        let mut request_lines = request_block.lines();
        let request_line = request_lines
            .next()
            .expect("a request block has a start line");
        assert!(
            !request_line.starts_with("HTTP/"),
            "response-shaped request block: {request_line:?}"
        );

        let mut tx = crate::test_helpers::make_test_transaction();
        // The method decides whether a `Range` is a range request at all.
        tx.request.method = request_line
            .split(' ')
            .next()
            .expect("a request line has a method")
            .to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&field_lines(request_lines));

        let response_block = blocks.next().expect("an example has a response block");
        let mut response_lines = response_block.lines();
        let status_line = response_lines
            .next()
            .expect("a response block has a status line");
        assert!(
            status_line.starts_with("HTTP/"),
            "not a status line: {status_line:?}"
        );
        let status: u16 = status_line
            .split(' ')
            .nth(1)
            .unwrap_or_else(|| panic!("no status code in {status_line:?}"))
            .parse()
            .unwrap_or_else(|e| panic!("bad status code in {status_line:?}: {e}"));

        tx.response = Some(crate::http_transaction::ResponseInfo {
            status,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&field_lines(response_lines)),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        tx
    }

    /// Nothing runs a rule's published examples through the rule, so a
    /// `Compliant` example it rejects (or a `NonCompliant` one it accepts) ships
    /// to the docs unnoticed.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = RangeAndContentRangeConsistent;
        let cfg = crate::test_helpers::make_shipped_config(&rule);

        let mut saw_a_finding = false;
        for ex in rule.examples() {
            let tx = transaction_from_example(ex.snippet);
            let found = crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            );
            match ex.compliance {
                Compliance::Compliant => assert!(
                    found.is_none(),
                    "rule reports its Compliant example {:?}: {found:?}",
                    ex.snippet
                ),
                Compliance::NonCompliant => {
                    found.unwrap_or_else(|| {
                        panic!("rule accepts its NonCompliant example {:?}", ex.snippet)
                    });
                    saw_a_finding = true;
                }
            }
        }
        assert!(saw_a_finding, "no published example produced a finding");
    }

    /// The examples publish two field values this rule does not own: a
    /// `Content-Type` with a boundary parameter, and a `Content-Length`. A rule
    /// cannot see a defect in a value it never judges, so the owners are asked.
    #[test]
    fn published_values_satisfy_the_rules_that_own_them() {
        use crate::rules::content_length_valid::ContentLengthValid;
        use crate::rules::multipart_boundary_syntax::MultipartBoundarySyntax;
        use crate::rules::{Compliance, RuleMeta as _};

        for ex in RangeAndContentRangeConsistent.examples() {
            if ex.compliance != Compliance::Compliant {
                continue;
            }
            let tx = transaction_from_example(ex.snippet);
            let history = crate::transaction_history::TransactionHistory::empty();

            let boundary = MultipartBoundarySyntax;
            let found = crate::test_helpers::run_rule(
                &boundary,
                &tx,
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[boundary.id()]),
            );
            assert!(
                found.is_none(),
                "a Compliant example publishes a media type its owner rejects {:?}: {found:?}",
                ex.snippet
            );

            let length = ContentLengthValid;
            let found = crate::test_helpers::run_rule(
                &length,
                &tx,
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[length.id()]),
            );
            assert!(
                found.is_none(),
                "a Compliant example publishes a length its owner rejects {:?}: {found:?}",
                ex.snippet
            );
        }
    }

    #[test]
    fn needs_a_response_because_every_finding_is_about_one() {
        let rule = RangeAndContentRangeConsistent;
        assert!(rule.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        crate::rules::validate_rules(&cfg_with_units(&["bytes"]))?;
        Ok(())
    }

    fn tx_206_with_unit(cr: &str, range: &str) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            206,
            &[("content-range", cr), ("content-length", "2")],
        );
        tx.request.headers.insert("range", range.parse().unwrap());
        tx
    }

    /// A unit outside the configured list is legal and unmodelled, not invalid.
    /// `items 0-1/3` describes 2 items; `content-length: 2` is 2 octets, and the
    /// agreement between those numbers is a coincidence we must not read.
    #[rstest]
    fn unconfigured_unit_is_not_reported() {
        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx_206_with_unit("items 0-1/3", "items=0-1"),
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_none(), "legal unmodelled unit reported: {:?}", v);
    }

    /// ...and the same traffic is checked once the unit is configured, which is
    /// what shows the skip is the config's doing and not a blanket exemption.
    #[rstest]
    fn configured_unit_is_checked() {
        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx_206_with_unit("items 0-5/9", "items=0-5"),
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes", "items"]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("does not match"));
    }

    /// A 206 that carries its parts as `multipart/byteranges` sends each
    /// Content-Range inside a body part, and § 15.3.7.2 forbids one here. The
    /// rule used to require one of every 206, so this conforming response was
    /// reported for obeying a MUST NOT.
    #[rstest]
    fn multipart_206_without_top_level_content_range_is_accepted() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            206,
            &[
                ("content-type", "multipart/byteranges; boundary=SEP"),
                ("content-length", "1741"),
            ],
        );
        tx.request
            .headers
            .insert("range", "bytes=500-999,7000-7999".parse().unwrap());
        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_none(), "conforming multipart 206 reported: {:?}", v);
    }

    /// ...and the same message with the field present is the violation, which
    /// nothing in this rule used to be able to say.
    #[rstest]
    fn multipart_206_with_top_level_content_range_is_reported() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            206,
            &[
                ("content-type", "Multipart/ByteRanges; boundary=SEP"),
                ("content-range", "bytes 500-999/8000"),
            ],
        );
        tx.request
            .headers
            .insert("range", "bytes=500-999,7000-7999".parse().unwrap());
        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_some());
        assert!(v
            .unwrap()
            .message
            .contains("must not carry a Content-Range"));
    }

    /// A field line holding an octet above %x7F is read as written. A
    /// `Content-Type` parameter may carry one as `obs-text` in a quoted-string,
    /// and the response is multipart/byteranges all the same; a `Content-Range`
    /// holding one is present and malformed. Both used to be read as absent, so
    /// each drew `content_range_missing`.
    #[rstest]
    #[case::multipart(206, "bytes=0-1,5-6", "content-type", b"multipart/byteranges; boundary=SEP; x=\"caf\xE9\"".as_slice(), None)]
    #[case::multipart_one_range(206, "bytes=0-1", "content-type", b"multipart/byteranges; boundary=SEP; x=\"caf\xE9\"".as_slice(), Some("status_206_multipart_forbidden"))]
    #[case::single_part(206, "bytes=0-9", "content-range", b"bytes 0-9/1\xE9".as_slice(), Some("content_range_numeral_malformed"))]
    #[case::not_satisfiable(416, "bytes=50-60", "content-range", b"bytes */1\xE9".as_slice(), Some("content_range_numeral_malformed"))]
    #[case::trailing_nbsp(206, "bytes=0-9", "content-range", b"bytes 0-9/10\xA0".as_slice(), Some("content_range_numeral_malformed"))]
    #[case::leading_nel(206, "bytes=0-9", "content-range", b"\x85bytes 0-9/10".as_slice(), Some("content_range_unit_malformed"))]
    fn a_latin1_octet_is_not_an_absent_field(
        #[case] status: u16,
        #[case] range: &str,
        #[case] name: &str,
        #[case] value: &[u8],
        #[case] expected: Option<&str>,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        tx.response.as_mut().unwrap().headers.insert(
            hyper::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            hyper::header::HeaderValue::from_bytes(value).expect("obs-text is a field value"),
        );
        tx.request.headers.insert("range", range.parse().unwrap());
        let v = crate::test_helpers::run_rule(
            &RangeAndContentRangeConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert_eq!(v.as_ref().map(|v| v.violation.as_str()), expected, "{v:?}");
    }

    /// A client that asked for one range might not be able to read a multipart
    /// response, so the server may not send one.
    #[rstest]
    fn multipart_206_to_single_range_request_is_reported() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            206,
            &[("content-type", "multipart/byteranges; boundary=SEP")],
        );
        tx.request
            .headers
            .insert("range", "bytes=0-499".parse().unwrap());
        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("single range"));
    }

    /// An empty list element is not an element, so `bytes=0-499,` asked for one
    /// range and is reported as one -- the malformed value itself is
    /// `range_header_syntax`'s finding, not this rule's.
    #[rstest]
    fn empty_range_list_element_does_not_inflate_the_count() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            206,
            &[("content-type", "multipart/byteranges; boundary=SEP")],
        );
        tx.request
            .headers
            .insert("range", "bytes=0-499,".parse().unwrap());
        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("single range"));
    }

    /// A 206 with no Range in the request is reported whatever its
    /// Content-Range says -- the check used to be reachable only through a
    /// well-formed satisfied one.
    #[rstest]
    fn missing_request_range_is_reported_whatever_the_content_range_says() {
        let rule = RangeAndContentRangeConsistent;
        for headers in [
            vec![("content-range", "bytes */1234")],
            vec![("content-range", "bytes 5-3/10")],
            vec![("content-type", "multipart/byteranges; boundary=SEP")],
        ] {
            let tx = crate::test_helpers::make_test_transaction_with_response(206, &headers);
            let v = crate::test_helpers::run_rule_all(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg_with_units(&["bytes"]),
            );
            assert!(
                v.iter()
                    .any(|f| f.message.contains("request did not include a Range")),
                "a 206 to a request with no Range is reported: {v:?}"
            );
        }
    }

    /// The status finding and the field's are about different subjects, so
    /// neither stands in for the other. Each row is a value the client has to
    /// read to know what it was handed, on a status the request contradicts.
    #[rstest]
    #[case("bytes 42-1233/1000", "content_range_complete_length_conflicting")]
    #[case("bytes 5-3/10", "content_range_positions_conflicting")]
    #[case("bytes 0-499", "content_range_slash_missing")]
    #[case("bytes 0-x/10", "content_range_numeral_malformed")]
    #[case("bytes */1234", "content_range_form_invalid")]
    fn an_unsolicited_206_still_has_its_content_range_read(
        #[case] value: &str,
        #[case] drawn: &str,
    ) {
        let rule = RangeAndContentRangeConsistent;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            206,
            &[("content-range", value)],
        );
        let v = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(
            v.iter().any(|f| f.violation == "status_206_unsolicited"),
            "the status is still reported: {v:?}"
        );
        assert!(
            v.iter().any(|f| f.violation == drawn),
            "the value is read beside the status, not instead of it: {v:?}"
        );
        assert_eq!(v.len(), 2, "{v:?}");
    }

    /// The 416 half of the same separation, and the value that provoked it: a
    /// `complete-length` that derives from no numeral.
    #[rstest]
    fn an_unsolicited_416_still_has_its_content_range_read() {
        let rule = RangeAndContentRangeConsistent;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            416,
            &[("content-range", "bytes */-1")],
        );
        let v = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert_eq!(v.len(), 2, "{v:?}");
        assert!(
            v.iter().any(|f| f.violation == "status_416_unsolicited"),
            "{v:?}"
        );
        assert!(
            v.iter()
                .any(|f| f.violation == "content_range_numeral_malformed"),
            "{v:?}"
        );
    }

    /// A multipart 206 answering a request for one range, carrying the field
    /// § 15.3.7.2 forbids in its header section: the placement is one defect and
    /// the status's suitability another, and reporting the first used to end the
    /// message.
    #[rstest]
    fn a_multipart_206_reports_the_field_and_the_status_it_answers_with() {
        let rule = RangeAndContentRangeConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            206,
            &[
                ("content-type", "multipart/byteranges; boundary=SEP"),
                ("content-range", "bytes 0-499/1234"),
            ],
        );
        tx.request
            .headers
            .insert("range", "bytes=0-499".parse().unwrap());
        let v = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert_eq!(v.len(), 2, "{v:?}");
        assert!(
            v.iter()
                .any(|f| f.violation == "status_206_multipart_forbidden"),
            "{v:?}"
        );
        assert!(
            v.iter().any(|f| f.violation == "content_range_forbidden"),
            "{v:?}"
        );
    }

    /// The partial-PUT exception survives the move: § 14.5 leaves that exchange
    /// to private agreement, so a 416 whose request named its range in its own
    /// `Content-Range` reports neither the status nor a field it did send.
    #[rstest]
    fn a_partial_put_416_reports_neither_half() {
        let rule = RangeAndContentRangeConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            416,
            &[("content-range", "bytes */1234")],
        );
        tx.request
            .headers
            .insert("content-range", "bytes 0-499/1234".parse().unwrap());
        let v = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_empty(), "{v:?}");
    }

    /// A malformed unit is still a malformed Content-Range.
    #[rstest]
    fn non_token_unit_is_reported() {
        let rule = RangeAndContentRangeConsistent;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx_206_with_unit("by(tes 0-1/3", "bytes=0-1"),
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes"]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("invalid range-unit"));
    }

    /// § 14.1.2's satisfiability, read against the complete length the 206
    /// states: a set is satisfiable when any member is, a zero suffix never is,
    /// and a length of `*`, an invalid set or another unit is declined.
    #[rstest]
    #[case("bytes=5-9", "bytes 0-1/2", true)]
    #[case("bytes=-0", "bytes 0-1/2", true)]
    #[case("bytes=2-, 7-9", "bytes 0-1/2", true)]
    #[case("bytes=5-9, 0-0", "bytes 0-0/2", false)]
    #[case("bytes=-1", "bytes 1-1/2", false)]
    #[case("bytes=1-", "bytes 1-1/2", false)]
    #[case("bytes=5-9", "bytes 0-1/*", false)]
    // A first-pos wider than any integer is past every length.
    #[case(
        "bytes=99999999999999999999999999999999999999999-",
        "bytes 0-1/2",
        true
    )]
    #[case("bytes=9-5", "bytes 0-1/2", false)]
    #[case("items=5-9", "bytes 0-1/2", false)]
    // A zero suffix is unsatisfiable at every length, so a Content-Range that
    // states none, or names no range, does not decline it.
    #[case("bytes=-0", "bytes 4884-4883/4884", true)]
    #[case("bytes=-0", "bytes 0-1/*", true)]
    #[case("bytes=-0, -0", "", true)]
    #[case("bytes=-0, 7-9", "bytes 0-1/*", false)]
    fn a_206_answering_an_unsatisfiable_set_owes_a_416(
        #[case] range: &str,
        #[case] content_range: &str,
        #[case] reported: bool,
    ) {
        let headers: Vec<(&str, &str)> =
            [("content-range", content_range), ("content-length", "2")]
                .into_iter()
                .filter(|(_, v)| !v.is_empty())
                .collect();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(206, &headers);
        tx.request.headers.insert("range", range.parse().unwrap());
        let found = crate::test_helpers::run_rule_all(
            &RangeAndContentRangeConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg_with_units(&["bytes", "items"]),
        )
        .into_iter()
        .filter(|v| v.violation == "status_416_missing")
        .count();
        assert_eq!(found, usize::from(reported), "{range} / {content_range}");
    }
}
