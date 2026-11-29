// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::method::{
    METHOD_HEAD_CONFLICTING, METHOD_HEAD_CONTENT_LENGTH_AMBIGUOUS,
    METHOD_HEAD_CONTENT_LENGTH_CONFLICTING, RFC_9110_8_6, RFC_9110_9_3_2,
};
use crate::violations::ViolationDef;

/// Two entries, because the section asks for two different things. § 9.3.2
/// advises which fields a `HEAD` response carries; § 8.6 requires what one of
/// those fields, once carried, says. A single entry gave the second the first
/// one's modal.
static DECLARED: &[&ViolationDef] = &[
    &METHOD_HEAD_CONFLICTING,
    &METHOD_HEAD_CONTENT_LENGTH_CONFLICTING,
    &METHOD_HEAD_CONTENT_LENGTH_AMBIGUOUS,
];

/// Whether a difference in *presence* of this field between the two responses
/// is licensed, in either direction.
///
/// § 9.3.2 excuses omission by naming a class rather than a set of fields, and
/// the class is one no message answers: nothing on the wire says whether a
/// value was determined while the content was being generated. What can be
/// recognised is the fields a specification names as belonging to it — and the
/// section names two, of which `Vary` is the one still reaching this comparison
/// (`Content-Length` and `Transfer-Encoding` are answered above by the
/// documents that define them).
///
// cite(RFC 9110 § 9.3.2): "However, a server MAY omit header fields for which a value is determined only while generating the content."
// cite(RFC 9110 § 9.3.2): "Such a response to GET might contain Content-Length and Vary fields, for example, that are not generated within a HEAD response."
///
/// **`ETag` is the third**, named one section over. § 8.8.1 makes a hash of
/// the representation data a sufficient entity tag "if the data is available
/// prior to the response header fields being sent", which for a HEAD that
/// generates no content it is not, so a server computing its tag that way
/// determines it only while generating the content. Django's conditional-GET
/// middleware skips HEAD for that reason. The tag's *value*, where both
/// responses carry one, is still read: a different one says the representation
/// changed and ends the comparison (`selected_representation_changed`).
// cite(RFC 9110 § 8.8.1): "A collision-resistant hash function applied to the representation data is also sufficient if the data is available prior to the response header fields being sent and the digest does not need to be recalculated every time a validation request is received."
///
/// The permission runs in both directions here, which the MAY on its own does
/// not say: it excuses the HEAD response for omitting a field, not for carrying
/// one the GET lacked. The other direction is licensed by what the comparison
/// rests on — the GET is a *previously observed* response, not the counterfactual
/// one § 9.3.2 names, so a field present only on the HEAD is as easily the
/// earlier GET having exercised this same MAY.
fn presence_difference_is_permitted(name: &str) -> bool {
    matches!(name, "vary" | "etag")
}

/// Whether the two responses' validator fields say the selected representation
/// changed between the observed GET and this HEAD.
///
/// § 9.3.2's sentence is a counterfactual: the same request, at the same
/// moment, with GET in place of HEAD. A previously observed GET stands in for
/// it, and a resource is free to change in between — so a difference between
/// the two responses is only evidence of a server disobeying § 9.3.2 while the
/// representation held still. Both messages say whether it did.
///
// cite(RFC 9110 § 9.2.1): "Of the request methods defined by this specification, the GET, HEAD, OPTIONS, and TRACE methods are defined to be safe."
// cite(RFC 9110 § 8.8): "In responses to safe requests, validator fields describe the selected representation chosen by the origin server while handling the response."
// cite(RFC 9110 § 8.8.1): "A "strong validator" is representation metadata that changes value whenever a change occurs to the representation data that would be observable in the content of a 200 (OK) response to GET."
// cite(RFC 9110 § 8.8.2): "The "Last-Modified" header field in a response provides a timestamp indicating the date and time at which the origin server believes the selected representation was last modified, as determined at the conclusion of handling the request."
///
/// A weak entity tag is compared the same way, and § 8.8.1 licenses that too:
/// it changes when "the origin server wants caches to invalidate old
/// responses". Only a *difference* is read here, never a match — equal weak
/// tags do not prove the data is identical, and nothing below needs them to.
fn selected_representation_changed(prev: &hyper::HeaderMap, cur: &hyper::HeaderMap) -> bool {
    let differs = |name: &str, normalize: fn(&str) -> String| {
        let a = crate::helpers::headers::combined_field_value_as_written(prev, name);
        let b = crate::helpers::headers::combined_field_value_as_written(cur, name);
        match (a, b) {
            // Only both-present decides. A validator on one response alone says
            // nothing about the other's representation, and its absence from the
            // HEAD is § 9.3.2's finding rather than a reason to stop looking.
            (Some(a), Some(b)) => normalize(&a) != normalize(&b),
            _ => false,
        }
    };

    // Entity tags compare by opaque-tag, which is `normalize_etag`'s § 8.8.3.2
    // weak comparison; `Last-Modified` is an HTTP-date and compares as written.
    differs("etag", crate::helpers::validator::normalize_etag)
        || differs("last-modified", str::to_string)
}

/// What an observed GET says about the octet count § 8.6 names.
///
/// The previous GET holds two pieces of evidence about it: what it declared,
/// and what it actually delivered. The declaration answers first, because that
/// is the number a `Content-Length` is; where the GET declared none — it was
/// chunked, or it is HTTP/2 or HTTP/3, where there is no framing field to
/// declare — the captured octets are the same count measured rather than
/// claimed, so the requirement is still decidable. A GET whose declaration and
/// delivery disagree is `response_body_length_accuracy`'s finding, not this
/// rule's, and it is left to it — that rule cites § 8.6 as the reason it
/// exempts a HEAD response from its own comparison, and hands the requirement
/// here by name: it has one transaction and this one has two.
///
// cite(RFC 9110 § 6.4): "HTTP messages often transfer a complete or partial representation as the message "content": a stream of octets sent after the header section, as delineated by the message framing."
enum ContentLengthEvidence {
    Declared(u128),
    Delivered(u64),
}

impl ContentLengthEvidence {
    fn octets(&self) -> u128 {
        match self {
            Self::Declared(n) => *n,
            Self::Delivered(n) => u128::from(*n),
        }
    }
}

fn content_length_evidence(
    prev_resp: &crate::http_transaction::ResponseInfo,
) -> Option<ContentLengthEvidence> {
    if let Some(declared) =
        crate::helpers::content_length::declared_content_length(&prev_resp.headers)
    {
        return Some(ContentLengthEvidence::Declared(declared));
    }

    // Only where the content of that response *is* the selected representation
    // the HEAD is asking about; a 304 declares the length of a 200 it did not
    // send, so its captured zero says nothing.
    // cite(RFC 9110 § 15.3.1): "The content sent in a 200 response depends on the request method."
    //
    // And only where that response was read to its end. A GET the client
    // abandoned delivered every octet the origin sent and was counted for as
    // many as arrived, so measuring a later HEAD's honest `Content-Length`
    // against that count reports the HEAD for the earlier reading's shortfall.
    // `response_body_length_accuracy` declines on the same evidence for the same
    // reason, and the sentence above hands this requirement here precisely
    // because this rule has the second transaction -- which is no help when the
    // first one was never finished.
    (prev_resp.status == 200 && !prev_resp.body_interrupted)
        .then_some(prev_resp.body_length)
        .flatten()
        .map(ContentLengthEvidence::Delivered)
}

/// What ties the two responses to one representation's octets, rather than
/// merely failing to contradict each other.
///
/// [`selected_representation_changed`] answers the opposite question and is
/// right to: a validator on one response alone is no reason to stop looking.
/// But its `false` covers unlike cases -- the validators agree, and there are
/// no validators at all -- and only the first is evidence. § 8.6 compares
/// against the `GET` this same request would have drawn, which no observer
/// holds, so a neighbouring `GET` stands in for it only where something ties
/// the two to one representation.
///
/// **And § 8.6 counts octets, so only a strong validator ties them.** A strong
/// entity tag changes with every change to the data; a weak one need not, and
/// `Last-Modified` is weak unless one of § 8.8.2.2's parties can deduce
/// otherwise, which an observer of two responses is not. A page rendered on
/// every request is the case the definition names: its owner groups the
/// renderings under one `Last-Modified`, and a wiki page did so while
/// delivering 271066, 270881 and 271088 octets, the `HEAD` among them
/// declaring the 270881 its cache was serving.
// cite(RFC 9110 § 8.8.1): "In contrast, a "weak validator" is representation metadata that might not change for every change to the representation data."
// cite(RFC 9110 § 8.8.1): "or a desire of the resource owner to group representations by some self-determined set of equivalency rather than unique sequences of data."
// cite(RFC 9110 § 8.8.2.2): "A Last-Modified time, when used as a validator in a request, is implicitly weak unless it is possible to deduce that it is strong"
// cite(RFC 9110 § 8.8.3.2): "two entity tags are equivalent if both are not weak and their opaque-tags match character-by-character."
enum RepresentationTie {
    /// One strong entity tag on both responses.
    Strong,
    /// Only a weak validator agrees: the words naming it, for the sentence.
    Weak(String),
    /// Nothing on either response ties them.
    Absent,
}

fn representation_tie(prev: &hyper::HeaderMap, cur: &hyper::HeaderMap) -> RepresentationTie {
    let both = |name: &str| {
        let a = crate::helpers::headers::combined_field_value_as_written(prev, name)?;
        let b = crate::helpers::headers::combined_field_value_as_written(cur, name)?;
        Some((
            crate::helpers::headers::trim_ows(&a).to_string(),
            crate::helpers::headers::trim_ows(&b).to_string(),
        ))
    };

    if let Some((a, b)) = both("etag") {
        if a == b && !a.starts_with("W/") {
            return RepresentationTie::Strong;
        }
        let normalize = crate::helpers::validator::normalize_etag;
        if normalize(&a) == normalize(&b) {
            return RepresentationTie::Weak(if a == b {
                format!("the weak entity tag {}", b)
            } else {
                format!("the weak comparison of the entity tags {} and {}", a, b)
            });
        }
    }
    match both("last-modified") {
        Some((a, b)) if a == b => RepresentationTie::Weak(format!("Last-Modified '{}'", b)),
        _ => RepresentationTie::Absent,
    }
}

/// The `Content-Length` finding over every observed GET that counts.
///
/// `Content-Length` is answered whole by § 8.6 and not by the presence
/// comparison: its absence from either response is permitted, and its *value*
/// is governed whenever the HEAD carries one — including when the GET declared
/// none at all. It is reported under its own entries, because § 8.6 states it
/// as a MUST NOT. Sharing `METHOD_HEAD_CONFLICTING` handed this finding
/// § 9.3.2's SHOULD, so a broken requirement arrived as declined advice — a
/// `warn` an operator filtering for `error` never saw, citing a sentence that
/// does not state it.
///
/// **GETs that disagree still settle a zero.** Two lengths that differ say the
/// resource is not holding still, so no one of them is a number the HEAD can
/// be held to — but a zero stands against every one of them alike when each
/// delivered content, which is the one difference
/// [`content_length_finding`] reads without a stable representation. A server
/// answering `HEAD` with `Content-Length: 0` for a page its two `GET`s
/// delivered 72638 and 72630 octets of drew nothing while the GETs had to agree.
fn length_finding(
    gets: &[&crate::http_transaction::HttpTransaction],
    resp: &crate::http_transaction::ResponseInfo,
) -> Option<(&'static ViolationDef, String)> {
    if let Some(prev_resp) = unanimous(gets, "content-length") {
        return content_length_finding(prev_resp, resp);
    }
    if crate::helpers::content_length::declared_content_length(&resp.headers)? != 0 {
        return None;
    }
    let answering: Vec<(&crate::http_transaction::ResponseInfo, u128)> = gets
        .iter()
        .filter_map(|t| t.response.as_ref())
        .filter_map(|r| content_length_evidence(r).map(|e| (r, e.octets())))
        .collect();
    let (newest, _) = *answering.first()?;
    answering
        .iter()
        .all(|(_, octets)| *octets > 0)
        .then(|| content_length_finding(newest, resp))
        .flatten()
}

/// The entry the evidence supports, and the sentence to report it with: the
/// `Content-Length` half, which is the one requirement here that is not
/// § 9.3.2's SHOULD.
///
// cite(RFC 9110 § 8.6): "A server MAY send a Content-Length header field in a response to a HEAD request (Section 9.3.2); a server MUST NOT send Content-Length in such a response unless its field value equals the decimal number of octets that would have been sent in the content of a response if the same request had used the GET method."
///
/// A count of zero standing against content a `GET` was seen to deliver is the
/// one difference that needs no stable representation to read: whatever the
/// resource became between the two exchanges, the `HEAD` answered that there is
/// nothing to fetch and there was something to fetch. Every other difference is
/// § 8.6's only where a strong validator says the octets held still.
fn content_length_finding(
    prev_resp: &crate::http_transaction::ResponseInfo,
    resp: &crate::http_transaction::ResponseInfo,
) -> Option<(&'static ViolationDef, String)> {
    let cur_len = crate::helpers::content_length::declared_content_length(&resp.headers)?;
    let evidence = content_length_evidence(prev_resp)?;
    if evidence.octets() == cur_len {
        return None;
    }

    let message = match evidence {
        ContentLengthEvidence::Declared(declared) => format!(
            "Content-Length in HEAD ({}) differs from GET ({})",
            cur_len, declared
        ),
        ContentLengthEvidence::Delivered(captured) => format!(
            "Content-Length in HEAD ({}) differs from the {} octets of content the GET response delivered",
            cur_len, captured
        ),
    };

    let content_was_there = cur_len == 0 && evidence.octets() > 0;
    let tie = representation_tie(&prev_resp.headers, &resp.headers);
    if content_was_there || matches!(tie, RepresentationTie::Strong) {
        // The entry's own reason for its level is the cost: the length is the
        // answer a HEAD is asked for, and a client sizes or skips the fetch by it.
        let cost = if content_was_there {
            ", so a client asking HEAD what a GET would return is told there is nothing to fetch"
        } else {
            ", so a client sizing the transfer by HEAD is told a length the GET does not deliver"
        };
        return Some((
            &METHOD_HEAD_CONTENT_LENGTH_CONFLICTING,
            format!("{message}{cost}"),
        ));
    }

    let why = match tie {
        RepresentationTie::Weak(validator) => format!(
            "only {} ties the two to one representation: a weak validator, which can stand still while the octets change",
            validator
        ),
        _ => "neither response carries a validator tying the two to one representation"
            .to_string(),
    };
    // The two readings the entry declines to choose between are what an
    // operator has to choose between, and the one thing that would let a client
    // choose too is a tag that changes whenever the octets do.
    Some((
        &METHOD_HEAD_CONTENT_LENGTH_AMBIGUOUS,
        format!(
            "{message}, and {why}. Either the representation changed between the two requests or \
             the HEAD states a length the GET does not send, and a strong ETag on both would tell \
             a client which"
        ),
    ))
}

/// The set a `Vary` value advertises. The field value is a set of field names,
/// and field names are case-insensitive — so two spellings of one set are one
/// advertisement, and neither the order nor the case is part of what was
/// advertised.
// cite(RFC 9110 § 12.5.5): "A Vary field value is either the wildcard member "*" or a list of request field names, known as the selecting header fields, that might have had a role in selecting the representation for this response."
// cite(RFC 9110 § 5.1): "Field names are case-insensitive and ought to be registered within the "Hypertext Transfer Protocol (HTTP) Field Name Registry""
///
/// The sort is what "set" means here, and the field's first stated purpose is
/// where it comes from: what a recipient does with the value is look each
/// named field up, which no ordering changes.
// cite(RFC 9110 § 12.5.5): "To inform cache recipients that they MUST NOT use this response to satisfy a later request unless the later request has the same values for the listed header fields as the original request"
///
/// `list_members` drops empty members, which is the recipient's reading and
/// the right one for a question about what was advertised; a sender that
/// writes `Accept, , Accept-Encoding` is `vary_header_valid`'s.
///
/// **A set has no count either.** A field named twice is looked up once, so
/// `Accept-Encoding, Accept-Encoding, Cookie` advertises what
/// `Accept-Encoding, Cookie` does. The sort alone kept the second copy, and a
/// `GET` and a `HEAD` differing only in the repetition were reported as
/// differing sets.
fn vary_members(value: &str) -> Vec<String> {
    let mut members: Vec<String> = crate::helpers::list::list_members(value)
        .map(|s| s.to_ascii_lowercase())
        .collect();
    members.sort_unstable();
    members.dedup();
    members
}

/// What one observed GET response answers about a field, in the form the
/// comparison below reads it: the octet count for `Content-Length`, the set for
/// `Vary`, the value as written for everything else, and `None` inside for a
/// field the response does not carry. The outer `None` is a GET that answers
/// nothing — a `Content-Length` it neither declared nor could be measured for
/// — which is not the same as a GET that answers "absent".
fn field_answer(
    resp: &crate::http_transaction::ResponseInfo,
    name: &str,
) -> Option<Option<String>> {
    let written =
        |name| crate::helpers::headers::combined_field_value_as_written(&resp.headers, name);
    match name {
        "content-length" => content_length_evidence(resp).map(|e| Some(e.octets().to_string())),
        "vary" => Some(written("vary").map(|v| vary_members(&v).join(","))),
        _ => Some(written(name)),
    }
}

/// The GET response the HEAD is measured against for one field: the newest
/// that answers, and only where every other observed GET answers the same.
///
/// § 9.3.2's counterfactual is one GET at one moment, and what the history
/// holds is several at several. Where they agree the newest stands in for the
/// counterfactual and the finding rests on the assumption it always rested
/// on — that the resource held still. Where they disagree, the history has
/// already shown that it did not: a length that differs between two readings
/// of the same representation is not a number a HEAD can be held to, whether
/// the HEAD matches one of the readings or neither. Nothing is reported for
/// that field, because nothing about the server has been shown.
fn unanimous<'a>(
    gets: &[&'a crate::http_transaction::HttpTransaction],
    name: &str,
) -> Option<&'a crate::http_transaction::ResponseInfo> {
    let mut answers = gets
        .iter()
        .filter_map(|t| t.response.as_ref())
        .filter_map(|resp| field_answer(resp, name).map(|answer| (resp, answer)));
    let (newest, first) = answers.next()?;
    answers.all(|(_, answer)| answer == first).then_some(newest)
}

pub struct HeadResponseHeadersMatchGet;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_8_8: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.8"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8",
    note: "Why a difference between the two responses is not automatically a finding: validator fields \"describe the selected representation chosen by the origin server while handling the response\", so an ETag or Last-Modified that moved between the observed GET and this HEAD says the resource changed, and the rule declines",
};
const RFC_9111_4_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("4.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-4.1",
    note: "Which observed GET is the same request: a response that varies names the request fields that selected it, and a GET whose request differs from the HEAD's in any of them was answered about another representation, so it is no yardstick for this one",
};
const RFC_9112_6_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9112",
    section: Some("6.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9112.html#section-6.1",
    note: "Transfer-Encoding is excluded outright: it \"MAY be sent in a response to a HEAD request\", the indication \"is not required\", and any recipient on the response chain \"can remove transfer codings when they are not needed\" — so neither its presence nor its value is comparable across the two messages",
};

impl RuleMeta for HeadResponseHeadersMatchGet {
    fn id(&self) -> &'static str {
        "head_response_headers_match_get"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
headers = ["etag", "content-type", "content-length"]
"#
    }

    fn prepare(&self, cfg: &crate::config::Config) -> anyhow::Result<crate::rules::ResolvedRule> {
        // The configured names are folded once at prepare time so the rest of the
        // rule can compare them as strings; the fold is the field name's own
        // rule, not a convenience.
        // cite(RFC 9110 § 5.1): "Field names are case-insensitive and ought to be registered within the "Hypertext Transfer Protocol (HTTP) Field Name Registry""
        let headers = crate::helpers::rule_config::parse_lowercased_list(
            cfg,
            self.id(),
            "headers",
            "header field-names to check",
            "['etag','content-type','content-length']",
        )?;
        // The two standard keys, **after** this rule's own options, so a config
        // naming a bad option still fails on that option.
        crate::rules::validate_rule_table(cfg, self.id())?;
        Ok(crate::rules::ResolvedRule {
            state: Box::new(crate::helpers::rule_config::HeaderNameList { headers }),
        })
    }

    fn title(&self) -> Option<&'static str> {
        Some("HEAD response headers match GET")
    }

    fn description(&self) -> &'static str {
        "Ensure responses to `HEAD` carry the header fields the server would have sent for a `GET` on the same resource. RFC 9110 §9.3.2 asks this with a SHOULD, and the configured `headers` array names the fields to compare; `Content-Length` is the exception, governed by §8.6's MUST NOT unless its value equals the octet count a `GET` would have delivered.\n\n**The comparison is evidence, not the sentence.** §9.3.2 is about the response the server *would have sent* for a `GET` at that moment, and what this rule has is the `GET`s it observed earlier. It reads all of them, and a `GET` counts only where it describes the same thing the `HEAD` does — the same status code, no `ETag` or `Last-Modified` that moved, a request that selects the same representation under the response's `Vary` (RFC 9111 §4.1), and the same `Range` and `If-Range`, since a `GET` asking for another range is answered with another part — and then, field by field, only where every `GET` that counts gives the same answer. Two `GET`s that already disagree about a length are a resource that is not holding still, and a `HEAD` matching either of them or neither shows nothing about the server, so that field is not reported — save a `HEAD` declaring zero octets where each of them delivered content, the case below. What the rule cannot see is a representation that changed with no validator to show it and no second `GET` to disagree. For the fields §9.3.2 governs, that assumption stands behind every finding. For `Content-Length` it is not assumed but reported, because §8.6 counts octets and only a strong validator says the octets held still: where no strong `ETag` is on both responses, a misstated length and a resource that changed are the same observation, and the difference is named as undetermined rather than as §8.6's MUST NOT. A `Last-Modified` or a weak tag agreeing is not enough (RFC 9110 §8.8.1, §8.8.2.2): a page rendered on every request keeps one while its length moves. The one difference that needs no stable representation is a `HEAD` declaring zero octets for a resource a `GET` was seen to deliver content for, which stays §8.6's whatever the resource became. Where the `GET`'s own reading did not reach the end of its body, the octets it was counted for measure the reading and not the representation, and the `Content-Length` comparison declines rather than convict the later `HEAD` of an earlier client's disconnect.\n\n**The exceptions are an open class.** §9.3.2 permits a server to omit any header field whose value is determined only while generating the content, and no field announces its membership — so the rule can only excuse the ones a specification names: `Content-Length` (§8.6), `Vary` (§9.3.2's own example), `ETag` (§8.8.1 names a hash of the representation data as a tag a server has only once the data is available, and a HEAD generates none; a tag present on both and different still says the representation changed) and `Transfer-Encoding` (RFC 9112 §6.1, which also makes its value incomparable). A field outside that set which the server legitimately omitted is still reported; configure `headers` accordingly."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_9_3_2,
            RFC_9110_8_6,
            RFC_9110_8_8,
            RFC_9111_4_1,
            RFC_9112_6_1,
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
            // Each snippet is the observed GET exchange followed by the HEAD
            // exchange measured against it, on one resource.
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the HEAD carries the fields the GET carried)"),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nETag: \"v2\"\nContent-Type: text/plain\nContent-Length: 42\n\nHEAD /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nETag: \"v2\"\nContent-Type: text/plain\nContent-Length: 42",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some(
                    "(§9.3.2's own example: a value determined while generating the content need not be generated for a HEAD)",
                ),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nETag: \"v2\"\nContent-Type: text/plain\nContent-Length: 42\nVary: Accept-Encoding\n\nHEAD /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nETag: \"v2\"\nContent-Type: text/plain",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some(
                    "(the representation changed between the two exchanges, and the entity tags say so)",
                ),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nETag: \"v1\"\nContent-Type: text/plain\n\nHEAD /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nETag: \"v2\"\nContent-Type: text/html",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(an entity tag computed from the content is left out of the HEAD, which generates none)"),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nETag: \"1a2b3c\"\nContent-Type: text/plain\n\nHEAD /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: text/plain",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a PUT replaced the representation between the GET and the HEAD)"),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: text/plain\nContent-Length: 42\n\nPUT /resource HTTP/1.1\nHost: example.com\nContent-Type: text/html\nContent-Length: 57\n\nHTTP/1.1 204 No Content\n\nHEAD /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nContent-Length: 57",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some(
                    "(two GETs had already disagreed about the length, so the resource is not holding still and the HEAD is measured against neither)",
                ),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nContent-Length: 1951131\n\nGET /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nContent-Length: 1951116\n\nHEAD /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nContent-Length: 1951131",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some(
                    "(RFC 9111 §4.1: the GET asked for gzip and was answered under Vary: Accept-Encoding, so its length belongs to a representation the HEAD did not select)",
                ),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\nAccept-Encoding: gzip\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nContent-Encoding: gzip\nVary: Accept-Encoding\nContent-Length: 234714\n\nHEAD /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nVary: Accept-Encoding\nContent-Length: 1004024",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the HEAD omits a field the GET sent)"),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nETag: \"v2\"\nContent-Type: text/plain\n\nHEAD /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nETag: \"v2\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "(§8.6: a Content-Length that is not the octet count a GET would have delivered, and one entity tag across both exchanges to say the representation held still)",
                ),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nETag: \"v2\"\nContent-Type: text/plain\nContent-Length: 100\n\nHEAD /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nETag: \"v2\"\nContent-Type: text/plain\nContent-Length: 50",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "(§8.6: a HEAD declaring zero octets for a resource the GET delivered content for, which no validator is needed to read)",
                ),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nContent-Length: 73091\n\nHEAD /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nContent-Length: 0",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "(the counts differ and neither response carries a validator, so a misstated length and a resource that changed are the same observation)",
                ),
                snippet: "GET /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nContent-Length: 1004101\n\nHEAD /resource HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nContent-Length: 1004024",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "(the counts differ and only a Last-Modified ties the two, a weak validator a page rendered on every request keeps while its length moves, so this too is undetermined)",
                ),
                snippet: "GET /wiki/HTTP HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nLast-Modified: Sun, 04 Oct 2026 02:37:51 GMT\nContent-Length: 271066\n\nHEAD /wiki/HTTP HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nLast-Modified: Sun, 04 Oct 2026 02:37:51 GMT\nContent-Length: 270881",
            },
        ]
    }
}

impl Rule for HeadResponseHeadersMatchGet {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // The guards are a funnel and end the reading early, so they stay
        // behind an `Option`; the walk over the configured fields below is not
        // one, and collects.
        let finding = || -> Vec<Violation> {
            // The sentence the whole rule enforces, and the response it is about.
            // cite(RFC 9110 § 9.3.2): "The server SHOULD send the same header fields in response to a HEAD request as it would have sent if the request method had been GET."
            //
            // Which response that is, and why the comparison is exact rather than
            // case-insensitive: a lowercase `head` is a different method token, and
            // an unrecognized method has no defined relationship to GET at all.
            // cite(RFC 9110 § 9.3.2): "The HEAD method is identical to GET except that the server MUST NOT send content in the response."
            // cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
            if tx.request.method != "HEAD" {
                return Vec::new();
            }

            let Some(resp) = tx.response.as_ref() else {
                return Vec::new();
            };

            // The counterfactual the sentence names is a GET, by the same token.
            // Every one the history holds is read, newest first, because what
            // they say about each other is evidence too: `unanimous` below
            // measures the HEAD against the newest only where the rest agree
            // with it. Taking only the immediately preceding transaction would
            // leave a GET followed by two HEADs measuring the first of them and
            // nothing else.
            //
            // The request-target comparison is not a requirement of any document:
            // the engine dispatches this rule with a `ByResourceAll` history,
            // already keyed on this target, so in the proxy and in `lint` it
            // cannot fail. It guards histories assembled by hand in tests.
            //
            // And only this client's GETs since the last non-error response to
            // an unsafe method, from any client: that response says the
            // representation was replaced, for every client and not only the
            // one that wrote, so a GET before it answered for one this HEAD is
            // not about, and its type and length are no measure of what a GET
            // would carry now. Another client's GET is not the counterfactual
            // either, since it may have asked with other request fields.
            let gets: Vec<&crate::http_transaction::HttpTransaction> =
                crate::helpers::stored_response::own_responses_since_replacement(
                    history, &tx.client,
                )
                .map(|(t, _)| t)
                .filter(|t| t.request.method == "GET" && t.request.uri == tx.request.uri)
                .filter(|t| {
                    let Some(prev_resp) = t.response.as_ref() else {
                        return false;
                    };

                    // Two responses that report different results are not each
                    // other's counterfactual: the fields of a 404 describe the
                    // explanation it encloses, and the fields of a 200 describe
                    // the selected representation. Comparing them measures the
                    // resource's state changing, not the server's answer to
                    // § 9.3.2.
                    // cite(RFC 9110 § 15): "The status code of a response is a three-digit integer code that describes the result of the request and the semantics of the response, including whether the request was successful and what content is enclosed (if any)."
                    prev_resp.status == resp.status
                        // And a resource may simply have changed between the two
                        // exchanges.
                        && !selected_representation_changed(&prev_resp.headers, &resp.headers)
                        // And a GET whose request differs from this one in a field
                        // the response varies on was answered about another
                        // representation. Its fields are that representation's —
                        // the encoded length of a gzip variant is no count of the
                        // identity one — so it is not the GET § 9.3.2 names, which
                        // is *this* request with the method changed.
                        && crate::helpers::stored_response::selecting_fields_match(
                            &t.request.headers,
                            &prev_resp.headers,
                            &tx.request.headers,
                        )
                        // And a GET asking for another range was answered with
                        // another part, or a multipart body around several, so
                        // it is not this request either: a `bytes=0-9,20-29`
                        // GET's `multipart/byteranges` is no measure of a
                        // `bytes=0-9` HEAD's type or length.
                        && ["range", "if-range"].iter().all(|name| {
                            crate::helpers::headers::field_lines_as_written(&t.request.headers, name)
                                == crate::helpers::headers::field_lines_as_written(
                                    &tx.request.headers,
                                    name,
                                )
                        })
                })
                .collect();
            if gets.is_empty() {
                return Vec::new();
            }

            // Parse config only after the cheap method/response/history guards above —
            // non-HEAD transactions (the common case) skip the allocation entirely.
            let config: &crate::helpers::rule_config::HeaderNameList = ctx.state();

            let report = |message: String| ctx.report_with(&METHOD_HEAD_CONFLICTING, message);

            // **One finding per configured field, not one per response.** The
            // names in `headers` are independent fields with independent
            // repairs, and a walk that ended at the first divergent one buried
            // every field after it. `content-length` is last in the list this
            // ships with and reports § 8.6's MUST NOT under its own entries —
            // which is the split this rule made so that a broken requirement
            // would stop arriving as § 9.3.2's declined advice. Answered once
            // per message, a `Content-Type` that differed put the `error` back
            // behind the `warn` the split was made to get it out from behind.
            let mut out = Vec::new();

            // For each configured header, enforce presence/value equivalence between GET and HEAD
            for name in &config.headers {
                let name_str = name.as_str();

                // `Transfer-Encoding` is answered by its own document, in both
                // directions and for the value as well: it may be sent, it need not
                // be, and what it names can be taken off the message by anyone on
                // the way. Nothing about the two responses' framing is comparable.
                // cite(RFC 9112 § 6.1): "Transfer-Encoding MAY be sent in a response to a HEAD request or in a 304 (Not Modified) response (Section 15.4.5 of [HTTP]) to a GET request, neither of which includes a message body, to indicate that the origin server would have applied a transfer coding to the message body if the request had been an unconditional GET."
                // cite(RFC 9112 § 6.1): "This indication is not required, however, because any recipient on the response chain (including the origin server) can remove transfer codings when they are not needed."
                if name_str == "transfer-encoding" {
                    continue;
                }

                // `Content-Length` first, because its zero case needs no GETs
                // that agree; see `length_finding`.
                if name_str == "content-length" {
                    if let Some((def, m)) = length_finding(&gets, resp) {
                        out.push(ctx.report_with(def, m));
                    }
                    continue;
                }

                // The GET this field is measured against, where the observed
                // GETs agree on one.
                let Some(prev_resp) = unanimous(&gets, name_str) else {
                    continue;
                };

                // Both values as their sender wrote them: every field line of the
                // section, joined, as octets. Reading one line would measure a field
                // written across two against a field written across one, and
                // decoding would refuse the `obs-text` § 5.5 admits — while equality
                // of two field values is equality of two octet strings and needs no
                // decode at all.
                let prev_val = crate::helpers::headers::combined_field_value_as_written(
                    &prev_resp.headers,
                    name_str,
                );
                let head_val = crate::helpers::headers::combined_field_value_as_written(
                    &resp.headers,
                    name_str,
                );

                match (prev_val, head_val) {
                    (Some(_), None) if !presence_difference_is_permitted(name_str) => {
                        out.push(report(format!(
                            "HEAD response missing header field that GET had: '{}', so a client asking HEAD for the representation's metadata is told less than GET tells it",
                            name_str
                        )));
                    }
                    (None, Some(_)) if !presence_difference_is_permitted(name_str) => {
                        out.push(report(format!(
                            "HEAD response includes header field not present on GET: '{}', so a client asking HEAD for the representation's metadata is told something GET does not say",
                            name_str
                        )));
                    }
                    (Some(av), Some(bv)) => {
                        if name_str == "vary" {
                            if vary_members(&av) != vary_members(&bv) {
                                out.push(report(format!(
                                    "Vary header in HEAD differs from GET: '{}' vs '{}', so a client asking HEAD for the representation's metadata is told something GET contradicts",
                                    crate::helpers::shown::shown_in_finding(&bv),
                                    crate::helpers::shown::shown_in_finding(&av)
                                )));
                            }
                            continue;
                        }

                        // Every other field is compared as written. A deployment
                        // that adds a list-typed field to `headers` buys the one
                        // divergence in this comparison: § 5.3 lets a sender spell
                        // the separator `,` or `, `, and one list written across two
                        // field lines joins with the first while the same list on one
                        // line usually carries the second.
                        if av != bv {
                            out.push(report(format!(
                                "Header '{}' value differs between HEAD and GET ('{}' vs '{}'), so a client asking HEAD for the representation's metadata is told something GET contradicts",
                                name_str, bv, av
                            )));
                        }
                    }
                    _ => {}
                }
            }

            out
        };
        finding()
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &HeadResponseHeadersMatchGet;

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;
    use rstest::rstest;

    #[test]
    fn id_and_scope() {
        let r = HeadResponseHeadersMatchGet;
        assert_eq!(r.id(), "head_response_headers_match_get");
        assert!(r.needs_response());
    }

    fn make_prev_with_headers(pairs: &[(&str, &str)]) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, pairs);
        tx.request.method = "GET".to_string();
        tx
    }

    fn make_head_with_headers(pairs: &[(&str, &str)]) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, pairs);
        tx.request.method = "HEAD".to_string();
        tx
    }

    fn make_cfg_with_headers(headers: Vec<&str>) -> crate::config::Config {
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "head_response_headers_match_get".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "headers".into(),
                    toml::Value::Array(
                        headers
                            .into_iter()
                            .map(|s| toml::Value::String(s.to_string()))
                            .collect(),
                    ),
                );
                t
            }),
        );
        cfg
    }

    /// A non-error response to an unsafe method between the GET and the HEAD
    /// replaced the representation, so the GET answered for one the HEAD is
    /// not about: another type and another length are what a GET would carry
    /// now. An error replaced nothing, and a safe method changes nothing.
    #[rstest]
    #[case("PUT", 204, false)]
    #[case("POST", 200, false)]
    #[case("PATCH", 204, false)]
    #[case("DELETE", 204, false)]
    #[case("PUT", 409, true)]
    #[case("OPTIONS", 200, true)]
    fn a_representation_replaced_between_is_not_the_get_a_head_answers_as(
        #[case] method: &str,
        #[case] status: u16,
        #[case] reported: bool,
    ) {
        let rule = HeadResponseHeadersMatchGet;
        let get = make_prev_with_headers(&[("content-type", "text/plain")]);
        let mut write = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        write.request.method = method.to_string();
        write.request.uri = get.request.uri.clone();
        let mut head = make_head_with_headers(&[("content-type", "text/html")]);
        head.request.uri = get.request.uri.clone();

        let found = crate::test_helpers::run_rule_all(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![write, get]),
            &make_cfg_with_headers(vec!["content-type"]),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        let expected: &[&str] = if reported {
            &["method_head_conflicting"]
        } else {
            &[]
        };
        assert_eq!(ids, expected, "{method} answered {status} between the two");
    }

    /// Another client's write replaced the representation for this client too,
    /// so the GET before it is no measure of the HEAD after it. An error
    /// replaced nothing. Another client's GET, answered with the HEAD's own
    /// type, is not the GET this client was given, which the HEAD still
    /// disagrees with.
    #[rstest]
    #[case("PUT", 204, false)]
    #[case("PUT", 409, true)]
    #[case("GET", 200, true)]
    fn another_clients_write_replaces_the_representation_too(
        #[case] method: &str,
        #[case] status: u16,
        #[case] reported: bool,
    ) {
        let rule = HeadResponseHeadersMatchGet;
        let get = make_prev_with_headers(&[("content-type", "text/plain")]);
        let mut theirs = crate::test_helpers::make_test_transaction_with_response(
            status,
            &[("content-type", "text/html")],
        );
        theirs.request.method = method.to_string();
        theirs.request.uri = get.request.uri.clone();
        theirs.client = crate::state::ClientIdentifier::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7)),
            "another-agent".to_string(),
        );
        let mut head = make_head_with_headers(&[("content-type", "text/html")]);
        head.request.uri = get.request.uri.clone();

        let found = crate::test_helpers::run_rule_all(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![theirs, get]),
            &make_cfg_with_headers(vec!["content-type"]),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        let expected: &[&str] = if reported {
            &["method_head_conflicting"]
        } else {
            &[]
        };
        assert_eq!(
            ids, expected,
            "another client's {method} answered {status} between the two"
        );
    }

    /// **A divergence in one configured field does not end the walk over the
    /// rest.** `content-length` is last in the list this rule ships with and
    /// reports § 8.6's MUST NOT under its own entry — a split made so that a
    /// broken requirement would stop arriving as § 9.3.2's declined advice.
    /// Answered once per response, a `Content-Type` that differed put the
    /// `error` straight back behind the `warn`, and an operator repairing what
    /// it was told met the next field only on the following run.
    #[test]
    fn a_divergence_in_one_field_does_not_hide_the_next() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[
            ("etag", "\"v1\""),
            ("content-type", "text/plain"),
            ("content-length", "10"),
        ]);
        let mut head = make_head_with_headers(&[
            ("etag", "\"v1\""),
            ("content-type", "text/html"),
            ("content-length", "99"),
        ]);
        head.request.uri = prev.request.uri.clone();

        let found = crate::test_helpers::run_rule_all(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["etag", "content-type", "content-length"]),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            [
                "method_head_conflicting",
                "method_head_content_length_conflicting"
            ],
            "messages: {:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
    }

    /// The same walk over three fields that each diverge in a different way:
    /// one absent from the HEAD, one present only on it, one whose value
    /// disagrees. Three fields, three repairs, three findings.
    #[test]
    fn every_configured_field_answers_for_itself() {
        let rule = HeadResponseHeadersMatchGet;
        // The entity tag is held equal on purpose: a validator that differs
        // says the representation itself changed, which is no evidence about
        // § 9.3.2 and stops the reading before any field is compared.
        let prev = make_prev_with_headers(&[
            ("etag", "\"v1\""),
            ("content-language", "en"),
            ("content-type", "text/plain"),
        ]);
        let mut head = make_head_with_headers(&[
            ("etag", "\"v1\""),
            ("content-location", "/x"),
            ("content-type", "text/html"),
        ]);
        head.request.uri = prev.request.uri.clone();

        let found = crate::test_helpers::run_rule_all(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["content-language", "content-location", "content-type"]),
        );
        assert_eq!(
            found.len(),
            3,
            "messages: {:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
    }

    #[test]
    fn matching_get_and_head_ok() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[
            ("etag", "\"v1\""),
            ("content-type", "text/plain"),
            ("content-length", "5"),
        ]);
        let mut head = make_head_with_headers(&[
            ("etag", "\"v1\""),
            ("content-type", "text/plain"),
            ("content-length", "5"),
        ]);
        // ensure URIs match
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["etag", "content-type", "content-length"]),
        );
        assert!(v.is_none());
    }

    /// The cross-transaction shape of the same mistake. The GET declared no
    /// length -- it was chunked -- so the octets it delivered are the only measure
    /// of the representation, and a reading that stopped early measures the
    /// reading. A HEAD stating the resource's real length is then reported for the
    /// earlier client's disconnect.
    #[test]
    fn a_get_the_client_abandoned_does_not_convict_a_later_head() {
        let rule = HeadResponseHeadersMatchGet;
        let mut prev = make_prev_with_headers(&[("transfer-encoding", "chunked")]);
        prev.response.as_mut().expect("response").body_length = Some(1700);

        let mut head = make_head_with_headers(&[("content-length", "4000")]);
        head.request.uri = prev.request.uri.clone();

        let run = |prev: crate::http_transaction::HttpTransaction| {
            crate::test_helpers::run_rule(
                &rule,
                &head,
                &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
                &make_cfg_with_headers(vec!["content-length"]),
            )
        };

        // The GET was read to its end, so 1700 octets is what the representation
        // was, and a HEAD claiming 4000 contradicts it.
        assert!(
            run(prev.clone()).is_some(),
            "a completed GET's delivery is a measure the HEAD must match"
        );

        prev.response.as_mut().expect("response").body_interrupted = true;
        assert!(
            run(prev).is_none(),
            "octets counted before the client left are not the representation's length"
        );
    }

    #[test]
    fn missing_header_on_head_reports_violation() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("content-language", "en")]);
        let mut head = make_head_with_headers(&[]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["content-language"]),
        );
        // Two answers about one resource that do not agree.
        let found = v.clone().expect("a finding");
        assert_eq!(found.violation, "method_head_conflicting");
        assert!(v.unwrap().message.contains("missing header"));
    }

    #[test]
    fn extra_header_on_head_reports_violation() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[]);
        let mut head = make_head_with_headers(&[("x-foo", "bar")]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["x-foo"]),
        );
        assert!(v.is_some());
        assert!(v
            .unwrap()
            .message
            .contains("includes header field not present on GET: 'x-foo', so a client asking HEAD for the representation's metadata is told something GET does not say"));
    }

    /// The GET § 9.3.2 names is this request with the method changed, so one
    /// asking for another range answered for another part: nginx's HEAD
    /// `bytes=0-9` answered 206 `image/x-icon` beside the sweep's
    /// `bytes=0-9,20-29` GET answered `multipart/byteranges`.
    #[rstest]
    #[case::another_range(Some("bytes=0-9,20-29"), Some("bytes=0-9"), 0)]
    #[case::a_range_beside_none(Some("bytes=0-9"), None, 0)]
    #[case::the_same_range(Some("bytes=0-9"), Some("bytes=0-9"), 1)]
    #[case::no_range_on_either(None, None, 1)]
    fn a_get_asking_for_another_range_is_not_compared(
        #[case] get_range: Option<&str>,
        #[case] head_range: Option<&str>,
        #[case] expected: usize,
    ) {
        let rule = HeadResponseHeadersMatchGet;
        let mut prev =
            make_prev_with_headers(&[("content-type", "multipart/byteranges; boundary=b")]);
        let mut head = make_head_with_headers(&[("content-type", "image/x-icon")]);
        prev.response.as_mut().unwrap().status = 206;
        head.response.as_mut().unwrap().status = 206;
        head.request.uri = prev.request.uri.clone();
        if let Some(r) = get_range {
            prev.request.headers.insert("range", r.parse().unwrap());
        }
        if let Some(r) = head_range {
            head.request.headers.insert("range", r.parse().unwrap());
        }
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["content-type"]),
        );
        assert_eq!(
            found.len(),
            expected,
            "{get_range:?} / {head_range:?}: {found:?}"
        );
    }

    /// A value the HEAD writes differently states what it costs, as the two
    /// presence differences do: baidu's HEAD carried `text/html` where its GET
    /// carried `text/html; charset=utf-8`.
    #[rstest]
    #[case::a_value("content-type", "text/html; charset=utf-8", "text/html", "Header 'content-type' value differs between HEAD and GET ('text/html' vs 'text/html; charset=utf-8'), so a client asking HEAD for the representation's metadata is told something GET contradicts")]
    #[case::vary("vary", "accept-encoding", "accept-language", "Vary header in HEAD differs from GET: 'accept-language' vs 'accept-encoding', so a client asking HEAD for the representation's metadata is told something GET contradicts")]
    fn a_differing_value_states_its_cost(
        #[case] name: &str,
        #[case] on_get: &str,
        #[case] on_head: &str,
        #[case] expected: &str,
    ) {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[(name, on_get)]);
        let mut head = make_head_with_headers(&[(name, on_head)]);
        head.request.uri = prev.request.uri.clone();

        let found = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec![name]),
        )
        .expect("a finding");
        assert_eq!(found.violation, "method_head_conflicting");
        assert_eq!(found.message, expected);
    }

    /// The counts differ, the two responses share an entity-tag, and § 8.6's
    /// counterfactual is therefore about one representation.
    ///
    /// § 8.6's MUST NOT, and not § 9.3.2's SHOULD that the sibling entry
    /// carries. The two were one entry once, and every real-traffic finding
    /// this rule produced was this one arriving as a `warn` an operator
    /// filtering for `error` never saw.
    #[test]
    fn content_length_mismatch_under_one_validator_reports_violation() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("content-length", "10"), ("etag", "\"v1\"")]);
        let mut head = make_head_with_headers(&[("content-length", "5"), ("etag", "\"v1\"")]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["content-length"]),
        );
        let found = v.expect("a finding");
        assert_eq!(found.violation, "method_head_content_length_conflicting");
        assert_eq!(found.severity, crate::lint::Severity::Error);
        assert!(found.message.contains("Content-Length"));
    }

    /// § 8.6 counts octets, and only a strong entity tag says they held still.
    /// A `Last-Modified` or a weak tag agreeing is the undetermined case: a wiki
    /// page re-rendered on every request kept one `Last-Modified` while its
    /// `GET`s delivered 271066, 270881 and 271088 octets, and its `HEAD`
    /// declared the 270881 its cache was serving.
    #[rstest]
    #[case::one_strong_tag(&[("etag", "\"v1\"")], &[("etag", "\"v1\"")], "method_head_content_length_conflicting", "differs from GET (271066)")]
    #[case::one_last_modified(&[("last-modified", "Sun, 04 Oct 2026 02:37:51 GMT")], &[("last-modified", "Sun, 04 Oct 2026 02:37:51 GMT")], "method_head_content_length_ambiguous", "only Last-Modified 'Sun, 04 Oct 2026 02:37:51 GMT' ties the two")]
    #[case::one_weak_tag(&[("etag", "W/\"v1\"")], &[("etag", "W/\"v1\"")], "method_head_content_length_ambiguous", "only the weak entity tag W/\"v1\" ties the two")]
    #[case::a_strong_tag_and_its_weak_twin(&[("etag", "\"v1\"")], &[("etag", "W/\"v1\"")], "method_head_content_length_ambiguous", "only the weak comparison of the entity tags \"v1\" and W/\"v1\" ties the two")]
    #[case::a_strong_tag_beside_the_date(&[("etag", "\"v1\""), ("last-modified", "Sun, 04 Oct 2026 02:37:51 GMT")], &[("etag", "\"v1\""), ("last-modified", "Sun, 04 Oct 2026 02:37:51 GMT")], "method_head_content_length_conflicting", "differs from GET (271066)")]
    #[case::a_weak_tag_beside_the_date(&[("etag", "W/\"v1\""), ("last-modified", "Sun, 04 Oct 2026 02:37:51 GMT")], &[("etag", "W/\"v1\""), ("last-modified", "Sun, 04 Oct 2026 02:37:51 GMT")], "method_head_content_length_ambiguous", "a weak validator, which can stand still while the octets change")]
    fn only_a_strong_validator_ties_the_octets(
        #[case] on_get: &[(&str, &str)],
        #[case] on_head: &[(&str, &str)],
        #[case] entry: &str,
        #[case] said: &str,
    ) {
        let get = make_prev_with_headers(&[on_get, &[("content-length", "271066")]].concat());
        let head = make_head_with_headers(&[on_head, &[("content-length", "270881")]].concat());

        let found = after(vec![get], &head, vec!["content-length"]).expect("a finding");
        assert_eq!(found.violation, entry);
        assert!(found.message.contains(said), "{}", found.message);
    }

    /// Neither response carries a validator, so the difference is as much a
    /// resource that changed between the two exchanges as a length the server
    /// misstated. Observed on a news homepage answering `1004024` to a `HEAD`
    /// while its own `GET`s ran `1004101`, `1004131` and `1004489` within
    /// minutes of each other -- reported, before the split, as an `error`
    /// against a server that had done nothing wrong.
    #[test]
    fn content_length_mismatch_with_no_validator_is_undetermined() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("content-length", "1004101")]);
        let mut head = make_head_with_headers(&[("content-length", "1004024")]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["content-length"]),
        );
        let found = v.expect("a finding");
        assert_eq!(found.violation, "method_head_content_length_ambiguous");
        assert_eq!(found.severity, crate::lint::Severity::Warn);
        assert_eq!(
            found.message,
            "Content-Length in HEAD (1004024) differs from GET (1004101), and neither response \
             carries a validator tying the two to one representation. Either the representation \
             changed between the two requests or the HEAD states a length the GET does not send, \
             and a strong ETag on both would tell a client which"
        );
    }

    /// A zero standing against content a `GET` delivered needs no stable
    /// representation to read: whatever the resource became, the `HEAD`
    /// answered that there is nothing to fetch and there was something to
    /// fetch. Observed on a server answering `Content-Length: 0` to a `HEAD`
    /// for a resource its `GET`s delivered 73091 octets of.
    #[test]
    fn a_head_declaring_zero_against_content_is_settled_without_a_validator() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("content-length", "73091")]);
        let mut head = make_head_with_headers(&[("content-length", "0")]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["content-length"]),
        );
        let found = v.expect("a finding");
        assert_eq!(found.violation, "method_head_content_length_conflicting");
        assert_eq!(found.severity, crate::lint::Severity::Error);
        assert!(
            found.message.ends_with("is told there is nothing to fetch"),
            "{}",
            found.message
        );
    }

    /// Two GETs that disagree about a length still settle a zero, which
    /// stands against both alike; a non-zero HEAD between or beside them is
    /// held to neither, and a GET that delivered nothing leaves a zero
    /// unsettled. Observed on a server answering `Content-Length: 0` to a
    /// `HEAD` for a page its `GET`s delivered 72638 and 72630 octets of.
    #[rstest]
    #[case::zero_against_both(
        "72638",
        "72630",
        "0",
        Some("method_head_content_length_conflicting")
    )]
    #[case::non_zero_beside_both("72638", "72630", "72000", None)]
    #[case::zero_against_an_empty_get("72638", "0", "0", None)]
    fn disagreeing_gets_still_settle_a_zero(
        #[case] older: &str,
        #[case] newer: &str,
        #[case] head_length: &str,
        #[case] expected: Option<&str>,
    ) {
        let rule = HeadResponseHeadersMatchGet;
        let base = jiff::Timestamp::now();
        let mut first = make_prev_with_headers(&[("content-length", older)]);
        first.timestamp = base - jiff::SignedDuration::from_secs(2);
        let mut second = make_prev_with_headers(&[("content-length", newer)]);
        second.request.uri = first.request.uri.clone();
        second.timestamp = base - jiff::SignedDuration::from_secs(1);
        let mut head = make_head_with_headers(&[("content-length", head_length)]);
        head.request.uri = first.request.uri.clone();
        head.timestamp = base;

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![second, first]),
            &make_cfg_with_headers(vec!["content-length"]),
        );
        assert_eq!(v.as_ref().map(|f| f.violation.as_str()), expected, "{v:?}");
        if let Some(f) = v {
            assert!(f.message.contains(&format!("({newer})")), "{}", f.message);
        }
    }

    #[test]
    fn content_length_missing_on_head_is_allowed() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("content-length", "10")]);
        let mut head = make_head_with_headers(&[]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["content-length"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn vary_missing_on_head_is_allowed() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("vary", "accept-encoding")]);
        let mut head = make_head_with_headers(&[]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["vary"]),
        );
        assert!(v.is_none());
    }

    // A GET followed by two HEADs: the second HEAD's immediately preceding
    // transaction is the first HEAD, and the GET is still the evidence.
    #[test]
    fn the_most_recent_get_is_found_past_an_intervening_head() {
        let get = make_prev_with_headers(&[("content-language", "en")]);
        let mut earlier_head = make_head_with_headers(&[]);
        earlier_head.request.uri = get.request.uri.clone();
        let mut head = make_head_with_headers(&[]);
        head.request.uri = get.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &HeadResponseHeadersMatchGet,
            &head,
            // newest first
            &crate::transaction_history::TransactionHistory::from_transactions(vec![
                earlier_head,
                get,
            ]),
            &make_cfg_with_headers(vec!["content-language"]),
        );
        assert!(v.is_some());
    }

    /// Run the HEAD against a history of GETs given oldest first, as they
    /// happened, on one URI.
    fn after(
        gets: Vec<crate::http_transaction::HttpTransaction>,
        head: &crate::http_transaction::HttpTransaction,
        headers: Vec<&str>,
    ) -> Option<Violation> {
        let mut head = head.clone();
        let mut gets: Vec<_> = gets
            .into_iter()
            .map(|mut g| {
                g.request.uri = "http://example.com/one".into();
                g
            })
            .collect();
        head.request.uri = "http://example.com/one".into();
        gets.reverse();
        let history = crate::transaction_history::TransactionHistory::from_transactions(gets);
        crate::test_helpers::run_rule(
            &HeadResponseHeadersMatchGet,
            &crate::test_helpers::recorded_after(head, &history),
            &history,
            &make_cfg_with_headers(headers),
        )
    }

    /// Two GETs that already disagree about the length are a resource that is
    /// not holding still, and a HEAD matching either of them, or neither, has
    /// shown nothing about the server. Two that agree still measure it.
    #[rstest]
    #[case(&["1951131", "1951116"], "1951131", false)]
    #[case(&["1951131", "1951116"], "1951116", false)]
    #[case(&["1951131", "1951116"], "5", false)]
    #[case(&["1951131", "1951131"], "5", true)]
    #[case(&["1951131", "1951131"], "1951131", false)]
    #[case(&["7", "1951131", "1951131"], "5", false)]
    fn gets_that_disagree_with_each_other_convict_no_head(
        #[case] gets: &[&str],
        #[case] head_len: &str,
        #[case] expect_finding: bool,
    ) {
        let gets = gets
            .iter()
            .map(|len| make_prev_with_headers(&[("content-length", len)]))
            .collect();
        let head = make_head_with_headers(&[("content-length", head_len)]);
        let found = after(gets, &head, vec!["content-length"]);
        assert_eq!(found.is_some(), expect_finding, "{found:?}");
    }

    /// The same agreement is asked of every field, and a length delivered by a
    /// chunked GET counts as that GET's answer beside another's declaration.
    #[test]
    fn the_agreement_is_asked_field_by_field() {
        let head =
            make_head_with_headers(&[("content-type", "text/html"), ("content-length", "5")]);

        // The GETs disagree about the type and agree about the length: the type
        // is not reported and the length is.
        let found = after(
            vec![
                make_prev_with_headers(&[("content-type", "text/plain"), ("content-length", "9")]),
                make_prev_with_headers(&[("content-type", "text/html"), ("content-length", "9")]),
            ],
            &head,
            vec!["content-type", "content-length"],
        )
        .expect("the length is still measured");
        assert!(found.message.contains("Content-Length"), "{found:?}");

        // A chunked GET that delivered nine octets agrees with one that declared
        // nine, and the HEAD is measured against the declaration.
        let mut chunked = make_prev_with_headers(&[("transfer-encoding", "chunked")]);
        chunked.response.as_mut().expect("response").body_length = Some(9);
        let found = after(
            vec![chunked, make_prev_with_headers(&[("content-length", "9")])],
            &head,
            vec!["content-length"],
        )
        .expect("two readings of nine octets are one answer");
        assert!(found.message.contains("differs from GET (9)"), "{found:?}");
    }

    /// RFC 9111 § 4.1: a GET answered under `Vary: Accept-Encoding` to a
    /// request that asked for gzip selected a representation the HEAD did
    /// not, so its length is no evidence about the HEAD's. A HEAD presenting
    /// the same selecting field is measured against it as before, and a GET
    /// answered under `Vary: *` selected something no request can present.
    #[rstest]
    #[case(Some("gzip"), "Accept-Encoding", None, false)]
    #[case(None, "Accept-Encoding", Some("gzip"), false)]
    #[case(Some("gzip"), "Accept-Encoding", Some("br"), false)]
    #[case(Some("gzip"), "Accept-Encoding", Some("gzip"), true)]
    #[case(None, "Accept-Encoding", None, true)]
    #[case(Some("gzip"), "Accept-Language", None, true)]
    #[case(Some("gzip"), "*", Some("gzip"), false)]
    fn a_get_that_selected_another_representation_is_no_yardstick(
        #[case] get_asked: Option<&str>,
        #[case] vary: &str,
        #[case] head_asked: Option<&str>,
        #[case] expect_finding: bool,
    ) {
        fn asked(encoding: Option<&str>) -> Vec<(&str, &str)> {
            encoding
                .map(|e| ("accept-encoding", e))
                .into_iter()
                .collect()
        }
        let mut get = make_prev_with_headers(&[("vary", vary), ("content-length", "234714")]);
        get.request.headers = crate::test_helpers::make_headers_from_pairs(&asked(get_asked));
        let mut head = make_head_with_headers(&[("vary", vary), ("content-length", "1004024")]);
        head.request.headers = crate::test_helpers::make_headers_from_pairs(&asked(head_asked));

        let found = after(vec![get], &head, vec!["content-length"]);
        assert_eq!(found.is_some(), expect_finding, "{found:?}");
    }

    #[test]
    fn no_previous_does_nothing() {
        let rule = HeadResponseHeadersMatchGet;
        let head = make_head_with_headers(&[("etag", "\"v1\"")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg_with_headers(vec!["etag"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn previous_with_different_uri_ignored() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("etag", "\"v1\"")]);
        let mut head = make_head_with_headers(&[("etag", "\"v1\"")]);
        // different URIs
        head.request.uri = "/other".parse().unwrap();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["etag"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn previous_not_get_ignored() {
        let rule = HeadResponseHeadersMatchGet;
        let mut prev = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        prev.request.method = "POST".to_string();
        let mut head = make_head_with_headers(&[]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["etag"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn non_utf8_header_value_counts_as_presence() {
        // A value `to_str` refuses is still a field the GET sent, and the HEAD
        // omitting it is the finding.
        let prev = with_raw_header(&make_prev_with_headers(&[]), "content-language", &[0xff]);
        let head = make_head_with_headers(&[]);

        assert!(check(&prev, &head, vec!["content-language"]).is_some());
    }

    /// § 8.8.1 names a hash of the representation data as an entity tag the
    /// server has only once the data is available, and a HEAD generates none;
    /// § 9.3.2 lets such a field be omitted. A different tag on both is the
    /// representation changing, read elsewhere; a dropped `Content-Type` is
    /// still the finding.
    #[test]
    fn an_entity_tag_the_head_omits_is_not_a_difference() {
        let prev =
            make_prev_with_headers(&[("etag", "\"1a2b3c\""), ("content-type", "text/plain")]);
        let head = make_head_with_headers(&[("content-type", "text/plain")]);
        assert!(check(&prev, &head, vec!["etag", "content-type"]).is_none());

        let head = make_head_with_headers(&[("etag", "\"1a2b3c\"")]);
        let found =
            check(&prev, &head, vec!["etag", "content-type"]).expect("Content-Type dropped");
        assert!(
            found.message.contains("'content-type'"),
            "{}",
            found.message
        );
    }

    #[test]
    fn header_name_case_insensitive_is_accepted() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("ETAG", "\"v1\"")]);
        let mut head = make_head_with_headers(&[("etag", "\"v1\"")]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["etag"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn parse_config_requires_headers_array() {
        let cfg = crate::config::Config::default();
        let rule = HeadResponseHeadersMatchGet;
        let res = rule.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn parse_config_rejects_empty_headers_array() {
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "head_response_headers_match_get",
        ]);
        cfg.rules.insert(
            "head_response_headers_match_get".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert("headers".into(), toml::Value::Array(vec![]));
                t
            }),
        );

        let rule = HeadResponseHeadersMatchGet;
        let res = rule.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn parse_config_rejects_non_string_headers_item() {
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "head_response_headers_match_get",
        ]);
        cfg.rules.insert(
            "head_response_headers_match_get".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "headers".into(),
                    toml::Value::Array(vec![toml::Value::Integer(1)]),
                );
                t
            }),
        );

        let rule = HeadResponseHeadersMatchGet;
        let res = rule.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn parse_config_lowercases_headers_items() -> anyhow::Result<()> {
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "head_response_headers_match_get",
        ]);
        cfg.rules.insert(
            "head_response_headers_match_get".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "headers".into(),
                    toml::Value::Array(vec![toml::Value::String("ETag".into())]),
                );
                t
            }),
        );

        let parsed = HeadResponseHeadersMatchGet.prepare(&cfg)?;
        let parsed: &crate::helpers::rule_config::HeaderNameList =
            parsed.state.downcast_ref().expect("header name list state");
        assert!(parsed.headers.contains(&"etag".to_string()));
        Ok(())
    }

    /// Run the rule over a GET/HEAD pair on one resource.
    ///
    /// Every case needs the two transactions to name the same request-target,
    /// and writing that line per test is what let one of them assert a verdict
    /// the rule reached for a reason the test never named.
    fn check(
        prev: &crate::http_transaction::HttpTransaction,
        head: &crate::http_transaction::HttpTransaction,
        headers: Vec<&str>,
    ) -> Option<Violation> {
        let mut head = head.clone();
        head.request.uri = prev.request.uri.clone();
        crate::test_helpers::run_rule(
            &HeadResponseHeadersMatchGet,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev.clone()]),
            &make_cfg_with_headers(headers),
        )
    }

    /// Replace a response's headers with raw octets a `&str` cannot carry.
    fn with_raw_header(
        tx: &crate::http_transaction::HttpTransaction,
        name: &'static str,
        bytes: &[u8],
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = tx.clone();
        let resp = tx.response.as_ref().unwrap();
        let mut hm = resp.headers.clone();
        hm.insert(name, HeaderValue::from_bytes(bytes).unwrap());
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: resp.status,
            version: resp.version.clone(),
            headers: hm,
            body_length: resp.body_length,
            body_interrupted: false,
            trailers: None,
        });
        tx
    }

    #[test]
    fn header_value_mismatch_reports_violation() {
        let prev = make_prev_with_headers(&[("content-type", "text/plain")]);
        let head = make_head_with_headers(&[("content-type", "text/html")]);

        let v = check(&prev, &head, vec!["content-type"]);
        assert!(v.is_some());
        assert!(v
            .unwrap()
            .message
            .contains("Header 'content-type' value differs"));
    }

    // The representation is free to change between the two exchanges, and both
    // validators say when it did — §8.8's sentence is why a difference in
    // anything else is then not this rule's finding.
    #[test]
    fn etag_difference_declines_the_whole_comparison() {
        let prev = make_prev_with_headers(&[("etag", "\"v1\""), ("content-type", "text/plain")]);
        let head = make_head_with_headers(&[("etag", "\"v2\""), ("content-type", "text/html")]);

        assert!(check(&prev, &head, vec!["etag", "content-type"]).is_none());
    }

    #[test]
    fn last_modified_difference_declines_the_whole_comparison() {
        let prev = make_prev_with_headers(&[
            ("last-modified", "Tue, 15 Nov 1994 12:45:26 GMT"),
            ("content-type", "text/plain"),
        ]);
        let head = make_head_with_headers(&[
            ("last-modified", "Wed, 16 Nov 1994 12:45:26 GMT"),
            ("content-type", "text/html"),
        ]);

        assert!(check(&prev, &head, vec!["content-type"]).is_none());
    }

    // A weak tag and its strong twin name one representation (§8.8.3.2's weak
    // comparison), so the comparison runs — and the field values still differ,
    // which is §9.3.2's finding.
    #[test]
    fn weak_and_strong_form_of_one_tag_is_still_compared() {
        let prev = make_prev_with_headers(&[("etag", "W/\"v1\"")]);
        let head = make_head_with_headers(&[("etag", "\"v1\"")]);

        let v = check(&prev, &head, vec!["etag"]);
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("Header 'etag' value differs"));
    }

    // §15: two responses reporting different results are not each other's
    // counterfactual.
    #[test]
    fn different_status_codes_decline() {
        let prev = make_prev_with_headers(&[("content-type", "text/plain")]);
        let mut head = make_head_with_headers(&[("content-type", "text/html")]);
        head.response.as_mut().unwrap().status = 404;

        assert!(check(&prev, &head, vec!["content-type"]).is_none());
    }

    // §9.1: the method token is case-sensitive, in both positions.
    #[test]
    fn lowercase_head_is_not_the_head_method() {
        let prev = make_prev_with_headers(&[("etag", "\"v1\"")]);
        let mut head = make_head_with_headers(&[]);
        head.request.method = "head".to_string();

        assert!(check(&prev, &head, vec!["etag"]).is_none());
    }

    #[test]
    fn lowercase_get_is_not_the_get_method() {
        let mut prev = make_prev_with_headers(&[("etag", "\"v1\"")]);
        prev.request.method = "get".to_string();
        let head = make_head_with_headers(&[]);

        assert!(check(&prev, &head, vec!["etag"]).is_none());
    }

    // Equality of two field values is equality of two octet strings; `to_str`
    // refusing `obs-text` is not a reason to stop comparing.
    #[test]
    fn non_utf8_values_that_differ_are_reported() {
        let prev = with_raw_header(&make_prev_with_headers(&[]), "content-type", &[0xff]);
        let head = with_raw_header(&make_head_with_headers(&[]), "content-type", &[0xfe]);

        assert!(check(&prev, &head, vec!["content-type"]).is_some());
    }

    #[test]
    fn non_utf8_values_that_match_are_not_reported() {
        let prev = with_raw_header(&make_prev_with_headers(&[]), "content-type", &[0xff]);
        let head = with_raw_header(&make_head_with_headers(&[]), "content-type", &[0xff]);

        assert!(check(&prev, &head, vec!["content-type"]).is_none());
    }

    // §5.2: several field lines are one value, so reading the first measures
    // half of it.
    #[test]
    fn field_written_across_two_lines_is_compared_whole() {
        let prev =
            make_prev_with_headers(&[("cache-control", "no-cache"), ("cache-control", "private")]);
        let head = make_head_with_headers(&[("cache-control", "no-cache")]);

        assert!(check(&prev, &head, vec!["cache-control"]).is_some());
    }

    // RFC 9112 §6.1: the indication is not required and any recipient may
    // remove the codings, so its value is not comparable either.
    #[test]
    fn transfer_encoding_value_difference_is_not_reported() {
        let prev = make_prev_with_headers(&[("transfer-encoding", "gzip, chunked")]);
        let head = make_head_with_headers(&[("transfer-encoding", "chunked")]);

        assert!(check(&prev, &head, vec!["transfer-encoding"]).is_none());
    }

    // §8.6's MUST NOT is about a count of octets, and a chunked GET declares
    // none — the octets it delivered are the same count, measured.
    #[test]
    fn content_length_compared_against_the_octets_a_chunked_get_delivered() {
        let mut prev = make_prev_with_headers(&[("transfer-encoding", "chunked")]);
        prev.response.as_mut().unwrap().body_length = Some(7);
        let head = make_head_with_headers(&[("content-length", "42")]);

        let v = check(&prev, &head, vec!["content-length"]);
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("7 octets"));
    }

    #[test]
    fn content_length_matching_a_chunked_gets_octets_is_not_reported() {
        let mut prev = make_prev_with_headers(&[("transfer-encoding", "chunked")]);
        prev.response.as_mut().unwrap().body_length = Some(42);
        let head = make_head_with_headers(&[("content-length", "42")]);

        assert!(check(&prev, &head, vec!["content-length"]).is_none());
    }

    #[test]
    fn head_has_unchecked_header_is_ignored() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[]);
        let mut head = make_head_with_headers(&[("x-foo", "bar")]);
        head.request.uri = prev.request.uri.clone();

        // 'x-foo' is not in the configured headers list -> should be ignored
        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["etag"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn transfer_encoding_on_head_allowed_when_prev_missing() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[]);
        let mut head = make_head_with_headers(&[("transfer-encoding", "chunked")]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["transfer-encoding"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn transfer_encoding_missing_on_head_is_allowed() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("transfer-encoding", "chunked")]);
        let mut head = make_head_with_headers(&[]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["transfer-encoding"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn content_length_prev_invalid_is_ignored() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("content-length", "abc")]);
        let mut head = make_head_with_headers(&[("content-length", "5")]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["content-length"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn vary_order_different_but_same_members_ok() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("vary", "Accept-Encoding, Accept")]);
        let mut head = make_head_with_headers(&[("vary", "accept, accept-encoding")]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["vary"]),
        );
        assert!(v.is_none());
    }

    /// A member written twice is the same set as one written once.
    #[test]
    fn vary_repeated_member_is_the_same_set() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("vary", "Accept-Encoding, Accept-Encoding,Cookie")]);
        let mut head = make_head_with_headers(&[("vary", "cookie, accept-encoding")]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule_all(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["vary"]),
        );
        assert!(v.is_empty(), "{v:?}");
    }

    #[test]
    fn vary_different_members_reports_violation() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("vary", "a, b")]);
        let mut head = make_head_with_headers(&[("vary", "a, c")]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["vary"]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("Vary"));
    }

    /// `vary_different_members_reports_violation` with the difference written as
    /// the one octet the recipient's walk used to erase. `Vary = #( "*" /
    /// field-name )` and `field-name = token`, so `b<%xA0>` is not the member
    /// `b` — the two responses advertise different sets, which is the finding.
    /// `str::trim` made them the same set, and the comparison here is over a
    /// value read one `char` per octet, so %xA0 arrives as itself.
    #[test]
    fn vary_members_differing_by_one_obs_text_octet_report() {
        let rule = HeadResponseHeadersMatchGet;
        let mut prev = make_prev_with_headers(&[]);
        prev.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_octet_pairs(&[("vary", b"a, b\xA0".as_slice())]);
        let mut head = make_head_with_headers(&[("vary", "a, b")]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev.clone()]),
            &make_cfg_with_headers(vec!["vary"]),
        );
        assert!(
            v.as_ref().is_some_and(|v| v.message.contains("Vary")),
            "{v:?}"
        );
    }

    #[test]
    fn previous_response_missing_is_ignored() {
        let rule = HeadResponseHeadersMatchGet;
        let mut prev = crate::test_helpers::make_test_transaction();
        prev.request.method = "GET".to_string();
        prev.response = None;

        let mut head = make_head_with_headers(&[("etag", "\"v1\"")]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["etag"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn multiple_headers_mismatch_reports_violation() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("etag", "\"v1\""), ("content-type", "text/plain")]);
        let mut head = make_head_with_headers(&[("etag", "\"v1\""), ("content-type", "text/html")]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["etag", "content-type"]),
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("content-type"));
    }

    #[test]
    fn accept_encoding_order_mismatch_reports_violation() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("accept-encoding", "gzip, deflate")]);
        let mut head = make_head_with_headers(&[("accept-encoding", "deflate, gzip")]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["accept-encoding"]),
        );
        assert!(v.is_some());
    }

    #[test]
    fn validate_parses_config() -> anyhow::Result<()> {
        let mut full_cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "head_response_headers_match_get",
        ]);
        full_cfg.rules.insert(
            "head_response_headers_match_get".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "headers".into(),
                    toml::Value::Array(vec![toml::Value::String("etag".into())]),
                );
                t
            }),
        );

        let arc = HeadResponseHeadersMatchGet.prepare(&full_cfg)?;
        let arc: &crate::helpers::rule_config::HeaderNameList =
            arc.state.downcast_ref().expect("header name list state");
        assert!(arc.headers.contains(&"etag".to_string()));
        Ok(())
    }

    #[test]
    fn parse_config_rejects_headers_not_array() {
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "head_response_headers_match_get",
        ]);
        cfg.rules.insert(
            "head_response_headers_match_get".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert("headers".into(), toml::Value::String("etag".into()));
                t
            }),
        );

        let res = HeadResponseHeadersMatchGet.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn parse_config_rejects_non_table_rule_cfg() {
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "head_response_headers_match_get",
        ]);
        cfg.rules.insert(
            "head_response_headers_match_get".into(),
            toml::Value::String("not a table".into()),
        );

        let res = HeadResponseHeadersMatchGet.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn head_missing_response_is_ignored() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("etag", "\"v1\"")]);
        // create a HEAD transaction without a response
        let mut head = crate::test_helpers::make_test_transaction();
        head.request.method = "HEAD".to_string();
        head.response = None;
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["etag"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn multiple_content_length_values_in_prev_are_ignored() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[("content-length", "10"), ("content-length", "20")]);
        let mut head = make_head_with_headers(&[("content-length", "10")]);
        head.request.uri = prev.request.uri.clone();

        // validate_content_length on prev will error -> rule must be lenient
        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["content-length"]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn configured_header_missing_in_both_is_ignored() {
        let rule = HeadResponseHeadersMatchGet;
        let prev = make_prev_with_headers(&[]);
        let mut head = make_head_with_headers(&[]);
        head.request.uri = prev.request.uri.clone();

        let v = crate::test_helpers::run_rule(
            &rule,
            &head,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![prev]),
            &make_cfg_with_headers(vec!["etag"]),
        );
        assert!(v.is_none());
    }

    /// Nothing else runs a rule's published examples through it. Each snippet
    /// is a run of exchanges, two blocks each — every observed GET's request
    /// and response in the order they happened, then the HEAD's — and the
    /// fields config_example.toml ships are what judge them.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::Compliance;

        fn exchange(request: &str, response: &str) -> crate::http_transaction::HttpTransaction {
            let mut lines = request.lines();
            let request_line = lines.next().expect("a request has a request line");
            let parts: Vec<&str> = request_line.split(' ').collect();
            let [method, target, "HTTP/1.1"] = parts.as_slice() else {
                panic!("not a request line: {request_line:?}");
            };
            let request_fields: Vec<(&str, &str)> = lines
                .map(|line| {
                    line.split_once(": ")
                        .unwrap_or_else(|| panic!("not a field line: {line:?}"))
                })
                .collect();

            let mut lines = response.lines();
            let status_line = lines.next().expect("a response has a status line");
            let status: u16 = status_line
                .strip_prefix("HTTP/1.1 ")
                .and_then(|rest| rest.split(' ').next())
                .and_then(|code| code.parse().ok())
                .unwrap_or_else(|| panic!("not a status line: {status_line:?}"));
            let fields: Vec<(&str, &str)> = lines
                .map(|line| {
                    line.split_once(": ")
                        .unwrap_or_else(|| panic!("not a field line: {line:?}"))
                })
                .collect();

            let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &fields);
            tx.request.method = (*method).to_string();
            tx.request.uri = (*target).to_string();
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&request_fields);
            tx
        }

        let mut saw_a_finding = false;
        for ex in HeadResponseHeadersMatchGet.examples() {
            let blocks: Vec<&str> = ex.snippet.split("\n\n").collect();
            let mut exchanges: Vec<crate::http_transaction::HttpTransaction> = blocks
                .chunks(2)
                .map(|pair| {
                    let [req, resp] = pair else {
                        panic!("a request without its response: {:?}", ex.snippet);
                    };
                    exchange(req, resp)
                })
                .collect();
            let head = exchanges.pop().expect("a HEAD exchange");
            assert!(
                !exchanges.is_empty(),
                "no GET before the HEAD: {:?}",
                ex.snippet
            );
            // The history is newest first.
            exchanges.reverse();

            let found = crate::test_helpers::run_rule(
                &HeadResponseHeadersMatchGet,
                &head,
                &crate::transaction_history::TransactionHistory::from_transactions(exchanges),
                &crate::test_helpers::make_shipped_config(&HeadResponseHeadersMatchGet),
            );

            match ex.compliance {
                Compliance::Compliant => assert!(
                    found.is_none(),
                    "example labelled Compliant is reported: {:?} -> {:?}",
                    ex.snippet,
                    found.map(|v| v.message)
                ),
                Compliance::NonCompliant => {
                    assert!(
                        found.is_some(),
                        "example labelled NonCompliant is not reported: {:?}",
                        ex.snippet
                    );
                    saw_a_finding = true;
                }
            }
        }
        assert!(saw_a_finding, "the guard ran without reaching a finding");
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "head_response_headers_match_get".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "headers".into(),
                    toml::Value::Array(vec![
                        toml::Value::String("etag".into()),
                        toml::Value::String("content-type".into()),
                    ]),
                );
                t
            }),
        );

        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
