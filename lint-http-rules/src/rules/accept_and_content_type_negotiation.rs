// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::accept::{ACCEPT_IGNORED, RFC_9110_12_4_1};
use crate::violations::qvalue::RFC_9110_12_4_2;
use crate::violations::ViolationDef;

pub struct AcceptAndContentTypeNegotiation;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_12_5_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("12.5.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.1",
    note: "Accept: the `#( media-range [ weight ] )` list, the three shapes a `media-range` takes and what the asterisk ranges over, the instruction to find `q` wherever it sits, and the media-range parameters this rule does not compare",
};
const RFC_9110_12_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("12.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-12.1",
    note: "Proactive negotiation: that a user agent cannot rely on its preferences being honoured, which is the same point as §12.4.1's from the client's side",
};
const RFC_9110_15_5_7: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("15.5.7"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.7",
    note:
        "406 (Not Acceptable): the status this rule suggests, an answer about the target resource's representations that can replace only a response carrying one",
};
const RFC_9110_15_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("15.4"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4",
    note: "Redirection 3xx: a request not yet fulfilled, which a 406 cannot replace, and the 304 that names a stored result and is still judged",
};
const RFC_9110_15_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("15.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5",
    note: "Client Error 4xx: the content explains the error, so the response is not a representation a 406 could stand in for",
};
const RFC_9110_15_6: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("15.6"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.6",
    note: "Server Error 5xx: the same sentence as §15.5, for an error the server made",
};
const RFC_9457_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9457",
    section: Some("3"),
    url: "https://www.rfc-editor.org/rfc/rfc9457.html#section-3",
    note: "Problem details: an example error in `application/problem+json` answering `Accept: application/json`, which the document calls allowed by HTTP",
};
const RFC_9110_8_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.3",
    note: "Content-Type: that recipients differ over which member of a duplicated field they act on, which is why a response with two Content-Type lines is not judged",
};

/// The one entry, and it is the field's purpose rather than its grammar.
///
/// Every way an `Accept` *value* can be wrong belongs to a production it
/// borrowed, and `accept_header_media_type_syntax` declares those. What this
/// rule reads is whether the response honoured the preference — advice, since
/// § 12.4.1 names disregarding the field as one of the two answers a server may
/// give, and the entry says so at length.
static DECLARED: &[&ViolationDef] = &[&ACCEPT_IGNORED];

impl RuleMeta for AcceptAndContentTypeNegotiation {
    fn id(&self) -> &'static str {
        "accept_and_content_type_negotiation"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Message Accept and Content-Type Negotiation")
    }

    fn description(&self) -> &'static str {
        "Report a response whose `Content-Type` is not covered by any `media-range` the request's `Accept` header listed with a non-zero weight — `Accept: application/json` answered with `Content-Type: text/html`. The suggested remedies are the two the specification names: send a representation the client asked for, or say so with `406 (Not Acceptable)`.\n\n**This is advice, not a conformance check, and the specification is explicit about it.** RFC 9110 §12.4.1 gives the origin server the choice in as many words: when no available representation is acceptable it \"can either honor the header field by sending a 406 (Not Acceptable) response or disregard the header field by treating the response as if it is not subject to content negotiation\". §12.1 says the same from the other side — a user agent \"cannot rely on proactive negotiation preferences being consistently honored\". So **a message this rule reports may be perfectly conforming**, and the finding is worded as a suggestion because that is all it can be. It is worth having anyway: a response the client cannot use is usually not what the server meant to send.\n\n**A redirect or an error is never reported, and neither is a 406.** The 406 is a status with one meaning, an answer about the target resource's representations, so it can stand in only for a response whose content is the representation the negotiation selected: a 2xx, or a 304 naming the stored one. A 3xx says the request is not fulfilled yet, and a 4xx or 5xx carries the explanation of an error that RFC 9110 §15.5 and §15.6 ask for; a 406 in place of either would drop what the status said. RFC 9457 §3 prints `Accept: application/json` answered by a 422 in `application/problem+json` and calls it allowed by HTTP. A 406 itself is the server taking the other branch of the choice.\n\n**Weights:** a member with `q=0` is a refusal and does not count as accepting anything. `q` is read wherever it appears in the member and its name is matched case-insensitively, which is what §12.5.1 tells recipients to do. A `q` whose value is not a `qvalue` (`q=-1`, `q=0.0001`, `q=1e-9`) is not a weight at all; the member keeps the default weight of 1, and reporting the malformed value is `accept_header_media_type_syntax`'s job.\n\n**Nothing is reported when the question has no answer.** If no member of `Accept` is a `media-range` — `Accept: *`, `Accept: not-a-media-range`, an empty value — then no preference was expressed that this rule can read, and naming the response for a defect in the request would be the wrong finding about the wrong message. Likewise if the response carries more than one `Content-Type` field line: recipients differ over which one they act on, so which media type the client actually got is unknown.\n\n**Quoting that never closes is declined too.** After a stray `\"` no separator can be trusted — the rest of the field collapses into one member — so `Accept: text/html;foo=\"x, application/json` is not reported against an `application/json` response it plainly asks for.\n\n**The most specific range decides.** §12.5.1 makes a more specific reference take precedence, so `Accept: text/*, text/html;q=0` refuses `text/html` though `text/*` accepts it, and `text/*;q=0, text/html` accepts it. A range's media type parameters make it more specific only for a response carrying each of them: a refusal of `text/html;level=1` does not refuse a bare `text/html`.\n\n**Known leniency: an accepting range's parameters are not required of the response.** `text/plain;format=flowed` and `text/plain;format=fixed` are different preferences, and a range accepting one is read as accepting the type, which can only make this rule quieter — a response whose *parameters* nobody asked for goes unmentioned."
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// A transaction rule: it reads a request field and a response field and
    /// compares them, so neither half alone is its subject. Accept is the
    /// request side of proactive negotiation — the field a user agent sends to
    /// state a preference — and Content-Type is what the response came back
    /// with. (Accept may also appear in a response, where §12.5.1 says it
    /// describes a *subsequent* request; that is a different field's job and
    /// this rule does not read it.)
    /// cite(RFC 9110 § 12.5.1): "The "Accept" header field can be used by user agents to specify their preferences regarding response media types."
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_12_4_1,
            RFC_9110_12_5_1,
            RFC_9110_12_4_2,
            RFC_9110_12_1,
            RFC_9110_15_5_7,
            RFC_9110_15_4,
            RFC_9110_15_5,
            RFC_9110_15_6,
            RFC_9457_3,
            RFC_9110_8_3,
        ]
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "GET /resource HTTP/1.1\nAccept: application/json\n\nHTTP/1.1 200 OK\nContent-Type: application/json; charset=utf-8",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a range covers every subtype of its type)"),
                snippet: "GET /resource HTTP/1.1\nAccept: text/*\n\nHTTP/1.1 200 OK\nContent-Type: text/html; charset=utf-8",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the server honoured the header instead of disregarding it)"),
                snippet: "GET /resource HTTP/1.1\nAccept: application/json\n\nHTTP/1.1 406 Not Acceptable\nContent-Type: text/html; charset=utf-8",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(an error explains itself in its own format, and a 406 would replace the error)"),
                snippet: "POST /details HTTP/1.1\nAccept: application/json\n\nHTTP/1.1 422 Unprocessable Content\nContent-Type: application/problem+json",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "GET /resource HTTP/1.1\nAccept: application/json\n\nHTTP/1.1 200 OK\nContent-Type: text/html; charset=utf-8",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a weight of zero is a refusal)"),
                snippet: "GET /resource HTTP/1.1\nAccept: text/html;q=0\n\nHTTP/1.1 200 OK\nContent-Type: text/html; charset=utf-8",
            },
        ]
    }
}

impl Rule for AcceptAndContentTypeNegotiation {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            // What this rule is, stated before anything it does: an advisory, not a
            // conformance check. RFC 9110 gives the origin server the choice
            // outright — a representation the Accept header does not cover may be
            // sent, and the header simply disregarded — so a message this rule
            // reports may be entirely conforming. §12.1 says the same from the
            // client's side. What is left is worth saying anyway, because a
            // response the client cannot use is usually not what the server meant
            // to send; it is a suggestion, and the finding is worded as one.
            // cite(RFC 9110 § 12.4.1): "If a content negotiation header field is present in a request and none of the available representations for the response can be considered acceptable according to it, the origin server can either honor the header field by sending a 406 (Not Acceptable) response or disregard the header field by treating the response as if it is not subject to content negotiation for that request header field."
            // cite(RFC 9110 § 12.1): "A user agent cannot rely on proactive negotiation preferences being consistently honored, since the origin server might not implement proactive negotiation for the requested resource or might decide that sending a response that doesn't conform to the user agent's preferences is better than sending a 406 (Not Acceptable) response."
            //
            // The whole Accept field, not its first line. `Accept` is a list field,
            // so a sender may spread its members over several field lines and a
            // recipient recombines them into one comma-separated list — reading
            // only the first announced that a response was unacceptable to a client
            // that had listed it on the second. The helper performs exactly the
            // §5.3 recombination, and reads the lines as written: a parameter may
            // carry `obs-text` in a quoted-string, and a decode refusing it took
            // every media range written beside it out of the comparison.
            // cite(RFC 9110 § 12.5.1): "Accept = #( media-range [ weight ] )"
            let accept = crate::helpers::headers::combined_field_value_as_written(
                &tx.request.headers,
                "accept",
            );
            let accept = accept.as_deref();
            let resp = tx.response.as_ref()?;

            // One Content-Type, or no opinion. With two field lines there is no
            // single media type the response sent: RFC 9110 §8.3 says recipients
            // differ over which member of a duplicated Content-Type they act on, so
            // whether the client got something it asked for depends on which one it
            // reads. Judging the first would be a guess dressed as a finding. The
            // duplication itself is `content_type_valid`'s to report.
            // cite(RFC 9110 § 8.3): "Recipients often attempt to handle this error by using the last syntactically valid member of the list, leading to potential interoperability and security issues if different implementations have different error handling behaviors."
            let mut cts = resp.headers.get_all("content-type").iter();
            // As written, for the same reason as `Accept` above.
            let content_type = &crate::helpers::headers::field_line_as_written(cts.next()?);
            if cts.next().is_some() {
                return None;
            }

            // The 406 is the *other* branch of §12.4.1's choice, and it is a status
            // with one meaning: an answer about the target resource's
            // representations. So it can stand in for a response whose content is
            // the representation the negotiation selected -- a 2xx, or a 304 naming
            // the one stored -- and for nothing else. A redirect says the request is
            // not fulfilled yet, and its content is a note beside the `Location` the
            // client follows; an error's content is the explanation of the error
            // that §15.5 and §15.6 ask for. A 406 in place of either would drop what
            // the status said: a 429 would stop saying when to retry, and a 404 that
            // the resource is not there. RFC 9457 prints the error half as its own
            // example, `Accept: application/json` answered by a 422 in
            // `application/problem+json`, and calls it allowed; the same error as
            // `application/json` is `problem_details_missing`'s advice, so a finding
            // here left an API no error format that drew nothing. A 406 itself is
            // the server having taken the branch, and suggesting one to it would be
            // the rule arguing with itself.
            // cite(RFC 9110 § 15.5.7): "The 406 (Not Acceptable) status code indicates that the target resource does not have a current representation that would be acceptable to the user agent"
            // cite(RFC 9110 § 15.4): "The 3xx (Redirection) class of status code indicates that further action needs to be taken by the user agent in order to fulfill the request."
            // cite(RFC 9110 § 15.4): "Redirection to a previously stored result, as in the 304 (Not Modified) status code."
            // cite(RFC 9110 § 15.5): "Except when responding to a HEAD request, the server SHOULD send a representation containing an explanation of the error situation, and whether it is a temporary or permanent condition."
            // cite(RFC 9110 § 15.6): "Except when responding to a HEAD request, the server SHOULD send a representation containing an explanation of the error situation, and whether it is a temporary or permanent condition."
            // cite(RFC 9457 § 3): "Note also that the API has responded with the "application/problem+json" type, even though the client did not list it in Accept, as is allowed by HTTP (see Section 12.5.1 of [HTTP])."
            if (300..600).contains(&resp.status) && resp.status != 304 {
                return None;
            }

            // No Accept, no preference, nothing to be inconsistent with. §12.4.1
            // says what an absent negotiation field means, so this is a licensed
            // silence rather than a shortcut.
            // cite(RFC 9110 § 12.4.1): "For each of the content negotiation fields, a request that does not contain the field implies that the sender has no preference on that dimension of negotiation."
            let accept = accept?;

            // Parse response Content-Type media-type
            let parsed_ct = match crate::helpers::media_type::parse_media_type(content_type) {
                Ok(p) => p,
                Err(_) => return None, // content-type parsing is handled by other rules
            };

            // Whether the header expressed a preference this rule could read at
            // all. A finding here says the response is not among the media types
            // the client asked for, and that is a claim about what the client
            // asked for — so it needs at least one member that is a `media-range`.
            let mut readable_preference = false;

            // An odd number of DQUOTEs means the quoting never closes, and then no
            // separator after it is a separator — both splitters below swallow the
            // rest of the field into one member. A finding drawn from that would be
            // a false statement about the request:
            //
            //     Accept: text/html;foo="x, application/json
            //
            // plainly lists `application/json`, and the response was reported for
            // not being it. The value is malformed either way — `"` is not a
            // `tchar` in an unquoted parameter value — so nothing conforming is
            // lost, and `accept_header_media_type_syntax` is the rule that
            // reports the malformed header.
            if !crate::helpers::list::quoting_is_balanced(accept) {
                return None;
            }
            // Quote-aware, because a comma inside a quoted parameter value is not a
            // list separator. A raw `split(',')` cut such a value apart and read the
            // pieces as members of their own, so `text/plain;foo="a,image/png,b"` —
            // which accepts `text/plain` and nothing else — was read as accepting
            // `image/png` too, and a response nobody asked for went unreported.
            // Every member that applies to the response's media type, with how
            // specific it is and whether it refuses: § 12.5.1 has the most
            // specific reference take precedence, so `text/*, text/html;q=0`
            // refuses `text/html` though `text/*` accepts it.
            // cite(RFC 9110 § 12.5.1): "If more than one media range applies to a given type, the most specific reference has precedence."
            let mut applicable: Vec<((bool, bool, usize), bool)> = Vec::new();
            let response_params: Vec<(&str, &str)> = parsed_ct
                .params
                .map(|p| {
                    crate::helpers::parameter::parameters(p)
                        .filter_map(Result::ok)
                        .map(|p| (p.name, p.value))
                        .collect()
                })
                .unwrap_or_default();
            for member in crate::helpers::list::split_commas_respecting_quotes(accept) {
                if member.is_empty() {
                    continue;
                }
                // Quote-aware for the same reason the comma split is: a `;` inside
                // a quoted parameter value does not start a parameter. A raw
                // `split(';')` read the pieces as parameters, so a `q=0` sitting
                // inside some other value — `foo="a;q=0;b=1"` — was taken for a
                // weight and the member declared unacceptable, when the member has
                // no weight at all and accepts everything it names.
                let mut parts =
                    crate::helpers::list::split_semicolons_respecting_quotes(member).into_iter();
                let media = match parts.next() {
                    Some(m) => m,
                    None => continue,
                };
                // `media-range` is one of three shapes, and a bare `*` is none of
                // them: the asterisk groups media *types* into ranges, so it stands
                // for a whole type or a whole subtype, never for the pair. A
                // wildcard type with a concrete subtype — `*/json` — is not a range
                // either, though it parses as a media-type.
                // cite(RFC 9110 § 12.5.1): "media-range    = ( "*/*" / ( type "/" "*" ) / ( type "/" subtype ) ) parameters"
                // cite(RFC 9110 § 12.5.1): "The asterisk "*" character is used to group media types into ranges, with "*/*" indicating all media types and "type/*" indicating all subtypes of that type."
                let range = match crate::helpers::media_type::parse_media_type(media) {
                    Ok(mr) if mr.type_ != "*" || mr.subtype == "*" => mr,
                    _ => continue,
                };
                readable_preference = true;

                // Every parameter is examined for the name `q`, not just the last
                // one, and the name is matched without regard to case. Both are
                // §12.5.1's instruction to recipients: senders *should* put the
                // weight last, and a recipient should find it wherever it is.
                // cite(RFC 9110 § 12.5.1): "Recipients SHOULD process any parameter named "q" as weight, regardless of parameter ordering."
                // cite(RFC 9110 § 5.6.6): "Parameter names are case-insensitive."
                //
                // A segment with no `=` names no weight and is skipped rather than
                // judged: that it derives from no `parameter` is
                // `accept_header_media_type_syntax`'s finding, and this rule
                // is only asking whether the member refuses what the response sent.
                let mut qval: Option<&str> = None;
                // The range's other parameters, which make it more specific.
                let mut extra: Vec<(&str, &str)> = Vec::new();
                for parameter in parts.filter_map(crate::helpers::parameter::parameter_of) {
                    let Ok(parameter) = parameter else { continue };
                    if parameter.name.eq_ignore_ascii_case("q") {
                        qval = Some(parameter.value);
                    } else {
                        extra.push((parameter.name, parameter.value));
                    }
                }

                // A weight of zero is a refusal, and that is the one thing a weight
                // tells this rule. But it says so only when it *is* a weight: the
                // meaning belongs to `qvalue`, and `q=-1` is not one. A raw
                // `parse::<f32>()` read that as less than zero and refused the
                // member on the strength of a value the grammar does not admit,
                // which turned a malformed Accept into a finding about the
                // response. Anything that is not a qvalue leaves the member at its
                // default weight of 1, which is also what a member with no `q` gets.
                // cite(RFC 9110 § 12.4.2): "The weight is normalized to a real number in the range 0 through 1, where 0.001 is the least preferred and 1 is the most preferred; a value of 0 means "not acceptable"."
                // cite(RFC 9110 § 12.4.2): "If no "q" parameter is present, the default weight is 1."
                let refuses = qval.is_some_and(|q| {
                    crate::helpers::qvalue::valid_qvalue(q)
                        && q.parse::<f32>().is_ok_and(|n| n == 0.0)
                });

                // The three shapes, matched by what each one ranges over: `*/*`
                // covers every media type, `type/*` every subtype of its type, and
                // `type/subtype` only itself. The asterisks are compared literally
                // because they are literals; the type and subtype tokens are
                // compared without regard to case because they are case-insensitive.
                //
                // The range's own parameters are not compared, and that is a
                // leniency rather than a reading of the grammar: §12.5.1 says a
                // range may carry media type parameters and that a more specific
                // range takes precedence, so `text/plain;format=flowed` and
                // `text/plain;format=fixed` are different preferences. Treating
                // them as one can only make this rule quieter, never noisier, which
                // suits an advisory — but it does mean a response whose parameters
                // nobody asked for goes unmentioned.
                // cite(RFC 9110 § 12.5.1): "The media-range can include media type parameters that are applicable to that range."
                // cite(RFC 9110 § 12.5.1): "If more than one media range applies to a given type, the most specific reference has precedence."
                // cite(RFC 9110 § 8.3.1): "The type and subtype tokens are case-insensitive."
                let type_matches =
                    range.type_ == "*" || range.type_.eq_ignore_ascii_case(parsed_ct.type_);
                let subtype_matches =
                    range.subtype == "*" || range.subtype.eq_ignore_ascii_case(parsed_ct.subtype);
                // A range with parameters is more specific only for a response
                // carrying each of them with the same value. An accepting range
                // still applies without them, the leniency this rule has always
                // kept; a refusing one applies only where they are carried, so a
                // refusal of `text/html;level=1` does not refuse `text/html`.
                let carries = |(name, value): &(&str, &str)| {
                    response_params.iter().any(|(n, v)| {
                        n.eq_ignore_ascii_case(name)
                            && crate::helpers::word::token_or_quoted_string(v).ok()
                                == crate::helpers::word::token_or_quoted_string(value).ok()
                    })
                };
                let carried = extra.iter().all(carries);
                if type_matches && subtype_matches && (carried || !refuses) {
                    let params = if carried { extra.len() } else { 0 };
                    applicable.push(((range.type_ != "*", range.subtype != "*", params), refuses));
                }
            }

            // No member was a media-range, so the header states no preference this
            // rule can read — `Accept: *`, `Accept: not-a-media-range`, or an empty
            // value. Saying the response "does not match" such a header would be a
            // claim about a preference nobody expressed, and it would name the
            // response for a defect that is in the request.
            // `accept_header_media_type_syntax` reports the malformed
            // header; this rule declines.
            if !readable_preference {
                return None;
            }

            let best = applicable.iter().map(|(rank, _)| *rank).max();
            let matched = applicable
                .iter()
                .any(|(rank, refuses)| Some(*rank) == best && !refuses);
            if !matched {
                // Two ways to be unacceptable, and the sentence says which: no
                // range names the type, or the most specific one that does
                // gives it the weight 0 ("not acceptable").
                // cite(RFC 9110 § 12.4.2): "The weight is normalized to a real number in the range 0 through 1, where 0.001 is the least preferred and 1 is the most preferred; a value of 0 means "not acceptable"."
                let why = if applicable.is_empty() {
                    "which names no media range the type falls in"
                } else {
                    "whose most specific media range for the type gives it the weight 0, \
                     \"not acceptable\""
                };
                // cite(RFC 9110 § 12.4.1): "If a content negotiation header field is present in a request and none of the available representations for the response can be considered acceptable according to it, the origin server can either honor the header field by sending a 406 (Not Acceptable) response or disregard the header field by treating the response as if it is not subject to content negotiation for that request header field."
                return Some(ctx.report_with(&ACCEPT_IGNORED, format!(
                        "Response Content-Type '{}' answers request Accept '{}', {why}; RFC 9110 \u{a7}12.4.1 lets an origin either honour the field with a 406 or disregard it, and this one disregarded it, so a client that cannot use the type is left to discard it: consider returning 406 Not Acceptable",
                        crate::helpers::shown::shown_in_finding(content_type), crate::helpers::shown::shown_in_finding(accept)
                    )));
            }

            None
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &AcceptAndContentTypeNegotiation;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// The rule's one finding and its id. `_ignored` is the ending for a
    /// directive that was not honoured, and here the specification names not
    /// honouring as one of two permitted answers — which is the whole reason
    /// the entry defaults to `info` and a `406` is never reported.
    /// The sentence says which way the type is unacceptable: no range names
    /// it, or the most specific range naming it weighs it 0, where `*/*`
    /// beside it does match and "does not match" was not true.
    #[rstest]
    #[case("application/json", "names no media range the type falls in")]
    #[case("text/html;q=0, */*", "gives it the weight 0")]
    fn an_unacceptable_type_says_why(#[case] accept: &str, #[case] why: &str) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("accept", accept)]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", "text/html")]);
        let found = crate::test_helpers::run_rule(
            &AcceptAndContentTypeNegotiation,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "accept_and_content_type_negotiation",
            ]),
        )
        .expect("a finding");
        assert!(found.message.contains(why), "{}", found.message);
    }

    #[test]
    fn a_preference_the_response_did_not_honour_names_the_field() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("accept", "application/json")]);
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", "text/html")]);
        let found = crate::test_helpers::run_rule(
            &AcceptAndContentTypeNegotiation,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "accept_and_content_type_negotiation",
            ]),
        )
        .expect("a finding");
        assert_eq!(found.violation, "accept_ignored");
    }

    #[rstest]
    #[case(Some("application/json"), Some("application/json"), 200, false)]
    #[case(Some("application/json"), Some("text/html"), 200, true)]
    #[case(Some("text/*"), Some("text/html; charset=utf-8"), 200, false)]
    #[case(Some("*/*"), Some("image/png"), 200, false)]
    #[case(Some("application/json;q=0"), Some("application/json"), 200, true)]
    #[case(Some("application/json;q=0"), Some("application/json"), 406, false)]
    // A 406 replaces only a response carrying the selected representation: a
    // 2xx, or a 304 naming the stored one. A redirect or an error says
    // something a 406 would drop, and the first row is RFC 9457 § 3's example.
    #[case(Some("application/json"), Some("application/problem+json"), 422, false)]
    #[case(Some("application/json"), Some("application/problem+json"), 429, false)]
    #[case(Some("application/json"), Some("text/html"), 404, false)]
    #[case(Some("application/json"), Some("text/html"), 503, false)]
    #[case(Some("application/json"), Some("text/html"), 301, false)]
    #[case(Some("application/json"), Some("text/html"), 300, false)]
    #[case(Some("application/json"), Some("text/html"), 201, true)]
    #[case(Some("application/json"), Some("text/html"), 206, true)]
    #[case(Some("application/json"), Some("text/html"), 304, true)]
    #[case(None, Some("application/json"), 200, false)]
    #[case(Some("application/json, text/html;q=0"), Some("text/html"), 200, true)]
    // A comma inside a quoted parameter value is not a list separator. This
    // header accepts `text/plain` and nothing else; reading the fragments as
    // members made it look like it accepted `image/png`.
    #[case(Some("text/plain;foo=\"a,image/png,b\""), Some("image/png"), 200, true)]
    // The real list is still split on the commas that are separators.
    #[case(
        Some("text/plain;foo=\"a,b\", image/png"),
        Some("image/png"),
        200,
        false
    )]
    // A `;` inside a quoted value does not start a parameter, so the `q=0` in
    // this member's `foo` value is not a weight and the member is acceptable.
    #[case(Some("text/html;foo=\"a;q=0;b=1\""), Some("text/html"), 200, false)]
    // A real weight of zero after a quoted value carrying one is still found.
    #[case(Some("text/html;foo=\"a;q=1\";q=0"), Some("text/html"), 200, true)]
    // The forms `qvalue` admits, at both ends of the range.
    #[case(Some("text/html;q=0"), Some("text/html"), 200, true)]
    // § 12.5.1's precedence: the most specific range that applies decides.
    #[case(Some("text/*, text/html;q=0"), Some("text/html"), 200, true)]
    #[case(
        Some("*/*, text/html;q=0"),
        Some("text/html; charset=utf-8"),
        200,
        true
    )]
    #[case(Some("text/*;q=0, text/html"), Some("text/html"), 200, false)]
    #[case(Some("text/*, text/html;level=1;q=0"), Some("text/html"), 200, false)]
    #[case(
        Some("text/*, text/html;level=1;q=0"),
        Some("text/html;level=1"),
        200,
        true
    )]
    #[case(
        Some("text/html;level=1, text/html;q=0"),
        Some("text/html;level=1"),
        200,
        false
    )]
    #[case(Some("text/html;q=0.000"), Some("text/html"), 200, true)]
    #[case(Some("text/html;q=0.001"), Some("text/html"), 200, false)]
    #[case(Some("text/html;q=1"), Some("text/html"), 200, false)]
    // Not a `qvalue`, so not a weight. Refusing the member on the strength of
    // these would turn a malformed Accept into a finding about the response;
    // the member keeps the default weight of 1 instead.
    #[case(Some("text/html;q=-1"), Some("text/html"), 200, false)]
    #[case(Some("text/html;q=0.0001"), Some("text/html"), 200, false)]
    #[case(Some("text/html;q=1e-9"), Some("text/html"), 200, false)]
    #[case(Some("text/html;q=00"), Some("text/html"), 200, false)]
    fn negotiation_cases(
        #[case] accept: Option<&str>,
        #[case] content_type: Option<&str>,
        #[case] status: u16,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = AcceptAndContentTypeNegotiation;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "accept_and_content_type_negotiation",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        if let Some(a) = accept {
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("accept", a)]);
        }
        if let Some(ct) = content_type {
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&[("content-type", ct)]);
        }

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(
                v.is_some(),
                "expected violation for accept={:?} ct={:?}",
                accept,
                content_type
            );
        } else {
            assert!(v.is_none());
        }
        Ok(())
    }

    /// `Accept` is a list field, so its members may be spread over several
    /// field lines and are recombined into one list. Reading only the first
    /// announced that a response was unacceptable to a client that had asked
    /// for it on the second.
    #[rstest]
    #[case(&["application/json", "text/html"], "text/html", false)]
    #[case(&["application/json", "text/html"], "application/json", false)]
    #[case(&["application/json", "text/html"], "image/png", true)]
    fn every_accept_field_line_is_read(
        #[case] accepts: &[&str],
        #[case] content_type: &str,
        #[case] expect_violation: bool,
    ) {
        let rule = AcceptAndContentTypeNegotiation;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let pairs: Vec<(&str, &str)> = accepts.iter().map(|a| ("accept", *a)).collect();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&pairs);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", content_type)]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            v.is_some(),
            expect_violation,
            "{accepts:?} vs {content_type} -> {v:?}"
        );
    }

    /// Every published snippet is run through the rule. These carry a request
    /// and a response, so the parser has to split them — and that split is the
    /// point: an example of a *negotiation* failure is only an example if both
    /// halves reach the rule.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = AcceptAndContentTypeNegotiation;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);

        for ex in rule.examples() {
            let (req, resp) = ex
                .snippet
                .split_once("\n\n")
                .unwrap_or_else(|| panic!("example has no response half: {:?}", ex.snippet));
            // One predicate for "this is a start-line", so a request-line the
            // skip missed cannot reach the header parser.
            let headers = |block: &str| -> hyper::HeaderMap {
                let pairs: Vec<(&str, &str)> = block
                    .lines()
                    .filter(|l| !l.contains("HTTP/"))
                    .map(|l| {
                        l.split_once(": ")
                            .unwrap_or_else(|| panic!("not a header line: {l:?}"))
                    })
                    .collect();
                crate::test_helpers::make_headers_from_pairs(&pairs)
            };
            let status: u16 = resp
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| panic!("no status line: {resp:?}"));

            let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
            tx.request.headers = headers(req);
            tx.response.as_mut().unwrap().headers = headers(resp);

            let v = crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            );
            match ex.compliance {
                Compliance::Compliant => assert!(
                    v.is_none(),
                    "rule rejects its Compliant example {:?}: {v:?}",
                    ex.snippet
                ),
                Compliance::NonCompliant => {
                    let v = v.unwrap_or_else(|| {
                        panic!("rule accepts its NonCompliant example {:?}", ex.snippet)
                    });
                    // Every message this rule emits names the Content-Type, so
                    // asserting that would assert nothing. The suggestion is
                    // what the example is published to illustrate.
                    assert!(
                        v.message.contains("consider returning 406 Not Acceptable"),
                        "NonCompliant example {:?} fails for an unrelated reason: {v:?}",
                        ex.snippet
                    );
                }
            }
        }
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "accept_and_content_type_negotiation",
        ]);
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    #[test]
    fn message_and_id() {
        let rule = AcceptAndContentTypeNegotiation;
        assert_eq!(rule.id(), "accept_and_content_type_negotiation");
        assert!(!rule.needs_response());
    }

    #[test]
    fn invalid_response_content_type_parsing_is_ignored() {
        // If the response Content-Type cannot be parsed, the rule conservatively does nothing
        let rule = AcceptAndContentTypeNegotiation;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "accept_and_content_type_negotiation",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("accept", "text/plain")]);
        // invalid content-type (no slash) -> parse_media_type should fail
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", "text")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    /// A finding here says the response is not among the media types the client
    /// asked for. When no member of Accept is a `media-range`, nobody asked for
    /// anything this rule can read, and the header — not the response — is the
    /// malformed thing. These used to be reported, under test names recording
    /// it as intended: an unreadable Accept produced a finding against a
    /// response that had done nothing wrong.
    #[rstest]
    #[case("not-a-media-range")]
    // A bare asterisk is not a `media-range`: the asterisk stands for a whole
    // type or a whole subtype, never for the pair.
    #[case("*")]
    // A wildcard type with a concrete subtype is not one either, though it
    // parses as a media-type.
    #[case("*/json")]
    // A zero-element list expresses no preference at all.
    #[case("")]
    #[case(",  ,")]
    fn an_unreadable_accept_is_not_a_finding_about_the_response(#[case] accept: &str) {
        let rule = AcceptAndContentTypeNegotiation;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("accept", accept)]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", "text/plain")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none(), "Accept {accept:?} states no preference: {v:?}");
    }

    /// Quoting that never closes swallows every separator after it, so the
    /// member list past that point is not a member list. Both headers below
    /// plainly name `application/json`, and both were reported for a response
    /// that is exactly what was asked for.
    #[rstest]
    #[case("text/html;foo=\"x, application/json", "application/json", false)]
    #[case("text/html;foo=a\"b, application/json", "application/json", false)]
    // Balanced quoting is judged as before, so the gate narrows nothing it
    // should not.
    #[case("text/html;foo=\"x,y\"", "application/json", true)]
    // A backslash outside a quoted-string escapes nothing, so this list is
    // readable and its second member is found.
    #[case("text/html;foo=a\\, application/json", "application/json", false)]
    fn quoting_that_never_closes_is_not_a_member_list(
        #[case] accept: &str,
        #[case] content_type: &str,
        #[case] expect_violation: bool,
    ) {
        let rule = AcceptAndContentTypeNegotiation;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[("accept", accept)]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", content_type)]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(v.is_some(), expect_violation, "{accept:?} -> {v:?}");
    }

    /// One readable member is enough to make the question meaningful, and the
    /// unreadable ones alongside it change nothing.
    #[test]
    fn a_readable_member_beside_an_unreadable_one_is_still_judged() {
        let rule = AcceptAndContentTypeNegotiation;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "accept",
            "not-a-media-range, application/json",
        )]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", "text/plain")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some(), "application/json is a real preference: {v:?}");
    }

    /// With two Content-Type lines there is no single media type the response
    /// sent — recipients differ over which one they act on — so whether the
    /// client got what it asked for depends on which it reads. The rule judged
    /// the first and reported, though the second is one the client accepts.
    #[test]
    fn two_content_type_lines_leave_the_question_unanswerable() {
        let rule = AcceptAndContentTypeNegotiation;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("accept", "application/json")]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[
            ("content-type", "text/html"),
            ("content-type", "application/json"),
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none(), "which media type applies is unknown: {v:?}");
    }

    #[test]
    fn invalid_q_value_is_ignored_and_does_not_make_member_unacceptable() {
        // If q value is malformed, we conservatively treat the member as acceptable unless q parses to 0
        let rule = AcceptAndContentTypeNegotiation;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "accept_and_content_type_negotiation",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("accept", "text/plain;q=notnum")]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", "text/plain")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    #[test]
    fn empty_q_value_is_ignored_and_member_is_accepted() {
        // q= with empty RHS should not make member unacceptable
        let rule = AcceptAndContentTypeNegotiation;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "accept_and_content_type_negotiation",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("accept", "application/json;q=")]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-type", "application/json")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    #[test]
    fn no_response_is_ignored() {
        let rule = AcceptAndContentTypeNegotiation;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "accept_and_content_type_negotiation",
        ]);

        let tx = crate::test_helpers::make_test_transaction();
        // tx.response is None
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    /// Both fields as written: a parameter of either may carry `obs-text` in a
    /// quoted-string, and a line `to_str` refused took the comparison with it.
    /// `octet` is `e` for the ASCII control, which draws the same entry.
    #[rstest::rstest]
    #[case::latin1(0xE9)]
    #[case::ascii(b'e')]
    fn a_quoted_latin1_octet_leaves_either_field_read(#[case] octet: u8) {
        let value = |before: &str, after: &str| {
            let mut v = before.as_bytes().to_vec();
            v.push(octet);
            v.extend_from_slice(after.as_bytes());
            hyper::header::HeaderValue::from_bytes(&v).expect("obs-text is a field value")
        };
        for (accept, content_type) in [
            (
                value("application/json; x=\"caf", "\""),
                "text/html".parse().unwrap(),
            ),
            (
                "application/json".parse().unwrap(),
                value("text/html; x=\"caf", "\""),
            ),
        ] {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
            tx.request.headers.insert("accept", accept);
            tx.response
                .as_mut()
                .unwrap()
                .headers
                .insert("content-type", content_type);
            let found = crate::test_helpers::run_rule_all(
                &AcceptAndContentTypeNegotiation,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "accept_and_content_type_negotiation",
                ]),
            );
            assert!(
                found.iter().any(|v| v.violation == "accept_ignored"),
                "{found:?}"
            );
        }
    }
}
