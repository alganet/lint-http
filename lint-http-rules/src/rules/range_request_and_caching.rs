// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};

/// Stateful check on the preconditions a client sends with a `Range` request
/// after it has been given a partial (206) copy of the same resource.
///
/// The requirement is RFC 9111 §4.3.1's first bullet, and it is a **MUST**: when
/// the stored response being validated provided entity tags, the cache must send
/// them — *"using If-Match, If-None-Match, or If-Range"*. Three fields satisfy
/// it, not one. §4.3.1's other two bullets cover the case where the stored
/// response carries only a `Last-Modified` date, and neither is a requirement:
/// the SHOULD is explicitly for a request that is **not** for a subrange, and the
/// bullet that does name subranges is a MAY. A stored partial with no entity tag
/// therefore asks nothing of this request, and the rule is silent there.
///
/// The premise is asked per **range unit**, and that is not a detail. Positions
/// are counted in units, so a fragment held in `bytes` and a fragment asked for
/// in some other unit overlap in nothing and combine into nothing — and § 14.2
/// requires an origin to ignore a unit it does not apply, which makes such a
/// request one for the whole representation rather than a re-request of a stored
/// partial copy. The unit a stored 206 holds comes from its `Content-Range`, or,
/// when it is multipart and § 15.3.7.2 keeps that field out of the header
/// section, from the `Range` it was fulfilling. The media type is not a third
/// source: § 14.6 says `multipart/byteranges` is not limited to byte ranges and
/// prints an `exampleunit` response saying so.
///
/// The premise — that this client is the one holding the partial copy — is the
/// one thing no sentence supplies. The capture cannot tell a cache from a user
/// agent that simply asked for another range. What it can see is that this client
/// was sent a 206 for this resource and is ranging over it again, which is the
/// situation RFC 9111 §3.3 and RFC 9110 §15.3.7.3 describe. §4.3.1 is addressed
/// to caches, so a media player fetching consecutive ranges and storing none of
/// them is measured against a sentence written for something else. That is the
/// rule's standing false-positive class and the description says so.
///
/// The second limit is the cache key. `ByResource` is keyed on the URI, so a
/// client holding two negotiated variants of one resource — one with an entity
/// tag, one without — has both in a single history, and the tag from the wrong
/// variant can be the newest thing in it. §4.3.1 is explicit that the validators
/// a cache sends come from the responses sharing a cache key, and nothing in the
/// capture reconstructs that key. `cache_validation_chain` walks history
/// under the same limit.
///
/// The validator the client holds is the one from the **most recent** response
/// carrying any, not from the most recent 206: a later 200 replaces the stored
/// representation and a 304 freshens its metadata (§4.3.4), so a 206's entity tag
/// can be two representations out of date. `cache_validation_chain`
/// walks history the same way, against the same §4.3.1 sentence.
///
/// Weak entity tags are skipped, and not as a tolerance: a weak tag cannot be
/// placed in `If-Range` at all (§13.1.5), `If-Match` compares strongly and would
/// never match one, and ranges that do not share a *strong* validator cannot be
/// combined however the request is phrased (§15.3.7.3).
pub struct RangeRequestAndCaching;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
use crate::violations::conditional::{
    CONDITIONAL_ENTITY_TAG_MISSING, CONDITIONAL_VALIDATOR_CONFLICTING, RFC_9111_4_3_1,
};
use crate::violations::if_range::{IF_RANGE_VALIDATOR_DATE_FORBIDDEN, RFC_9110_13_1_5};
use crate::violations::ViolationDef;

/// Three, and only one is this field's own. Which validator an `If-Range` may
/// carry is `if_range`'s; that a revalidating request carry one at all, and
/// that the one it carries be current, are the conditional subject's — and the
/// second of those is shared with `cache_validation_chain`, which asks the same
/// question of the two fields this rule declines to read.
static DECLARED: &[&ViolationDef] = &[
    &CONDITIONAL_ENTITY_TAG_MISSING,
    &IF_RANGE_VALIDATOR_DATE_FORBIDDEN,
    &CONDITIONAL_VALIDATOR_CONFLICTING,
];
const RFC_9110_15_3_7_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("15.3.7.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.7.3",
    note: "Partial responses combine only when they share the same strong validator — the client-side premise, and the reason a weak tag is skipped",
};
const RFC_9111_3_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9111",
    section: Some("3.4"),
    url: "https://www.rfc-editor.org/rfc/rfc9111.html#section-3.4",
    note: "Combining partial content requires a shared strong validator",
};
const RFC_9110_14_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("14.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-14.2",
    note: "GET is the only method for which range handling is defined, which is what bounds this rule to GET",
};

impl RuleMeta for RangeRequestAndCaching {
    fn id(&self) -> &'static str {
        "range_request_and_caching"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "A client that has been given a 206 (Partial Content) response holds a fragment of a representation, and the fragments can only be combined if they share the same strong validator.  When the stored response provided an entity tag, a cache validating it has to send that tag back — RFC 9111 §4.3.1 makes it a MUST, and names three fields that satisfy it: `If-Match`, `If-None-Match` or `If-Range`.\n\nThis rule tracks earlier transactions for the same client and resource.  After a 206, it reports a later `Range` request **in that same range unit** that validates the stored copy by date — with `If-Unmodified-Since` or `If-Modified-Since` — and carries none of those three fields, and an `If-Range` holding a tag other than the one most recently provided for the resource. A response answered with `no-store` beside `must-understand` is kept only by a cache that implements that directive (RFC 9111 §5.2.2.3), so after one the client may hold either copy, and a request that is right for either is not reported.\n\n**A range request with no precondition is not reported.** §4.3.1's MUST is what a cache does \"When generating a conditional request for validation\", and RFC 9110 §13 makes a request conditional by the precondition fields it carries. A request with none is a media player seeking, a download manager resuming, or a cache completing a stored partial copy, which RFC 9111 §3.3 lets it do with a plain range request; §3.4 combines the parts only when the 206 answering it states the same strong validator. The rule used to report every such request, at `error`.

**The date is asked about on different terms, because §13.1.5 states different ones.**  That sentence forbids an `If-Range` holding an `HTTP-date` to a client that has an entity tag \"for the corresponding representation\", and says nothing about how the client came by one — so a plain 200 carrying an `ETag` is enough, no partial copy is needed, and a second precondition beside it does not excuse the field.  Only the two §4.3.1 findings above are conditioned on the 206 and on its range unit.  The validator compared against is the one from the most recent response carrying any, since a later 200 or 304 replaces what the client stores.\n\nWhere the stored response carried only a `Last-Modified` date the rule is silent: §4.3.1 asks for that date with a SHOULD that excludes subrange requests and a MAY that covers them, and neither makes its absence a defect.  Weak entity tags are skipped, because `If-Range` may not carry one and ranges sharing only a weak validator cannot be combined at all.\n\n**What it assumes.** §4.3.1 is addressed to caches, and no field on the wire says whether a client is one; a client that validates a fragment by date while holding its tag is read as the cache the sentence binds. Two negotiated variants of one resource share the history the query hands over, which is keyed on the URI, so the rule narrows it to the cache key §4.3.1 names: the tag and the partial copy are taken only from responses whose `Vary` fields this request presents, whose method allows them to answer it, and which a cache was allowed to keep (a `304` counts, since it renews the entry it validated). A gzip range request is compared against the gzip variant's tag, and §13.1.5's \"entity tag for the corresponding representation\" is that variant's.  A stored 206 whose unit the header section does not name is passed over rather than guessed at: a multipart 206 carries its `Content-Range` in each body part instead of the header section (§15.3.7.2), so unless the request it answered is in the same history there is nothing to compare a later unit against.  Turn the rule off for traffic that is not caching.\n\n**An `If-Range` tag is compared with the stored one only while no write sits between them.** After a `2xx` or `3xx` answer to an unsafe method sent by the same client to the same URI, the server may hold a new tag, and the write's answer may have handed it back (RFC 9110 §9.3.4); an `If-Range` naming it is not reported. A range request validating by date is still reported after a write: a partial copy the write marked for validation (RFC 9111 §4.4) still holds its tag."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9111_4_3_1,
            RFC_9110_13_1_5,
            RFC_9110_15_3_7_3,
            RFC_9111_3_4,
            RFC_9110_14_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The rule judges a request against earlier responses and never reads the
    /// current one — a reader who assumed a response was in hand would be wrong
    /// about every branch below.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    /// Each snippet is a two-message sequence in the order it happened: the
    /// earlier response this client was given, then the later request the rule
    /// judges. A single message could not illustrate a stateful rule at all.
    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("— the stored tag comes back in `If-Range`"),
                snippet: "HTTP/1.1 206 Partial Content\nETag: \"etag123\"\nContent-Range: bytes 0-99/1000\n\nGET /resource HTTP/1.1\nRange: bytes=100-199\nIf-Range: \"etag123\"",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— or in `If-None-Match`, which the same sentence allows"),
                snippet: "HTTP/1.1 206 Partial Content\nETag: \"etag123\"\nContent-Range: bytes 0-99/1000\n\nGET /resource HTTP/1.1\nRange: bytes=100-199\nIf-None-Match: \"etag123\"",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a range request with no precondition validates nothing: a seek, a resume, or a copy being completed"),
                snippet: "HTTP/1.1 206 Partial Content\nETag: \"etag123\"\nContent-Range: bytes 0-99/1000\n\nGET /resource HTTP/1.1\nRange: bytes=100-199",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a date-only stored response asks for nothing"),
                snippet: "HTTP/1.1 206 Partial Content\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\nContent-Range: bytes 0-99/1000\n\nGET /resource HTTP/1.1\nRange: bytes=100-199",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— validated by date after a 206 that provided a tag"),
                snippet: "HTTP/1.1 206 Partial Content\nETag: \"etag123\"\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\nContent-Range: bytes 0-99/1000\n\nGET /resource HTTP/1.1\nRange: bytes=100-199\nIf-Unmodified-Since: Wed, 21 Oct 2015 07:28:00 GMT",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— `If-Range` holds a tag that was never provided"),
                snippet: "HTTP/1.1 206 Partial Content\nETag: \"etag123\"\nContent-Range: bytes 0-99/1000\n\nGET /resource HTTP/1.1\nRange: bytes=100-199\nIf-Range: \"other\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a date in `If-Range` while holding an entity tag, which needs no partial copy"),
                snippet: "HTTP/1.1 200 OK\nETag: \"etag123\"\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\n\nGET /resource HTTP/1.1\nRange: bytes=0-99\nIf-Range: Wed, 21 Oct 2015 07:28:00 GMT",
            },
        ]
    }
}

/// The range unit a stored 206 holds a fragment in, or `None` when the header
/// section does not say.
///
/// Two sources, and neither is an inference. A single-part 206 carries
/// `Content-Range`, whose first token is the unit. A multipart one carries none
/// — § 15.3.7.2 forbids it there and puts a `Content-Range` in each body part
/// instead, which is behind a body this rule never has — so the unit is read
/// from the `Range` that request asked with, which a 206 is by definition the
/// fulfilment of.
///
/// The media type is not a third source. `multipart/byteranges` names bytes and
/// does not mean them: § 14.6 says so in a sentence, and prints an
/// `exampleunit` response under it.
///
// cite(RFC 9110 § 14.4): "The "Content-Range" header field is sent in a single part 206 (Partial Content) response to indicate the partial range of the selected representation enclosed as the message content, sent in each part of a multipart 206 response to indicate the range enclosed within each body part (Section 14.6), and sent in 416 (Range Not Satisfiable) responses to provide information about the selected representation."
// cite(RFC 9110 § 15.3.7.2): "To avoid confusion with single-part responses, a server MUST NOT generate a Content-Range header field in the HTTP header section of a multiple part response (this field will be sent in each part instead)."
// cite(RFC 9110 § 15.3.7): "The 206 (Partial Content) status code indicates that the server is successfully fulfilling a range request for the target resource by transferring one or more parts of the selected representation."
// cite(RFC 9110 § 14.6): "Despite the name, the "multipart/byteranges" media type is not limited to byte ranges."
fn partial_copy_unit(past: &crate::http_transaction::HttpTransaction) -> Option<String> {
    if let Some(raw) = past
        .response
        .as_ref()
        .and_then(|r| r.headers.get("content-range"))
    {
        let value = crate::helpers::headers::field_line_as_written(raw);
        return crate::helpers::content_range::parse_content_range(&value)
            .ok()
            .map(|content_range| content_range.unit().to_string());
    }

    let raw = past.request.headers.get("range")?;
    let value = crate::helpers::headers::field_line_as_written(raw);
    crate::helpers::content_range::split_ranges_specifier(&value)
        .ok()
        .map(|(unit, _)| unit)
}

impl Rule for RangeRequestAndCaching {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Every claim here is about the client, so it reads only what could
        // have reached the client: an answer to a request that left after this
        // one is neither evidence nor a reason to lift it. A reason to lift it
        // is any answer that may have reached the client, and the evidence is
        // what certainly had (`received::held_to_what_it_had`).
        use crate::transaction_history::TransactionHistory;
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector. It is asked of the entries
        // one kind of cache could hold, named by `is_entry`.
        type EntryTest = fn(
            &crate::http_transaction::HttpTransaction,
            &crate::http_transaction::RequestInfo,
        ) -> bool;
        let finding = |is_entry: EntryTest, history: &TransactionHistory| -> Option<Violation> {
            let req = &tx.request;

            // `Range` asks something of a GET and of nothing else. On any other
            // method the server discards the field, so the request is not a
            // re-request of a stored partial copy and there is no stored response
            // being validated. A resumable upload naming its range in the *request's*
            // `Content-Range` reaches here as a PUT and leaves here.
            //
            // The comparison is case-sensitive on purpose, and most of this crate's
            // method tests are not: `get` is not the GET method, it is an
            // unrecognized one — which the same sentence sends down the same path.
            // cite(RFC 9110 § 14.2): "A server MUST ignore a Range header field received with a request method that is unrecognized or for which range handling is not defined.  For this specification, GET is the only method for which range handling is defined."
            // cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
            if req.method != "GET" {
                return None;
            }

            // cite(RFC 9110 § 14.2): "The "Range" header field on a GET request modifies the method semantics to request transfer of only one or more subranges of the selected representation data (Section 8.1), rather than the entire selected representation."
            let raw_range = req.headers.get("range")?;
            let raw_range = crate::helpers::headers::field_line_as_written(raw_range);

            // What the client holds *now* for this request's variant. Newest first,
            // stopping at the first response that carried any validator at all among
            // those that are an entry for this request: that response's metadata is
            // what a stored entry would have been updated to, whether it was a 206,
            // a later 200, or a 304 that freshened it. The history is keyed on "the
            // same URI"; `is_entry_for` narrows it to the cache key, so a gzip range
            // request is not compared against the identity variant's tag.
            // cite(RFC 9111 § 4.3.1): "It then updates that request with one or more precondition header fields.  These contain validator metadata sourced from a stored response(s) that has the same URI."
            // cite(RFC 9111 § 4.3.1): "Typically, this will include only the stored response(s) that has the same cache key, although a cache is allowed to validate a response that it cannot choose with the request header fields it is sending"
            let mut newest_validators: Option<(Option<String>, Option<String>)> = None;
            // The same entry's `Date`, which § 8.8.2.2 reads beside its
            // `Last-Modified` to say whether the date is a strong validator.
            let mut newest_date: Option<String> = None;
            for past in history.iter().filter(|past| is_entry(past, req)) {
                if let Some(resp) = &past.response {
                    let (etag, last_modified) =
                        crate::helpers::validator::extract_validators_from_response(&resp.headers);
                    if etag.is_some() || last_modified.is_some() {
                        newest_validators = Some((etag, last_modified));
                        // As written: a line holding an octet `to_str` refuses is
                        // still a Date that was sent, and names no instant.
                        newest_date = crate::helpers::headers::first_field_line_as_written(
                            &resp.headers,
                            "date",
                        );
                        break;
                    }
                }
            }

            // No entity tag: every sentence that would put a validator in *this*
            // request is weaker than a requirement. The SHOULD excludes subranges by
            // name, and the bullet written for subranges is a MAY — so a date-only
            // stored response leaves the client free to send nothing, and a rule that
            // reported the silence would be inventing the modal.
            // cite(RFC 9111 § 4.3.1): "SHOULD send the Last-Modified value (using If-Modified-Since) if the request is not for a subrange, a single stored response is being validated, and that response contains a Last-Modified value."
            // cite(RFC 9111 § 4.3.1): "MAY send the Last-Modified value (using If-Unmodified-Since or If-Range) if the request is for a subrange, a single stored response is being validated, and that response contains only a Last-Modified value (not an entity tag)."
            let (stored_etag, stored_last_modified) = newest_validators?;
            // No entity tag, so the client may send the date, and § 13.1.5's
            // other conjunct is the one left to ask: that the date be strong.
            let Some(stored_etag) = stored_etag else {
                let if_range = req.headers.get("if-range").map(|raw| {
                    crate::helpers::headers::trim_ows(
                        &crate::helpers::headers::field_line_as_written(raw),
                    )
                    .to_string()
                })?;
                let why = weak_date(
                    &if_range,
                    stored_last_modified.as_deref()?,
                    newest_date.as_deref(),
                )?;
                // cite(RFC 9110 § 13.1.5): "A client MUST NOT generate an If-Range header field containing an HTTP-date unless the client has no entity tag for the corresponding representation and the date is a strong validator in the sense defined by Section 8.8.2.2."
                return Some(ctx.report_with(&IF_RANGE_VALIDATOR_DATE_FORBIDDEN, format!(
                    "If-Range carries the date '{if_range}', which is not a strong validator: the response that handed this client that Last-Modified {why}, and a Last-Modified used in If-Range is strong only where the client's entry has a Date at least one second after it; two representations within that second share the date, so the range sent may belong to another one than the bytes the client holds"
                )));
            };

            // A malformed stored tag is the server's defect and `etag_syntax`
            // reports it there. Asking the client to echo it would be this rule
            // charging one party for another's field. The `stored_etag == "*"` beside
            // this was a workaround for `check_entity_tag` admitting a `*`, which
            // no `entity-tag` generates; the helper answers it now.
            if crate::helpers::validator::check_entity_tag(&stored_etag).is_err() {
                return None;
            }

            let if_range = req.headers.get("if-range").map(|raw| {
                // Read as the octets the sender wrote: `etagc` admits `obs-text`, so a
                // tag holding one is a validator this client did send, and refusing to
                // read it answered every question below about a request that carried
                // nothing.
                let value = crate::helpers::headers::field_line_as_written(raw);
                crate::helpers::headers::trim_ows(&value).to_string()
            });

            // **§ 13.1.5's question, asked on § 13.1.5's premises.** The sentence
            // forbids the date to a client that has an entity tag "for the
            // corresponding representation" and says nothing about how the client came
            // by one: a plain GET answered with an `ETag` hands it one, and so does a
            // 304. Everything below this point is § 4.3.1's instead — that a *cache*
            // completing a stored partial copy send the tag back — and its premises
            // are narrower in three ways that have nothing to do with this sentence.
            // Asking this first is what keeps a client that never received a 206, or
            // that also wrote an `If-Match`, from having its MUST NOT go unread.
            // The tag the client holds may be weak and the question is unchanged:
            // § 8.8.3 writes `entity-tag = [ weak ] opaque-tag`, so a client handed
            // `W/"v1"` has an entity tag and has no lawful `If-Range` left — not the
            // weak tag, by the MUST NOT beside this one, and not a date, by this one.
            // cite(RFC 9110 § 8.8.3): "entity-tag = [ weak ] opaque-tag"
            // cite(RFC 9110 § 13.1.5): "A valid entity-tag can be distinguished from a valid HTTP-date by examining the first three characters for a DQUOTE."
            if let Some(if_range) = &if_range {
                // A weak tag in `If-Range` violates §13.1.5 outright, and the rule that
                // owns the field's syntax says so. Declining keeps the two findings from
                // landing on one field; the precondition for the decline is that an owner
                // exists, and here it does.
                //
                // Neither a tag nor a date is a syntax defect, and this rule holds no
                // sentence about the shape of the field — only about which validator
                // belongs in it.
                if !if_range.starts_with("W/")
                    && !if_range.chars().take(3).any(|c| c == '"')
                    && crate::http_date::is_valid_http_date(if_range)
                {
                    // The client was given an entity tag for this representation, so the
                    // date is the one validator it was not permitted to choose.
                    // cite(RFC 9110 § 13.1.5): "A client MUST NOT generate an If-Range header field containing an HTTP-date unless the client has no entity tag for the corresponding representation and the date is a strong validator in the sense defined by Section 8.8.2.2."
                    return Some(ctx.report_with(&IF_RANGE_VALIDATOR_DATE_FORBIDDEN, format!(
                        "If-Range carries the date '{if_range}' although entity tag {stored_etag} was provided for this representation; a date is only permitted there when the client has no entity tag"
                    )));
                }
            }

            // Everything below is § 4.3.1's, and a weak tag is where the two
            // sentences part. A weak validator names a representation that cannot be
            // recombined with anything, so a cache holding one has no fragment to
            // complete and no phrasing of this request would help — but the client
            // holds an entity tag all the same, which is the only thing § 13.1.5
            // asked about above.
            // cite(RFC 9110 § 15.3.7.3): "These ranges can only be safely combined if they all have in common the same strong validator (Section 8.8.1)."
            // cite(RFC 9111 § 3.4): "A cache MAY combine these ranges into a single stored response, and reuse that response to satisfy later requests, if they all share the same strong validator"
            if stored_etag.starts_with("W/") {
                return None;
            }

            // Which unit this request is ranging in. A value that is not a
            // `ranges-specifier` names no unit at all, and its syntax is
            // `range_header_syntax`'s finding rather than this rule's.
            let Ok((requested_unit, _)) =
                crate::helpers::content_range::split_ranges_specifier(&raw_range)
            else {
                return None;
            };

            // § 4.3.1's premise, and it is asked per range unit. `history` is scoped to
            // this (client, resource) pair by the rule's `ByResource` query, so a 206
            // in it is a partial copy of the representation this request is ranging
            // over — but only if the two name the same unit. Positions are counted in
            // units, so a fragment held in one unit and a fragment requested in
            // another overlap in nothing and combine into nothing, and the origin is
            // required to discard a unit it does not apply rather than range on it.
            // cite(RFC 9111 § 3.3): "A cache MAY complete a stored incomplete response by making a subsequent range request (Section 14.2 of [HTTP]) and combining the successful response with the stored response, as defined in Section 3.4."
            // cite(RFC 9110 § 15.3.7.3): "A client that has received multiple partial responses to GET requests on a target resource MAY combine those responses into a larger continuous range if they share the same strong validator."
            // cite(RFC 9110 § 14.2): "An origin server MUST ignore a Range header field that contains a range unit it does not understand."
            let holds_a_partial_copy = history.iter().any(|past| {
                past.response.as_ref().is_some_and(|r| r.status == 206)
                    && is_entry(past, req)
                    && partial_copy_unit(past).is_some_and(|unit| unit == requested_unit)
            });
            if !holds_a_partial_copy {
                return None;
            }

            // The MUST names three fields. A request carrying `If-Match` or
            // `If-None-Match` has put the entity tag where the sentence allows it,
            // and whether the value it carries matches history is
            // `cache_validation_chain`'s question, asked there against this
            // same sentence. Reporting here would report a conforming request and
            // double-report a non-conforming one.
            // cite(RFC 9111 § 4.3.1): "MUST send the relevant entity tags (using If-Match, If-None-Match, or If-Range) if the entity tags were provided in the stored response(s) being validated."
            if req.headers.contains_key("if-match") || req.headers.contains_key("if-none-match") {
                return None;
            }

            let Some(if_range) = if_range else {
                // **A request with no precondition is not validating anything.**
                // § 4.3.1's MUST is what a cache does when it generates a
                // conditional request for validation, and a request is conditional
                // by the precondition fields it carries. A range request with none
                // is a media player seeking, a download resuming, or a cache
                // completing its copy, which § 3.3 lets it do with a plain range
                // request and § 3.4 combines only on the strong validator the 206
                // states. It was reported here, at `error`, on every seek.
                // cite(RFC 9111 § 4.3.1): "When generating a conditional request for validation, a cache:"
                // cite(RFC 9110 § 13): "A conditional request is an HTTP request with one or more request header fields that indicate a precondition to be tested before applying the request method to the target resource."
                // cite(RFC 9111 § 3.3): "A cache MAY complete a stored incomplete response by making a subsequent range request (Section 14.2 of [HTTP]) and combining the successful response with the stored response, as defined in Section 3.4."
                //
                // What is left is a request validating by date while the tag was
                // provided. § 4.3.1 offers a subrange request the date in
                // `If-Unmodified-Since` only where the stored response "contains
                // only a Last-Modified value (not an entity tag)", and
                // `If-Modified-Since` only where the request "is not for a
                // subrange"; with a tag held, either one is the date standing where
                // the MUST puts the tag. The three tag fields were asked about
                // above.
                // cite(RFC 9111 § 4.3.1): "MAY send the Last-Modified value (using If-Unmodified-Since or If-Range) if the request is for a subrange, a single stored response is being validated, and that response contains only a Last-Modified value (not an entity tag)."
                let (shown, date) = [
                    ("If-Unmodified-Since", "if-unmodified-since"),
                    ("If-Modified-Since", "if-modified-since"),
                ]
                .into_iter()
                .find_map(|(shown, name)| {
                    crate::helpers::headers::combined_field_value_as_written(&req.headers, name)
                        .map(|value| (shown, value))
                })?;
                return Some(ctx.report_with(&CONDITIONAL_ENTITY_TAG_MISSING, format!(
                        "Range request validates the 206 this client holds with {shown}: {date}, and carries none of If-Range, If-Match or If-None-Match although the stored response's entity tag is {stored_etag}; the entity tags of the stored response being validated have to be sent in one of those three"
                    )));
            };

            // A weak tag, or a value that is neither a tag nor a date, is the field's
            // own syntax and `if_range_syntax` owns it; a date here has already been
            // answered above.
            if if_range.starts_with("W/") || !if_range.chars().take(3).any(|c| c == '"') {
                return None;
            }

            // The tag is the server's only while nothing has replaced it. A 2xx or
            // 3xx to an unsafe method between that entry and this request is a
            // write the server accepted, and its answer may carry the new tag,
            // which RFC 9110 § 9.3.4 lets the client send next; so a tag that
            // differs from the stored one says nothing about what the server
            // holds. `cache_validation_chain` reads its walk from the same point.
            let tag_since_last_write =
                crate::helpers::stored_response::responses_since_invalidation(history).any(
                    |(past, resp)| {
                        is_entry(past, req)
                            && crate::helpers::validator::extract_validators_from_response(
                                &resp.headers,
                            )
                            .0
                            .is_some()
                    },
                );
            if !tag_since_last_write {
                return None;
            }

            // cite(RFC 9110 § 13.1.5): "Note that the If-Range comparison is by exact match, including when the validator is an HTTP-date, and so it differs from the "earlier than or equal to" comparison used when evaluating an If-Unmodified-Since conditional."
            if if_range != stored_etag {
                return Some(ctx.report_with(&CONDITIONAL_VALIDATOR_CONFLICTING, format!(
                        "If-Range entity tag {if_range} is not {stored_etag}, the tag most recently provided for this representation; a server still holding that tag will ignore Range and send the whole representation"
                    )));
            }

            None
        };
        // **A finding has to hold for whichever entry the client kept.** A
        // `no-store` beside `must-understand` binds only the caches that do not
        // implement that directive, so after it a client may hold the entry
        // before it or the one it answered, and which depends on a capability
        // no message states. The two questions agree on every other response.
        // cite(RFC 9111 § 5.2.2.3): "When a cache that implements the must-understand directive receives a response that includes it, the cache SHOULD ignore the no-store directive if it understands and implements the status code's caching requirements."
        Vec::from_iter({
            let held = |is_entry: EntryTest| {
                crate::helpers::received::held_to_what_it_had(history, tx, |h| finding(is_entry, h))
            };
            held(crate::helpers::stored_response::is_entry_for).filter(|_| {
                held(crate::helpers::stored_response::is_entry_for_some_cache).is_some()
            })
        })
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &RangeRequestAndCaching;

/// Why the date an `If-Range` carries is not a strong validator, or `None`
/// where it is, or where it is not the date the client's entry holds (a date
/// no response handed it is `conditional_validator_missing`'s question).
///
/// A client's date is strong only through § 8.8.2.2's second rule: its entry
/// has a `Date` at least one second after the `Last-Modified`. No `Date`, one
/// that names no instant, or one under a second later leaves it weak.
// cite(RFC 9110 § 8.8.2.2): "A Last-Modified time, when used as a validator in a request, is implicitly weak unless it is possible to deduce that it is strong, using the following rules:"
// cite(RFC 9110 § 8.8.2.2): "That cache entry includes a Date value which is at least one second after the Last-Modified value and the client has reason to believe that they were generated by the same clock or that there is enough difference between the Last-Modified and Date values to make clock synchronization issues unlikely;"
fn weak_date(if_range: &str, last_modified: &str, date: Option<&str>) -> Option<String> {
    if if_range.starts_with("W/") || if_range.chars().take(3).any(|c| c == '"') {
        return None;
    }
    let sent = crate::http_date::parse_http_date_to_datetime(if_range).ok()?;
    let stored = crate::http_date::parse_http_date_to_datetime(last_modified).ok()?;
    if sent != stored {
        return None;
    }
    let Some(date) = date else {
        return Some("carries no Date".to_string());
    };
    let Ok(at) = crate::http_date::parse_http_date_to_datetime(date) else {
        return Some(format!("carries a Date, '{date}', that names no instant"));
    };
    // The difference, not `stored + 1s`: an addition past the last instant a
    // timestamp holds panics, and a subtraction of two instants it holds does
    // not.
    (at.duration_since(stored) < jiff::SignedDuration::from_secs(1))
        .then(|| format!("carries Date '{date}', less than one second after it"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One constructor for every fixture in this module.
    ///
    /// `earlier` is the sequence of responses this client was given for the
    /// resource, oldest first, and it is reversed and stamped here so the history
    /// is newest-first as the engine builds it. Both messages name one resource
    /// and one client because the `ByResource` query is what puts them in the
    /// same history — a fixture that skips that is not a fixture for this rule,
    /// and neither is one whose request lacks the `Range` the whole rule is about.
    /// One earlier exchange with its own request fields: `(request, status,
    /// response)`.
    type Exchange<'a> = (Vec<(&'a str, &'a str)>, u16, Vec<(&'a str, &'a str)>);

    /// The findings on a range request after `earlier`, each exchange given
    /// its own request fields: `(request, status, response)`, oldest first.
    fn after_variants(earlier: &[Exchange<'_>], request: &[(&str, &str)]) -> Vec<Violation> {
        let base = jiff::Timestamp::now();
        let n = earlier.len() as i64;
        let mut entries: Vec<_> = earlier
            .iter()
            .enumerate()
            .map(|(i, (rq, status, rs))| {
                let mut past =
                    crate::test_helpers::make_test_transaction_with_response(*status, rs);
                past.request.method = "GET".to_string();
                past.request.uri = "/resource".to_string();
                past.client = crate::test_helpers::make_test_client();
                past.request.headers = crate::test_helpers::make_headers_from_pairs(rq);
                past.timestamp = base - jiff::SignedDuration::from_secs(n - i as i64);
                past
            })
            .collect();
        entries.reverse();
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.uri = "/resource".to_string();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(request);
        tx.timestamp = base;
        crate::test_helpers::run_rule_all(
            &RangeRequestAndCaching,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(entries),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "range_request_and_caching",
            ]),
        )
    }

    /// A resource with a tag per coding holds one entry per variant, and the
    /// tag a range request is held to is its own variant's — for § 4.3.1's
    /// `If-Range` and for § 13.1.5's "entity tag for the corresponding
    /// representation" alike.
    #[test]
    fn the_stored_tag_is_this_variants() {
        let gz_part = vec![("accept-encoding", "gzip"), ("range", "bytes=0-9")];
        let gz_206 = vec![
            ("etag", "\"a-gz\""),
            ("vary", "Accept-Encoding"),
            ("content-range", "bytes 0-9/100"),
        ];
        let identity_200 = vec![("etag", "\"a\""), ("vary", "Accept-Encoding")];
        let history = [
            (gz_part.clone(), 206, gz_206.clone()),
            (vec![], 200, identity_200.clone()),
        ];

        // The gzip entry's own tag in `If-Range` is right, however recently the
        // identity tag was seen.
        let found = after_variants(
            &history,
            &[
                ("accept-encoding", "gzip"),
                ("range", "bytes=10-19"),
                ("if-range", "\"a-gz\""),
            ],
        );
        assert!(found.is_empty(), "{found:?}");

        // And the identity tag in a gzip request is the conflict.
        let found = after_variants(
            &history,
            &[
                ("accept-encoding", "gzip"),
                ("range", "bytes=10-19"),
                ("if-range", "\"a\""),
            ],
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].violation, "conditional_validator_conflicting");

        // A client holding a tag only for the gzip variant has none for the
        // identity one, so a date in an identity range request is permitted.
        let found = after_variants(
            &[(gz_part, 206, gz_206)],
            &[
                ("range", "bytes=0-9"),
                ("if-range", "Mon, 01 Jan 2024 00:00:00 GMT"),
            ],
        );
        assert!(found.is_empty(), "{found:?}");
    }

    fn sequence(
        earlier: &[(u16, &[(&str, &str)])],
        request: &[(&str, &str)],
    ) -> (
        crate::http_transaction::HttpTransaction,
        crate::transaction_history::TransactionHistory,
    ) {
        sequence_asking(Some("bytes=0-0"), earlier, request)
    }

    /// The same constructor with the stored responses' own `Range` in the
    /// caller's hands. `None` is a history whose requests asked for no range at
    /// all, which is what a fixture uses to say the stored copy's unit is
    /// unknowable from anything but its `Content-Range`.
    fn sequence_asking(
        asked: Option<&str>,
        earlier: &[(u16, &[(&str, &str)])],
        request: &[(&str, &str)],
    ) -> (
        crate::http_transaction::HttpTransaction,
        crate::transaction_history::TransactionHistory,
    ) {
        assert!(
            request.iter().any(|(name, _)| *name == "range"),
            "a fixture for this rule sends a Range"
        );

        let base = jiff::Timestamp::now();
        let mut entries = Vec::new();
        for (age, (status, headers)) in earlier.iter().rev().enumerate() {
            let mut past =
                crate::test_helpers::make_test_transaction_with_response(*status, headers);
            past.request.method = "GET".to_string();
            past.request.uri = "/resource".to_string();
            past.client = crate::test_helpers::make_test_client();
            past.timestamp = base - jiff::SignedDuration::from_secs(age as i64 + 1);
            // A 206 is the fulfilment of a range request, so the request that
            // drew one carries the `Range` it was fulfilling. Without it a
            // stored partial copy in these fixtures would name no unit, and the
            // rule would decline every one of them for the wrong reason.
            if let Some(asked) = asked {
                past.request.headers =
                    crate::test_helpers::make_headers_from_pairs(&[("range", asked)]);
            }
            entries.push(past);
        }

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.uri = "/resource".to_string();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(request);
        tx.timestamp = base;

        (
            tx,
            crate::transaction_history::TransactionHistory::from_transactions(entries),
        )
    }

    fn judge(
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
    ) -> Option<Violation> {
        crate::test_helpers::run_rule(
            &RangeRequestAndCaching,
            tx,
            history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "range_request_and_caching",
            ]),
        )
    }

    #[test]
    fn range_without_if_range_with_no_history_is_ok() {
        let (tx, history) = sequence(&[], &[("range", "bytes=0-0")]);
        assert!(judge(&tx, &history).is_none());
    }

    /// A date precondition, which is what makes a range request after a 206 a
    /// conditional request for validation and puts it on the path the unit and
    /// tag premises below decide. Without one the request validates nothing.
    const VALIDATES_BY_DATE: (&str, &str) =
        ("if-unmodified-since", "Sun, 06 Nov 1994 08:49:37 GMT");

    /// § 4.3.1's MUST binds a cache "When generating a conditional request for
    /// validation", and RFC 9110 § 13 makes a request conditional by the
    /// precondition fields it carries. A range request with none is a seek, a
    /// resume, or a cache completing its copy (RFC 9111 § 3.3). This asserted
    /// the opposite, at `error`.
    #[test]
    fn a_range_request_with_no_precondition_validates_nothing() {
        let (tx, history) = sequence(&[(206, &[("etag", "\"a\"")])], &[("range", "bytes=0-0")]);
        assert!(judge(&tx, &history).is_none());
    }

    /// The date standing where the MUST puts the tag. § 4.3.1 offers a
    /// subrange request `If-Unmodified-Since` only where the stored response
    /// carried no entity tag, and `If-Modified-Since` only where the request is
    /// not for a subrange. The finding names the field and the value it read.
    #[rstest::rstest]
    #[case("if-unmodified-since", "If-Unmodified-Since")]
    #[case("if-modified-since", "If-Modified-Since")]
    fn a_range_request_validating_by_date_while_holding_a_tag_reports(
        #[case] field: &str,
        #[case] shown: &str,
    ) {
        let date = "Sun, 06 Nov 1994 08:49:37 GMT";
        let (tx, history) = sequence(
            &[(206, &[("etag", "\"a\"")])],
            &[("range", "bytes=0-0"), (field, date)],
        );
        let v = judge(&tx, &history).expect("the stored tag has nowhere to have been sent");
        assert_eq!(v.violation, "conditional_entity_tag_missing");
        assert!(
            v.message.contains(&format!("{shown}: {date}")),
            "{}",
            v.message
        );
        assert!(
            v.message.contains("carries none of If-Range"),
            "{}",
            v.message
        );
    }

    /// The premise is per unit. A client holding a `bytes` fragment and asking
    /// for `items` is not validating that fragment: positions are counted in
    /// units, the two overlap in nothing, and § 14.2 has the origin discard a
    /// unit it does not apply and send the whole representation instead. There
    /// is no stored response being validated, so § 4.3.1 asks for nothing.
    #[test]
    fn a_range_in_another_unit_is_not_validating_the_stored_copy() {
        let (tx, history) = sequence(
            &[(206, &[("etag", "\"a\"")])],
            &[("range", "items=0-9"), VALIDATES_BY_DATE],
        );
        assert!(judge(&tx, &history).is_none());
    }

    /// A single-part 206 names its unit in `Content-Range`, and that is the
    /// source when the stored request is not the one that asked for it.
    #[test]
    fn a_partial_copys_unit_can_come_from_its_content_range() {
        let stored: &[(&str, &str)] = &[("etag", "\"a\""), ("content-range", "bytes 0-0/8")];

        let (tx, history) = sequence_asking(
            None,
            &[(206, stored)],
            &[("range", "bytes=0-0"), VALIDATES_BY_DATE],
        );
        let v = judge(&tx, &history).expect("the stored copy is a bytes fragment");
        assert_eq!(v.violation, "conditional_entity_tag_missing");

        let (tx, history) = sequence_asking(
            None,
            &[(206, stored)],
            &[("range", "items=0-0"), VALIDATES_BY_DATE],
        );
        assert!(
            judge(&tx, &history).is_none(),
            "items ranges over no fragment"
        );
    }

    /// A multipart 206 carries no `Content-Range` at all — § 15.3.7.2 forbids one
    /// in its header section — so the unit comes from the `Range` it answered.
    /// The media type does not supply it: § 14.6 prints an `exampleunit`
    /// response under the sentence saying `multipart/byteranges` is not limited
    /// to bytes.
    #[test]
    fn a_multipart_partial_copys_unit_comes_from_the_request_it_answered() {
        let stored: &[(&str, &str)] = &[
            ("etag", "\"a\""),
            ("content-type", "multipart/byteranges; boundary=x"),
        ];

        let (tx, history) = sequence_asking(
            Some("bytes=0-9,20-29"),
            &[(206, stored)],
            &[("range", "bytes=100-199"), VALIDATES_BY_DATE],
        );
        let v = judge(&tx, &history).expect("the stored copy is a bytes fragment");
        assert_eq!(v.violation, "conditional_entity_tag_missing");

        let (tx, history) = sequence_asking(
            Some("exampleunit=0-9"),
            &[(206, stored)],
            &[("range", "bytes=100-199"), VALIDATES_BY_DATE],
        );
        assert!(
            judge(&tx, &history).is_none(),
            "a multipart 206 in exampleunit is not a bytes fragment"
        );
    }

    /// Neither source available: nothing in the header section says what the
    /// stored copy is a fragment of, and a premise that cannot be established is
    /// not one to report on.
    #[test]
    fn a_partial_copy_naming_no_unit_is_not_one_to_validate() {
        let (tx, history) = sequence_asking(
            None,
            &[(206, &[("etag", "\"a\"")])],
            &[("range", "bytes=0-0"), VALIDATES_BY_DATE],
        );
        assert!(judge(&tx, &history).is_none());
    }

    /// A `Range` that is not a `ranges-specifier` names no unit. Its syntax is
    /// `range_header_syntax`'s finding, and reporting a missing validator on it
    /// would charge the client for a second defect on one field.
    #[test]
    fn a_range_that_names_no_unit_is_left_to_its_own_rule() {
        let (tx, history) = sequence(
            &[(206, &[("etag", "\"a\"")])],
            &[("range", "0-9"), VALIDATES_BY_DATE],
        );
        assert!(judge(&tx, &history).is_none());
    }

    #[test]
    fn range_with_matching_if_range_is_ok() {
        let (tx, history) = sequence(
            &[(206, &[("etag", "\"a\"")])],
            &[("range", "bytes=0-0"), ("if-range", "\"a\"")],
        );
        assert!(judge(&tx, &history).is_none());
    }

    /// The MUST names three fields. Carrying the tag in `If-None-Match` satisfies
    /// it, and whether the value matches is the validation-chain rule's question.
    #[test]
    fn the_tag_may_travel_in_if_none_match_instead() {
        let (tx, history) = sequence(
            &[(206, &[("etag", "\"a\"")])],
            &[("range", "bytes=0-0"), ("if-none-match", "\"a\"")],
        );
        assert!(judge(&tx, &history).is_none());
    }

    #[test]
    fn the_tag_may_travel_in_if_match_instead() {
        let (tx, history) = sequence(
            &[(206, &[("etag", "\"a\"")])],
            &[("range", "bytes=0-0"), ("if-match", "\"a\"")],
        );
        assert!(judge(&tx, &history).is_none());
    }

    #[test]
    fn range_with_mismatched_if_range_reports() {
        let (tx, history) = sequence(
            &[(206, &[("etag", "\"a\"")])],
            &[("range", "bytes=0-0"), ("if-range", "\"b\"")],
        );
        let v = judge(&tx, &history).expect("\"b\" was never provided for this resource");
        // Shared with `cache_validation_chain`, which asks the same question of
        // the two fields this rule declines to read.
        assert_eq!(v.violation, "conditional_validator_conflicting");
        assert!(v.message.contains("is not \"a\""));
    }

    /// §4.3.1's date bullets are a SHOULD that excludes subranges and a MAY that
    /// covers them. Neither makes a missing `If-Range` a defect, so the absence
    /// and a mismatching date are both silence — the earlier version of this rule
    /// reported both.
    #[test]
    fn a_date_only_stored_response_asks_for_nothing() {
        let stored: &[(&str, &str)] = &[("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")];

        let (tx, history) = sequence(
            &[(206, stored)],
            &[("range", "bytes=0-0"), VALIDATES_BY_DATE],
        );
        assert!(judge(&tx, &history).is_none(), "absence is not a defect");

        let (tx, history) = sequence(
            &[(206, stored)],
            &[
                ("range", "bytes=0-0"),
                ("if-range", "Wed, 20 Oct 2015 07:28:00 GMT"),
            ],
        );
        assert!(judge(&tx, &history).is_none(), "nor is a stale date");
    }

    /// §13.1.5's second MUST NOT: the date is permitted only to a client that has
    /// no entity tag, and this one was handed one.
    #[test]
    fn a_date_in_if_range_while_holding_a_tag_reports() {
        let (tx, history) = sequence(
            &[(
                206,
                &[
                    ("etag", "\"a\""),
                    ("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT"),
                ],
            )],
            &[
                ("range", "bytes=0-0"),
                ("if-range", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ],
        );
        let v = judge(&tx, &history).expect("the client holds an entity tag");
        assert_eq!(v.violation, "if_range_validator_date_forbidden");
        assert!(v.message.contains("only permitted there when"));
    }

    /// **§ 13.1.5 does not ask for a 206, and this is the case that says so.**
    /// The sentence forbids the date to a client that has an entity tag "for the
    /// corresponding representation", and a plain GET answered with one hands it
    /// over. Everything the 206 is a premise of belongs to § 4.3.1 — that a
    /// cache completing a stored partial copy send the tag back — and for as
    /// long as this question was asked behind that one, a client that had never
    /// received a partial response could break the MUST NOT in silence.
    #[test]
    fn a_date_in_if_range_reports_without_any_partial_copy() {
        let (tx, history) = sequence(
            &[(200, &[("etag", "\"a\"")])],
            &[
                ("range", "bytes=0-0"),
                ("if-range", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ],
        );
        let v = judge(&tx, &history).expect("a 200 with an ETag gives the client a tag");
        assert_eq!(v.violation, "if_range_validator_date_forbidden");
    }

    /// § 4.3.1's MUST is satisfied by the tag travelling in `If-Match` or
    /// `If-None-Match`, so this rule declines its question there. § 13.1.5's is
    /// not: the date is in `If-Range` whatever else the request carries, and the
    /// decline written for the other sentence used to take this one with it.
    #[test]
    fn a_second_precondition_does_not_excuse_the_date() {
        for beside in ["if-match", "if-none-match"] {
            let (tx, history) = sequence(
                &[(206, &[("etag", "\"a\"")])],
                &[
                    ("range", "bytes=0-0"),
                    ("if-range", "Wed, 21 Oct 2015 07:28:00 GMT"),
                    (beside, "\"a\""),
                ],
            );
            let v = judge(&tx, &history)
                .unwrap_or_else(|| panic!("the date is forbidden beside {beside}"));
            assert_eq!(v.violation, "if_range_validator_date_forbidden");
        }
    }

    /// The range unit is § 4.3.1's premise and not this one's: a `Range` that
    /// derives from no `ranges-specifier` still carried an `If-Range`, and the
    /// client still holds the tag that forbids the date in it. Its syntax stays
    /// `range_header_syntax`'s finding — two defects on two fields.
    #[test]
    fn a_range_naming_no_unit_still_carries_its_if_range() {
        let (tx, history) = sequence(
            &[(200, &[("etag", "\"a\"")])],
            &[
                ("range", "0-9"),
                ("if-range", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ],
        );
        let v = judge(&tx, &history).expect("the tag is held whatever the Range says");
        assert_eq!(v.violation, "if_range_validator_date_forbidden");
    }

    /// The other direction of the same sentence, and the reason widening the
    /// premise does not widen the claim: a client that was never given an entity
    /// tag is the client the date is *permitted* to, where the date is strong
    /// (its entry's `Date` a second or more after it; the next test asks the
    /// rest of that conjunct).
    #[test]
    fn a_date_in_if_range_is_permitted_to_a_client_with_no_tag() {
        for earlier in [
            &[][..],
            &[(
                200,
                &[
                    ("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT"),
                    ("date", "Thu, 22 Oct 2015 07:28:00 GMT"),
                ][..],
            )][..],
        ] {
            let (tx, history) = sequence(
                earlier,
                &[
                    ("range", "bytes=0-0"),
                    ("if-range", "Wed, 21 Oct 2015 07:28:00 GMT"),
                ],
            );
            assert!(judge(&tx, &history).is_none());
        }
    }

    /// § 13.1.5's second conjunct: a client with no entity tag sends the date
    /// only where it is strong, and § 8.8.2.2 lets a client deduce that only
    /// from its entry's `Date` lying at least a second after the
    /// `Last-Modified`. A date that is not the entry's is another entry's
    /// question.
    #[rstest::rstest]
    #[case::no_date(&[], Some("carries no Date"))]
    #[case::same_second(&[("date", "Wed, 21 Oct 2015 07:28:00 GMT")], Some("less than one second after it"))]
    #[case::a_second_later(&[("date", "Wed, 21 Oct 2015 07:28:01 GMT")], None)]
    #[case::unreadable_date(&[("date", "yesterday")], Some("names no instant"))]
    fn a_date_in_if_range_must_be_a_strong_validator(
        #[case] date: &[(&str, &str)],
        #[case] expected: Option<&str>,
    ) {
        let mut stored = vec![("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")];
        stored.extend_from_slice(date);
        let (tx, history) = sequence(
            &[(200, &stored)],
            &[
                ("range", "bytes=0-0"),
                ("if-range", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ],
        );
        match expected {
            None => assert!(judge(&tx, &history).is_none()),
            Some(why) => {
                let v = judge(&tx, &history).expect("a weak date");
                assert_eq!(v.violation, "if_range_validator_date_forbidden");
                assert!(v.message.contains(why), "{}", v.message);
            }
        }
        let (tx, history) = sequence(
            &[(200, &stored)],
            &[
                ("range", "bytes=0-0"),
                ("if-range", "Tue, 20 Oct 2015 07:28:00 GMT"),
            ],
        );
        assert!(judge(&tx, &history).is_none(), "not the entry's date");
    }

    /// **A weak stored tag is where the two sentences part.** § 8.8.3 writes
    /// `entity-tag = [ weak ] opaque-tag`, so a client answered `W/"a"` has an
    /// entity tag and § 13.1.5 leaves it no lawful `If-Range`: not the weak tag,
    /// by the MUST NOT beside this one, and not a date, by this one. § 4.3.1's
    /// question is the opposite way round — a fragment held on a weak validator
    /// combines with nothing, so there is no stored response to validate — and
    /// `weak_etag_in_prev_does_not_count_as_validator` pins that half unchanged.
    #[test]
    fn a_weak_stored_tag_still_forbids_the_date() {
        let (tx, history) = sequence(
            &[(200, &[("etag", "W/\"a\"")])],
            &[
                ("range", "bytes=0-0"),
                ("if-range", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ],
        );
        let v = judge(&tx, &history).expect("a weak tag is an entity tag");
        assert_eq!(v.violation, "if_range_validator_date_forbidden");
    }

    /// The validator is not the 206's — it is the newest one the client was given.
    /// A 200 delivered after the 206 replaces the representation, and a request
    /// echoing the 206's tag is the one asking about something that is gone.
    #[test]
    fn a_later_response_replaces_the_partial_copys_validator() {
        let earlier: &[(u16, &[(&str, &str)])] =
            &[(206, &[("etag", "\"a\"")]), (200, &[("etag", "\"b\"")])];

        let (tx, history) = sequence(earlier, &[("range", "bytes=0-0"), ("if-range", "\"b\"")]);
        assert!(judge(&tx, &history).is_none(), "\"b\" is what it holds");

        let (tx, history) = sequence(earlier, &[("range", "bytes=0-0"), ("if-range", "\"a\"")]);
        let v = judge(&tx, &history).expect("\"a\" was superseded by the 200");
        assert!(v.message.contains("is not \"b\""));
    }

    /// A 304 carries no content and refreshes the stored metadata, so its
    /// validator is the current one even though the partial copy came from a 206.
    #[test]
    fn a_304_refreshes_the_validator_without_replacing_the_copy() {
        let (tx, history) = sequence(
            &[(206, &[("etag", "\"a\"")]), (304, &[("etag", "\"c\"")])],
            &[("range", "bytes=0-0"), ("if-range", "\"c\"")],
        );
        assert!(judge(&tx, &history).is_none());
    }

    /// A `no-store` beside `must-understand` binds only the caches that do not
    /// implement that directive, so after it a client may hold the partial copy
    /// it answered or the one before, and either tag resumes a copy it may
    /// hold. A tag neither carried, or one only a `no-store` with nothing
    /// beside it handed over, is still reported.
    #[rstest::rstest]
    #[case("max-age=600, must-understand, no-store", "\"b\"", false)]
    #[case("max-age=600, must-understand, no-store", "\"a\"", false)]
    #[case("max-age=600, must-understand, no-store", "\"z\"", true)]
    #[case("max-age=600, no-store", "\"b\"", true)]
    fn either_entry_a_must_understand_no_store_leaves_is_one_the_client_may_hold(
        #[case] cache_control: &str,
        #[case] if_range: &str,
        #[case] reported: bool,
    ) {
        let second = [("etag", "\"b\""), ("cache-control", cache_control)];
        let (tx, history) = sequence(
            &[(206, &[("etag", "\"a\"")]), (206, &second)],
            &[("range", "bytes=0-0"), ("if-range", if_range)],
        );
        assert_eq!(
            judge(&tx, &history).is_some(),
            reported,
            "{cache_control} then If-Range: {if_range}"
        );
    }

    #[test]
    fn partial_without_validator_skips() {
        let (tx, history) = sequence(&[(206, &[])], &[("range", "bytes=0-0"), VALIDATES_BY_DATE]);
        assert!(judge(&tx, &history).is_none());
    }

    #[test]
    fn previous_not_206_ignored() {
        let (tx, history) = sequence(
            &[(200, &[("etag", "\"a\"")])],
            &[("range", "bytes=0-0"), VALIDATES_BY_DATE],
        );
        assert!(judge(&tx, &history).is_none());
    }

    /// Not a tolerance: a weak tag may not be sent in `If-Range`, `If-Match`
    /// compares strongly and would never match it, and §15.3.7.3 will not let the
    /// ranges be combined on it anyway.
    #[test]
    fn weak_etag_in_prev_does_not_count_as_validator() {
        let (tx, history) = sequence(
            &[(206, &[("etag", "W/\"weak\"")])],
            &[("range", "bytes=0-0"), VALIDATES_BY_DATE],
        );
        assert!(judge(&tx, &history).is_none());
    }

    /// The client cannot be asked to echo a tag the server malformed;
    /// `etag_syntax` reports it where it was generated.
    #[test]
    fn a_malformed_stored_etag_is_not_this_rules_finding() {
        for bad in ["unquoted", "*", "\"unterminated"] {
            let (tx, history) = sequence(
                &[(206, &[("etag", bad)])],
                &[("range", "bytes=0-0"), VALIDATES_BY_DATE],
            );
            assert!(
                judge(&tx, &history).is_none(),
                "reported the client for the server's ETag {bad:?}"
            );
        }
    }

    /// `Range` is defined for GET alone. A partial PUT names its range in the
    /// request's own `Content-Range`, but one that also sends `Range` must not be
    /// read as a client re-requesting a stored fragment.
    #[test]
    fn a_range_on_another_method_is_not_a_range_request() {
        let (mut tx, history) = sequence(
            &[(206, &[("etag", "\"a\"")])],
            &[("range", "bytes=0-0"), VALIDATES_BY_DATE],
        );
        tx.request.method = "PUT".to_string();
        assert!(judge(&tx, &history).is_none());
    }

    /// A present-but-unreadable `If-Range` is not a missing one, and saying it is
    /// would make the finding false about the message on the wire.
    #[test]
    fn a_non_utf8_if_range_is_not_an_absent_one() {
        let (mut tx, history) = sequence(
            &[(206, &[("etag", "\"a\"")])],
            &[("range", "bytes=0-0"), VALIDATES_BY_DATE],
        );
        tx.request.headers.insert(
            "if-range",
            hyper::header::HeaderValue::from_bytes(&[0xff, 0xfe]).expect("header value"),
        );
        assert!(judge(&tx, &history).is_none());
    }

    /// A weak tag in `If-Range` breaks §13.1.5 and
    /// `conditional_headers_consistent` owns that sentence; two findings
    /// on one field would be this rule copying its neighbour's check.
    #[test]
    fn a_weak_tag_in_if_range_belongs_to_the_rule_that_owns_the_field() {
        let (tx, history) = sequence(
            &[(206, &[("etag", "\"a\"")])],
            &[("range", "bytes=0-0"), ("if-range", "W/\"a\"")],
        );
        assert!(judge(&tx, &history).is_none());
    }

    /// Neither an entity tag nor a date: this rule has a sentence about which
    /// validator belongs in the field, none about the field's shape.
    #[test]
    fn a_malformed_if_range_is_left_to_syntax_rules() {
        let (tx, history) = sequence(
            &[(206, &[("etag", "\"a\"")])],
            &[("range", "bytes=0-0"), ("if-range", "not-a-validator")],
        );
        assert!(judge(&tx, &history).is_none());
    }

    /// Every published snippet is the sequence the rule needs: the earlier
    /// response, then the later request. Nothing else runs them through the rule,
    /// and a stateful rule's examples are the easiest ones to get wrong, since a
    /// reader cannot tell from the page which message came first.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = RangeRequestAndCaching;

        let mut saw_a_finding = false;
        for ex in rule.examples() {
            let (earlier, later) = ex
                .snippet
                .split_once("\n\n")
                .expect("an example is an earlier response then a later request");

            let mut response_lines = earlier.lines();
            let status_line = response_lines.next().expect("a response has a status line");
            let status: u16 = status_line
                .strip_prefix("HTTP/1.1 ")
                .and_then(|rest| rest.split(' ').next())
                .and_then(|code| code.parse().ok())
                .unwrap_or_else(|| panic!("not a status line: {status_line:?}"));
            let stored: Vec<(&str, &str)> = response_lines
                .map(|line| {
                    line.split_once(": ")
                        .unwrap_or_else(|| panic!("not a field line: {line:?}"))
                })
                .collect();

            let mut request_lines = later.lines();
            let request_line = request_lines.next().expect("a request has a request line");
            let method = request_line
                .strip_suffix(" HTTP/1.1")
                .and_then(|rest| rest.split(' ').next())
                .unwrap_or_else(|| panic!("not a request line: {request_line:?}"));
            let sent: Vec<(String, &str)> = request_lines
                .map(|line| {
                    let (name, value) = line
                        .split_once(": ")
                        .unwrap_or_else(|| panic!("not a field line: {line:?}"));
                    (name.to_ascii_lowercase(), value)
                })
                .collect();
            let sent: Vec<(&str, &str)> = sent.iter().map(|(n, v)| (n.as_str(), *v)).collect();

            let (mut tx, history) = sequence(&[(status, &stored)], &sent);
            tx.request.method = method.to_string();

            let found = judge(&tx, &history);
            match ex.compliance {
                Compliance::Compliant => assert!(
                    found.is_none(),
                    "rule reports its Compliant example {:?}: {found:?}",
                    ex.snippet
                ),
                Compliance::NonCompliant => {
                    assert!(
                        found.is_some(),
                        "rule accepts its NonCompliant example {:?}",
                        ex.snippet
                    );
                    saw_a_finding = true;
                }
            }
        }
        assert!(saw_a_finding, "the guard ran without exercising a finding");
    }

    /// A rule that only asks which validator a request carries sees nothing in
    /// its own examples beyond that, so every other field in them is published
    /// unread. Each goes past the code that owns its syntax.
    #[test]
    fn published_examples_hold_values_their_owners_accept() {
        use crate::rules::RuleMeta as _;

        for ex in RangeRequestAndCaching.examples() {
            for line in ex.snippet.lines() {
                let Some((name, value)) = line.split_once(": ") else {
                    continue;
                };
                // Not trimmed, deliberately: a published example is prose this
                // crate wrote, so padding in one is an authoring slip rather
                // than a sender's `OWS`, and `is_valid_imf_fixdate` measures
                // whatever it is handed. An `If-Range` example carrying a padded
                // date would make *both* halves false and fail the `!=` below
                // with a message about the value not being either — so the fix
                // is the example, not this line.
                let tag_ok = crate::helpers::validator::check_entity_tag(value).is_ok();
                let date_ok = crate::http_date::is_valid_imf_fixdate(value);
                match name.to_ascii_lowercase().as_str() {
                    "etag" | "if-none-match" => {
                        assert!(tag_ok, "{name} value {value:?} is not an entity-tag")
                    }
                    // The whole point of the field: one or the other, never both.
                    "if-range" => assert!(
                        tag_ok != date_ok,
                        "If-Range value {value:?} is not an entity-tag or an HTTP-date"
                    ),
                    "last-modified" => {
                        assert!(date_ok, "{name} value {value:?} is not an IMF-fixdate")
                    }
                    "content-range" => assert!(
                        crate::helpers::content_range::parse_content_range(value).is_ok(),
                        "Content-Range {value:?} does not parse"
                    ),
                    "range" => assert!(
                        crate::helpers::content_range::split_ranges_specifier(value).is_ok(),
                        "Range {value:?} is not a ranges-specifier"
                    ),
                    _ => {}
                }
            }
        }
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "range_request_and_caching");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// A write between the partial copy and the range request. The tag the
    /// write's answer handed back is one RFC 9110 § 9.3.4 lets the client send,
    /// so `If-Range` naming it conflicts with nothing the server still holds;
    /// a write the origin refused replaced nothing, and the stored tag is still
    /// the one to compare with. The missing-tag reading is not this one: a
    /// client holding a partial copy the write marked for validation still
    /// holds its tag.
    #[rstest::rstest]
    #[case("PUT", 200, "\"v2\"", 0)]
    #[case("POST", 303, "\"v2\"", 0)]
    #[case("PUT", 409, "\"v2\"", 1)]
    #[case("PUT", 200, "\"v1\"", 0)]
    fn a_write_between_ends_the_tag_if_range_is_compared_with(
        #[case] method: &str,
        #[case] status: u16,
        #[case] if_range: &str,
        #[case] expected: usize,
    ) {
        let base = jiff::Timestamp::now();
        let exchange = |method: &str, status: u16, rs: &[(&str, &str)], ago: i64| {
            let mut past = crate::test_helpers::make_test_transaction_with_response(status, rs);
            past.request.method = method.to_string();
            past.request.uri = "/resource".to_string();
            past.client = crate::test_helpers::make_test_client();
            past.timestamp = base - jiff::SignedDuration::from_secs(ago);
            past
        };
        let mut partial = exchange(
            "GET",
            206,
            &[("etag", "\"v1\""), ("content-range", "bytes 0-9/100")],
            2,
        );
        partial.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("range", "bytes=0-9")]);
        let write = exchange(method, status, &[("etag", "\"v2\"")], 1);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.uri = "/resource".to_string();
        tx.client = crate::test_helpers::make_test_client();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("range", "bytes=10-19"),
            ("if-range", if_range),
        ]);
        tx.timestamp = base;
        let found = crate::test_helpers::run_rule_all(
            &RangeRequestAndCaching,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![
                write, partial,
            ]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "range_request_and_caching",
            ]),
        );
        assert_eq!(
            found.len(),
            expected,
            "{method} {status}, If-Range {if_range}: {found:?}"
        );
    }
}
