// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! Whether a response held from an earlier exchange could have answered the
//! request now presented.
//!
//! Every stateful rule about cache reuse asks this before it asks anything
//! else, because reuse of an entry that was never a candidate is not reuse at
//! all: the origin answered, and the finding is about a message that was never
//! served. Four rules ask it, and this list is the module's own instrument:
//! `cached_validators_reused` reports a client for declining a validator;
//! `max_age_directive_valid`, `immutable_cache_never_stale` and
//! `s_max_age_enforced` report one for revalidating too early. **The last
//! three are here because the list was read as a census and was a record of
//! who had transcribed the answer.** Each had found its earlier response by
//! what the response *said* — a `max-age`, an `immutable`, an `s-maxage` — and
//! reported the request without ever asking whether that response was an entry
//! this request could have used, which is the whole of what this module is
//! for. A rule that reconstructs a stored entry and is not named here is the
//! next instance rather than an exception.
//!
//! This is shelved apart from [`cache_control`](super::cache_control) on
//! purpose. That module reads a field and answers what it says; this one reads
//! the *pairing* of two exchanges and asks that module whatever it needs to
//! know about a value. § 4 lists several conditions on the pairing — the URI,
//! the method, the selecting header fields — and a linter that already scopes
//! history by client and target has the last two left to check:
//! [`method_allows`] is the method, [`selecting_fields_match`] the fields.
//!
//! **§ 3 comes before § 4, and it is the other half of the question.** § 4
//! decides which stored response answers the request now presented, and it
//! presumes there is one. § 3 decides whether the earlier exchange left one at
//! all, and a rule that skips it reports a reuse of an entry that never
//! existed. [`storage_allowed`] is that question; [`method_allows`] is § 4's.
//!
//! **§ 4.4 is a question for the last three and not for the first, and the
//! reason is in the definition rather than in the requirement.** A non-error
//! response to an unsafe method makes a cache invalidate the target URI, and
//! § 4.4 defines "invalidate" as *either* removing the stored responses *or*
//! marking them as needing mandatory validation before they can be sent. The
//! first reports a client for declining a validator after a `POST`, and a
//! client holding a marked entry is holding the validator, and § 4.3.1 still
//! asks it to send that validator when it revalidates. So a conforming client
//! can act on the finding, which is the whole test these filters are applied
//! under: `no-store` is filtered because *no* conforming client held anything,
//! and an invalidated entry does not meet that bar. The last three report a
//! client for revalidating a fresh entry, and there both halves of the
//! definition give the same answer: a removed entry is not there to be fresh,
//! and a marked one is owed the very validation the finding calls early. No
//! conforming client can act on that finding, so their walk begins at
//! [`responses_since_invalidation`].
//!
//! **Five more rules begin their walk there, and for the other half of the
//! same exchange.** `cache_coherence` measures a later response against the
//! timeline an earlier one set, `head_response_headers_match_get` against the
//! GET a HEAD answers as, `status_304_required_fields` and
//! `status_206_required_fields` against the `200` whose fields a `304` or a
//! `206` owes, and `vary_consistent` a default response's `Vary` against its
//! siblings'. Each takes the earlier response as a description of the
//! representation the later one is about, and a non-error response to an
//! unsafe method is where that stops being true: it says the representation
//! was replaced, and § 4.4 has every cache on the path let go of what it held
//! before. A replacement can carry an older modification date, another type
//! and another length, and none of that is a stale copy or a HEAD that
//! disagrees with its GET; one the server does not compress has nothing to
//! name in `Vary`. These are not in the list above because none of
//! them asks whether an entry was stored; they ask whether two responses
//! describe one representation, and the invalidating exchange answers no for
//! every response before it.
//!
//! **Their question is about the resource, so their walk is not the client's.**
//! A client's own cache holds only what that client was sent, and another
//! client's write reaches none of it, so the four readers above stop only at
//! their own client's writes. A representation is replaced for everyone, and
//! the five report the server, so theirs stops at any client's write and still
//! compares only what this client was given:
//! [`own_responses_since_replacement`].
// cite(RFC 9111 § 4.4): "in need of a mandatory validation before they can be sent in response to a subsequent request"
// cite(RFC 9110 § 8.8): "In a successful response to a state-changing request, validator fields describe the new representation that has replaced the prior selected representation as a result of processing the request."

/// Whether a stored response recorded against `stored` may be used to answer a
/// request that presents `presented`.
///
/// Three conditions, and all belong here rather than in the caller's staleness
/// arithmetic, because each decides whether there is an entry to reason about.
///
/// A method that defines no caching semantics leaves nothing stored behind, so
/// an `OPTIONS` is not a reuse even of an earlier `OPTIONS` — there was never a
/// stored response for the second one to have reused. That is why the check on
/// `stored` comes first and is not symmetric with the one below it.
///
/// Then § 4 leaves the pairing deliberately looser than equality — "allows it
/// to be used for" rather than "matches" — because a stored `GET` response is
/// the documented source for a `HEAD` reply, and § 4.3.5 has a `HEAD`
/// freshening a stored `GET` for the same reason. Everything else is equality:
/// a stored `GET` is no candidate for an `OPTIONS`, a `TRACE`, or an unsafe
/// method, which invalidates a stored response rather than reusing one.
///
/// **Except for `POST`, where equality is the one pairing its definition
/// forbids.** § 9.3.3 has a stored POST response answer a later `GET` or
/// `HEAD`, and says a `POST` it cannot answer, because the method is unsafe.
/// The `GET` and the `HEAD` it can answer only where the response carried a
/// `Content-Location` equal to the target, and that needs the target resolved
/// against a reference this module never sees, so a stored `POST` answers
/// nothing here: the same refusal, and the same direction, as
/// [`response_is_storable`]. Read as equality, a `POST` answered `no-cache`
/// with an `ETag` made the next `POST` to the URI a client declining a
/// validator, told that a `304` could have spared it a body, which is an
/// answer § 15.4.5 gives only a `GET` or a `HEAD`.
// cite(RFC 9111 § 4): "the request method associated with the stored response allows it to be used for the presented request"
// cite(RFC 9110 § 9.3.3): "A cached POST response can be reused to satisfy a later GET or HEAD request. In contrast, a POST request cannot be satisfied by a cached POST response because POST is potentially unsafe; see Section 4 of [CACHING]."
pub fn method_allows(stored: &str, presented: &str) -> bool {
    if !defines_caching_semantics(stored) || stored == "POST" {
        return false;
    }
    stored == presented || (stored == "GET" && presented == "HEAD")
}

/// Whether the method a response answered is one a cache is defined to store a
/// response for at all — RFC 9111 § 3's opening term, and the first of its
/// conjuncts to fall.
///
/// § 3 is a conjunction, and this is the clause it begins with. Every later
/// clause is about the two messages' fields, so a rule reading one of those
/// alone can be asking a response that no cache was ever going to hold for a
/// field that would change nothing about it. The list is § 9.2.3's and it is
/// three long: a method has to define caching semantics to be cached, and
/// `OPTIONS`, `TRACE`, `PUT`, `DELETE` and `CONNECT` define none, so no
/// directive their responses carry reaches a cache.
///
/// `POST` is on the list and is deliberately answered `true` here, which is
/// where this parts company with [`response_is_storable`]. § 9.3.3 puts two
/// further conditions on a POST response — explicit freshness *and* a
/// `Content-Location` equal to the target URI — so a POST response is storable
/// only sometimes, and a caller that needs "was one stored" must refuse it
/// (that function does). A caller asking instead whether stating freshness
/// would *achieve* anything gets a different answer for `POST` than for
/// `OPTIONS`: for a POST the two conditions are a repair the sender can make,
/// and for an `OPTIONS` there is none. The two questions are separated because
/// the corpus contains both kinds of caller.
// cite(RFC 9110 § 9.2.3): "This specification defines caching semantics for GET, HEAD, and POST"
// cite(RFC 9111 § 3): "the request method is understood by the cache"
pub fn defines_caching_semantics(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "POST")
}

/// Whether the earlier exchange left a stored response behind at all.
///
/// [`method_allows`] answers § 4's question — could *that* entry have answered
/// *this* request. This answers § 3's, which comes before it: was there an
/// entry. § 3 is a conjunction, and this reads one term of it, `no-store`, on
/// both of the messages that can carry the directive. The rest of the list is
/// either already asked or unanswerable from here: the request method is
/// [`method_allows`]'s first test where a pairing is being judged and
/// [`response_is_storable`]'s where a single exchange is, and whether the cache
/// is shared is what
/// decides the `private` and `Authorization` terms — nothing on the wire says
/// which side of that a reader is on, so a linter that assumed one would be
/// reporting its own guess.
///
/// **The term earns a function because three rules were reasoning past it.**
/// Each found the earlier response by what it said about *reuse* —
/// `must-revalidate`, `no-cache`, a validator on offer — and then reported the
/// client for asking again without a precondition. Where the response carried
/// `no-store` the client held nothing, so the validator it is named for
/// declining was never in its hands. The catalogue already says so from the
/// other side: a client that sends such a validator draws
/// `cache_control_no_store_ignored`, and with both readings live there was no
/// request left that a client could make and draw nothing.
///
/// Both messages are read because the directive is defined twice, once for
/// each. § 3 lists the response's; § 5.2.1.5 gives the request the same power
/// over the response it provokes.
///
/// **Two more terms are read, and the last of them is the one a validator
/// cannot buy its way past.** § 3 asks that the status be final, and then
/// that the response carry *some* licence to be kept: a freshness lifetime,
/// `public`, `private`, or a status defined as heuristically cacheable. A
/// `412` carrying `no-cache`, `must-revalidate` and an `ETag` has every
/// directive the rules above search for and none of those, so no cache was
/// allowed to keep it and the validator on it reached nobody — yet each rule
/// read it as the entry the client was holding, once the responses in front
/// of it had been read past for other reasons. The question here is the one
/// `no-store` already answers from the other side, whether *any* conforming
/// cache could have stored the response, so the shared-cache and private-cache
/// alternatives both count: `private` licenses a private cache and `s-maxage`
/// a shared one, and a reader that cannot say which it is standing in for
/// refuses an entry only when neither could have held it. A cache extension
/// that permits storing (§ 5.2.3) is the one alternative not read, and the
/// omission errs toward silence.
///
/// **A status whose own document forbids storing it is refused before the
/// licences are read.** RFC 6585 says a cache MUST NOT store a `428`, `429`,
/// `431` or `511`, and none of § 3's alternatives answers that: a `429`
/// carrying `max-age=60` was read as an entry a client could be holding.
// cite(RFC 9111 § 3): "the no-store cache directive is not present in the response"
// cite(RFC 9111 § 5.2.1.5): "The no-store request directive indicates that a cache MUST NOT store any part of either this request or any response to it."
// cite(RFC 9111 § 3): "the response status code is final"
// cite(RFC 9111 § 3): "the response contains at least one of the following:"
// cite(RFC 9111 § 3): "a private response directive, if the cache is not shared"
// cite(RFC 9111 § 3): "if the cache is shared: an s-maxage response directive"
// cite(RFC 9111 § 3): "a status code that is defined as heuristically cacheable"
pub fn storage_allowed(
    request: &hyper::HeaderMap,
    status: u16,
    response: &hyper::HeaderMap,
) -> bool {
    !no_store_forbids(request, response)
        && status >= 200
        && !super::status::forbids_storage(status)
        && licenses_storage(status, response)
}

/// § 3's last term alone: whether the response carries anything that licenses
/// a cache to keep it.
///
/// [`storage_allowed`] asks it after the terms before it; a caller that has
/// already answered those, and reports on this one, asks it here, so the two
/// cannot read the disjunction differently.
///
/// **Each member is a name, not a value that parses.** § 3 lists "an Expires
/// header field" and "a max-age response directive", and a value nobody can
/// use is still read: § 5.3 has a cache take an invalid date as "already
/// expired", and § 4.2.1 encourages the same for invalid freshness
/// information. That is a stored copy that is stale, which is a copy kept.
/// Reading only a lifetime that parses turned a malformed `Expires: -1` into
/// "this response states no freshness", a second finding about the field
/// beside the one its own entry owes, and untrue of the value.
// cite(RFC 9111 § 3): "a public response directive"
// cite(RFC 9111 § 3): "an Expires header field"
// cite(RFC 9111 § 3): "a max-age response directive"
// cite(RFC 9111 § 5.3): "A cache recipient MUST interpret invalid date formats, especially the value "0", as representing a time in the past (i.e., "already expired")."
// cite(RFC 9111 § 4.2.1): "Caches are encouraged to consider responses that have invalid freshness information (e.g., a max-age directive with non-integer content) to be stale."
pub fn licenses_storage(status: u16, response: &hyper::HeaderMap) -> bool {
    use super::cache_control::has;
    has(response, "public")
        || has(response, "private")
        || response.contains_key("expires")
        || has(response, "max-age")
        || has(response, "s-maxage")
        || super::status::is_heuristically_cacheable(status)
}

/// Whether a cache could have stored the response to this exchange at all.
///
/// [`storage_allowed`] reads § 3's conjunction as far as the two messages
/// answer it; this adds the term § 3 opens with, which is about the request
/// method rather than about either message's fields, and so completes the
/// question for a caller holding one exchange rather than a pairing.
///
/// **The method half is a list, and it is short.** RFC 9110 § 9.2.3 says a
/// method has to define caching semantics to be cached at all and names the
/// three that do, so `OPTIONS`, `TRACE`, `PUT`, `DELETE` and `CONNECT` leave
/// nothing behind however the response is framed. `OPTIONS` is the one worth
/// naming, because § 9.3.7 ends by saying so in its own words rather than
/// leaving it to be read off the list.
///
/// **`POST` is on § 9.2.3's list and is deliberately not read here.** § 9.3.3
/// makes a POST response cacheable only where it carries explicit freshness
/// *and* a `Content-Location` equal to the target URI, and the second term
/// needs the request target resolved against a reference this module never
/// sees. A reader that asked only the first would call a POST response storable
/// that no cache could have kept, which is the direction these filters must not
/// err in; refusing every POST errs in the other, and costs a caller only the
/// response that carries an `Expires` and a matching `Content-Location`.
// cite(RFC 9110 § 9.2.3): "For a cache to store and use a response, the associated method needs to explicitly allow caching and to detail under what conditions a response can be used to satisfy subsequent requests; a method definition that does not do so cannot be cached."
// cite(RFC 9110 § 9.3.7): "Responses to the OPTIONS method are not cacheable."
// cite(RFC 9110 § 9.3.3): "Responses to POST requests are only cacheable when they include explicit freshness information (see Section 4.2.1 of [CACHING]) and a Content-Location header field that has the same value as the POST's target URI (Section 8.7)."
pub fn response_is_storable(
    method: &str,
    request: &hyper::HeaderMap,
    status: u16,
    response: &hyper::HeaderMap,
) -> bool {
    matches!(method, "GET" | "HEAD") && storage_allowed(request, status, response)
}

/// Whether the method alone, with the one field § 9.3.3 adds for `POST`, keeps
/// the response out of every cache — the other direction from
/// [`response_is_storable`], for a caller that goes silent or changes its
/// sentence only where no cache can be holding the response.
///
/// A method that defines no caching semantics is never cached, and a `POST`
/// response is cached only beside a `Content-Location` naming the target, so
/// one carrying none is kept by no cache. A `POST` response that carries one is
/// answered `false` without comparing the URI with the target, which errs
/// toward a cache that may hold it.
// cite(RFC 9110 § 9.2.3): "For a cache to store and use a response, the associated method needs to explicitly allow caching and to detail under what conditions a response can be used to satisfy subsequent requests; a method definition that does not do so cannot be cached."
// cite(RFC 9110 § 9.3.3): "Responses to POST requests are only cacheable when they include explicit freshness information (see Section 4.2.1 of [CACHING]) and a Content-Location header field that has the same value as the POST's target URI (Section 8.7)."
pub fn method_keeps_it_from_every_cache(method: &str, response: &hyper::HeaderMap) -> bool {
    !defines_caching_semantics(method)
        || (method == "POST" && !response.contains_key("content-location"))
}

/// Whether either message of an exchange carried `no-store` — § 3's one term
/// that is also a claim in its own right.
///
/// [`storage_allowed`] reads the conjunction and answers whether any cache
/// could have kept the response. A rule whose *finding* is about `no-store`
/// asks this narrower question: `no_store_enforced` reports a client for
/// sending a validator it took from a `no-store` response, and a `302` that
/// advertises nothing is not storable but is not that — its tag came from
/// nowhere forbidden. Reading the conjunction there named a `no-store`
/// response that did not exist.
// cite(RFC 9111 § 3): "the no-store cache directive is not present in the response"
// cite(RFC 9111 § 5.2.1.5): "The no-store request directive indicates that a cache MUST NOT store any part of either this request or any response to it."
pub fn no_store_forbids(request: &hyper::HeaderMap, response: &hyper::HeaderMap) -> bool {
    super::cache_control::has_unqualified(response, "no-store")
        || super::cache_control::has_unqualified(request, "no-store")
}

/// Whether either message's `no-store` forbade every cache to keep the
/// response -- [`no_store_forbids`] with the response's directive read as
/// [`super::cache_control::no_store_binds_every_cache`] reads it.
///
/// The two answers differ on a response carrying `must-understand`, whose
/// `no-store` a cache understanding the status code ignores (§ 5.2.2.3). A
/// reader going silent because nothing was stored asks [`no_store_forbids`];
/// one reporting that a client kept what it was forbidden to asks this, since a
/// client whose cache implements the directive was allowed to keep it. The
/// request's `no-store` is not the directive § 5.2.2.3 lets a cache ignore.
pub fn no_store_forbids_every_cache(
    request: &hyper::HeaderMap,
    response: &hyper::HeaderMap,
) -> bool {
    super::cache_control::no_store_binds_every_cache(response)
        || super::cache_control::has_unqualified(request, "no-store")
}

/// Whether the request now presented selects the representation the earlier
/// exchange stored, under the `Vary` that response carried.
///
/// § 4's condition after the method. A response that varies names the request
/// fields that chose it, and it answers a later request only where those
/// fields match — so a response served under `Vary: Accept-Encoding` to a
/// request that asked for gzip is no entry for a request that asked for
/// nothing, and the other way round.
///
/// The comparison is § 4.1's, as far as a reader with no knowledge of the
/// individual fields can take it: the field lines are joined and the value is
/// trimmed, which are the combining transformation and the whitespace one.
/// The third — normalising each value the way its own specification defines —
/// needs the field's grammar, and this reads any field a response cares to
/// nominate. So two values that differ only in a way their field calls
/// insignificant read here as different, and a field is absent from both
/// requests or from neither. Stricter than the section, and strict in the
/// one direction that costs nothing: a pairing this refuses is an entry a
/// reader does not find, and a reader that finds no entry reports nothing,
/// where one that pairs two representations reports the wrong one.
///
/// `*` never matches, which is § 4.1's own sentence and not a simplification
/// of it.
// cite(RFC 9111 § 4.1): "the cache MUST NOT use that stored response without revalidation unless all the presented request header fields nominated by that Vary field value match those fields in the original request (i.e., the request that caused the cached response to be stored)."
// cite(RFC 9111 § 4.1): "adding or removing whitespace, where allowed in the header field's syntax"
// cite(RFC 9111 § 4.1): "If (after any normalization that might take place) a header field is absent from a request, it can only match another request if it is also absent there."
// cite(RFC 9111 § 4.1): "A stored response with a Vary header field value containing a member "*" always fails to match."
pub fn selecting_fields_match(
    stored_request: &hyper::HeaderMap,
    stored_response: &hyper::HeaderMap,
    presented_request: &hyper::HeaderMap,
) -> bool {
    let value = |headers: &hyper::HeaderMap, name: &str| {
        super::headers::combined_field_value_as_written(headers, name)
            .map(|v| super::headers::trim_ows(&v).to_string())
    };
    match super::vary::vary_nomination(stored_response) {
        super::vary::VaryNomination::Wildcard => false,
        super::vary::VaryNomination::Fields(names) => names
            .iter()
            .all(|name| value(stored_request, name) == value(presented_request, name)),
    }
}

/// Whether a stored response is complete enough to answer the request now
/// presented — § 3.3's condition on using what § 3.3 lets a cache store.
///
/// Two responses are stored incomplete: a `206`, which a cache stores as an
/// incomplete `200`, and a `200` whose content stopped before its end. Neither
/// answers a request for the whole representation, so neither is the entry
/// such a request is served from: a validator on one offers nothing a `304`
/// could complete, and a revalidation of one is not a copy the client could
/// have used without asking. A `206` whose `Content-Range` spans its whole
/// `complete-length` holds every octet, and is complete.
///
/// **A partial request is answered `true` without comparing the ranges.** §
/// 3.3 lets an incomplete response answer a range wholly within it, and
/// telling which needs both sets of positions resolved against a length the
/// request does not carry. Answering yes leaves a range request with the entry
/// its reader found before this condition was asked.
// cite(RFC 9111 § 3.3): "Likewise, a 206 (Partial Content) response MAY be stored as if it were an incomplete 200 (OK) response."
// cite(RFC 9111 § 3.3): "A cache MUST NOT use an incomplete response to answer requests unless the response has been made complete, or the request is partial and specifies a range wholly within the incomplete response."
pub fn complete_for(
    stored: &crate::http_transaction::ResponseInfo,
    presented: &hyper::HeaderMap,
) -> bool {
    if presented.contains_key("range") {
        return true;
    }
    if stored.body_interrupted {
        return false;
    }
    if stored.status != 206 {
        return true;
    }
    let spans_whole = |value: String| {
        matches!(
            super::content_range::parse_content_range(&value),
            Ok(super::content_range::ContentRange::Satisfied {
                first: 0,
                last,
                instance_length: Some(length),
                ..
            }) if last.checked_add(1) == Some(length)
        )
    };
    stored
        .headers
        .get("content-range")
        .map(super::headers::field_line_as_written)
        .is_some_and(spans_whole)
}

/// Whether an earlier exchange left the entry a cache would revalidate for
/// the request now presented — the three questions above, asked together.
///
/// § 3: a cache was allowed to keep the response ([`storage_allowed`]). § 4:
/// its method allows it to answer this one ([`method_allows`]), and this
/// request presents the fields its `Vary` nominates
/// ([`selecting_fields_match`]). A rule asking "which validator does the
/// client hold for this request" is asking which entry that is, and a resource
/// negotiated per coding holds one entry per variant, each with its own tag.
///
/// **A `304` is taken although § 3 would refuse it.** It is never stored
/// itself; it freshens the stored response it validated and renews that
/// entry's validators (§ 4.3.4), so for the question of what the entry now
/// holds it is the newest word.
// cite(RFC 9111 § 4.3.4): "When a cache receives a 304 (Not Modified) response, it needs to identify stored responses that are suitable for updating with the new information provided, and then do so."
pub fn is_entry_for(
    past: &crate::http_transaction::HttpTransaction,
    presented: &crate::http_transaction::RequestInfo,
) -> bool {
    let Some(resp) = past.response.as_ref() else {
        return false;
    };
    (resp.status == 304 || storage_allowed(&past.request.headers, resp.status, &resp.headers))
        && method_allows(&past.request.method, &presented.method)
        && selecting_fields_match(&past.request.headers, &resp.headers, &presented.headers)
}

/// [`is_entry_for`], asked of a cache that implements `must-understand`.
///
/// The two differ on one response: a `no-store` beside `must-understand`,
/// which § 5.2.2.3 has such a cache ignore and every other cache obey. So after
/// a stored `"v1"` and a `must-understand, no-store` `"v2"`, a client holds
/// `"v1"` or `"v2"` depending on a capability no message states, and a finding
/// about which validator it should have sent is true only where it holds under
/// both questions. A caller asks this beside [`is_entry_for`] and reports only
/// what both readings report.
// cite(RFC 9111 § 5.2.2.3): "When a cache that implements the must-understand directive receives a response that includes it, the cache SHOULD ignore the no-store directive if it understands and implements the status code's caching requirements."
pub fn is_entry_for_some_cache(
    past: &crate::http_transaction::HttpTransaction,
    presented: &crate::http_transaction::RequestInfo,
) -> bool {
    let Some(resp) = past.response.as_ref() else {
        return false;
    };
    let kept = resp.status == 304
        || (!no_store_forbids_every_cache(&past.request.headers, &resp.headers)
            && resp.status >= 200
            && !super::status::forbids_storage(resp.status)
            && licenses_storage(resp.status, &resp.headers));
    kept && method_allows(&past.request.method, &presented.method)
        && selecting_fields_match(&past.request.headers, &resp.headers, &presented.headers)
}

/// Whether the presented request asks for any stored response to be validated
/// before it is used — the client's own `no-cache`.
///
/// **The fourth question, and the one asked of the request rather than of the
/// pairing.** The three above decide whether an earlier exchange left an entry
/// that *could* answer this request; this decides whether the client would let
/// it. A client that says `no-cache` has asked for exactly the validation that
/// the rules calling this report as early, so their finding is untrue of it.
///
/// `Pragma: no-cache` is the HTTP/1.0 spelling of the same request, and it is
/// read only where the message carries no `Cache-Control` at all. § 5.4 gives
/// `Pragma` to clients speaking to caches that predate `Cache-Control`, so a
/// request carrying `Cache-Control` has said what it wants in the field that
/// means something today. The member search is the one
/// `cache_control_and_pragma_consistent` makes, for the reason it gives: the
/// question is whether the list holds the directive at all.
// cite(RFC 9111 § 5.2.1.4): "The no-cache request directive indicates that the client prefers a stored response not be used to satisfy the request without successful validation on the origin server."
// cite(RFC 9111 § 5.4): "The "Pragma" request header field was defined for HTTP/1.0 caches, so that clients could specify a "no-cache" request"
pub fn request_asks_for_validation(request: &hyper::HeaderMap) -> bool {
    if request.contains_key("cache-control") {
        return super::cache_control::has(request, "no-cache");
    }
    super::headers::combined_field_value_as_written(request, "pragma").is_some_and(|value| {
        super::list::list_members(&value).any(|m| m.eq_ignore_ascii_case("no-cache"))
    })
}

/// Whether the presented request refuses an entry of this age and lifetime
/// unvalidated: [`request_asks_for_validation`], or a request directive the
/// entry cannot meet.
///
/// `max-age=N` refuses an entry older than N seconds, which is what a browser's
/// reload sends as `max-age=0`. `min-fresh=N` refuses one that will not still
/// be fresh N seconds from now. Each is the client stating that the entry
/// in hand does not satisfy it, so validating it is what the client asked for
/// and not a round-trip it wasted. `max-stale` only widens what a client
/// accepts, so it never refuses an entry and is not read.
///
/// `current_age` is the caller's estimate, whole seconds. An entry of age 0
/// meets `max-age=0`, so a reload inside the same second as the response it
/// revalidates is not excused. That is the directive's own arithmetic, and the
/// strict direction here is the one that keeps a finding rather than drops it.
// cite(RFC 9111 § 5.2.1.1): "The max-age request directive indicates that the client prefers a response whose age is less than or equal to the specified number of seconds."
// cite(RFC 9111 § 5.2.1.3): "The min-fresh request directive indicates that the client prefers a response whose freshness lifetime is no less than its current age plus the specified time in seconds."
pub fn request_refuses_entry(request: &hyper::HeaderMap, current_age: i64, lifetime: i64) -> bool {
    request_asks_for_validation(request)
        || super::cache_control::delta_seconds(request, "max-age").is_some_and(|n| current_age > n)
        || super::cache_control::delta_seconds(request, "min-fresh")
            .is_some_and(|n| lifetime < current_age.saturating_add(n))
}

/// The earlier responses a cache could still hold unmarked, newest first:
/// every one newer than the newest non-error response to an unsafe method.
///
/// **The walk stops rather than skips.** The invalidating exchange takes every
/// entry stored before it, and a response stored after it is an entry again,
/// so the walk reads down the history until it meets one and no further. The
/// history is this client's exchanges with the target URI, the one § 4.4's
/// MUST names, and over [`target_and_writes_naming_it`] also the writes
/// elsewhere naming it, the URIs its MAY lets a cache invalidate: either
/// stops the walk.
///
/// The same walk answers which earlier responses still describe the current
/// representation, for a reader that compares one with a later response: the
/// invalidating exchange is the one that replaced it (see the module's last
/// paragraph).
///
/// A method is read as unsafe unless it is one of the four RFC 9110 defines as
/// safe, compared exactly. A method registered safe elsewhere (`PROPFIND`,
/// `QUERY`) is one a cache need not know, and the sentence has a cache that
/// does not know invalidate, so an unknown method stops the walk too. What a
/// caller loses by that is a finding, never a false one.
// cite(RFC 9111 § 4.4): "A cache MUST invalidate the target URI (Section 7.1 of [HTTP]) when it receives a non-error status code in response to an unsafe request method (including methods whose safety is unknown)."
// cite(RFC 9111 § 4.4): "A "non-error response" is one with a 2xx (Successful) or 3xx (Redirection) status code."
// cite(RFC 9110 § 9.2.1): "Of the request methods defined by this specification, the GET, HEAD, OPTIONS, and TRACE methods are defined to be safe."
pub fn responses_since_invalidation(
    history: &crate::transaction_history::TransactionHistory,
) -> impl Iterator<
    Item = (
        &crate::http_transaction::HttpTransaction,
        &crate::http_transaction::ResponseInfo,
    ),
> {
    history.responses().take_while(|(tx, resp)| {
        matches!(
            tx.request.method.as_str(),
            "GET" | "HEAD" | "OPTIONS" | "TRACE"
        ) || !(200..400).contains(&resp.status)
    })
}

/// Whether a `HEAD` answered `200` after `entry` made a cache consider it
/// stale: one the stored response could have been chosen for, whose
/// response matches it in no validator field it received, or states another
/// `Content-Length`.
///
/// **A `HEAD` freshens or stales the `GET` entry it could have been
/// answered from.** § 4.3.5 has a cache update each stored response a `HEAD`
/// matches and consider stale each it does not, so an entry fresh by its own
/// `max-age` was stale once a `HEAD` came back with another tag, and the
/// revalidation that followed was owed, not early. The readers that report
/// an early revalidation asked only the entry's lifetime.
///
/// A `HEAD` answer carrying neither validator matches in none, and stales
/// the entry: the sentence asks for a match and there is none to find. What
/// a caller loses by that reading is a finding, never a false one.
///
/// **An entry that is a `304` is compared as the response it refreshed.** A
/// `304` is stored as nothing of its own: § 4.3.4 has the stored response it
/// validated take the fields it carries, and keep the rest — the
/// `Content-Length` a `304` does not send among them. Read off the `304`'s
/// own header section, every `HEAD` stating a length differed from a stored
/// response that stated none, and a fresh entry refreshed by a `304` and then
/// confirmed by a `HEAD` of the same length read as stale.
// cite(RFC 9111 § 4.3.5): "When a cache makes an inbound HEAD request for a target URI and receives a 200 (OK) response, the cache SHOULD update or invalidate each of its stored GET responses that could have been chosen for that request (see Section 4.1)."
// cite(RFC 9111 § 4.3.5): "For each of the stored responses that could have been chosen, if the stored response and HEAD response have matching values for any received validator fields (ETag and Last-Modified) and, if the HEAD response has a Content-Length header field, the value of Content-Length matches that of the stored response, the cache SHOULD update the stored response as described below; otherwise, the cache SHOULD consider the stored response to be stale."
// cite(RFC 9111 § 4.3.4): "For each stored response identified, the cache MUST update its header fields with the header fields provided in the 304 (Not Modified) response, as per Section 3.2."
pub fn staled_by_a_head(
    history: &crate::transaction_history::TransactionHistory,
    entry: &crate::http_transaction::HttpTransaction,
    stored: &crate::http_transaction::ResponseInfo,
) -> bool {
    let refreshed = (stored.status == 304)
        .then(|| {
            history
                .responses()
                .skip_while(|(past, _)| past.id != entry.id)
                .skip(1)
                // A `304` answers a request that would otherwise have been
                // answered `200`, and nothing else, so the response it
                // refreshed is a `200`, read to its end.
                // cite(RFC 9110 § 15.4.5): "The 304 (Not Modified) status code indicates that a conditional GET or HEAD request has been received and would have resulted in a 200 (OK) response if it were not for the fact that the condition evaluated to false."
                .find(|(past, resp)| {
                    past.request.method == "GET"
                        && resp.status == 200
                        && !resp.body_interrupted
                        && selecting_fields_match(
                            &past.request.headers,
                            &resp.headers,
                            &entry.request.headers,
                        )
                })
        })
        .flatten()
        .map(|(_, validated)| {
            let mut headers = validated.headers.clone();
            for name in stored.headers.keys() {
                headers.remove(name);
                for value in stored.headers.get_all(name) {
                    headers.append(name.clone(), value.clone());
                }
            }
            headers
        });
    let stored_headers = refreshed.as_ref().unwrap_or(&stored.headers);
    let value = |headers: &hyper::HeaderMap, name: &str| {
        super::headers::field_lines_as_written(headers, name)
            .into_iter()
            .next()
            .map(|v| super::headers::trim_ows(&v).to_string())
    };
    let matches = |head: &crate::http_transaction::ResponseInfo| {
        let validator = ["etag", "last-modified"].into_iter().any(|name| {
            value(&head.headers, name)
                .is_some_and(|v| value(stored_headers, name).as_ref() == Some(&v))
        });
        let length = value(&head.headers, "content-length")
            .is_none_or(|v| value(stored_headers, "content-length").as_ref() == Some(&v));
        validator && length
    };
    history
        .responses()
        .take_while(|(past, _)| past.id != entry.id)
        .filter(|(past, resp)| past.request.method == "HEAD" && resp.status == 200)
        .filter(|(past, _)| {
            selecting_fields_match(
                &entry.request.headers,
                &stored.headers,
                &past.request.headers,
            )
        })
        .any(|(_, head)| !matches(head))
}

/// `request`'s target's own exchanges in a history of its origin, newest
/// first, and every non-error response to an unsafe method elsewhere whose
/// `Location` or `Content-Location` names that target.
///
/// **The other URIs § 4.4 lets a cache invalidate.** A write's 2xx or 3xx
/// makes a cache invalidate its target, a MUST, and lets it invalidate the
/// URIs its `Location` and `Content-Location` name, a MAY a cache may take
/// only within the write's origin. A cache that took it holds no fresh entry,
/// so a revalidation after `POST /items` answered `201` with `Location:
/// /items/7` may be one the client owed, and a finding that it was early is
/// one nobody can be sure of. Read over this history,
/// [`responses_since_invalidation`] stops at such a write as it stops at one
/// to the target: what a caller loses is a finding, never a false one.
///
/// A history of one URI's exchanges loses nothing here; the history must be
/// the origin's for the writes elsewhere to be in it.
// cite(RFC 9111 § 4.4): "A cache MAY invalidate other URIs when it receives a non-error status code in response to an unsafe request method (including methods whose safety is unknown). In particular, the URI(s) in the Location and Content-Location response header fields (if present)"
// cite(RFC 9111 § 4.4): "However, a cache MUST NOT trigger an invalidation under these conditions if the origin (Section 4.3.1 of [HTTP]) of the URI to be invalidated differs from that of the target URI (Section 7.1 of [HTTP])."
pub fn target_and_writes_naming_it(
    history: &crate::transaction_history::TransactionHistory,
    request: &crate::http_transaction::HttpTransaction,
) -> crate::transaction_history::TransactionHistory {
    let path_of = |tx: &crate::http_transaction::HttpTransaction| {
        super::request_target::extract_path_and_query_from_request_target(&tx.request.uri)
            .map(|p| super::reference::normalize_path_and_query(&p))
    };
    let Some(target) = path_of(request) else {
        return history.clone();
    };
    let origin =
        super::request_target::TargetOrigin::of(&request.request.uri, &request.request.headers);
    let names_target = |past: &crate::http_transaction::HttpTransaction,
                        resp: &crate::http_transaction::ResponseInfo| {
        let Some(base) = path_of(past) else {
            return false;
        };
        ["location", "content-location"].into_iter().any(|name| {
            super::headers::field_lines_as_written(&resp.headers, name)
                .into_iter()
                .next()
                .is_some_and(|reference| {
                    let same_path =
                        super::reference::resolve_reference_path_and_query(&base, &reference)
                            .is_some_and(|resolved| resolved == target);
                    // A relative reference takes the write's own authority,
                    // which is the request's in a history of its origin; an
                    // absolute one must name that origin, § 4.4's MUST NOT.
                    let same_origin = super::reference::reference_authority(&reference).is_none()
                        || super::request_target::TargetOrigin::of(
                            &reference,
                            &hyper::HeaderMap::new(),
                        )
                        .zip(origin.as_ref())
                        .is_some_and(|(there, here)| there.same_as(here));
                    same_path && same_origin
                })
        })
    };
    history.filtered(|past| {
        path_of(past).as_ref() == Some(&target)
            || past.response.as_ref().is_some_and(|resp| {
                !matches!(
                    past.request.method.as_str(),
                    "GET" | "HEAD" | "OPTIONS" | "TRACE"
                ) && (200..400).contains(&resp.status)
                    && names_target(past, resp)
            })
    })
}

/// The earlier responses one client was given that still describe the current
/// representation, newest first: [`responses_since_invalidation`] over a
/// history that holds **every** client's exchanges with the target, keeping
/// only `client`'s.
///
/// A representation is the resource's, so a write replaces it for every client
/// that reads next, and not only for the one that wrote: `PUT` from one client
/// between another's `GET` and `HEAD` means the `HEAD` answers for a
/// representation that `GET` never saw. The walk therefore stops at any
/// client's non-error response to an unsafe method. What it keeps is narrower:
/// another client's `GET` may have been answered for other request fields, and
/// its response says nothing about the one this client was given, so only
/// this client's own exchanges are compared.
///
/// A history of one client's exchanges passes through as
/// [`responses_since_invalidation`] would read it.
// cite(RFC 9110 § 8.8): "In a successful response to a state-changing request, validator fields describe the new representation that has replaced the prior selected representation as a result of processing the request."
pub fn own_responses_since_replacement<'h>(
    history: &'h crate::transaction_history::TransactionHistory,
    client: &'h crate::state::ClientIdentifier,
) -> impl Iterator<
    Item = (
        &'h crate::http_transaction::HttpTransaction,
        &'h crate::http_transaction::ResponseInfo,
    ),
> {
    responses_since_invalidation(history).filter(move |(tx, _)| &tx.client == client)
}

#[cfg(test)]
mod tests {

    /// A `HEAD` 200 after the entry stales it where no received validator
    /// matches or its length differs; one matching in any validator with the
    /// same length, one answered `404`, and one before the entry do not.
    #[rstest::rstest]
    #[case(200, &[("etag", "\"v2\"")], true, true)]
    #[case(200, &[("etag", "\"v1\"")], true, false)]
    #[case(200, &[("etag", "\"v1\""), ("content-length", "12")], true, true)]
    #[case(200, &[("etag", "\"v1\""), ("content-length", "11")], true, false)]
    #[case(200, &[("etag", "\"v2\""), ("last-modified", "Sat, 26 Sep 2026 09:00:00 GMT")], true, false)]
    #[case(200, &[], true, true)]
    #[case(404, &[("etag", "\"v2\"")], true, false)]
    #[case(200, &[("etag", "\"v2\"")], false, false)]
    fn a_head_since_the_entry_stales_it_where_nothing_matches(
        #[case] status: u16,
        #[case] head_headers: &[(&str, &str)],
        #[case] after: bool,
        #[case] stale: bool,
    ) {
        let at = |method: &str, status: u16, headers: &[(&str, &str)], s: i64| {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(status, headers);
            tx.request.method = method.to_string();
            tx.timestamp += jiff::SignedDuration::from_secs(s);
            tx
        };
        let entry = at(
            "GET",
            200,
            &[
                ("etag", "\"v1\""),
                ("last-modified", "Sat, 26 Sep 2026 09:00:00 GMT"),
                ("content-length", "11"),
            ],
            0,
        );
        let head = at("HEAD", status, head_headers, if after { 5 } else { -5 });
        // Newest first, which is the order `TransactionHistory` holds.
        let held = if after {
            vec![head, entry.clone()]
        } else {
            vec![entry.clone(), head]
        };
        let history = crate::transaction_history::TransactionHistory::from_transactions(held);
        let stored = entry.response.as_ref().expect("a response");
        assert_eq!(super::staled_by_a_head(&history, &entry, stored), stale);
    }

    /// An entry that is a `304` is the `200` it refreshed with the `304`'s
    /// fields laid over it (RFC 9111 § 4.3.4), so a `HEAD` stating that
    /// `200`'s length matches it, and one stating another length does not.
    /// With no `200` before the `304`, the `304`'s own fields are all there is.
    #[rstest::rstest]
    #[case::the_length_the_refreshed_200_stated(true, "11", false)]
    #[case::another_length(true, "12", true)]
    #[case::no_200_before_the_304(false, "11", true)]
    fn a_304_entry_is_the_response_it_refreshed(
        #[case] refreshed_first: bool,
        #[case] head_length: &str,
        #[case] stale: bool,
    ) {
        let at = |method: &str, status: u16, headers: &[(&str, &str)], s: i64| {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(status, headers);
            tx.request.method = method.to_string();
            tx.timestamp += jiff::SignedDuration::from_secs(s);
            tx
        };
        let whole = at(
            "GET",
            200,
            &[
                ("etag", "\"v1\""),
                ("content-length", "11"),
                ("cache-control", "max-age=120"),
            ],
            0,
        );
        let entry = at(
            "GET",
            304,
            &[("etag", "\"v1\""), ("cache-control", "max-age=120")],
            2,
        );
        let head = at(
            "HEAD",
            200,
            &[("etag", "\"v1\""), ("content-length", head_length)],
            4,
        );
        let mut held = vec![head, entry.clone()];
        if refreshed_first {
            held.push(whole);
        }
        let history = crate::transaction_history::TransactionHistory::from_transactions(held);
        let stored = entry.response.as_ref().expect("a response");
        assert_eq!(super::staled_by_a_head(&history, &entry, stored), stale);
    }

    /// A write elsewhere is kept where its non-error answer names the target
    /// in `Location` or `Content-Location`, relative or absolute on the
    /// target's origin, and dropped where it names a third URI, the target's
    /// path on another origin, or answers with an error. The target's own
    /// exchanges are kept; another URI's reads are dropped.
    #[rstest::rstest]
    #[case("POST", 201, "location", "/items/7", true)]
    #[case("POST", 201, "location", "7", true)]
    #[case("POST", 303, "location", "http://EXAMPLE.com:80/items/7", true)]
    #[case("PUT", 200, "content-location", "/items/7", true)]
    #[case("POST", 201, "location", "/items/8", false)]
    #[case("POST", 201, "location", "http://other.example/items/7", false)]
    #[case("POST", 403, "location", "/items/7", false)]
    #[case("GET", 200, "content-location", "/items/7", false)]
    fn a_write_elsewhere_is_kept_where_it_names_the_target(
        #[case] method: &str,
        #[case] status: u16,
        #[case] field: &str,
        #[case] value: &str,
        #[case] kept: bool,
    ) {
        let at = |uri: &str, method: &str, status: u16, headers: &[(&str, &str)]| {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(status, headers);
            tx.request.uri = uri.to_string();
            tx.request.method = method.to_string();
            tx
        };
        let own = at("http://example.com/items/7", "GET", 200, &[]);
        let write = at(
            "http://example.com/items/",
            method,
            status,
            &[(field, value)],
        );
        let neighbour = at("http://example.com/items/9", "GET", 200, &[]);
        let request = at("http://example.com/items/7", "GET", 304, &[]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            neighbour,
            write.clone(),
            own.clone(),
        ]);
        let ids: Vec<_> = super::target_and_writes_naming_it(&history, &request)
            .iter()
            .map(|tx| tx.id)
            .collect();
        let expected = if kept {
            vec![write.id, own.id]
        } else {
            vec![own.id]
        };
        assert_eq!(ids, expected);
    }

    /// The request's own refusal, each directive alone and the two it must not
    /// be read from.
    #[rstest::rstest]
    #[case(&[], false)]
    #[case(&[("cache-control", "no-cache")], true)]
    #[case(&[("cache-control", "max-age=0")], true)]
    #[case(&[("cache-control", "max-age=5")], false)]
    #[case(&[("cache-control", "max-age=4")], true)]
    #[case(&[("cache-control", "min-fresh=595")], false)]
    #[case(&[("cache-control", "min-fresh=596")], true)]
    #[case(&[("cache-control", "max-stale=0")], false)]
    #[case(&[("pragma", "no-cache")], true)]
    #[case(&[("pragma", "No-Cache")], true)]
    #[case(&[("pragma", "x-custom")], false)]
    #[case(&[("pragma", "no-cache"), ("cache-control", "max-age=60")], false)]
    fn the_request_refuses_an_entry_of_age_5_and_lifetime_600(
        #[case] request: &[(&str, &str)],
        #[case] refuses: bool,
    ) {
        let request = crate::test_helpers::make_headers_from_pairs(request);
        assert_eq!(
            request_refuses_entry(&request, 5, 600),
            refuses,
            "{request:?}"
        );
    }

    /// Only `no-cache` asks for validation whatever the entry's age: a
    /// `max-age=0` is a statement about age, and it is the one reload that
    /// RFC 8246 still has a client not revalidate an immutable response on.
    #[test]
    fn only_no_cache_asks_for_validation_outright() {
        let h = crate::test_helpers::make_headers_from_pairs;
        assert!(request_asks_for_validation(&h(&[(
            "cache-control",
            "no-cache"
        )])));
        assert!(request_asks_for_validation(&h(&[("pragma", "no-cache")])));
        assert!(!request_asks_for_validation(&h(&[(
            "cache-control",
            "max-age=0"
        )])));
    }
    use super::*;

    /// The walk stops at the newest write the answer did not refuse, and not
    /// before it: an entry stored after the write is held again, and one
    /// stored before it is not, whatever lies further back.
    #[rstest]
    #[case(&[("GET", 200), ("POST", 200), ("GET", 200)], 1)]
    #[case(&[("POST", 200), ("GET", 200)], 0)]
    #[case(&[("PUT", 304), ("GET", 200)], 0)]
    #[case(&[("Get", 200), ("GET", 200)], 0)]
    #[case(&[("POST", 404), ("GET", 200)], 2)]
    #[case(&[("OPTIONS", 200), ("TRACE", 200), ("HEAD", 200), ("GET", 200)], 4)]
    fn a_write_the_origin_accepted_ends_the_walk(
        #[case] newest_first: &[(&str, u16)],
        #[case] held: usize,
    ) {
        let base = jiff::Timestamp::now();
        let history = crate::transaction_history::TransactionHistory::from_transactions(
            newest_first
                .iter()
                .enumerate()
                .map(|(age, &(method, status))| {
                    let mut t =
                        crate::test_helpers::make_test_transaction_with_response(status, &[]);
                    t.request.method = method.to_string();
                    t.timestamp = base - jiff::SignedDuration::from_secs(age as i64);
                    t
                })
                .collect(),
        );
        assert_eq!(
            responses_since_invalidation(&history).count(),
            held,
            "{newest_first:?}"
        );
    }

    /// Another client's accepted write ends the walk as this client's does,
    /// and another client's response is never one of those kept: `true` marks
    /// an exchange of the other client's.
    #[rstest]
    #[case(&[(true, "PUT", 204), (false, "GET", 200)], 0)]
    #[case(&[(true, "PUT", 409), (false, "GET", 200)], 1)]
    #[case(&[(true, "GET", 200), (false, "GET", 200)], 1)]
    #[case(&[(false, "GET", 200), (true, "PUT", 204), (false, "GET", 200)], 1)]
    #[case(&[(false, "PUT", 204), (false, "GET", 200)], 0)]
    fn any_clients_write_ends_the_walk_and_only_this_ones_are_kept(
        #[case] newest_first: &[(bool, &str, u16)],
        #[case] kept: usize,
    ) {
        let base = jiff::Timestamp::now();
        let this = crate::test_helpers::make_test_client();
        let other = crate::state::ClientIdentifier::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7)),
            "another-agent".to_string(),
        );
        let history = crate::transaction_history::TransactionHistory::from_transactions(
            newest_first
                .iter()
                .enumerate()
                .map(|(age, &(theirs, method, status))| {
                    let mut t =
                        crate::test_helpers::make_test_transaction_with_response(status, &[]);
                    t.request.method = method.to_string();
                    t.timestamp = base - jiff::SignedDuration::from_secs(age as i64);
                    if theirs {
                        t.client = other.clone();
                    }
                    t
                })
                .collect(),
        );
        assert_eq!(
            own_responses_since_replacement(&history, &this).count(),
            kept,
            "{newest_first:?}"
        );
    }

    /// The walk can stop at another client's write only when the engine hands
    /// the reader every client's exchanges. A reader registered for one
    /// client's history passes every hand-built test above and never sees the
    /// write in the proxy or in `lint`.
    #[test]
    fn every_reader_of_the_replacement_walk_sees_every_client() {
        for id in [
            "cache_coherence",
            "head_response_headers_match_get",
            "status_206_required_fields",
            "status_304_required_fields",
            "vary_consistent",
        ] {
            assert_eq!(
                crate::rules::query_type_for(id),
                Some(crate::queries::QueryType::ByResourceAll),
                "{id}"
            );
        }
    }

    /// The two entry questions part on one response only: a `no-store` beside
    /// `must-understand`, which a cache implementing that directive keeps. A
    /// request's `no-store` and a bare one still leave nothing for either, and
    /// the method and the variant are asked the same way.
    #[rstest::rstest]
    #[case("GET", &[], &[("cache-control", "max-age=600, must-understand, no-store")], false, true)]
    #[case("GET", &[], &[("cache-control", "max-age=600, no-store")], false, false)]
    #[case("GET", &[("cache-control", "no-store")], &[("cache-control", "max-age=600, must-understand, no-store")], false, false)]
    #[case("GET", &[], &[("cache-control", "max-age=600")], true, true)]
    #[case("OPTIONS", &[], &[("cache-control", "max-age=600, must-understand, no-store")], false, false)]
    fn a_must_understand_no_store_is_an_entry_for_some_cache(
        #[case] method: &str,
        #[case] rq: &[(&str, &str)],
        #[case] rs: &[(&str, &str)],
        #[case] every: bool,
        #[case] some: bool,
    ) {
        let mut past = crate::test_helpers::make_test_transaction_with_response(200, rs);
        past.request.method = method.to_string();
        past.request.headers = crate::test_helpers::make_headers_from_pairs(rq);
        let mut presented = crate::test_helpers::make_test_transaction().request;
        presented.method = "GET".to_string();
        assert_eq!(is_entry_for(&past, &presented), every, "{rq:?} {rs:?}");
        assert_eq!(
            is_entry_for_some_cache(&past, &presented),
            some,
            "{rq:?} {rs:?}"
        );
    }

    /// The three questions and the one exception, each turned off alone.
    #[test]
    fn is_entry_for_asks_storage_method_and_variant() {
        let past = |method: &str, rq: &[(&str, &str)], status: u16, rs: &[(&str, &str)]| {
            let mut t = crate::test_helpers::make_test_transaction_with_response(status, rs);
            t.request.method = method.to_string();
            t.request.headers = crate::test_helpers::make_headers_from_pairs(rq);
            t
        };
        let mut presented = crate::test_helpers::make_test_transaction().request;
        presented.method = "GET".to_string();
        presented.headers =
            crate::test_helpers::make_headers_from_pairs(&[("accept-encoding", "gzip")]);
        let gz = [("accept-encoding", "gzip")];
        let varied = [("vary", "Accept-Encoding"), ("etag", "\"v\"")];

        assert!(is_entry_for(&past("GET", &gz, 200, &varied), &presented));
        assert!(
            !is_entry_for(&past("GET", &[], 200, &varied), &presented),
            "another variant"
        );
        assert!(
            !is_entry_for(&past("OPTIONS", &gz, 200, &varied), &presented),
            "no caching semantics"
        );
        assert!(
            !is_entry_for(
                &past("GET", &gz, 200, &[("cache-control", "no-store")]),
                &presented
            ),
            "never stored"
        );
        assert!(
            !is_entry_for(&past("GET", &gz, 412, &[]), &presented),
            "no licence to store"
        );
        assert!(
            is_entry_for(&past("GET", &gz, 304, &varied), &presented),
            "a 304 renews the entry"
        );
    }
    use rstest::rstest;

    /// The four rules named in this module's doc all report a peer on the near
    /// side of a seam that cannot show a cache hit: a request reaching the
    /// linter is one the cache did *not* answer, so no reuse was observed and
    /// none may be claimed. Each rule's finding message was corrected to say
    /// the narrower true thing, and each rule's own test pins its message.
    ///
    /// **A label is the same claim in the same voice, and nothing was reading
    /// it.** `Compliance::NonCompliant` labels the snippet that draws the
    /// finding, so it describes the finding — and two of them went on saying
    /// "reused" beside a message forbidden to. This reads every one of them
    /// rather than grepping for a spelling: the claim is what a non-compliant
    /// label may not make, and the set of rules is the module's caller census,
    /// so a rule added to that list is covered the day it joins it.
    ///
    /// Compliant labels are deliberately not read. A legal cache hit is reuse
    /// and saying so is right; it is only the finding that may not claim one.
    #[test]
    fn no_finding_these_rules_publish_claims_a_reuse_was_seen() {
        for id in [
            "cached_validators_reused",
            "max_age_directive_valid",
            "immutable_cache_never_stale",
            "s_max_age_enforced",
        ] {
            let rule = crate::rules::RULES
                .iter()
                .find(|r| r.id() == id)
                .unwrap_or_else(|| panic!("{id} is a registered rule"));
            for ex in rule.examples() {
                if ex.compliance != crate::rules::Compliance::NonCompliant {
                    continue;
                }
                let label = ex.label.unwrap_or_default().to_lowercase();
                assert!(
                    !label.contains("reus"),
                    "{id}: a non-compliant label claims a reuse this seam cannot witness: {label}"
                );
            }
        }
    }

    #[rstest]
    // The same method is the ordinary candidate.
    #[case("GET", "GET", true)]
    #[case("HEAD", "HEAD", true)]
    // § 4's one asymmetry: a stored GET answers a HEAD, never the reverse.
    #[case("GET", "HEAD", true)]
    #[case("HEAD", "GET", false)]
    // A method with no caching semantics stores nothing, so it is no entry
    // even against a later request of its own method.
    #[case("OPTIONS", "OPTIONS", false)]
    #[case("TRACE", "TRACE", false)]
    // A stored GET is no candidate for a method a cache does not serve from it.
    #[case("GET", "OPTIONS", false)]
    #[case("GET", "TRACE", false)]
    #[case("GET", "PUT", false)]
    #[case("GET", "DELETE", false)]
    #[case("GET", "POST", false)]
    // A stored POST answers no POST (§ 9.3.3), and the GET or HEAD it can
    // answer needs a `Content-Location` this reader cannot compare.
    #[case("POST", "POST", false)]
    #[case("POST", "GET", false)]
    #[case("POST", "HEAD", false)]
    fn a_stored_response_answers_only_what_its_method_allows(
        #[case] stored: &str,
        #[case] presented: &str,
        #[case] expected: bool,
    ) {
        assert_eq!(method_allows(stored, presented), expected);
    }

    /// § 3's first term, which is about the method and not about a field, and
    /// the two directions a caller holding one exchange gets it wrong in: a
    /// status range admits an `OPTIONS` § 9.3.7 says is not cacheable and a
    /// `POST` § 9.3.3 conditions, and a range of `200..400` excludes a `404`
    /// § 15.1 defines as heuristically cacheable.
    #[rstest]
    #[case("GET", 200, true)]
    #[case("HEAD", 200, true)]
    #[case("GET", 404, true)]
    #[case("GET", 405, true)]
    #[case("OPTIONS", 200, false)]
    #[case("TRACE", 200, false)]
    #[case("PUT", 200, false)]
    #[case("DELETE", 200, false)]
    #[case("CONNECT", 200, false)]
    #[case("POST", 200, false)]
    // The method answers first, and § 3's own terms still answer after it.
    #[case("GET", 302, false)]
    #[case("GET", 412, false)]
    fn a_response_is_storable_only_where_its_method_leaves_one(
        #[case] method: &str,
        #[case] status: u16,
        #[case] expected: bool,
    ) {
        assert_eq!(
            response_is_storable(method, &headers(&[]), status, &headers(&[])),
            expected
        );
    }

    /// The method is compared case-sensitively, which § 9.1 asks for: a
    /// lowercase `get` is a method token this specification does not define.
    #[test]
    fn the_method_is_read_case_sensitively() {
        assert!(!response_is_storable(
            "get",
            &headers(&[]),
            200,
            &headers(&[])
        ));
    }

    /// § 3's last alternatives, one per row, and the shapes that satisfy none
    /// of them: a `412` however many directives it carries, a `302` with no
    /// freshness, a `304` with none, and a status that is not final even with
    /// a lifetime.
    #[rstest]
    #[case(200, "", false, true)]
    #[case(404, "", false, true)]
    #[case(412, "", false, false)]
    #[case(412, "no-cache, must-revalidate", false, false)]
    #[case(412, "max-age=0", false, true)]
    #[case(412, "s-maxage=5", false, true)]
    #[case(412, "public", false, true)]
    #[case(412, "private", false, true)]
    #[case(412, "", true, true)]
    #[case(302, "", false, false)]
    #[case(304, "", false, false)]
    #[case(301, "", false, true)]
    #[case(101, "max-age=5", false, false)]
    #[case(200, "no-store", false, false)]
    // RFC 6585's statuses are refused whatever licence they carry.
    #[case(429, "max-age=60", false, false)]
    #[case(428, "public", false, false)]
    #[case(431, "", true, false)]
    #[case(511, "s-maxage=5", false, false)]
    fn a_response_no_cache_could_keep_leaves_no_entry(
        #[case] status: u16,
        #[case] cache_control: &str,
        #[case] expires: bool,
        #[case] expected: bool,
    ) {
        let mut pairs: Vec<(&str, &str)> = Vec::new();
        if !cache_control.is_empty() {
            pairs.push(("cache-control", cache_control));
        }
        if expires {
            pairs.push(("expires", "Thu, 01 Jan 2026 00:00:00 GMT"));
        }
        assert_eq!(
            storage_allowed(&headers(&[]), status, &headers(&pairs)),
            expected
        );
    }

    /// Each of § 4.1's answers: a nominated field that agrees, one that does
    /// not, one absent from one side, a field the response does not nominate,
    /// no `Vary` at all, and `*`.
    #[rstest]
    #[case(&[("accept-encoding", "gzip")], "Accept-Encoding", &[("accept-encoding", "gzip")], true)]
    #[case(&[("accept-encoding", "gzip")], "Accept-Encoding", &[("accept-encoding", "br")], false)]
    #[case(&[("accept-encoding", "gzip")], "Accept-Encoding", &[], false)]
    #[case(&[], "Accept-Encoding", &[("accept-encoding", "gzip")], false)]
    #[case(&[], "Accept-Encoding", &[], true)]
    #[case(&[("accept-encoding", "gzip")], "Accept-Language", &[("accept-encoding", "br")], true)]
    #[case(&[("accept-encoding", "gzip")], "", &[], true)]
    #[case(&[], "*", &[], false)]
    #[case(&[("accept", "text/html")], "Accept, Accept-Encoding", &[("accept", "text/html")], true)]
    #[case(&[("accept", "text/html")], "Accept, Accept-Encoding", &[("accept", "text/html"), ("accept-encoding", "gzip")], false)]
    // The whitespace transformation, and only that one: the ends are trimmed,
    // and a difference inside the value is a difference.
    #[case(&[("accept-encoding", " gzip ")], "Accept-Encoding", &[("accept-encoding", "gzip")], true)]
    #[case(&[("accept-encoding", "gzip, br")], "Accept-Encoding", &[("accept-encoding", "gzip,br")], false)]
    fn a_stored_response_answers_only_a_request_that_selects_it(
        #[case] stored: &[(&str, &str)],
        #[case] vary: &str,
        #[case] presented: &[(&str, &str)],
        #[case] expected: bool,
    ) {
        let response = if vary.is_empty() {
            headers(&[])
        } else {
            headers(&[("vary", vary)])
        };
        assert_eq!(
            selecting_fields_match(&headers(stored), &response, &headers(presented)),
            expected
        );
    }

    /// The octet %xA0 is no whitespace of HTTP's, so a value ending in it is
    /// another value: `str::trim` took it for whitespace and paired the two.
    #[test]
    fn an_obs_text_octet_at_the_end_is_part_of_the_value() {
        let mut stored = headers(&[]);
        stored.append(
            "accept-encoding",
            hyper::header::HeaderValue::from_bytes(b"gzip\xa0").unwrap(),
        );
        assert!(!selecting_fields_match(
            &stored,
            &headers(&[("vary", "Accept-Encoding")]),
            &headers(&[("accept-encoding", "gzip")]),
        ));
    }

    fn headers(pairs: &[(&str, &str)]) -> hyper::HeaderMap {
        let mut hm = hyper::HeaderMap::new();
        for (k, v) in pairs {
            hm.append(
                hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                hyper::header::HeaderValue::from_str(v).unwrap(),
            );
        }
        hm
    }

    #[rstest]
    // Nothing said about storage, so nothing forbids it.
    #[case(&[], &[], true)]
    #[case(&[], &[("cache-control", "no-cache, must-revalidate")], true)]
    // § 3's term, on the response, in every spelling the corpus writes.
    #[case(&[], &[("cache-control", "no-store")], false)]
    #[case(&[], &[("cache-control", "no-cache, no-store, must-revalidate")], false)]
    #[case(&[], &[("cache-control", "NO-STORE")], false)]
    // § 5.2.1.5's, on the request that provoked it.
    #[case(&[("cache-control", "no-store")], &[], false)]
    // A directive that merely names the token in an argument is not the
    // directive: `private="no-store"` says which field a shared cache must
    // drop, and a substring search read it as a refusal to store anything.
    #[case(&[], &[("cache-control", "private=\"no-store\"")], true)]
    fn a_response_no_cache_may_hold_leaves_no_entry(
        #[case] request: &[(&str, &str)],
        #[case] response: &[(&str, &str)],
        #[case] expected: bool,
    ) {
        assert_eq!(
            storage_allowed(&headers(request), 200, &headers(response)),
            expected
        );
    }
}
