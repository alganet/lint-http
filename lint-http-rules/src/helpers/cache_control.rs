// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

//! `Cache-Control` read as the list of directives it is.
//!
//! Eleven rules asked this field a question and each one re-derived the list
//! first, with **five different answers about where a directive ends**: some
//! split on `,` alone, some on `,` or `;`, some respected quoting and some did
//! not, and two decided `no-store` was present by searching the whole field
//! value for that text — which finds it inside `private="no-store"`. A reader
//! that disagrees with its neighbours about the member boundary disagrees about
//! the finding, so the divergence was never only a matter of style.
//!
//! The single answer here: directives come off every `Cache-Control` field line
//! in the section (they are one list however many lines carry it, § 5.2), split
//! at a top-level `,` — or `;`, the tolerance the rules had already converged
//! on for the malformed form some senders write — never inside a quoted-string,
//! and matched by name case-insensitively.
//!
//! Argument-carrying directives are the reason the member has to be *parsed*
//! rather than compared whole: `no-cache` and `private` mean one thing bare and
//! a weaker thing with an argument, so [`Directive::is_unqualified`] is a
//! distinct question from [`Directive::is`] and the caller has to say which it
//! means.
//!
// cite(RFC 9111 § 5.2): "Cache directives are identified by a token, to be compared case-insensitively"
// cite(RFC 9111 § 5.2): "cache-directive  = token [ "=" ( token / quoted-string ) ]"

use crate::helpers::headers::trim_ows;
use crate::helpers::list::split_top_level;
use hyper::HeaderMap;

/// One `cache-directive`: a name, and the argument it carries if any.
///
/// `argument` distinguishes "no `=` was written" (`None`) from "an `=` was
/// written with nothing after it" (`Some("")`); no directive is defined with an
/// empty argument, so the qualified/unqualified questions below treat the
/// second as the bare form rather than inventing a member the sender did not
/// name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Directive<'a> {
    pub name: &'a str,
    pub argument: Option<&'a str>,
}

impl<'a> Directive<'a> {
    /// Parse one already-delimited list member.
    fn parse(member: &'a str) -> Self {
        match member.split_once('=') {
            Some((name, argument)) => Self {
                name: trim_ows(name),
                argument: Some(trim_ows(argument)),
            },
            None => Self {
                name: trim_ows(member),
                argument: None,
            },
        }
    }

    /// Whether this is the named directive, whatever argument it carries.
    // cite(RFC 9111 § 5.2): "Cache directives are identified by a token, to be compared case-insensitively"
    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    /// Whether this is the named directive in its bare form.
    ///
    /// The qualified forms of `no-cache` and `private` license what their bare
    /// forms forbid, so a rule enforcing the bare form must not fire on them.
    // cite(RFC 9111 § 5.2.2.4): "The qualified form of the no-cache response directive, with an argument that lists one or more field names, indicates that a cache MAY use the response to satisfy a subsequent request"
    pub fn is_unqualified(&self, name: &str) -> bool {
        self.is(name) && self.argument.is_none_or(str::is_empty)
    }

    /// The argument read as `delta-seconds`, if it is one.
    ///
    /// Returned as written, negative values included: a negative
    /// `delta-seconds` is not a value the grammar admits, and the rules that
    /// report *that* need to see it. Callers wanting only a lifetime filter for
    /// non-negative themselves.
    ///
    /// **Read in either form, because this crate reads as a recipient.** The
    /// argument grammar offers `token / quoted-string`, and § 5.2 has a
    /// recipient accept both even where a sender was told to write one — so
    /// `max-age="60"` is sixty seconds here, as it is in every cache that
    /// follows § 5.2. Not in all of them: Chromium's reads only bare digits,
    /// and `cache_control_directive_valid` says so. Reading it as no lifetime
    /// at all made the freshness rules describe the response only that cache
    /// saw. Whether the sender should have
    /// quoted it is `cache_control_directive_valid`'s question, not this one.
    // cite(RFC 9111 § 1.2.2, label: delta-seconds): "delta-seconds  = 1*DIGIT"
    // cite(RFC 9111 § 5.2): "For the directives defined below that define arguments, recipients ought to accept both forms, even if a specific form is required for generation."
    pub fn delta_seconds(&self) -> Option<i64> {
        let argument = self.argument?;
        if argument.starts_with('"') {
            return seconds_read(
                &crate::helpers::quoted_string::unescape_quoted_string(argument).ok()?,
            );
        }
        seconds_read(argument)
    }
}

/// The value § 1.2.2 names for a `delta-seconds` a cache cannot represent.
pub const DELTA_SECONDS_CAP: i64 = 2_147_483_648;

/// A `delta-seconds` numeral at the shortest reading § 1.2.2 allows a cache:
/// a value past 2^31 is 2^31, and so is one too wide for any integer type.
///
/// **This is the reading every caller's arithmetic relies on.** The value used
/// to be the numeral as written, up to an `i64`. Thirteen digits of seconds
/// reach past the last instant a timestamp holds, so `Date + max-age` panicked
/// on `max-age=9999999999999` beside an `Expires`. That took the whole run down
/// on one response the grammar admits. Twenty digits failed `str::parse`, so
/// the lifetime read as absent, where every cache reads it as at least 68
/// years. The clamp is the number the section names, and it holds any sum a
/// caller makes of a few of them.
///
/// **It is not every cache's reading.** § 1.2.2 clamps only a value the cache
/// cannot represent, to 2^31 or to the greatest integer it conveniently can;
/// Chromium's keeps 9223372036853 seconds as written. So a caller claiming
/// something of every cache past the lifetime ("after every cache has
/// stopped") reads the digits again; one claiming something within it ("still
/// fresh") may use the clamp, since every other reading is longer.
///
/// Negative values are returned as written, for the callers that report them.
/// Anything else that is not DIGITs is `None`.
// cite(RFC 9111 § 1.2.2): "If a cache receives a delta-seconds value greater than the greatest integer it can represent, or if any of its subsequent calculations overflows, the cache MUST consider the value to be 2147483648"
pub fn seconds_read(numeral: &str) -> Option<i64> {
    match numeral.parse::<i64>() {
        Ok(seconds) => Some(seconds.min(DELTA_SECONDS_CAP)),
        Err(_) if !numeral.is_empty() && numeral.bytes().all(|b| b.is_ascii_digit()) => {
            Some(DELTA_SECONDS_CAP)
        }
        Err(_) => None,
    }
}

/// The section's `Cache-Control` field lines, each read as the octets the sender
/// wrote.
///
/// **The line boundary is kept and the string reader is not.** § 5.3's combining
/// is a *recipient's* option, so an empty `Cache-Control:` line is a
/// zero-element list the sender wrote and not an empty element it generated —
/// which is a finding one of the callers here makes, and joining first would
/// invent it. What does go is `to_str`: a directive name holding an octet
/// outside visible US-ASCII is a `token` defect the two syntax rules report, and
/// a reader that refused the whole *line* for it hid every directive written
/// beside it, so `Cache-Control: no-store, \xff` answered "no directives here"
/// to every rule that asked.
///
/// The caller holds the vector for the length of its walk: a member borrows the
/// line it was cut from. The field name lives here once so no caller spells it.
// cite(RFC 9110 § 5.2): "When a field name is repeated within a section, its combined field value consists of the list of corresponding field line values within that section, concatenated in order, with each field line value separated by a comma."
pub fn field_lines(headers: &HeaderMap) -> Vec<String> {
    crate::helpers::headers::field_lines_as_written(headers, "cache-control")
}

/// Every list member across those field lines, in order and as written —
/// **including the empty ones**.
///
/// [`directives_in`] drops an empty member because a caller asking what the
/// sender requested has nothing to read in one. A caller reporting on the
/// sender's syntax has the opposite need: an empty element is precisely its
/// finding, and before this existed those callers reached past the reader and
/// re-split the field themselves to see it.
///
/// **A field line that is empty contributes no members at all**, and that is
/// the one exemption every caller of this needs: an entirely empty
/// `Cache-Control` value is a zero-element list, which `#element` permits,
/// while an empty element *within* a list is forbidden. Three rules wrote that
/// distinction out separately — skipping the empty value at the call site and
/// reporting the empty member in a function two levels down — which is two
/// places to get one sentence right.
// cite(RFC 9110 § 5.6.1.1): "In any production that uses the list construct, a sender MUST NOT generate empty list elements."
// cite(RFC 9110 § 5.6.1): "#element => [ element ] *( OWS "," OWS [ element ] )"
pub fn members(lines: &[String]) -> impl Iterator<Item = &str> {
    lines.iter().flat_map(|line| members_of(line))
}

/// The list members of one `Cache-Control` field line, as written.
///
/// [`members`] over a whole section is this applied to each readable line. A
/// caller reaches for this one when it reports per line — because the field
/// line, not the member, is what its finding is about — and the two must agree
/// about the member boundary, which is why the split lives here once.
pub fn members_of(line: &str) -> Vec<&str> {
    if crate::helpers::headers::trim_ows(line).is_empty() {
        return Vec::new();
    }
    // `,` is the list separator the grammar prints; `;` is a tolerance for the
    // malformed `a;b` form some senders write. Accepting it only ever widens
    // what a directive search finds, never narrows it.
    split_top_level(line, b",;")
}

/// Every directive across those field lines, in order.
///
/// Empty members are dropped: every caller here is asking what the sender
/// *asked for*, not whether they wrote it correctly. Use [`members`] to see
/// them.
///
/// The lines come from [`field_lines`] and the caller holds them: a directive
/// borrows the member it was parsed from, and the member borrows the decoded
/// line. That is the whole cost of reading the field as the sender wrote it
/// rather than through a `&str` the header map already owned.
pub fn directives_in(lines: &[String]) -> impl Iterator<Item = Directive<'_>> {
    members(lines)
        .filter(|member| !member.is_empty())
        .map(Directive::parse)
}

// The four questions below each answer with a `bool` or a number, so each can
// hold the decoded lines for the length of its own walk. A caller that wants the
// directives themselves cannot: a `Directive` borrows the member it was parsed
// from, so the lines have to outlive the loop and the rule holds them.

/// Read one list member strictly, as a rule reporting on this field's syntax
/// must: a defect comes back as the sentence that names it.
///
/// The three defects below were transcribed twice, once in each of the two
/// rules that check this field's grammar, down to the wording — which is what
/// made them worth moving rather than merely sharing a splitter. What the two
/// rules do *after* the name is read is genuinely different, and stays theirs.
// cite(RFC 9111 § 5.2): "cache-directive = token [ "=" ( token / quoted-string ) ]"
// cite(RFC 9110 § 5.6.1.1): "In any production that uses the list construct, a sender MUST NOT generate empty list elements."
pub fn read_member(member: &str) -> Result<Directive<'_>, MemberDefect<'_>> {
    if member.is_empty() {
        return Err(MemberDefect::Empty);
    }
    let directive = Directive::parse(member);
    if directive.name.is_empty() {
        return Err(MemberDefect::NameEmpty(member));
    }
    if let Some(c) = crate::helpers::token::find_invalid_token_char(directive.name) {
        return Err(MemberDefect::NameCharacter(member, c));
    }
    Ok(directive)
}

/// What one `Cache-Control` list member fails to be.
///
/// Three variants and not one of them is this field's: the first is the list
/// construct's, and the other two are the `token` a directive name has to be.
/// The type exists so the two rules reading this field can name *which* — they
/// used to receive one rendered sentence and could only pass it on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberDefect<'a> {
    /// A member contributing nothing to the list: a stray or trailing comma.
    Empty,
    /// A member whose name is empty — `=abc`, the `=` with nothing before it.
    /// Carries the member, because the finding shows what was written.
    NameEmpty(&'a str),
    /// A character in the directive name that no `tchar` admits. Carries the
    /// member for the same reason [`Self::NameEmpty`] does: once the walk
    /// reading this field collects rather than stops, a value writing two bad
    /// names states this sentence twice, and an operator reading two copies of
    /// "a character no tchar admits" cannot tell which directive to go and fix.
    NameCharacter(&'a str, char),
}

impl MemberDefect<'_> {
    /// The finding, worded as both rules have always worded it.
    pub fn message(self) -> String {
        match self {
            Self::Empty => "Empty directive in Cache-Control header".into(),
            Self::NameEmpty(member) => {
                format!("Empty directive name in Cache-Control member: '{}'", member)
            }
            // Named rather than written through: the callers read the field
            // as octets, so this may be an `obs-text` byte a recipient is told
            // to treat as opaque -- `0xE9` is what it is, `é` a reading of it.
            // Every octet the old string reader could deliver renders exactly
            // as it did, because the quotes are the helper's.
            // What the member costs: it names no directive, and a cache
            // ignores one it does not recognize, so whatever the sender meant
            // by it is not in force.
            // cite(RFC 9111 § 5.2.3): "A cache MUST ignore unrecognized cache directives."
            Self::NameCharacter(member, c) => {
                format!(
                    "Cache-Control member '{}' has a directive name containing an invalid \
                     character: {}, so it names no directive, and a cache ignores a directive \
                     it does not recognize (RFC 9111 §5.2.3)",
                    crate::helpers::shown::shown_in_finding(member),
                    crate::helpers::shown::describe_char(c)
                )
            }
        }
    }
}

/// Whether the section carries the named directive at all.
pub fn has(headers: &HeaderMap, name: &str) -> bool {
    directives_in(&field_lines(headers)).any(|d| d.is(name))
}

/// Whether the section carries the named directive in its bare form.
pub fn has_unqualified(headers: &HeaderMap, name: &str) -> bool {
    directives_in(&field_lines(headers)).any(|d| d.is_unqualified(name))
}

/// Whether a request carries the pair Fetch writes when it bypasses the HTTP
/// cache: a `Pragma` saying `no-cache` and nothing else, beside an unqualified
/// `no-cache` in `Cache-Control`.
///
/// Fetch appends both for the "no-store" and "reload" cache modes, which a
/// browser's cache-bypassing reload is, and in those modes it selects no
/// stored response, so the request is a normal one by design. A `Pragma`
/// beside any other `Cache-Control`, or holding another directive, is not
/// that pair.
// cite(Fetch § 4.6): "If httpRequest’s cache mode is "no-store" or "reload", then:"
// cite(Fetch § 4.6): "If httpRequest’s header list does not contain `Pragma`, then append (`Pragma`, `no-cache`) to httpRequest’s header list."
// cite(Fetch § 4.6): "If httpRequest’s header list does not contain `Cache-Control`, then append (`Cache-Control`, `no-cache`) to httpRequest’s header list."
pub fn bypassed_by_fetch(headers: &HeaderMap) -> bool {
    let pragma = crate::helpers::headers::field_lines_as_written(headers, "pragma");
    !pragma.is_empty()
        && pragma.iter().all(|line| {
            crate::helpers::list::list_members_as_written(line)
                .iter()
                .all(|m| m.eq_ignore_ascii_case("no-cache"))
        })
        && has_unqualified(headers, "no-cache")
}

/// The first non-negative `delta-seconds` given for the named directive.
///
/// A malformed or negative argument does not end the search: the sentence
/// defining these directives describes what a *value* means, so a member that
/// carries none is not the answer to "what lifetime was advertised" and the
/// next member still might be.
pub fn delta_seconds(headers: &HeaderMap, name: &str) -> Option<i64> {
    directives_in(&field_lines(headers))
        .filter(|d| d.is(name))
        .filter_map(|d| d.delta_seconds())
        .find(|seconds| *seconds >= 0)
}

/// Whether the section forbids storing the response or reusing it unvalidated.
///
/// The two directives are asked together because every caller wants the same
/// thing from them — "there is no usable stored entry to reason about" — and
/// each was previously deciding it with a substring search over the raw field
/// value, which answers yes to `private="no-store"`.
///
/// **Both are asked in their bare form, and for `no-cache` that is the whole
/// difference.** The qualified form licenses exactly what the bare form
/// forbids: a cache may reuse the response, revalidating or excluding only the
/// fields named in the argument. So `no-cache="Set-Cookie", max-age=600` is a
/// response that is fresh for ten minutes, and reading it as forbidden made
/// every freshness question built on this one answer zero. The substring search
/// this replaced had the same defect, and [`has_unqualified`] is what the rules
/// asking directly already use — the two readings must not disagree.
// cite(RFC 9111 § 5.2.2.5): "The no-store response directive indicates that a cache MUST NOT store any part of either the immediate request or the response and MUST NOT use the response to satisfy any other request."
// cite(RFC 9111 § 5.2.2.4): "The no-cache response directive, in its unqualified form (without an argument), indicates that the response MUST NOT be used to satisfy any other request without forwarding it for validation and receiving a successful response"
// cite(RFC 9111 § 5.2.2.4): "The qualified form of the no-cache response directive, with an argument that lists one or more field names, indicates that a cache MAY use the response to satisfy a subsequent request"
pub fn forbids_storage_or_reuse(headers: &HeaderMap) -> bool {
    directives_in(&field_lines(headers))
        .any(|d| d.is_unqualified("no-store") || d.is_unqualified("no-cache"))
}

/// Whether a response's `no-store` binds every cache that reads it.
///
/// **Beside `must-understand` it does not.** § 5.2.2.3 asks a sender of
/// `must-understand` to write `no-store` as well, and has a cache that
/// implements the directive ignore that `no-store` when it understands the
/// status code: the `no-store` is addressed to the caches that do not. So the
/// response is one some conforming cache may keep, and what is written beside
/// the `no-store` -- a lifetime, `public`, `immutable` -- is addressed to that
/// cache and is not dead text.
///
/// The question is for a rule whose finding needs *every* cache bound: that a
/// second directive says nothing, or that a client kept what it was forbidden
/// to. A rule that reads `no-store` to go silent -- no entry was stored, so no
/// reuse was missed -- asks [`has_unqualified`], because a cache that does not
/// implement `must-understand` still stored nothing. Whether a cache
/// understands the status code is its own knowledge, which no message carries,
/// so the directive is read whatever the status.
// cite(RFC 9111 § 5.2.2.3): "A response that contains the must-understand directive SHOULD also contain the no-store directive."
// cite(RFC 9111 § 5.2.2.3): "When a cache that implements the must-understand directive receives a response that includes it, the cache SHOULD ignore the no-store directive if it understands and implements the status code's caching requirements."
pub fn no_store_binds_every_cache(response: &HeaderMap) -> bool {
    has_unqualified(response, "no-store") && !has(response, "must-understand")
}

// ── Freshness, computed from the directives above ────────────────────
//
// These four came from `helpers/headers.rs`, which is named for a data
// structure rather than for a question and had collected every field that
// arrives in a `HeaderMap`. Each one was already asking this module its
// question and adding a caching policy on top — three of the four opened by
// calling `forbids_storage_or_reuse`, and those calls are now local.
//
// `estimated_age` reads `Age` and `Date` rather than `Cache-Control`, and
// belongs here on the same rule the module doc states: the question is
// freshness, and the age is one of its two inputs. Shelving it by the field it happens to read would put
// it back in a module named after a header map.

/// Extract the numeric value of a `max-age` directive from one of the
/// `Cache-Control` header fields, if present and syntactically valid.
///
/// The `Cache-Control` syntax permits multiple directives separated by commas
/// (the canonical form) or, in some user agents, semicolons.  This helper
/// therefore splits on both characters and returns the first `max-age` value
/// it encounters that parses to a non-negative integer.  If multiple header
/// fields are present the values are considered in header order.
///
/// The return value represents the freshness lifetime advertised by the
/// response.  Callers needing more sophisticated freshness handling (Expires
/// headers, heuristics, etc.) will need to layer their own logic on top of
/// this primitive.
///
/// This logic was previously duplicated across several stateful caching rules;
/// consolidating it here makes future maintenance easier.
/// Where the member boundary is, and what counts as the directive being
/// present, is this module's answer, one layer down; this function adds only
/// the caching policy above it.
pub fn get_cache_control_max_age(headers: &HeaderMap) -> Option<i64> {
    // A section forbidding storage or unvalidated reuse advertises no freshness
    // a caller could use, so a `max-age` written alongside is ignored.
    if forbids_storage_or_reuse(headers) {
        return None;
    }
    delta_seconds(headers, "max-age")
}

/// Extract the numeric value of an `s-maxage` directive from one of the
/// `Cache-Control` header fields, if present and syntactically valid.
///
/// The semantics mirror `get_cache_control_max_age` but apply to shared caches
/// only.  Private caches must ignore `s-maxage` when computing freshness
/// lifetime, so this helper is mainly useful for rules verifying that clients
/// or caches are not misapplying the directive.  As with the max-age helper,
/// directives that explicitly forbid caching (`no-store`/`no-cache`) cause the
/// value to be ignored.
pub fn get_cache_control_s_maxage(headers: &HeaderMap) -> Option<i64> {
    if forbids_storage_or_reuse(headers) {
        return None;
    }
    delta_seconds(headers, "s-maxage")
}

/// The lifetime within which a revalidation may be called early, given what
/// the request says about the cache that sent it.
///
/// A request with no `Via` is read as the private cache the early-revalidation
/// rules presume, and keeps `private_lifetime` (`max-age` or `Expires`). A
/// request carrying `Via` came through a proxy or a gateway, either of which
/// may be a shared cache, and for a shared cache `s-maxage` overrides the
/// other two. "Still fresh" must then hold for either kind, so the shorter
/// lifetime bounds the window. lint-http's own proxy adds no `Via`, so the
/// field is the sender's path.
// cite(RFC 9110 § 7.6.3): "A proxy MUST send an appropriate Via header field, as described below, in each message that it forwards."
// cite(RFC 9111 § 5.2.2.10): "The s-maxage response directive indicates that, for a shared cache, the maximum age specified by this directive overrides the maximum age specified by either the max-age directive or the Expires header field."
pub fn lifetime_for_any_sender(
    request: &HeaderMap,
    response: &HeaderMap,
    private_lifetime: i64,
) -> i64 {
    if !request.contains_key("via") {
        return private_lifetime;
    }
    get_cache_control_s_maxage(response).map_or(private_lifetime, |s_max_age| {
        s_max_age.min(private_lifetime)
    })
}

/// Estimate the current age, in whole seconds, of a response whose request
/// left at `request_time`, which arrived at `response_time`, and which is being
/// reasoned about at `now`.
///
/// § 4.2.3's algorithm, every term of it: the larger of the apparent age the
/// response's own `Date` gives against the moment it arrived and the `Age` the
/// sender stated corrected by the response's own delay in transit, plus the
/// time the response has since spent in our own record. The terms are summed
/// in milliseconds and the result floored once, so fractions of a second the
/// three terms each carry are not dropped three times. The clamp of a negative
/// elapsed to zero absorbs clock skew the way § 4.2.3 floors its own result.
///
/// **The apparent age is the term that catches a hop that forgot `Age`.** It
/// was left out on the claim that it needs timing this linter does not
/// record; it needs only `Date` and the observation instant, which
/// [`fresh_when_observed`] was already reading. Without it a response whose
/// `Date` was two minutes old on arrival was read as new, so a revalidation
/// the cache owed under § 4.2.3's own age was reported as early.
///
/// **And `response_delay` is the term that ages a stated `Age`.** The value a
/// sender writes was true when the response left it; the response is older
/// by the time it took to arrive, which is how long the exchange ran from the
/// request's departure. That was left out on the same claim, and an entry
/// arriving with `Age: 595` under `max-age=600` over ten seconds read as five
/// seconds fresh when it was five seconds stale.
///
/// A non-numeric or negative `Age` is dropped rather than propagated: the field
/// is `delta-seconds`, so a value outside it states nothing about elapsed time.
// cite(RFC 9111 § 5.1): "The "Age" response header field conveys the sender's estimate of the time since the response was generated or successfully validated at the origin server"
// cite(RFC 9111 § 4.2.3): "corrected_initial_age = max(apparent_age, corrected_age_value)"
// cite(RFC 9111 § 4.2.3): "apparent_age = max(0, response_time - date_value);"
// cite(RFC 9111 § 4.2.3): "response_delay = response_time - request_time;"
// cite(RFC 9111 § 4.2.3): "corrected_age_value = age_value + response_delay;"
// cite(RFC 9111 § 4.2.3): "current_age = corrected_initial_age + resident_time;"
pub fn estimated_age(
    headers: &HeaderMap,
    request_time: jiff::Timestamp,
    response_time: jiff::Timestamp,
    now: jiff::Timestamp,
) -> i64 {
    let response_delay = elapsed_ms(request_time, response_time);
    let corrected_age_value = stated_age(headers)
        .saturating_mul(1000)
        .saturating_add(response_delay);
    let resident_time = elapsed_ms(response_time, now);
    corrected_age_value
        .max(apparent_age_ms(headers, response_time))
        .saturating_add(resident_time)
        / 1000
}

/// The milliseconds from `from` to `to`, floored at zero.
fn elapsed_ms(from: jiff::Timestamp, to: jiff::Timestamp) -> i64 {
    i64::try_from(to.duration_since(from).as_millis())
        .unwrap_or(i64::MAX)
        .max(0)
}

/// § 4.2.3's `apparent_age`, in milliseconds: how long before the moment it
/// arrived the response's own `Date` says it was generated, floored at zero. A
/// `Date` that does not parse states no instant and gives zero.
// cite(RFC 9111 § 4.2.3): "apparent_age = max(0, response_time - date_value);"
fn apparent_age_ms(headers: &HeaderMap, response_time: jiff::Timestamp) -> i64 {
    crate::helpers::headers::get_header_str(headers, "date")
        .and_then(|s| crate::http_date::parse_http_date_to_datetime(s.trim()).ok())
        .map_or(0, |date_value| elapsed_ms(date_value, response_time))
}

/// The age, in whole seconds, the sender stated the response already had when
/// it left — `Age`, and nothing added to it.
///
/// **A response is at least this old to every recipient of it**, which is what
/// separates this from [`estimated_age`]: § 4.2.3 takes `current_age` as the
/// maximum of the stated age and the time elapsed since `Date`, so no reading
/// of either field puts the response below the number here. A caller that only
/// needs to know how much of an advertised lifetime has already been spent can
/// ask this and stay true whether `Date` is the instant the origin generated
/// the response or the instant the cache in front of it served the copy.
///
/// Absent is zero, and so is a value the field's own `delta-seconds` does not
/// derive: a non-numeric or negative `Age` states nothing about elapsed time,
/// and reading it as some other number would be inventing one.
// cite(RFC 9111 § 5.1): "The "Age" response header field conveys the sender's estimate of the time since the response was generated or successfully validated at the origin server"
// cite(RFC 9111 § 4.2.3): "corrected_initial_age = max(apparent_age, corrected_age_value)"
pub fn stated_age(headers: &HeaderMap) -> i64 {
    crate::helpers::headers::get_header_str(headers, "age")
        .and_then(|s| seconds_read(s.trim()))
        .filter(|seconds| *seconds >= 0)
        .unwrap_or(0)
}

/// Compute the freshness lifetime (in whole seconds) advertised by a response.
/// This helper first consults `Cache-Control: max-age` (ignoring any values when
/// `no-store` or `no-cache` are also present) and falls back to the `Expires`
/// header if no max-age is available.  A missing or invalid value is treated as
/// zero, representing an immediately stale entry.  Callers may use this to
/// drive caching-related stateful rules without duplicating parsing logic.
pub fn compute_freshness_lifetime(headers: &HeaderMap, resp_timestamp: jiff::Timestamp) -> i64 {
    // A section forbidding storage or unvalidated reuse is immediately stale
    // whatever max-age or Expires says alongside it. The question is asked of
    // the whole section, so splitting the directives across field lines cannot
    // defeat it.
    if forbids_storage_or_reuse(headers) {
        return 0;
    }
    stated_lifetime(headers, resp_timestamp)
}

/// The lifetime `max-age` or `Expires` states, asked without the policy above
/// it: whether a `no-store` or a `no-cache` beside them withdraws it is the
/// caller's question, and [`fresh_when_observed`] answers it differently from
/// [`compute_freshness_lifetime`].
fn stated_lifetime(headers: &HeaderMap, resp_timestamp: jiff::Timestamp) -> i64 {
    // The order is the sentence's order, and it is "use the first match". s-maxage is
    // the arm above these two and is deliberately absent: it applies only to a shared
    // cache, and this helper is not told whether it is one.
    // cite(RFC 9111 § 4.2.1): "If the max-age response directive (Section 5.2.2.1) is present, use its value, or If the Expires response header field (Section 5.3) is present, use its value minus the value of the Date response header field (using the time the message was received if it is not present, as per Section 6.6.1 of [HTTP]), or"
    if let Some(max_age) = delta_seconds(headers, "max-age") {
        return max_age;
    }
    if let Some(hv) = headers.get("expires") {
        if let Ok(s) = hv.to_str() {
            if let Ok(dt) = crate::http_date::parse_http_date_to_datetime(s.trim()) {
                // Subtract Date, not the time we happened to receive this. The origin's
                // clock is the one the sentence asks for, and `resp_timestamp` is only
                // the fallback it names for when Date is absent.
                // cite(RFC 9111 § 4.2.1): "Note that this calculation is intended to reduce clock skew by using the clock information provided by the origin server whenever possible."
                let basis = headers
                    .get("date")
                    .and_then(|d| d.to_str().ok())
                    .and_then(|d| crate::http_date::parse_http_date_to_datetime(d.trim()).ok())
                    .unwrap_or(resp_timestamp);
                let diff = dt.duration_since(basis).as_secs();
                if diff > 0 {
                    return diff;
                }
            }
        }
    }
    0
}

/// Whether a response was fresh at the moment it was observed: § 4.2's
/// definition, answered from the response alone.
///
/// **A response that carries the terms of the definition is judged by the
/// definition, not by what it looks like.** The two lifetimes and both age
/// terms are on the wire — `max-age` or `Expires` against `Date`, `s-maxage`,
/// `Age`, and the message's own `Date` against the moment it arrived — and a
/// response whose lifetime exceeds its age is one a cache was permitted to
/// serve, whatever an older `Last-Modified` beside a newer one suggests.
///
/// `s-maxage` is read as an alternative, not a preference, because this
/// reader cannot say which kind of cache served the response: the directive
/// overrides `max-age` for a shared cache and is ignored by a private one, so
/// a response fresh under either lifetime was fresh for some conforming
/// cache. The same reasoning refuses an entry in
/// [`storage_allowed`](super::stored_response::storage_allowed) only when
/// neither kind could have held it.
///
/// **Two more grants reach a cache, and each is read the same way.** A `no-store`
/// beside `must-understand` binds no cache that implements that directive
/// ([`no_store_binds_every_cache`]), so the lifetime written beside it is one
/// such a cache may serve under. And RFC 9213's `CDN-Cache-Control` gives the
/// CDN caches on the path a lifetime of their own, which they use in place of
/// `Cache-Control` and `Expires` (`targeted_lifetime`): a copy past
/// `max-age=600` and inside a targeted `max-age=3600` was served by the cache
/// the origin wrote the longer one for. A bare `no-cache` still withdraws the
/// `Cache-Control` lifetime from every cache.
///
/// The age is [`estimated_age`] at the moment the response arrived: the `Age`
/// the sender stated, aged by the exchange's own delay in transit, or the
/// apparent age the message's `Date` gives against that moment, which is what
/// catches a hop that forgot to insert `Age`.
// cite(RFC 9111 § 4.2): "A "fresh" response is one whose age has not yet exceeded its freshness lifetime. Conversely, a "stale" response is one where it has."
// cite(RFC 9111 § 4.2): "response_is_fresh = (freshness_lifetime > current_age)"
// cite(RFC 9111 § 4.2.3): "apparent_age = max(0, response_time - date_value);"
// cite(RFC 9111 § 4.2.3): "corrected_initial_age = max(apparent_age, corrected_age_value);"
// cite(RFC 9111 § 5.2.2.10): "The s-maxage response directive indicates that, for a shared cache, the maximum age specified by this directive overrides the maximum age specified by either the max-age directive or the Expires header field."
// cite(RFC 9111 § 4.2.4): "A cache MUST NOT generate a stale response unless it is disconnected or doing so is explicitly permitted by the client or origin server"
pub fn fresh_when_observed(
    headers: &HeaderMap,
    request_time: jiff::Timestamp,
    response_time: jiff::Timestamp,
) -> bool {
    let reusable = !no_store_binds_every_cache(headers) && !has_unqualified(headers, "no-cache");
    let general = if reusable {
        stated_lifetime(headers, response_time).max(delta_seconds(headers, "s-maxage").unwrap_or(0))
    } else {
        0
    };
    let freshness_lifetime = general.max(targeted_lifetime(headers).unwrap_or(0));
    let current_age = estimated_age(headers, request_time, response_time, response_time);
    freshness_lifetime > current_age
}

/// The lifetime `CDN-Cache-Control` gives the CDN caches that read it, if it
/// gives one.
///
/// **The field is a Dictionary, not a `Cache-Control` list**, and the
/// difference is the error handling: a value that fails Structured Fields
/// parsing, or an empty one, is ignored whole, and the cache falls back to
/// `Cache-Control`. So the field is joined across its lines and parsed as
/// RFC 9651 does, and a later member of a repeated key replaces the earlier.
///
/// The directives keep their `Cache-Control` meanings, read for the shared
/// cache a CDN is: `s-maxage` overrides `max-age`, and `no-store` (unless
/// `must-understand` stands beside it), a bare `no-cache` or a bare `private`
/// leaves nothing to serve unvalidated. A
/// lifetime written as anything but a non-negative Integer -- `max-age="60"`,
/// `max-age=60.0` -- is one § 2.1 has a cache not consume, so it grants
/// nothing here either.
///
/// `None` is "this field grants no lifetime", which is all the one caller
/// asks: whether some cache was permitted to serve the copy.
///
/// **Only the registered field is read.** A vendor's `-CDN-Cache-Control`
/// twin may be on its own CDN's target list, but a name ending in
/// `-Cache-Control` is a convention the document forbids reading as the
/// definition, and no other targeted field is registered.
// cite(RFC 9213 § 2.1): "Targeted fields are Dictionary Structured Fields (Section 3.2 of [STRUCTURED-FIELDS])."
// cite(RFC 9213 § 2.1): "If a targeted field in a given response is empty, or a parsing error is encountered, that field MUST be ignored by the cache (i.e., it behaves as if the field were not present, likely falling back to other cache-control mechanisms present)."
// cite(RFC 9213 § 2.1): "Implementations SHOULD NOT consume values that violate these inferred constraints."
// cite(RFC 9213 § 2.2): "the cache MUST select the first (in target-list order) field with a valid, non-empty value and use its value to determine the caching policy for the response, and it MUST ignore the Cache-Control and Expires header fields in that response, unless no valid, non-empty value is available from the listed header fields."
// cite(RFC 9213 § 2.2): "The semantics and precedence of cache directives in a targeted field are the same as those in Cache-Control."
// cite(RFC 9213 § 3): "It applies to caches that are part of a distributed network that operate on behalf of an origin server (commonly called a CDN)."
// cite(RFC 9213 § 2.4): "However, this suffix MUST NOT be used on its own to identify targeted fields; it is only a convention."
fn targeted_lifetime(headers: &HeaderMap) -> Option<i64> {
    let lines = headers
        .get_all("cdn-cache-control")
        .iter()
        .map(|v| v.to_str().ok())
        .collect::<Option<Vec<_>>>()?;
    let joined = lines.join(", ");
    let members = crate::helpers::structured_fields::parse_dictionary(&joined).ok()?;
    // cite(RFC 9651 § 4.2.2): "Note that when duplicate Dictionary keys are encountered, all but the last instance are ignored."
    let value_of = |key: &str| members.iter().rev().find(|m| m.key == key).map(|m| m.value);
    // A bare member is Boolean true; a String argument is the qualified form.
    let bare = |key: &str| value_of(key).is_some_and(|v| v.is_none_or(|v| v == "?1"));
    // A `no-store` beside `must-understand` binds only the caches that do not
    // implement that directive, here as in `Cache-Control`.
    let no_store = value_of("no-store").is_some() && value_of("must-understand").is_none();
    if no_store || bare("no-cache") || bare("private") {
        return None;
    }
    let integer = |v: Option<&str>| {
        v.filter(|v| !v.is_empty() && v.len() <= 15 && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse::<i64>().ok())
    };
    match value_of("s-maxage") {
        Some(v) => integer(v),
        None => value_of("max-age").and_then(integer),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;
    use rstest::rstest;

    fn headers(values: &[&str]) -> HeaderMap {
        let mut hm = HeaderMap::new();
        for v in values {
            hm.append("cache-control", HeaderValue::from_str(v).unwrap());
        }
        hm
    }

    #[test]
    fn directives_come_off_every_field_line_in_order() {
        let hm = headers(&["max-age=60, private", "no-store"]);
        let lines = field_lines(&hm);
        let names: Vec<&str> = directives_in(&lines).map(|d| d.name).collect();
        assert_eq!(names, ["max-age", "private", "no-store"]);
    }

    #[test]
    fn a_member_is_parsed_into_name_and_argument() {
        let hm = headers(&["no-cache=\"set-cookie\""]);
        let lines = field_lines(&hm);
        let d = directives_in(&lines).next().unwrap();
        assert_eq!(d.name, "no-cache");
        assert_eq!(d.argument, Some("\"set-cookie\""));
        assert!(d.is("no-cache"));
        assert!(!d.is_unqualified("no-cache"));
    }

    /// An `=` with nothing after it names no field, so the bare reading is the
    /// only one left.
    #[test]
    fn an_empty_argument_reads_as_the_bare_form() {
        let hm = headers(&["no-cache="]);
        assert!(has_unqualified(&hm, "no-cache"));
    }

    /// The separator the grammar prints, and the one senders write anyway.
    #[test]
    fn both_separators_delimit_a_member() {
        assert!(has(&headers(&["immutable, max-age=0"]), "immutable"));
        assert!(has(&headers(&["immutable; max-age=0"]), "immutable"));
    }

    /// **The finding a substring search invented.** Neither separator is a
    /// separator inside a quoted-string, so the argument below names a field
    /// and does not add a directive.
    #[test]
    fn a_quoted_argument_hides_neither_separator_nor_directive_name() {
        let hm = headers(&["private=\"no-store,x-secret\""]);
        assert!(!forbids_storage_or_reuse(&hm));
        assert_eq!(directives_in(&field_lines(&hm)).count(), 1);
    }

    /// **The qualified form licenses what the bare form forbids**, so a
    /// response carrying it still advertises the freshness written beside it.
    #[test]
    fn a_qualified_no_cache_does_not_forbid_reuse() {
        let hm = headers(&["no-cache=\"set-cookie\", max-age=600"]);
        assert!(!forbids_storage_or_reuse(&hm));
        assert!(forbids_storage_or_reuse(&headers(&[
            "no-cache, max-age=600"
        ])));
    }

    #[test]
    fn names_are_matched_case_insensitively() {
        assert!(has(&headers(&["ImMuTaBlE"]), "immutable"));
    }

    /// The bare form is looked for across the whole section and with the same
    /// fold, so a directive written `No-StOrE` on the second of two field lines
    /// is the directive.
    ///
    /// This stood beside `no_store_enforced` as a one-line wrapper of its own,
    /// which outlived the reading it was written for: that rule now asks
    /// whether a response was storable at all rather than whether one directive
    /// is present. The property is about this function, so it is asked here.
    #[test]
    fn the_bare_form_is_read_across_every_field_line() {
        assert!(!has_unqualified(&HeaderMap::new(), "no-store"));
        assert!(!has_unqualified(&headers(&["max-age=60"]), "no-store"));
        assert!(has_unqualified(
            &headers(&["max-age=60", "no-store"]),
            "no-store"
        ));
        assert!(has_unqualified(
            &headers(&["MAX-AGE=0, No-StOrE"]),
            "no-store"
        ));
    }

    #[test]
    /// A field line holding an octet outside US-ASCII is read like any other,
    /// and the directives written beside it are still there. The reader used to
    /// drop the whole line: `no-store, \xff` answered "no directives here", and
    /// two rules carried a compensating finding that named the encoding instead
    /// of the octet.
    fn a_field_line_that_is_not_text_is_read_like_any_other() {
        let mut hm = headers(&["max-age=60"]);
        hm.append("cache-control", HeaderValue::from_bytes(&[0xff]).unwrap());
        assert_eq!(delta_seconds(&hm, "max-age"), Some(60));

        let mut hm = HeaderMap::new();
        hm.append(
            "cache-control",
            HeaderValue::from_bytes(b"no-store, \xff").unwrap(),
        );
        assert!(forbids_storage_or_reuse(&hm), "the readable half survives");
        let lines = field_lines(&hm);
        let names: Vec<&str> = directives_in(&lines).map(|d| d.name).collect();
        assert_eq!(names, ["no-store", "\u{ff}"]);
    }

    /// A recipient reads both forms of the argument, so the lifetime a quoted
    /// `max-age` states is the lifetime every cache downstream will use.
    /// § 1.2.2: past 2^31 is 2^31, however many digits say so, and a
    /// negative is left for the callers that report it.
    #[rstest]
    #[case("60", Some(60))]
    #[case("2147483648", Some(DELTA_SECONDS_CAP))]
    #[case("2147483649", Some(DELTA_SECONDS_CAP))]
    #[case("9999999999999", Some(DELTA_SECONDS_CAP))]
    #[case("99999999999999999999", Some(DELTA_SECONDS_CAP))]
    #[case("-60", Some(-60))]
    #[case("", None)]
    #[case("6o", None)]
    fn delta_seconds_is_read_with_the_clamp(#[case] numeral: &str, #[case] want: Option<i64>) {
        assert_eq!(seconds_read(numeral), want);
    }

    #[test]
    fn an_age_too_wide_to_parse_is_the_clamp_and_not_absent() {
        let hm = crate::test_helpers::make_headers_from_pairs(&[("age", "99999999999999999999")]);
        assert_eq!(stated_age(&hm), DELTA_SECONDS_CAP);
    }

    #[test]
    fn a_quoted_delta_seconds_argument_is_read_as_a_recipient_reads_it() {
        let hm = headers(&["max-age=\"60\", s-maxage=\"120\""]);
        assert_eq!(delta_seconds(&hm, "max-age"), Some(60));
        assert_eq!(delta_seconds(&hm, "s-maxage"), Some(120));
        assert_eq!(get_cache_control_max_age(&hm), Some(60));
        assert_eq!(
            delta_seconds(&headers(&["max-age=\"abc\""]), "max-age"),
            None
        );
        assert_eq!(delta_seconds(&headers(&["max-age=\"60"]), "max-age"), None);
    }

    #[test]
    fn delta_seconds_skips_members_that_carry_no_value() {
        let hm = headers(&["max-age=abc, max-age=-1, max-age=5"]);
        assert_eq!(delta_seconds(&hm, "max-age"), Some(5));
        assert_eq!(delta_seconds(&hm, "s-maxage"), None);
    }

    /// A rule reporting the malformed value has to see it; only the lifetime
    /// question filters.
    #[test]
    fn a_directive_reports_its_argument_as_written() {
        let hm = headers(&["max-age=-1"]);
        let lines = field_lines(&hm);
        let d = directives_in(&lines).next().unwrap();
        assert_eq!(d.delta_seconds(), Some(-1));
        assert_eq!(delta_seconds(&hm, "max-age"), None);
    }

    /// The syntax rules see what the question-asking readers filter away.
    #[test]
    fn members_keeps_the_empty_elements_directives_drops() {
        let hm = headers(&["max-age=1, ,public"]);
        let lines = field_lines(&hm);
        assert_eq!(
            members(&lines).collect::<Vec<_>>(),
            ["max-age=1", "", "public"]
        );
        assert_eq!(directives_in(&lines).count(), 2);
    }

    /// An empty *value* is a zero-element list and contributes no member; an
    /// empty *element* inside a list is a member, and a defect.
    #[test]
    fn an_empty_field_value_is_a_zero_element_list() {
        assert_eq!(members(&field_lines(&headers(&[""]))).count(), 0);
        assert_eq!(members(&field_lines(&headers(&["   "]))).count(), 0);
        assert_eq!(
            members(&field_lines(&headers(&[","]))).collect::<Vec<_>>(),
            ["", ""]
        );
        // § 5.3's combining is a recipient's option, so an empty field line is
        // a zero-element list the sender wrote and not an empty element it
        // generated. Joining the lines before counting would invent one.
        assert_eq!(
            members(&field_lines(&headers(&["", "max-age=1"]))).collect::<Vec<_>>(),
            ["max-age=1"]
        );
    }

    #[test]
    fn read_member_names_each_defect_in_the_directive_name() {
        // The variant and the sentence it renders to, together: the callers
        // that report through the catalogue match on the first and the caller
        // that has not converted prints the second, so both halves are pinned.
        assert_eq!(read_member("").unwrap_err(), MemberDefect::Empty);
        assert_eq!(
            read_member("").unwrap_err().message(),
            "Empty directive in Cache-Control header"
        );
        assert_eq!(
            read_member("=1").unwrap_err(),
            MemberDefect::NameEmpty("=1")
        );
        assert_eq!(
            read_member("=1").unwrap_err().message(),
            "Empty directive name in Cache-Control member: '=1'"
        );
        assert_eq!(
            read_member("no cache").unwrap_err(),
            MemberDefect::NameCharacter("no cache", ' ')
        );
        assert_eq!(
            read_member("no cache").unwrap_err().message(),
            "Cache-Control member 'no cache' has a directive name containing an invalid \
             character: ' ', so it names no directive, and a cache ignores a directive it does \
             not recognize (RFC 9111 §5.2.3)"
        );
        let directive = read_member("max-age=60").unwrap();
        assert_eq!(directive.name, "max-age");
        assert_eq!(directive.argument, Some("60"));
    }

    #[test]
    fn empty_members_are_not_directives() {
        let hm = headers(&[", ,max-age=1,"]);
        assert_eq!(directives_in(&field_lines(&hm)).count(), 1);
    }

    #[test]
    fn cache_control_max_age_helper_works() {
        use super::get_cache_control_max_age;

        let mut hm = HeaderMap::new();
        assert!(get_cache_control_max_age(&hm).is_none());

        hm.clear();
        hm.append("cache-control", "max-age=10".parse().unwrap());
        assert_eq!(get_cache_control_max_age(&hm), Some(10));

        // semicolon separators should also parse
        hm.clear();
        hm.append("cache-control", "private; max-age=5".parse().unwrap());
        assert_eq!(get_cache_control_max_age(&hm), Some(5));

        // directive names are case-insensitive
        hm.clear();
        hm.append("cache-control", "Max-Age=20".parse().unwrap());
        assert_eq!(get_cache_control_max_age(&hm), Some(20));
        hm.clear();
        hm.append("cache-control", "MAX-AGE=30".parse().unwrap());
        assert_eq!(get_cache_control_max_age(&hm), Some(30));

        // invalid values produce None, not previous result
        hm.clear();
        hm.append("cache-control", "max-age=xyz".parse().unwrap());
        assert!(get_cache_control_max_age(&hm).is_none());

        // negative values are ignored

        // now exercises the new helper for s-maxage
        use super::get_cache_control_s_maxage;

        // no header
        hm.clear();
        assert!(get_cache_control_s_maxage(&hm).is_none());

        hm.append("cache-control", "s-maxage=15".parse().unwrap());
        assert_eq!(get_cache_control_s_maxage(&hm), Some(15));

        // semicolon separators
        hm.clear();
        hm.append("cache-control", "public; s-maxage=7".parse().unwrap());
        assert_eq!(get_cache_control_s_maxage(&hm), Some(7));

        // case-insensitive name
        hm.clear();
        hm.append("cache-control", "S-MAXAGE=9".parse().unwrap());
        assert_eq!(get_cache_control_s_maxage(&hm), Some(9));

        // invalid value yields None
        hm.clear();
        hm.append("cache-control", "s-maxage=bad".parse().unwrap());
        assert!(get_cache_control_s_maxage(&hm).is_none());

        // negative is ignored
        hm.clear();
        hm.append("cache-control", "s-maxage=-1".parse().unwrap());
        assert!(get_cache_control_s_maxage(&hm).is_none());

        // no-store or no-cache cause helper to ignore
        hm.clear();
        hm.append("cache-control", "s-maxage=30, no-store".parse().unwrap());
        assert!(get_cache_control_s_maxage(&hm).is_none());
        hm.clear();
        hm.append("cache-control", "no-cache, s-maxage=30".parse().unwrap());
        assert!(get_cache_control_s_maxage(&hm).is_none());
        hm.clear();
        hm.append("cache-control", "max-age=-1".parse().unwrap());
        assert!(get_cache_control_max_age(&hm).is_none());

        // directives forbidding caching return None
        let mut hm2 = HeaderMap::new();
        hm2.append("cache-control", "max-age=30, no-store".parse().unwrap());
        assert!(get_cache_control_max_age(&hm2).is_none());
    }

    #[test]
    fn compute_freshness_lifetime_helper_works() {
        use super::compute_freshness_lifetime;

        let now = jiff::Timestamp::now();
        let mut hm = HeaderMap::new();

        // no freshness info -> zero
        assert_eq!(compute_freshness_lifetime(&hm, now), 0);

        // max-age takes precedence
        hm.clear();
        hm.append("cache-control", "max-age=30".parse().unwrap());
        assert_eq!(compute_freshness_lifetime(&hm, now), 30);

        // expires fallback
        hm.clear();
        let later = (now + jiff::SignedDuration::from_secs(20))
            .strftime("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();
        hm.append("expires", later.parse().unwrap());
        let val = compute_freshness_lifetime(&hm, now);
        assert!((val - 20).abs() <= 1, "got {} seconds", val);

        // expires in past -> zero
        hm.clear();
        let past = (now - jiff::SignedDuration::from_secs(5))
            .strftime("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();
        hm.append("expires", past.parse().unwrap());
        assert_eq!(compute_freshness_lifetime(&hm, now), 0);

        // invalid date -> zero
        hm.clear();
        hm.append("expires", "not-a-date".parse().unwrap());
        assert_eq!(compute_freshness_lifetime(&hm, now), 0);

        // max-age still wins even if expires present
        hm.clear();
        hm.append("cache-control", "max-age=5".parse().unwrap());
        hm.append("expires", later.parse().unwrap());
        assert_eq!(compute_freshness_lifetime(&hm, now), 5);

        // multiple cache-control headers: no-cache in one should zero out
        hm.clear();
        hm.append("cache-control", "max-age=100".parse().unwrap());
        hm.append("cache-control", "no-cache".parse().unwrap());
        assert_eq!(compute_freshness_lifetime(&hm, now), 0);

        // Expires is measured from Date when Date is present, not from when we
        // happened to receive the message. Here the origin's clock is 60s behind
        // ours: Expires - Date is 20s, Expires - now is -40s. Reading it from `now`
        // would call a fresh response stale.
        hm.clear();
        let origin_now = now - jiff::SignedDuration::from_secs(60);
        let fmt = |d: jiff::Timestamp| d.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string();
        hm.append("date", fmt(origin_now).parse().unwrap());
        hm.append(
            "expires",
            fmt(origin_now + jiff::SignedDuration::from_secs(20))
                .parse()
                .unwrap(),
        );
        let val = compute_freshness_lifetime(&hm, now);
        assert!(
            (val - 20).abs() <= 1,
            "expected ~20s from Date, got {}",
            val
        );

        // With no Date, the time the message was received is the fallback the
        // sentence names.
        hm.clear();
        hm.append(
            "expires",
            fmt(now + jiff::SignedDuration::from_secs(20))
                .parse()
                .unwrap(),
        );
        let val = compute_freshness_lifetime(&hm, now);
        assert!(
            (val - 20).abs() <= 1,
            "expected ~20s from receipt, got {}",
            val
        );
    }

    /// The age the sender stated, and nothing added to it. A caller asking how
    /// much of an advertised lifetime is already spent needs the floor § 4.2.3
    /// puts under `current_age`, not an estimate of it, so what the field does
    /// not derive is zero rather than a guess: absent, empty, negative, a
    /// decimal, a `delta-seconds` with a unit on it.
    #[rstest::rstest]
    #[case(&[("age", "0")], 0)]
    #[case(&[("age", "2805")], 2805)]
    #[case(&[("age", "  2805  ")], 2805)]
    #[case(&[], 0)]
    #[case(&[("age", "")], 0)]
    #[case(&[("age", "-1")], 0)]
    #[case(&[("age", "2.5")], 0)]
    #[case(&[("age", "30s")], 0)]
    fn the_stated_age_is_the_floor_under_every_reading(
        #[case] headers: &[(&str, &str)],
        #[case] expected: i64,
    ) {
        let mut hm = HeaderMap::new();
        for (name, value) in headers {
            hm.append(
                hyper::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }
        assert_eq!(stated_age(&hm), expected, "headers={headers:?}");
    }

    /// § 4.2's definition, from the response alone. One row per term: a
    /// lifetime above the stated age, one below it, the shared-cache lifetime
    /// standing in for a private one that has run out, a lifetime a bare
    /// `no-cache` withdraws, no lifetime at all (which is never fresh, so the
    /// callers keep their own heuristic there), an age only the `Date`
    /// reveals, the larger of the two age terms winning, and the exchange's
    /// own delay in transit aging the stated `Age` (and, with no `Age`,
    /// standing alone) but not the apparent age, which already ends at arrival.
    ///
    /// Then the two grants beside `Cache-Control`'s: a `no-store` that
    /// `must-understand` addresses to the caches that do not implement it (a
    /// bare `no-cache` still withdraws the lifetime), and the CDN's own
    /// `CDN-Cache-Control` lifetime, read as a Dictionary: a repeated key keeps
    /// its last value, the field is one across its lines, an empty or
    /// unparsable one is ignored, a lifetime that is no Integer is not
    /// consumed, `s-maxage` overrides `max-age` for the shared cache a CDN is,
    /// and `no-store`, a bare `no-cache` or a bare `private` grants nothing
    /// while their qualified forms leave the lifetime standing.
    #[rstest::rstest]
    #[case(&[("cache-control", "max-age=600"), ("age", "31")], None, 0, true)]
    #[case(&[("cache-control", "max-age=600"), ("age", "700")], None, 0, false)]
    #[case(&[("cache-control", "max-age=0, s-maxage=600"), ("age", "31")], None, 0, true)]
    #[case(&[("cache-control", "no-cache, max-age=600"), ("age", "31")], None, 0, false)]
    #[case(&[("age", "0")], None, 0, false)]
    #[case(&[], None, 0, false)]
    #[case(&[("cache-control", "max-age=600")], Some(31), 0, true)]
    #[case(&[("cache-control", "max-age=600")], Some(700), 0, false)]
    #[case(&[("cache-control", "max-age=600"), ("age", "700")], Some(31), 0, false)]
    #[case(&[("cache-control", "max-age=600"), ("age", "31")], Some(700), 0, false)]
    #[case(&[("cache-control", "max-age=600"), ("age", "595")], None, 0, true)]
    #[case(&[("cache-control", "max-age=600"), ("age", "595")], None, 10, false)]
    #[case(&[("cache-control", "max-age=600")], None, 700, false)]
    #[case(&[("cache-control", "max-age=600")], Some(31), 10, true)]
    #[case(&[("cache-control", "max-age=600, must-understand, no-store"), ("age", "31")], None, 0, true)]
    #[case(&[("cache-control", "max-age=600, must-understand, no-store"), ("age", "700")], None, 0, false)]
    #[case(&[("cache-control", "max-age=600, must-understand, no-store, no-cache"), ("age", "31")], None, 0, false)]
    #[case(&[("cache-control", "max-age=600"), ("cdn-cache-control", "max-age=3600"), ("age", "1800")], None, 0, true)]
    #[case(&[("cache-control", "no-store"), ("cdn-cache-control", "max-age=3600"), ("age", "1800")], None, 0, true)]
    #[case(&[("cdn-cache-control", "max-age=3600"), ("age", "1800")], None, 0, true)]
    #[case(&[("cdn-cache-control", "max-age=1200"), ("age", "1800")], None, 0, false)]
    #[case(&[("cdn-cache-control", "max-age=60, max-age=3600"), ("age", "1800")], None, 0, true)]
    #[case(&[("cdn-cache-control", "max-age=3600, max-age=60"), ("age", "1800")], None, 0, false)]
    #[case(&[("cdn-cache-control", "must-revalidate"), ("cdn-cache-control", "max-age=3600"), ("age", "1800")], None, 0, true)]
    #[case(&[("cache-control", "max-age=600"), ("cdn-cache-control", ""), ("age", "1800")], None, 0, false)]
    #[case(&[("cdn-cache-control", "Max-Age=3600"), ("age", "1800")], None, 0, false)]
    #[case(&[("cdn-cache-control", "max-age=\"3600\""), ("age", "1800")], None, 0, false)]
    #[case(&[("cdn-cache-control", "max-age=3600.0"), ("age", "1800")], None, 0, false)]
    #[case(&[("cdn-cache-control", "max-age=-1"), ("age", "0")], None, 0, false)]
    #[case(&[("cdn-cache-control", "max-age=3600, s-maxage=900"), ("age", "1800")], None, 0, false)]
    #[case(&[("cdn-cache-control", "max-age=60, s-maxage=3600"), ("age", "1800")], None, 0, true)]
    #[case(&[("cdn-cache-control", "no-store, max-age=3600"), ("age", "1800")], None, 0, false)]
    #[case(&[("cdn-cache-control", "max-age=3600, must-understand, no-store"), ("age", "1800")], None, 0, true)]
    #[case(&[("cdn-cache-control", "no-cache, max-age=3600"), ("age", "1800")], None, 0, false)]
    #[case(&[("cdn-cache-control", "no-cache=\"set-cookie\", max-age=3600"), ("age", "1800")], None, 0, true)]
    #[case(&[("cdn-cache-control", "private, max-age=3600"), ("age", "1800")], None, 0, false)]
    #[case(&[("cdn-cache-control", "private=\"set-cookie\", max-age=3600"), ("age", "1800")], None, 0, true)]
    fn a_response_is_fresh_when_its_lifetime_exceeds_its_age(
        #[case] pairs: &[(&str, &str)],
        #[case] date_seconds_ago: Option<i64>,
        #[case] delay_seconds: i64,
        #[case] expected: bool,
    ) {
        let observed_at = jiff::Timestamp::now();
        let departed = observed_at - jiff::SignedDuration::from_secs(delay_seconds);
        let mut hm = HeaderMap::new();
        for (name, value) in pairs {
            hm.append(
                hyper::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        if let Some(seconds) = date_seconds_ago {
            let date = observed_at - jiff::SignedDuration::from_secs(seconds);
            hm.append(
                "date",
                date.strftime("%a, %d %b %Y %H:%M:%S GMT")
                    .to_string()
                    .parse()
                    .unwrap(),
            );
        }
        assert_eq!(fresh_when_observed(&hm, departed, observed_at), expected);
    }

    /// The other lifetime § 4.2.1 names: `Expires` against `Date`, with the
    /// age the same `Date` gives.
    #[test]
    fn an_expires_lifetime_counts_against_the_apparent_age() {
        let observed_at = jiff::Timestamp::now();
        let fmt = |d: jiff::Timestamp| d.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string();
        let mut hm = HeaderMap::new();
        let date = observed_at - jiff::SignedDuration::from_secs(31);
        hm.append("date", fmt(date).parse().unwrap());
        hm.append(
            "expires",
            fmt(date + jiff::SignedDuration::from_secs(600))
                .parse()
                .unwrap(),
        );
        assert!(fresh_when_observed(&hm, observed_at, observed_at));
        hm.insert(
            "expires",
            fmt(date + jiff::SignedDuration::from_secs(30))
                .parse()
                .unwrap(),
        );
        assert!(!fresh_when_observed(&hm, observed_at, observed_at));
    }
}
