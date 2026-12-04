// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::conditional::{
    CONDITIONAL_VALIDATOR_MISSING, RFC_9110_13_1_3, RFC_9110_13_1_4,
};
use crate::violations::etag::RFC_9110_8_8_3;
use crate::violations::method::RFC_9110_9_3_4;
use crate::violations::status::{
    RFC_9110_13_1_1, RFC_9110_13_1_2, RFC_9110_15_4_5, RFC_9110_15_5_13, STATUS_201_MISSING,
    STATUS_304_MISSING, STATUS_304_UNSOLICITED, STATUS_412_AMBIGUOUS, STATUS_412_FORBIDDEN,
    STATUS_412_MISSING, STATUS_412_UNSOLICITED,
};
use crate::violations::ViolationDef;

/// Stateful checks for conditional requests and their responses.
///
/// - Conditional request headers (`If-None-Match`, `If-Match`, `If-Modified-Since`,
///   `If-Unmodified-Since`) should only be used when the client previously
///   observed a validator (ETag or Last-Modified) for the same resource.
/// - For `If-None-Match` / `If-Modified-Since` on `GET`/`HEAD`, a response that
///   matches the validator SHOULD be `304 Not Modified` rather than a `2xx`.
/// - For any other method, a precondition that evaluated false against the
///   validators the resource was last seen with, by this client or in any
///   client's write, must not have been performed:
///   a `2xx` to a false `If-None-Match` owes a `412`, and a `2xx` to a false
///   `If-Match` / `If-Unmodified-Since` whose validator moved was performed.
/// - A false `If-None-Match` on `GET` or `HEAD` is answered `304`, so a `412`
///   to one whose only precondition it was is the other method class's answer.
/// - A `304` answers only a conditional `GET` or `HEAD`; one answering another
///   method, or a request with no precondition that could produce it, is
///   reported whatever the history holds.
pub struct ConditionalRequestHandling;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_13_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("13.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1",
    note: "Preconditions",
};
const RFC_9110_13_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("13.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-13.2",
    note: "Evaluation of Preconditions (precedence rules)",
};
const RFC_9110_8_8_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.8.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.2",
    note: "Last-Modified header field",
};

/// Which preconditions a request carried.
///
/// The four fields are asked in three different groupings — the two entity-tag
/// ones together, the two date ones together, and `If-None-Match` alone, which
/// § 13.2.2 makes govern whether `If-Modified-Since` is evaluated at all — and
/// naming the groupings is what keeps a check from testing the wrong pair.
struct Preconditions {
    if_none_match: bool,
    if_match: bool,
    if_modified_since: bool,
    if_unmodified_since: bool,
}

impl Preconditions {
    fn of(headers: &hyper::HeaderMap) -> Self {
        Self {
            if_none_match: headers.contains_key("if-none-match"),
            if_match: headers.contains_key("if-match"),
            if_modified_since: headers.contains_key("if-modified-since"),
            if_unmodified_since: headers.contains_key("if-unmodified-since"),
        }
    }

    /// Whether the request is conditional at all.
    fn any(&self) -> bool {
        self.if_none_match || self.if_match || self.if_modified_since || self.if_unmodified_since
    }

    /// Whether a precondition compares against an entity-tag validator.
    fn entity_tag(&self) -> bool {
        self.if_none_match || self.if_match
    }
}

/// Which validator an `If-Range` beside a `Range` names: § 13.1.5 tells an
/// entity-tag from an HTTP-date by the first characters, and a value that is
/// neither names no validator (the syntax rule's finding).
///
/// **Not one of [`Preconditions`]**, because those decide whether a `304` or a
/// `412` was owed, and an `If-Range` produces neither: a false one is answered
/// with the whole representation. What it shares with them is the one question
/// [`ConditionalRequestHandling::validator_was_observed`] asks, whether the
/// client could have been handed the validator it names; without a `Range` the
/// field is ignored, and its presence is `conditional_headers_consistent`'s.
// cite(RFC 9110 § 13.1.5): "A recipient of an If-Range header field MUST ignore the Range header field if the If-Range condition evaluates to false. Otherwise, the recipient SHOULD process the Range header field as requested."
// cite(RFC 9110 § 13.1.5): "A client MUST NOT generate an If-Range header field containing an entity tag that is marked as weak."
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IfRangeValidator {
    Tag,
    Date,
}

fn if_range_validator(headers: &hyper::HeaderMap) -> Option<IfRangeValidator> {
    if !headers.contains_key("range") {
        return None;
    }
    let lines = crate::helpers::headers::field_lines_as_written(headers, "if-range");
    let value = crate::helpers::headers::trim_ows(lines.first()?);
    if value.starts_with('"') || value.starts_with("W/") {
        return Some(IfRangeValidator::Tag);
    }
    a_recipient_reads_a_date(value).then_some(IfRangeValidator::Date)
}

/// Whether a recipient reads a date from `value`: all three formats, and a
/// wrong weekday most of them drop; a `UTC` zone or a day the month lacks it
/// reads as nothing, whatever instant the sender meant.
fn a_recipient_reads_a_date(value: &str) -> bool {
    matches!(
        crate::http_date::check_imf_fixdate(value),
        Ok(())
            | Err(crate::http_date::HttpDateDefect::ObsoleteFormat
                | crate::http_date::HttpDateDefect::DayNameConflicting)
    )
}

/// The two methods whose failed precondition is answered with 304 rather than
/// 412, which is what makes the checks below about a `200` at all.
// cite(RFC 9110 § 13.1.2): "the 304 (Not Modified) status code if the request method is GET or HEAD"
///
/// Compared exactly here and below, because the method token is
/// case-sensitive: `Get` names no method, so a server matching method names
/// does not reach § 13.1.2's `304` answer for it.
// cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
fn is_get_or_head(method: &str) -> bool {
    matches!(method, "GET" | "HEAD")
}

/// Whether a response to a `GET` or `HEAD` says the method was performed,
/// which is what § 13.1.2 forbids when `If-None-Match` is false and § 13.1.3
/// advises against when `If-Modified-Since` is.
///
/// **The whole `2xx` class, not a `200`.** § 13.2.2 evaluates both fields
/// before `Range`, so a matching tag beside a range is answered `304` and a
/// `206` performed the method as a `200` would have; so did a `203` a proxy
/// transformed, and a `2xx` nobody registered is a `200` to every recipient.
/// The class is also the whole of what § 13.2.1 lets a precondition be
/// evaluated on: a response that would not have been a `2xx` or a `412` had
/// its preconditions ignored, so a `3xx` or a `4xx` says nothing either way.
// cite(RFC 9110 § 13.2.2): "if false for GET/HEAD, respond 304 (Not Modified)"
// cite(RFC 9110 § 13.2.1): "A server MUST ignore all received preconditions if its response to the same request without those conditions, prior to processing the request content, would have been a status code other than a 2xx (Successful) or 412 (Precondition Failed)."
// cite(RFC 9110 § 15): "However, a client MUST understand the class of any status code, as indicated by the first digit, and treat an unrecognized status code as being equivalent to the x00 status code of that class."
fn performed_the_method(status: u16) -> bool {
    (200..300).contains(&status)
}

/// What a finding says the server sent in place of the `304`.
fn what_was_sent_instead(status: u16) -> String {
    match status {
        200 => "200 with the whole representation".to_string(),
        206 => "206 with part of the representation".to_string(),
        other => other.to_string(),
    }
}

/// The methods on which a false precondition is answered with `412` rather
/// than `304` — and on which one is evaluated at all: everything but the two
/// § 13.1.2 answers with `304`, and not the three § 13.2.1 has a server ignore
/// preconditions on, since those select no representation to condition on.
// cite(RFC 9110 § 13.2.1): "Likewise, a server MUST ignore the conditional request header fields defined by this specification when received with a request method that does not involve the selection or modification of a selected representation, such as CONNECT, OPTIONS, or TRACE."
fn is_state_changing(method: &str) -> bool {
    !is_get_or_head(method) && !matches!(method, "CONNECT" | "OPTIONS" | "TRACE")
}

/// A response that describes the resource's current representation: a `2xx`
/// or a `304`, to a method that selects one. A `404` describes its absence,
/// a `412` describes the precondition, and an `OPTIONS` describes the server.
fn describes_representation(tx: &crate::http_transaction::HttpTransaction) -> bool {
    tx.response.as_ref().is_some_and(|resp| {
        ((200..300).contains(&resp.status) || resp.status == 304)
            && is_state_changing(&tx.request.method) != is_get_or_head(&tx.request.method)
    })
}

/// Whether a `201` created a resource other than the target: the one its
/// `Location` names, where it carries one. Absent, the created resource is the
/// target; resolved to the target's path under no other authority, it is the
/// target too. A `Location` this cannot compare counts as elsewhere, which only
/// ends [`LastSeen`]'s walk sooner and leaves a precondition unevaluated.
fn created_elsewhere(
    tx: &crate::http_transaction::HttpTransaction,
    resp: &crate::http_transaction::ResponseInfo,
) -> bool {
    if resp.status != 201 {
        return false;
    }
    let Some(location) = crate::helpers::headers::field_lines_as_written(&resp.headers, "location")
        .into_iter()
        .next()
    else {
        return false;
    };
    let Some(target) =
        crate::helpers::request_target::extract_path_and_query_from_request_target(&tx.request.uri)
    else {
        return true;
    };
    let target = crate::helpers::reference::normalize_path_and_query(&target);
    let same_path = crate::helpers::reference::resolve_reference_path_and_query(&target, &location)
        .is_some_and(|resolved| resolved == target);
    // An authority is compared as an origin, so a case or a default port
    // written out is the same one (RFC 9110 § 4.2.3); a `Location` naming one
    // that cannot be placed, a network-path reference among them, is elsewhere.
    let same_authority = crate::helpers::reference::reference_authority(&location).is_none()
        || crate::helpers::request_target::TargetOrigin::of(&location, &hyper::HeaderMap::new())
            .zip(crate::helpers::request_target::TargetOrigin::of(
                &tx.request.uri,
                &tx.request.headers,
            ))
            .is_some_and(|(there, here)| there.same_as(&here));
    !(same_path && same_authority)
}

/// What the resource was last seen with, which is the state a precondition is
/// evaluated against: the validators of the newest earlier response that
/// carried them, and whether the newest earlier answer said a representation
/// was current at all.
struct LastSeen {
    etag: Option<String>,
    last_modified: Option<String>,
    /// `Some(true)` where the newest answer describing the resource was a
    /// `2xx` or `304` to anything but a `DELETE`; `Some(false)` where it said
    /// there was nothing there; `None` where nothing was answered.
    representation_current: Option<bool>,
}

impl LastSeen {
    /// Newest first. A `GET` or `HEAD` changes nothing, so where its `2xx` or
    /// `304` carries no validator the walk reads on to one that did, and an
    /// error to any method changed nothing either. A write that succeeded is
    /// where the walk ends: its validators describe the representation that
    /// replaced the one before it, and only where it carries the field and
    /// that representation is the target's does it name the new one. A `201`
    /// whose `Location` names another resource described that resource, a
    /// `3xx` or a `2xx` carrying no validator says the representation moved
    /// without saying to what, and a `412` says the condition it answered was
    /// false, so the tag it named is not the resource's any more. From any of
    /// those back, the validator is unknown, and a precondition evaluated
    /// against the one before it would be evaluated against a value the
    /// history has already contradicted.
    ///
    /// **A write is read whoever sent it, and a read only where `client` did.**
    /// The history holds every client's exchanges with the target, because
    /// the replacement § 8.8 describes is the resource's: another client's
    /// `DELETE` left nothing current, and its `PUT` answered with a tag is
    /// the tag the resource has now. Another client's `GET` is no such
    /// evidence. It may have selected another variant, and this client was
    /// never sent what it was, so the state a read describes is taken from
    /// this client's own.
    // cite(RFC 9110 § 8.8): "In a successful response to a state-changing request, validator fields describe the new representation that has replaced the prior selected representation as a result of processing the request."
    // cite(RFC 9110 § 8.8): "For example, an ETag field in a 201 (Created) response communicates the entity tag of the newly created resource's representation"
    // cite(RFC 9110 § 15.3.2): "The primary resource created by the request is identified by either a Location header field in the response or, if no Location header field is received, by the target URI."
    fn of(
        history: &crate::transaction_history::TransactionHistory,
        client: &crate::state::ClientIdentifier,
    ) -> Self {
        let describing = || {
            history.responses().filter(|(tx, _)| {
                is_state_changing(&tx.request.method)
                    || (is_get_or_head(&tx.request.method) && &tx.client == client)
            })
        };
        let seen_with = |name: &str| {
            let field = |resp: &crate::http_transaction::ResponseInfo| {
                crate::helpers::headers::field_lines_as_written(&resp.headers, name)
                    .into_iter()
                    .next()
                    .map(|line| crate::helpers::headers::trim_ows(&line).to_string())
            };
            for (tx, resp) in describing() {
                if is_state_changing(&tx.request.method) {
                    match resp.status {
                        412 | 300..=399 => return None,
                        200..=299 if created_elsewhere(tx, resp) => return None,
                        200..=299 => return field(resp),
                        _ => continue,
                    }
                }
                if describes_representation(tx) {
                    if let Some(value) = field(resp) {
                        return Some(value);
                    }
                }
            }
            None
        };
        Self {
            etag: seen_with("etag"),
            last_modified: seen_with("last-modified"),
            representation_current: describing().next().map(|(tx, _)| {
                // Exact, for the same reason: only a DELETE removes the
                // representation, and `Delete` is not one.
                describes_representation(tx) && tx.request.method != "DELETE"
            }),
        }
    }
}

/// A precondition that evaluated false, with the reading that made it so.
struct Failed {
    field: &'static str,
    value: String,
    reason: String,
    /// The section whose MUST NOT the answer offends.
    section: &'static str,
    /// Whether that section lets a `2xx` stand for a change already applied.
    /// § 13.1.2 does not; § 13.1.1 and § 13.1.4 do.
    permits_2xx: bool,
}

/// The entity tags a precondition lists, as written, `*` included.
fn listed_tags(headers: &hyper::HeaderMap, name: &str) -> Vec<String> {
    crate::helpers::headers::field_lines_as_written(headers, name)
        .into_iter()
        .flat_map(|line| {
            crate::helpers::list::entity_tag_members(&line)
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .filter(|member| !member.is_empty())
        .collect()
}

/// Whether a precondition's value is the wildcard: one member, `*`, and
/// nothing beside it.
///
/// **`*` is an alternative to the list, not a member of it.** `"*" /
/// #entity-tag` gives the field two values, and `"a", *` is neither: its `*`
/// is a member that is no entity-tag, the case [`comparable`] declines. Asked
/// whether *any* member was `*`, the evaluations below read `If-None-Match:
/// "a", *` as the existence condition, and a `GET` answered `200` drew a `304`
/// that the one tag the list carries never asked for.
// cite(RFC 9110 § 13.1.2): "If-None-Match = "*" / #entity-tag"
// cite(RFC 9110 § 13.1.2): "If the field value is "*", the condition is false if the origin server has a current representation for the target resource."
fn is_wildcard(listed: &[String]) -> bool {
    matches!(listed, [only] if only == "*")
}

/// Whether § 8.8.3.2's comparisons are defined over these values: the
/// resource's tag and every listed member an `entity-tag`.
///
/// § 13.1.1 and § 13.1.2 give a condition for two field values, `*` and "a
/// list of entity tags", and both comparisons are over `opaque-tag`s. A member
/// with no DQUOTE, or a resource tag with none, is neither, and nothing says
/// whether it matches, so there is no outcome for a response to have ignored.
/// A strict evaluator finds no entity tag in `If-None-Match: abc` and answers
/// `200`, which is what a finding here would have accused it of. The value is
/// the defect, and it is reported where it was written: `etag_syntax` on the
/// response that handed it out, `conditional_etag_syntax` on a request that
/// wrote it. § 13.1.4's date condition declines the same way below, where
/// the section says so in words.
// cite(RFC 9110 § 13.1.2): "If-None-Match = "*" / #entity-tag"
// cite(RFC 9110 § 8.8.3.2): "two entity tags are equivalent if their opaque-tags match character-by-character, regardless of either or both being tagged as"
fn comparable(listed: &[String], current: &str) -> bool {
    use crate::helpers::validator::check_entity_tag;
    check_entity_tag(current).is_ok() && listed.iter().all(|t| check_entity_tag(t).is_ok())
}

/// `weak = %s"W/"`: case-sensitive, and asked of the string rather than of
/// its first two bytes. A tag is read one `char` per octet, so an `obs-text`
/// second octet is a two-byte `char` and a `[..2]` cut it in half -- `"<%x80>v2"`
/// is an entity tag, and it panicked the linter.
// cite(RFC 9110 § 8.8.3, label: weak indicator): "entity-tag = [ weak ] opaque-tag weak       = %s"W/""
fn is_weak(tag: &str) -> bool {
    tag.starts_with("W/")
}

/// § 13.1.1's evaluation, with the strong comparison it mandates: a weak tag
/// on either side matches nothing. Declined on `*`, which asks about existence
/// rather than a validator, and where the resource was never seen with a tag.
// cite(RFC 9110 § 13.1.1): "If the field value is a list of entity tags, the condition is true if any of the listed tags match the entity tag of the selected representation."
// cite(RFC 9110 § 13.1.1): "An origin server MUST use the strong comparison function when comparing entity tags for If-Match (Section 8.8.3.2), since the client intends this precondition to prevent the method from being applied if there have been any changes to the representation data."
// cite(RFC 9110 § 8.8.3.2): "two entity tags are equivalent if both are not weak and their opaque-tags match character-by-character."
fn if_match_failed(headers: &hyper::HeaderMap, seen: &LastSeen) -> Option<Failed> {
    let listed = listed_tags(headers, "if-match");
    if is_wildcard(&listed) {
        return None;
    }
    let current = seen.etag.as_deref()?;
    if !comparable(&listed, current) {
        return None;
    }
    let value = crate::helpers::shown::shown_in_finding(&listed.join(", "));
    let reason = if is_weak(current) {
        format!(
            "the resource's entity tag was the weak {}, which the strong comparison \
             § 13.1.1 requires of If-Match can never match",
            crate::helpers::shown::shown_in_finding(current)
        )
    } else if listed.iter().any(|t| !is_weak(t) && t == current) {
        return None;
    } else {
        format!(
            "the resource's entity tag was {} when the request was made",
            crate::helpers::shown::shown_in_finding(current)
        )
    };
    Some(Failed {
        field: "If-Match",
        value,
        reason,
        section: "13.1.1",
        permits_2xx: true,
    })
}

/// § 13.1.4's evaluation, asked only where no `If-Match` was sent, and
/// declined wherever the section has the recipient ignore the field: a value
/// that is no HTTP-date, or a resource that was never seen with a
/// modification date.
// cite(RFC 9110 § 13.1.4): "A recipient MUST ignore If-Unmodified-Since if the request contains an If-Match header field"
// cite(RFC 9110 § 13.1.4): "A recipient MUST ignore the If-Unmodified-Since header field if the resource does not have a modification date available."
// cite(RFC 9110 § 13.1.4): "If the selected representation's last modification date is earlier than or equal to the date provided in the field value, the condition is true."
fn if_unmodified_since_failed(headers: &hyper::HeaderMap, seen: &LastSeen) -> Option<Failed> {
    let since = crate::http_date::header_timestamp(headers, "if-unmodified-since")?;
    let last_modified = seen.last_modified.as_deref()?;
    let modified = crate::http_date::parse_http_date_to_datetime(last_modified).ok()?;
    (modified > since).then(|| Failed {
        field: "If-Unmodified-Since",
        value: crate::helpers::shown::shown_in_finding(
            crate::helpers::headers::get_header_str(headers, "if-unmodified-since")
                .unwrap_or_default()
                .trim(),
        ),
        reason: format!(
            "the resource was last modified {}, which is later",
            crate::helpers::shown::shown_in_finding(last_modified)
        ),
        section: "13.1.4",
        permits_2xx: true,
    })
}

/// § 13.1.2's evaluation: `*` is false where a representation is current,
/// and a list is false where a member weakly matches the current tag.
// cite(RFC 9110 § 13.1.2): "If the field value is "*", the condition is false if the origin server has a current representation for the target resource."
// cite(RFC 9110 § 13.1.2): "If the field value is a list of entity tags, the condition is false if one of the listed tags matches the entity tag of the selected representation."
fn if_none_match_failed(headers: &hyper::HeaderMap, seen: &LastSeen) -> Option<Failed> {
    let listed = listed_tags(headers, "if-none-match");
    let failed = |reason: String| Failed {
        field: "If-None-Match",
        value: crate::helpers::shown::shown_in_finding(&listed.join(", ")),
        reason,
        section: "13.1.2",
        permits_2xx: false,
    };
    if is_wildcard(&listed) {
        return (seen.representation_current == Some(true))
            .then(|| failed("a representation was current: the resource had answered the earlier request with one".into()));
    }
    let current = seen.etag.as_deref()?;
    if !comparable(&listed, current) {
        return None;
    }
    let matched = listed
        .iter()
        .find(|t| crate::helpers::validator::inm_matches_known(t, current))?;
    Some(failed(format!(
        "{} matches the entity tag the resource was last seen with, {}",
        crate::helpers::shown::shown_in_finding(matched),
        crate::helpers::shown::shown_in_finding(current)
    )))
}

/// The finding for a `304` whose own validator says the request's condition
/// was true, or `None` where it says false or cannot say.
///
/// § 13.2.2's order: `If-None-Match` where it was sent, compared with the
/// weak function against the `ETag` the `304` carries, and `If-Modified-Since`
/// only where it was not, against the `304`'s `Last-Modified`. The declines
/// are the ones the `2xx` twin makes: `*` is false wherever a representation
/// is current, and a `304` stands for one; a member or tag that is no
/// entity-tag has no comparison defined over it ([`comparable`]); and a `304`
/// carrying no validator of the kind asked, or a date that is no HTTP-date,
/// leaves nothing to compare. The message says what the reuse costs, since a
/// client told "not modified" serves the copy the condition named.
// cite(RFC 9110 § 13.1.2): "If the field value is a list of entity tags, the condition is false if one of the listed tags matches the entity tag of the selected representation."
// cite(RFC 9110 § 13.1.3): "If the selected representation's last modification date is earlier or equal to the date provided in the field value, the condition is false."
// cite(RFC 9110 § 13.2.2): "When the method is GET or HEAD, If-None-Match is not present, and If-Modified-Since is present, evaluate the If-Modified-Since precondition"
fn condition_the_304_says_was_true(
    tx: &crate::http_transaction::HttpTransaction,
    resp: &lint_http_core::http_transaction::ResponseInfo,
    sent: &Preconditions,
) -> Option<String> {
    let method = tx.request.method.as_str();
    let written = |headers: &hyper::HeaderMap, name: &str| {
        crate::helpers::headers::field_lines_as_written(headers, name)
            .into_iter()
            .map(|line| crate::helpers::shown::shown_in_finding(&line))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if sent.if_none_match {
        let listed = listed_tags(&tx.request.headers, "if-none-match");
        if is_wildcard(&listed) {
            return None;
        }
        let etag = crate::helpers::validator::extract_validators_from_response(&resp.headers).0?;
        if !comparable(&listed, &etag)
            || listed
                .iter()
                .any(|tag| crate::helpers::validator::inm_matches_known(tag, &etag))
        {
            return None;
        }
        return Some(format!(
            "{method} carried If-None-Match: {}, and no member weakly matches the ETag {} this \
             304 (Not Modified) carries, so the condition was true; RFC 9110 \u{a7}15.4.5 \
             defines 304 as the answer to a condition that evaluated false, and the client \
             reuses a stored response the server's own tag says is not current",
            written(&tx.request.headers, "if-none-match"),
            crate::helpers::shown::shown_in_finding(&etag)
        ));
    }
    let since = crate::http_date::header_timestamp(&tx.request.headers, "if-modified-since")?;
    let last_modified = crate::http_date::header_timestamp(&resp.headers, "last-modified")?;
    (last_modified > since).then(|| {
        format!(
            "{method} carried If-Modified-Since: {}, and this 304 (Not Modified) carries \
             Last-Modified: {}, which is later, so the condition was true; RFC 9110 \
             \u{a7}15.4.5 defines 304 as the answer to a condition that evaluated false, and \
             the client reuses a stored response modified since the copy it holds",
            written(&tx.request.headers, "if-modified-since"),
            written(&resp.headers, "last-modified")
        )
    })
}

/// Whether the request's `If-Modified-Since` is one a recipient evaluates: a
/// single field line holding an `HTTP-date`. § 13.1.3 has it ignore any other.
// cite(RFC 9110 § 13.1.3): "A recipient MUST ignore the If-Modified-Since header field if the received field value is not a valid HTTP-date, the field value has more than one member, or if the request method is neither GET nor HEAD."
fn read_as_a_date(headers: &hyper::HeaderMap) -> bool {
    matches!(
        crate::helpers::headers::field_lines_as_written(headers, "if-modified-since").as_slice(),
        [line] if crate::http_date::is_valid_http_date(crate::helpers::headers::trim_ows(line))
    )
}

/// The precondition the request failed, in the order § 13.2.2 evaluates them:
/// `If-Match` before `If-Unmodified-Since` (which it displaces), and
/// `If-None-Match` after either held.
// cite(RFC 9110 § 13.2.2): "A recipient cache or origin server MUST evaluate the request preconditions defined by this specification in the following order:"
fn failed_precondition(headers: &hyper::HeaderMap, seen: &LastSeen) -> Option<Failed> {
    let first = if headers.contains_key("if-match") {
        if_match_failed(headers, seen)
    } else {
        if_unmodified_since_failed(headers, seen)
    };
    first.or_else(|| if_none_match_failed(headers, seen))
}

/// A validator the `2xx` carries, beside the one the resource was last seen
/// with.
struct Compared {
    kind: &'static str,
    now: String,
    then: String,
    moved: bool,
}

/// Whether the `2xx` shows the representation moved: a validator on the
/// response that differs from the one the resource was last seen with.
/// `None` where the response carries nothing to compare.
fn state_moved(resp: &crate::http_transaction::ResponseInfo, seen: &LastSeen) -> Option<Compared> {
    let (etag, last_modified) =
        crate::helpers::validator::extract_validators_from_response(&resp.headers);
    if let (Some(now), Some(then)) = (etag, seen.etag.as_deref()) {
        let moved = crate::helpers::validator::normalize_etag(&now)
            != crate::helpers::validator::normalize_etag(then);
        return Some(Compared {
            kind: "ETag",
            now,
            then: then.to_string(),
            moved,
        });
    }
    let (now, then) = (last_modified?, seen.last_modified.as_deref()?);
    let moved = match (
        crate::http_date::parse_http_date_to_datetime(&now),
        crate::http_date::parse_http_date_to_datetime(then),
    ) {
        (Ok(a), Ok(b)) => a != b,
        // As written: both values come back `OWS`-trimmed, and a second
        // `str::trim` took %xA0 off one side (U+00A0, read one `char` per
        // octet) where it kept %xA4, so the same pair read as unchanged or as
        // moved by which octet the server wrote. Two spellings the server wrote
        // are two values it sent.
        _ => now != then,
    };
    Some(Compared {
        kind: "Last-Modified",
        now,
        then: then.to_string(),
        moved,
    })
}

impl ConditionalRequestHandling {
    /// A precondition carries validator metadata from a stored response, so a
    /// client sending one should have been given that validator.
    ///
    /// Requiring the client to have *previously observed* the validator is a
    /// stateful heuristic with no governing MUST/SHOULD in RFC 9110 (recorded
    /// §4.1) — `If-None-Match: *` legitimately needs no prior tag — so none of
    /// these findings carries a cite.
    /// Whether any response this exchange holds for the resource actually
    /// carried the validator the precondition names.
    ///
    /// **The question this whole function is named for is about a value, and
    /// the tests below never ask it.** They ask whether the *immediately
    /// previous* response happened to carry a validator of the right kind,
    /// which is a different question with a different answer: one unrelated
    /// response between the store and the revalidation — a `503`, a redirect,
    /// anything an origin emits without an `ETag` — makes a client conditioning
    /// on exactly the tag it was given read as a client that invented one.
    /// History is already scoped to this resource by the rule's
    /// `ByResourceAll` query, so every response here answered a request for
    /// this resource; [`Self::about_the_target`] keeps this client's and
    /// leaves out the one kind whose validators describe another.
    fn entity_tag_was_provided(
        headers: &hyper::HeaderMap,
        fields: &[(&str, &str)],
        history: &crate::transaction_history::TransactionHistory,
        client: &crate::state::ClientIdentifier,
    ) -> bool {
        let lines: Vec<String> = fields
            .iter()
            .map(|(_, name)| *name)
            .flat_map(|name| crate::helpers::headers::field_lines_as_written(headers, name))
            .collect();
        !lines.is_empty()
            && Self::about_the_target(history, client).any(|(_, resp)| {
                Self::handed_tag(resp).is_some_and(|known| {
                    lines
                        .iter()
                        .any(|line| crate::helpers::validator::inm_matches_known(line, &known))
                })
            })
    }

    /// The entity tag a response handed its client: its header section's, or
    /// else its trailer section's.
    ///
    /// **The client's question reads the trailer; the origin's do not.** § 8.8.3
    /// lets a sender put `ETag` in the trailer section when the tag is generated
    /// while the content is sent, so a client revalidating with it names a tag it
    /// was given, and reading the header section alone told it that no response
    /// for the resource carried one. The readings of the origin's answer stay on
    /// the header section: a tag generated while sending did not exist when the
    /// server evaluated the precondition that came before it.
    // cite(RFC 9110 § 8.8.3): "A sender MAY send the ETag field in a trailer section (see Section 6.5). However, since trailers are often ignored, it is preferable to send ETag as a header field unless the entity tag is generated while sending the content."
    fn handed_tag(resp: &crate::http_transaction::ResponseInfo) -> Option<String> {
        crate::helpers::validator::extract_validators_from_response(&resp.headers)
            .0
            .or_else(|| {
                resp.trailers.as_ref().and_then(|trailers| {
                    crate::helpers::validator::extract_validators_from_response(trailers).0
                })
            })
    }

    /// The responses this client was sent whose validators are the target's:
    /// every one but a `201` that created a resource elsewhere, whose tag and
    /// date describe that resource (see [`created_elsewhere`]). A client
    /// conditioning the target on one names a validator no response for the
    /// target carried.
    ///
    /// Only `client`'s, though the history holds every client's: the entry
    /// asks what this client was handed, and a tag another client was sent
    /// is one this client could have had only from somewhere else.
    fn about_the_target<'h>(
        history: &'h crate::transaction_history::TransactionHistory,
        client: &'h crate::state::ClientIdentifier,
    ) -> impl Iterator<
        Item = (
            &'h crate::http_transaction::HttpTransaction,
            &'h crate::http_transaction::ResponseInfo,
        ),
    > {
        history
            .responses()
            .filter(move |(tx, resp)| &tx.client == client && !created_elsewhere(tx, resp))
    }

    /// [`Self::entity_tag_was_provided`]'s other half. Two spellings of one
    /// instant are one validator, so the comparison is on parsed instants where
    /// both sides parse and on the text where either does not.
    fn last_modified_was_provided(
        headers: &hyper::HeaderMap,
        fields: &[(&str, &str)],
        history: &crate::transaction_history::TransactionHistory,
        client: &crate::state::ClientIdentifier,
    ) -> bool {
        let sent: Vec<String> = fields
            .iter()
            .map(|(_, name)| *name)
            .filter_map(|name| crate::helpers::headers::get_header_str(headers, name))
            .map(|v| v.trim().to_string())
            .collect();
        !sent.is_empty()
            && Self::about_the_target(history, client).any(|(_, resp)| {
                crate::helpers::validator::extract_validators_from_response(&resp.headers)
                    .1
                    .is_some_and(|known| {
                        // A stored value that is no HTTP-date gives the date the
                        // client sent nothing to be compared with: the server's
                        // value is the defect, and its own entry reports it on
                        // the response that wrote it. The client may have read
                        // the date in it, and is not reported for having done
                        // so. As written otherwise, for the reason `state_moved`
                        // gives: a second `str::trim` told %xA0 from %xA4.
                        if !crate::http_date::is_valid_http_date(&known) {
                            return true;
                        }
                        let known = known.as_str();
                        sent.iter().any(|s| {
                            match (
                                crate::http_date::parse_http_date_to_datetime(s),
                                crate::http_date::parse_http_date_to_datetime(known),
                            ) {
                                (Ok(a), Ok(b)) => a == b,
                                _ => s == known,
                            }
                        })
                    })
            })
    }

    /// Whether the entity-tag preconditions the request carried name an entity
    /// tag at all.
    ///
    /// **`*` is an existence condition, not a validator.** It asks whether the
    /// origin holds any current representation, and a client that has never
    /// been handed a tag may write it and be right — which is why the entry
    /// below has nothing to say about a request whose only entity-tag
    /// precondition is `*`. A field written with nothing in it names no tag
    /// either; that absence is `conditional_empty`'s finding, not this one's.
    // cite(RFC 9110 § 13.1.1): "If-Match = "*" / #entity-tag"
    // cite(RFC 9110 § 13.1.2): "If-None-Match = "*" / #entity-tag"
    fn names_an_entity_tag(headers: &hyper::HeaderMap) -> bool {
        ["if-none-match", "if-match"]
            .iter()
            .flat_map(|name| crate::helpers::headers::field_lines_as_written(headers, name))
            .flat_map(|line| {
                crate::helpers::list::entity_tag_members(&line)
                    .into_iter()
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .any(|member| !member.is_empty() && member != "*")
    }

    /// A precondition naming a validator no response for this resource carried.
    ///
    /// **The claim is about a value, so the whole history answers it and the
    /// most recent response does not.** Asking whether the immediately previous
    /// response happened to carry a field of the right kind answers a different
    /// question from where an unrelated exchange landed in the history: one
    /// `TRACE` answered `405` between the store and the revalidation turned a
    /// client holding exactly the tag it was given into a client that invented
    /// one, and — in the other direction — let a client that really did invent
    /// a tag pass unremarked whenever the response before it happened to carry
    /// some other `ETag`. Both are decided here by the tag the request wrote.
    fn validator_was_observed(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        sent: &Preconditions,
        ranged: Option<IfRangeValidator>,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        // The entity-tag fields this request names a validator in: the two
        // preconditions, and an `If-Range` whose value is a tag.
        let mut tags: Vec<(&str, &str)> = Vec::new();
        if sent.entity_tag() && Self::names_an_entity_tag(&tx.request.headers) {
            tags.extend([("If-None-Match", "if-none-match"), ("If-Match", "if-match")]);
        }
        if ranged == Some(IfRangeValidator::Tag) {
            tags.push(("If-Range", "if-range"));
        }
        let names_tag = !tags.is_empty();
        // A date field names a validator only where its recipient reads a date
        // from it: one that is no valid HTTP-date is ignored (§ 13.1.3,
        // § 13.1.4), conditions on nothing, and is the syntax rule's finding.
        // A recipient reads all three formats, and most drop a wrong weekday;
        // a `UTC` zone or a thirty-first of September it reads as nothing,
        // whatever instant the sender meant.
        // cite(RFC 9110 § 13.1.4): "A recipient MUST ignore the If-Unmodified-Since header field if the received field value is not a valid HTTP-date (including when the field value appears to be a list of dates)."
        let mut dated: Vec<(&str, &str)> = [
            ("If-Modified-Since", "if-modified-since"),
            ("If-Unmodified-Since", "if-unmodified-since"),
        ]
        .into_iter()
        .filter(|(_, name)| {
            crate::helpers::headers::field_lines_as_written(&tx.request.headers, name)
                .first()
                .is_some_and(|line| {
                    a_recipient_reads_a_date(crate::helpers::headers::trim_ows(line))
                })
        })
        .collect();
        if ranged == Some(IfRangeValidator::Date) {
            dated.push(("If-Range", "if-range"));
        }
        let names_date = !dated.is_empty();

        // A validator this exchange did provide is not one it never provided,
        // whatever the most recent response happens to carry.
        if (names_tag
            && Self::entity_tag_was_provided(&tx.request.headers, &tags, history, &tx.client))
            || (names_date
                && Self::last_modified_was_provided(
                    &tx.request.headers,
                    &dated,
                    history,
                    &tx.client,
                ))
        {
            return None;
        }

        // Nothing but an existence condition was written, so no validator was
        // named and none can be unaccounted for.
        if !names_tag && !names_date {
            return None;
        }

        // Each sentence names the precondition as the request wrote it, and the
        // two about a value say what the history did carry beside it: a
        // different tag and no tag at all are different things to look at,
        // and one sentence for every value that triggers it answered neither.

        // The one statement here about the observer rather than the sender:
        // nothing was recorded for this resource. That says where the
        // validator did not come from, not that it came from nowhere: a
        // client's cache keeps one across runs, and a capture that began
        // after the cache was filled holds no response it came from. The
        // sentence used to say there was nowhere it could have come from,
        // which every package manager or browser revalidating from its own
        // cache contradicts.
        if !history.responses().any(|(t, _)| t.client == tx.client) {
            let fields: Vec<(&str, &str)> =
                [(names_tag, tags.as_slice()), (names_date, dated.as_slice())]
                    .into_iter()
                    .filter(|(asked, _)| *asked)
                    .flat_map(|(_, fields)| fields.iter().copied())
                    .collect();
            return Some(ctx.by_client().report_with(
                &CONDITIONAL_VALIDATOR_MISSING,
                format!(
                    "{} conditions on a validator, and no previous response for this resource was recorded: it was kept from before this capture began, as a client's cache keeps one across runs, or no response ever carried it",
                    Self::written(&tx.request.headers, &fields)
                ),
            ));
        }

        // The newest response's `ETag` (`true`) or `Last-Modified` (`false`).
        let latest = |etag: bool| {
            Self::about_the_target(history, &tx.client).find_map(|(_, resp)| {
                if etag {
                    Self::handed_tag(resp)
                } else {
                    crate::helpers::validator::extract_validators_from_response(&resp.headers).1
                }
            })
        };
        if names_tag {
            let seen = latest(true).map_or_else(
                || "none of its responses carried an ETag".to_string(),
                |etag| {
                    format!(
                        "the most recent ETag for it was {}",
                        crate::helpers::shown::shown_in_finding(&etag)
                    )
                },
            );
            return Some(ctx.by_client().report_with(
                &CONDITIONAL_VALIDATOR_MISSING,
                format!(
                    "{} names an entity-tag that no response for this resource carried; {seen}",
                    Self::written(&tx.request.headers, &tags)
                ),
            ));
        }
        let seen = latest(false).map_or_else(
            || "none of its responses carried a Last-Modified".to_string(),
            |date| {
                format!(
                    "the most recent Last-Modified for it was {}",
                    crate::helpers::shown::shown_in_finding(&date)
                )
            },
        );
        Some(ctx.by_client().report_with(
            &CONDITIONAL_VALIDATOR_MISSING,
            format!(
                "{} names a modification date that no response for this resource carried; {seen}",
                Self::written(&tx.request.headers, &dated)
            ),
        ))
    }

    /// The precondition fields among `fields` as the request wrote them, one
    /// `Name: value` per field line, leaving out a line that is only `*`: an
    /// existence condition names no validator, so it is not what the finding
    /// is about.
    fn written(headers: &hyper::HeaderMap, fields: &[(&str, &str)]) -> String {
        fields
            .iter()
            .flat_map(|(shown, name)| {
                crate::helpers::headers::field_lines_as_written(headers, name)
                    .into_iter()
                    .filter(|line| crate::helpers::headers::trim_ows(line) != "*")
                    .map(move |line| {
                        format!(
                            "{shown}: {}",
                            crate::helpers::shown::shown_in_finding(&line)
                        )
                    })
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// A GET or HEAD whose `If-None-Match` condition is false is answered with
    /// 304, not with a `2xx`.
    ///
    /// **The condition is evaluated by § 13.1.2's own two rules, and by the
    /// readers the rest of this file already uses for them.** The list is read
    /// through [`listed_tags`], which splits on the commas *between* members
    /// and not on the ones a `etagc` admits inside a tag, and each member is
    /// compared through [`crate::helpers::validator::inm_matches_known`], which
    /// is the weak comparison the section mandates. Both stood here as a second
    /// hand copy — a naive comma split and a byte-for-byte `==` — described as
    /// a narrowing that only ever under-flags. It did under-flag, and what it
    /// under-flagged was the ordinary case: `If-None-Match: W/"abc"` against an
    /// `ETag: "abc"` is a weak match, so the condition was false and the `200`
    /// was owed as a `304`, and one `W/` added or dropped anywhere in a CDN
    /// made the whole check silent.
    ///
    /// **`*` is not compared against anything, which is why it is answered
    /// first.** It asks whether the origin holds a current representation, and
    /// a `200` to a `GET` or `HEAD` *is* one — whatever fields it carries. The
    /// reading that stood here asked for an `ETag` before it looked at the
    /// members at all, so `If-None-Match: *` answered `200` with no validator,
    /// the one shape the `*` form exists for, was the one it could not see.
    // cite(RFC 9110 § 13.1.2): "An origin server that evaluates an If-None-Match condition MUST NOT perform the requested method if the condition evaluates to false; instead, the origin server MUST respond with either a) the 304 (Not Modified) status code if the request method is GET or HEAD or b) the 412 (Precondition Failed) status code for all other request methods."
    // cite(RFC 9110 § 13.1.2): "If the field value is "*", the condition is false if the origin server has a current representation for the target resource."
    // cite(RFC 9110 § 13.1.2, label: If-None-Match weak comparison at the 304 site): "A recipient MUST use the weak comparison function when comparing entity tags for If-None-Match"
    fn if_none_match_was_evaluated(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        sent: &Preconditions,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        if !sent.if_none_match || !is_get_or_head(&tx.request.method) {
            return None;
        }
        let resp = tx.response.as_ref()?;
        if !performed_the_method(resp.status) {
            return None;
        }
        let method = tx.request.method.as_str();
        let answered = what_was_sent_instead(resp.status);
        let listed = listed_tags(&tx.request.headers, "if-none-match");

        if is_wildcard(&listed) {
            return Some(ctx.by_server().report_with(
                &STATUS_304_MISSING,
                format!(
                    "{method} carried If-None-Match: *, and the server answered {answered}, so \
                     the condition was false; RFC 9110 \u{a7}13.1.2 requires a 304 (Not \
                     Modified) for GET or HEAD"
                ),
            ));
        }

        // Read as written: `etagc` admits `obs-text`, so a decode that refuses
        // an octet at or above %x80 answers "the response offered no validator"
        // about a response that offered a legal one.
        let etag = crate::helpers::validator::extract_validators_from_response(&resp.headers).0?;
        if !comparable(&listed, &etag) {
            return None;
        }
        let matched = listed
            .iter()
            .find(|tag| crate::helpers::validator::inm_matches_known(tag, &etag))?;

        // A server that answers 200 here has often read the date beside the
        // tag (nginx evaluates both), so the finding says the date is not the
        // server's to read: an operator told only that the tag matched would
        // look for a server that ignores If-None-Match.
        // cite(RFC 9110 § 13.1.3): "A recipient MUST ignore If-Modified-Since if the request contains an If-None-Match header field; the condition in If-None-Match is considered to be a more accurate replacement for the condition in If-Modified-Since, and the two are only combined for the sake of interoperating with older intermediaries that might not implement If-None-Match."
        let beside = if sent.if_modified_since {
            "; the request's If-Modified-Since does not change that, since \u{a7}13.1.3 has a \
             recipient ignore it whenever If-None-Match is present"
        } else {
            ""
        };
        Some(ctx.by_server().report_with(
            &STATUS_304_MISSING,
            format!(
                "{method} carried If-None-Match: {matched}, which weakly matches the response's \
                 ETag {etag}, so the condition was false; the server answered {answered} where \
                 RFC 9110 \u{a7}13.1.2 requires a 304 (Not Modified) for GET or HEAD{beside}"
            ),
        ))
    }

    /// A GET or HEAD whose `If-Modified-Since` condition is false should be
    /// answered with 304 — a SHOULD here, unlike § 13.1.2's MUST.
    ///
    /// Asked only where `If-None-Match` is absent: § 13.2.2 evaluates
    /// `If-Modified-Since` only then, so with both present the check above
    /// governs and a 200 may be perfectly legal.
    // cite(RFC 9110 § 13.1.3): "An origin server that evaluates an If-Modified-Since condition SHOULD NOT perform the requested method if the condition evaluates to false; instead, the origin server SHOULD generate a 304 (Not Modified) response"
    // cite(RFC 9110 § 13.2.2): "When the method is GET or HEAD, If-None-Match is not present, and If-Modified-Since is present, evaluate the If-Modified-Since precondition"
    fn if_modified_since_was_evaluated(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        sent: &Preconditions,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        if !sent.if_modified_since || sent.if_none_match || !is_get_or_head(&tx.request.method) {
            return None;
        }
        let resp = tx.response.as_ref()?;
        if !performed_the_method(resp.status) {
            return None;
        }
        let since = crate::http_date::header_timestamp(&tx.request.headers, "if-modified-since")?;
        let last_modified = crate::http_date::header_timestamp(&resp.headers, "last-modified")?;

        if last_modified > since {
            return None;
        }
        // Both dates as written, so the operator sees the comparison the
        // finding rests on rather than a sentence every value would share.
        let written = |headers: &hyper::HeaderMap, name: &str| {
            crate::helpers::headers::field_lines_as_written(headers, name)
                .into_iter()
                .next()
                .map(|line| crate::helpers::shown::shown_in_finding(&line))
                .unwrap_or_default()
        };
        Some(ctx.by_server().report_with(
            &STATUS_304_MISSING,
            format!(
                "{} carried If-Modified-Since: {}, and the response's Last-Modified: {} is no \
                 later, so the condition was false; the server answered {} where RFC 9110 \
                 \u{a7}13.1.3 says the response SHOULD be a 304 (Not Modified)",
                tx.request.method,
                written(&tx.request.headers, "if-modified-since"),
                written(&resp.headers, "last-modified"),
                what_was_sent_instead(resp.status)
            ),
        ))
    }

    /// A `GET` or `HEAD` whose only precondition was `If-None-Match`, answered
    /// `412`.
    ///
    /// **The status is the evaluation.** § 15.5.13 says a `412` means a
    /// condition in the request's header fields evaluated false, and where
    /// `If-None-Match` is the only one that could have, the server has said it
    /// was false — and answered with the status § 13.1.2 keeps for every
    /// method but these two. No validator needs recomputing, so no history is
    /// read.
    ///
    /// `If-Match` and `If-Unmodified-Since` are evaluated before it and answer
    /// `412` on every method, so either one beside it declines the reading.
    /// So does any other `If`-named field: an extension's precondition sits in
    /// an order its own document defines. `If-Modified-Since` is ignored where
    /// `If-None-Match` is present, and a false `If-Range` is answered `200`, so
    /// neither can have produced the `412`.
    // cite(RFC 9110 § 15.5.13): "The 412 (Precondition Failed) status code indicates that one or more conditions given in the request header fields evaluated to false when tested on the server"
    // cite(RFC 9110 § 13.2.2): "Any extension to HTTP that defines additional conditional request header fields ought to define the order for evaluating such fields in relation to those defined in this document and other conditionals that might be found in practice."
    // cite(RFC 9110 § 13.1.2): "the 304 (Not Modified) status code if the request method is GET or HEAD"
    fn if_none_match_was_answered_412(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        sent: &Preconditions,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        let method = tx.request.method.as_str();
        if !sent.if_none_match
            || sent.if_match
            || sent.if_unmodified_since
            || !is_get_or_head(method)
        {
            return None;
        }
        let resp = tx.response.as_ref()?;
        if resp.status != 412 {
            return None;
        }
        let extension = tx.request.headers.keys().any(|name| {
            let name = name.as_str();
            (name == "if" || name.starts_with("if-"))
                && !matches!(name, "if-none-match" | "if-modified-since" | "if-range")
        });
        if extension {
            return None;
        }
        let listed = listed_tags(&tx.request.headers, "if-none-match").join(", ");
        Some(ctx.by_server().report_with(
            &STATUS_412_FORBIDDEN,
            format!(
                "{method} carried If-None-Match: {listed} and no other precondition, so the 412 \
                 says that condition evaluated false; RFC 9110 \u{a7}13.1.2 requires a 304 (Not \
                 Modified) for GET or HEAD, and a cache revalidating a stored response hands \
                 this 412 to its client in place of it"
            ),
        ))
    }

    /// A `GET` or `HEAD` answered `412` although its `If-Match` names, by the
    /// strong comparison, the entity tag the resource was last seen with.
    ///
    /// § 13.2.2 evaluates `If-Match` first, and a true one leaves
    /// `If-Unmodified-Since` ignored (§ 13.1.4) and hands on to
    /// `If-None-Match`, so a request carrying that or an extension's
    /// `If`-named field is declined: either may be the false condition. So is
    /// a `412` whose own `ETag` the tag does not match, since that says the
    /// representation changed, and a resource last seen with a weak tag or
    /// none. `*` is not read.
    // cite(RFC 9110 § 13.1.1): "An origin server MUST use the strong comparison function when comparing entity tags for If-Match (Section 8.8.3.2), since the client intends this precondition to prevent the method from being applied if there have been any changes to the representation data."
    // cite(RFC 9110 § 13.1.4): "A recipient MUST ignore If-Unmodified-Since if the request contains an If-Match header field; the condition in If-Match is considered to be a more accurate replacement for the condition in If-Unmodified-Since, and the two are only combined for the sake of interoperating with older intermediaries that might not implement If-Match."
    fn if_match_was_answered_412(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        sent: &Preconditions,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        let method = tx.request.method.as_str();
        if !sent.if_match || sent.if_none_match || !is_get_or_head(method) {
            return None;
        }
        let resp = tx.response.as_ref()?;
        if resp.status != 412 {
            return None;
        }
        let extension = tx.request.headers.keys().any(|name| {
            let name = name.as_str();
            (name == "if" || name.starts_with("if-"))
                && !matches!(
                    name,
                    "if-match" | "if-unmodified-since" | "if-modified-since" | "if-range"
                )
        });
        if extension {
            return None;
        }
        let listed = listed_tags(&tx.request.headers, "if-match");
        if is_wildcard(&listed) {
            return None;
        }
        let seen = LastSeen::of(history, &tx.client);
        let current = seen.etag.as_deref().filter(|t| !is_weak(t))?;
        let matched = listed
            .iter()
            .find(|t| !is_weak(t) && t.as_str() == current)?;
        let own = crate::helpers::validator::extract_validators_from_response(&resp.headers).0;
        if own.as_deref().is_some_and(|tag| tag != current) {
            return None;
        }
        let beside = if sent.if_unmodified_since {
            "; it can only have been read from the request's If-Unmodified-Since, which \
             \u{a7}13.1.4 has a recipient ignore whenever If-Match is present"
        } else {
            ""
        };
        Some(ctx.by_server().report_with(
            &STATUS_412_UNSOLICITED,
            format!(
                "{method} carried If-Match: {}, the entity tag this resource was last seen with, \
                 so by the strong comparison the condition was true; RFC 9110 \u{a7}15.5.13 \
                 defines 412 as a condition that evaluated false, and the client is refused a \
                 representation its own tag says is current{beside}",
                crate::helpers::shown::shown_in_finding(matched)
            ),
        ))
    }

    /// A `412` answering a request whose only precondition was an
    /// `If-Unmodified-Since` that § 13.1.4 has a recipient ignore: no single
    /// field line holding an `HTTP-date`.
    ///
    /// **The status says a condition evaluated false, and none was
    /// evaluated.** Ignored, the field leaves the request unconditional, so a
    /// `412` read a value the section has the server discard. `If-Match` or
    /// `If-None-Match` beside it may be the false one, and so may an
    /// extension's `If`-named field, so any of them declines the reading;
    /// `If-Modified-Since` and `If-Range` never produce a `412`.
    // cite(RFC 9110 § 13.1.4): "A recipient MUST ignore the If-Unmodified-Since header field if the received field value is not a valid HTTP-date (including when the field value appears to be a list of dates)."
    fn ignored_date_was_answered_412(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        sent: &Preconditions,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        if !sent.if_unmodified_since || sent.if_match || sent.if_none_match {
            return None;
        }
        let resp = tx.response.as_ref()?;
        if resp.status != 412 {
            return None;
        }
        let extension = tx.request.headers.keys().any(|name| {
            let name = name.as_str();
            (name == "if" || name.starts_with("if-"))
                && !matches!(
                    name,
                    "if-unmodified-since" | "if-modified-since" | "if-range"
                )
        });
        if extension {
            return None;
        }
        let lines = crate::helpers::headers::field_lines_as_written(
            &tx.request.headers,
            "if-unmodified-since",
        );
        let why = match lines.as_slice() {
            [line]
                if crate::http_date::is_valid_http_date(crate::helpers::headers::trim_ows(
                    line,
                )) =>
            {
                return None;
            }
            [line] => format!(
                "If-Unmodified-Since: {}, which is no HTTP-date",
                crate::helpers::shown::shown_in_finding(line)
            ),
            _ => format!("If-Unmodified-Since on {} field lines", lines.len()),
        };
        let method = tx.request.method.as_str();
        Some(ctx.by_server().report_with(
            &STATUS_412_UNSOLICITED,
            format!(
                "{method} carried no If-Match or If-None-Match and {why}; RFC 9110 \u{a7}13.1.4 \
                 has a recipient ignore such a field, so no condition was evaluated, and \
                 \u{a7}15.5.13 defines 412 as one that evaluated false: the server read a date \
                 the section has it discard, and refused the {method} on it"
            ),
        ))
    }

    /// A `412` answering `CONNECT`, `OPTIONS` or `TRACE`, whose preconditions
    /// § 13.2.1 has a server ignore: none was evaluated, so none was false.
    ///
    /// Read where the request carried one of this document's four
    /// preconditions and no other `If`-named field, since an extension's may
    /// define its own evaluation on these methods. The method is compared
    /// exactly, as § 9.1 makes it case-sensitive.
    // cite(RFC 9110 § 13.2.1): "Likewise, a server MUST ignore the conditional request header fields defined by this specification when received with a request method that does not involve the selection or modification of a selected representation, such as CONNECT, OPTIONS, or TRACE."
    fn ignored_method_was_answered_412(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        sent: &Preconditions,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        let method = tx.request.method.as_str();
        if !matches!(method, "CONNECT" | "OPTIONS" | "TRACE") || !sent.any() {
            return None;
        }
        let resp = tx.response.as_ref()?;
        if resp.status != 412 {
            return None;
        }
        let extension = tx.request.headers.keys().any(|name| {
            let name = name.as_str();
            (name == "if" || name.starts_with("if-"))
                && !matches!(
                    name,
                    "if-match"
                        | "if-none-match"
                        | "if-modified-since"
                        | "if-unmodified-since"
                        | "if-range"
                )
        });
        if extension {
            return None;
        }
        let carried = [
            "if-match",
            "if-none-match",
            "if-modified-since",
            "if-unmodified-since",
        ]
        .iter()
        .filter(|name| tx.request.headers.contains_key(**name))
        .map(|name| match *name {
            "if-match" => "If-Match",
            "if-none-match" => "If-None-Match",
            "if-modified-since" => "If-Modified-Since",
            _ => "If-Unmodified-Since",
        })
        .collect::<Vec<_>>()
        .join(" and ");
        Some(ctx.by_server().report_with(
            &STATUS_412_UNSOLICITED,
            format!(
                "{method} carried {carried}, and RFC 9110 \u{a7}13.2.1 has a server ignore every \
                 precondition on {method}, which selects no representation, so none was \
                 evaluated; \u{a7}15.5.13 defines 412 as one that evaluated false, and the \
                 client is refused a {method} that no condition governed"
            ),
        ))
    }

    /// A `304` answering a request that was not a conditional `GET` or `HEAD`.
    ///
    /// **Read out of the request and the status line alone**, with no history:
    /// the definition names the exchange a `304` answers, and whether this one
    /// was it is a question about the request that was sent, not about what
    /// the resource was last seen with.
    ///
    /// On `GET` and `HEAD` the two preconditions whose false result is a `304`
    /// are `If-None-Match` (§ 13.1.2) and `If-Modified-Since` (§ 13.1.3); a
    /// false `If-Match` or `If-Unmodified-Since` is a `412` on every method, so
    /// neither makes a `304` solicited. On every other method § 13.1.2 answers
    /// a false `If-None-Match` with `412` and § 13.1.3 has `If-Modified-Since`
    /// ignored, so no precondition does.
    ///
    /// **A precondition solicits a `304` only by being false**, and the `304`
    /// says whether it was: it carries the selected representation's current
    /// `ETag` and may carry its `Last-Modified`. So a `GET` or `HEAD` that
    /// carried one is asked [`condition_the_304_says_was_true`], which is
    /// [`Self::if_none_match_was_evaluated`]'s evaluation read the other way.
    // cite(RFC 9110 § 15.4.5): "The 304 (Not Modified) status code indicates that a conditional GET or HEAD request has been received and would have resulted in a 200 (OK) response if it were not for the fact that the condition evaluated to false."
    // cite(RFC 9110 § 13.1.3): "recipient MUST ignore the If-Modified-Since header field if the received field value is not a valid HTTP-date, the field value has more than one member, or if the request method is neither GET nor HEAD."
    fn not_modified_was_solicited(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        sent: &Preconditions,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        let resp = tx.response.as_ref()?;
        if resp.status != 304 {
            return None;
        }
        let method = tx.request.method.as_str();
        if is_get_or_head(method) {
            if sent.if_none_match || (sent.if_modified_since && read_as_a_date(&tx.request.headers))
            {
                return condition_the_304_says_was_true(tx, resp, sent).map(|message| {
                    ctx.by_server()
                        .report_with(&STATUS_304_UNSOLICITED, message)
                });
            }
            // An `If-Modified-Since` no recipient may read is one § 13.1.3 has
            // it ignore, so it made the request no more conditional than its
            // absence would have.
            if sent.if_modified_since {
                let lines = crate::helpers::headers::field_lines_as_written(
                    &tx.request.headers,
                    "if-modified-since",
                );
                let (why, cost) = match lines.as_slice() {
                    // A readable date before a `;` is old Internet Explorer's
                    // `date; length=N`, and a server that answers 304 read the
                    // date and dropped the rest: the client did name a copy,
                    // and was answered on a reading the section forbids.
                    [line] => (
                        format!(
                            "If-Modified-Since: {}, which is no HTTP-date",
                            crate::helpers::shown::shown_in_finding(line)
                        ),
                        match line.split_once(';') {
                            Some((date, _))
                                if crate::http_date::is_valid_http_date(
                                    crate::helpers::headers::trim_ows(date),
                                ) =>
                            {
                                "the 304 (Not Modified) read the date the value opens with and \
                                 dropped the rest, so the client reuses its copy on a condition \
                                 no recipient may read from the field, and whatever the suffix \
                                 asked for goes unanswered"
                            }
                            _ => {
                                "the 304 (Not Modified) tells the client to reuse a stored \
                                 response its request never said it holds"
                            }
                        },
                    ),
                    _ => (
                        format!("If-Modified-Since on {} field lines", lines.len()),
                        "the 304 (Not Modified) tells the client to reuse a stored response \
                         on a condition no recipient may read from the field",
                    ),
                };
                return Some(ctx.by_server().report_with(
                    &STATUS_304_UNSOLICITED,
                    format!(
                        "{method} carried no If-None-Match and {why}; RFC 9110 \u{a7}13.1.3 \
                         has a recipient ignore such a field, so the request was not conditional; \
                         {cost}, where \u{a7}15.4.5 defines 304 as the answer to a conditional \
                         GET or HEAD whose condition was false"
                    ),
                ));
            }
            return Some(ctx.by_server().report_with(
                &STATUS_304_UNSOLICITED,
                format!(
                    "{method} carried neither If-None-Match nor If-Modified-Since and was \
                     answered 304 (Not Modified), which tells the client to reuse a stored \
                     response its request never said it holds; RFC 9110 \u{a7}15.4.5 defines \
                     304 as the answer to a conditional GET or HEAD whose condition was false"
                ),
            ));
        }
        // The methods the cited documents define, compared exactly. One they
        // do not may define conditional semantics of its own, and § 15.4.5's
        // definition was written for these.
        // cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
        if !matches!(
            method,
            "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS" | "TRACE" | "CONNECT"
        ) {
            return None;
        }
        Some(ctx.by_server().report_with(
            &STATUS_304_UNSOLICITED,
            format!(
                "{method} was answered 304 (Not Modified), which RFC 9110 \u{a7}15.4.5 defines \
                 only for a conditional GET or HEAD: on {method} a false If-None-Match is \
                 answered 412 (\u{a7}13.1.2) and If-Modified-Since is ignored (\u{a7}13.1.3)"
            ),
        ))
    }

    /// A state-changing request whose precondition evaluated false, answered
    /// with a `2xx`.
    ///
    /// The precondition is evaluated here against the validators the resource
    /// was last seen with, in § 13.2.2's order. A false `If-None-Match` is
    /// decided by the `2xx` alone, since § 13.1.2 leaves it no answer but
    /// `412`. A false `If-Match` or `If-Unmodified-Since` is decided by what
    /// the response carries: a validator that moved says the method was
    /// performed, one that held says the change was already in place — the
    /// answer § 13.1.1 permits — and none at all leaves the two apart only by
    /// the ambiguity, which is what the second entry reports.
    fn precondition_on_state_change_was_evaluated(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        if !is_state_changing(&tx.request.method) {
            return None;
        }
        let resp = tx.response.as_ref()?;
        if !(200..300).contains(&resp.status) {
            return None;
        }
        let seen = LastSeen::of(history, &tx.client);
        let Some(failed) = failed_precondition(&tx.request.headers, &seen) else {
            return Self::creation_was_answered_201(tx, resp, ctx);
        };
        let method = tx.request.method.as_str();
        let status = resp.status;
        let Failed {
            field,
            value,
            reason,
            section,
            permits_2xx,
        } = failed;
        if !permits_2xx {
            return Some(ctx.by_server().report_with(
                &STATUS_412_MISSING,
                format!(
                    "{method} carried {field}: {value}, and {reason}, so the condition was \
                     false; RFC 9110 \u{a7}{section} requires a 412 for any method other than \
                     GET or HEAD, and the server answered {status}"
                ),
            ));
        }
        match state_moved(resp, &seen) {
            Some(Compared {
                kind,
                now,
                then,
                moved: true,
            }) => Some(ctx.by_server().report_with(
                &STATUS_412_MISSING,
                format!(
                    "{method} carried {field}: {value}, and {reason}, so the condition was \
                     false; the server answered {status} with {kind} {}, so the method was \
                     performed \u{2014} RFC 9110 \u{a7}{section} says an origin server MUST NOT \
                     perform it, and the 2xx it allows for a change already applied would have \
                     left the {kind} at {}",
                    crate::helpers::shown::shown_in_finding(&now),
                    crate::helpers::shown::shown_in_finding(&then)
                ),
            )),
            Some(Compared { moved: false, .. }) => None,
            None => Some(ctx.by_server().report_with(
                &STATUS_412_AMBIGUOUS,
                format!(
                    "{method} carried {field}: {value}, and {reason}, so the condition was \
                     false, and the server answered {status} with no validator: either the \
                     origin performed a method RFC 9110 \u{a7}{section} says it MUST NOT, or the \
                     change had already been applied and a 2xx was permitted \u{2014} nothing in \
                     the response says which"
                ),
            )),
        }
    }

    /// A `PUT` whose `If-None-Match: *` held, answered with a status § 9.3.4
    /// gives a representation that was modified.
    ///
    /// Asked only where no precondition was found false against the history:
    /// where the history shows a current representation the wildcard was
    /// false, and `412` was owed and has been reported. What is left is a
    /// condition the origin evaluated (§ 13.2.1) and found true, which says
    /// the target had no representation, and a `2xx` saying the `PUT` made
    /// one. An `If-Match` beside it that held would say a representation
    /// existed, so a request carrying one is not read.
    // cite(RFC 9110 § 9.3.4): "If the target resource does have a current representation and that representation is successfully modified in accordance with the state of the enclosed representation, then the origin server MUST send either a 200 (OK) or a 204 (No Content) response to indicate successful completion of the request."
    fn creation_was_answered_201(
        tx: &crate::http_transaction::HttpTransaction,
        resp: &lint_http_core::http_transaction::ResponseInfo,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        let headers = &tx.request.headers;
        if tx.request.method != "PUT"
            || !matches!(resp.status, 200 | 204)
            || headers.contains_key("if-match")
            || !is_wildcard(&listed_tags(headers, "if-none-match"))
        {
            return None;
        }
        let status = resp.status;
        Some(ctx.by_server().report_with(
            &STATUS_201_MISSING,
            format!(
                "PUT carried If-None-Match: *, which is true only where the target has no \
                 current representation, and the server performed it and answered {status}: \
                 the PUT created the representation, which RFC 9110 \u{a7}9.3.4 says MUST be \
                 answered 201 (Created), and {status} tells the client an existing one was \
                 replaced"
            ),
        ))
    }
}

/// The heuristic half of this rule, and the only entry it declares that no
/// sentence supports.
///
/// A precondition built from a validator this exchange never provided is a
/// stateful guess — legitimate explanations exist for every one of the four
/// situations it covers — so the entry names no section and defaults to `info`.
/// The rest of what this rule reports is a *status code* answering a false
/// precondition, which is the `status` subject's: the defect is that a `200`
/// was sent, and it is read out of two messages the way every entry there is.
static DECLARED: &[&ViolationDef] = &[
    &CONDITIONAL_VALIDATOR_MISSING,
    &STATUS_304_MISSING,
    &STATUS_412_MISSING,
    &STATUS_412_AMBIGUOUS,
    &STATUS_201_MISSING,
    &STATUS_304_UNSOLICITED,
    &STATUS_412_FORBIDDEN,
    &STATUS_412_UNSOLICITED,
];

impl RuleMeta for ConditionalRequestHandling {
    fn id(&self) -> &'static str {
        "conditional_request_handling"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Warn when a conditional request names a validator (ETag / Last-Modified) that no response for the same resource and client ever carried. **The question is about the value, not about the response that happened to arrive last**: a tag an earlier response handed out is accounted for however many validator-less responses have followed it, and a tag no response ever carried is unaccounted for however recently some *other* tag was sent. `If-None-Match: *` and `If-Match: *` are never reported *as an unaccounted validator* — `*` is an existence condition, names no validator, and is a legitimate thing for a client holding nothing to send.\n\n**And flag a conditional `GET` or `HEAD` whose condition was false and was answered with a `2xx` anyway** (RFC 9110 §13.1.2 and §13.1.3 owe a `304 (Not Modified)` there). The whole class, not only `200`: §13.2.2 evaluates both fields before `Range`, so a matching tag beside a range is owed a `304` and a `206` performed the method just as a `200` does, and a `2xx` nobody registered is a `200` to every recipient (§15). The condition is evaluated the way each section says: entity tags by the **weak** comparison §13.1.2 mandates, so `If-None-Match: W/\"abc\"` against an `ETag: \"abc\"` is a match and one `W/` added or dropped in a CDN does not make the check silent; a list is split on the commas between its members and not on the ones an `etagc` admits inside a tag; and `If-None-Match: *` is false against any `2xx` that carried a representation, whether or not that response also carried a validator.\n\n**And flag a `412` answering a `GET` or `HEAD` whose only precondition was `If-None-Match`.** RFC 9110 §15.5.13 defines `412` as a condition in the request's header fields evaluating false, so the status says that one did, and §13.1.2 answers a false `If-None-Match` with `304` on those two methods and `412` only on the rest. A request that also carried `If-Match`, `If-Unmodified-Since` or an extension's `If`-named field is not read, since those may produce a `412` of their own. A `412` to a request whose only precondition was an `If-Unmodified-Since` §13.1.4 has a recipient ignore (no `HTTP-date`, or more than one line) is flagged on any method, since an ignored field evaluates nothing and so cannot have been false. So is a `412` to `CONNECT`, `OPTIONS` or `TRACE` carrying any of this document's preconditions, which §13.2.1 has a server ignore on those methods.\n\n**And flag a `304` that answers anything but a conditional `GET` or `HEAD`.** RFC 9110 §15.4.5 defines the status as a conditional `GET` or `HEAD` whose condition evaluated false, so a `304` to a `POST`, `PUT`, `DELETE`, `PATCH`, `OPTIONS`, `TRACE` or `CONNECT` is an answer no precondition can produce there — §13.1.2 answers a false `If-None-Match` with `412` on every other method, and §13.1.3 has `If-Modified-Since` ignored on them — and a `304` to a `GET` or `HEAD` that carried neither `If-None-Match` nor `If-Modified-Since` tells the client to reuse a stored response its request never said it holds. So does one whose only precondition was an `If-Modified-Since` §13.1.3 has a recipient ignore: a value that is no `HTTP-date` (old Internet Explorer's `; length=` suffix among them), or the field on more than one line. A method no cited document defines is declined, since it may define conditional semantics of its own.\n\n**And flag a `PUT` carrying `If-None-Match: *` answered `200` or `204`.** The wildcard is false wherever the origin has a current representation (RFC 9110 §13.1.2), and the origin evaluates it before performing the method (§13.2.1), so a performed `PUT` found none and created one, which §9.3.4 says MUST be answered `201 (Created)`; `200` and `204` are the answers it gives a representation that was modified. Where the history shows a representation was current, the condition was false and the `412` is what is reported instead. A request also carrying `If-Match` is not read, and neither is a `202`, which has created nothing yet."
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **Two questions of two peers, which is why no presumption fits.**
    /// `validator_was_observed` reports a request built from a validator this
    /// exchange never handed out — the client's precondition, and the
    /// client's defect. The two `if_*_was_evaluated` checks report a `200`
    /// where the precondition the client sent evaluated false, which §13.1.2
    /// addresses to the origin server: there the request is the yardstick and
    /// the status line is the evidence.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_13_1,
            RFC_9110_13_1_1,
            RFC_9110_13_1_2,
            RFC_9110_13_1_3,
            RFC_9110_13_1_4,
            RFC_9110_13_2,
            RFC_9110_8_8_3,
            RFC_9110_8_8_2,
            RFC_9110_15_4_5,
            RFC_9110_15_5_13,
            RFC_9110_9_3_4,
        ]
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("— the tag the request names is the one the resource handed over"),
                snippet: "> GET /resource HTTP/1.1\n\n< 200 OK  HTTP/1.1\n< ETag: \"abc\"\n\n> GET /resource HTTP/1.1\n> If-None-Match: \"abc\"\n\n< 304 Not Modified  HTTP/1.1\n< ETag: \"abc\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— conditional request with no prior validator recorded"),
                snippet: "> GET /resource HTTP/1.1\n> If-None-Match: \"abc\"\n\n< 200 OK  HTTP/1.1\n< ETag: \"abc\"\n\n< (body)",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— client used conditional header without previously seeing an ETag/Last-Modified"),
                snippet: "> GET /resource HTTP/1.1\n> If-Modified-Since: Wed, 21 Oct 2015 07:28:00 GMT\n\n< 200 OK  HTTP/1.1\n< Last-Modified: Wed, 21 Oct 2015 07:28:00 GMT",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— the condition was not met, so the response owed is 304 and not a second copy"),
                snippet: "> GET /resource HTTP/1.1\n\n< 200 OK  HTTP/1.1\n< ETag: \"abc\"\n\n> GET /resource HTTP/1.1\n> If-None-Match: \"abc\"\n\n< 200 OK  HTTP/1.1\n< ETag: \"abc\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— the tag the client holds is not the one this 304 carries, so the condition was true and the client reuses a stale copy"),
                snippet: "> GET /resource HTTP/1.1\n\n< 200 OK  HTTP/1.1\n< ETag: \"abc\"\n\n> GET /resource HTTP/1.1\n> If-None-Match: \"abc\"\n\n< 304 Not Modified  HTTP/1.1\n< ETag: \"def\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— If-None-Match is evaluated before Range, so a matching tag is owed 304 and not part of a copy"),
                snippet: "> GET /resource HTTP/1.1\n\n< 200 OK  HTTP/1.1\n< ETag: \"abc\"\n\n> GET /resource HTTP/1.1\n> If-None-Match: \"abc\"\n> Range: bytes=0-1\n\n< 206 Partial Content  HTTP/1.1\n< ETag: \"abc\"\n< Content-Range: bytes 0-1/2",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— one weakness indicator apart is still a match under §13.1.2's weak comparison",
                ),
                snippet: "> GET /resource HTTP/1.1\n\n< 200 OK  HTTP/1.1\n< ETag: W/\"abc\"\n\n> GET /resource HTTP/1.1\n> If-None-Match: W/\"abc\"\n\n< 200 OK  HTTP/1.1\n< ETag: \"abc\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— `*` asks whether a representation is current, and this 200 is one",
                ),
                snippet: "> GET /resource HTTP/1.1\n\n< 200 OK  HTTP/1.1\n< ETag: \"abc\"\n\n> GET /resource HTTP/1.1\n> If-None-Match: *\n\n< 200 OK  HTTP/1.1\n< Content-Type: text/html",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some(
                    "— an unquoted tag echoed back is no entity tag, so no condition failed; the tag is the response's defect, not the 200",
                ),
                snippet: "> GET /resource HTTP/1.1\n\n< 200 OK  HTTP/1.1\n< ETag: 0x8DD2F82FA585D1E\n\n> GET /resource HTTP/1.1\n> If-None-Match: 0x8DD2F82FA585D1E\n\n< 200 OK  HTTP/1.1\n< ETag: 0x8DD2F82FA585D1E",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— the tag the PUT conditioned on was the current one, so the method was performed"),
                snippet: "> GET /doc HTTP/1.1\n\n< 200 OK  HTTP/1.1\n< ETag: \"v2\"\n\n> PUT /doc HTTP/1.1\n> If-Match: \"v2\"\n\n< 200 OK  HTTP/1.1\n< ETag: \"v3\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— the PUT conditioned on a tag the resource no longer had, and the tag moved anyway: the lost update went through"),
                snippet: "> GET /doc HTTP/1.1\n\n< 200 OK  HTTP/1.1\n< ETag: \"v2\"\n\n> PUT /doc HTTP/1.1\n> If-Match: \"v1\"\n\n< 200 OK  HTTP/1.1\n< ETag: \"v3\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a create-only PUT on a resource that already had a representation owes a 412"),
                snippet: "> GET /doc HTTP/1.1\n\n< 200 OK  HTTP/1.1\n< ETag: \"v2\"\n\n> PUT /doc HTTP/1.1\n> If-None-Match: *\n\n< 200 OK  HTTP/1.1\n< ETag: \"v2\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a false If-None-Match on a GET is answered 304; 412 is the answer for every other method"),
                snippet: "> GET /resource HTTP/1.1\n\n< 200 OK  HTTP/1.1\n< ETag: \"abc\"\n\n> GET /resource HTTP/1.1\n> If-None-Match: \"abc\"\n\n< 412 Precondition Failed  HTTP/1.1",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a false If-None-Match on a PUT is answered 412; 304 answers only a conditional GET or HEAD"),
                snippet: "> GET /doc HTTP/1.1\n\n< 200 OK  HTTP/1.1\n< ETag: \"v2\"\n\n> PUT /doc HTTP/1.1\n> If-None-Match: \"v2\"\n\n< 304 Not Modified  HTTP/1.1\n< ETag: \"v2\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a request that stated no precondition is not told to reuse what it never said it holds"),
                snippet: "> GET /resource HTTP/1.1\n\n< 200 OK  HTTP/1.1\n< ETag: \"abc\"\n\n> GET /resource HTTP/1.1\n\n< 304 Not Modified  HTTP/1.1\n< ETag: \"abc\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— the same false If-Match answered 204 with nothing to say whether the change had already been applied"),
                snippet: "> GET /doc HTTP/1.1\n\n< 200 OK  HTTP/1.1\n< ETag: \"v2\"\n\n> PUT /doc HTTP/1.1\n> If-Match: \"v1\"\n\n< 204 No Content  HTTP/1.1",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— a create-only PUT, answered as the creation its condition says it was"),
                snippet: "> PUT /new HTTP/1.1\n> If-None-Match: *\n\n< 201 Created  HTTP/1.1",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— the same PUT answered 204, which says a representation that was there was replaced"),
                snippet: "> PUT /new HTTP/1.1\n> If-None-Match: *\n\n< 204 No Content  HTTP/1.1",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— the tag the server just sent makes If-Match true; the 412 was read from the date beside it"),
                snippet: "> GET /resource HTTP/1.1\n\n< 200 OK  HTTP/1.1\n< ETag: \"abc\"\n\n> GET /resource HTTP/1.1\n> If-Match: \"abc\"\n> If-Unmodified-Since: Mon, 01 Jan 1990 00:00:00 GMT\n\n< 412 Precondition Failed  HTTP/1.1",
            },
        ]
    }
}

impl Rule for ConditionalRequestHandling {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let sent = Preconditions::of(&tx.request.headers);
        let ranged = if_range_validator(&tx.request.headers);
        // Asked before the early return below: a `304` to a request with no
        // precondition at all is one of the two shapes it reports.
        let unsolicited = self.not_modified_was_solicited(tx, &sent, ctx);
        if !sent.any() && ranged.is_none() {
            return Vec::from_iter(unsolicited);
        }
        // Two peers, two findings, and neither stands in for the other. The
        // client's precondition is judged against what this exchange handed
        // it; the origin's answer is judged against the precondition as sent,
        // whatever the client built it from. A tag no response for this
        // resource carried is the client's defect, and a `200` returned to
        // that same tag when the response's own `ETag` matches it is the
        // origin's — and answering the first used to end the reading before
        // the second was asked, so the server's finding existed only on
        // exchanges where the client had done nothing wrong.
        //
        // The client's reading asks only what could have reached it: an answer
        // to a request that left after this one handed it no tag. The origin's
        // asks the whole history, where a write still in flight is a reason
        // not to say what the resource's tag was.
        let mut out = Vec::new();
        out.extend(self.validator_was_observed(tx, &sent, ranged, &history.handed_to(tx), ctx));
        // The two `304` readings are exclusive by § 13.2.2, which evaluates
        // `If-Modified-Since` only where `If-None-Match` is absent.
        // The origin readings are exclusive: the two `304` ones by § 13.2.2,
        // which evaluates `If-Modified-Since` only where `If-None-Match` is
        // absent, the state-changing one by method, and the four `412` ones
        // by which precondition the request carried and on which method.
        out.extend(
            self.if_none_match_was_evaluated(tx, &sent, ctx)
                .or_else(|| self.if_modified_since_was_evaluated(tx, &sent, ctx))
                .or_else(|| self.precondition_on_state_change_was_evaluated(tx, history, ctx))
                .or_else(|| self.if_none_match_was_answered_412(tx, &sent, ctx))
                .or_else(|| self.if_match_was_answered_412(tx, &sent, history, ctx))
                .or_else(|| self.ignored_date_was_answered_412(tx, &sent, ctx))
                .or_else(|| self.ignored_method_was_answered_412(tx, &sent, ctx)),
        );
        out.extend(unsolicited);
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ConditionalRequestHandling;

#[cfg(test)]
mod tests {
    use super::*;

    use rstest::rstest;

    /// § 13.1.2 answers a false `If-None-Match` with `304` on `GET` and
    /// `HEAD`; a `412` there is reported only where nothing else in the
    /// request could have produced it.
    #[rstest]
    #[case("GET", vec![("if-none-match", "\"a\"")], 412, true)]
    #[case("HEAD", vec![("if-none-match", "*")], 412, true)]
    // Ignored beside If-None-Match, and a false If-Range is a 200.
    #[case("GET", vec![("if-none-match", "\"a\""), ("if-modified-since", "Sat, 26 Sep 2026 10:00:00 GMT"), ("range", "bytes=0-1"), ("if-range", "\"a\"")], 412, true)]
    #[case("GET", vec![("if-none-match", "\"a\""), ("if-match", "\"b\"")], 412, false)]
    #[case("GET", vec![("if-none-match", "\"a\""), ("if-unmodified-since", "Sat, 26 Sep 2026 10:00:00 GMT")], 412, false)]
    // An extension's precondition, in an order its own document defines.
    #[case("GET", vec![("if-none-match", "\"a\""), ("if", "(<urn:x> [\"a\"])")], 412, false)]
    #[case("GET", vec![("if-none-match", "\"a\""), ("if-schedule-tag-match", "\"s\"")], 412, false)]
    #[case("PUT", vec![("if-none-match", "\"a\"")], 412, false)]
    #[case("GET", vec![("if-none-match", "\"a\"")], 304, false)]
    #[case("GET", vec![("if-match", "\"a\"")], 412, false)]
    fn a_false_if_none_match_on_get_is_answered_304_not_412(
        #[case] method: &str,
        #[case] request: Vec<(&str, &str)>,
        #[case] status: u16,
        #[case] reported: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        tx.request.method = method.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&request);
        let all = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        );
        let found: Vec<_> = all
            .iter()
            .filter(|v| v.violation == "status_412_forbidden")
            .collect();
        assert_eq!(
            found.len(),
            usize::from(reported),
            "{method} {request:?} -> {status}: {all:?}"
        );
        if let Some(v) = found.first() {
            assert_eq!(v.party, Some(crate::lint::Party::Server));
            assert!(v.message.contains("If-None-Match: "), "{v:?}");
        }
    }

    /// § 15.4.5 names the exchange a `304` answers: a conditional `GET` or
    /// `HEAD`, conditional on one of the two fields whose false result is a
    /// `304`. Everything else draws the entry, with no history to consult.
    #[rstest]
    #[case("POST", vec![("if-none-match", "\"a\"")], 304, true)]
    #[case("PUT", vec![("if-none-match", "\"a\"")], 304, true)]
    #[case("DELETE", vec![], 304, true)]
    #[case("PATCH", vec![("if-modified-since", "Sat, 26 Sep 2026 10:00:00 GMT")], 304, true)]
    #[case("GET", vec![], 304, true)]
    // A false If-Match is a 412 on every method, so it solicits no 304.
    #[case("HEAD", vec![("if-match", "\"a\"")], 304, true)]
    #[case("GET", vec![("if-none-match", "\"a\"")], 304, false)]
    #[case("HEAD", vec![("if-modified-since", "Sat, 26 Sep 2026 10:00:00 GMT")], 304, false)]
    // An If-Modified-Since no recipient may read is ignored (§ 13.1.3), so it
    // leaves the request unconditional: no HTTP-date, old Internet Explorer's
    // `; length=` suffix, two field lines. An If-None-Match beside one still
    // makes the request conditional.
    #[case("GET", vec![("if-modified-since", "yesterday")], 304, true)]
    #[case("GET", vec![("if-modified-since", "Sat, 26 Sep 2026 10:00:00 GMT; length=10")], 304, true)]
    #[case("HEAD", vec![("if-modified-since", "Sat, 26 Sep 2026 10:00:00 GMT"), ("if-modified-since", "Sat, 26 Sep 2026 10:00:00 GMT")], 304, true)]
    #[case("GET", vec![("if-none-match", "\"a\""), ("if-modified-since", "yesterday")], 304, false)]
    #[case("GET", vec![], 200, false)]
    #[case("PUT", vec![("if-none-match", "\"a\"")], 412, false)]
    // A method no cited document defines may define its own conditional
    // semantics, and `get` is not GET.
    #[case("QUERY", vec![("if-none-match", "\"a\"")], 304, false)]
    #[case("get", vec![], 304, false)]
    fn a_304_answers_only_a_conditional_get_or_head(
        #[case] method: &str,
        #[case] request: Vec<(&str, &str)>,
        #[case] status: u16,
        #[case] reported: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        tx.request.method = method.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&request);
        let all = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        );
        let found: Vec<_> = all
            .iter()
            .filter(|v| v.violation == "status_304_unsolicited")
            .collect();
        assert_eq!(
            found.len(),
            usize::from(reported),
            "{method} {request:?} -> {status}: {all:?}"
        );
        if let Some(v) = found.first() {
            assert_eq!(v.party, Some(crate::lint::Party::Server));
            assert!(v.message.starts_with(method), "{v:?}");
        }
    }

    /// § 13.2.1 has a server ignore every precondition on `CONNECT`,
    /// `OPTIONS` and `TRACE`, so a `412` to one evaluated nothing. An
    /// extension's `If` field may define its own, and `options` is no method
    /// the section names.
    #[rstest]
    #[case::options_if_match("OPTIONS", vec![("if-match", "\"v0\"")], 412, true)]
    #[case::trace_if_none_match("TRACE", vec![("if-none-match", "*")], 412, true)]
    #[case::connect_if_unmodified_since("CONNECT", vec![("if-unmodified-since", "Mon, 01 Jan 1990 00:00:00 GMT")], 412, true)]
    #[case::two_preconditions("OPTIONS", vec![("if-match", "\"v0\""), ("if-modified-since", "Mon, 01 Jan 1990 00:00:00 GMT")], 412, true)]
    #[case::answered_200("OPTIONS", vec![("if-match", "\"v0\"")], 200, false)]
    #[case::no_precondition("OPTIONS", vec![], 412, false)]
    #[case::beside_an_extension("OPTIONS", vec![("if-match", "\"v0\""), ("if-schedule-tag-match", "\"a\"")], 412, false)]
    #[case::lowercase_method("options", vec![("if-match", "\"v0\"")], 412, false)]
    fn a_412_to_a_method_whose_preconditions_are_ignored(
        #[case] method: &str,
        #[case] request: Vec<(&str, &str)>,
        #[case] status: u16,
        #[case] reported: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        tx.request.method = method.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&request);
        let all = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        );
        let found: Vec<_> = all
            .iter()
            .filter(|v| v.violation == "status_412_unsolicited")
            .collect();
        assert_eq!(
            found.len(),
            usize::from(reported),
            "{method} {request:?} -> {status}: {all:?}"
        );
        if let Some(v) = found.first() {
            assert!(v.message.starts_with(method), "{v:?}");
            assert!(v.message.contains("\u{a7}13.2.1"), "{v:?}");
        }
    }

    /// A `412` says a condition evaluated false, and an `If-Unmodified-Since`
    /// § 13.1.4 has ignored evaluated nothing: no `HTTP-date`, or two lines,
    /// on any method. A readable date, an `If-Match` or `If-None-Match`
    /// beside it, or an extension's `If` field may be the false one.
    #[rstest]
    #[case::suffix_on_get("GET", vec![("if-unmodified-since", "Mon, 01 Jan 1990 00:00:00 GMT; length=10")], 412, true)]
    #[case::no_date_on_put("PUT", vec![("if-unmodified-since", "yesterday")], 412, true)]
    #[case::two_lines("DELETE", vec![("if-unmodified-since", "Mon, 01 Jan 1990 00:00:00 GMT"), ("if-unmodified-since", "Mon, 01 Jan 1990 00:00:00 GMT")], 412, true)]
    #[case::beside_a_modified_since("GET", vec![("if-unmodified-since", "yesterday"), ("if-modified-since", "Mon, 01 Jan 1990 00:00:00 GMT")], 412, true)]
    #[case::readable("GET", vec![("if-unmodified-since", "Mon, 01 Jan 1990 00:00:00 GMT")], 412, false)]
    #[case::beside_if_match("GET", vec![("if-unmodified-since", "yesterday"), ("if-match", "\"v0\"")], 412, false)]
    #[case::beside_if_none_match("PUT", vec![("if-unmodified-since", "yesterday"), ("if-none-match", "*")], 412, false)]
    #[case::beside_an_extension("PUT", vec![("if-unmodified-since", "yesterday"), ("if-schedule-tag-match", "\"a\"")], 412, false)]
    #[case::answered_200("GET", vec![("if-unmodified-since", "yesterday")], 200, false)]
    fn a_412_to_an_ignored_date_evaluated_nothing(
        #[case] method: &str,
        #[case] request: Vec<(&str, &str)>,
        #[case] status: u16,
        #[case] reported: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        tx.request.method = method.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&request);
        let all = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        );
        let found: Vec<_> = all
            .iter()
            .filter(|v| v.violation == "status_412_unsolicited")
            .collect();
        assert_eq!(
            found.len(),
            usize::from(reported),
            "{method} {request:?} -> {status}: {all:?}"
        );
        if let Some(v) = found.first() {
            assert_eq!(v.party, Some(crate::lint::Party::Server));
            assert!(v.message.starts_with(method), "{v:?}");
            assert!(v.message.contains("\u{a7}13.1.4"), "{v:?}");
        }
    }

    /// The cost names what the client holds: a date before a `;` names its
    /// copy, which the 304 read past the section; a value with no date, or the
    /// field on two lines, names none the server may read.
    #[rstest]
    #[case::length_suffix(&["Sat, 26 Sep 2026 10:00:00 GMT; length=10"], "read the date the value opens with")]
    #[case::no_date(&["yesterday"], "its request never said it holds")]
    #[case::junk_after_a_semicolon(&["soon; length=10"], "its request never said it holds")]
    #[case::two_lines(&["Sat, 26 Sep 2026 10:00:00 GMT", "Sat, 26 Sep 2026 10:00:00 GMT"], "on 2 field lines")]
    fn an_ignored_date_says_what_the_client_holds(#[case] lines: &[&str], #[case] says: &str) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(304, &[]);
        tx.request.method = "GET".to_string();
        let pairs: Vec<_> = lines.iter().map(|v| ("if-modified-since", *v)).collect();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&pairs);
        let all = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        );
        let found: Vec<_> = all
            .iter()
            .filter(|v| v.violation == "status_304_unsolicited")
            .collect();
        assert_eq!(found.len(), 1, "{all:?}");
        assert!(found[0].message.contains(says), "{}", found[0].message);
    }

    /// A precondition solicits a `304` only by being false, and the `304`'s own
    /// validator says whether it was: a stale tag, a list of them, and a date
    /// before the last modification were true. The declines are the `2xx`
    /// twin's -- a weak match across `W/`, `*`, a tag that is no entity-tag,
    /// no validator of the kind asked, an equal date -- and § 13.2.2's order,
    /// which reads `If-Modified-Since` only where `If-None-Match` is absent.
    #[rstest]
    #[case::stale_tag(&[("if-none-match", "\"v0\"")], &[("etag", "\"v1\"")], true)]
    #[case::stale_list(&[("if-none-match", "\"v0\", \"v2\"")], &[("etag", "\"v1\"")], true)]
    #[case::weak_stale_tag(&[("if-none-match", "W/\"v0\"")], &[("etag", "W/\"v1\"")], true)]
    #[case::modified_since(&[("if-modified-since", "Sat, 26 Sep 2026 10:00:00 GMT")], &[("last-modified", "Sun, 27 Sep 2026 10:00:00 GMT")], true)]
    #[case::weak_match(&[("if-none-match", "W/\"v1\"")], &[("etag", "\"v1\"")], false)]
    #[case::one_member_matches(&[("if-none-match", "\"v0\", \"v1\"")], &[("etag", "\"v1\"")], false)]
    #[case::star(&[("if-none-match", "*")], &[("etag", "\"v1\"")], false)]
    #[case::unquoted_member(&[("if-none-match", "v0")], &[("etag", "\"v1\"")], false)]
    #[case::unquoted_tag(&[("if-none-match", "\"v0\"")], &[("etag", "v1")], false)]
    #[case::no_tag(&[("if-none-match", "\"v0\"")], &[("last-modified", "Sun, 27 Sep 2026 10:00:00 GMT")], false)]
    #[case::equal_date(&[("if-modified-since", "Sun, 27 Sep 2026 10:00:00 GMT")], &[("last-modified", "Sun, 27 Sep 2026 10:00:00 GMT")], false)]
    #[case::no_date(&[("if-modified-since", "Sat, 26 Sep 2026 10:00:00 GMT")], &[("etag", "\"v1\"")], false)]
    #[case::none_match_governs(&[("if-none-match", "\"v1\""), ("if-modified-since", "Sat, 26 Sep 2026 10:00:00 GMT")], &[("etag", "\"v1\""), ("last-modified", "Sun, 27 Sep 2026 10:00:00 GMT")], false)]
    fn a_304_answers_only_a_condition_that_was_false(
        #[case] request: &[(&str, &str)],
        #[case] response: &[(&str, &str)],
        #[case] reported: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(304, response);
        tx.request.method = "GET".to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(request);
        let all = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        );
        let found: Vec<_> = all
            .iter()
            .filter(|v| v.violation == "status_304_unsolicited")
            .collect();
        assert_eq!(
            found.len(),
            usize::from(reported),
            "{request:?} -> 304 {response:?}: {all:?}"
        );
        // The sentence names the condition and the validator, as written.
        if let Some(v) = found.first() {
            assert_eq!(v.party, Some(crate::lint::Party::Server));
            for (_, value) in request.iter().chain(response) {
                assert!(v.message.contains(value), "{value} not in {:?}", v.message);
            }
        }
    }

    fn make_prev_with_headers(
        headers: &[(&str, &str)],
    ) -> crate::http_transaction::HttpTransaction {
        let mut prev = crate::test_helpers::make_test_transaction_with_response(200, headers);
        prev.request.method = "GET".to_string();
        prev
    }

    /// A response whose tag rides its trailer section, as § 8.8.3 allows for a
    /// tag generated while the content is sent.
    fn with_trailer_etag(
        mut tx: crate::http_transaction::HttpTransaction,
        tag: &str,
    ) -> crate::http_transaction::HttpTransaction {
        let resp = tx.response.as_mut().expect("a response");
        resp.trailers = Some(crate::test_helpers::make_headers_from_pairs(&[(
            "etag", tag,
        )]));
        tx
    }

    /// The client was handed a trailer tag, so a revalidation naming it names a
    /// validator it was given; a tag it was not handed is still reported, and
    /// the finding names the trailer tag as the most recent one.
    #[test]
    fn a_tag_handed_in_a_trailer_is_one_the_client_was_given() {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "conditional_request_handling",
        ]);
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            with_trailer_etag(make_prev_with_headers(&[("trailer", "ETag")]), "\"v1\""),
        ]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v1\"")]);
        let found =
            crate::test_helpers::run_rule_all(&ConditionalRequestHandling, &tx, &history, &cfg);
        assert!(
            found
                .iter()
                .all(|v| v.violation != "conditional_validator_missing"),
            "{found:?}"
        );

        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v2\"")]);
        let v = crate::test_helpers::run_rule(&ConditionalRequestHandling, &tx, &history, &cfg)
            .expect("a tag nobody was handed");
        assert_eq!(v.violation, "conditional_validator_missing");
        assert!(
            v.message.contains("the most recent ETag for it was \"v1\""),
            "{}",
            v.message
        );
    }

    /// The origin's answer is judged on its header section: a tag generated
    /// while the content was sent did not exist when the precondition before it
    /// was evaluated, so a 200 whose only tag is a matching trailer is not told
    /// it owed a 304.
    #[test]
    fn a_trailer_tag_is_not_the_origins_precondition() {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "conditional_request_handling",
        ]);
        let mut tx = with_trailer_etag(
            crate::test_helpers::make_test_transaction_with_response(200, &[("trailer", "ETag")]),
            "\"v1\"",
        );
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v1\"")]);
        let found = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(
            found.iter().all(|v| v.violation != "status_304_missing"),
            "{found:?}"
        );
    }

    /// `TransactionHistory` is newest-first and debug-asserts it, while the
    /// fixtures above stamp themselves at construction — so a two-entry history
    /// has to say which one is older rather than rely on the order it was
    /// written in.
    fn aged(
        mut tx: crate::http_transaction::HttpTransaction,
        seconds: i64,
    ) -> crate::http_transaction::HttpTransaction {
        tx.timestamp -= jiff::SignedDuration::from_secs(seconds);
        tx
    }

    /// Four situations, one entry, because the claim is the same in all four:
    /// the precondition names a validator this exchange cannot account for.
    /// Two of them are about what the proxy observed and two about what the
    /// server sent, and the message is where that difference belongs.
    #[test]
    fn every_unaccountable_validator_draws_one_id() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "conditional_request_handling",
        ]);

        // Nothing stored at all.
        let found = {
            let history = crate::transaction_history::TransactionHistory::empty();
            crate::test_helpers::run_rule(
                &ConditionalRequestHandling,
                &crate::test_helpers::recorded_after(tx.clone(), &history),
                &history,
                &cfg,
            )
        }
        .expect("a finding");
        assert_eq!(found.violation, "conditional_validator_missing");

        // A stored response that carried no ETag for the tag conditional to
        // have come from.
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            make_prev_with_headers(&[("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")]),
        ]);
        let found = crate::test_helpers::run_rule(
            &ConditionalRequestHandling,
            &crate::test_helpers::recorded_after(tx, &history),
            &history,
            &cfg,
        )
        .expect("a finding");
        assert_eq!(found.violation, "conditional_validator_missing");
    }

    /// A validator this exchange *did* provide is not one it never provided.
    ///
    /// The entry's claim is about the value, so one unrelated response between
    /// the store and the revalidation must not change the answer: an origin
    /// that emits a `503` — or anything else without a validator — leaves the
    /// client holding exactly the tag it was given, and it is still that tag.
    #[test]
    fn a_validator_an_earlier_response_carried_is_not_one_that_was_never_provided() {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "conditional_request_handling",
        ]);
        // Newest first: the blip, then the response that handed out the tag.
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            aged(make_prev_with_headers(&[("cache-control", "no-store")]), 1),
            aged(make_prev_with_headers(&[("etag", "\"v1\"")]), 2),
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v1\"")]);
        assert!(
            crate::test_helpers::run_rule(&ConditionalRequestHandling, &tx, &history, &cfg)
                .is_none(),
            "the exchange provided \"v1\"; a later response without an ETag does not unprovide it"
        );

        // The same shape on the date half of the entry.
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            aged(make_prev_with_headers(&[("cache-control", "no-store")]), 1),
            aged(
                make_prev_with_headers(&[("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")]),
                2,
            ),
        ]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "if-modified-since",
            "Wed, 21 Oct 2015 07:28:00 GMT",
        )]);
        assert!(
            crate::test_helpers::run_rule(&ConditionalRequestHandling, &tx, &history, &cfg)
                .is_none(),
            "the exchange provided that Last-Modified"
        );
    }

    /// The narrowing above turns on the value and on nothing else: a tag no
    /// response ever carried is still unaccountable, however many responses
    /// carried some other one.
    #[test]
    fn a_tag_no_response_carried_is_still_unaccountable() {
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            aged(make_prev_with_headers(&[("cache-control", "no-store")]), 1),
            aged(make_prev_with_headers(&[("etag", "\"v2\"")]), 2),
        ]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v1\"")]);
        let found = crate::test_helpers::run_rule(
            &ConditionalRequestHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        )
        .expect("a finding");
        assert_eq!(found.violation, "conditional_validator_missing");
    }

    /// The response that happened to arrive last does not decide it in the
    /// other direction either.
    ///
    /// A client conditioning on a tag nothing ever handed it is the case this
    /// entry exists for, and it stayed silent whenever the newest response
    /// carried some *other* `ETag` — the field was there, of the right kind,
    /// belonging to a different representation, and the positional test asked
    /// only whether the field was there.
    #[test]
    fn a_tag_no_response_carried_is_reported_even_when_the_newest_one_carried_another() {
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            make_prev_with_headers(&[("etag", "\"v2\"")]),
        ]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-match", "\"v1\"")]);
        let found = crate::test_helpers::run_rule(
            &ConditionalRequestHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        )
        .expect("a finding");
        assert_eq!(found.violation, "conditional_validator_missing");
    }

    /// Each sentence names the precondition as written and what the history
    /// carried beside it. The three used to be fixed strings, so a tag the
    /// client invented and a tag from a representation the proxy never saw
    /// read the same, and neither said which field or which tag.
    #[rstest]
    #[case::other_tag(
        vec![make_prev_with_headers(&[("etag", "\"v2\"")])],
        &[("if-match", "\"v1\"")],
        &["If-Match: \"v1\"", "the most recent ETag for it was \"v2\""],
    )]
    #[case::no_tag(
        vec![make_prev_with_headers(&[("content-type", "text/plain")])],
        &[("if-none-match", "\"v1\""), ("if-match", "*")],
        &["If-None-Match: \"v1\" names", "none of its responses carried an ETag"],
    )]
    #[case::other_date(
        vec![make_prev_with_headers(&[("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")])],
        &[("if-modified-since", "Tue, 20 Oct 2015 07:28:00 GMT")],
        &[
            "If-Modified-Since: Tue, 20 Oct 2015 07:28:00 GMT",
            "the most recent Last-Modified for it was Wed, 21 Oct 2015 07:28:00 GMT",
        ],
    )]
    #[case::no_history(
        vec![],
        &[("if-match", "\"field-probe\""), ("if-unmodified-since", "Tue, 20 Oct 2015 07:28:00 GMT")],
        &["If-Match: \"field-probe\"; If-Unmodified-Since: Tue, 20 Oct 2015 07:28:00 GMT conditions"],
    )]
    fn the_finding_names_the_precondition_and_what_was_carried(
        #[case] prev: Vec<crate::http_transaction::HttpTransaction>,
        #[case] sent: &[(&str, &str)],
        #[case] names: &[&str],
    ) {
        let history = crate::transaction_history::TransactionHistory::from_transactions(prev);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(sent);
        let found = crate::test_helpers::run_rule(
            &ConditionalRequestHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        )
        .expect("a finding");
        assert_eq!(found.violation, "conditional_validator_missing");
        for name in names {
            assert!(
                found.message.contains(name),
                "{name:?} not in {:?}",
                found.message
            );
        }
    }

    /// The message is a claim about the resource's history, so it has to be one
    /// the history bears out.
    ///
    /// "The previous response did not include an ETag" was true only of the one
    /// response it looked at, and false of the exchange: six earlier responses
    /// for the resource had carried tags, and the client's was still none of
    /// them.
    #[test]
    fn the_message_names_the_history_and_not_the_response_before_it() {
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            aged(make_prev_with_headers(&[("cache-control", "no-store")]), 1),
            aged(make_prev_with_headers(&[("etag", "\"v2\"")]), 2),
        ]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v1\"")]);
        let found = crate::test_helpers::run_rule(
            &ConditionalRequestHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        )
        .expect("a finding");
        assert!(
            found
                .message
                .contains("no response for this resource carried"),
            "the claim is about every response for the resource: {}",
            found.message
        );
    }

    /// `*` names no validator, so there is none this exchange failed to
    /// provide.
    ///
    /// An existence condition asks whether the origin holds any current
    /// representation. A client that has never been handed a tag may write it
    /// and be right, whatever the responses before it carried.
    #[rstest]
    #[case("if-none-match", "*")]
    #[case("if-match", "*")]
    #[case("if-none-match", " * ")]
    fn an_existence_condition_names_no_validator_to_be_missing(
        #[case] field: &str,
        #[case] value: &str,
    ) {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "conditional_request_handling",
        ]);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(field, value)]);

        for history in [
            crate::transaction_history::TransactionHistory::empty(),
            crate::transaction_history::TransactionHistory::from_transactions(vec![
                make_prev_with_headers(&[("cache-control", "no-store")]),
            ]),
        ] {
            assert!(
                crate::test_helpers::run_rule(
                    &ConditionalRequestHandling,
                    &crate::test_helpers::recorded_after(tx.clone(), &history),
                    &history,
                    &cfg
                )
                .is_none(),
                "`*` is an existence condition and names no validator"
            );
        }
    }

    /// A date field whose value is no date conditions on nothing, so it names
    /// no validator to be missing; one that is a date still does, in either
    /// field.
    #[rstest::rstest]
    #[case("if-unmodified-since", "yesterday", false)]
    #[case("if-modified-since", "", false)]
    #[case("if-unmodified-since", "Sat, 26 Sep 2026 09:00:00 UTC", false)]
    #[case("if-unmodified-since", "Fri, 26 Sep 2026 09:00:00 GMT", true)]
    #[case("if-unmodified-since", "Sat, 26 Sep 2026 09:00:00 GMT", true)]
    #[case("if-modified-since", "Saturday, 26-Sep-26 09:00:00 GMT", true)]
    fn an_unreadable_date_names_no_validator(
        #[case] field: &str,
        #[case] value: &str,
        #[case] reported: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(field, value)]);
        let found = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        );
        assert_eq!(
            found
                .iter()
                .any(|v| v.violation == "conditional_validator_missing"),
            reported,
            "{field}: {value:?}: {found:?}"
        );
    }

    /// An `If-Range` beside a `Range` names a validator as the preconditions
    /// do, and one no response for the resource carried is the same defect:
    /// the client could not have been handed it. Without a `Range` the field
    /// is ignored, and a value that is neither a tag nor a date names nothing.
    #[rstest]
    #[case::tag_nothing_recorded(vec![], &[("range", "bytes=10-"), ("if-range", "\"v1\"")], Some("If-Range: \"v1\" conditions on a validator, and no previous response"))]
    #[case::tag_another_recorded(vec![make_prev_with_headers(&[("etag", "\"v2\"")])], &[("range", "bytes=10-"), ("if-range", "\"v1\"")], Some("If-Range: \"v1\" names an entity-tag that no response for this resource carried; the most recent ETag for it was \"v2\""))]
    #[case::tag_handed(vec![make_prev_with_headers(&[("etag", "\"v1\"")])], &[("range", "bytes=10-"), ("if-range", "\"v1\"")], None)]
    #[case::date_nothing_recorded(vec![], &[("range", "bytes=10-"), ("if-range", "Wed, 21 Oct 2015 07:28:00 GMT")], Some("If-Range: Wed, 21 Oct 2015 07:28:00 GMT conditions on a validator"))]
    #[case::date_handed(vec![make_prev_with_headers(&[("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")])], &[("range", "bytes=10-"), ("if-range", "Wed, 21 Oct 2015 07:28:00 GMT")], None)]
    #[case::no_range(vec![], &[("if-range", "\"v1\"")], None)]
    #[case::neither_tag_nor_date(vec![], &[("range", "bytes=10-"), ("if-range", "v1")], None)]
    fn an_if_range_validator_is_one_the_client_was_handed(
        #[case] prev: Vec<crate::http_transaction::HttpTransaction>,
        #[case] request: &[(&str, &str)],
        #[case] expected: Option<&str>,
    ) {
        let history = crate::transaction_history::TransactionHistory::from_transactions(prev);
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(request);
        let found = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &tx,
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        );
        let missing: Vec<_> = found
            .iter()
            .filter(|v| v.violation == "conditional_validator_missing")
            .collect();
        match expected {
            None => assert!(missing.is_empty(), "{missing:?}"),
            Some(text) => {
                assert_eq!(missing.len(), 1, "{found:?}");
                assert!(missing[0].message.contains(text), "{}", missing[0].message);
            }
        }
    }

    #[test]
    fn conditional_request_without_previous_is_reported() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);

        let rule = ConditionalRequestHandling;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        );
        let message = v.expect("a finding").message;
        assert!(message.contains("no previous response for this resource was recorded"));
        // A client's own cache keeps a validator across runs, and a capture
        // that began after it was filled holds no response it came from: the
        // sentence names that, and does not say there is nowhere it could
        // have come from.
        assert!(
            message.contains("kept from before this capture began"),
            "{message}"
        );
        assert!(!message.contains("could have come from"), "{message}");
    }

    #[test]
    fn conditional_request_requires_matching_previous_validator() {
        let rule = ConditionalRequestHandling;

        // If-None-Match without previous ETag -> violation
        let mut tx1 = crate::test_helpers::make_test_transaction();
        tx1.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        let prev_empty = make_prev_with_headers(&[]);
        let v1 = {
            let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
                prev_empty.clone(),
            ]);
            crate::test_helpers::run_rule(
                &rule,
                &crate::test_helpers::recorded_after(tx1, &history),
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "conditional_request_handling",
                ]),
            )
        };
        assert!(v1.is_some());

        // If-Modified-Since without previous Last-Modified -> violation
        let mut tx2 = crate::test_helpers::make_test_transaction();
        tx2.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "if-modified-since",
            "Wed, 21 Oct 2015 07:28:00 GMT",
        )]);
        let v2 = {
            let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
                prev_empty.clone(),
            ]);
            crate::test_helpers::run_rule(
                &rule,
                &crate::test_helpers::recorded_after(tx2, &history),
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "conditional_request_handling",
                ]),
            )
        };
        assert!(v2.is_some());

        // If-Match without previous ETag -> violation
        let mut tx3 = crate::test_helpers::make_test_transaction();
        tx3.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-match", "\"a\"")]);
        let v3 = {
            let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
                prev_empty.clone(),
            ]);
            crate::test_helpers::run_rule(
                &rule,
                &crate::test_helpers::recorded_after(tx3, &history),
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "conditional_request_handling",
                ]),
            )
        };
        assert!(v3.is_some());

        // If-Unmodified-Since without previous Last-Modified -> violation
        let mut tx4 = crate::test_helpers::make_test_transaction();
        tx4.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "if-unmodified-since",
            "Wed, 21 Oct 2015 07:28:00 GMT",
        )]);
        let v4 = {
            let history =
                crate::transaction_history::TransactionHistory::from_transactions(vec![prev_empty]);
            crate::test_helpers::run_rule(
                &rule,
                &crate::test_helpers::recorded_after(tx4, &history),
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "conditional_request_handling",
                ]),
            )
        };
        assert!(v4.is_some());
    }

    #[test]
    fn conditional_request_with_prev_etag_or_lm_ok() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);

        // previous response with ETag
        let prev = make_prev_with_headers(&[("etag", "\"a\"")]);

        let rule = ConditionalRequestHandling;
        let v = {
            let history =
                crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
            crate::test_helpers::run_rule(
                &rule,
                &crate::test_helpers::recorded_after(tx, &history),
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "conditional_request_handling",
                ]),
            )
        };
        assert!(v.is_none());

        // time-based conditional with Last-Modified
        let mut tx2 = crate::test_helpers::make_test_transaction();
        tx2.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "if-modified-since",
            "Wed, 21 Oct 2015 07:28:00 GMT",
        )]);
        let prev2 = make_prev_with_headers(&[("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")]);
        let v2 = {
            let history =
                crate::transaction_history::TransactionHistory::from_transactions(vec![prev2]);
            crate::test_helpers::run_rule(
                &rule,
                &crate::test_helpers::recorded_after(tx2, &history),
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "conditional_request_handling",
                ]),
            )
        };
        assert!(v2.is_none());
    }

    /// The exchange the four cases below share: a `GET` conditioned on
    /// `inm`, answered `200` with `etag`, after a `200` that offered `etag` so
    /// the validator was one the client was given.
    fn conditional_get(inm: &str, etag: &[(&str, &str)]) -> Vec<crate::lint::Violation> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, etag);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", inm)]);
        tx.request.method = "GET".to_string();
        {
            let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
                make_prev_with_headers(etag),
            ]);
            crate::test_helpers::run_rule_all(
                &ConditionalRequestHandling,
                &crate::test_helpers::recorded_after(tx, &history),
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "conditional_request_handling",
                ]),
            )
        }
    }

    /// § 13.1.2 mandates the **weak** comparison, under which a `W/` on either
    /// side changes nothing — so all four spellings of one tag are one false
    /// condition and one `304` that was owed. The two mixed rows are the ones a
    /// byte-for-byte `==` could not see, and they are what a CDN adding or
    /// dropping the weakness indicator produces.
    #[rstest]
    #[case::both_strong("\"a\"", "\"a\"")]
    #[case::both_weak("W/\"a\"", "W/\"a\"")]
    #[case::weak_request_strong_response("W/\"a\"", "\"a\"")]
    #[case::strong_request_weak_response("\"a\"", "W/\"a\"")]
    fn a_weak_match_is_a_false_condition(#[case] inm: &str, #[case] etag: &str) {
        let found = conditional_get(inm, &[("etag", etag)]);
        assert_eq!(found.len(), 1, "{inm} against {etag}");
        assert_eq!(found[0].violation, "status_304_missing");
        assert!(
            found[0].message.contains("304"),
            "the finding names the status that was owed"
        );
    }

    /// A `412` to a `GET` whose `If-Match` is the tag the resource was last
    /// seen with is reported; the date beside it is named as ignored; a weak
    /// last tag, another tag, a `412` naming a new tag of its own, `*`, an
    /// `If-None-Match` beside, or a state-changing method are not read.
    #[rstest]
    #[case::tag_alone("GET", "\"a\"", "\"a\"", &[], &[], Some(false))]
    #[case::date_beside("GET", "\"a\"", "\"a\"", &[("if-unmodified-since", "Mon, 01 Jan 1990 00:00:00 GMT")], &[], Some(true))]
    #[case::head("HEAD", "\"a\"", "\"a\"", &[], &[], Some(false))]
    #[case::last_tag_weak("GET", "W/\"a\"", "W/\"a\"", &[], &[], None)]
    #[case::another_tag("GET", "\"b\"", "\"a\"", &[], &[], None)]
    #[case::wildcard("GET", "*", "\"a\"", &[], &[], None)]
    #[case::moved_says_the_412("GET", "\"a\"", "\"a\"", &[], &[("etag", "\"c\"")], None)]
    #[case::same_tag_on_the_412("GET", "\"a\"", "\"a\"", &[], &[("etag", "\"a\"")], Some(false))]
    #[case::none_match_beside("GET", "\"a\"", "\"a\"", &[("if-none-match", "\"a\"")], &[], None)]
    #[case::state_changing("PUT", "\"a\"", "\"a\"", &[], &[], None)]
    fn a_412_to_a_true_if_match_is_unsolicited(
        #[case] method: &str,
        #[case] if_match: &str,
        #[case] last: &str,
        #[case] beside: &[(&str, &str)],
        #[case] on_412: &[(&str, &str)],
        #[case] reported: Option<bool>,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(412, on_412);
        let mut pairs = vec![("if-match", if_match)];
        pairs.extend_from_slice(beside);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&pairs);
        tx.request.method = method.to_string();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            make_prev_with_headers(&[("etag", last)]),
        ]);
        let found = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &crate::test_helpers::recorded_after(tx, &history),
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        );
        let hit = found
            .iter()
            .find(|v| v.violation == "status_412_unsolicited");
        assert_eq!(hit.is_some(), reported.is_some(), "{found:?}");
        if let (Some(v), Some(named)) = (hit, reported) {
            assert_eq!(
                v.message.contains("ignore whenever If-Match is present"),
                named,
                "{}",
                v.message
            );
        }
    }

    /// A matching tag answered 200 beside an `If-Modified-Since` says the date
    /// was not the server's to read (nginx evaluates both); the same tag alone
    /// says nothing about a date.
    #[rstest]
    #[case::date_beside_the_tag(Some("Mon, 01 Jan 1990 00:00:00 GMT"), true)]
    #[case::tag_alone(None, false)]
    fn a_date_beside_a_matching_tag_is_named_as_ignored(
        #[case] since: Option<&str>,
        #[case] named: bool,
    ) {
        let mut tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("etag", "\"a\"")]);
        let mut pairs = vec![("if-none-match", "\"a\"")];
        if let Some(d) = since {
            pairs.push(("if-modified-since", d));
        }
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&pairs);
        tx.request.method = "GET".to_string();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            make_prev_with_headers(&[("etag", "\"a\"")]),
        ]);
        let found = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &crate::test_helpers::recorded_after(tx, &history),
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        );
        let hit = found
            .iter()
            .find(|v| v.violation == "status_304_missing")
            .expect("the matching tag answered 200 is reported");
        assert_eq!(
            hit.message
                .contains("ignore it whenever If-None-Match is present"),
            named,
            "{}",
            hit.message
        );
    }

    /// The other direction: a tag that is not this representation's leaves the
    /// condition true, and a `200` is the answer § 13.1.2 asks for. Such a
    /// request still draws `conditional_validator_missing` from the arm above,
    /// because the tag it names is one no response for this resource carried —
    /// so the assertion is about this entry rather than about silence.
    #[rstest]
    #[case::another_tag("\"b\"")]
    #[case::a_weak_form_of_another_tag("W/\"b\"")]
    fn a_tag_that_does_not_match_leaves_the_condition_true(#[case] inm: &str) {
        let found = conditional_get(inm, &[("etag", "\"a\"")]);
        assert!(
            !found.iter().any(|v| v.violation == "status_304_missing"),
            "{inm}: {:?}",
            found.iter().map(|v| &v.violation).collect::<Vec<_>>()
        );
    }

    /// A comma is an `etagc`, so a tag carrying one is a single member and the
    /// list is split on the commas *between* members. A reader that split on
    /// every comma made two tags out of one and matched neither.
    #[test]
    fn a_comma_inside_a_tag_does_not_split_the_list() {
        let found = conditional_get("\"a,b\"", &[("etag", "\"a,b\"")]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].violation, "status_304_missing");
    }

    /// A backslash is an `etagc` as well, and an opaque-tag has no escape, so
    /// the DQUOTE after one closes the tag and the comma after that separates.
    /// Read with quoted-string's escape, the list was one member naming no
    /// entity-tag: the condition was declined, the owed `304` went unreported,
    /// and `conditional_validator_missing` said the history carried none of it.
    #[test]
    fn a_tag_ending_in_a_backslash_ends_at_its_dquote() {
        let found = conditional_get("\"x\\\", \"a\"", &[("etag", "\"a\"")]);
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, ["status_304_missing"]);
    }

    /// `*` asks whether the origin holds a current representation, and a `200`
    /// to a `GET` is one whether or not it carries a validator — which is the
    /// shape the `*` form exists for and the one a check that demanded an
    /// `ETag` first could never reach.
    #[test]
    fn a_star_condition_is_false_against_a_200_with_no_validator() {
        let found = conditional_get("*", &[("content-type", "text/html")]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].violation, "status_304_missing");
    }

    /// The wildcard is the whole field value or it is not there. A list that
    /// holds a `*` member beside another, or twice, is neither of § 13.1.2's
    /// two values: its `*` is no entity-tag, and no comparison is defined over
    /// it. Read by membership, `"a", *` was the existence condition and owed a
    /// `304`, though the one tag it carries matches nothing.
    #[rstest]
    #[case::after_a_tag("\"a\", *")]
    #[case::before_a_tag("*, \"a\"")]
    #[case::twice("*, *")]
    fn a_star_beside_another_member_is_not_the_wildcard(#[case] inm: &str) {
        let found = conditional_get(inm, &[("etag", "\"v1\"")]);
        assert!(
            !found.iter().any(|v| v.violation == "status_304_missing"),
            "{inm}: {:?}",
            found.iter().map(|v| &v.violation).collect::<Vec<_>>()
        );
    }

    /// § 13.2.2 evaluates `If-None-Match` and `If-Modified-Since` before
    /// `Range`, so the method a false condition forbids is performed by any
    /// `2xx`: a `206` answering a matching tag beside a range, a `203`, and a
    /// `2xx` nobody registered. A `3xx` or a `4xx` is a response § 13.2.1 has
    /// the preconditions ignored for, so it says nothing either way.
    #[rstest]
    #[case::partial_content(206, "\"a\"", Some("206 with part of the representation"))]
    #[case::star_partial_content(206, "*", Some("206 with part of the representation"))]
    #[case::non_authoritative(203, "\"a\"", Some("answered 203 "))]
    #[case::unregistered_2xx(250, "\"a\"", Some("answered 250 "))]
    #[case::no_content(204, "\"a\"", Some("answered 204 "))]
    #[case::whole(200, "\"a\"", Some("200 with the whole representation"))]
    #[case::found(302, "\"a\"", None)]
    #[case::not_found(404, "\"a\"", None)]
    #[case::partial_content_other_tag(206, "\"b\"", None)]
    fn any_2xx_to_a_false_condition_performed_the_method(
        #[case] status: u16,
        #[case] inm: &str,
        #[case] said: Option<&str>,
    ) {
        let etag = [("etag", "\"a\"")];
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &etag);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("if-none-match", inm),
            ("range", "bytes=0-1"),
        ]);
        let found = {
            let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
                make_prev_with_headers(&etag),
            ]);
            crate::test_helpers::run_rule_all(
                &ConditionalRequestHandling,
                &crate::test_helpers::recorded_after(tx, &history),
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "conditional_request_handling",
                ]),
            )
        };
        let hit = found.iter().find(|v| v.violation == "status_304_missing");
        match said {
            Some(text) => {
                let hit = hit.unwrap_or_else(|| panic!("{status} {inm}: {found:?}"));
                assert!(hit.message.contains(text), "{}", hit.message);
            }
            None => assert!(hit.is_none(), "{status} {inm}: {hit:?}"),
        }
    }

    /// The date half, on the same class: a `206` whose `Last-Modified` is no
    /// later than `If-Modified-Since` was owed a `304` by § 13.1.3's SHOULD.
    #[rstest]
    #[case(206, true)]
    #[case(250, true)]
    #[case(200, true)]
    #[case(302, false)]
    fn any_2xx_to_an_unmodified_date_performed_the_method(
        #[case] status: u16,
        #[case] expected: bool,
    ) {
        let lm = [("last-modified", "Mon, 01 Sep 2025 00:00:00 GMT")];
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &lm);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("if-modified-since", "Mon, 01 Sep 2025 00:00:00 GMT"),
            ("range", "bytes=0-1"),
        ]);
        let found = {
            let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
                make_prev_with_headers(&lm),
            ]);
            crate::test_helpers::run_rule_all(
                &ConditionalRequestHandling,
                &crate::test_helpers::recorded_after(tx, &history),
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "conditional_request_handling",
                ]),
            )
        };
        let hit = found.iter().find(|v| v.violation == "status_304_missing");
        assert_eq!(hit.is_some(), expected, "{status}: {found:?}");
        if let Some(hit) = hit {
            assert!(
                hit.message
                    .contains("If-Modified-Since: Mon, 01 Sep 2025 00:00:00 GMT, and the response's Last-Modified: Mon, 01 Sep 2025 00:00:00 GMT"),
                "the finding names both dates it compared: {}",
                hit.message
            );
        }
    }

    /// An entity tag may carry `obs-text`, so the response's validator is read
    /// as the octets the origin wrote. A decode that refused them answered
    /// *this response offered no validator* about one that did.
    #[test]
    fn an_obs_text_octet_in_the_etag_is_still_a_validator() {
        use hyper::header::{HeaderName, HeaderValue};
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").headers.insert(
            HeaderName::from_static("etag"),
            HeaderValue::from_bytes(b"\"a\xe9\"").expect("obs-text is a legal field value"),
        );
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        tx.request.headers.insert(
            HeaderName::from_static("if-none-match"),
            HeaderValue::from_bytes(b"\"a\xe9\"").expect("obs-text is a legal field value"),
        );
        tx.request.method = "GET".to_string();

        let mut prev = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        prev.request.method = "GET".to_string();
        prev.response.as_mut().expect("a response").headers.insert(
            HeaderName::from_static("etag"),
            HeaderValue::from_bytes(b"\"a\xe9\"").expect("obs-text is a legal field value"),
        );

        let found = {
            let history =
                crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
            crate::test_helpers::run_rule_all(
                &ConditionalRequestHandling,
                &crate::test_helpers::recorded_after(tx.clone(), &history),
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "conditional_request_handling",
                ]),
            )
        };
        assert_eq!(
            found
                .iter()
                .filter(|v| v.violation == "status_304_missing")
                .count(),
            1
        );
    }

    #[test]
    fn inm_response_matching_etag_reports_violation_for_get() {
        let mut tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("etag", "\"a\"")]);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx.request.method = "GET".to_string();

        let prev = make_prev_with_headers(&[("etag", "\"a\"")]);

        let rule = ConditionalRequestHandling;
        // previous satisfies validator check
        let v = {
            let history =
                crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
            crate::test_helpers::run_rule(
                &rule,
                &crate::test_helpers::recorded_after(tx, &history),
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "conditional_request_handling",
                ]),
            )
        };
        assert!(v.is_some());
        let msg = v.unwrap().message;
        assert!(msg.contains("304"));
        assert!(msg.contains("§13.1.2"));
    }

    #[test]
    fn if_modified_since_response_matching_lm_reports_violation_for_get() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")],
        );
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "if-modified-since",
            "Wed, 21 Oct 2015 07:28:00 GMT",
        )]);
        tx.request.method = "GET".to_string();

        let prev = make_prev_with_headers(&[("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT")]);

        let rule = ConditionalRequestHandling;
        let v = {
            let history =
                crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
            crate::test_helpers::run_rule(
                &rule,
                &crate::test_helpers::recorded_after(tx, &history),
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "conditional_request_handling",
                ]),
            )
        };
        let v = v.expect("a finding");
        assert_eq!(v.violation, "status_304_missing");
        // The entry names two sections and governs by neither, so the message
        // carries the one it was read from.
        assert!(v.message.contains("\u{a7}13.1.3"), "{}", v.message);
    }

    #[test]
    fn ims_304_not_flagged_when_if_none_match_present() {
        // Both If-None-Match and If-Modified-Since present. Per RFC 9110 §13.2.2, only
        // If-None-Match is evaluated; its condition is TRUE here (response ETag "b" does not
        // match the request tag "a"), so the 200 is legal and the If-Modified-Since→304
        // check must NOT fire even though Last-Modified is not more recent than the IMS value.
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[
                ("etag", "\"b\""),
                ("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ],
        );
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("if-none-match", "\"a\""),
            ("if-modified-since", "Wed, 21 Oct 2015 07:28:00 GMT"),
        ]);
        tx.request.method = "GET".to_string();

        let prev = make_prev_with_headers(&[
            ("etag", "\"a\""),
            ("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT"),
        ]);

        let rule = ConditionalRequestHandling;
        let v = {
            let history =
                crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
            crate::test_helpers::run_rule(
                &rule,
                &crate::test_helpers::recorded_after(tx, &history),
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "conditional_request_handling",
                ]),
            )
        };
        assert!(
            v.is_none(),
            "IMS→304 must not fire when If-None-Match is present: {v:?}"
        );
    }

    #[test]
    fn if_none_match_non_matching_etag_is_ok() {
        let mut tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("etag", "\"b\"")]);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx.request.method = "GET".to_string();

        let prev = make_prev_with_headers(&[("etag", "\"a\"")]);

        let rule = ConditionalRequestHandling;
        // response ETag doesn't match request conditional -> allowed
        let v = {
            let history =
                crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
            crate::test_helpers::run_rule(
                &rule,
                &crate::test_helpers::recorded_after(tx, &history),
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "conditional_request_handling",
                ]),
            )
        };
        assert!(v.is_none());
    }

    /// A history of transactions none of which was answered holds no response,
    /// which is the same statement as an empty one — so it draws the same
    /// message. The stored request that went unanswered is not a response that
    /// withheld a validator.
    #[test]
    fn a_history_whose_transactions_were_never_answered_holds_no_response() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);

        // previous transaction exists but has no response
        let prev = crate::test_helpers::make_test_transaction();

        let rule = ConditionalRequestHandling;
        let v = {
            let history =
                crate::transaction_history::TransactionHistory::from_transactions(vec![prev]);
            crate::test_helpers::run_rule(
                &rule,
                &crate::test_helpers::recorded_after(tx, &history),
                &history,
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "conditional_request_handling",
                ]),
            )
        };
        assert!(v
            .expect("a finding")
            .message
            .contains("no previous response for this resource was recorded"));
    }

    /// The client's finding does not stand in for the origin's. A tag no
    /// response for this resource handed out is the client's defect, and a
    /// `200` whose own `ETag` matches that same tag is the origin's; one
    /// exchange can carry both, and reporting the first used to end the
    /// reading before the second was asked.
    #[test]
    fn the_clients_invented_tag_does_not_hide_the_origins_missing_304() {
        let mut tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("etag", "\"a\"")]);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"a\"")]);
        tx.request.method = "GET".to_string();
        let history = crate::transaction_history::TransactionHistory::from_transactions(vec![
            make_prev_with_headers(&[("etag", "\"v2\"")]),
        ]);
        let ids: Vec<String> = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &crate::test_helpers::recorded_after(tx, &history),
            &history,
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(
            ids,
            vec!["conditional_validator_missing", "status_304_missing"],
            "both peers erred on this exchange, and both are reported"
        );
    }

    /// One earlier response for the resource, then the request under test;
    /// what comes back is every id the exchange drew, in order.
    fn story(
        prev: &[(&str, &str)],
        prev_method: &str,
        prev_status: u16,
        method: &str,
        req: &[(&str, &str)],
        status: u16,
        resp: &[(&str, &str)],
    ) -> Vec<String> {
        let mut earlier =
            crate::test_helpers::make_test_transaction_with_response(prev_status, prev);
        earlier.request.method = prev_method.to_string();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, resp);
        tx.request.method = method.to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(req);
        crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![aged(
                earlier, 1,
            )]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect()
    }

    const LM: &str = "Wed, 21 Oct 2015 07:28:00 GMT";
    const EARLIER: &str = "Tue, 20 Oct 2015 07:28:00 GMT";
    const LATER: &str = "Thu, 22 Oct 2015 07:28:00 GMT";

    /// A false precondition on a state-changing request, and what the answer
    /// showed. The tag moving is the method performed; the tag holding is the
    /// change § 13.1.1 lets a `2xx` acknowledge; no tag at all is the
    /// ambiguity; and a false `If-None-Match` needs no such evidence.
    #[rstest]
    #[case::if_match_tag_moved("PUT", &[("if-match", "\"v1\"")], 200, &[("etag", "\"v3\"")], Some("status_412_missing"))]
    #[case::if_match_answered_created("POST", &[("if-match", "\"v1\"")], 201, &[("etag", "\"v3\"")], Some("status_412_missing"))]
    #[case::if_match_no_validator("PUT", &[("if-match", "\"v1\"")], 204, &[], Some("status_412_ambiguous"))]
    #[case::if_match_tag_held("PUT", &[("if-match", "\"v1\"")], 200, &[("etag", "\"v2\"")], None)]
    #[case::if_match_true("PUT", &[("if-match", "\"v2\"")], 200, &[("etag", "\"v3\"")], None)]
    #[case::if_match_true_among_several("PUT", &[("if-match", "\"v1\", \"v2\"")], 200, &[("etag", "\"v3\"")], None)]
    #[case::if_match_answered_412("PUT", &[("if-match", "\"v1\"")], 412, &[], None)]
    #[case::if_match_star_is_not_a_validator("PUT", &[("if-match", "*")], 200, &[("etag", "\"v3\"")], None)]
    #[case::if_match_on_get_is_a_caches_to_ignore("GET", &[("if-match", "\"v1\"")], 200, &[("etag", "\"v2\"")], None)]
    #[case::options_ignores_preconditions("OPTIONS", &[("if-match", "\"v1\"")], 200, &[], None)]
    #[case::if_none_match_star_on_a_current_representation("PUT", &[("if-none-match", "*")], 200, &[("etag", "\"v2\"")], Some("status_412_missing"))]
    // `*` beside a tag is a list whose `*` is no entity-tag, not the existence
    // condition: neither evaluation is defined over it.
    #[case::if_none_match_star_beside_a_tag_is_no_wildcard("PUT", &[("if-none-match", "\"v1\", *")], 200, &[("etag", "\"v3\"")], None)]
    #[case::if_match_star_beside_a_tag_is_no_wildcard("PUT", &[("if-match", "\"v1\", *")], 200, &[("etag", "\"v3\"")], None)]
    #[case::if_none_match_matching_weakly("PUT", &[("if-none-match", "W/\"v2\"")], 204, &[], Some("status_412_missing"))]
    #[case::if_none_match_true("PUT", &[("if-none-match", "\"v1\"")], 200, &[("etag", "\"v3\"")], None)]
    #[case::if_match_true_then_if_none_match_false("PUT", &[("if-match", "\"v2\""), ("if-none-match", "\"v2\"")], 200, &[], Some("status_412_missing"))]
    #[case::if_unmodified_since_displaced_by_if_match("PUT", &[("if-match", "\"v2\""), ("if-unmodified-since", EARLIER)], 200, &[("etag", "\"v3\"")], None)]
    // The method token is case-sensitive, so neither of the two silences above
    // is earned by a method spelled in another case: `Get` is not one of the
    // two § 13.1.2 answers with a `304`, and `Options` is not one of the three
    // § 13.2.1 has a server ignore preconditions on. Both are state-changing by
    // exclusion, and a false precondition on them owes a `412`.
    #[case::get_in_another_case_is_not_get("Get", &[("if-match", "\"v1\"")], 200, &[("etag", "\"v3\"")], Some("status_412_missing"))]
    #[case::options_in_another_case_ignores_nothing("Options", &[("if-match", "\"v1\"")], 200, &[("etag", "\"v3\"")], Some("status_412_missing"))]
    #[case::connect_in_another_case_ignores_nothing("Connect", &[("if-match", "\"v1\"")], 200, &[("etag", "\"v3\"")], Some("status_412_missing"))]
    fn a_false_precondition_on_a_state_changing_request(
        #[case] method: &str,
        #[case] req: &[(&str, &str)],
        #[case] status: u16,
        #[case] resp: &[(&str, &str)],
        #[case] expected: Option<&str>,
    ) {
        let ids = story(
            &[("etag", "\"v2\""), ("last-modified", LM)],
            "GET",
            200,
            method,
            req,
            status,
            resp,
        );
        let drawn: Vec<&str> = ids
            .iter()
            .map(String::as_str)
            .filter(|id| id.starts_with("status_412_"))
            .collect();
        assert_eq!(drawn, Vec::from_iter(expected), "{ids:?}");
    }

    /// A `PUT` whose `If-None-Match: *` the origin performed created its
    /// target: no history is needed for that, only the condition and the
    /// `2xx`. The `201` is the answer; `200` and `204` are the answers for a
    /// representation that was there. A history showing one current makes the
    /// condition false, which is the `412`'s finding and not this one's.
    #[rstest]
    #[case::answered_204(&[("if-none-match", "*")], 204, Some("status_201_missing"))]
    #[case::answered_200(&[("if-none-match", "*")], 200, Some("status_201_missing"))]
    #[case::answered_201(&[("if-none-match", "*")], 201, None)]
    #[case::accepted_not_yet_created(&[("if-none-match", "*")], 202, None)]
    #[case::refused(&[("if-none-match", "*")], 412, None)]
    #[case::a_list_holding_a_star_is_no_wildcard(&[("if-none-match", "\"a\", *")], 204, None)]
    #[case::if_match_beside_it_says_one_existed(&[("if-none-match", "*"), ("if-match", "\"v1\"")], 204, None)]
    #[case::no_precondition(&[], 204, None)]
    fn a_create_only_put_is_answered_201(
        #[case] req: &[(&str, &str)],
        #[case] status: u16,
        #[case] expected: Option<&str>,
    ) {
        // The earlier exchange is a 404, which describes no representation:
        // the history shows none current, so the request and its answer decide.
        let ids = story(&[], "GET", 404, "PUT", req, status, &[]);
        let drawn: Vec<&str> = ids
            .iter()
            .map(String::as_str)
            .filter(|id| id.starts_with("status_"))
            .collect();
        assert_eq!(drawn, Vec::from_iter(expected), "{ids:?}");
    }

    /// With a current representation in the history the wildcard was false:
    /// the `412` is reported, and the `201` is not, since nothing was created.
    #[test]
    fn a_create_only_put_on_a_current_representation_owes_the_412_not_the_201() {
        let ids = story(
            &[("etag", "\"v2\"")],
            "GET",
            200,
            "PUT",
            &[("if-none-match", "*")],
            204,
            &[],
        );
        assert!(ids.iter().any(|id| id == "status_412_missing"), "{ids:?}");
        assert!(!ids.iter().any(|id| id == "status_201_missing"), "{ids:?}");
    }

    /// A `GET` handed out `"v1"`, a response came between, and a `PUT` named a
    /// tag in `If-Match` and was answered `204` with a tag of its own. What came
    /// between decides the tag the condition met. A write's own `2xx` names the
    /// new one where it carries it and the representation is the target's; a
    /// `201` for a resource `Location` puts elsewhere, a write answered with no
    /// tag or a `3xx`, and a `412` leave it unknown, so nothing is evaluated;
    /// an error to a write and a `GET` without a tag change nothing, and
    /// `"v1"` stands.
    #[rstest]
    #[case::retry_naming_the_tag_a_412_handed_back("PUT", 412, &[("etag", "\"v2\"")], "\"v2\"", None)]
    #[case::after_a_412_with_no_tag("PUT", 412, &[], "\"v0\"", None)]
    #[case::after_a_201_for_a_resource_elsewhere("POST", 201, &[("location", "/r/7"), ("etag", "\"i7\"")], "\"v1\"", None)]
    #[case::after_a_201_for_one_on_another_host("PUT", 201, &[("location", "http://elsewhere/"), ("etag", "\"v2\"")], "\"v1\"", None)]
    #[case::after_a_write_answered_with_no_tag("PUT", 204, &[], "\"v0\"", None)]
    #[case::after_a_303("POST", 303, &[("location", "/done")], "\"v0\"", None)]
    #[case::after_a_201_with_no_location("PUT", 201, &[("etag", "\"v2\"")], "\"v1\"", Some("status_412_missing"))]
    #[case::after_a_201_whose_location_is_the_target("PUT", 201, &[("location", "/"), ("etag", "\"v2\"")], "\"v1\"", Some("status_412_missing"))]
    #[case::after_a_201_whose_location_writes_the_targets_default_port("PUT", 201, &[("location", "HTTP://Example:80/"), ("etag", "\"v2\"")], "\"v1\"", Some("status_412_missing"))]
    #[case::after_a_write_whose_answer_named_the_new_tag("PUT", 204, &[("etag", "\"v2\"")], "\"v1\"", Some("status_412_missing"))]
    #[case::after_a_write_that_failed("PUT", 500, &[], "\"v0\"", Some("status_412_missing"))]
    #[case::after_a_get_with_no_tag("GET", 200, &[], "\"v0\"", Some("status_412_missing"))]
    fn what_came_between_decides_the_tag_a_write_condition_meets(
        #[case] between_method: &str,
        #[case] between_status: u16,
        #[case] between: &[(&str, &str)],
        #[case] if_match: &str,
        #[case] expected: Option<&str>,
    ) {
        let first = make_prev_with_headers(&[("etag", "\"v1\"")]);
        let mut write =
            crate::test_helpers::make_test_transaction_with_response(between_status, between);
        write.request.method = between_method.to_string();
        let mut tx =
            crate::test_helpers::make_test_transaction_with_response(204, &[("etag", "\"v9\"")]);
        tx.request.method = "PUT".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-match", if_match)]);
        let drawn: Vec<String> = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![
                aged(write, 1),
                aged(first, 2),
            ]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .filter(|id| id.starts_with("status_412_"))
        .collect();
        assert_eq!(drawn, Vec::from_iter(expected.map(String::from)));
    }

    /// The same story with the exchange between sent by another client. Its
    /// write is what the resource is now, whoever sent it: a tag it was
    /// answered with is the one the condition meets, a `412` leaves the tag
    /// unknown, and a `DELETE` leaves nothing current for a create-only
    /// `If-None-Match: *`. Its read is not: another client's `GET` may have
    /// selected another variant, so `"v1"`, which this client was sent,
    /// stands.
    #[rstest]
    #[case::naming_the_tag_its_write_returned("PUT", 204, &[("etag", "\"v2\"")], ("if-match", "\"v2\""), None)]
    #[case::naming_the_tag_its_write_replaced("PUT", 204, &[("etag", "\"v2\"")], ("if-match", "\"v1\""), Some("status_412_missing"))]
    #[case::after_its_412("PUT", 412, &[("etag", "\"v2\"")], ("if-match", "\"v0\""), None)]
    #[case::create_only_after_its_delete("DELETE", 204, &[], ("if-none-match", "*"), None)]
    #[case::naming_the_tag_this_client_was_sent("GET", 200, &[("etag", "\"v9\"")], ("if-match", "\"v1\""), None)]
    #[case::naming_the_tag_its_get_was_sent("GET", 200, &[("etag", "\"v9\"")], ("if-match", "\"v9\""), Some("status_412_missing"))]
    #[case::create_only_after_its_404("GET", 404, &[], ("if-none-match", "*"), Some("status_412_missing"))]
    fn another_clients_write_decides_the_state_and_its_read_does_not(
        #[case] between_method: &str,
        #[case] between_status: u16,
        #[case] between: &[(&str, &str)],
        #[case] precondition: (&str, &str),
        #[case] expected: Option<&str>,
    ) {
        let first = make_prev_with_headers(&[("etag", "\"v1\"")]);
        let mut theirs =
            crate::test_helpers::make_test_transaction_with_response(between_status, between);
        theirs.request.method = between_method.to_string();
        theirs.client = crate::state::ClientIdentifier::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7)),
            "another-agent".to_string(),
        );
        let mut tx =
            crate::test_helpers::make_test_transaction_with_response(204, &[("etag", "\"v3\"")]);
        tx.request.method = "PUT".to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[precondition]);
        let drawn: Vec<String> = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![
                aged(theirs, 1),
                aged(first, 2),
            ]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .filter(|id| id.starts_with("status_412_"))
        .collect();
        assert_eq!(drawn, Vec::from_iter(expected.map(String::from)));
    }

    /// `LastSeen` can read another client's write only where the engine hands
    /// the rule every client's exchanges; registered for one client's, every
    /// hand-built history above passes and the proxy never sees the write.
    #[test]
    fn the_history_holds_every_clients_exchanges() {
        assert_eq!(
            crate::rules::query_type_for(ConditionalRequestHandling.id()),
            Some(crate::queries::QueryType::ByResourceAll)
        );
    }

    /// A tag another client was sent is not one this client was handed, so a
    /// precondition naming it still names a validator no response to this
    /// client carried; and a history holding only another client's exchanges
    /// holds nothing this client was sent.
    #[rstest]
    #[case::beside_this_clients_own(true)]
    #[case::alone(false)]
    fn a_tag_another_client_was_sent_is_not_one_this_client_was_handed(#[case] own: bool) {
        let mut theirs =
            crate::test_helpers::make_test_transaction_with_response(200, &[("etag", "\"v9\"")]);
        theirs.client = crate::state::ClientIdentifier::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7)),
            "another-agent".to_string(),
        );
        let mut entries = vec![aged(theirs, 1)];
        if own {
            entries.push(aged(make_prev_with_headers(&[("etag", "\"v1\"")]), 2));
        }
        let mut tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("etag", "\"v1\"")]);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"v9\"")]);
        let found = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(entries),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        );
        let missing: Vec<&str> = found
            .iter()
            .filter(|v| v.violation == "conditional_validator_missing")
            .map(|v| v.message.as_str())
            .collect();
        assert_eq!(missing.len(), 1, "{missing:?}");
        let expected = if own {
            "\"v1\""
        } else {
            "no previous response"
        };
        assert!(missing[0].contains(expected), "{}", missing[0]);
    }

    /// A `201` whose `Location` names another resource handed out that
    /// resource's tag, so a conditional request for the target naming it names
    /// a tag no response for the target carried; one for the target itself, or
    /// with no `Location`, handed out the target's.
    #[rstest]
    #[case::created_elsewhere(&[("location", "/r/7"), ("etag", "\"i7\"")], true)]
    #[case::created_at_the_target(&[("location", "/"), ("etag", "\"i7\"")], false)]
    #[case::created_with_no_location(&[("etag", "\"i7\"")], false)]
    fn a_tag_a_201_handed_out_for_another_resource_is_not_the_targets(
        #[case] created: &[(&str, &str)],
        #[case] reported: bool,
    ) {
        let first = make_prev_with_headers(&[("etag", "\"v1\"")]);
        let mut post = crate::test_helpers::make_test_transaction_with_response(201, created);
        post.request.method = "POST".to_string();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-none-match", "\"i7\"")]);
        let found = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![
                aged(post, 1),
                aged(first, 2),
            ]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        );
        let missing: Vec<&str> = found
            .iter()
            .filter(|v| v.violation == "conditional_validator_missing")
            .map(|v| v.message.as_str())
            .collect();
        assert_eq!(missing.len(), usize::from(reported), "{missing:?}");
        if reported {
            assert!(missing[0].contains("\"v1\""), "{}", missing[0]);
        }
    }

    /// § 8.8.3.2 compares `opaque-tag`s, so a value with no DQUOTE, on the
    /// request or as the tag the resource was seen with, is a condition with
    /// no outcome, and no answer to it failed one. Each row has its quoted
    /// control, which is the same exchange with a condition that did fail.
    #[rstest]
    #[case::inm_echoing_an_unquoted_tag(&[("etag", "v2")], &[("if-none-match", "v2")], None)]
    #[case::inm_echoing_the_tag_quoted(&[("etag", "\"v2\"")], &[("if-none-match", "\"v2\"")], Some("status_412_missing"))]
    #[case::if_match_written_unquoted(&[("etag", "\"v2\"")], &[("if-match", "v1")], None)]
    #[case::if_match_against_an_unquoted_tag(&[("etag", "v2")], &[("if-match", "\"v1\"")], None)]
    #[case::if_match_both_quoted(&[("etag", "\"v2\"")], &[("if-match", "\"v1\"")], Some("status_412_missing"))]
    #[case::if_match_one_member_unquoted(&[("etag", "\"v2\"")], &[("if-match", "\"v1\", v0")], None)]
    fn a_value_that_is_no_entity_tag_fails_no_precondition(
        #[case] seen: &[(&str, &str)],
        #[case] req: &[(&str, &str)],
        #[case] expected: Option<&str>,
    ) {
        let ids = story(seen, "GET", 200, "PUT", req, 200, &[("etag", "\"v3\"")]);
        let drawn: Vec<&str> = ids
            .iter()
            .map(String::as_str)
            .filter(|id| id.starts_with("status_412_"))
            .collect();
        assert_eq!(drawn, Vec::from_iter(expected), "{ids:?}");
    }

    /// An `obs-text` octet is an `etagc`, so a tag whose *second* octet is one
    /// is compared like any other: read one `char` per octet, it puts byte
    /// index 2 inside a character, and the weakness test sliced there. Each
    /// side is held once, and the matching row is the control.
    #[rstest]
    #[case::the_stored_tag(b"\"\x80v2\"", b"\"v1\"", Some("status_412_missing"))]
    #[case::the_listed_tag(b"\"v2\"", b"\"\x80v1\"", Some("status_412_missing"))]
    #[case::both_the_same_tag(b"\"\x80v2\"", b"\"\x80v2\"", None)]
    fn an_obs_text_second_octet_is_compared_not_sliced(
        #[case] seen: &[u8],
        #[case] listed: &[u8],
        #[case] expected: Option<&str>,
    ) {
        use hyper::header::{HeaderName, HeaderValue};
        let tag = |octets: &[u8]| {
            HeaderValue::from_bytes(octets).expect("obs-text is a legal field value")
        };
        let mut earlier = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        earlier.request.method = "GET".to_string();
        earlier
            .response
            .as_mut()
            .expect("a response")
            .headers
            .insert(HeaderName::from_static("etag"), tag(seen));
        let mut tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("etag", "\"v3\"")]);
        tx.request.method = "PUT".to_string();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[]);
        tx.request
            .headers
            .insert(HeaderName::from_static("if-match"), tag(listed));
        let ids: Vec<String> = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![aged(
                earlier, 1,
            )]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        let drawn: Vec<&str> = ids
            .iter()
            .map(String::as_str)
            .filter(|id| id.starts_with("status_412_"))
            .collect();
        assert_eq!(drawn, Vec::from_iter(expected), "{ids:?}");
    }

    /// A stored `Last-Modified` with an octet after its date, read by both
    /// comparisons that take it from the history. Every octet answers alike:
    /// a second `str::trim` took %xA0 and %x85 off and kept %xA4.
    ///
    /// The client's `If-Modified-Since` names the date the server's malformed
    /// value carries, and is not reported for naming a date no response
    /// carried. A false `If-Match` answered `200` with the date written cleanly
    /// is the server's own two values differing, so the validator moved and
    /// the method was performed.
    #[rstest]
    #[case::nbsp(b"Sat, 26 Sep 2026 09:00:00 GMT\xa0")]
    #[case::next_line(b"Sat, 26 Sep 2026 09:00:00 GMT\x85")]
    #[case::currency(b"Sat, 26 Sep 2026 09:00:00 GMT\xa4")]
    fn a_stored_last_modified_that_is_no_date_answers_alike_for_every_octet(#[case] stored: &[u8]) {
        use hyper::header::{HeaderName, HeaderValue};
        const DATE: &str = "Sat, 26 Sep 2026 09:00:00 GMT";
        let earlier = |etag: Option<&str>| {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
            tx.request.method = "GET".to_string();
            let headers = &mut tx.response.as_mut().expect("a response").headers;
            *headers = crate::test_helpers::make_headers_from_pairs(&[]);
            headers.insert(
                HeaderName::from_static("last-modified"),
                HeaderValue::from_bytes(stored).expect("obs-text is a legal field value"),
            );
            if let Some(tag) = etag {
                headers.insert(
                    HeaderName::from_static("etag"),
                    HeaderValue::from_str(tag).expect("a tag"),
                );
            }
            tx
        };
        let run = |earlier: crate::http_transaction::HttpTransaction,
                   tx: crate::http_transaction::HttpTransaction| {
            crate::test_helpers::run_rule_all(
                &ConditionalRequestHandling,
                &tx,
                &crate::transaction_history::TransactionHistory::from_transactions(vec![aged(
                    earlier, 1,
                )]),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "conditional_request_handling",
                ]),
            )
            .into_iter()
            .map(|v| v.violation)
            .collect::<Vec<_>>()
        };

        let mut revalidation = crate::test_helpers::make_test_transaction_with_response(304, &[]);
        revalidation.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-modified-since", DATE)]);
        let ids = run(earlier(None), revalidation);
        assert!(
            !ids.iter().any(|id| id == "conditional_validator_missing"),
            "{ids:?}"
        );

        let mut put = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("last-modified", DATE)],
        );
        put.request.method = "PUT".to_string();
        put.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-match", "\"b\"")]);
        let ids = run(earlier(Some("\"a\"")), put);
        assert!(ids.iter().any(|id| id == "status_412_missing"), "{ids:?}");
    }

    /// The `304` side of the same reading. api.nuget.org hands out
    /// `0x8DD2F82FA585D1E` unquoted and answers the revalidation with `200`,
    /// which is what an evaluator that finds no entity tag in the field does;
    /// the tag is `etag_syntax`'s finding on that response.
    #[rstest]
    #[case::both_unquoted("0x8DD2F82FA585D1E", "0x8DD2F82FA585D1E", false)]
    #[case::both_quoted("\"0x8DD2F82FA585D1E\"", "\"0x8DD2F82FA585D1E\"", true)]
    #[case::a_quoted_member_beside_an_unquoted_one("\"a\", b", "\"a\"", false)]
    #[case::the_response_tag_unquoted("\"a\"", "a", false)]
    fn a_304_is_owed_only_where_the_tags_compare(
        #[case] inm: &str,
        #[case] etag: &str,
        #[case] owed: bool,
    ) {
        let found = conditional_get(inm, &[("etag", etag)]);
        assert_eq!(
            found.iter().any(|v| v.violation == "status_304_missing"),
            owed,
            "{inm} against {etag}: {:?}",
            found.iter().map(|v| &v.violation).collect::<Vec<_>>()
        );
    }

    /// The date form: `If-Unmodified-Since` is false where the resource was
    /// modified after the date, declined where it never carried one, and
    /// decided by the `Last-Modified` the answer carries.
    #[rstest]
    #[case::modified_after_and_moved(&[("last-modified", LM)], EARLIER, 200, &[("last-modified", LATER)], Some("status_412_missing"))]
    #[case::modified_after_no_validator(&[("last-modified", LM)], EARLIER, 204, &[], Some("status_412_ambiguous"))]
    #[case::modified_after_and_held(&[("last-modified", LM)], EARLIER, 200, &[("last-modified", LM)], None)]
    #[case::not_modified_since(&[("last-modified", LM)], LATER, 200, &[("last-modified", LATER)], None)]
    #[case::no_modification_date_available(&[("etag", "\"v2\"")], EARLIER, 200, &[("etag", "\"v3\"")], None)]
    #[case::not_an_http_date(&[("last-modified", LM)], "yesterday", 200, &[("last-modified", LATER)], None)]
    fn a_false_if_unmodified_since_on_a_state_changing_request(
        #[case] prev: &[(&str, &str)],
        #[case] since: &str,
        #[case] status: u16,
        #[case] resp: &[(&str, &str)],
        #[case] expected: Option<&str>,
    ) {
        let ids = story(
            prev,
            "GET",
            200,
            "PUT",
            &[("if-unmodified-since", since)],
            status,
            resp,
        );
        let drawn: Vec<&str> = ids
            .iter()
            .map(String::as_str)
            .filter(|id| id.starts_with("status_412_"))
            .collect();
        assert_eq!(drawn, Vec::from_iter(expected), "{ids:?}");
    }

    /// § 13.1.1 has `If-Match` compared strongly, and a weak tag satisfies no
    /// strong comparison: a resource seen only under `W/"v2"` fails every
    /// `If-Match`, the one spelling `W/"v2"` included, and a `2xx` whose tag
    /// then moved was a method performed.
    #[test]
    fn a_weak_tag_satisfies_no_if_match() {
        let ids = story(
            &[("etag", "W/\"v2\"")],
            "GET",
            200,
            "PUT",
            &[("if-match", "W/\"v2\"")],
            200,
            &[("etag", "W/\"v3\"")],
        );
        assert!(ids.iter().any(|id| id == "status_412_missing"), "{ids:?}");
    }

    /// What the resource was last seen with is read off the newest answer that
    /// describes it: after a `DELETE` there is no current representation for
    /// `If-None-Match: *` to be false against, and a resource never seen with
    /// a tag is one no `If-Match` can be evaluated on.
    #[rstest]
    #[case::deleted("DELETE", 204, &[], &[("if-none-match", "*")], None)]
    #[case::never_tagged("GET", 200, &[("content-type", "text/plain")], &[("if-match", "\"v1\"")], None)]
    #[case::absent("GET", 404, &[], &[("if-none-match", "*")], None)]
    #[case::created_by_a_put("PUT", 201, &[("etag", "\"v2\"")], &[("if-none-match", "*")], Some("status_412_missing"))]
    // Only a DELETE removes the representation, and the method token is
    // case-sensitive: `Delete` names no method, so a `204` to it is a response
    // with no content rather than a resource that is gone, and the
    // representation it leaves behind is still current.
    #[case::deleted_in_another_case("Delete", 204, &[], &[("if-none-match", "*")], Some("status_412_missing"))]
    fn the_last_seen_state_is_the_newest_answer_describing_the_resource(
        #[case] prev_method: &str,
        #[case] prev_status: u16,
        #[case] prev: &[(&str, &str)],
        #[case] req: &[(&str, &str)],
        #[case] expected: Option<&str>,
    ) {
        let ids = story(prev, prev_method, prev_status, "PUT", req, 200, &[]);
        let drawn: Vec<&str> = ids
            .iter()
            .map(String::as_str)
            .filter(|id| id.starts_with("status_412_"))
            .collect();
        assert_eq!(drawn, Vec::from_iter(expected), "{ids:?}");
    }

    /// The message names the field, the value it carried, the state it was
    /// judged against, and the answer.
    #[test]
    fn the_finding_names_what_it_read() {
        let mut earlier =
            crate::test_helpers::make_test_transaction_with_response(200, &[("etag", "\"v2\"")]);
        earlier.request.method = "GET".to_string();
        let mut tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("etag", "\"v3\"")]);
        tx.request.method = "PUT".to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("if-match", "\"v1\"")]);
        let found = crate::test_helpers::run_rule_all(
            &ConditionalRequestHandling,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![aged(
                earlier, 1,
            )]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "conditional_request_handling",
            ]),
        )
        .into_iter()
        .find(|v| v.violation == "status_412_missing")
        .expect("a finding");
        for needle in [
            "PUT",
            "If-Match: \"v1\"",
            "\"v2\"",
            "\"v3\"",
            "200",
            "13.1.1",
        ] {
            assert!(
                found.message.contains(needle),
                "{needle} in {}",
                found.message
            );
        }
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "conditional_request_handling");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
