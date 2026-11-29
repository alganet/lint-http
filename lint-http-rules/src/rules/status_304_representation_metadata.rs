// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::status::{RFC_9110_15_4_5, RFC_9110_8_6, STATUS_304_METADATA_FORBIDDEN};
use crate::violations::ViolationDef;

/// One entry: a 304 carrying representation metadata § 15.4.5 does not have it
/// generate.
static DECLARED: &[&ViolationDef] = &[&STATUS_304_METADATA_FORBIDDEN];

pub struct Status304RepresentationMetadata;

/// § 8.2, which is what makes "representation metadata" a *set* of fields
/// rather than a turn of phrase. § 15.4.5 writes the prohibition against the
/// class and names none of its members, so the members have to be read from the
/// section that defines them — and that is the whole reason this rule exists
/// apart from any one field's own.
const RFC_9110_8_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.2",
    note: "Representation Metadata — the representation header fields, whose members § 8.3 to § 8.7 define one per subsection: Content-Type, Content-Encoding, Content-Language, Content-Length and Content-Location. § 15.4.5's SHOULD NOT is written against this class and names no member of it",
};

/// § 8.7, for the one member of the class § 15.4.5 puts on its own MUST list.
const RFC_9110_8_7: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("8.7"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-8.7",
    note: "Content-Location — representation metadata by its own words, and the one member of the class a 304 is told to send rather than to withhold, which is why it is exempt here by name",
};

/// The three fields this rule reports, in the order § 8 defines them: the name
/// a header map is keyed by, and the name a sender writes, which is what the
/// finding says.
///
/// **A closed list and not a guess.** § 15.4.5 forbids the class, § 8.3 to § 8.7
/// enumerate it, and each of the two members missing from this array is missing
/// because a sentence names it: `Content-Location` is on § 15.4.5's own MUST
/// list, and `Content-Length` has an explicit MAY in § 8.6. Everything else a
/// 304 carries — `Date`, `ETag`, `Vary`, `Cache-Control`, `Expires`,
/// `Last-Modified`, a `Set-Cookie`, a CDN's own trace fields — is not
/// representation metadata at all and is not this rule's business.
const REPRESENTATION_METADATA: [(&str, &str); 3] = [
    ("content-type", "Content-Type"),
    ("content-encoding", "Content-Encoding"),
    ("content-language", "Content-Language"),
];

impl RuleMeta for Status304RepresentationMetadata {
    fn id(&self) -> &'static str {
        "status_304_representation_metadata"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("The representation metadata a 304 does not owe")
    }

    fn description(&self) -> &'static str {
        "A `304 (Not Modified)` exists to transfer as little as possible: the recipient already holds the representation, and RFC 9110 §15.4.5 lists the header fields the response owes — `Content-Location`, `Date`, `ETag`, `Vary`, `Cache-Control` and `Expires` — and then tells a sender not to generate *representation metadata* beyond them.\n\n**The prohibition is written against a class, and names no member of it.** §8.2 is where the class is defined and §8.3 to §8.7 enumerate it one field per subsection: `Content-Type`, `Content-Encoding`, `Content-Language`, `Content-Length` and `Content-Location`. This rule reads the first three.\n\n**The two it does not read are exempt by a sentence each, not by judgement.** `Content-Location` is on §15.4.5's own MUST list. `Content-Length` has an explicit MAY of its own in §8.6, where on a 304 it means the length of the `200` that was not sent; `no_body_for_1xx_204_304` documents the same carve-out from the other side.\n\n**One finding per field.** A response carrying `Content-Type` *and* `Content-Language` is two things to take off it, and each finding names the field and the value as written, so an operator can find the line.\n\n**The escape clause is read narrowly, and this is the rule's one judgement.** §15.4.5 permits metadata that \"exists for the purpose of guiding cache updates\", and its own example of that is a *validator* — `Last-Modified` where there is no `ETag`. A cache does update its stored header fields from a 304 (RFC 9111 §4.3.4), so a wide reading of the clause would permit every field and leave the SHOULD NOT with nothing to forbid. The narrow reading is taken: a field that describes the representation is the information transfer the status code was chosen to avoid, not a thing that guides the update.\n\n**Decided by the response, told by the entry it validates.** Whether to report is decided by the status code and a field beside it. What the finding says is read from the stored response the 304 validates, the newest earlier answer for this resource a cache could hold for the request, as later 304s updated it, and only where the 304 selects that response for update by its validators (RFC 9111 §4.3.4): a strong `ETag` must be the stored one's, else no stored response is updated. A cache updates that response's fields from the 304 (RFC 9111 §3.2), so a value repeating the entry's changes nothing and costs its bytes, and one that differs, or that the entry lacked, relabels the stored content from then on. §3.2 lets a cache that stores processed content, as a browser does, keep its own `Content-Type` and `Content-Encoding`, and the finding says so for those two. Where no such answer was observed, it says what the status code is for."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9110_15_4_5, RFC_9110_8_2, RFC_9110_8_6, RFC_9110_8_7]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The status line and the fields beside it are the origin's, and no part of
    /// the request is read to reach the finding.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("304 — the fields §15.4.5 has it generate, and nothing else"),
                snippet: "HTTP/1.1 304 Not Modified\nDate: Mon, 01 Jan 2024 00:00:00 GMT\nETag: \"abc\"\nVary: Accept-Encoding\nCache-Control: max-age=60\nContent-Location: /a\n",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("304 — Content-Length has a MAY of its own in §8.6"),
                snippet:
                    "HTTP/1.1 304 Not Modified\nETag: \"abc\"\nContent-Length: 1024\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("304 — the media type of a representation the client already has"),
                snippet: "HTTP/1.1 304 Not Modified\nETag: \"abc\"\nContent-Type: text/html\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("304 — the language of that same representation"),
                snippet: "HTTP/1.1 304 Not Modified\nETag: \"abc\"\nContent-Language: en\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("304 — a coding describing content that was not sent"),
                snippet: "HTTP/1.1 304 Not Modified\nETag: \"abc\"\nContent-Encoding: gzip\n",
            },
        ]
    }
}

impl Rule for Status304RepresentationMetadata {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let Some(resp) = tx.response.as_ref() else {
            return Vec::new();
        };
        if resp.status != 304 {
            return Vec::new();
        }

        // The sentence this rule is: a prohibition on a class, with an escape
        // clause whose own example is a validator rather than a description of
        // the representation.
        // cite(RFC 9110 § 15.4.5): "Since the goal of a 304 response is to minimize information transfer when the recipient already has one or more cached representations, a sender SHOULD NOT generate representation metadata other than the above listed fields unless said metadata exists for the purpose of guiding cache updates (e.g., Last-Modified might be useful if the response does not have an ETag field)."
        //
        // "the above listed fields" is the list immediately before it, and
        // `Content-Location` is the only representation header field on it —
        // which is why the array below has two members missing rather than one.
        // cite(RFC 9110 § 15.4.5): "The server generating a 304 response MUST generate any of the following header fields that would have been sent in a 200 (OK) response to the same request:"
        //
        // And the class itself, which § 15.4.5 never enumerates:
        // cite(RFC 9110 § 8.2): "Representation header fields provide metadata about the representation."
        //
        // `Content-Length` is the other member left out, and it is left out by a
        // permission written for this exact status rather than by a reading of
        // the escape clause. Its own MUST NOT — the value must equal what the
        // unsent 200 would have carried — compares against octets no capture
        // holds, so it is not enforced here or anywhere.
        // cite(RFC 9110 § 8.6): "A server MAY send a Content-Length header field in a 304 (Not Modified) response to a conditional GET request (Section 15.4.5); a server MUST NOT send Content-Length in such a response unless its field value equals the decimal number of octets that would have been sent in the content of a 200 (OK) response to the same request."
        //
        // One finding per field and not one per response: two of these are two
        // things to take off the message, and a finding that named neither would
        // be the same sentence written twice.
        REPRESENTATION_METADATA
            .iter()
            .filter_map(|(name, field)| {
                // The whole field section, joined: a value written on two lines
                // is one field and one finding, and what the operator has to
                // find is every line of it.
                let value =
                    crate::helpers::headers::combined_field_value_as_written(&resp.headers, name)?;
                let shown = crate::helpers::shown::shown_in_finding(&value);
                let head = format!(
                    "A 304 Not Modified sends {field}: '{shown}', which is representation \
                     metadata and not one of the fields the status code is required to carry"
                );
                let message = match agreed_stored_value(history, tx, name) {
                    None => format!(
                        "{head}: the response exists to transfer as little as possible when the \
                         recipient already holds the representation"
                    ),
                    Some(Some(stored))
                        if crate::helpers::headers::trim_ows(&stored)
                            == crate::helpers::headers::trim_ows(&value) =>
                    {
                        format!(
                            "{head}; the stored response it validates already says the same, so a \
                         cache updating that response from the 304 (RFC 9111 \u{a7}3.2) changes \
                         nothing, and the line only costs its bytes: delete it"
                        )
                    }
                    Some(stored) => {
                        let before = match stored {
                            Some(stored) => format!(
                                "the stored response it validates says '{}', and a cache updating \
                                 that response from the 304 replaces it with this value",
                                crate::helpers::shown::shown_in_finding(&stored)
                            ),
                            None => format!(
                                "the stored response it validates carries no {field}, and a cache \
                                 updating that response from the 304 adds this one"
                            ),
                        };
                        let kept = if keeps_its_own(name) {
                            ", though a browser whose stored content depends on the field may keep \
                             its own, as that section permits"
                        } else {
                            ""
                        };
                        format!(
                            "{head}; {before} (RFC 9111 \u{a7}3.2), so the stored content is \
                             served as {field}: '{shown}' from then on{kept}: delete the line"
                        )
                    }
                };
                Some(ctx.report_with(&STATUS_304_METADATA_FORBIDDEN, message))
            })
            .collect()
    }
}

/// The value the stored response this 304 updates holds for `name`, where an
/// earlier answer the client had left one: `None` where none did, or where
/// this 304 selects no stored response for update; `Some(None)` where the
/// selected entry carries no such field.
///
/// The entry is the newest of § 4.3.4's initial set, the stored responses
/// that could have been chosen for this request, as
/// the 304s after it updated it, read against the answers that had ended when
/// this request left, so it is one the client certainly held. A 304 updates it
/// only where § 4.3.4 selects it, by validator ([`selects`]); one that selects
/// it and carries the field writes the value the next is compared with.
// cite(RFC 9111 § 4.3.4): "The initial set of stored responses to update are those that could have been chosen for that request -- i.e., those that meet the requirements in Section 4, except the last requirement to be fresh, able to be served stale, or just validated."
// cite(RFC 9111 § 3.2): "When doing so, the cache MUST add each header field in the provided response to the stored response, replacing field values that are already present, with the following exceptions:"
fn stored_value(
    history: &crate::transaction_history::TransactionHistory,
    tx: &crate::http_transaction::HttpTransaction,
    name: &str,
    is_entry: fn(
        &crate::http_transaction::HttpTransaction,
        &crate::http_transaction::RequestInfo,
    ) -> bool,
) -> Option<Option<String>> {
    use crate::helpers::headers::combined_field_value_as_written;
    use crate::helpers::validator::extract_validators_from_response;
    let had = history.complete_by(tx.departed_earliest());
    let mut updates = Vec::new();
    let mut entry = None;
    for (past, resp) in crate::helpers::stored_response::responses_since_invalidation(&had) {
        if !is_entry(past, &tx.request) {
            continue;
        }
        if resp.status == 304 {
            updates.push(resp);
        } else {
            entry = Some(resp);
            break;
        }
    }
    // A 304 stands in for a 200, so the entry it updates is a 200's. A 206 is
    // stored as an incomplete 200 whose metadata is not the partial
    // response's own (a `multipart/byteranges` type frames the parts), and
    // any other status describes no representation the 304 could stand in
    // for; either way the sentence about the stored value is not given.
    // cite(RFC 9110 § 15.4.5): "The 304 (Not Modified) status code indicates that a conditional GET or HEAD request has been received and would have resulted in a 200 (OK) response if it were not for the fact that the condition evaluated to false."
    // cite(RFC 9111 § 3.3): "Likewise, a 206 (Partial Content) response MAY be stored as if it were an incomplete 200 (OK) response."
    let entry = entry.filter(|entry| entry.status == 200)?;
    let (mut etag, mut last_modified) = extract_validators_from_response(&entry.headers);
    let mut value = combined_field_value_as_written(&entry.headers, name);
    for update in updates.into_iter().rev() {
        if !selects(&update.headers, etag.as_deref(), last_modified.as_deref()) {
            continue;
        }
        let (new_etag, new_last_modified) = extract_validators_from_response(&update.headers);
        etag = new_etag.or(etag);
        last_modified = new_last_modified.or(last_modified);
        value = combined_field_value_as_written(&update.headers, name).or(value);
    }
    let resp = tx.response.as_ref()?;
    selects(&resp.headers, etag.as_deref(), last_modified.as_deref()).then_some(value)
}

/// Whether a 304 carrying `update` selects for update a stored response whose
/// validators are `etag` and `last_modified`, as § 4.3.4 decides it: by a
/// strong entity tag where the 304 carries one, else by the weak validators it
/// carries, else only a stored response with no validator either.
// cite(RFC 9111 § 4.3.4): "If the new response contains one or more "strong validators" (see Section 8.8.1 of [HTTP]), then each of those strong validators identifies a selected representation for update. All the stored responses in the initial set with one of those same strong validators are identified for update. If none of the initial set contains at least one of the same strong validators, then the cache MUST NOT use the new response to update any stored responses."
// cite(RFC 9111 § 4.3.4): "If the new response contains no strong validators but does contain one or more "weak validators", and those validators correspond to one of the initial set's stored responses, then the most recent of those matching stored responses is identified for update."
// cite(RFC 9111 § 4.3.4): "If the new response does not include any form of validator (such as where a client generates an If-Modified-Since request from a source other than the Last-Modified response header field), and there is only one stored response in the initial set, and that stored response also lacks a validator, then that stored response is identified for update."
fn selects(update: &hyper::HeaderMap, etag: Option<&str>, last_modified: Option<&str>) -> bool {
    use crate::helpers::validator::{extract_validators_from_response, normalize_etag};
    let (new_etag, new_last_modified) = extract_validators_from_response(update);
    match (new_etag.as_deref(), new_last_modified.as_deref()) {
        // cite(RFC 9110 § 8.8.3.2): "two entity tags are equivalent if both are not weak and their opaque-tags match character-by-character."
        (Some(tag), _) if !tag.starts_with("W/") => etag == Some(tag),
        (None, None) => etag.is_none() && last_modified.is_none(),
        (tag, date) => {
            tag.zip(etag)
                .is_some_and(|(new, old)| normalize_etag(new) == normalize_etag(old))
                || date.is_some() && date == last_modified
        }
    }
}

/// [`stored_value`] where a cache that implements `must-understand` and one
/// that does not would hold the same entry, else `None`.
///
/// A `no-store` beside `must-understand` binds only the second kind, so after
/// one the client may hold that response or the one before it, and a sentence
/// saying which value the entry has is true only where both readings agree.
// cite(RFC 9111 § 5.2.2.3): "When a cache that implements the must-understand directive receives a response that includes it, the cache SHOULD ignore the no-store directive if it understands and implements the status code's caching requirements."
fn agreed_stored_value(
    history: &crate::transaction_history::TransactionHistory,
    tx: &crate::http_transaction::HttpTransaction,
    name: &str,
) -> Option<Option<String>> {
    use crate::helpers::stored_response::{is_entry_for, is_entry_for_some_cache};
    let every = stored_value(history, tx, name, is_entry_for)?;
    let some = stored_value(history, tx, name, is_entry_for_some_cache)?;
    (every == some).then_some(every)
}

/// The two fields § 3.2 names as ones a cache storing the processed content,
/// rather than the response, may leave as they were: a browser decodes the
/// content coding as it arrives, and parses by the media type.
// cite(RFC 9111 § 3.2): "Caches in this situation MAY omit these header fields from updating stored responses on an exceptional basis but SHOULD limit such omission to those fields necessary to assure integrity of the stored response."
// cite(RFC 9111 § 3.2): "Updating that stored metadata with a different Content-Encoding header field would be problematic."
// cite(RFC 9111 § 3.2): "updating the Content-Type header field would not be workable in this case because any assumptions about the format made in parsing would now be invalid."
fn keeps_its_own(name: &str) -> bool {
    matches!(name, "content-type" | "content-encoding")
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &Status304RepresentationMetadata;

#[cfg(test)]
mod tests {
    use super::*;

    use rstest::rstest;

    fn run(status: u16, pairs: &[(&str, &str)]) -> Vec<crate::lint::Violation> {
        let tx = crate::test_helpers::make_test_transaction_with_response(status, pairs);
        crate::test_helpers::run_rule_all(
            &Status304RepresentationMetadata,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_304_representation_metadata",
            ]),
        )
    }

    /// The three members of the class, each drawn once and each naming itself.
    ///
    /// The field is in the message because a finding an operator cannot act on
    /// is not one: a 304 may carry two of these, and two findings that did not
    /// say which field they were about would be one sentence written twice.
    #[rstest]
    #[case("content-type", "text/html", "Content-Type", "text/html")]
    #[case("content-encoding", "gzip", "Content-Encoding", "gzip")]
    #[case("content-language", "en", "Content-Language", "en")]
    // A value carrying quotes of its own stays inside the sentence's: the
    // sentence used to delimit it with double quotes, and a profile parameter
    // read as two quoted strings ending in `""`.
    #[case(
        "content-type",
        "application/json; profile=\"https://example.com/p\"",
        "Content-Type",
        "application/json; profile=\"https://example.com/p\""
    )]
    fn a_member_of_the_class_is_reported_and_names_itself(
        #[case] field: &str,
        #[case] value: &str,
        #[case] shown_field: &str,
        #[case] shown_value: &str,
    ) {
        let found = run(304, &[("etag", "\"abc\""), (field, value)]);
        assert_eq!(found.len(), 1, "{field}: {found:?}");
        assert_eq!(found[0].violation, "status_304_metadata_forbidden");
        assert_eq!(found[0].severity, crate::lint::Severity::Warn);
        assert!(
            found[0]
                .message
                .contains(&format!("{shown_field}: '{shown_value}',")),
            "{field}: {}",
            found[0].message
        );
    }

    /// The two members left out, each by a sentence of its own rather than by a
    /// reading of § 15.4.5's escape clause.
    ///
    /// **These are the rows the rule can most easily get wrong**, because the
    /// class § 8.2 defines has five members and only three of them are the
    /// finding. A reader that took the class whole would report both of these
    /// and be wrong about a permission each is granted by name.
    #[rstest]
    #[case::the_may_in_8_6("content-length", "1024")]
    #[case::on_15_4_5s_own_must_list("content-location", "/a")]
    fn a_member_the_specification_permits_on_a_304_is_silent(
        #[case] field: &str,
        #[case] value: &str,
    ) {
        let found = run(304, &[("etag", "\"abc\""), (field, value)]);
        assert!(found.is_empty(), "{field}: {found:?}");
    }

    /// Two of them are two things to take off the message, and the count is the
    /// assertion: a walk that answered once per response would satisfy a test
    /// asking only whether *something* fired.
    #[test]
    fn two_members_on_one_response_are_two_findings() {
        let found = run(
            304,
            &[
                ("etag", "\"abc\""),
                ("content-type", "text/html"),
                ("content-language", "en"),
            ],
        );
        assert_eq!(found.len(), 2, "{found:?}");
        let mut named: Vec<&str> = found
            .iter()
            .map(|v| {
                if v.message.contains("Content-Type") {
                    "type"
                } else if v.message.contains("Content-Language") {
                    "language"
                } else {
                    "?"
                }
            })
            .collect();
        named.sort_unstable();
        assert_eq!(named, vec!["language", "type"]);
    }

    /// One field written on two lines is one field, and the finding shows every
    /// line of it — what the operator has to find is the whole section.
    #[test]
    fn a_field_written_twice_is_one_finding_over_both_lines() {
        let found = run(
            304,
            &[("content-language", "en"), ("content-language", "fr")],
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].message.contains("en,fr"), "{}", found[0].message);
    }

    /// The status code is the whole of the premise. The identical response
    /// under any other code carries metadata about a representation the client
    /// is receiving, which is what the fields are for.
    #[rstest]
    #[case(200)]
    #[case(204)]
    #[case(206)]
    fn the_same_fields_under_another_status_are_silent(#[case] status: u16) {
        let found = run(
            status,
            &[("content-type", "text/html"), ("content-language", "en")],
        );
        assert!(found.is_empty(), "{status}: {found:?}");
    }

    /// A 304 carrying none of the class, and carrying every field § 15.4.5 has
    /// it generate, is silent — including `Last-Modified`, which the escape
    /// clause names as its own example of metadata that guides a cache update.
    #[test]
    fn a_304_carrying_what_it_owes_is_silent() {
        let found = run(
            304,
            &[
                ("date", "Mon, 01 Jan 2024 00:00:00 GMT"),
                ("etag", "\"abc\""),
                ("vary", "Accept-Encoding"),
                ("cache-control", "max-age=60"),
                ("expires", "Mon, 01 Jan 2024 01:00:00 GMT"),
                ("last-modified", "Sun, 31 Dec 2023 00:00:00 GMT"),
                ("content-location", "/a"),
            ],
        );
        assert!(found.is_empty(), "{found:?}");
    }

    /// The earlier answers for this resource, oldest first, each a status and
    /// its fields, and then a 304 carrying `sent`; the one finding's message.
    fn told_after(earlier: &[(u16, &[(&str, &str)])], sent: &[(&str, &str)]) -> String {
        let base = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(60);
        let mut history: Vec<_> = earlier
            .iter()
            .enumerate()
            .map(|(i, (status, fields))| {
                let mut t =
                    crate::test_helpers::make_test_transaction_with_response(*status, fields);
                t.request.method = "GET".to_string();
                t.timestamp = base + jiff::SignedDuration::from_secs(i as i64);
                t
            })
            .collect();
        history.reverse();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(304, sent);
        tx.request.method = "GET".to_string();
        let found = crate::test_helpers::run_rule_all(
            &Status304RepresentationMetadata,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(history),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "status_304_representation_metadata",
            ]),
        );
        let [only] = found.as_slice() else {
            panic!("one finding: {found:?}")
        };
        only.message.clone()
    }

    /// What the field does to the entry the 304 validates, which RFC 9111
    /// § 3.2 has a cache update from it: nothing where the value repeats the
    /// entry's, a relabelling where it differs or is new. A 304 carrying no
    /// such field leaves the value the 200 wrote, and one carrying it writes
    /// the value the next 304 is compared with. With no entry observed the
    /// finding says what the status code is for, as before.
    #[rstest]
    #[case::repeated(&[(200, &[("content-type", "text/html")][..])][..], "text/html", "already says the same")]
    #[case::differs(&[(200, &[("content-type", "application/json")][..])][..], "text/plain", "says 'application/json', and a cache updating that response from the 304 replaces it")]
    #[case::new(&[(200, &[][..])][..], "text/plain", "carries no Content-Type, and a cache updating that response from the 304 adds this one")]
    #[case::through_a_quiet_304(&[(200, &[("content-type", "text/html")][..]), (304, &[][..])][..], "text/html", "already says the same")]
    #[case::rewritten_by_a_304(&[(200, &[("content-type", "text/html")][..]), (304, &[("content-type", "text/plain")][..])][..], "text/plain", "already says the same")]
    #[case::nothing_kept(&[(200, &[("cache-control", "no-store"), ("content-type", "text/html")][..])][..], "text/html", "exists to transfer as little as possible")]
    #[case::kept_by_one_kind_of_cache(&[(200, &[("content-type", "text/plain")][..]), (200, &[("cache-control", "no-store, must-understand"), ("content-type", "text/html")][..])][..], "text/html", "exists to transfer as little as possible")]
    #[case::both_kinds_agree(&[(200, &[("content-type", "text/html")][..]), (200, &[("cache-control", "max-age=60, must-understand"), ("content-type", "text/html")][..])][..], "text/html", "already says the same")]
    #[case::no_history(&[][..], "text/html", "exists to transfer as little as possible")]
    #[case::a_partial_answer(&[(206, &[("content-type", "multipart/byteranges; boundary=x")][..])][..], "text/html", "exists to transfer as little as possible")]
    #[case::another_strong_tag(&[(200, &[("etag", "\"a\""), ("content-type", "text/html")][..])][..], "text/html", "exists to transfer as little as possible")]
    #[case::the_same_strong_tag(&[(200, &[("etag", "\"b\""), ("content-type", "text/plain")][..])][..], "text/html", "replaces it")]
    #[case::a_304_selecting_nothing_updates_nothing(&[(200, &[("etag", "\"b\""), ("content-type", "text/plain")][..]), (304, &[("etag", "\"c\""), ("content-type", "text/html")][..])][..], "text/html", "replaces it")]
    fn the_finding_says_what_the_field_does_to_the_entry(
        #[case] earlier: &[(u16, &[(&str, &str)])],
        #[case] sent: &str,
        #[case] says: &str,
    ) {
        // The 304 carries the tag `"b"` where an earlier answer was tagged,
        // so the entry it selects is decided by that tag.
        let tagged = earlier
            .iter()
            .any(|(_, fields)| fields.iter().any(|(n, _)| *n == "etag"));
        let sent: Vec<(&str, &str)> = if tagged {
            vec![("etag", "\"b\""), ("content-type", sent)]
        } else {
            vec![("content-type", sent)]
        };
        let message = told_after(earlier, &sent);
        assert!(message.contains(says), "{message}");
    }

    /// A browser may keep the media type and the coding it processed the
    /// content by, and § 3.2 says so; the language has no such exception.
    #[rstest]
    #[case("content-type", "text/html", "text/plain", true)]
    #[case("content-encoding", "gzip", "br", true)]
    #[case("content-language", "en", "fr", false)]
    fn only_the_processed_fields_may_be_kept(
        #[case] name: &str,
        #[case] stored: &str,
        #[case] sent: &str,
        #[case] kept: bool,
    ) {
        let message = told_after(&[(200, &[(name, stored)][..])], &[(name, sent)]);
        assert_eq!(message.contains("may keep its own"), kept, "{message}");
        assert!(message.ends_with("delete the line"), "{message}");
    }
}
