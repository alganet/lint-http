// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::content_coding::{CONTENT_CODING_REDUNDANT, RFC_9110_8_4};
use crate::violations::list::{LIST_MEMBER_EMPTY, RFC_9110_5_6_1_1};
use crate::violations::status::STATUS_METADATA_REDUNDANT;
use crate::violations::ViolationDef;

pub struct ContentEncodingAndTypeConsistent;

/// **What a coding name is, is not asked here.** This rule reads the same
/// field [`content_encoding_registered`](crate::rules::content_encoding_registered)
/// reads, and it used to ask each member the same three `token` questions and
/// whether it was `*`, reporting each under the same id in the same words: one
/// coding written wrong was one defect stated twice. That rule owns the coding
/// vocabulary and reads `Content-Encoding` on both sides, so those answers are
/// its alone, and a member that names no coding is passed over here.
///
/// What is left is what this rule is named for: a coding repeated, which is a
/// statement about what a *well-formed* list means, and the empty list element,
/// which is the list's defect rather than any coding's.
///
/// **The field on a response with no content is not this field's defect at
/// all.** The claim is about the status code — a coding header is unremarkable
/// under any other one — so the entry lives in
/// [`status`](crate::violations::status) rather than here. What is left of it in
/// this rule is the `1xx`/`204` half, which nothing states and this crate
/// reports anyway.
///
/// **The 304 half left with the entry it earned.** § 15.4.5 forbids
/// *representation metadata*, which is a class of five fields and not this one,
/// and a rule that reads `Content-Encoding` can answer for one member of it,
/// which a 304 sends far less often than `Content-Type`, but does send.
/// `status_304_representation_metadata`
/// reads the class and declares
/// [`STATUS_304_METADATA_FORBIDDEN`](crate::violations::status::STATUS_304_METADATA_FORBIDDEN).
/// Keeping a second report site here would draw one entry twice on a 304
/// carrying two of them.
static DECLARED: &[&ViolationDef] = &[
    &LIST_MEMBER_EMPTY,
    &CONTENT_CODING_REDUNDANT,
    &STATUS_METADATA_REDUNDANT,
];

/// The one sentence this rule reads that no entry of its own carries: what a
/// `204` says its header fields are about. It is the argument *against* the
/// inference the rule makes for a bodyless response, and it is declared so a
/// reader of the docs can weigh the finding the way the rule's author had to.
const RFC_9110_15_3_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("15.3.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.5",
    note: "204 No Content — the response is terminated by the end of its header section and cannot contain content, and its metadata refers to the target resource and its selected representation after the action was applied",
};

impl RuleMeta for ContentEncodingAndTypeConsistent {
    fn id(&self) -> &'static str {
        "content_encoding_and_type_consistent"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Validate `Content-Encoding` header members for common correctness issues: a coding repeated within the field is flagged, and so is an empty list element. Whether each member is a coding name at all — a `token`, and not `*` — is `content_encoding_registered`'s finding, and this rule reads past a member that is not.\n\nA 1xx or 204 that carries `Content-Encoding` is flagged for sending it at all, and the finding answers to nothing: no sentence says it, and §15.3.5 leans the other way — a 204's metadata \"refer to the target resource and its selected representation after the requested action was applied\", which makes describing a representation the client is not receiving a defensible thing to do. The inference is kept because in traffic it is far more often a proxy adding a coding header to a response it never encoded, and it is a violation id of its own so that an operator who disagrees can silence it alone.

**A 304 is in that status set and draws nothing here.** §15.4.5's SHOULD NOT is written against *representation metadata* — a class §8.2 defines and §8.3 to §8.7 enumerate — so this rule could only ever answer for one member of it. `status_304_representation_metadata` reads the class and owns the entry; the field is still skipped by the checks here, because the advice both rules give is to take it off the message.\n\nRepeating a coding is likewise a judgement call rather than a conformance failure — `gzip, gzip` legitimately expresses gzip applied twice — but in practice it usually means two layers each added the header.\n\n**Note:** despite the rule's name, no `Content-Type` consistency check is performed; the rule inspects `Content-Encoding` only.\n\n**The value is read as octets and over the whole field section.** A value the string reader refused used to be reported as *not valid UTF-8*, a claim about the whole value where the defect is one character of one member; read as octets, that member is simply one this rule passes over. The lines of a section are joined first, because `#content-coding` makes them one list, so a coding repeated across two lines is a repeat."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9110_8_4, RFC_9110_15_3_5, RFC_9110_5_6_1_1]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **Both halves may state a coding, and the no-body verdict is the
    /// origin's alone.** The `Content-Encoding` walk runs over the request's
    /// field section and then the response's, blaming whichever wrote the
    /// member it stopped on; the no-content finding above it is read off a
    /// status line, which only a server writes.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nContent-Encoding: gzip, br\nContent-Type: application/json; charset=utf-8\n\n...compressed JSON body...",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(duplicate coding)"),
                snippet: "HTTP/1.1 200 OK\nContent-Encoding: gzip, gzip\nContent-Type: application/json\n\n...compressed JSON body...",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(Content-Encoding on no-body response)"),
                snippet: "HTTP/1.1 204 No Content\nContent-Encoding: gzip",
            },
        ]
    }
}

impl Rule for ContentEncodingAndTypeConsistent {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each section is read on its own and the finding it yields is kept. The
        // codings a request applied to its content are not the ones a response
        // applied to its own, and a defect in each is two peers' defects.
        // Within a section nothing changes: the empty list member still
        // precedes the reading of the coding names, and a status that ends at
        // its header section still answers before the value beside it is read.
        let mut out = Vec::new();
        {
            // Helper to validate a Content-Encoding-like header value (comma-separated members).
            // This helper validates members in `val` and updates `seen` with found codings so duplicates
            // across multiple header fields can be detected when `seen` is shared between calls.
            let check_encoding_header = |hdr_name: &str,
                                         val: &str,
                                         seen: &mut std::collections::HashSet<String>,
                                         party: crate::lint::Party|
             -> Vec<Violation> {
                // One finding per member. `#content-coding` names one coding
                // per position -- § 8.4 has the sender list them "in the order
                // in which they were applied" -- so a value naming two the
                // recipient cannot act on is two names to correct, and a walk
                // that returned at the first named one.
                let mut found = Vec::new();
                // cite(RFC 9110 § 8.4): "Content-Encoding = #content-coding"
                for part in crate::helpers::list::list_members(val) {
                    // Strip parameters (not expected for Content-Encoding but be
                    // forgiving), and `OWS` only: `str::trim` also took %xA0 and
                    // %x85, and a member that was one of them read as empty.
                    let token = crate::helpers::headers::trim_ows(part.split(';').next().unwrap());
                    // A member that names no coding -- `;q=1`, `*`, a name no
                    // `token` admits, a parameter the field has no room for -- is
                    // `content_encoding_registered`'s
                    // finding, which reads every `Content-Encoding` member for
                    // exactly that. It is no coding for a repeat to be of.
                    if token.is_empty()
                        || token == "*"
                        || crate::helpers::token::find_invalid_token_char(token).is_some()
                    {
                        continue;
                    }
                    // Repeating a coding is not forbidden anywhere: §8.4 has the sender list
                    // the codings "in the order in which they were applied", which makes
                    // `gzip, gzip` a well-formed way to say gzip was applied twice. Flagging
                    // it is this rule's judgement that a repeat is far more often a
                    // configuration accident (two layers each adding the header) than a
                    // deliberate double-encoding -- and the document's own aside about a
                    // coding listed a second time is what the entry quotes.
                    //
                    // A repeat is of the coding, not of the name: `gzip, x-gzip`
                    // is gzip applied twice, because § 8.4.1.3 has a recipient read
                    // the alias as gzip. The finding says so, since the two names
                    // do not look like a repeat to an operator reading the line.
                    let key = token.to_ascii_lowercase();
                    let coding = crate::helpers::content_coding::coding_denoted(&key);
                    if !seen.insert(coding.clone()) {
                        let message = if coding == key {
                            format!("Duplicate content-coding '{}' in {} header", key, hdr_name)
                        } else {
                            format!(
                                "Duplicate content-coding '{}' in {} header: it is another name for '{}', which the field already lists",
                                key, hdr_name, coding
                            )
                        };
                        found.push(
                            ctx.by(party)
                                .report_with(&CONTENT_CODING_REDUNDANT, message),
                        );
                        continue;
                    }
                }
                found
            };

            // The empty member, before the walk above drops it. §5.6.1.2 has a
            // recipient parse and ignore an empty list element, which is what
            // `list_members` does and why nothing downstream can report one;
            // §5.6.1.1 is the sentence the sender is held to, and it forbids
            // generating the element at all. `Content-Encoding` is one of the
            // fields the catalogue's list subject names, and until this walk it
            // answered a stray comma with silence.
            //
            // Per field line rather than over the joined value the coding walk
            // uses. A `#` list spread across two lines is one list to a
            // recipient that joins them, so a line holding no element becomes
            // an empty element only in the join — a claim about the join rather
            // than about a comma this sender wrote.
            //
            // A field line holding no element at all is passed over:
            // `#content-coding` generates the zero-element list, and an absent
            // list is not an element the sender left blank.
            // cite(RFC 9110 § 5.6.1.1): "1#element => element *( OWS "," OWS element )"
            // cite(RFC 9110 § 5.6.1.1): "In any production that uses the list construct, a sender MUST NOT generate empty list elements."
            // cite(RFC 9110 § 5.6.3, label: OWS grammar): "OWS            = *( SP / HTAB )"
            let empty_member = |headers: &hyper::HeaderMap,
                                party: crate::lint::Party|
             -> Option<Violation> {
                for line in
                    crate::helpers::headers::field_lines_as_written(headers, "content-encoding")
                {
                    let val = line.as_str();
                    if crate::helpers::headers::trim_ows(val).is_empty() {
                        continue;
                    }
                    if crate::helpers::list::sender_list_members(val).any(str::is_empty) {
                        return Some(ctx.by(party).report_with(
                                &LIST_MEMBER_EMPTY,
                                format!(
                                    "Content-Encoding holds an empty list element; the field line reads '{val}'. Every position in `#content-coding` holds a coding, and a comma with nothing beside it holds none"
                                ),
                            ));
                    }
                }
                None
            };

            // Both halves are walked, because both may carry the field. The
            // registry rule beside this one reads only the response, which is
            // why the list's own defect is answered here.
            //
            // The lines of a section are one list, read as octets. `to_str`
            // refuses everything outside visible US-ASCII, which folded an
            // `obs-text` octet in a coding name into a verdict about the
            // field's encoding -- a claim about the whole value where the
            // defect is one character of one member, and one this rule already
            // had an id for. Reading the octets is what lets that id answer.
            // The gap and the codings are two defects and both are kept: a
            // comma the sender may not have written is the list's, and a coding
            // the recipient cannot act on is the member's. Reporting the gap
            // used to end the reading before any member was seen.
            out.extend(empty_member(
                &tx.request.headers,
                crate::lint::Party::Client,
            ));
            {
                let mut seen = std::collections::HashSet::new();
                if let Some(val) = crate::helpers::headers::combined_field_value_as_written(
                    &tx.request.headers,
                    "content-encoding",
                ) {
                    out.extend(check_encoding_header(
                        "Content-Encoding",
                        &val,
                        &mut seen,
                        crate::lint::Party::Client,
                    ));
                }
            }

            // Check response Content-Encoding header(s)
            if let Some(resp) = &tx.response {
                out.extend(empty_member(&resp.headers, crate::lint::Party::Server));
                {
                    let mut side: Vec<Violation> = Vec::new();
                    // No-body statuses should not carry Content-Encoding
                    let status = resp.status;
                    // 1xx and 204 are the linter's inference: those responses carry no content,
                    // so a coding describing how the content was encoded has nothing to
                    // describe. No sentence says this, and for 204 the spec arguably leans the
                    // other way — metadata on such a response is *meaningful*, which would make
                    // a coding header describing a representation the client is not receiving a
                    // conforming thing to send. Kept because in traffic it is far more often a
                    // misconfiguration; recorded as the possible false positive it is.
                    // cite(RFC 9110 § 15.3.5): "Metadata in the response header fields refer to the target resource and its selected representation after the requested action was applied."
                    //
                    // **The 304 is in the status set below and draws nothing here**, and the
                    // reason is that its verdict is not about this field. § 15.4.5's SHOULD NOT
                    // is written against *representation metadata* — a class § 8.2 defines and
                    // § 8.3 to § 8.7 enumerate — so a rule that reads `Content-Encoding` can
                    // only ever answer for one member of it, and answered for the one member no
                    // 304 in the wild sends. `status_304_representation_metadata` reads the
                    // class, and `status_304_metadata_forbidden` is declared there and not here:
                    // one entry with a report site in each rule would draw itself twice on a 304
                    // carrying both fields.
                    let is_no_body_status =
                        (100..200).contains(&status) || status == 304 || status == 204;
                    // The one place this side still stops early, and on
                    // purpose: the advice is to take the field off the message
                    // altogether, so the grammar of a value that is not to be
                    // sent is not a second thing to fix. That reasoning is the
                    // 304's too — the other rule gives the same advice about the
                    // same field — which is why it stays in the set here even
                    // though the finding is no longer made here.
                    if is_no_body_status && resp.headers.contains_key("content-encoding") {
                        if status != 304 {
                            side.push(ctx.by_server().report_with(
                                &STATUS_METADATA_REDUNDANT,
                                format!(
                                    "Response {status} is terminated by the end of its header \
                                     section and carries no content, so the Content-Encoding \
                                     beside it names a coding applied to nothing the client will \
                                     receive"
                                ),
                            ));
                        }
                    } else {
                        let mut seen = std::collections::HashSet::new();
                        if let Some(val) = crate::helpers::headers::combined_field_value_as_written(
                            &resp.headers,
                            "content-encoding",
                        ) {
                            side.extend(check_encoding_header(
                                "Content-Encoding",
                                &val,
                                &mut seen,
                                crate::lint::Party::Server,
                            ));
                        }
                    }
                    out.extend(side);
                }
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ContentEncodingAndTypeConsistent;

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;
    use rstest::rstest;

    /// **Every coding the response repeated is answered, and the gap beside
    /// them is its own finding.** A comma the sender may not have written is
    /// the list's defect; a coding written twice is the member's.
    /// Reporting the gap used to end the reading before any member was seen.
    #[test]
    fn every_defective_coding_is_reported_beside_the_gap() {
        let rule = ContentEncodingAndTypeConsistent;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_encoding_and_type_consistent",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-encoding", "*,,gzip, gzip")],
        );
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert!(ids.contains(&"list_member_empty"), "{ids:?}");
        assert!(ids.contains(&"content_coding_redundant"), "{ids:?}");
        // The `*` is no coding for a repeat to be of, and naming it is the
        // registry rule's finding.
        assert!(
            !ids.contains(&"content_coding_wildcard_forbidden"),
            "{ids:?}"
        );
    }

    /// **A member that names no coding is one finding, and it is the registry
    /// rule's.** Both rules read every `Content-Encoding` member and both used
    /// to ask it the `token` questions and whether it was `*`, reporting each
    /// under the same id: `gzip br` and `g@zip` drew one entry twice. The
    /// registry rule owns the coding vocabulary and keeps them, on both sides
    /// of the exchange; this rule passes such a member over.
    ///
    /// Asserted in both directions on every row, since the silence here is
    /// only right while the neighbour still makes the reading.
    #[rstest]
    #[case::wildcard(b"*", "content_coding_wildcard_forbidden")]
    #[case::no_coding(b"gzip, ;q=1", "token_character_forbidden")]
    #[case::only_a_parameter(b"gzip,;,br", "token_character_forbidden")]
    #[case::a_parameter_on_a_coding(b"gzip;q=1", "token_character_forbidden")]
    #[case::bad_octet(b"x@bad", "token_character_forbidden")]
    #[case::two_codings_without_a_comma(b"gzip br", "token_whitespace_or_control_forbidden")]
    #[case::obs_text(b"\xff", "token_character_forbidden")]
    #[case::obs_text_str_trim_took(b"\xa0", "token_character_forbidden")]
    #[case::obs_text_beside_a_parameter(b"gzip, \x85;q=1", "token_character_forbidden")]
    fn a_member_naming_no_coding_is_the_registry_rules_finding(
        #[case] value: &[u8],
        #[case] id: &str,
    ) {
        let mut registered_cfg = crate::config::Config::default();
        registered_cfg.rules.insert(
            "content_encoding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![
                        toml::Value::String("gzip".into()),
                        toml::Value::String("br".into()),
                    ]),
                );
                t
            }),
        );
        let here_cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_encoding_and_type_consistent",
        ]);
        let found_by = |rule: &dyn crate::rules::Rule,
                        cfg: &crate::config::Config,
                        tx: &crate::http_transaction::HttpTransaction| {
            crate::test_helpers::run_rule_all(
                rule,
                tx,
                &crate::transaction_history::TransactionHistory::empty(),
                cfg,
            )
            .into_iter()
            .map(|v| (v.violation, v.party))
            .collect::<Vec<_>>()
        };
        for on_request in [true, false] {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
            let section =
                crate::test_helpers::make_headers_from_octet_pairs(&[("content-encoding", value)]);
            let party = if on_request {
                tx.request.headers = section;
                crate::lint::Party::Client
            } else {
                tx.response.as_mut().unwrap().headers = section;
                crate::lint::Party::Server
            };
            assert_eq!(
                found_by(
                    &crate::rules::content_encoding_registered::ContentEncodingRegistered,
                    &registered_cfg,
                    &tx
                ),
                [(id.to_string(), Some(party))],
                "{value:?}, request: {on_request}"
            );
            assert_eq!(
                found_by(&ContentEncodingAndTypeConsistent, &here_cfg, &tx),
                [],
                "{value:?}, request: {on_request}"
            );
        }
    }

    /// A coding repeated is a well-formed token in a well-formed list, so its
    /// id is the `content_coding` subject's rather than this field's, whatever
    /// name the repeat is written under.
    #[rstest]
    #[case::duplicate("gzip, gzip", "content_coding_redundant")]
    #[case::duplicate_by_alias("gzip, x-gzip", "content_coding_redundant")]
    #[case::duplicate_alias_first("x-compress, compress", "content_coding_redundant")]
    fn the_grammars_defects_are_the_grammars(#[case] value: &str, #[case] violation: &str) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-encoding", value)]);
        let finding = crate::test_helpers::run_rule(
            &ContentEncodingAndTypeConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_encoding_and_type_consistent",
            ]),
        )
        .unwrap_or_else(|| panic!("expected a finding for {value:?}"));
        assert_eq!(finding.violation, violation, "for {value:?}");
    }

    #[rstest]
    #[case(Some("gzip"), 200, false)]
    #[case(Some("gzip, br"), 200, false)]
    #[case(Some("gzip, gzip"), 200, true)]
    #[case(Some("x-gzip, br"), 200, false)]
    #[case(Some("x@bad"), 200, false)]
    #[case(Some("gzip"), 204, true)]
    // A trailing comma is an element the sender left blank, not whitespace: the
    // walk that made this look clean was the recipient's, which drops it.
    #[case(Some("gzip, "), 200, true)]
    #[case(None, 200, false)]
    fn response_cases(
        #[case] ce: Option<&str>,
        #[case] status: u16,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = ContentEncodingAndTypeConsistent;

        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        if let Some(v) = ce {
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&[("content-encoding", v)]);
        }

        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        if expect_violation {
            assert!(violation.is_some());
        } else {
            assert!(violation.is_none());
        }
        Ok(())
    }

    #[rstest]
    #[case(Some("gzip, gzip"), true)]
    #[case(Some("x@bad"), false)]
    #[case(Some("gzip"), false)]
    #[case(None, false)]
    fn request_cases(
        #[case] ce: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = ContentEncodingAndTypeConsistent;

        let mut tx = crate::test_helpers::make_test_transaction();
        if let Some(v) = ce {
            tx.request.headers =
                crate::test_helpers::make_headers_from_pairs(&[("content-encoding", v)]);
        }

        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        if expect_violation {
            assert!(violation.is_some());
        } else {
            assert!(violation.is_none());
        }
        Ok(())
    }

    /// `Content-Encoding = #content-coding`, so an empty field value is a list
    /// with no element in it and a comma with nothing beside it is an element
    /// the sender left blank. This test used to say the trailing comma was
    /// "accepted", which was true only because the recipient's list walk had
    /// dropped the element before anything could see it — the walk §5.6.1.2
    /// prescribes to the peer *reading* the value, where §5.6.1.1 forbids the
    /// sender to write one.
    ///
    /// Both directions, because both halves may carry the field. Two field lines
    /// each holding a coding are one list and no finding: the empty element is
    /// looked for inside a line, never across the join.
    #[rstest]
    #[case(true, &["gzip, "], Some("list_member_empty"))]
    #[case(true, &["gzip,,br"], Some("list_member_empty"))]
    #[case(true, &[","], Some("list_member_empty"))]
    #[case(true, &[",gzip"], Some("list_member_empty"))]
    #[case(false, &["gzip,,br"], Some("list_member_empty"))]
    #[case(false, &["gzip,"], Some("list_member_empty"))]
    #[case(true, &[""], None)]
    #[case(true, &["  "], None)]
    #[case(false, &[""], None)]
    #[case(true, &["gzip"], None)]
    #[case(true, &["gzip", "br"], None)]
    fn a_trailing_comma_is_an_element_and_the_space_beside_it_is_not(
        #[case] on_request: bool,
        #[case] lines: &[&str],
        #[case] expected: Option<&str>,
    ) {
        let rule = ContentEncodingAndTypeConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut section = hyper::HeaderMap::new();
        for line in lines {
            section.append(
                hyper::header::HeaderName::from_static("content-encoding"),
                hyper::header::HeaderValue::from_str(line).expect("a header value"),
            );
        }
        if on_request {
            tx.request.headers = section;
        } else {
            tx.response.as_mut().unwrap().headers = section;
        }

        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        match expected {
            Some(id) => assert_eq!(
                violation.map(|v| v.violation),
                Some(id.to_string()),
                "{lines:?} on {}",
                if on_request { "request" } else { "response" }
            ),
            None => assert!(violation.is_none(), "{lines:?} drew {violation:?}"),
        }
    }
    #[test]
    fn duplicate_across_multiple_header_fields_reports_violation_response() -> anyhow::Result<()> {
        let rule = ContentEncodingAndTypeConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        // Two header fields both mentioning 'gzip' should be treated as duplicate
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[("content-encoding", "gzip")]);
        hm.append("content-encoding", HeaderValue::from_static("gzip"));
        tx.response.as_mut().unwrap().headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        Ok(())
    }

    #[test]
    fn duplicate_across_multiple_header_fields_reports_violation_request() -> anyhow::Result<()> {
        let rule = ContentEncodingAndTypeConsistent;
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[("content-encoding", "gzip")]);
        hm.append("content-encoding", HeaderValue::from_static("gzip"));
        tx.request.headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        Ok(())
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_encoding_and_type_consistent",
        ]);
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    #[test]
    fn needs_no_response() {
        let rule = ContentEncodingAndTypeConsistent;
        assert!(!rule.needs_response());
    }

    /// The status code is the subject, and the inference this rule keeps names
    /// no sentence — which is what separates it from the 304's verdict, now made
    /// by `status_304_representation_metadata` against the whole class of
    /// representation header fields.
    ///
    /// **The 304 row asserts a silence and it is the point of the table.** The
    /// same message under a `100` or a `204` draws the inference; under a `304`
    /// this rule says nothing, because answering there with a claim about
    /// `Content-Encoding` alone is what left the stated finding unreachable for
    /// every other member of the class.
    #[rstest]
    #[case(100, Some("status_metadata_redundant"))]
    #[case(204, Some("status_metadata_redundant"))]
    #[case(304, None)]
    fn a_bodyless_response_carrying_a_coding_answers_to_its_status(
        #[case] status: u16,
        #[case] violation: Option<&str>,
    ) -> anyhow::Result<()> {
        let rule = ContentEncodingAndTypeConsistent;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-encoding", "gzip")]);

        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        match violation {
            None => assert!(
                found.is_empty(),
                "{status}: expected silence, got {found:?}"
            ),
            Some(id) => {
                assert_eq!(found.len(), 1, "{status}: {found:?}");
                assert_eq!(found[0].violation, id, "{status}");
                assert_eq!(found[0].severity, crate::lint::Severity::Info, "{status}");
                // The inference names no sentence, which is why it is a
                // separate entry from the one § 15.4.5 states.
                assert!(found[0].cite.is_none(), "{status}: {}", found[0].message);
            }
        }
        Ok(())
    }
}
