// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::domain::preferred_name_syntax_defect;
use crate::helpers::headers::{combined_field_value_as_written, trim_ows};
use crate::helpers::mailbox::{parse_mailbox, MailboxDefect};
use crate::helpers::shown::shown_in_finding;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::domain::{
    preferred_name_defect, DOMAIN_LABEL_CHARACTER_FORBIDDEN, DOMAIN_LABEL_EDGE_HYPHEN_FORBIDDEN,
    DOMAIN_LABEL_EMPTY, DOMAIN_LABEL_LENGTH_INVALID, DOMAIN_NAME_LENGTH_INVALID, RFC_1035_2_3_1,
    RFC_1035_2_3_4,
};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::mailbox::{
    syntax_defect, MAILBOX_ANGLE_ADDR_MISSING, MAILBOX_ANGLE_ADDR_TERMINATOR_MISSING,
    MAILBOX_ATOM_CHARACTER_FORBIDDEN, MAILBOX_ATOM_EMPTY, MAILBOX_AT_SIGN_MISSING,
    MAILBOX_COMMENT_CHARACTER_FORBIDDEN, MAILBOX_COMMENT_TERMINATOR_MISSING,
    MAILBOX_DISPLAY_NAME_WORD_MISSING, MAILBOX_DOMAIN_LITERAL_CHARACTER_FORBIDDEN,
    MAILBOX_DOMAIN_LITERAL_TERMINATOR_MISSING, MAILBOX_DOMAIN_MISSING, MAILBOX_EMPTY,
    MAILBOX_LIST_SEPARATOR_FORBIDDEN, MAILBOX_LOCAL_PART_MISSING, MAILBOX_QUOTED_PAIR_MALFORMED,
    MAILBOX_QUOTED_STRING_CHARACTER_FORBIDDEN, MAILBOX_QUOTED_STRING_TERMINATOR_MISSING,
    MAILBOX_TRAILING_CHARACTER_FORBIDDEN, RFC_5322_3_2_1, RFC_5322_3_2_2, RFC_5322_3_2_3,
    RFC_5322_3_2_4, RFC_5322_3_2_5, RFC_5322_3_4, RFC_5322_3_4_1,
};
use crate::violations::ViolationDef;

pub struct FromHeaderEmailSyntax;

/// The defects this rule reports. None of them is its own: the eighteen
/// `mailbox_*` belong to the production RFC 9110 § 10.1.2 imports rather than
/// to the field that imports it, and the five `domain_*` are the preferred name
/// syntax any field carrying a host name is answered by — `cookie_domain_valid`
/// declares those same five. **The second field line is not this rule's defect
/// either**, and it is the last of them: § 5.3 states it about any field whose
/// definition offers no list alternative, so the id is the one every singleton
/// in the tree reports with — what stays here is the *reason*, which is this
/// field's alone and is the sharpest of the five singletons that carry one.
static DECLARED: &[&ViolationDef] = &[
    &FIELD_LINE_DUPLICATED,
    &MAILBOX_EMPTY,
    &MAILBOX_LIST_SEPARATOR_FORBIDDEN,
    &MAILBOX_COMMENT_CHARACTER_FORBIDDEN,
    &MAILBOX_COMMENT_TERMINATOR_MISSING,
    &MAILBOX_QUOTED_STRING_CHARACTER_FORBIDDEN,
    &MAILBOX_QUOTED_STRING_TERMINATOR_MISSING,
    &MAILBOX_QUOTED_PAIR_MALFORMED,
    &MAILBOX_ATOM_CHARACTER_FORBIDDEN,
    &MAILBOX_ATOM_EMPTY,
    &MAILBOX_LOCAL_PART_MISSING,
    &MAILBOX_AT_SIGN_MISSING,
    &MAILBOX_DOMAIN_MISSING,
    &MAILBOX_DOMAIN_LITERAL_CHARACTER_FORBIDDEN,
    &MAILBOX_DOMAIN_LITERAL_TERMINATOR_MISSING,
    &MAILBOX_ANGLE_ADDR_MISSING,
    &MAILBOX_ANGLE_ADDR_TERMINATOR_MISSING,
    &MAILBOX_DISPLAY_NAME_WORD_MISSING,
    &MAILBOX_TRAILING_CHARACTER_FORBIDDEN,
    &DOMAIN_NAME_LENGTH_INVALID,
    &DOMAIN_LABEL_EMPTY,
    &DOMAIN_LABEL_LENGTH_INVALID,
    &DOMAIN_LABEL_EDGE_HYPHEN_FORBIDDEN,
    &DOMAIN_LABEL_CHARACTER_FORBIDDEN,
];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_10_1_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("10.1.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-10.1.2",
    note: "`From = mailbox` — one address, imported by reference from RFC 5322 §3.4; the section's three other requirements are about parties and intents a capture does not state",
};
const RFC_9110_10_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("10.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-10.1",
    note: "Request context fields — the sentence behind the scope, since there is no response half of this field",
};
const RFC_9110_5_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("5.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-5.5",
    note: "Singleton fields, and the `OWS` a parser must exclude before evaluating a field value",
};
const RFC_9110_2_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-2.2",
    note: "The MUST NOT that makes a value outside the field's ABNF a finding",
};
const RFC_5322_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 5322",
    section: Some("4"),
    url: "https://www.rfc-editor.org/rfc/rfc5322.html#section-4",
    note: "Obsolete syntax: MUST NOT be generated, MUST be accepted by a receiver — this rule reports on the generator",
};
const RFC_1123_2_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 1123",
    section: Some("2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc1123.html",
    note: "Relaxes RFC 1035's first-character rule to a letter or a digit",
};

impl RuleMeta for FromHeaderEmailSyntax {
    fn id(&self) -> &'static str {
        "from_header_email_syntax"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "This rule measures the `From` request header against the one production RFC 9110 §10.1.2 gives it: `From = mailbox`, imported by reference from RFC 5322 §3.4. It is a single mailbox and not a list — `mailbox-list` is defined two lines below it in the same section and is not what the field imports — so a comma outside every `quoted-string`, `comment` and `angle-addr` is reported, and so is a second `From` field line, which a recipient recombines into exactly that comma-separated shape (RFC 9110 §5.3). The value is read one `char` per octet, so an octet above %x7E is named at the character class that excludes it rather than folded into a claim about UTF-8; RFC 5322 writes `atext`, `qtext`, `ctext` and `dtext` as ranges that all stop at %x7E. Parenthesised comments and folding whitespace are part of the grammar and are accepted wherever `CFWS` may appear — `alice@example.com (Alice)` is one conforming mailbox. Only §3's grammar is accepted: §4's obsolete alternatives must be accepted by a receiver and must not be generated, and this rule reports on senders. One finding is weaker than the rest and says so in its own text: a `dot-atom` domain outside RFC 1035 §2.3.1's preferred name syntax (an `_`, a label opening or closing on `-`, a label over 63 characters) is a conforming `dot-atom` and is reported as advice. §10.1.2's three other requirements are declined and none of them is about syntax: the user agent SHOULD NOT that turns on whether the user configured the field, the SHOULD on a *robotic* user agent, and the SHOULD NOT on a server *using* the field for access control are each about a party or an intent no captured message states. RFC 5322's own advice to its generators — prefer a `dot-atom` local-part over a quoted one (§3.4.1), keep comments out of address fields (§3.4) — is likewise not enforced: RFC 9110 imports a production, not the document's style guidance."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_10_1_2,
            RFC_9110_10_1,
            RFC_9110_5_3,
            RFC_9110_5_5,
            RFC_9110_2_2,
            RFC_5322_3_2_1,
            RFC_5322_3_2_2,
            RFC_5322_3_2_3,
            RFC_5322_3_2_4,
            RFC_5322_3_2_5,
            RFC_5322_3_4,
            RFC_5322_3_4_1,
            RFC_5322_4,
            RFC_1035_2_3_1,
            RFC_1035_2_3_4,
            RFC_1123_2_1,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// `From` is defined in § 10.1, *Request Context Fields* — the section is
    /// about the party the field names, and there is no response half of it for
    /// a server to write.
    ///
    /// cite(RFC 9110 § 10.1): "The request header fields below provide additional information about the request context, including information about the user, user agent, and resource behind the request."
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the section's own example)"),
                snippet: "GET / HTTP/1.1\nFrom: spider-admin@example.org",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(display-name and angle-addr)"),
                snippet: "GET / HTTP/1.1\nFrom: Alice <alice@example.com>",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a comma inside a quoted display-name is data)"),
                snippet: "GET / HTTP/1.1\nFrom: \"Doe, John\" <john@example.com>",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a parenthesized comment is part of the grammar)"),
                snippet: "GET / HTTP/1.1\nFrom: alice@example.com (Alice)",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(domain-literal)"),
                snippet: "GET / HTTP/1.1\nFrom: alice@[192.0.2.1]",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(two addresses — the field holds one mailbox, not a mailbox-list)"),
                snippet: "GET / HTTP/1.1\nFrom: Alice <alice@example.com>, bob@example.org",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(two field lines, which a recipient recombines with a comma)"),
                snippet: "GET / HTTP/1.1\nFrom: alice@example.com\nFrom: bob@example.org",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(no at-sign)"),
                snippet: "GET / HTTP/1.1\nFrom: not-an-email",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(empty domain)"),
                snippet: "GET / HTTP/1.1\nFrom: alice@",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(unbalanced angle-brackets)"),
                snippet: "GET / HTTP/1.1\nFrom: Alice <alice@example.com",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(obs-phrase — a bare dot in a display-name)"),
                snippet: "GET / HTTP/1.1\nFrom: John Q. Public <jqp@example.com>",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a dot-atom domain outside the preferred name syntax)"),
                snippet: "GET / HTTP/1.1\nFrom: alice@my_host.example",
            },
        ]
    }
}

impl Rule for FromHeaderEmailSyntax {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let req = &tx.request;

        // A request with no `From` — which is nearly all of them, since § 10.1.2
        // says the field is rarely sent — ends the rule at one field probe.
        //
        // Read as the sender wrote it, one `char` per octet. The `to_str` this
        // replaced answered "From header value is not valid UTF-8" for any octet
        // above %x7E: a claim about an encoding where the truth is about a value,
        // and the octets it hid are exactly the ones no production here admits,
        // since RFC 5322 writes every character class as a range stopping at
        // %x7E.
        //
        // The header section only. Whether *any* field may appear in a trailer
        // section is § 6.5.1's deny-by-default question and
        // `trailer_fields_valid`'s finding, and an address identifying
        // the user who sent a request cannot arrive after the request's content.
        //
        // cite(RFC 9110 § 10.1.2): "The "From" header field contains an Internet email address for a human user who controls the requesting user agent."
        // cite(RFC 9110 § 10.1.2): "The address ought to be machine-usable, as defined by "mailbox" in Section 3.4 of [RFC5322]"
        // cite(RFC 9110 § 10.1.2): "mailbox = <mailbox, see [RFC5322], Section 3.4>"
        let Some(value) = combined_field_value_as_written(&req.headers, "from") else {
            return Vec::new();
        };

        let lines = req.headers.get_all("from").iter().count();
        let repeated = (lines > 1).then(|| {
                // `From`'s value is one `mailbox`, and neither of that production's
                // alternatives is a comma-separated list — so § 5.3's exception does
                // not apply and one message carries at most one `From` line.
                //
                // The count has to be taken before the value is parsed, because the
                // recombination is not detectable afterwards in the way it is for
                // most singletons: RFC 5322 § 3.4 defines `mailbox-list` two lines
                // under `mailbox` with a comma as its separator, so what a recipient
                // joins two `From` lines into is a well-formed production of the same
                // document — just not the one this field imports.
                //
                // The preamble is `helpers::headers::singleton_field_preamble`'s.
                // What is appended is the sharpest of the five: the other four join
                // into something malformed or into a reference naming the wrong
                // resource, and this one joins into a *well-formed production of the
                // same document* — `mailbox-list`, two lines below `mailbox` in
                // RFC 5322 § 3.4 and not imported by this field.
                ctx.report_with(&FIELD_LINE_DUPLICATED, format!(
                    "{}. The comma a recipient joins them with is `mailbox-list`'s separator (RFC 5322 §3.4), a production this field does not import, so the joined value names no one address",
                    crate::helpers::headers::singleton_field_preamble(
                        "From",
                        lines,
                        &shown_in_finding(&value),
                        "its value is a single RFC 5322 `mailbox`, which has no comma-separated-list alternative",
                    )
                ))
        });

        // Single-finding body behind an Option, over one value: `?` ends it
        // early, and the one finding (or none) becomes the vector.
        let finding = |value: &str| -> Option<Violation> {
            // `OWS` and only `OWS`. The value carries one `char` per octet, so U+00A0
            // in it is the octet %xA0 — `obs-text`, which is whitespace in no
            // document and which `str::trim` removed before any check saw it.
            //
            // cite(RFC 9110 § 5.5): "A field value does not include leading or trailing whitespace.  When a specific version of HTTP allows such whitespace to appear in a message, a field parsing implementation MUST exclude such whitespace prior to evaluating the field value."
            let value = trim_ows(value);

            if value.is_empty() {
                // The argument is on the def, which is the mailbox production's
                // and not this field's. What is this rule's own is the sentence
                // that makes an off-grammar value reportable at all: RFC 9110
                // hands `From` a production and forbids generating anything that
                // does not derive from it.
                //
                // cite(RFC 9110 § 2.2): "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules."
                return Some(ctx.report_with(
                    &MAILBOX_EMPTY,
                    "From is present with an empty value. `From = mailbox`, both of that production's alternatives contain an `addr-spec`, and `addr-spec = local-part \"@\" domain` writes an at-sign the value does not have — so no empty value derives from the field's grammar"
                        .to_string(),
                ));
            }

            match parse_mailbox(value) {
                Ok(parsed) => {
                    // Both `?`s below are "there is nothing to report" and not a
                    // failure: the first is a sender who wrote a `domain-literal`,
                    // the second a host name already in the preferred syntax. Said
                    // here because the operator reads the same three characters as
                    // an error path everywhere else in this file, and because
                    // `clippy::question_mark` refuses the `let ... else` spelling
                    // that would have said it in code.
                    let domain = parsed.domain_name?;
                    let defect = preferred_name_syntax_defect(&domain)?;
                    // The weakest finding here, and it is worded as the weaker thing
                    // it is. A `dot-atom` domain outside the preferred name syntax —
                    // `alice@my_host.example`, where `_` is an `atext` — derives from
                    // the field's grammar perfectly well, so §2.2's MUST NOT does not
                    // reach it. What reaches it is that RFC 5322 hands the domain to
                    // the documents that define host names and says so, and RFC 9110
                    // asks for an address that is machine-usable. That is advice, and
                    // it is separated from the syntax findings rather than flattened
                    // into one "invalid domain" message with them, because a reader
                    // who is told a value is malformed will go and change it.
                    //
                    // A `domain-literal` reaches none of this: `[192.0.2.1]` is an
                    // address, not a name, so the helper is asked only for the
                    // `dot-atom` form.
                    //
                    // The five defects it can answer with are the shared
                    // `domain_*` ones, which is what an operator who considers
                    // the preferred name syntax advisory now tunes once for
                    // every field carrying a name rather than once per rule.
                    //
                    // cite(RFC 5322 § 3.4.1): "In the dot-atom form, this is interpreted as an Internet domain name (either a host name or a mail exchanger name) as described in [RFC1034], [RFC1035], and [RFC1123]."
                    // cite(RFC 5322 § 3.4.1): "It is therefore incumbent upon implementations to conform to the syntax of addresses for the context in which they are used."
                    Some(ctx.report_with(
                        preferred_name_defect(&defect),
                        format!(
                            "From names the domain '{}', which is a conforming `dot-atom` but not an Internet domain name in RFC 1035 §2.3.1's preferred syntax: {}. This is advice, not a violation — RFC 5322 §3.4.1 hands the domain to the host-name documents rather than restricting it itself, and RFC 9110 §10.1.2 asks only that the address be machine-usable",
                            shown_in_finding(&domain),
                            defect.message()
                        ),
                    ))
                }
                Err(MailboxDefect::ListSeparator) => {
                    // The rule's premise. RFC 9110 imports `mailbox`, and RFC 5322
                    // § 3.4 prints `mailbox-list` two lines below it — so a
                    // comma-separated `From` is a value from the neighbouring
                    // production, and the field has room for one address.
                    //
                    // The previous rule validated a `mailbox-list`, published
                    // `From: Alice <alice@example.com>, bob@example.org` to operators
                    // as a compliant example, and so had nothing to report here.
                    Some(ctx.report_with(
                        &MAILBOX_LIST_SEPARATOR_FORBIDDEN,
                        format!(
                            "From value '{}' carries a comma outside every quoted-string, comment and angle-addr — `mailbox-list`'s separator, in a field whose value is one `mailbox`. RFC 5322 §3.4 defines the list form two lines below the one RFC 9110 §10.1.2 imports, so a request that means to name two people has no way to say so in this field",
                            shown_in_finding(value)
                        ),
                    ))
                }
                Err(MailboxDefect::Syntax(defect)) => {
                    // Everything else the grammar refuses, including every `obs-`
                    // alternative — `obs-phrase`'s bare `.` in a display-name,
                    // `obs-angle-addr`'s source route, `obs-domain`'s whitespace
                    // around the dots. § 4 admits them for a *receiver* and forbids
                    // generating them in the same sentence, which is the half that
                    // applies to the party this rule reports on — the sentence this
                    // rule reads, where the sentence each defect breaks is on its
                    // own def.
                    //
                    // cite(RFC 5322 § 4): "Though these syntactic forms MUST NOT be generated according to the grammar in section 3, they MUST be accepted and parsed by a conformant receiver."
                    Some(ctx.report_with(
                        syntax_defect(defect),
                        format!(
                            "From value '{}' is not an RFC 5322 §3.4 `mailbox`: {} (RFC 9110 §10.1.2)",
                            shown_in_finding(value),
                            defect.message()
                        ),
                    ))
                }
            }
        };

        // The repetition is one finding, and each distinct line is still an
        // address its sender wrote.
        if let Some(repeated) = repeated {
            let mut out = vec![repeated];
            let mut read: Vec<String> = Vec::new();
            for hv in req.headers.get_all("from") {
                let line = crate::helpers::headers::field_line_as_written(hv);
                if !read.contains(&line) {
                    out.extend(finding(&line));
                    read.push(line);
                }
            }
            return out;
        }
        Vec::from_iter(finding(&value))
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &FromHeaderEmailSyntax;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// The `mailbox` defects no other test drove through the rule, one row
    /// each; an octet above %x7F is written as the octet, since that is the
    /// value a comment, a quoted-string or a quoted-pair refuses.
    #[rstest]
    #[case(b"a@example.com (x\xc3\xa9)", "mailbox_comment_character_forbidden")]
    #[case(b". <a@example.com>", "mailbox_display_name_word_missing")]
    #[case(b"a@[a[b]", "mailbox_domain_literal_character_forbidden")]
    #[case(b"\"\\\xc3\xa9\"@example.com", "mailbox_quoted_pair_malformed")]
    #[case(
        b"\"a\xc3\xa9b\"@example.com",
        "mailbox_quoted_string_character_forbidden"
    )]
    fn each_mailbox_defect_is_reported_by_the_rule(#[case] value: &[u8], #[case] id: &str) {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_octet_pairs(&[("from", value)]);
        let found = crate::test_helpers::run_rule_all(
            &FromHeaderEmailSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "from_header_email_syntax",
            ]),
        );
        let drawn: Vec<&str> = found.iter().map(|v| v.violation.as_ref()).collect();
        assert!(
            drawn.contains(&id),
            "{:?} drew {drawn:?}, not {id}",
            String::from_utf8_lossy(value)
        );
    }

    fn judge(headers: hyper::HeaderMap) -> Option<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = headers;
        let config =
            crate::test_helpers::make_test_config_with_enabled_rules(&["from_header_email_syntax"]);
        crate::test_helpers::run_rule(
            &FromHeaderEmailSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        )
    }

    fn judge_value(from: &str) -> Option<Violation> {
        judge(crate::test_helpers::make_headers_from_pairs(&[(
            "from", from,
        )]))
    }

    #[rstest]
    #[case("spider-admin@example.org")]
    #[case("Alice <alice@example.com>")]
    #[case("<alice@example.com>")]
    #[case("\"Doe, John\" <john@example.com>")]
    #[case("alice@example.com (Alice)")]
    // A comma inside a `comment`, which `ctext` admits — and `comment` names
    // itself, so this is the value that says why the list-separator search here
    // is a reader and not a bracket-aware splitter.
    #[case("Alice (a, b) <alice@example.com>")]
    #[case("alice@[192.0.2.1]")]
    #[case("first.last@sub.example.com")]
    fn conforming_mailboxes_are_silent(#[case] from: &str) {
        assert_eq!(judge_value(from).map(|v| v.message), None);
    }

    /// The premise. Both halves are asserted on the exact sentence, because the
    /// two findings a comma can produce — a list where one address goes, and a
    /// second field line — are written in different branches and read alike.
    /// The repetition is one finding and each distinct line is still read.
    #[rstest::rstest]
    #[case::bad_first(&["not-a-mailbox", "b@example.com"], 2)]
    #[case::two_good(&["a@example.com", "b@example.com"], 1)]
    #[case::same_bad_twice(&["not-a-mailbox", "not-a-mailbox"], 2)]
    fn a_repeated_from_is_still_read_line_by_line(#[case] lines: &[&str], #[case] expected: usize) {
        let pairs: Vec<(&str, &str)> = lines.iter().map(|l| ("from", *l)).collect();
        let tx = crate::test_helpers::make_test_transaction_with_headers(&pairs);
        let found = crate::test_helpers::run_rule_all(
            &FromHeaderEmailSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "from_header_email_syntax",
            ]),
        );
        assert_eq!(found.len(), expected, "{lines:?}: {found:?}");
        assert_eq!(found[0].violation, "field_line_duplicated");
    }

    #[test]
    fn a_comma_separated_from_is_a_mailbox_list() {
        let v = judge_value("Alice <alice@example.com>, bob@example.org")
            .expect("a mailbox-list is a finding");
        assert!(
            v.message
                .contains("`mailbox-list`'s separator, in a field whose value is one `mailbox`"),
            "{}",
            v.message
        );
    }

    #[test]
    fn a_second_from_line_is_the_same_defect_arriving_by_recombination() {
        let v = judge(crate::test_helpers::make_headers_from_pairs(&[
            ("from", "alice@example.com"),
            ("from", "bob@example.org"),
        ]))
        .expect("two field lines are a finding");
        // Pinned whole. The finding is written in two functions now -- the shared
        // preamble and this field's own second sentence -- and an assertion that
        // stops at the preamble would still pass if the half naming
        // `mailbox-list` went missing, which is the half that says what is
        // actually wrong here.
        assert_eq!(
            v.message,
            "From is written on 2 header lines, which recombine into the one value \
             'alice@example.com,bob@example.org'; the field is a singleton — its value is a \
             single RFC 5322 `mailbox`, which has no comma-separated-list alternative — so a \
             sender must not generate more than one field line for it (RFC 9110 §5.3). The comma \
             a recipient joins them with is `mailbox-list`'s separator (RFC 5322 §3.4), a \
             production this field does not import, so the joined value names no one address"
        );
        // The id is § 5.3's, which every singleton in the tree reports with; the
        // second sentence of the message is what stays this field's.
        assert_eq!(v.violation, "field_line_duplicated");
    }

    #[rstest]
    #[case("", "is present with an empty value")]
    #[case("   ", "is present with an empty value")]
    #[case("not-an-email", "ends where the addr-spec has its \"@\"")]
    #[case("alice@", "ends where the addr-spec has a domain")]
    #[case("@example.com", "'@' where the addr-spec has a local-part")]
    #[case("Alice <alice@example.com", "ends where the angle-addr has its \">\"")]
    #[case(
        "John Q. Public <jqp@example.com>",
        "the display-name holds '.', which no atext admits"
    )]
    fn malformed_values_name_the_construct_that_stopped(
        #[case] from: &str,
        #[case] expected: &str,
    ) {
        let v = judge_value(from).unwrap_or_else(|| panic!("expected a finding for {from:?}"));
        assert!(v.message.contains(expected), "{}", v.message);
    }

    /// A whitespace-only value is the empty one: §5.5 makes excluding that
    /// whitespace a MUST on the parser, so the two spellings are one value and
    /// the `str::trim` this replaced would also have removed %xA0.
    #[test]
    fn a_whitespace_only_value_is_the_empty_value() {
        let v = judge_value(" \t ").expect("a finding");
        assert!(v.message.contains("empty value"), "{}", v.message);
        let v = judge(crate::test_helpers::make_headers_from_octet_pairs(&[(
            "from", b"\xa0",
        )]))
        .expect("a finding");
        assert!(
            !v.message.contains("empty value"),
            "%xA0 is obs-text, not whitespace: {}",
            v.message
        );
    }

    /// The `obs-text` class. The reader this replaced answered "not valid UTF-8"
    /// — a claim about an encoding, made about a message, where the truth is one
    /// octet in one value.
    #[test]
    fn an_obs_text_octet_is_named_at_the_production_that_excludes_it() {
        let v = judge(crate::test_helpers::make_headers_from_octet_pairs(&[(
            "from",
            b"alic\xe9@example.com",
        )]))
        .expect("a finding");
        assert!(v.message.contains("0xE9"), "{}", v.message);
        assert!(!v.message.contains("UTF-8"), "{}", v.message);
    }

    /// The weakest finding says which document it comes from and that it is
    /// advice, because `_` is an `atext` and the value derives from the field's
    /// grammar.
    #[test]
    fn a_dot_atom_domain_outside_the_preferred_syntax_is_advice() {
        let v = judge_value("alice@my_host.example").expect("a finding");
        assert!(
            v.message.contains("advice, not a violation"),
            "{}",
            v.message
        );
        assert!(v.message.contains("preferred syntax"), "{}", v.message);
        // And the bracketed form is not asked the question at all.
        assert_eq!(judge_value("alice@[192.0.2.1]").map(|v| v.message), None);
    }

    /// One message shape, many names. Each row is a value whose defect the
    /// grammar refuses in a different production, and the last two are the
    /// interesting pair: a comma keeps a name of its own because what it says
    /// is that a list was written where one address goes, and an underscore in
    /// the domain half reports under the *shared* name every field carrying a
    /// host name reports it under — the same id `cookie_domain_valid` emits.
    #[rstest]
    #[case("", "mailbox_empty")]
    #[case("not-an-email", "mailbox_at_sign_missing")]
    #[case("alice@", "mailbox_domain_missing")]
    #[case("@example.com", "mailbox_local_part_missing")]
    #[case("alice.@example.com", "mailbox_atom_empty")]
    #[case("Alice <alice@example.com", "mailbox_angle_addr_terminator_missing")]
    #[case("John Q. Public <jqp@example.com>", "mailbox_atom_character_forbidden")]
    // A display-name beside a *bare* addr-spec: the "<" a `name-addr` wants is
    // absent from the value, which is the reading the entry above is for.
    #[case("Someone a@example.com", "mailbox_angle_addr_missing")]
    #[case("alice@exa mple.com", "mailbox_trailing_character_forbidden")]
    #[case("a@b.com (unclosed", "mailbox_comment_terminator_missing")]
    #[case("\"unclosed@example.com", "mailbox_quoted_string_terminator_missing")]
    #[case("alice@[192.0.2.1", "mailbox_domain_literal_terminator_missing")]
    #[case(
        "Alice <alice@example.com>, bob@example.org",
        "mailbox_list_separator_forbidden"
    )]
    #[case("alice@my_host.example", "domain_label_character_forbidden")]
    fn each_finding_names_the_defect_behind_it(#[case] from: &str, #[case] violation: &str) {
        let v = judge_value(from).unwrap_or_else(|| panic!("expected a finding for {from:?}"));
        assert_eq!(v.violation, violation, "{}", v.message);
    }

    /// The rule's configured severity does not answer for what it reports:
    /// `[violations.mailbox_at_sign_missing]` is what moves this one, and it
    /// moves it in every rule that reports it.
    ///
    /// **Asserted against two different values, because it once was not.**
    /// The defect's default was `warn` where the rule's was `error`, so the
    /// test read the split off a single number — and when the defect became
    /// `error` like the rule, the assertion failed while proving nothing
    /// either way. The override is what makes the claim demonstrable
    /// whatever the two defaults happen to be.
    #[test]
    fn the_defect_carries_its_severity_and_the_rule_does_not() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("from", "not-an-email")]);
        let severity = |config: &crate::config::Config| {
            crate::test_helpers::run_rule(
                &FromHeaderEmailSyntax,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                config,
            )
            .expect("a finding")
            .severity
        };

        let mut config =
            crate::test_helpers::make_test_config_with_enabled_rules(&["from_header_email_syntax"]);
        assert_eq!(
            severity(&config),
            crate::lint::Severity::Error,
            "with nothing said about the violation, the finding takes the defect's own default"
        );

        crate::test_helpers::override_violation_severity(
            &mut config,
            "mailbox_at_sign_missing",
            "info",
        );
        assert_eq!(
            severity(&config),
            crate::lint::Severity::Info,
            "and the violation's own table is what moves it, not the rule's"
        );
    }

    #[test]
    fn a_request_with_no_from_is_silent() {
        assert!(judge(crate::test_helpers::make_headers_from_pairs(&[])).is_none());
    }

    #[test]
    fn needs_no_response() {
        assert!(!FromHeaderEmailSyntax.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let cfg =
            crate::test_helpers::make_test_config_with_enabled_rules(&["from_header_email_syntax"]);
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// Nothing runs a rule's own `examples()` through the engine, so a
    /// `Compliant` value the rule rejects is published as guidance.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::Compliance;
        let mut saw_a_finding = false;
        for ex in FromHeaderEmailSyntax.examples() {
            let mut lines = ex.snippet.lines();
            let start = lines.next().expect("an example has a start line");
            assert!(
                start.ends_with(" HTTP/1.1"),
                "this guard files an example's fields onto the request: {start:?}"
            );
            let fields: Vec<(&str, &str)> = lines
                .filter(|l| !l.trim().is_empty())
                .map(|l| {
                    l.split_once(": ")
                        .unwrap_or_else(|| panic!("not a header line: {l:?}"))
                })
                .collect();
            let found = judge(crate::test_helpers::make_headers_from_pairs(&fields));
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
}
