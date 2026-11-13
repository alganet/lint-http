// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::delta_seconds::{
    DELTA_SECONDS_CHARACTER_FORBIDDEN, DELTA_SECONDS_EMPTY, RFC_9111_1_2_2,
};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::quoted_pair::QUOTED_PAIR_MALFORMED;
use crate::violations::quoted_string::{
    quoted_string_defect, QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    QUOTED_STRING_DELIMITER_MISSING, QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN, RFC_9110_5_6_4,
};
use crate::violations::strict_transport_security::{
    RFC_6797_6_1, RFC_6797_6_1_1, RFC_6797_6_1_2, RFC_6797_7_2,
    STRICT_TRANSPORT_SECURITY_DIRECTIVE_DUPLICATED, STRICT_TRANSPORT_SECURITY_DIRECTIVE_EMPTY,
    STRICT_TRANSPORT_SECURITY_DIRECTIVE_IGNORED, STRICT_TRANSPORT_SECURITY_DIRECTIVE_VALUE_EMPTY,
    STRICT_TRANSPORT_SECURITY_DIRECTIVE_VALUE_FORBIDDEN,
    STRICT_TRANSPORT_SECURITY_DIRECTIVE_VALUE_MISSING, STRICT_TRANSPORT_SECURITY_EMPTY,
    STRICT_TRANSPORT_SECURITY_FORBIDDEN, STRICT_TRANSPORT_SECURITY_MAX_AGE_MISSING,
};
use crate::violations::token::{
    token_character, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN, TOKEN_EMPTY,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::ViolationDef;

pub struct StrictTransportSecurityValid;

/// Six defects over two subjects, borrowed from a document RFC 6797 does not
/// name — and the reading that says it may be.
///
/// § 6.1 imports both productions from RFC 2616 § 2.2 by reference:
/// `directive-name = token`, `directive-value = token | quoted-string`. RFC
/// 2616's `token` is RFC 9110's `tchar` set, which is the judgment
/// `Sec-WebSocket-Extensions` reached from its own grammar — 2616 subtracts its
/// separators and CTLs from `CHAR`, and what is left is `tchar`. So the two
/// `token` entries transfer with nothing to decide.
///
/// **The `quoted-string` half genuinely differs, and half of the difference can
/// now arrive.** RFC 2616 writes `quoted-pair = "\" CHAR`, which admits an
/// escaped control octet § 5.6.4 refuses and refuses the `obs-text` § 5.6.4
/// admits. The escaped CTL still cannot reach this rule — a control octet does
/// not enter a `hyper::HeaderValue` — but the `obs-text` one does, because the
/// value is no longer read through `to_str`: it is read as the octets the sender
/// wrote, so `foo="a\<%xFF>"` reaches [`check_quoted_string`](crate::helpers::quoted_string::check_quoted_string) and is accepted
/// under § 5.6.4 where RFC 2616's production would refuse it. **That is an
/// under-report of one octet class in a superseded document's grammar, and it is
/// the deliberate answer**: § 5.6.4 is the escape a recipient applies today, and
/// no finding here claims otherwise. **A backslash before the closing DQUOTE
/// is where the two documents part.** RFC 2616's `qdtext` admits the
/// backslash, so `foo="ab\"` derives with it as `qdtext` and the DQUOTE as the
/// delimiter, while § 5.6.4 reads that DQUOTE as escaped and the string as
/// never closing. The value derives if either reading does, so it draws
/// nothing; `foo="ab\"c` derives under neither and draws
/// `quoted_string_delimiter_missing`. The whole value is read both ways,
/// because the reading decides where a directive ends and not only what it
/// holds.
///
/// `quoted_pair_malformed` and `quoted_string_control_character_forbidden` are
/// declared and unreachable for the one reason that survives an octet-wise read:
/// a control octet cannot enter a `hyper::HeaderValue`, whatever the rule does
/// with it afterwards.
static DECLARED: &[&ViolationDef] = &[
    &FIELD_LINE_DUPLICATED,
    &STRICT_TRANSPORT_SECURITY_EMPTY,
    &STRICT_TRANSPORT_SECURITY_DIRECTIVE_EMPTY,
    &STRICT_TRANSPORT_SECURITY_MAX_AGE_MISSING,
    &STRICT_TRANSPORT_SECURITY_DIRECTIVE_DUPLICATED,
    &STRICT_TRANSPORT_SECURITY_DIRECTIVE_VALUE_MISSING,
    &STRICT_TRANSPORT_SECURITY_DIRECTIVE_VALUE_FORBIDDEN,
    &STRICT_TRANSPORT_SECURITY_DIRECTIVE_VALUE_EMPTY,
    &STRICT_TRANSPORT_SECURITY_DIRECTIVE_IGNORED,
    &STRICT_TRANSPORT_SECURITY_FORBIDDEN,
    &DELTA_SECONDS_EMPTY,
    &DELTA_SECONDS_CHARACTER_FORBIDDEN,
    &TOKEN_EMPTY,
    &TOKEN_CHARACTER_FORBIDDEN,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &QUOTED_STRING_DELIMITER_MISSING,
    &QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN,
    &QUOTED_PAIR_MALFORMED,
    &QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    &QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
];

/// The sender's once-only rule for the field, stated by the field's own
/// document rather than inferred from § 5.3's exception clause. § 6.1's grammar
/// already puts the field outside that exception — the directives are
/// semicolon-separated and no alternative of the production is a comma list —
/// but § 7.1 says the same thing about the field lines directly, which is why
/// this rule cites both and not only the general sentence.
const RFC_6797_7_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6797",
    section: Some("7.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6797.html#section-7.1",
    note: "HTTP-over-Secure-Transport Request Type — the sentence obliging an \
           HSTS Host that includes the field to include only one of it",
};

/// What the recipient does with the second line, and the reason this finding
/// does not talk about recombination. § 5.2 joins repeated field lines with a
/// comma within a section, and for most singleton fields that joined value is
/// the hazard; here no recipient ever builds it. A UA takes the first line and
/// drops the rest, so the sender's second policy is not misread — it is not
/// read.
const RFC_6797_8_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6797",
    section: Some("8.1"),
    url: "https://www.rfc-editor.org/rfc/rfc6797.html#section-8.1",
    note: "Strict-Transport-Security Response Header Field Processing — the UA \
           processes only the first of several STS header fields",
};

impl RuleMeta for StrictTransportSecurityValid {
    fn id(&self) -> &'static str {
        "strict_transport_security_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "The `Strict-Transport-Security` response header signals HSTS policies. This rule ensures responses include the required `max-age` directive (a non-negative integer) and that optional directives `includeSubDomains` and `preload` are present without values. An unknown directive's value must still be a `token` or `quoted-string`, and the directive itself is reported at `warn` in a policy a user agent otherwise processes: §6.1 has the user agent ignore a directive it does not recognise, so `max-age=31536000; includeSub` is a policy that leaves subdomains out, and the finding names `includeSubDomains`, the directive the name is one slip from. Recognised means `max-age`, `includeSubDomains` and the preload list's `preload`; a policy the user agent discards whole is told that instead. A policy with no `max-age` names what it wrote in its place when that is one slip from it: `max-age-16000000`, or a bare `31536000`. The value is read as the octets the sender wrote, so an octet outside the `token` alphabet is reported where it lands rather than as an encoding verdict about the whole field.\\n\\n**The field may be written only once.** RFC 6797 §7.1: *\"If an STS header field is included, the HSTS Host MUST include only one such header field\"* — and §6.1's directives are semicolon-separated, so no alternative of the production is a comma-separated list and RFC 9110 §5.3's exception does not reach the field. What a recipient does about it is not §5.2's recombination: §8.1 has a UA *\"process only the first such header field\"*, so a second line is discarded rather than joined, and the policy in force is whichever one the server emitted first. The finding names every line, because which one is first is the whole answer."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_6797_6_1,
            RFC_6797_6_1_1,
            RFC_6797_6_1_2,
            RFC_6797_7_1,
            RFC_6797_7_2,
            RFC_6797_8_1,
            RFC_9110_5_3,
            RFC_9111_1_2_2,
            RFC_9110_5_6_2,
            RFC_9110_5_6_4,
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
                snippet: "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
            },
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "Strict-Transport-Security: max-age=0",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— the quoted-string form § 6.1.1 unescapes before reading"),
                snippet: "Strict-Transport-Security: max-age=\"63072000\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— missing `max-age`"),
                snippet: "Strict-Transport-Security: includeSubDomains",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— `max-age` not numeric"),
                snippet: "Strict-Transport-Security: max-age=abc",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— `max-age` requires a value, though the grammar makes one optional"),
                snippet: "Strict-Transport-Security: max-age; includeSubDomains",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— one directive, written twice in one policy"),
                snippet: "Strict-Transport-Security: max-age=100; max-age=200",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— every directive appears once, a flag as much as `max-age`, and names fold",
                ),
                snippet: "Strict-Transport-Security: max-age=31536000; includeSubDomains; includesubdomains",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a policy with nothing in it"),
                snippet: "Strict-Transport-Security:",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a directive no user agent recognises, so the subdomains are not covered"),
                snippet: "Strict-Transport-Security: max-age=31536000; includeSub",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— `includeSubDomains` is valueless"),
                snippet: "Strict-Transport-Security: max-age=63072000; includeSubDomains=1",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— an '=' and no value, which neither a token nor a quoted-string is, so the whole policy is ignored"),
                snippet: "Strict-Transport-Security: max-age=31536000; report=",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a trailing `;` opens a directive the sender never wrote"),
                snippet: "Strict-Transport-Security: max-age=15552000;",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— the transport the policy is about, stated by the request-target"),
                snippet: "GET https://example.com/ HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nStrict-Transport-Security: max-age=63072000",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— a policy on a response the request never secured; a UA ignores it, so the host is not protected at all",
                ),
                snippet: "GET http://example.com/ HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nStrict-Transport-Security: max-age=63072000; includeSubDomains",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some(
                    "— two policies, of which a UA reads the ten-minute one and discards the other",
                ),
                snippet: "HTTP/1.1 200 OK\nStrict-Transport-Security: max-age=600\nStrict-Transport-Security: max-age=15724800; includeSubDomains",
            },
        ]
    }
}

impl Rule for StrictTransportSecurityValid {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Vec<Violation> {
            // Only applicable to responses
            let Some(resp) = tx.response.as_ref() else {
                return Vec::new();
            };

            // A malformed STS header is not a weaker policy — the UA drops it whole and the
            // host is not treated as Known HSTS, which every syntax finding below says
            // through `IGNORED_WHOLE`, where the sentence is quoted.
            // Read as the octets the sender wrote. A `directive-name` is a
            // `token`, so an octet no `tchar` admits is the production's defect
            // and reports under the id below; inside a `directive-value`'s
            // `quoted-string` it is `qdtext`, which admits `obs-text`, so the
            // string reader was refusing a value this field generates.
            let lines = crate::helpers::headers::field_lines_as_written(
                &resp.headers,
                "strict-transport-security",
            );

            // **The second line is not read by anyone**, and that is what makes
            // this worth a finding of its own rather than the general untidiness
            // of a repeated field. § 6.1's directives are semicolon-separated,
            // so no alternative of the production is a comma list and § 5.3's
            // exception does not apply; § 7.1 then says the same thing about
            // this field directly. What a recipient does about it is § 8.1's
            // sentence, and it is not § 5.2's recombination — a UA takes the
            // first line and discards the rest, so the policy in force is
            // whichever one the server happened to emit first and the other one
            // is not a weaker policy but no policy. The finding names every line
            // for that reason: which one is first is the whole answer, and an
            // operator reading it needs to see that the line they meant is the
            // one being dropped.
            // cite(RFC 6797 § 7.1): "If an STS header field is included, the HSTS Host MUST include only one such header field."
            // cite(RFC 6797 § 8.1): "If a UA receives more than one STS header field in an HTTP response message over secure transport, then the UA MUST process only the first such header field."
            // cite(RFC 9110 § 5.3): "a sender MUST NOT generate multiple field lines with the same name in a message (whether in the headers or trailers) or append a field line when a field line of the same name already exists in the message, unless that field's definition allows multiple field line values to be recombined as a comma-separated list"
            let mut repeated = Vec::new();
            if lines.len() > 1 {
                let shown: Vec<String> = lines
                    .iter()
                    .map(|l| {
                        format!(
                            "'{}'",
                            crate::helpers::shown::shown_in_finding(
                                crate::helpers::headers::trim_ows(l)
                            )
                        )
                    })
                    .collect();
                repeated.push(ctx.report_with(
                    &FIELD_LINE_DUPLICATED,
                    format!(
                        "Strict-Transport-Security is written on {} header lines ({}); \
                         the field is a singleton — `[ directive ] *( \";\" [ directive ] )` \
                         has no comma-separated-list alternative — so an HSTS Host that \
                         includes it must include only one (RFC 6797 §7.1). A UA processes \
                         only the first, so every later line is discarded rather than \
                         combined (RFC 6797 §8.1)",
                        lines.len(),
                        shown.join(", ")
                    ),
                ));
            }

            // The first line is the policy in force, since § 8.1 has a UA
            // process only it, so it is judged whatever follows it; a later
            // line is `field_line_duplicated`'s subject rather than a second
            // policy to judge.
            let Some(line) = lines.into_iter().next() else {
                return Vec::new();
            };
            let judge = |v: &str| -> Vec<Violation> {
                let v = crate::helpers::headers::trim_ows(v);

                // Unnamed, and the grammar is the reason. § 6.1 writes
                // `[ directive ] *( ";" [ directive ] )`, so the empty value
                // derives — this finding is the rule saying a policy that
                // declares nothing is not a policy, which is a statement about
                // this field and not about a production it broke.
                if v.is_empty() {
                    return vec![ctx.report(&STRICT_TRANSPORT_SECURITY_EMPTY)];
                }

                let mut saw_max_age = false;
                // Every directive name the walk read, as written, so a name
                // given twice is seen whatever case each is spelled in.
                let mut names: Vec<&str> = Vec::new();
                let mut empty_directives = 0usize;
                // Whether a user agent discards the field whole, which is
                // what a directive's finding says when it carries
                // `IGNORED_WHOLE`: every defect a directive can have but a
                // value on `preload`, which the grammar generates and only
                // the preload convention refuses.
                let mut discarded = false;
                // One finding per directive. `[ directive ] *( ";" [ directive ] )`
                // writes them beside each other rather than inside each other,
                // so a policy naming two of them badly is two things to
                // correct, and the walk over them stopped at the first. Each
                // directive's own reading is still a chain: a name that is not
                // a token and a value that is no `directive-value` are two
                // readings of one directive, and the second reads text the
                // first has already condemned.
                let mut out = Vec::new();

                for member in crate::helpers::list::split_semicolons_respecting_quotes(v) {
                    let member = crate::helpers::headers::trim_ows(member);
                    // **Not `list_member_empty`.** That def carries § 5.6.1.1's
                    // MUST NOT against an empty element of a `#` list, and this
                    // is not one: the members are semicolon-separated by this
                    // field's own production, whose optional brackets *generate*
                    // the empty one. The rule refuses it anyway and that is its
                    // own claim, which is the same shape of refusal
                    // `Sec-WebSocket-Extensions` made about RFC 2616's list.
                    //
                    // Recorded and stepped over rather than returned on. A
                    // separator states nothing about the directives around it,
                    // and the one directive this field is required to carry is
                    // looked for only after the whole value has been read.
                    if member.is_empty() {
                        empty_directives += 1;
                        continue;
                    }
                    if let Some((def, message)) =
                        directive_defect(member, &mut saw_max_age, &mut names)
                    {
                        discarded |= message.contains(IGNORED_WHOLE);
                        out.push(ctx.report_with(def, message));
                    }
                }

                // Every directive, and not only the one whose two values
                // disagree: the sentence counts appearances. One finding per
                // name, whichever spellings it came in.
                // cite(RFC 6797 § 6.1): "All directives MUST appear only once in an STS header field."
                // cite(RFC 6797 § 6.1): "Directive names are case-insensitive."
                for (i, name) in names.iter().enumerate() {
                    let first = names[..i].iter().all(|n| !n.eq_ignore_ascii_case(name));
                    let times = names
                        .iter()
                        .filter(|n| n.eq_ignore_ascii_case(name))
                        .count();
                    if first && times > 1 {
                        discarded = true;
                        out.push(ctx.report_with(
                            &STRICT_TRANSPORT_SECURITY_DIRECTIVE_DUPLICATED,
                            format!(
                                "Strict-Transport-Security writes the '{name}' directive {times} times, and every directive MUST appear only once: RFC 6797 \u{a7}6.1 obliges a user agent to process the directives of a field only where that holds, so one may ignore this policy whole"
                            ),
                        ));
                    }
                }

                // Ahead of the separator finding below, and the ranks are
                // the reason. This is a MUST § 6.1.1 states, and § 6.1 gives it
                // teeth by having the user agent ignore the entire field: a
                // policy with no `max-age` is not a weaker policy but no policy,
                // and the deployment reading the report believes it has one. The
                // empty directive is this rule's own claim against a member the
                // § 6.1 grammar derives, which is not a thing to repair inside a
                // field already discarded.
                // A directive no user agent recognises, asked only of a field
                // one processes: a discarded field's findings already say
                // nothing in it is in force.
                // cite(RFC 6797 § 6.1): "If an STS header field contains directive(s) not recognized by the UA, the UA MUST ignore the unrecognized directives, and if the STS header field otherwise satisfies the above requirements (1 through 4), the UA MUST process the recognized directives."
                if saw_max_age && !discarded {
                    for name in names
                        .iter()
                        .filter(|n| !RECOGNISED.contains(&n.to_ascii_lowercase().as_str()))
                    {
                        let near = match near_directive(name) {
                            Some("includeSubDomains") => "; it is one slip from 'includeSubDomains', so as written the policy does not cover this host's subdomains: write 'includeSubDomains'".to_string(),
                            // The policy already states its duration, so a
                            // second `max-age` would be a repeated directive.
                            Some("max-age") | None => String::new(),
                            Some(known) => format!("; it is one slip from '{known}': write '{known}'"),
                        };
                        out.push(ctx.report_with(
                            &STRICT_TRANSPORT_SECURITY_DIRECTIVE_IGNORED,
                            format!(
                                "Strict-Transport-Security '{}' carries '{}', a directive no user agent recognises (RFC 6797 defines max-age and includeSubDomains, and the preload list reads preload); \u{a7}6.1 has a user agent ignore it and process the rest, so the policy this field states is the one written without it{near}",
                                crate::helpers::shown::shown_in_finding(v),
                                crate::helpers::shown::shown_in_finding(name),
                            ),
                        ));
                    }
                }
                if !saw_max_age {
                    // Still ahead of the separator finding, and still instead
                    // of it rather than beside it: the ranks are the argument
                    // above and unmasking the walk does not touch them. What
                    // the walk collected stands, because a directive whose
                    // value derives from nothing is a defect in what the sender
                    // wrote and is worth correcting alongside the missing
                    // `max-age` rather than behind it.
                    //
                    // The value, because the deployed shape of this is a
                    // `max-age` misspelled into a directive of another name,
                    // and a sentence that only says the directive is absent
                    // hides the one character the repair is.
                    out.push(ctx.report_with(
                        &STRICT_TRANSPORT_SECURITY_MAX_AGE_MISSING,
                        format!(
                            "Strict-Transport-Security '{}' has no 'max-age' directive, the one \
                             RFC 6797 \u{a7}6.1.1 requires, so it states no duration for a user \
                             agent to note the host for{}",
                            crate::helpers::shown::shown_in_finding(v),
                            names.iter().find_map(|n| max_age_slip(n)).unwrap_or_default()
                        ),
                    ));
                } else if empty_directives > 0 {
                    // The value and the count, because the one-line sentence
                    // this was named neither: an operator reading it could not
                    // tell a trailing `;` from a doubled one in the middle, and
                    // every one on the web is the first.
                    let what = if empty_directives == 1 {
                        "an empty directive, a ';' with nothing on one side of it".to_string()
                    } else {
                        format!(
                            "{empty_directives} empty directives, each a ';' with nothing on one \
                             side of it"
                        )
                    };
                    out.push(ctx.report_with(
                        &STRICT_TRANSPORT_SECURITY_DIRECTIVE_EMPTY,
                        format!(
                            "Strict-Transport-Security '{v}' has {what}; RFC 6797 \u{a7}6.1's \
                             grammar admits it, and the policy reads the same with the stray ';' \
                             removed"
                        ),
                    ));
                }

                out
            };
            // § 6.1 takes `quoted-string` from RFC 2616, whose `qdtext` admits
            // the backslash, so `foo="a\"` closes at its last DQUOTE where RFC
            // 9110's escape reads it as never closing, or as closing on the
            // next directive's quote.
            // cite(RFC 6797 § 6.1): "quoted-string  = <quoted-string, defined in [RFC2616], Section 2.2>"
            //
            // The two readings are a question about syntax, so the directive
            // no user agent recognises is set aside while they are compared:
            // a reading drawing only that is one a user agent processes, not
            // one that fails to derive. It is the first reading's alone, and
            // that reading reports one only when its policy is processed.
            let is_ignored =
                |f: &Violation| f.violation == STRICT_TRANSPORT_SECURITY_DIRECTIVE_IGNORED.id;
            let ignored: Vec<Violation> = judge(&line).into_iter().filter(is_ignored).collect();
            repeated.extend(
                crate::helpers::quoted_string::judged_with_backslash_as_qdtext(&line, |v| {
                    judge(v).into_iter().filter(|f| !is_ignored(f)).collect()
                }),
            );
            repeated.extend(ignored);
            repeated
        };
        // Beside what the value reading collected, and ahead of it. The two
        // are independent repairs: a policy in the wrong place is still
        // spelled however it is spelled, and the same spelling is on the
        // `https` responses this transaction cannot see. Masking either with
        // the other would send an operator to make one of two edits.
        let mut out = policy_on_unsecured_transport(tx, ctx);
        out.extend(finding());
        out
    }
}

/// The one thing this rule reads about the *response's place* rather than
/// about its value: whether a policy was sent at all on a transaction the
/// request-target says was not secured.
///
/// **Ahead of every other reading here, and not instead of any of them.**
/// § 7.2's sentence is about the field being present, so it is answered before
/// the value is looked at and it does not depend on the value being well
/// formed — a malformed policy on an `http` response is in the wrong place
/// *and* misspelled, and the sender has two edits to make. A repeated field
/// draws this too, for the same reason: `field_line_duplicated` returns early
/// out of the value reading, and a policy written twice on a response that may
/// not carry one at all is still a policy that may not be carried.
///
/// **The third answer of [`target_uri_security`] is why this is a function and
/// not a comparison.** Only an absolute-form request-target states a scheme.
/// An origin-form target carries a path, an authority-form one a host, and
/// over HTTP/1.1 to an origin server that is the ordinary shape — so a
/// reading spelled "not `https`" condemns most of the web on the strength of
/// evidence it does not have. [`ConnectionSecurity::is_known_insecure`] is the
/// question that has an answer here, and `Unstated` is a silence this rule
/// owes rather than a verdict it withholds.
///
// cite(RFC 6797 § 7.2): "An HSTS Host MUST NOT include the STS header field in HTTP responses conveyed over non-secure transport."
// cite(RFC 6797 § 8.1): "If an HTTP response is received over insecure transport, the UA MUST ignore any present STS header field(s)."
fn policy_on_unsecured_transport(
    tx: &crate::http_transaction::HttpTransaction,
    ctx: &crate::rules::RuleContext<'_>,
) -> Vec<Violation> {
    let Some(resp) = tx.response.as_ref() else {
        return Vec::new();
    };
    if !crate::helpers::request_target::target_uri_security(&tx.request.uri).is_known_insecure() {
        return Vec::new();
    }
    let lines =
        crate::helpers::headers::field_lines_as_written(&resp.headers, "strict-transport-security");
    if lines.is_empty() {
        return Vec::new();
    }
    // The value is named because the operator has to find the line, and it is
    // named whole rather than summarised: what is wrong with it is not
    // anything inside it, so there is no component to point at. Several lines
    // are shown as several, because a sender that writes two of them on an
    // `http` response has written two things that must not be there.
    let shown: Vec<String> = lines
        .iter()
        .map(|l| {
            format!(
                "'{}'",
                crate::helpers::shown::shown_in_finding(crate::helpers::headers::trim_ows(l))
            )
        })
        .collect();
    vec![ctx.report_with(
        &STRICT_TRANSPORT_SECURITY_FORBIDDEN,
        format!(
            "Strict-Transport-Security ({}) is sent on a response to an http:// \
             request; an HSTS Host must not include the field over non-secure \
             transport (RFC 6797 §7.2) and a user agent ignores any it receives \
             there (§8.1), so this policy is not in force. Send it on the https \
             responses instead, and redirect this request to https",
            shown.join(", ")
        ),
    )]
}

/// The directive names a user agent acts on, lowercased: RFC 6797's two and
/// the preload list's `preload`, the extension § 6.1 anticipates.
const RECOGNISED: &[&str] = &["max-age", "includesubdomains", "preload"];

/// The recognised directive an unrecognised name is one slip from, spelled
/// as RFC 6797 and the preload list write it: hyphens or underscores moved
/// (`include-sub-domains`), the name cut short (`includeSub`), or at most two
/// characters wrong (`includeSubDomians`).
fn near_directive(name: &str) -> Option<&'static str> {
    let bare = |s: &str| s.to_ascii_lowercase().replace(['-', '_'], "");
    let folded = bare(name);
    [
        ("max-age", "max-age"),
        ("includesubdomains", "includeSubDomains"),
        ("preload", "preload"),
    ]
    .into_iter()
    .find(|(known, _)| {
        let known_bare = bare(known);
        folded == known_bare
            || (folded.len() >= 7 && known_bare.starts_with(&folded))
            || (known.len() >= 7 && crate::rules::edit_distance(&folded, &known_bare) <= 2)
    })
    .map(|(_, spelled)| spelled)
}

/// What a policy with no `max-age` wrote in its place, as a clause for the
/// finding, when one of its directives is a duration a slip away from one:
/// `max-age-16000000`, the `=` written as a hyphen; `31536000`, a count with
/// no name; `maxage=60`, the name's hyphen lost.
fn max_age_slip(name: &str) -> Option<String> {
    let shown = crate::helpers::shown::shown_in_finding(name);
    let lower = name.to_ascii_lowercase();
    if let Some(digits) = lower
        .strip_prefix("max-age")
        .and_then(|rest| rest.strip_prefix(|c: char| !c.is_ascii_alphanumeric()))
        .filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
    {
        return Some(format!(
            "; its '{shown}' is one directive whose name runs into its value, where \
             'max-age={digits}' states the duration"
        ));
    }
    if !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) {
        return Some(format!(
            "; its '{shown}' is a duration with no directive name, where 'max-age={shown}' \
             states it"
        ));
    }
    (near_directive(name) == Some("max-age")).then(|| {
        format!("; its '{shown}' is one slip from 'max-age', the name the duration goes under")
    })
}

/// What is wrong with one `directive`, if anything, and what it tells the
/// policy about its `max-age`.
///
/// Split out of the walk above rather than written inside it: the walk stopped
/// at its first defective directive, and one that keeps going spells every
/// finding as a `continue` where it used to spell them `return` — the same
/// reading in a control-flow shape nobody can follow, and past the closure's
/// complexity ceiling on that alone.
/// What every reading of a directive's syntax costs the policy, said once:
/// the walk judges only the first line, which is the policy in force, and
/// § 6.1 has a user agent ignore a field breaking the syntax whole, so the
/// finding is not a weaker policy but none noted from this response.
// cite(RFC 6797 § 6.1): "UAs MUST ignore any STS header field containing directives, or other header field value data, that does not conform to the syntax defined in this specification."
const IGNORED_WHOLE: &str = "; a user agent ignores a Strict-Transport-Security field that does not conform to RFC 6797 \u{a7}6.1's syntax, so it notes no policy from this one";

fn directive_defect<'a>(
    member: &'a str,
    saw_max_age: &mut bool,
    names: &mut Vec<&'a str>,
) -> Option<(&'static crate::violations::ViolationDef, String)> {
    // **Not `list_member_empty`.** That def carries § 5.6.1.1's
    // MUST NOT against an empty element of a `#` list, and this
    // is not one: the members are semicolon-separated by this
    // field's own production, whose optional brackets *generate*
    // the empty one. The rule refuses it anyway and that is its
    // own claim, which is the same shape of refusal
    // `Sec-WebSocket-Extensions` made about RFC 2616's list.
    //
    // Recorded and stepped over rather than returned on. A
    // separator states nothing about the directives around it,
    // and the one directive this field is required to carry is
    // looked for only after the whole value has been read — so
    // ending the scan here answers a policy that never states a
    // `max-age` with the stray `;` it also happens to contain.

    // directive = token [ "=" token ]
    let mut kv = member.splitn(2, '=');
    let name = crate::helpers::headers::trim_ows(kv.next().unwrap());
    if name.is_empty() {
        return Some((
            &TOKEN_EMPTY,
            format!(
                "Empty directive name in Strict-Transport-Security directive '{}'{IGNORED_WHOLE}",
                crate::helpers::shown::shown_in_finding(member)
            ),
        ));
    }

    // The statement below is RFC 6797's and stays: *this
    // field's* directive name is a token, which is what licenses
    // borrowing the subject at all. What moves onto the two defs
    // is the sentence saying what a token is — § 5.6.2's
    // `token = 1*tchar`, the character set RFC 2616's derives too.
    // cite(RFC 6797 § 6.1): "directive-name            = token"
    if let Some(c) = crate::helpers::token::find_invalid_token_char(name) {
        return Some((token_character(c), format!("Strict-Transport-Security directive '{}' has a name containing an invalid character: {}{IGNORED_WHOLE}", crate::helpers::shown::shown_in_finding(member), crate::helpers::shown::describe_char(c))));
    }

    names.push(name);
    let lname = name.to_ascii_lowercase();
    match lname.as_str() {
        // max-age is REQUIRED (enforced by the `saw_max_age` check after the loop)
        // and its value is a count of seconds, i.e. all-digits (checked below).
        "max-age" => {
            *saw_max_age = true;
            // must have a value
            let Some(vpart) = kv.next() else {
                return Some((
                    &STRICT_TRANSPORT_SECURITY_DIRECTIVE_VALUE_MISSING,
                    format!("Strict-Transport-Security 'max-age' is written with no '=' and no value, and \u{a7}6.1.1 requires one{IGNORED_WHOLE}"),
                ));
            };
            let vpart = crate::helpers::headers::trim_ows(vpart);
            // Either alternative of `directive-value`, and the
            // digits are asked of what the alternative carries.
            // § 6.1.1 defines the value "after quoted-string
            // unescaping, if necessary", so `max-age="31536000"`
            // is the policy `max-age=31536000` is: the quote is
            // the form's delimiter and not a character in the
            // count, and a reader that measured it against
            // `tchar` reported a conforming policy for how it
            // was spelled.
            // cite(RFC 6797 § 6.1): "directive-value           = token | quoted-string"
            // cite(RFC 6797 § 6.1.1): "The syntax of the max-age directive's REQUIRED value (after quoted-string unescaping, if necessary) is defined as:"
            let unquoted: String;
            let digits: &str = if vpart.starts_with('"') {
                match crate::helpers::quoted_string::unescape_quoted_string(vpart) {
                    Ok(inner) => {
                        unquoted = inner;
                        unquoted.as_str()
                    }
                    Err(defect) => {
                        return Some((quoted_string_defect(defect), format!("Invalid quoted-string in Strict-Transport-Security 'max-age' value: {}{IGNORED_WHOLE}", defect.message(vpart))));
                    }
                }
            } else {
                // Asked before the digits, and answered by the
                // catalogue: a `directive-value` is a `token` or
                // a `quoted-string` whatever the directive means
                // by it, so an octet no `tchar` admits is the
                // production's defect and not `max-age`'s.
                if let Some(c) = crate::helpers::token::find_invalid_token_char(vpart) {
                    return Some((
                        token_character(c),
                        format!(
                            "Strict-Transport-Security max-age value '{}' holds {}, which no token admits, and a directive-value is a token or a quoted-string{IGNORED_WHOLE}",
                            crate::helpers::shown::shown_in_finding(vpart),
                            crate::helpers::shown::describe_char(c)
                        ),
                    ));
                }
                vpart
            };
            if digits.is_empty() {
                return Some((
                    &DELTA_SECONDS_EMPTY,
                    format!("Strict-Transport-Security 'max-age' has an empty value, and max-age is delta-seconds, `1*DIGIT`{IGNORED_WHOLE}"),
                ));
            }
            // The sign of `-1` and the point of `1.5` are the
            // production's defect and answer under its id,
            // whichever field imported it.
            if let Some(ch) = digits.chars().find(|ch| !ch.is_ascii_digit()) {
                return Some((
                    &DELTA_SECONDS_CHARACTER_FORBIDDEN,
                    format!(
                        "Strict-Transport-Security max-age '{}' holds {}, and max-age is delta-seconds, `1*DIGIT`{IGNORED_WHOLE}",
                        crate::helpers::shown::shown_in_finding(digits),
                        crate::helpers::shown::describe_char(ch)
                    ),
                ));
            }
            // A run of digits too long for a `u64` used to be
            // reported here as "not a valid integer", and it is
            // not a defect at all: `delta-seconds` sets no
            // ceiling and a recipient meeting a value it cannot
            // hold is told to clamp it, so such a policy is
            // conforming and what could not hold it was this
            // reader. The `delta_seconds` subject records the
            // same reading, and refuses the entry for the same
            // reason.
        }
        "includesubdomains" => {
            // canonical name is includeSubDomains, but accept case-insensitively
            // valueless per § 6.1.2, which states no keyword: asserting the
            // directive is its whole meaning, and the value is inert
            if let Some(v) = kv.next() {
                return Some((
                    &STRICT_TRANSPORT_SECURITY_DIRECTIVE_VALUE_FORBIDDEN,
                    format!("Strict-Transport-Security '{}' is a valueless directive written {}, which \u{a7}6.1.2's definition does not generate{IGNORED_WHOLE}, its subdomains included: write the name alone", crate::helpers::shown::shown_in_finding(name), written_after_equals(v)),
                ));
            }
        }
        // `preload` is not an RFC 6797 directive — it is a de-facto extension (the
        // browser HSTS preload list), the kind §6.1 anticipates being "defined in
        // other specifications". Its valueless form is convention, so no 6797 quote
        // governs this branch; it is validated like a known valueless directive.
        "preload" => {
            if let Some(v) = kv.next() {
                return Some((
                    &STRICT_TRANSPORT_SECURITY_DIRECTIVE_VALUE_FORBIDDEN,
                    format!("Strict-Transport-Security '{}' is a valueless directive written {}, which no consumer of the preload convention reads", crate::helpers::shown::shown_in_finding(name), written_after_equals(v)),
                ));
            }
        }
        _ => {
            // Unknown directives: the value is still a token or quoted-string;
            // that the name is one no user agent recognises is asked once the
            // whole policy is read, since only a processed policy ignores it.
            // cite(RFC 6797 § 6.1): "directive-value           = token | quoted-string"
            if let Some(vpart) = kv.next() {
                let vpart = crate::helpers::headers::trim_ows(vpart);
                // An empty value holds no character a `tchar` scan could
                // refuse, so it is asked first: neither alternative is empty.
                if vpart.is_empty() {
                    return Some((
                        &STRICT_TRANSPORT_SECURITY_DIRECTIVE_VALUE_EMPTY,
                        format!(
                            "Strict-Transport-Security directive '{}' is written with '=' and no value, and a directive-value is a token or a quoted-string, neither of them empty{IGNORED_WHOLE}: write the name alone, or a value after the '='",
                            crate::helpers::shown::shown_in_finding(name)
                        ),
                    ));
                }
                if vpart.starts_with('"') {
                    if let Err(defect) = crate::helpers::quoted_string::check_quoted_string(vpart) {
                        return Some((quoted_string_defect(defect), format!("Invalid quoted-string in Strict-Transport-Security directive value: {}{IGNORED_WHOLE}", defect.message(vpart))));
                    }
                } else if let Some(c) = crate::helpers::token::find_invalid_token_char(vpart) {
                    return Some((token_character(c), format!("Strict-Transport-Security directive '{}' has the value '{}', which holds {}, which no token admits, and a directive-value is a token or a quoted-string{IGNORED_WHOLE}", crate::helpers::shown::shown_in_finding(name), crate::helpers::shown::shown_in_finding(vpart), crate::helpers::shown::describe_char(c))));
                }
            }
        }
    }

    None
}

/// What follows a valueless directive's `=`, as a finding says it: the value
/// as written, or that the `=` stands alone. `includeSubDomains=` carries no
/// value, and "written with a value" sent its reader looking for one.
fn written_after_equals(v: &str) -> String {
    let v = crate::helpers::headers::trim_ows(v);
    if v.is_empty() {
        "with an '=' and nothing after it".to_string()
    } else {
        format!(
            "with the value '{}'",
            crate::helpers::shown::shown_in_finding(v)
        )
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &StrictTransportSecurityValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// **On an `https` target, and the default is why that has to be said.**
    /// `make_test_transaction` builds a request to `http://example/`, which is
    /// absolute-form with an insecure scheme — the one record on which a
    /// perfectly spelled policy is still a defect. Every row below is about
    /// the *value*, so the fixture states a transport on which the value is
    /// the only thing left to be wrong about. `on_target` is where the other
    /// reading is tested.
    fn make_resp(val: &str) -> crate::http_transaction::HttpTransaction {
        let mut tx = on_target("https://example/", val);
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[(
                "strict-transport-security",
                val,
            )]),

            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        tx
    }

    /// One transaction, with the request-target and the policy both stated.
    fn on_target(target: &str, val: &str) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.uri = target.to_string();
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[(
                "strict-transport-security",
                val,
            )]),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        tx
    }

    /// Every id this rule draws on one transaction, not the first of them.
    fn ids(tx: &crate::http_transaction::HttpTransaction) -> Vec<String> {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "strict_transport_security_valid",
        ]);
        let mut out: Vec<String> = crate::test_helpers::run_rule_all(
            &StrictTransportSecurityValid,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        out.sort();
        out
    }

    /// § 7.2's requirement is answered from the request-target and from
    /// nothing else, so the rows here are the three answers a target has —
    /// and the third one is the reason there are three. An origin-form target
    /// is what an ordinary HTTP/1.1 request to an origin server carries, and
    /// a reading spelled "not https" reports every one of them on evidence it
    /// does not have. The policy is conforming in every row, so the id below
    /// is the only one that can appear.
    #[rstest]
    #[case::absolute_http("http://example.com/", true)]
    #[case::absolute_http_uppercase("HTTP://example.com/", true)]
    #[case::absolute_https("https://example.com/", false)]
    #[case::absolute_https_uppercase("HTTPS://example.com/", false)]
    #[case::origin_form("/index.html", false)]
    #[case::authority_form("example.com:443", false)]
    #[case::asterisk_form("*", false)]
    #[case::a_scheme_this_document_does_not_define("ftp://example.com/", false)]
    #[case::a_scheme_named_in_the_query_only("/login?next=http://evil.example/", false)]
    fn a_policy_is_forbidden_where_the_target_states_an_insecure_scheme(
        #[case] target: &str,
        #[case] forbidden: bool,
    ) {
        let got = ids(&on_target(target, "max-age=63072000; includeSubDomains"));
        assert_eq!(
            got.contains(&"strict_transport_security_forbidden".to_string()),
            forbidden,
            "target: {target}, drew: {got:?}"
        );
    }

    /// Beside the value findings and not instead of them. This is the value
    /// one origin serves on plain `http`: a hyphen where the `=` goes, so no
    /// directive named `max-age` is written at all. The two are separate
    /// edits — the field is in the wrong place, and the spelling is still
    /// wrong on the `https` responses this transaction cannot see — so an
    /// operator who is told only one of them makes one of two changes.
    /// § 8.1 has a UA process only the first line, so it is judged beside
    /// the repetition: a first line whose quote never closes is reported.
    #[rstest::rstest]
    #[case::unclosed_first(&["max-age=\"1", "includeSubDomains"], &["field_line_duplicated", "quoted_string_delimiter_missing"])]
    #[case::clean_first(&["max-age=60", "max-age=60"], &["field_line_duplicated"])]
    fn the_first_of_two_lines_is_still_judged(#[case] lines: &[&str], #[case] ids: &[&str]) {
        let pairs: Vec<(&str, &str)> = lines
            .iter()
            .map(|l| ("strict-transport-security", *l))
            .collect();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &pairs);
        tx.request.uri = "https://example.com/".into();
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &StrictTransportSecurityValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "strict_transport_security_valid",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, ids, "{lines:?}");
    }

    #[test]
    fn a_misplaced_policy_and_a_misspelled_one_are_two_findings() {
        let tx = on_target(
            "http://example.com/",
            "max-age-16000000; includeSubDomains; preload;",
        );
        assert_eq!(
            ids(&tx),
            vec![
                "strict_transport_security_forbidden".to_string(),
                "strict_transport_security_max_age_missing".to_string(),
            ]
        );
    }

    /// A repeated field over insecure transport draws both too, and this is
    /// the row that holds the ordering: the value reading returns early on a
    /// second line, so a transport check written inside it would never be
    /// reached here.
    #[test]
    fn a_policy_written_twice_where_it_may_not_be_written_at_all_draws_both() {
        let mut tx = on_target("http://example.com/", "max-age=1");
        if let Some(resp) = tx.response.as_mut() {
            resp.headers = crate::test_helpers::make_headers_from_pairs(&[
                ("strict-transport-security", "max-age=1"),
                ("strict-transport-security", "max-age=2"),
            ]);
        }
        assert_eq!(
            ids(&tx),
            vec![
                "field_line_duplicated".to_string(),
                "strict_transport_security_forbidden".to_string(),
            ]
        );
    }

    #[rstest]
    #[case("max-age=63072000", false)]
    #[case("max-age=0", false)]
    #[case("max-age=63072000; includeSubDomains; preload", false)]
    #[case("max-age=\"63072000\"", false)]
    #[case("max-age=\"63072000\"; includeSubDomains; preload", false)]
    #[case("includeSubDomains", true)]
    #[case("max-age=abc", true)]
    #[case("max-age=\"abc\"", true)]
    #[case("max-age=\"\"", true)]
    #[case("max-age=\"63072000", true)]
    #[case("max-age=63072000; includeSubDomains=1", true)]
    #[case("max-age=63072000; preload=1", true)]
    #[case("max-age=63072000; max-age=1", true)]
    fn cases(#[case] val: &str, #[case] expect_violation: bool) -> anyhow::Result<()> {
        let rule = StrictTransportSecurityValid;
        let tx = make_resp(val);
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "strict_transport_security_valid",
        ]);
        let got = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .is_some();
        assert_eq!(got, expect_violation, "value: {}", val);
        Ok(())
    }

    /// Every finding, with the sentence it says it in and the defect it reports
    /// as. The named rows are the two productions § 6.1 imports and does not
    /// define; the empty ones are RFC 6797's own policy — that a policy
    /// declaring nothing is not one, that `max-age` counts seconds and is
    /// required, that two directives are valueless, and that a directive
    /// appears once.
    #[rstest]
    #[case::empty_value(
        "",
        "states no policy, not even the max-age",
        "strict_transport_security_empty"
    )]
    #[case::empty_directive(
        "max-age=1;;preload",
        "'max-age=1;;preload' has an empty directive",
        "strict_transport_security_directive_empty"
    )]
    #[case::empty_directives_counted(
        "; max-age=1;",
        "'; max-age=1;' has 2 empty directives",
        "strict_transport_security_directive_empty"
    )]
    #[case::empty_name("max-age=1; =2", "Empty directive name", "token_empty")]
    #[case::name_character(
        "max-age=1; pre@load",
        "has a name containing an invalid character",
        "token_character_forbidden"
    )]
    #[case::max_age_character(
        "max-age=1@2",
        "max-age value '1@2' holds '@'",
        "token_character_forbidden"
    )]
    #[case::max_age_not_a_number(
        "max-age=1.5",
        "max-age '1.5' holds '.'",
        "delta_seconds_character_forbidden"
    )]
    #[case::max_age_empty("max-age=", "has an empty value", "delta_seconds_empty")]
    #[case::max_age_quoted_empty("max-age=\"\"", "has an empty value", "delta_seconds_empty")]
    #[case::max_age_quoted_not_a_number(
        "max-age=\"1.5\"",
        "max-age '1.5' holds '.'",
        "delta_seconds_character_forbidden"
    )]
    #[case::max_age_quoted_unterminated(
        "max-age=\"63072000",
        "'max-age' value",
        "quoted_string_delimiter_missing"
    )]
    #[case::max_age_valueless(
        "max-age",
        "no '=' and no value",
        "strict_transport_security_directive_value_missing"
    )]
    #[case::include_subdomains_valued(
        "max-age=1; includeSubDomains=1",
        "'includeSubDomains' is a valueless directive written with the value '1'",
        "strict_transport_security_directive_value_forbidden"
    )]
    #[case::preload_valued(
        "max-age=1; preload=1",
        "'preload' is a valueless directive written with the value '1'",
        "strict_transport_security_directive_value_forbidden"
    )]
    #[case::value_character(
        "max-age=1; foo=b@r",
        "directive 'foo' has the value 'b@r'",
        "token_character_forbidden"
    )]
    #[case::unterminated_quote(
        "max-age=1; foo=\"bar",
        "Invalid quoted-string",
        "quoted_string_delimiter_missing"
    )]
    #[case::unescaped_quote(
        "max-age=1; foo=\"a\"b\"",
        "Invalid quoted-string",
        "quoted_string_quote_escape_missing"
    )]
    #[case::escaped_quote_and_no_close(
        "max-age=1; foo=\"ab\\\"c",
        "Invalid quoted-string",
        "quoted_string_delimiter_missing"
    )]
    #[case::repeated_max_age(
        "max-age=1; max-age=2",
        "'max-age' directive 2 times",
        "strict_transport_security_directive_duplicated"
    )]
    #[case::repeated_flag(
        "max-age=1; includeSubDomains; includeSubDomains",
        "'includeSubDomains' directive 2 times",
        "strict_transport_security_directive_duplicated"
    )]
    #[case::repeated_in_two_cases(
        "max-age=1; preload; PRELOAD",
        "'preload' directive 2 times",
        "strict_transport_security_directive_duplicated"
    )]
    #[case::missing_max_age(
        "includeSubDomains",
        "'includeSubDomains' has no 'max-age'",
        "strict_transport_security_max_age_missing"
    )]
    fn each_finding_reports_the_production_it_belongs_to(
        #[case] value: &str,
        #[case] expected: &str,
        #[case] violation: &str,
    ) {
        let finding = crate::test_helpers::run_rule(
            &StrictTransportSecurityValid,
            &make_resp(value),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "strict_transport_security_valid",
            ]),
        )
        .unwrap_or_else(|| panic!("expected a finding for {value:?}"));
        assert!(
            finding.message.contains(expected),
            "for {value:?}: {:?}",
            finding.message
        );
        assert_eq!(finding.violation, violation, "for {value:?}");
    }

    /// A value outside § 6.1's syntax costs the whole policy, since a user
    /// agent ignores such a field, and the finding says so; `includeSubDomains`
    /// is defined as a name alone, so a value on it is one of those. A value
    /// on `preload` is not: § 6.1 defines no such directive and its grammar
    /// generates `preload=1`, so the field is processed and only the convention
    /// is broken. A repeated directive breaks a requirement rather than the
    /// syntax, so its sentence says only what § 6.1 leaves a user agent free to
    /// do.
    #[rstest]
    #[case::valueless_max_age("max-age", true)]
    #[case::empty_max_age("max-age=", true)]
    #[case::max_age_not_digits("max-age=1.5", true)]
    #[case::name_not_a_token("max-age=1; pre@load", true)]
    #[case::extension_value_not_a_token("max-age=1; foo=b@r", true)]
    #[case::include_subdomains_valued("max-age=1; includeSubDomains=1", true)]
    #[case::preload_valued("max-age=1; preload=1", false)]
    #[case::repeated("max-age=1; max-age=2", false)]
    fn a_value_outside_the_syntax_says_the_policy_is_ignored_whole(
        #[case] value: &str,
        #[case] ignored: bool,
    ) {
        let found = all_sts(value);
        assert_eq!(found.len(), 1, "{value:?}: {found:?}");
        assert_eq!(
            found[0].message.ends_with(IGNORED_WHOLE)
                || found[0].message.contains(&format!("{IGNORED_WHOLE},")),
            ignored,
            "{value:?}: {}",
            found[0].message
        );
    }

    /// Every finding a value draws but the ignored extension directive's,
    /// for tests writing `foo` to exercise the syntax an extension may carry.
    fn syntax_findings(value: &str) -> Vec<Violation> {
        all_sts(value)
            .into_iter()
            .filter(|v| v.violation != "strict_transport_security_directive_ignored")
            .collect()
    }

    /// An `=` with nothing after it on a directive no user agent recognises:
    /// neither alternative of `directive-value` is empty, so the field is
    /// outside § 6.1's syntax and ignored whole (Chromium's parser refuses
    /// `max-age=1; unknownDirective=` in its own tests), not processed with
    /// the directive dropped. The empty quoted-string derives.
    #[rstest]
    #[case(
        "max-age=1; unknownDirective=",
        Some("strict_transport_security_directive_value_empty")
    )]
    #[case(
        "max-age=1; foo = ",
        Some("strict_transport_security_directive_value_empty")
    )]
    #[case("max-age=1; foo=\"\"", None)]
    #[case("max-age=1; foo=bar", None)]
    fn an_empty_directive_value_leaves_the_field_outside_the_syntax(
        #[case] value: &str,
        #[case] expected: Option<&str>,
    ) {
        let found = all_sts(value);
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        match expected {
            Some(id) => {
                assert_eq!(ids, vec![id], "{value}");
                assert!(
                    found[0].message.contains("notes no policy from this one"),
                    "{}",
                    found[0].message
                );
            }
            None => assert!(syntax_findings(value).is_empty(), "{value}: {ids:?}"),
        }
    }

    /// Every finding one `Strict-Transport-Security` value draws.
    fn all_sts(value: &str) -> Vec<Violation> {
        crate::test_helpers::run_rule_all(
            &StrictTransportSecurityValid,
            &make_resp(value),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "strict_transport_security_valid",
            ]),
        )
    }

    /// **Every defective directive of one policy is answered.**
    /// `[ directive ] *( ";" [ directive ] )` writes them beside each other,
    /// so a policy naming two badly is two things to correct and a walk that
    /// stopped at the first named one.
    #[test]
    fn every_defective_directive_is_reported() {
        let found = all_sts("max-age=10; includeSubDomains=1; preload=2");
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found
            .iter()
            .all(|v| v.violation == "strict_transport_security_directive_value_forbidden"));
        assert_ne!(found[0].message, found[1].message);
    }

    /// Two directives whose names carry the same forbidden octet are two
    /// sentences that can be told apart, because each names the directive.
    #[test]
    fn two_bad_directive_names_name_their_own() {
        let found = all_sts("max-age=1; pre@load; inc@ude");
        assert_eq!(found.len(), 2, "{found:?}");
        assert_ne!(found[0].message, found[1].message);
    }

    /// A policy that states no `max-age` still reports the directives that
    /// derive from nothing, and still answers the separator with the missing
    /// duration rather than beside it — the rank the comment at that site
    /// argues for, which unmasking the walk does not touch.
    #[test]
    fn a_policy_with_no_max_age_keeps_its_rank_and_its_directive_findings() {
        let found = all_sts("includeSubDomains=1; preload;");
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec![
                "strict_transport_security_directive_value_forbidden",
                "strict_transport_security_max_age_missing",
            ],
            "{found:?}"
        );
    }

    /// The other direction: the policy nearly every origin in the wild sends
    /// draws nothing at all.
    /// The finding quotes the policy it read. A `max-age` misspelled into
    /// another directive's name is the shape this takes on the web, and the
    /// sentence is the only place an operator can see the character that
    /// has to change.
    #[rstest]
    #[case("max-age-16000000; includeSubDomains; preload;")]
    #[case("includeSubDomains")]
    #[case("maxage=600")]
    fn the_missing_duration_is_named_with_the_policy_it_is_missing_from(#[case] value: &str) {
        let found = all_sts(value);
        let missing = found
            .iter()
            .find(|v| v.violation == "strict_transport_security_max_age_missing")
            .expect("a max-age finding");
        assert!(
            missing.message.starts_with(&format!(
                "Strict-Transport-Security '{value}' has no 'max-age'"
            )),
            "{}",
            missing.message
        );
    }

    /// A directive no user agent recognises is reported in a policy one
    /// processes, naming the directive it is one slip from; in a policy one
    /// discards whole, the finding saying so is the answer.
    #[rstest]
    #[case::cut_short("max-age=31536000; includeSub", &["strict_transport_security_directive_ignored"], Some("one slip from 'includeSubDomains', so as written the policy does not cover"))]
    #[case::misspelled("max-age=1; includeSubDomians", &["strict_transport_security_directive_ignored"], Some("one slip from 'includeSubDomains'"))]
    #[case::hyphenated("max-age=1; include-sub-domains", &["strict_transport_security_directive_ignored"], Some("one slip from 'includeSubDomains'"))]
    #[case::near_preload("max-age=1; prelaod", &["strict_transport_security_directive_ignored"], Some("one slip from 'preload': write 'preload'"))]
    #[case::extension("max-age=1; foo", &["strict_transport_security_directive_ignored"], None)]
    #[case::near_a_max_age_already_there("max-age=1; maxage=2", &["strict_transport_security_directive_ignored"], None)]
    #[case::case_folded("max-age=1; INCLUDESUBDOMAINS; Preload", &[], None)]
    #[case::beside_a_preload_value("max-age=1; preload=1; foo", &["strict_transport_security_directive_value_forbidden", "strict_transport_security_directive_ignored"], None)]
    #[case::discarded_no_max_age("includeSub", &["strict_transport_security_max_age_missing"], None)]
    #[case::discarded_repeated("max-age=1; max-age=2; foo", &["strict_transport_security_directive_duplicated"], None)]
    #[case::discarded_syntax("max-age=1; includeSubDomains=1; foo", &["strict_transport_security_directive_value_forbidden"], None)]
    fn an_unrecognised_directive_is_asked_of_a_processed_policy(
        #[case] value: &str,
        #[case] expected: &[&str],
        #[case] clause: Option<&str>,
    ) {
        let found = all_sts(value);
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, expected, "{value}");
        let ignored = found
            .iter()
            .find(|v| v.violation == "strict_transport_security_directive_ignored");
        if let Some(v) = ignored {
            let ending = clause.unwrap_or("written without it");
            assert!(
                v.message.contains(ending) && (clause.is_some() || v.message.ends_with(ending)),
                "{}",
                v.message
            );
        }
    }

    /// Over `http` no policy is in force, and both repairs are owed: the
    /// field's place and its spelling, which the `https` responses share. The
    /// sentence states what the policy says, which is true on either.
    #[test]
    fn an_insecure_response_draws_both_and_claims_nothing_in_force() {
        let mut tx = make_resp("max-age=31536000; includeSub");
        tx.request.uri = "http://example.com/".to_string();
        let found = crate::test_helpers::run_rule_all(
            &StrictTransportSecurityValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "strict_transport_security_valid",
            ]),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            [
                "strict_transport_security_forbidden",
                "strict_transport_security_directive_ignored"
            ]
        );
        assert!(
            !found[1].message.contains("in force"),
            "{}",
            found[1].message
        );
    }

    /// A policy with no `max-age` names what it wrote in its place when that
    /// is a duration one slip from it.
    #[rstest]
    #[case::hyphen_for_equals("max-age-16000000; includeSubDomains; preload;", "'max-age-16000000' is one directive whose name runs into its value, where 'max-age=16000000' states the duration")]
    #[case::count_with_no_name(
        "31536000",
        "'31536000' is a duration with no directive name, where 'max-age=31536000' states it"
    )]
    #[case::hyphen_lost("maxage=60", "'maxage' is one slip from 'max-age'")]
    fn a_missing_max_age_names_its_slip(#[case] value: &str, #[case] clause: &str) {
        let found = all_sts(value);
        let missing = found
            .iter()
            .find(|v| v.violation == "strict_transport_security_max_age_missing")
            .expect("max_age_missing");
        assert!(missing.message.contains(clause), "{}", missing.message);
    }

    #[test]
    fn a_missing_max_age_with_no_slip_ends_at_the_duration() {
        let found = all_sts("includeSubDomains");
        assert!(
            found[0].message.ends_with("note the host for"),
            "{}",
            found[0].message
        );
    }

    #[test]
    fn a_conforming_policy_is_silent() {
        assert!(all_sts("max-age=31536000; includeSubDomains; preload").is_empty());
    }

    /// § 6.1 takes `quoted-string` from RFC 2616, whose `qdtext` admits the
    /// backslash, so a quoted value may end in one. Read with RFC 9110's
    /// escape, the first never closed, the second closed on the next
    /// directive's quote, and the third hid its `max-age` inside the string.
    #[rstest]
    #[case::at_the_end(r#"max-age=1; foo="ab\""#)]
    #[case::before_another_quoted_directive(r#"max-age=1; foo="a\"; bar="b""#)]
    #[case::before_max_age(r#"foo="a\"; max-age=1"#)]
    fn a_backslash_before_the_closing_quote_is_qdtext(#[case] value: &str) {
        assert!(syntax_findings(value).is_empty(), "{:?}", all_sts(value));
    }

    /// A separator is not an answer to a policy that states no duration.
    ///
    /// `max-age` is looked for only once the whole value has been read, so a
    /// scan that ends at the first empty member never reaches the question. The
    /// shape that makes this matter is deployed: a `max-age` misspelled with a
    /// hyphen is a well-formed unknown directive § 6.1 says to ignore, which
    /// leaves the field carrying no duration at all, and such a field is one the
    /// user agent discards whole — while the trailing `;` beside it is a member
    /// the § 6.1 grammar derives and this rule refuses on its own authority, at
    /// `info`, citing nothing. The deployment reading that answer is told about
    /// the semicolon and not that it has no HSTS.
    #[rstest]
    #[case::hyphen_for_equals_and_a_trailing_separator(
        "max-age-16000000; includeSubDomains; preload;",
        "strict_transport_security_max_age_missing"
    )]
    #[case::no_duration_behind_a_trailing_separator(
        "includeSubDomains;",
        "strict_transport_security_max_age_missing"
    )]
    #[case::a_separator_leads_the_value(
        "; includeSubDomains",
        "strict_transport_security_max_age_missing"
    )]
    // The separator still answers for itself when the policy is otherwise whole,
    // which is every one of these the field carries in practice.
    #[case::a_whole_policy_keeps_its_separator_finding(
        "max-age=31536000;",
        "strict_transport_security_directive_empty"
    )]
    #[case::a_whole_policy_keeps_it_mid_value(
        "max-age=31536000;; includeSubDomains",
        "strict_transport_security_directive_empty"
    )]
    // And a defect written after the separator is now read rather than hidden
    // behind it.
    #[case::a_directive_past_the_separator_is_still_read(
        "max-age=1;; includeSubDomains=2",
        "strict_transport_security_directive_value_forbidden"
    )]
    fn an_empty_member_does_not_end_the_search_for_the_required_directive(
        #[case] value: &str,
        #[case] violation: &str,
    ) {
        let finding = crate::test_helpers::run_rule(
            &StrictTransportSecurityValid,
            &make_resp(value),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "strict_transport_security_valid",
            ]),
        )
        .unwrap_or_else(|| panic!("expected a finding for {value:?}"));
        assert_eq!(finding.violation, violation, "for {value:?}");
    }

    /// A directive name is a `token` here and in every other field, and RFC
    /// 6797 taking the production from RFC 2616 changes nothing about the
    /// octet: 2616 subtracts its separators and CTLs from `CHAR`, and what is
    /// left is `tchar`. Asserted against a rule reading a field defined by
    /// RFC 9110 itself, which shares no code with this one.
    #[test]
    fn a_directive_name_is_a_token_under_either_document() {
        let here = crate::test_helpers::run_rule(
            &StrictTransportSecurityValid,
            &make_resp("max-age=1; pre@load"),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "strict_transport_security_valid",
            ]),
        )
        .expect("a finding");
        let elsewhere = crate::test_helpers::run_rule(
            &crate::rules::vary_header_valid::VaryHeaderValid,
            &crate::test_helpers::make_test_transaction_with_response(200, &[("vary", "b@d")]),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["vary_header_valid"]),
        )
        .expect("a finding");

        assert_eq!(here.violation, elsewhere.violation);
        assert_ne!(here.message, elsewhere.message);
    }

    /// The one place RFC 2616's `quoted-pair` and RFC 9110's disagree — an
    /// escaped control octet, which 2616 admits and § 5.6.4 refuses — cannot
    /// arrive, because the reader this rule uses does not admit the octet at
    /// all. That is what makes borrowing the def safe here rather than a claim
    /// about a sentence the field's document does not use.
    #[test]
    fn the_two_documents_disagreement_cannot_reach_this_rule() {
        use hyper::header::HeaderValue;
        assert!(HeaderValue::from_bytes(b"max-age=1; foo=\"a\x01b\"").is_err());
        // `to_str` is what the rule reads through, and it refuses `obs-text`
        // too -- the other half of the disagreement, in the other direction.
        let obs = HeaderValue::from_bytes(b"max-age=1; foo=\"a\\\xe9b\"").expect("a value");
        assert!(obs.to_str().is_err());
    }

    #[test]
    fn non_utf8_header_is_violation() {
        use hyper::header::HeaderValue;
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut headers = crate::test_helpers::make_headers_from_pairs(&[]);
        headers.append(
            "strict-transport-security",
            HeaderValue::from_bytes(b"max-age=1\xFF" as &[u8]).unwrap(),
        );
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers,

            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        let rule = StrictTransportSecurityValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "strict_transport_security_valid",
        ]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .is_some());
    }

    #[test]
    fn empty_value_is_violation() {
        let rule = StrictTransportSecurityValid;
        let tx = make_resp("");
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "strict_transport_security_valid",
        ]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .is_some());
    }

    #[test]
    fn trailing_semicolon_reports_empty_directive() {
        let rule = StrictTransportSecurityValid;
        let tx = make_resp("max-age=1;");
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "strict_transport_security_valid",
        ]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .is_some());
    }

    #[test]
    fn unknown_directive_with_bad_quoted_string_reports_violation() {
        let rule = StrictTransportSecurityValid;
        let tx = make_resp("max-age=1; foo=\"unterminated");
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "strict_transport_security_valid",
        ]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .is_some());
    }

    #[test]
    fn unknown_directive_with_invalid_token_value_reports_violation() {
        let rule = StrictTransportSecurityValid;
        let tx = make_resp("max-age=1; bar=bad@val");
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "strict_transport_security_valid",
        ]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .is_some());
    }

    /// A directive-value that is no token names the value and the octet, not
    /// the directive alone: `max-age==20032` was "'max-age' contains invalid
    /// character: '='", which read as a defect in the name, and
    /// `max-age=100 includesubdomains` gave no hint the space sat between a
    /// value and a directive it should have been ';' from.
    #[rstest]
    #[case("max-age==20032", "max-age value '=20032' holds '='")]
    #[case(
        "max-age=100 includesubdomains",
        "max-age value '100 includesubdomains' holds ' '"
    )]
    #[case(
        "max-age=100, max-age=200; includeSubdomains",
        "max-age value '100, max-age=200' holds ','"
    )]
    #[case(
        "max-age=1; bar=bad@val",
        "directive 'bar' has the value 'bad@val', which holds '@'"
    )]
    fn a_value_that_is_no_token_is_named(#[case] value: &str, #[case] said: &str) {
        let found = syntax_findings(value);
        assert_eq!(found.len(), 1, "{value}: {found:?}");
        assert!(
            found[0].message.contains(said),
            "{value}: {}",
            found[0].message
        );
        assert!(
            found[0].message.contains("which no token admits"),
            "{}",
            found[0].message
        );
    }

    /// A valueless directive followed by an `=` alone is said to carry
    /// nothing after it, and its name is quoted as written.
    #[rstest]
    #[case(
        "max-age=1; includesubdomains=",
        "'includesubdomains' is a valueless directive written with an '=' and nothing after it"
    )]
    #[case(
        "max-age=1; preload= ",
        "'preload' is a valueless directive written with an '=' and nothing after it"
    )]
    #[case(
        "max-age=1; iNcLuDeSuBdoMaInS=x",
        "'iNcLuDeSuBdoMaInS' is a valueless directive written with the value 'x'"
    )]
    fn a_valueless_directive_says_what_follows_its_equals(#[case] value: &str, #[case] said: &str) {
        let found = syntax_findings(value);
        assert_eq!(found.len(), 1, "{value}: {found:?}");
        assert!(
            found[0].message.contains(said),
            "{value}: {}",
            found[0].message
        );
    }

    #[test]
    fn unknown_directive_with_quoted_string_is_ok() {
        assert!(syntax_findings("max-age=1; foo=\"valid\"").is_empty());
    }

    #[test]
    fn max_age_empty_value_is_violation() {
        let rule = StrictTransportSecurityValid;
        let tx = make_resp("max-age=");
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "strict_transport_security_valid",
        ]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .is_some());
    }

    #[test]
    fn max_age_without_equals_is_violation() {
        let rule = StrictTransportSecurityValid;
        let tx = make_resp("max-age");
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "strict_transport_security_valid",
        ]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .is_some());
    }

    /// `directive-value = token | quoted-string`, and § 6.1.1 reads `max-age`'s
    /// value after unescaping the quoted form. The quote is the alternative's
    /// delimiter, so a policy spelled this way is the same policy, and a test
    /// here used to hold the opposite.
    #[test]
    fn max_age_quoted_is_the_same_policy() {
        let rule = StrictTransportSecurityValid;
        let tx = make_resp("max-age=\"3600\"");
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "strict_transport_security_valid",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none(), "{v:?}");
    }

    #[test]
    fn directive_name_with_invalid_char_is_violation() {
        let rule = StrictTransportSecurityValid;
        let tx = make_resp("ma x=1");
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "strict_transport_security_valid",
        ]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .is_some());
    }

    #[test]
    fn unknown_directive_with_token_value_is_ok() {
        assert!(syntax_findings("max-age=1; foo=bar").is_empty());
    }

    #[test]
    fn include_subdomains_case_insensitive_is_ok() {
        let rule = StrictTransportSecurityValid;
        let tx = make_resp("max-age=1; IncludeSubDomains");
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "strict_transport_security_valid",
        ]);
        assert!(crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .is_none());
    }

    /// A second line lacking `max-age` is not a policy without a lifetime, and
    /// this is the row that says so. § 8.1 has the UA process only the first
    /// field, so the deployed policy here is the complete `max-age=1` and the
    /// line that declares no lifetime is one nothing reads — reporting
    /// `strict_transport_security_max_age_missing` about it would name a defect
    /// of no policy in force. The repetition is what is wrong with the message,
    /// and it is what the rule says.
    #[test]
    fn a_line_nobody_reads_is_not_a_policy_missing_its_lifetime() {
        // On an `https` target: what is read here is the value, and the
        // fixture's default target is absolute-form `http`, on which a policy
        // is forbidden outright and would be the first finding.
        let mut tx = on_target("https://example/", "max-age=1");
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[
                ("strict-transport-security", "max-age=1"),
                ("strict-transport-security", "includeSubDomains"),
            ]),

            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        let rule = StrictTransportSecurityValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "strict_transport_security_valid",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("a finding");
        assert_eq!(v.violation, "field_line_duplicated");
    }

    #[test]
    fn an_obs_text_octet_lands_where_the_grammar_puts_it() {
        use hyper::header::HeaderValue;

        let rule = StrictTransportSecurityValid;

        // In a directive name it is a `token` defect, with the octet named.
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        // As above: a value reading needs a transport on which the value is
        // the only thing left to be wrong about.
        tx.request.uri = "https://example/".to_string();
        let mut hm = hyper::HeaderMap::new();
        hm.insert(
            "strict-transport-security",
            HeaderValue::from_bytes(b"max-age=1; inc\xffude").expect("a field line"),
        );
        tx.response.as_mut().expect("a response").headers = hm;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(v.violation, "token_character_forbidden");
        assert_eq!(
            v.message,
            format!("Strict-Transport-Security directive 'inc\u{ff}ude' has a name containing an invalid character: 0xFF{IGNORED_WHOLE}")
        );

        // Inside a quoted-string it is `qdtext`, which admits it: the string
        // reader used to report the whole header for an octet the production
        // generates.
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.uri = "https://example/".to_string();
        let mut hm = hyper::HeaderMap::new();
        hm.insert(
            "strict-transport-security",
            HeaderValue::from_bytes(b"max-age=1; ext=\"caf\xe9\"").expect("a field line"),
        );
        tx.response.as_mut().expect("a response").headers = hm;
        let found: Vec<String> = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, ["strict_transport_security_directive_ignored"]);
    }

    /// Two policies on one response, and the finding names both — because
    /// which one is first decides which one is deployed, and the operator
    /// reading the report is looking for the line that is being dropped.
    ///
    /// The single-line row is the other direction and is the reason this test
    /// is not one assertion: a check that reported every policy would satisfy
    /// the first half and make the entry useless.
    #[test]
    fn two_policy_lines_are_reported_and_one_is_not() {
        let rule = StrictTransportSecurityValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let history = crate::transaction_history::TransactionHistory::empty();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        // As above: `https`, so the repetition is the only thing being read.
        tx.request.uri = "https://example/".to_string();
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[
                ("strict-transport-security", "max-age=600"),
                (
                    "strict-transport-security",
                    "max-age=15724800; includeSubDomains",
                ),
            ]);
        let v = crate::test_helpers::run_rule(&rule, &tx, &history, &cfg).expect("a finding");
        assert_eq!(v.violation, "field_line_duplicated");
        assert!(
            v.message.contains("'max-age=600'")
                && v.message.contains("'max-age=15724800; includeSubDomains'"),
            "both lines are named: {}",
            v.message
        );

        // The discarded line is the second one, and both policies here are
        // well formed on their own — so nothing but the repetition is wrong,
        // and one line of the same shape says nothing.
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.uri = "https://example/".to_string();
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[(
                "strict-transport-security",
                "max-age=15724800; includeSubDomains",
            )]);
        let v = crate::test_helpers::run_rule(&rule, &tx, &history, &cfg);
        assert!(v.is_none(), "{v:?}");
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "strict_transport_security_valid");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
