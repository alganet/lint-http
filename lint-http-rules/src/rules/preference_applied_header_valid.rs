// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::headers::list_values_as_written;
use crate::helpers::list::{
    list_members_as_written, quoting_is_balanced, split_semicolons_respecting_quotes,
};
use crate::helpers::shown::shown_in_finding;
use crate::helpers::word::parse_token_bws_word;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::bws::{BWS_FORBIDDEN, RFC_9110_5_6_3};
use crate::violations::list::{
    LIST_MEMBER_EMPTY, LIST_MEMBER_MISSING, RFC_9110_5_6_1_1, RFC_9110_5_6_1_2,
};
use crate::violations::prefer::{
    PREFERENCE_APPLIED_CONFLICTING, PREFERENCE_APPLIED_PARAMETER_FORBIDDEN,
    PREFERENCE_APPLIED_UNSOLICITED, PREFERENCE_APPLIED_VALUE_EMPTY, RFC_7240_2, RFC_7240_3,
};
use crate::violations::quoted_pair::QUOTED_PAIR_MALFORMED;
use crate::violations::quoted_string::{
    QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN, QUOTED_STRING_DELIMITER_MISSING,
    QUOTED_STRING_QUOTE_ESCAPE_MISSING, QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN, RFC_9110_5_6_4,
};
use crate::violations::token::{
    token_bws_word_defect, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN, TOKEN_EMPTY,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::ViolationDef;
use std::collections::HashMap;

pub struct PreferenceAppliedHeaderValid;

/// The same two the `Prefer` rule declares, for the same reason: the two fields
/// share a production and both spell it with a `1#`.
///
/// `Preference-Applied = "Preference-Applied" ":" 1#applied-pref`, so a
/// response that applied nothing and a response with a stray comma report the
/// list's ids — and `applied-pref` is `preference` minus its parameters, which
/// the document states in prose, so the `token` and the `word` it is written
/// out of report theirs. Nine ids, none of them written here, and the same nine
/// the request field declares.
///
/// What stays is this field's own reading — a member carrying parameters its
/// grammar does not include, the `BWS` beside an `=`, and an applied preference
/// the request never asked for.
static DECLARED: &[&ViolationDef] = &[
    &LIST_MEMBER_MISSING,
    &BWS_FORBIDDEN,
    &LIST_MEMBER_EMPTY,
    &TOKEN_EMPTY,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &TOKEN_CHARACTER_FORBIDDEN,
    &QUOTED_STRING_DELIMITER_MISSING,
    &QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN,
    &QUOTED_PAIR_MALFORMED,
    &QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    &QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    &PREFERENCE_APPLIED_VALUE_EMPTY,
    &PREFERENCE_APPLIED_PARAMETER_FORBIDDEN,
    &PREFERENCE_APPLIED_UNSOLICITED,
    &PREFERENCE_APPLIED_CONFLICTING,
];

/// The preferences a request asked for, keyed by the lowercased token.
///
/// `None` in the value position is "the client named this preference and gave it
/// no value", which is the same state as `Some("")` on the wire: RFC 7240 says
/// so, and normalising it here is what keeps the comparison below from
/// reporting `""` against a value.
///
/// cite(RFC 7240 § 2): "Empty or zero-length values on both the preference token and within parameters are equivalent to no value being specified at all."
type RequestPreferences = HashMap<String, Option<String>>;

/// What the request said, and whether it could be read at all.
struct PreferSection {
    prefs: RequestPreferences,
    /// False when the `Prefer` value cannot be split into members with any
    /// confidence. The two findings that assert something is *absent* from the
    /// request stand down in that case; the ones that judge what the response
    /// wrote do not depend on it.
    readable: bool,
}

/// Read the request's `Prefer` field into the set of preferences it named.
///
/// The field is joined before it is split. A client may write its preferences
/// across several field lines and the document says what that means: the lines
/// are one list. A member does not straddle a boundary -- a quoted-string one
/// line opens and the next closes holds a value the recipient's join chooses --
/// so a line that leaves a quote open makes the set unreadable, as an open quote
/// on one line always did.
///
/// cite(RFC 7240 § 2): "If multiple Prefer header fields are used, it is equivalent to a single Prefer header field with the comma-separated concatenation of all of the tokens."
fn read_prefer(headers: &hyper::HeaderMap) -> PreferSection {
    let mut prefs = RequestPreferences::new();
    // No `Prefer` at all is perfectly readable: the client named no
    // preferences, and every applied one is therefore unaccounted for.
    let values = list_values_as_written(headers, "prefer");

    // A member list cut out of a value whose quoting never closes is not a
    // member list: everything past the stray DQUOTE collapses into one segment.
    // A finding of the form "the request never asked for this" is a claim about
    // the whole set, so it needs the set to be trustworthy.
    if !values.iter().all(|value| quoting_is_balanced(value)) {
        return PreferSection {
            prefs,
            readable: false,
        };
    }

    for member in values
        .iter()
        .flat_map(|value| list_members_as_written(value))
    {
        if member.is_empty() {
            // `prefer_header_valid` owns what the client wrote; here an
            // unusable member only has to not become a preference.
            continue;
        }
        // A preference may carry parameters and an applied one may not, so only
        // the part before the first top-level `;` names the preference.
        //
        // cite(RFC 7240 § 2): "An optional set of parameters can be specified for any preference token."
        let first = split_semicolons_respecting_quotes(member)
            .into_iter()
            .next()
            .unwrap_or("");
        let Ok(parsed) = parse_token_bws_word(first) else {
            // The member has a defect this rule does not report, and with it the
            // name it was going to contribute. Reporting an applied preference
            // as unrequested on the strength of a member we could not read would
            // be stating as missing what is merely unreadable.
            return PreferSection {
                prefs: RequestPreferences::new(),
                readable: false,
            };
        };
        let name = parsed.name.to_ascii_lowercase();
        // cite(RFC 7240 § 2): "If any preference is specified more than once, only the first instance is to be considered."
        if prefs.contains_key(&name) {
            continue;
        }
        prefs.insert(name, parsed.value.filter(|v| !v.is_empty()));
    }

    PreferSection {
        prefs,
        readable: true,
    }
}

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_7240_1_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 7240",
    section: Some("1.1"),
    url: "https://www.rfc-editor.org/rfc/rfc7240.html#section-1.1",
    note: "Where `token`, `word`, `OWS`, `BWS` and the `#rule` extension come from. The named source is RFC 7230, which RFC 9110 obsoletes; `word` is the one name RFC 9110 did not keep, though both halves of it survive as `token` and `quoted-string`",
};

impl RuleMeta for PreferenceAppliedHeaderValid {
    fn id(&self) -> &'static str {
        "preference_applied_header_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Preference-Applied header validity")
    }

    fn description(&self) -> &'static str {
        "Check the `Preference-Applied` response header against its RFC 7240 §3 grammar — `Preference-Applied = 1#applied-pref`, `applied-pref = token [ BWS \"=\" BWS word ]` — and against the request that produced it: the field's members are the preferences the server honored, so a member the request's `Prefer` header never asked for, or one reported with a different value than was asked for, is the message contradicting itself. The value is compared only for the four preferences RFC 7240 defines: §5.1 leaves a registered preference's values to its registration, and OData's `maxpagesize`, for one, is a cap whose applied value \"may differ from the value requested by the client\".\n\nThe field's lines are joined before they are split, because a client may spread `Prefer` over several lines and RFC 7240 §2 says several lines are one value; the value is read as octets, because a `word` may be a `quoted-string` and `qdtext` admits `obs-text`. Comparisons follow §2: preference names are matched case-insensitively, values case-sensitively, and a value's quoting is not part of it — `foo=\"bar\"` and `foo=bar` name the same value, and `foo=\"\"` and `foo` both mean no value at all.\n\nWhat it does not decide: whether a value is one the preference's own definition allows (RFC 7240 §4 gives `return` and `handling` closed value sets; `prefer_header_valid` is the rule holding the request those come from), and whether the `Prefer` the capture holds is the one the responding server saw — an intermediary between this observation point and the origin may add preferences of its own, so the comparison is against this exchange as observed. When the request's `Prefer` value cannot be split into members — its quoting never closes, or a member does not parse — both comparisons stand down rather than report as unrequested what is merely unreadable; the grammar checks on the response are unaffected."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_7240_3,
            RFC_7240_2,
            RFC_7240_1_1,
            RFC_9110_5_6_1_1,
            RFC_9110_5_6_1_2,
            RFC_9110_5_6_2,
            RFC_9110_5_6_4,
            RFC_9110_5_6_3,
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
                label: Some("(RFC 7240 §3's own example exchange)"),
                snippet: "PATCH /my-document HTTP/1.1\nHost: example.org\nContent-Type: application/example-patch\nPrefer: return=representation\n\nHTTP/1.1 200 OK\nContent-Type: application/json\nPreference-Applied: return=representation\nContent-Location: /my-document",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the value's quoting is not part of the value)"),
                snippet: "GET / HTTP/1.1\nHost: example.org\nPrefer: return=\"representation\"\n\nHTTP/1.1 200 OK\nPreference-Applied: return=representation",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(server names the preference and leaves its value unstated)"),
                snippet: "GET / HTTP/1.1\nHost: example.org\nPrefer: return=representation\n\nHTTP/1.1 200 OK\nPreference-Applied: return",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(applied preference the request never asked for)"),
                snippet: "GET / HTTP/1.1\nHost: example.org\n\nHTTP/1.1 200 OK\nPreference-Applied: respond-async",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(applied-pref has no parameters)"),
                snippet: "GET / HTTP/1.1\nHost: example.org\nPrefer: return=representation\n\nHTTP/1.1 200 OK\nPreference-Applied: return; foo=bar",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(1#applied-pref requires one non-empty member)"),
                snippet: "GET / HTTP/1.1\nHost: example.org\nPrefer: return=representation\n\nHTTP/1.1 200 OK\nPreference-Applied: ,",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(BWS around the '=' is admitted by the grammar and forbidden to senders)"),
                snippet: "GET / HTTP/1.1\nHost: example.org\nPrefer: return=representation\n\nHTTP/1.1 200 OK\nPreference-Applied: return = representation",
            },
        ]
    }
}

impl Rule for PreferenceAppliedHeaderValid {
    /// The field is a response field and every sentence below is addressed to
    /// the server that wrote it. `Server` is also the only scope this engine
    /// acts on — it skips a capture with no response — and this rule has nothing
    /// to say about a request on its own.
    ///
    /// cite(RFC 7240 § 3): "The Preference-Applied response header MAY be included within a response message as an indication as to which Prefer tokens were honored by the server and applied to the processing of a request."
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // The verdict about the field as a whole ends the reading; the walk
        // below it answers per member and collects.
        let finding = || -> Vec<Violation> {
            let Some(resp) = tx.response.as_ref() else {
                return Vec::new();
            };

            // Read as octets, one `char` each, and joined across the field's lines.
            // A `word` may be a `quoted-string`, `qdtext` admits `obs-text`, and
            // `HeaderValue::to_str` refuses every octet above %x7E — so the decode
            // that used to guard this loop reported `Preference-Applied: foo="café"`
            // as invalid while calling it "non-UTF8", which is wrong about the value
            // twice over. The same call answers the field's other structural
            // question: several lines are one list. A member is not written
            // across a line boundary: a quoted-string one line opens and the next
            // closes holds `a,b` or `a, b` by the recipient's choice at the join,
            // so where a line leaves a quote open each line is read on its own.
            let values = list_values_as_written(&resp.headers, "preference-applied");
            if values.is_empty() {
                return Vec::new();
            }

            // cite(RFC 7240 § 3): "Preference-Applied = "Preference-Applied" ":" 1#applied-pref"
            let members: Vec<&str> = values
                .iter()
                .flat_map(|value| list_members_as_written(value))
                .collect();

            // `1#` sets a floor, and the floor counts *non-empty* elements. The
            // sender expansion is where the floor is: one element, then any number
            // of further ones. What names the values is the worked example a section
            // later — `""`, `","` and `",   ,"`, which is this field value under
            // three spellings, and the second of them drew nothing from any rule in
            // the catalogue before this one.
            //
            // cite(RFC 9110 § 5.6.1.1): "1#element => element *( OWS "," OWS element )"
            // cite(RFC 9110 § 5.6.1.2): "In contrast, the following values would be invalid, since at least one non-empty element is required by the example-list production:"
            if members.iter().all(|m| m.is_empty()) {
                return vec![ctx.report_with(
                    &LIST_MEMBER_MISSING,
                    "Preference-Applied header carries no applied preference; its value is 1#applied-pref, which requires at least one non-empty member".into(),
                )];
            }

            let mut out = Vec::new();

            // An empty element beside a real one is the other half of the same
            // grammar, and a different requirement: § 5.6.1.2 makes a recipient
            // accept it, § 5.6.1.1 forbids the sender writing it. This rule measures
            // the sender.
            //
            // cite(RFC 9110 § 5.6.1.1): "In any production that uses the list construct, a sender MUST NOT generate empty list elements."
            if let Some(applied) = values
                .iter()
                .find(|value| list_members_as_written(value).iter().any(|m| m.is_empty()))
            {
                out.push(ctx.report_with(
                    &LIST_MEMBER_EMPTY,
                    format!(
                        "Preference-Applied header contains an empty list element: '{}'",
                        shown_in_finding(applied)
                    ),
                ));
            }

            let prefer = read_prefer(&tx.request.headers);

            // The empty element is the list's defect and is stated once above;
            // the walk skips the members it counted. `1#applied-pref` is a list,
            // and a server reporting two preferences honored reports them
            // independently.
            for member in members.iter().filter(|m| !m.is_empty()) {
                // The two fields share a production and differ by exactly this, and
                // the document says so rather than leaving it to be inferred from
                // the two ABNF blocks. A `;` inside the `word`'s quoted-string is
                // `qdtext` and not a parameter, which is why the search is
                // quote-aware.
                //
                // cite(RFC 7240 § 3): "The syntax of the Preference-Applied header differs from that of the Prefer header in that parameters are not included."
                //
                // This ends the member, and the reason is the sentence itself.
                // `applied-pref` is `token [ BWS "=" BWS word ]` and a `;` is no
                // `tchar`, so parsing a member that carries parameters as an
                // `applied-pref` fails on the very semicolon just reported —
                // two sentences about one mistake. The member has been judged
                // not to be an `applied-pref`; there is nothing further in it to
                // read that is not this finding said again.
                if split_semicolons_respecting_quotes(member).len() > 1 {
                    out.push(ctx.report_with(&PREFERENCE_APPLIED_PARAMETER_FORBIDDEN, format!(
                        "Preference-Applied member '{}' carries parameters, which its grammar does not include",
                        shown_in_finding(member)
                    )));
                    continue;
                }

                // cite(RFC 7240 § 3): "applied-pref = token [ BWS "=" BWS word ]"
                let parsed = match parse_token_bws_word(member) {
                    Ok(parsed) => parsed,
                    // Same two productions as the request field's, reported
                    // through the same ids — `applied-pref` is `preference`
                    // minus its parameters and the document says so in prose.
                    Err(defect) => {
                        let message = format!(
                            "Preference-Applied member '{}' does not match applied-pref: {}",
                            shown_in_finding(member),
                            defect.message(member)
                        );
                        out.push(match token_bws_word_defect(&defect) {
                            Some(def) => ctx.report_with(def, message),
                            None => ctx.report_with(&PREFERENCE_APPLIED_VALUE_EMPTY, message),
                        });
                        continue;
                    }
                };

                // The `BWS` in the production is why the parse trims around the `=`
                // at all — a recipient is required to. The sender is required not to
                // put it there, and that half was going unsaid because the trim it
                // licenses happens first and leaves nothing behind.
                //
                // cite(RFC 9110 § 5.6.3): "A sender MUST NOT generate BWS in messages."
                // cite(RFC 9110 § 5.6.3): "A recipient MUST parse for such bad whitespace and remove it before interpreting the protocol element."
                if parsed.bws {
                    out.push(ctx.report_with(&BWS_FORBIDDEN, format!(
                        "Preference-Applied member '{}' has whitespace around its '='; the grammar admits BWS there only for historical reasons",
                        shown_in_finding(member)
                    )));
                }

                // One sentence decides both comparisons this rule makes, and it
                // decides them differently.
                //
                // cite(RFC 7240 § 2): "For both preference token names and parameter names, comparison is case insensitive while values are case sensitive regardless of whether token or quoted-string values are used."
                let name = parsed.name.to_ascii_lowercase();
                // Same sentence's other clause, applied to the value: `foo=""` and
                // `foo` say the same thing, so neither can contradict the other.
                //
                // cite(RFC 7240 § 2): "Empty or zero-length values on both the preference token and within parameters are equivalent to no value being specified at all."
                let value = parsed.value.filter(|v| !v.is_empty());

                if !prefer.readable {
                    continue;
                }

                // The field's own definition is what makes this a finding: its
                // members are the request's preferences, so a member the request
                // never carried is the message contradicting itself. Nothing in
                // RFC 7240 states it as a requirement, and nothing needs to — a
                // server cannot have honored a preference that was not asked for.
                //
                // cite(RFC 7240 § 3): "The Preference-Applied response header MAY be included within a response message as an indication as to which Prefer tokens were honored by the server and applied to the processing of a request."
                // `parsed.name` needs no escaping where the values around it do: the
                // parse returns a name only after finding every octet in it to be a
                // `tchar`, which is visible US-ASCII. A `word`'s content has no such
                // guarantee — `qdtext` admits HTAB and `obs-text` — so the two
                // values below go through [`shown_in_finding`] and the name does not.
                let Some(requested) = prefer.prefs.get(&name) else {
                    out.push(ctx.report_with(&PREFERENCE_APPLIED_UNSOLICITED, format!(
                        "Preference-Applied names '{}', which the request's Prefer header did not ask for",
                        parsed.name
                    )));
                    continue;
                };

                // Both sides carry the `word`'s content rather than its written
                // form, so `return="representation"` and `return=representation` are
                // the same preference honored — the same sentence that makes the
                // comparison case-sensitive says it holds "regardless of whether
                // token or quoted-string values are used".
                //
                // **And only for a preference RFC 7240 defines.** § 5.1 leaves a
                // registered preference's values to its registration, and a
                // registration may let the applied value differ from the one asked
                // for: OData's `maxpagesize` is a cap the service applies, and its
                // document says the applied value "may differ from the value
                // requested by the client". What a value of `odata.maxpagesize`
                // means is not readable here, so a different one is not a
                // contradiction this rule can see.
                // cite(RFC 7240 § 4): "The following subsections define an initial set of preferences."
                // cite(RFC 7240 § 5.1): "Value: (An enumeration or description of possible values for the"
                let defined_here =
                    ["return", "respond-async", "wait", "handling"].contains(&name.as_str());
                if let (true, Some(applied_value), Some(requested_value)) =
                    (defined_here, &value, requested)
                {
                    if applied_value != requested_value {
                        out.push(ctx.report_with(&PREFERENCE_APPLIED_CONFLICTING, format!(
                            "Preference-Applied reports '{}' applied with value '{}', where the request asked for '{}'",
                            parsed.name,
                            shown_in_finding(applied_value),
                            shown_in_finding(requested_value)
                        )));
                    }
                }
            }

            out
        };
        finding()
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &PreferenceAppliedHeaderValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// Build a transaction from raw `Prefer` and `Preference-Applied` field
    /// lines, so a test can write more than one of either and can write octets
    /// no `&str` API would carry.
    /// § 5.1 leaves a registered preference's values to its registration, and
    /// OData's say the applied value may differ from the one asked for. Only
    /// RFC 7240's own four are held to the value requested.
    #[rstest]
    #[case(b"odata.maxpagesize=5000", b"odata.maxpagesize=100", false)]
    #[case(
        b"odata.include-annotations=\"*\"",
        b"odata.include-annotations=\"Display.*\"",
        false
    )]
    #[case(b"return=minimal", b"return=representation", true)]
    #[case(b"wait=10", b"wait=100", true)]
    #[case(b"handling=strict", b"handling=lenient", true)]
    fn only_a_preference_rfc_7240_defines_is_held_to_its_value(
        #[case] prefer: &[u8],
        #[case] applied: &[u8],
        #[case] reported: bool,
    ) {
        let found = check_all(&tx_with(&[prefer], &[applied]));
        assert_eq!(
            found
                .iter()
                .any(|v| v.violation == "preference_applied_conflicting"),
            reported,
            "{found:?}"
        );
    }

    fn tx_with(prefer: &[&[u8]], applied: &[&[u8]]) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut req = hyper::HeaderMap::new();
        for line in prefer {
            req.append(
                "prefer",
                hyper::header::HeaderValue::from_bytes(line).expect("field line"),
            );
        }
        tx.request.headers = req;
        let mut resp = hyper::HeaderMap::new();
        for line in applied {
            resp.append(
                "preference-applied",
                hyper::header::HeaderValue::from_bytes(line).expect("field line"),
            );
        }
        tx.response.as_mut().unwrap().headers = resp;
        tx
    }

    fn check_all(tx: &crate::http_transaction::HttpTransaction) -> Vec<Violation> {
        let rule = PreferenceAppliedHeaderValid;
        crate::test_helpers::run_rule_all(
            &rule,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
    }

    /// The cases below are values stating one defect, and this says so rather
    /// than taking the first of however many were reported: a fixture that
    /// silently drops a second finding cannot see this walk regress.
    fn check(tx: &crate::http_transaction::HttpTransaction) -> Option<Violation> {
        let mut found = check_all(tx);
        assert!(
            found.len() <= 1,
            "this fixture is for values stating one defect; got {:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        found.pop()
    }

    #[test]
    fn needs_a_response() {
        let rule = PreferenceAppliedHeaderValid;
        assert!(rule.needs_response());
    }

    /// The request field and the response field are the same list construct,
    /// and after conversion they say so.
    ///
    /// The two rules read opposite halves of a transaction and share no line of
    /// code; what makes `Prefer: ,` and `Preference-Applied: ,` one defect is
    /// the `1#` both grammars are written with, and nothing else. Both rules
    /// ask the floor before the members, so a value of only commas reaches the
    /// floor's id from either side — which is the ordering three of the four
    /// fields converted before this one also take.
    #[rstest]
    #[case("", "list_member_missing")]
    #[case(",", "list_member_missing")]
    #[case(",   ,", "list_member_missing")]
    #[case("respond-async,", "list_member_empty")]
    #[case(",respond-async", "list_member_empty")]
    fn both_halves_of_the_exchange_report_one_list(#[case] value: &str, #[case] id: &str) {
        let applied = check(&tx_with(&[b"respond-async"], &[value.as_bytes()]))
            .expect("a list finding on the response");
        assert_eq!(applied.violation, id, "{}", applied.message);

        let mut tx = crate::test_helpers::make_test_transaction();
        let mut headers = hyper::HeaderMap::new();
        headers.append(
            "prefer",
            hyper::header::HeaderValue::from_bytes(value.as_bytes()).expect("a field line"),
        );
        tx.request.headers = headers;
        let prefer = crate::test_helpers::run_rule(
            &crate::rules::prefer_header_valid::PreferHeaderValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["prefer_header_valid"]),
        )
        .expect("a list finding on the request");
        assert_eq!(prefer.violation, id, "{}", prefer.message);

        // One id, two sentences: each rule still names its own field.
        assert_ne!(prefer.message, applied.message);
    }

    #[rstest]
    // The exchange RFC 7240 § 3 prints.
    #[case(&["return=representation"], &["return=representation"], false)]
    #[case(&["return=representation"], &["return"], false)]
    #[case(&["handling=lenient"], &["handling=lenient"], false)]
    // Names compare case-insensitively, values do not.
    #[case(&["Return=representation"], &["return=representation"], false)]
    #[case(&["return=representation"], &["return=REPRESENTATION"], true)]
    // A `word` is a token *or* a quoted-string, and the quoting is not the value.
    #[case(&["return=\"representation\""], &["return=representation"], false)]
    #[case(&["return=representation"], &["return=\"representation\""], false)]
    // `foo=""` and `foo` are the same statement, in either direction.
    #[case(&["foo=\"\""], &["foo"], false)]
    #[case(&["foo"], &["foo=\"\""], false)]
    #[case(&["foo=\"\""], &["foo=bar"], false)]
    // A client that named a preference and no value asked for whatever the
    // preference's own definition defaults to, so a server stating one is not
    // contradicting it; the comparison has two values or it does not happen.
    #[case(&["foo"], &["foo=bar"], false)]
    // A quoted-string may hold the delimiters of the grammar around it.
    #[case(&["foo=\"a,b\""], &["foo=\"a,b\""], false)]
    #[case(&["foo=\"a;b\""], &["foo=\"a;b\""], false)]
    #[case(&["foo=\"a=b\""], &["foo=\"a=b\""], false)]
    // Only the first instance of a preference is considered.
    #[case(&["return=minimal, return=representation"], &["return=minimal"], false)]
    #[case(&["return=minimal, return=representation"], &["return=representation"], true)]
    // The contradictions.
    #[case(&[], &["respond-async"], true)]
    #[case(&["return=minimal"], &["return=representation"], true)]
    // The grammar.
    #[case(&["return=representation"], &["return; foo=bar"], true)]
    #[case(&["return=representation"], &["return = representation"], true)]
    #[case(&["return=representation"], &["return= representation"], true)]
    #[case(&["return=representation"], &["return ="], true)]
    #[case(&["foo"], &["f@o"], true)]
    #[case(&["foo"], &["foo=bad@"], true)]
    #[case(&["foo=\"bar\""], &["foo=\"bar"], true)]
    #[case(&["foo"], &["foo="], true)]
    // `1#applied-pref` and its empty elements.
    #[case(&["foo"], &[""], true)]
    #[case(&["foo"], &[","], true)]
    #[case(&["foo"], &[",   ,"], true)]
    #[case(&["foo, bar"], &["foo,,bar"], true)]
    #[case(&["foo, bar"], &["foo,bar,"], true)]
    fn check_cases(
        #[case] prefer: &[&str],
        #[case] applied: &[&str],
        #[case] expect_violation: bool,
    ) {
        let prefer: Vec<&[u8]> = prefer.iter().map(|s| s.as_bytes()).collect();
        let applied: Vec<&[u8]> = applied.iter().map(|s| s.as_bytes()).collect();
        let v = check(&tx_with(&prefer, &applied));
        assert_eq!(
            v.is_some(),
            expect_violation,
            "Prefer {:?} / Preference-Applied {:?} gave {:?}",
            prefer,
            applied,
            v
        );
    }

    /// `qdtext` admits `obs-text`, so this member is conforming in both fields
    /// and neither can be judged through a UTF-8 decode.
    #[test]
    fn obs_text_inside_a_quoted_string_is_not_a_finding() {
        let line: &[u8] = b"foo=\"caf\xE9\"";
        assert!(check(&tx_with(&[line], &[line])).is_none());
    }

    /// The same octet outside the quoted-string is a `token` character that no
    /// `tchar` admits, and it has to be reported as the octet it is rather than
    /// as an encoding complaint about the whole field.
    #[test]
    fn obs_text_outside_a_quoted_string_is_reported_as_the_octet() {
        let v = check(&tx_with(&[b"foo"], &[b"caf\xE9"])).expect("finding");
        assert!(v.message.contains("0xE9"), "{}", v.message);
    }

    /// § 5.2 makes several lines one list, and not one member: joined, a
    /// quoted-string the first line opens and the second closes holds `a,b` or
    /// `a, b` by the recipient's choice of `OWS`, so the server wrote no value.
    /// Each line says what it says alone, and the first leaves its quote open.
    #[test]
    fn a_member_split_across_field_lines_is_the_first_lines_open_quote() {
        let found = check_all(&tx_with(&[b"foo=\"a,b\""], &[b"foo=\"a", b"b\""]));
        let named: Vec<(&str, &str)> = found
            .iter()
            .map(|v| (v.violation.as_str(), v.message.as_str()))
            .collect();
        assert!(
            named
                .iter()
                .any(|(id, m)| *id == "quoted_string_delimiter_missing" && m.contains("'foo=\"a'")),
            "{named:?}"
        );
        assert!(
            !named
                .iter()
                .any(|(_, m)| m.contains("a,b") || m.contains("a, b")),
            "{named:?}"
        );
    }

    /// An empty field line is a list of no preferences, not an empty element of
    /// the joined list: the comma § 5.2 puts beside it is the recipient's. An
    /// empty element a line wrote at its end is still found across the join.
    #[test]
    fn an_empty_field_line_beside_a_member_is_no_empty_list_element() {
        assert!(check(&tx_with(&[b"foo"], &[b"", b"foo"])).is_none());
        let v = check(&tx_with(&[b"foo"], &[b"foo,", b"foo"])).expect("finding");
        assert!(v.message.contains("empty list element"), "{}", v.message);
    }

    /// A `Prefer` value whose quoting never closes cannot be cut into members,
    /// and the finding this rule would make from it is a claim about the whole
    /// set. It stands down; the response's own grammar is still judged.
    #[test]
    fn an_unreadable_prefer_stands_the_comparisons_down() {
        assert!(check(&tx_with(&[b"foo=\"unterminated"], &[b"bar"])).is_none());
        let v = check(&tx_with(&[b"foo=\"unterminated"], &[b"b@r"])).expect("finding");
        assert!(
            v.message.contains("does not match applied-pref"),
            "{}",
            v.message
        );
    }

    /// The finding is the sender's `BWS`, so it has to name that and not the
    /// value, which the recipient half of the same sentence says is `return`
    /// either way.
    #[test]
    fn bws_is_reported_without_disturbing_the_value() {
        let v = check(&tx_with(
            &[b"return=representation"],
            &[b"return = representation"],
        ))
        .expect("finding");
        assert!(v.message.contains("BWS"), "{}", v.message);
    }

    /// `qdtext` admits HTAB, so a conforming value can carry an octet that would
    /// break the line of a finding rather than appear in it. The message is
    /// derived data and gets its own test.
    #[test]
    fn a_value_reaching_a_finding_is_escaped_into_it() {
        let v = check(&tx_with(&[b"return=minimal"], &[b"return=\"a\tb\""])).expect("finding");
        assert!(
            v.message.contains("a\\tb") && !v.message.contains('\t'),
            "{}",
            v.message
        );
    }

    /// The neighbour named in `description()` is the one that judges what the
    /// client wrote; run it rather than describe it.
    #[test]
    fn prefer_syntax_belongs_to_the_neighbouring_rule() {
        let neighbour = crate::rules::REGISTERED_RULES
            .iter()
            .find(|r| r.id() == "prefer_header_valid")
            .expect("prefer_header_valid is registered");
        let tx = tx_with(&[b"f@o"], &[b"bar"]);
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "prefer_header_valid",
            "preference_applied_header_valid",
        ]);
        let hist = crate::transaction_history::TransactionHistory::empty();
        assert!(
            crate::test_helpers::run_rule(*neighbour, &tx, &hist, &cfg).is_some(),
            "the Prefer rule reports the member this one declines to read"
        );
    }

    /// `Preference-Applied = 1#applied-pref`. A server reporting two
    /// preferences honored reports them independently, so two members written
    /// badly are two corrections.
    #[test]
    fn a_value_with_two_bad_members_answers_about_both() {
        let found = check_all(&tx_with(&[], &[b"foo; bar, wait = 100"]));
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "preference_applied_parameter_forbidden",
                "bws_forbidden",
                "preference_applied_unsolicited"
            ],
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
    }

    /// A member the request never asked for does not end the reading of the
    /// members beside it: two unsolicited preferences are two things the
    /// response claims and the request did not.
    #[test]
    fn two_unsolicited_members_are_each_named() {
        let found = check_all(&tx_with(&[b"wait=1"], &[b"foo, bar"]));
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "preference_applied_unsolicited",
                "preference_applied_unsolicited"
            ],
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        assert!(found[0].message.contains("'foo'"), "{}", found[0].message);
        assert!(found[1].message.contains("'bar'"), "{}", found[1].message);
    }

    /// The empty element is the list's defect, stated once however many gaps
    /// are written, and it no longer ends the reading of the members beside it.
    #[test]
    fn a_gap_is_stated_once_and_does_not_end_the_reading() {
        let found = check_all(&tx_with(&[], &[b"foo; bar, , , wait = 100"]));
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "list_member_empty",
                "preference_applied_parameter_forbidden",
                "bws_forbidden",
                "preference_applied_unsolicited"
            ],
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
    }
}
