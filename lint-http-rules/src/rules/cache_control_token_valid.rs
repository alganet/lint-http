// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cache_control::{CACHE_CONTROL_DIRECTIVE_VALUE_EMPTY, RFC_9111_5_2};
use crate::violations::list::{cache_directive_member, LIST_MEMBER_EMPTY, RFC_9110_5_6_1_1};
use crate::violations::quoted_pair::QUOTED_PAIR_MALFORMED;
use crate::violations::quoted_string::{
    quoted_string_defect, QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    QUOTED_STRING_DELIMITER_MISSING, QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN, RFC_9110_5_6_4,
};
use crate::violations::token::{
    token_character, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN, TOKEN_EMPTY,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::ViolationDef;

pub struct CacheControlTokenValid;

/// The same eight defects `pragma_token_valid` declares, and for the same
/// reason: this rule measures `cache-directive = token [ "=" ( token /
/// quoted-string ) ]` and every part of that is RFC 9110 § 5.6 machinery the
/// field borrows.
///
/// **The two rules used to write two of these findings out in identical words.**
/// "Invalid quoted-string in directive value" and "Directive value contains
/// invalid character" appear character for character in both files — one of the
/// fourteen duplicate templates this campaign's measurement counted — because
/// each rule had to word a finding about a production neither of them owns.
/// They are one id apiece now, which is the state Phase 5's dedup can act on and
/// a rule-shaped catalogue could not reach.
static DECLARED: &[&ViolationDef] = &[
    &LIST_MEMBER_EMPTY,
    &CACHE_CONTROL_DIRECTIVE_VALUE_EMPTY,
    &crate::violations::cache_control::CACHE_CONTROL_DIRECTIVE_EQUALS_WHITESPACE_FORBIDDEN,
    &TOKEN_EMPTY,
    &TOKEN_CHARACTER_FORBIDDEN,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &QUOTED_STRING_DELIMITER_MISSING,
    &QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN,
    &QUOTED_PAIR_MALFORMED,
    &QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    &QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
];

impl CacheControlTokenValid {
    /// Every defect in one message's `Cache-Control` field.
    ///
    /// Read over the whole section and as octets. `Cache-Control =
    /// #cache-directive` makes the field lines of a section one list, and a
    /// directive name holding an octet outside visible US-ASCII is a `token`
    /// defect rather than a fact about the field's encoding — which is what
    /// reading line by line through the string reader made it. Where the
    /// members come from, and which of them the grammar's `#element` even
    /// admits, is [`crate::helpers::cache_control`]'s answer.
    ///
    /// **A directive is a thing the sender wrote on its own terms, so each one
    /// that is wrong is a separate correction.** This walk used to stop at the
    /// first, which for the most repeated list on the web — most
    /// `Cache-Control` values name several directives — meant an operator met
    /// the second only after fixing the first.
    ///
    /// **The empty member is the list's defect and not a member's**, so it is
    /// stated once however many gaps the value carries, while the members' own
    /// defects beside it are still counted per member. `a,,,b` has written one
    /// thing wrong about its list and however many about its directives.
    fn defect(
        &self,
        headers: &hyper::HeaderMap,
        side: &str,
        party: crate::lint::Party,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let mut out = Vec::new();
        // The first line holding a gap, kept so the finding can quote it.
        let mut empty_in: Option<String> = None;
        for value in crate::helpers::headers::list_values_as_written(headers, "cache-control") {
            for member in crate::helpers::cache_control::members_of(&value) {
                if member.is_empty() {
                    empty_in.get_or_insert_with(|| value.clone());
                    continue;
                }
                if let Some((def, message)) = member_defect(member) {
                    out.push(ctx.by(party).report_with(
                        def,
                        format!("Invalid Cache-Control header in {}: {}", side, message),
                    ));
                }
            }
        }
        if let Some(line) = empty_in {
            let defect = crate::helpers::cache_control::MemberDefect::Empty;
            out.push(ctx.by(party).report_with(
                cache_directive_member(defect),
                format!(
                    "Invalid Cache-Control header in {}: '{}' holds an empty list member (a leading, trailing or doubled comma), and a sender must not generate empty list elements",
                    side,
                    crate::helpers::shown::shown_in_finding(crate::helpers::headers::trim_ows(&line))
                ),
            ));
        }
        out
    }
}

impl RuleMeta for CacheControlTokenValid {
    fn id(&self) -> &'static str {
        "cache_control_token_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Validate `Cache-Control` directive names and unquoted values follow the `token` grammar. Values that are quoted-strings are validated as quoted strings. Whitespace beside a directive's `=` (`max-age = 60`) is flagged, since `cache-directive` prints none there, not even `BWS`. An empty directive member within the list (for example a stray or trailing comma) is flagged; an entirely empty header value is not, because `Cache-Control` is a comma-separated list and an empty value is a legal zero-element list."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9111_5_2,
            RFC_9110_5_6_1_1,
            RFC_9110_5_6_2,
            RFC_9110_5_6_4,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **Both halves send `Cache-Control`, and the directives are not the same
    /// vocabulary in each.** A request states what its sender will accept from a
    /// cache and a response states what may be done with it, so a malformed
    /// directive is the defect of whichever peer wrote the field — which is the
    /// same `side` this reader already words its finding with.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "Cache-Control: max-age=3600\nCache-Control: no-cache\nCache-Control: private=\"Set-Cookie, X-Foo\"\nCache-Control: public, max-age=60",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "Cache-Control: =abc\nCache-Control: ma x-age=1\nCache-Control: private=Set Cookie\nCache-Control: private=bad@val\nCache-Control: max-age=",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("whitespace beside the '=', which cache-directive does not print"),
                snippet: "Cache-Control: max-age = 3600",
            },
        ]
    }
}

impl Rule for CacheControlTokenValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each section read on its own. Both sides of the exchange carry this
        // field and are read the same way; only the word in the finding
        // differs, and a directive the client wrote is not evidence about the
        // one the origin sent back.
        // cite(RFC 9111 § 5.2): "The "Cache-Control" header field is used to list directives for caches along the request/response chain."
        let mut out = Vec::new();
        out.extend(self.defect(
            &tx.request.headers,
            "request",
            crate::lint::Party::Client,
            ctx,
        ));
        if let Some(resp) = &tx.response {
            out.extend(self.defect(&resp.headers, "response", crate::lint::Party::Server, ctx));
        }
        out
    }
}

/// What is wrong with one `cache-directive`, if anything.
///
/// The name is read by the shared strict reader; what stays here is this rule's
/// own question, which is about the value's *shape* rather than about what any
/// particular directive means by it.
// cite(RFC 9111 § 5.2): "cache-directive = token [ "=" ( token / quoted-string ) ]"
fn member_defect(member: &str) -> Option<(&'static ViolationDef, String)> {
    let directive = match crate::helpers::cache_control::read_member(member) {
        Ok(directive) => directive,
        Err(defect) => return Some((cache_directive_member(defect), defect.message())),
    };
    let name = directive.name;
    let argument = directive.argument?;

    // The shared reader trims beside the `=`, as a recipient that reads the
    // directive anyway would; the grammar prints none there, so the member as
    // written is asked.
    if let Some((before, after)) = member.split_once('=') {
        if before.ends_with([' ', '\t']) || after.starts_with([' ', '\t']) {
            return Some((
                &crate::violations::cache_control::CACHE_CONTROL_DIRECTIVE_EQUALS_WHITESPACE_FORBIDDEN,
                format!(
                    "directive '{}' writes whitespace beside its '=', where \
                     `cache-directive = token [ \"=\" ( token / quoted-string ) ]` prints none: \
                     write '{name}={argument}'",
                    crate::helpers::shown::shown_in_finding(member)
                ),
            ));
        }
    }

    // The `( token / quoted-string )` alternation is read by the shared helper
    // that owns it; what stays here is what this field says about each answer.
    match crate::helpers::word::token_or_quoted_string(argument) {
        Ok(_) => None,
        // `foo=` does not match the grammar above: once "=" is present the
        // optional group requires a `token` (`1*tchar`) or a `quoted-string`,
        // and neither derives the empty string. (`foo=""` is genuinely valid —
        // a `quoted-string` permits empty content — and reaches the `Ok` arm.)
        //
        // **This was a recorded leniency, and what retired it was measuring
        // it.** The argument on record was that under-reporting is a linter's
        // safe direction; against that, five sibling fields report this exact
        // shape at `error` from the same `( token / quoted-string )` reader,
        // and no origin in a corpus of 972 `Cache-Control` field lines writes
        // it. A leniency that spares nobody buys nothing and costs the
        // catalogue one answer to one question.
        //
        // The shared mapping returns no id for an empty value on purpose,
        // because what it *means* is the field's to say; here it means a
        // directive that named itself and stated nothing, which for the six
        // that carry a `delta-seconds` is a lifetime left unstated by a
        // response that looks configured.
        Err(crate::helpers::word::WordDefect::Empty) => Some((
            &CACHE_CONTROL_DIRECTIVE_VALUE_EMPTY,
            format!(
                "directive '{}' writes an '=' with nothing after it; the optional group is \
                 `\"=\" ( token / quoted-string )` and neither derives the empty string",
                crate::helpers::shown::shown_in_finding(name)
            ),
        )),
        Err(crate::helpers::word::WordDefect::NotQuotedString(defect)) => Some((
            quoted_string_defect(defect),
            format!(
                "Invalid quoted-string in directive {} value: {}",
                name,
                defect.message(argument)
            ),
        )),
        Err(crate::helpers::word::WordDefect::NotToken(c)) => Some((
            token_character(c),
            format!(
                "Directive {} value contains invalid character: {}",
                name,
                crate::helpers::shown::describe_char(c)
            ),
        )),
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CacheControlTokenValid;

#[cfg(test)]
mod tests {
    /// The cases below are values stating one defect, and this says so rather
    /// than taking the first of however many were reported. `run_rule` is
    /// `run_rule_all(..).into_iter().next()`, so a walk that starts answering
    /// twice about one field passes every one-defect case already written here
    /// and the regression is invisible to this file.
    fn one_finding(
        rule: &dyn crate::rules::Rule,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        cfg: &crate::config::Config,
    ) -> Option<crate::lint::Violation> {
        let mut found = crate::test_helpers::run_rule_all(rule, tx, history, cfg);
        assert!(
            found.len() <= 1,
            "this fixture is for values stating one defect; got {:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        found.pop()
    }

    use super::*;
    use rstest::rstest;

    fn make_req(val: &str) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("cache-control", val)]);
        tx
    }

    fn make_resp(val: &str) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&[("cache-control", val)]),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        tx
    }

    #[rstest]
    #[case("max-age=3600", false)]
    #[case("no-cache", false)]
    #[case("private=\"Set-Cookie, X-Foo\"", false)]
    #[case("public, max-age=60", false)]
    #[case("", false)] // empty value = legal zero-element list
    #[case("=abc", true)]
    #[case("ma x-age=1", true)]
    #[case("private=Set Cookie", true)]
    #[case("private=bad@val", true)]
    fn request_cases(#[case] value: &str, #[case] expect_violation: bool) -> anyhow::Result<()> {
        let rule = CacheControlTokenValid;
        let tx = make_req(value);
        let v = one_finding(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        if expect_violation {
            assert!(v.is_some(), "expected violation for '{}'", value);
        } else {
            assert!(v.is_none(), "did not expect violation for '{}'", value);
        }
        Ok(())
    }

    #[rstest]
    #[case("max-age=3600", false)]
    #[case("no-cache", false)]
    #[case("private=\"Set-Cookie, X-Foo\"", false)]
    #[case("public, max-age=60", false)]
    #[case("", false)] // empty value = legal zero-element list
    #[case("=abc", true)]
    #[case("max-age = 60", true)]
    #[case("max-age =60", true)]
    #[case("public, max-age= 60", true)]
    #[case("no-cache=\t\"Set-Cookie\"", true)]
    #[case("public , max-age=60", false)]
    fn response_cases(#[case] value: &str, #[case] expect_violation: bool) -> anyhow::Result<()> {
        let rule = CacheControlTokenValid;
        let tx = make_resp(value);
        let v = one_finding(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        if expect_violation {
            assert!(v.is_some(), "expected violation for '{}'", value);
        } else {
            assert!(v.is_none(), "did not expect violation for '{}'", value);
        }
        Ok(())
    }

    #[test]
    fn an_obs_text_octet_in_a_directive_name_is_a_token_defect() -> anyhow::Result<()> {
        use hyper::header::HeaderValue;
        let rule = CacheControlTokenValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        let bad = HeaderValue::from_bytes(&[0xff]).expect("should construct non-utf8 header");
        let mut hm = hyper::HeaderMap::new();
        hm.insert("cache-control", bad);
        tx.request.headers = hm;
        let v = one_finding(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let v = v.expect("a finding");
        assert_eq!(v.violation, "token_character_forbidden");
        assert_eq!(
            v.message,
            "Invalid Cache-Control header in request: Cache-Control member '\u{ff}' has a \
             directive name containing an invalid character: 0xFF, so it names no directive, and \
             a cache ignores a directive it does not recognize (RFC 9111 §5.2.3)"
        );
        Ok(())
    }

    #[test]
    fn multiple_headers_valid() -> anyhow::Result<()> {
        let rule = CacheControlTokenValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("cache-control", "no-cache"),
            ("cache-control", "max-age=60"),
        ]);
        let v = one_finding(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
        Ok(())
    }

    #[test]
    fn response_multiple_headers_merged_are_valid() -> anyhow::Result<()> {
        let rule = CacheControlTokenValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[
            ("cache-control", "no-cache"),
            ("cache-control", "max-age=60"),
        ]);
        let v = one_finding(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
        Ok(())
    }

    /// The pair of rules that used to write the same sentence twice now report
    /// the same id, and the ids are the productions': the list, the token, the
    /// quoted-string. Asserted here against the *other* rule's verdict on the
    /// equivalent value, which is the whole claim in one assertion — two fields,
    /// two rules, one name for one mistake.
    #[test]
    fn the_directive_and_the_pragma_rule_report_one_id_for_one_mistake() {
        let judge = |rule: &dyn crate::rules::Rule, field: &str, value: &str| -> String {
            let mut tx = crate::test_helpers::make_test_transaction();
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(field, value)]);
            one_finding(
                rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
            )
            .unwrap_or_else(|| panic!("{field}: {value}"))
            .violation
        };

        for (value, id) in [
            ("no-cache,,foo", "list_member_empty"),
            ("=abc", "token_empty"),
            ("foo=bad@value", "token_character_forbidden"),
            ("foo=\"unterminated", "quoted_string_delimiter_missing"),
        ] {
            assert_eq!(
                judge(&CacheControlTokenValid, "cache-control", value),
                id,
                "{value}"
            );
            assert_eq!(
                judge(
                    &crate::rules::pragma_token_valid::PragmaTokenValid,
                    "pragma",
                    value
                ),
                id,
                "{value}"
            );
        }
    }

    #[test]
    fn quoted_string_with_extra_chars_reports_violation() -> anyhow::Result<()> {
        let rule = CacheControlTokenValid;
        let tx = make_req("foo=\"bar\"x");
        let v = one_finding(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        Ok(())
    }

    #[test]
    fn quoted_value_unterminated_reports_violation() -> anyhow::Result<()> {
        let rule = CacheControlTokenValid;
        let tx = make_req("foo=\"unterminated");
        let v = one_finding(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        Ok(())
    }

    /// The `=` is inside the optional group with the value, so a directive may
    /// write neither and may not write only the first. `foo=""` is the
    /// spelling that does derive, and it is the row that keeps this from
    /// becoming a check for the character rather than for the production.
    #[rstest]
    #[case("foo=", Some("cache_control_directive_value_empty"))]
    #[case("max-age=", Some("cache_control_directive_value_empty"))]
    #[case("no-cache=", Some("cache_control_directive_value_empty"))]
    #[case("foo=\"\"", None)]
    #[case("no-store", None)]
    #[case("max-age=60", None)]
    fn a_directive_that_writes_an_equals_owes_a_value(
        #[case] value: &str,
        #[case] id: Option<&str>,
    ) -> anyhow::Result<()> {
        let rule = CacheControlTokenValid;
        let tx = make_req(value);
        let v = one_finding(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(v.as_ref().map(|v| v.violation.as_str()), id, "{value}");
        if let Some(v) = v {
            assert!(
                v.message.contains(value.trim_end_matches('=')),
                "{}",
                v.message
            );
        }
        Ok(())
    }

    #[test]
    fn a_responses_obs_text_octet_is_the_same_token_defect() -> anyhow::Result<()> {
        use hyper::header::HeaderValue;
        let rule = CacheControlTokenValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let bad = HeaderValue::from_bytes(&[0xff])?;
        let mut hm = hyper::HeaderMap::new();
        hm.insert("cache-control", bad);
        tx.response.as_mut().unwrap().headers = hm;
        let v = one_finding(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let v = v.expect("a finding");
        assert_eq!(v.violation, "token_character_forbidden");
        assert_eq!(
            v.message,
            "Invalid Cache-Control header in response: Cache-Control member '\u{ff}' has a \
             directive name containing an invalid character: 0xFF, so it names no directive, and \
             a cache ignores a directive it does not recognize (RFC 9111 §5.2.3)"
        );
        Ok(())
    }

    #[test]
    fn empty_member_is_violation() -> anyhow::Result<()> {
        let rule = CacheControlTokenValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("cache-control", ",max-age=1")]);
        let v = one_finding(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        Ok(())
    }

    /// § 5.2 prints no whitespace beside a directive's `=`, and the finding
    /// says which directive and how it should be written.
    #[test]
    fn whitespace_beside_the_equals_is_its_own_entry() {
        let tx = make_resp("public, max-age = 60");
        let v = crate::test_helpers::run_rule_all(
            &CacheControlTokenValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "cache_control_token_valid",
            ]),
        );
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(
            v[0].violation,
            "cache_control_directive_equals_whitespace_forbidden"
        );
        assert!(v[0].message.contains("'max-age=60'"), "{}", v[0].message);
    }

    #[test]
    fn needs_no_response() {
        let rule = CacheControlTokenValid;
        assert!(!rule.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let rule = CacheControlTokenValid;
        let mut cfg = crate::config::Config::default();
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(true));
        cfg.rules.insert(
            "cache_control_token_valid".into(),
            toml::Value::Table(table),
        );

        // validate should succeed without error
        rule.prepare(&cfg)?;
        Ok(())
    }

    /// `Cache-Control = #cache-directive`, and a value naming two directives
    /// badly is two things to fix. Each finding names the member it is about,
    /// so the two sentences are not one sentence written twice.
    #[test]
    fn a_value_with_two_bad_directives_answers_about_both() {
        let rule = CacheControlTokenValid;
        let tx = make_resp("n@cache, foo=\"");
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "token_character_forbidden",
                "quoted_string_delimiter_missing"
            ],
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
        assert!(
            found[0].message.contains("'n@cache'"),
            "the first names its member: {}",
            found[0].message
        );
        assert!(
            found[1].message.contains("foo"),
            "the second names its member: {}",
            found[1].message
        );
    }

    /// The empty member is the list's defect and not a member's, so a value
    /// written with three gaps states it once — while the members' own defects
    /// beside it are still counted per member.
    #[test]
    fn a_value_written_with_gaps_states_its_emptiness_once() {
        let rule = CacheControlTokenValid;
        let tx = make_resp("no-cache, , , n@cache");
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            vec!["token_character_forbidden", "list_member_empty"],
            "{:?}",
            found.iter().map(|v| &v.message).collect::<Vec<_>>()
        );
    }
}
