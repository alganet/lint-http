// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::shown::shown_in_finding;
use crate::helpers::structured_fields::{
    bare_item_type, find_char_outside_quotes, is_boolean, is_integer, is_quoted_string,
    is_valid_token_like, split_commas_outside_quotes, split_item, split_semicolons_outside_quotes,
};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cache_status::{
    CACHE_STATUS_MEMBER_INVALID, CACHE_STATUS_PARAMETER_CONFLICTING,
    CACHE_STATUS_PARAMETER_INVALID, RFC_9211_2, RFC_9651_2_2,
};
use crate::violations::ViolationDef;

/// Three entries: the type of a member's identifier, which § 2 binds with a
/// MUST, the type of each parameter § 2.1 to § 2.8 defines, and a `hit`
/// beside the `fwd` § 2.1 makes it exclusive with. Whether the field parses
/// as a List is `structured_headers_valid`'s.
static DECLARED: &[&ViolationDef] = &[
    &CACHE_STATUS_MEMBER_INVALID,
    &CACHE_STATUS_PARAMETER_INVALID,
    &CACHE_STATUS_PARAMETER_CONFLICTING,
];

/// The members of a `Cache-Status` field, each read against the types RFC 9211
/// gives its identifier and its parameters.
pub struct CacheStatusValid;

/// The type a parameter's definition gives it.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Typed {
    Boolean,
    Token,
    Integer,
    String,
    StringOrToken,
}

/// The parameters § 2 defines, and the type each sentence gives. A parameter
/// missing from this table is an extension (§ 4 registers them), and is not
/// judged.
// cite(RFC 9211 § 2.1): "The value of "hit" is a Boolean that, when true, indicates that the request was satisfied by the cache; that is, it was not forwarded, and the response was obtained from the cache."
// cite(RFC 9211 § 2.2): ""fwd", when present, indicates that the request went forward towards the origin; its value is a Token that indicates why."
// cite(RFC 9211 § 2.3): "The value of "fwd-status" is an Integer that indicates which status code (see [HTTP], Section 15) the next-hop server returned in response to the forwarded request."
// cite(RFC 9211 § 2.4): "The value of "ttl" is an Integer that indicates the response's remaining freshness lifetime (see [HTTP-CACHING], Section 4.2.1) as calculated by the cache, as an integer number of seconds, measured as closely as possible to when the response header section is sent by the cache."
// cite(RFC 9211 § 2.5): "The value of "stored" is a Boolean that indicates whether the cache stored the response (see [HTTP-CACHING], Section 3); a true value indicates that it did."
// cite(RFC 9211 § 2.6): "The value of "collapsed" is a Boolean that indicates whether this request was collapsed together with one or more other forward requests (see [HTTP-CACHING], Section 4)."
// cite(RFC 9211 § 2.7): "The value of "key" is a String that conveys a representation of the cache key (see [HTTP-CACHING], Section 2) used for the response."
// cite(RFC 9211 § 2.8): "The value of "detail" is either a String or a Token that allows implementations to convey additional information not captured in other parameters, such as implementation-specific states or other caching-related metrics."
const PARAMETERS: &[(&str, &str, Typed)] = &[
    ("hit", "2.1", Typed::Boolean),
    ("fwd", "2.2", Typed::Token),
    ("fwd-status", "2.3", Typed::Integer),
    ("ttl", "2.4", Typed::Integer),
    ("stored", "2.5", Typed::Boolean),
    ("collapsed", "2.6", Typed::Boolean),
    ("key", "2.7", Typed::String),
    ("detail", "2.8", Typed::StringOrToken),
];

/// Whether a parameter's value text is of the type its definition gives it.
/// A parameter with no `=` is the Boolean true (RFC 9651 § 4.2.3.2), the text
/// `?1` here.
fn satisfies(typed: Typed, value: &str) -> bool {
    match typed {
        Typed::Boolean => is_boolean(value),
        Typed::Token => !value.starts_with('?') && is_valid_token_like(value),
        Typed::Integer => is_integer(value),
        Typed::String => is_quoted_string(value),
        Typed::StringOrToken => {
            is_quoted_string(value) || (!value.starts_with('?') && is_valid_token_like(value))
        }
    }
}

/// The type named for a message, and what to write instead.
fn wording(key: &str, typed: Typed, bare: bool, value: &str) -> (String, String) {
    let written = if bare {
        "with no value, the Boolean true".to_string()
    } else {
        match bare_item_type(value) {
            Some(kind) => format!("as the {kind} {}", shown_in_finding(value)),
            None => format!("as {}", shown_in_finding(value)),
        }
    };
    let inner = value.strip_prefix('"').and_then(|v| v.strip_suffix('"'));
    let repair = match typed {
        Typed::Boolean => format!("a Boolean: write '{key}' alone for true, or {key}=?0"),
        Typed::Token => match inner.filter(|v| is_valid_token_like(v)) {
            Some(v) => format!("a Token: write {key}={}", shown_in_finding(v)),
            None => format!("a Token, the reason it went forward: {key}=miss"),
        },
        Typed::Integer => match inner.filter(|v| is_integer(v)) {
            Some(v) => format!("an Integer: write {key}={}", shown_in_finding(v)),
            // The example is the parameter's own: one repair for both read a
            // status code as `fwd-status=60`.
            // cite(RFC 9211 § 2.3): "The value of "fwd-status" is an Integer that indicates which status code (see [HTTP], Section 15) the next-hop server returned in response to the forwarded request."
            None => match key {
                "fwd-status" => {
                    "an Integer, the status code the next hop answered with: fwd-status=200"
                        .to_string()
                }
                "ttl" => "an Integer, a number of seconds: ttl=60".to_string(),
                _ => format!("an Integer: {key}=1"),
            },
        },
        Typed::String => {
            if !bare && is_valid_token_like(value) && !value.starts_with('?') {
                format!("a String: write {key}=\"{}\"", shown_in_finding(value))
            } else {
                format!("a String: {key}=\"...\"")
            }
        }
        Typed::StringOrToken => format!("a String or a Token: {key}=\"...\""),
    };
    (written, repair)
}

/// Each parameter an item writes, in order, as `(key, value, bare)`; a bare
/// key's value is the Boolean true's text, `?1`.
fn parameters(item: &str) -> Vec<(&str, &str, bool)> {
    let Some(at) = find_char_outside_quotes(item, ';') else {
        return Vec::new();
    };
    split_semicolons_outside_quotes(&item[at..])
        .into_iter()
        .skip(1)
        .map(|p| match find_char_outside_quotes(p, '=') {
            Some(eq) => (
                crate::helpers::headers::trim_ows(&p[..eq]),
                crate::helpers::headers::trim_ows(&p[eq + 1..]),
                false,
            ),
            None => (crate::helpers::headers::trim_ows(p), "?1", true),
        })
        .collect()
}

impl RuleMeta for CacheStatusValid {
    fn id(&self) -> &'static str {
        "cache_status_valid"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("Cache-Status Members and Parameters Typed")
    }

    // cite(RFC 9211 § 2.5): "The stored parameter is only meaningful when fwd is present."
    // cite(RFC 9211 § 2.6): "The collapsed parameter is only meaningful when fwd is present."
    fn description(&self) -> &'static str {
        "Reads each member of a `Cache-Status` field against the types RFC 9211 gives it.\n\n**The identifier.** §2 has each List member identify the cache that inserted it, and \"this identifier MUST be a String or Token\". A member that is a number, a Boolean, a Byte Sequence or an Inner List — `Cache-Status: 1; hit` — is reported.\n\n**The parameters.** §2.1 to §2.8 each give one parameter its type: `hit`, `stored` and `collapsed` a Boolean, `fwd` a Token, `fwd-status` and `ttl` an Integer, `key` a String, `detail` a String or a Token. A parameter written with no `=` is the Boolean true, which only the three Boolean parameters may be. So `ttl=\"10\"`, `hit=1`, `fwd=\"miss\"` and a bare `ttl` are each reported, with what was written and what to write. Every parameter written is read, an earlier one of a repeated key included.\n\n**Why it matters though the field parses.** Each of those values is a legal List member, so the field is read; RFC 9651 §2.2 then has a recipient ignore the entire field when a constraint its definition sets is violated, and RFC 9211 defines no other handling, so every cache's report in the field is lost.\n\n**What this rule does not decide.** Whether the field parses as a List is `structured_headers_valid`'s finding, and a field that does not parse is not read here. A parameter no definition names is an extension and is not judged, and neither is which `fwd` reason is written: §2.2 lists reasons without closing the set. Nor is a `fwd-status`, `stored` or `collapsed` on a member with no `fwd`: §2.3, §2.5 and §2.6 each say the parameter \"is only meaningful when fwd is present\", which tells a reader what to make of it and asks nothing of the cache that wrote it. \n\n**A `hit` beside a `fwd`.** §2.1 calls the two exclusive: a true `hit` says the request was not forwarded, and `fwd` says it went forward and why. A member carrying both is reported at `warn`, as a contradiction for the cache's operator to resolve, since the sentence's \"should\" is lowercase and states no requirement. A `hit=?0` beside a `fwd` agrees with it, and where a key is written twice the last value, the one RFC 9651 §4.2.3.2 keeps, is read."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9211_2, RFC_9651_2_2]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// A cache in the response's path appends its member, so the field is
    /// the response's sender's, an intermediary's as often as the origin's.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nCache-Status: OriginCache; hit; ttl=1100, \"CDN Company Here\"; fwd=uri-miss; stored; key=\"/a\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a remaining lifetime written as a String, so a recipient ignores the field"),
                snippet: "HTTP/1.1 200 OK\nCache-Status: ExampleCache; hit; ttl=\"10\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a member saying its cache both satisfied the request and forwarded it"),
                snippet: "HTTP/1.1 200 OK\nCache-Status: ExampleCache; hit; fwd=uri-miss",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a cache identified by an Integer, where § 2 requires a String or Token"),
                snippet: "HTTP/1.1 200 OK\nCache-Status: 1; hit",
            },
        ]
    }
}

impl Rule for CacheStatusValid {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let Some(resp) = tx.response.as_ref() else {
            return Vec::new();
        };
        // A List is a structure over the whole field, so the lines are joined
        // before it is parsed, as RFC 9651 § 4.2 has a parser do.
        // cite(RFC 9651 § 4.2): "When generating input_bytes, parsers MUST combine all field lines in the same section (header or trailer) that case-insensitively match the field name into one comma-separated field-value, as per Section 5.2 of [HTTP]; this assures that the entire field value is processed correctly."
        let Some(value) =
            crate::helpers::structured_fields::joined_input_string(&resp.headers, "cache-status")
        else {
            return Vec::new();
        };
        // cite(RFC 9211 § 2): "Its value is a List."
        // An empty value parses, as a List with no member to read.
        // cite(RFC 9651 § 4.2.1): "No structured data has been found; return members (which is empty)."
        if crate::helpers::structured_fields::parse_list(&value).is_some()
            || crate::helpers::headers::trim_ows(&value).is_empty()
        {
            return Vec::new();
        }
        let mut out = Vec::new();
        for member in split_commas_outside_quotes(&value) {
            let member = crate::helpers::headers::trim_ows(member);
            // An Inner List's parameters follow its `)`; the member is
            // reported for what it is, and its parameters are not read.
            let (bare, inner_list) = if member.starts_with('(') {
                (member.find(')').map_or(member, |at| &member[..=at]), true)
            } else {
                (split_item(member).0, false)
            };
            let kind = if inner_list {
                Some("Inner List")
            } else {
                bare_item_type(bare)
            };
            // cite(RFC 9211 § 2): "Each List member identifies the cache that inserted it, and this identifier MUST be a String or Token."
            if !matches!(kind, Some("String" | "Token")) {
                let shown = shown_in_finding(bare);
                let as_string = matches!(kind, Some("Integer" | "Decimal"))
                    .then(|| format!(" \u{2014} write it as the String \"{shown}\""))
                    .unwrap_or_default();
                out.push(ctx.report_with(
                    &CACHE_STATUS_MEMBER_INVALID,
                    format!(
                        "Cache-Status member '{shown}' identifies its cache with the {}, and RFC 9211 \u{a7}2 requires that identifier to be a String or a Token{as_string}",
                        kind.map_or("an item no type derives".to_string(), |k| format!("{k} {shown}")),
                    ),
                ));
            }
            if inner_list {
                continue;
            }
            // The two exclusive parameters, by the value a parser keeps: the
            // last of a repeated key.
            // cite(RFC 9211 § 2.1): "The value of "hit" is a Boolean that, when true, indicates that the request was satisfied by the cache; that is, it was not forwarded, and the response was obtained from the cache."
            // cite(RFC 9651 § 4.2.3.2): "If parameters already contains a key param_key (comparing character for character), overwrite its value with param_value."
            let written = parameters(member);
            let kept = |name: &str| written.iter().rev().find(|(k, _, _)| *k == name);
            if let (Some((_, "?1", _)), Some((_, reason, false))) = (kept("hit"), kept("fwd")) {
                out.push(ctx.report_with(
                    &CACHE_STATUS_PARAMETER_CONFLICTING,
                    format!(
                        "Cache-Status member '{}' writes a true 'hit' and 'fwd={}', which RFC 9211 \u{a7}2.1 calls exclusive: the one says the cache satisfied the request without forwarding it, the other that it went forward, and the member says both of one request, where at most one is so; keep the one that is",
                        shown_in_finding(bare),
                        shown_in_finding(reason),
                    ),
                ));
            }
            for (key, value, bare_key) in written {
                let Some((_, section, typed)) = PARAMETERS.iter().find(|(name, _, _)| *name == key)
                else {
                    continue;
                };
                if satisfies(*typed, value) {
                    continue;
                }
                let (written, repair) = wording(key, *typed, bare_key, value);
                out.push(ctx.report_with(
                    &CACHE_STATUS_PARAMETER_INVALID,
                    format!(
                        "Cache-Status member '{}' writes '{key}' {written}, where RFC 9211 \u{a7}{section} defines {repair}; RFC 9651 \u{a7}2.2 has a recipient ignore the entire field when a constraint its definition sets is violated",
                        shown_in_finding(bare),
                    ),
                ));
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CacheStatusValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn run(value: &str) -> Vec<Violation> {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("cache-status", value)],
        );
        crate::test_helpers::run_rule_all(
            &CacheStatusValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&CacheStatusValid),
        )
    }

    /// An Integer parameter written as something else is told an example in
    /// its own terms: a status code for `fwd-status`, seconds for `ttl`.
    #[rstest]
    #[case("ExampleCache; fwd=miss; fwd-status=ok", "fwd-status=200")]
    #[case("ExampleCache; hit; ttl=1.5", "a number of seconds: ttl=60")]
    #[case("ExampleCache; hit; ttl=\"10\"", "write ttl=10")]
    fn an_integer_parameter_is_told_its_own_example(#[case] value: &str, #[case] said: &str) {
        let found = run(value);
        assert_eq!(found.len(), 1, "{value}: {found:?}");
        assert!(found[0].message.contains(said), "{}", found[0].message);
        assert!(
            !found[0].message.contains("fwd-status=60"),
            "{}",
            found[0].message
        );
    }

    /// Each member and each defined parameter against its type, both ways.
    #[rstest]
    #[case::minimal_hit("ExampleCache; hit", &[])]
    #[case::polite_hit("ExampleCache; hit; ttl=376", &[])]
    #[case::stale_hit("ExampleCache; hit; ttl=-412", &[])]
    #[case::miss("ExampleCache; fwd=uri-miss", &[])]
    #[case::validated("ExampleCache; fwd=stale; fwd-status=304", &[])]
    #[case::collapsed("ExampleCache; fwd=uri-miss; collapsed", &[])]
    #[case::not_collapsed("ExampleCache; fwd=uri-miss; collapsed=?0", &[])]
    #[case::two_layers("OriginCache; hit; ttl=1100, \"CDN Company Here\"; hit; ttl=545", &[])]
    #[case::detail_token("ExampleCache; hit; detail=MEMORY", &[])]
    #[case::detail_string("ExampleCache; hit; detail=\"in memory\"", &[])]
    #[case::key_string("ExampleCache; hit; key=\"/a?b\"", &[])]
    #[case::extension_unread("ExampleCache; hit; x-hits=\"3\"", &[])]
    #[case::ttl_as_string("ExampleCache; hit; ttl=\"10\"", &["cache_status_parameter_invalid"])]
    #[case::ttl_as_decimal("ExampleCache; hit; ttl=10.5", &["cache_status_parameter_invalid"])]
    #[case::ttl_bare("ExampleCache; hit; ttl", &["cache_status_parameter_invalid"])]
    #[case::hit_as_integer("ExampleCache; hit=1", &["cache_status_parameter_invalid"])]
    #[case::fwd_as_string("ExampleCache; fwd=\"miss\"", &["cache_status_parameter_invalid"])]
    #[case::fwd_bare("ExampleCache; fwd", &["cache_status_parameter_invalid"])]
    #[case::fwd_status_as_token("ExampleCache; fwd=miss; fwd-status=ok", &["cache_status_parameter_invalid"])]
    #[case::key_as_token("ExampleCache; hit; key=abc", &["cache_status_parameter_invalid"])]
    #[case::detail_as_integer("ExampleCache; hit; detail=3", &["cache_status_parameter_invalid"])]
    #[case::member_integer("1; hit", &["cache_status_member_invalid"])]
    #[case::member_boolean("?1; hit", &["cache_status_member_invalid"])]
    #[case::member_inner_list("ExampleCache; hit, (a b)", &["cache_status_member_invalid"])]
    #[case::both("1; ttl=\"10\"", &["cache_status_member_invalid", "cache_status_parameter_invalid"])]
    #[case::earlier_duplicate_still_written("ExampleCache; ttl=\"10\"; ttl=10", &["cache_status_parameter_invalid"])]
    // § 2.1's exclusive pair, by the value a parser keeps.
    #[case::hit_and_fwd("ExampleCache; hit; fwd=miss", &["cache_status_parameter_conflicting"])]
    #[case::hit_true_and_fwd("ExampleCache; hit=?1; fwd=stale; fwd-status=304", &["cache_status_parameter_conflicting"])]
    #[case::hit_false_and_fwd("ExampleCache; hit=?0; fwd=miss", &[])]
    #[case::hit_overwritten("ExampleCache; hit; hit=?0; fwd=miss", &[])]
    #[case::hit_in_another_member("A; hit, B; fwd=miss", &[])]
    #[case::hit_beside_a_bare_fwd("ExampleCache; hit; fwd", &["cache_status_parameter_invalid"])]
    fn each_member_is_read_against_its_types(#[case] value: &str, #[case] ids: &[&str]) {
        let found: Vec<_> = run(value).into_iter().map(|v| v.violation).collect();
        assert_eq!(found, ids, "{value}");
    }

    /// A field that does not parse as a List is `structured_headers_valid`'s,
    /// and an empty one is a List with no member to read.
    #[rstest]
    #[case("ExampleCache; key=\"unterminated")]
    #[case("ExampleCache;")]
    #[case("")]
    fn a_field_that_does_not_parse_is_not_read(#[case] value: &str) {
        assert!(run(value).is_empty(), "{value}");
    }

    /// An empty line joins like any other (RFC 9651 § 4.2), so a defective
    /// member beside one is in a field that fails parsing and is not read.
    #[rstest]
    #[case(&["ExampleCache; hit; ttl=abc", ""])]
    #[case(&["", "ExampleCache; hit=1"])]
    fn an_empty_line_fails_the_field(#[case] lines: &[&str]) {
        let pairs: Vec<(&str, &str)> = lines.iter().map(|l| ("cache-status", *l)).collect();
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &pairs);
        let found = crate::test_helpers::run_rule_all(
            &CacheStatusValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&CacheStatusValid),
        );
        assert!(found.is_empty(), "{lines:?}: {found:?}");
    }

    /// The finding names the member, the parameter, what was written and
    /// what to write.
    #[rstest]
    #[case("ExampleCache; hit; ttl=\"10\"", &["'ExampleCache'", "'ttl'", "String \"10\"", "write ttl=10", "\u{a7}2.4"])]
    #[case("ExampleCache; hit=1", &["Integer 1", "write 'hit' alone"])]
    #[case("ExampleCache; fwd=\"miss\"", &["write fwd=miss"])]
    #[case("ExampleCache; hit; key=abc", &["write key=\"abc\""])]
    #[case("1; hit", &["Integer 1", "String \"1\""])]
    #[case("(ExampleCache); hit", &["member '(ExampleCache)'", "Inner List (ExampleCache),"])]
    fn the_finding_names_what_was_written_and_what_to_write(
        #[case] value: &str,
        #[case] said: &[&str],
    ) {
        let found = run(value);
        let message = &found.first().expect("a finding").message;
        for s in said {
            assert!(message.contains(s), "{s:?} not in {message}");
        }
    }

    /// The published examples, under the configuration that ships beside them.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::Compliance;
        for ex in CacheStatusValid.examples() {
            let value = ex
                .snippet
                .lines()
                .find_map(|l| l.strip_prefix("Cache-Status: "))
                .expect("each example writes the field");
            let found = run(value);
            match ex.compliance {
                Compliance::Compliant => assert!(found.is_empty(), "{value}: {found:?}"),
                Compliance::NonCompliant => assert!(!found.is_empty(), "{value}"),
            }
        }
    }
}
