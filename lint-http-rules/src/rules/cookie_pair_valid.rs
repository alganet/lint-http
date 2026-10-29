// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::cookie::find_invalid_cookie_octet;
use crate::helpers::headers::field_line_as_written;
use crate::helpers::token::find_invalid_token_char;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cookie::{
    COOKIE_EMPTY, COOKIE_NAME_CHARACTER_FORBIDDEN, COOKIE_NAME_EMPTY, COOKIE_NAME_OBSOLETE,
    COOKIE_PAIR_EQUALS_MISSING, COOKIE_SEPARATOR_MALFORMED, COOKIE_VALUE_CHARACTER_FORBIDDEN,
    RFC_6265_1, RFC_6265_4_1_1, RFC_6265_4_2_1,
};
use crate::violations::token::RFC_9110_5_6_2;
use crate::violations::ViolationDef;

pub struct CookiePairValid;

/// Every id here is `Set-Cookie`'s reader's too: `cookie-pair` is one
/// production both fields import from § 4.1.1, and a pair that fails it is the
/// same defect under the same id whichever field carried it. The name is a
/// `token` by import and still reports under the cookie subject's own ids,
/// because the entry is shared with `Set-Cookie`, whose document writes its
/// grammar as a SHOULD NOT; `token`'s ids state RFC 9110 § 2.2's MUST NOT.
static DECLARED: &[&ViolationDef] = &[
    &COOKIE_EMPTY,
    &COOKIE_PAIR_EQUALS_MISSING,
    &COOKIE_NAME_EMPTY,
    &COOKIE_NAME_CHARACTER_FORBIDDEN,
    &COOKIE_VALUE_CHARACTER_FORBIDDEN,
    &COOKIE_NAME_OBSOLETE,
    &COOKIE_SEPARATOR_MALFORMED,
];

/// The sentence that makes an off-grammar `Cookie` value reportable at all.
/// § 4.2.1 itself binds nobody: it describes what a user agent sends *given*
/// that the server and the user agent already conform, not what any sender
/// must produce.
const RFC_9110_2_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("2.2"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-2.2",
    note: "The MUST NOT that makes a value outside the field's ABNF a finding, since §4.2.1 states no keyword of its own",
};

impl RuleMeta for CookiePairValid {
    fn id(&self) -> &'static str {
        "cookie_pair_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "This rule measures the `Cookie` request header against RFC 6265 §4.2.1's grammar: `cookie-string = cookie-pair *( \";\" SP cookie-pair )`, `cookie-pair = cookie-name \"=\" cookie-value`, `cookie-name = token`, `cookie-value = *cookie-octet / ( DQUOTE *cookie-octet DQUOTE )`. Each field line is split on `;` into cookie-pairs, and each pair is judged on its own: a segment with no `=` at all, a `cookie-name` that is not a `token` (reported under the same shared id `Set-Cookie`'s cookie-name already uses), and a `cookie-value` carrying an octet outside `cookie-octet` — a comma, a backslash, a bare double-quote, whitespace, a control character, or anything above %x7E, unless the whole value is wrapped in a matching pair of double quotes, which `cookie-octet` also allows (a semicolon is never read as part of the value at all: the outer `;` split takes it as a pair boundary first, and reports it as a second, malformed pair). §4.2.1 states no keyword of its own about the value a sender constructs — it only describes what a user agent sends given that the server and the user agent already conform — so what makes a non-conforming value reportable is RFC 9110 §2.2's blanket MUST NOT on generating a protocol element outside its grammar. A `Cookie` header split across several field lines (RFC 9113 §8.2.3, HTTP/2 and HTTP/3) is judged one line at a time, since each line is independently a well-formed `cookie-string`. **The pairs are separated by `;` and one space**, the `\"; \"` §5.4 outputs between them: `a=1;b=2`, `a=1;  b=2`, whitespace before the `;`, and an empty pair (`a=1;;b=2`, a trailing `;`) are each reported once per separator, since the production writes the separator and the pair together. `Set-Cookie`'s attribute list is read through an empty attribute instead, because there the sender's grammar is a SHOULD NOT that §5.2 has every recipient read through; here it is §4.2.1's production under RFC 9110 §2.2. **A pair a `Set-Cookie` handed this client is not the client's to answer for.** §5.4 builds the field by outputting each stored cookie's name and value as they are, so when a response to this client set exactly that name and value, a conforming user agent had nothing else to send: the defect is the server's, and `cookie_attribute_consistent` reports it on the `Set-Cookie` that carried it. A malformed pair no response set is still the client's own. **A cookie the server set with no name comes back without an `=`.** RFC 6265bis §5.6 stores `Set-Cookie: abc` as a cookie whose name is empty and whose value is `abc`, and §5.8.3 writes it into `Cookie` as `abc` alone: the pair that lacks its `=` is the echo, and the missing `=` is the `Set-Cookie`'s finding. The draft forbids nameless cookies because user agents serialize them unpredictably, so `=abc` is read as the same echo; a nameless value §5.7 refuses to store (empty, or beginning with `__Secure-` or `__Host-`) is not one. **A pair named `$Version`, `$Path` or `$Domain` is RFC 2109's form** (§4.3.4), which RFC 6265 §1 moved to Historic: it derives as a cookie-pair, so a server reading RFC 6265 receives cookies by those names, and it is reported as advice, at `info`, the client's half of `cookie_attribute_obsolete`. Whether a request should carry a `Cookie` field at all, and whether its value matches what was last set, are different questions this rule does not ask."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_6265_4_2_1,
            RFC_6265_4_1_1,
            RFC_9110_2_2,
            RFC_9110_5_6_2,
            RFC_6265_1,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The `Cookie` field is the client's own construction: RFC 6265 §5.4
    /// hands it to "the algorithm the user agent runs when generating an HTTP
    /// request", and there is no response half of it for a server to write.
    /// The octets of a stored pair are the one part it copies rather than
    /// constructs, and a pair it was handed is declined rather than attributed.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the section's own example)"),
                snippet: "GET / HTTP/1.1\nCookie: SID=31d4d96e407aad42",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(more than one pair)"),
                snippet: "GET / HTTP/1.1\nCookie: SID=31d4d96e407aad42; lang=en-US",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a quoted cookie-value)"),
                snippet: "GET / HTTP/1.1\nCookie: SID=\"31d4d96e407aad42\"",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a value the server set, sent back as set)"),
                snippet: "> GET / HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: pref=dark mode; Path=/\n\n> GET /account HTTP/1.1\n> Host: example.com\n> Cookie: pref=dark mode\n\n# the space is outside cookie-octet, and it is the Set-Cookie's: a user\n# agent sends the stored value as it is",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a cookie the server set with no name, sent back as set)"),
                snippet: "> GET / HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Set-Cookie: abc; Path=/\n\n> GET /account HTTP/1.1\n> Host: example.com\n> Cookie: abc\n\n# RFC 6265bis stores a pair with no '=' as a cookie with no name and sends\n# it back as its value alone: the missing '=' is the Set-Cookie's",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a Cookie line with no cookie-pair on it)"),
                snippet: "GET / HTTP/1.1\nCookie: ",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(no '=' in a pair)"),
                snippet: "GET / HTTP/1.1\nCookie: SID",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(cookie-name is not a token)"),
                snippet: "GET / HTTP/1.1\nCookie: S ID=31d4d96e407aad42",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(an empty cookie-name)"),
                snippet: "GET / HTTP/1.1\nCookie: =31d4d96e407aad42",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a comma is not a cookie-octet)"),
                snippet: "GET / HTTP/1.1\nCookie: SID=31d4,d96e",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(RFC 2109's form: the version and the path return as cookies of their own)"),
                snippet: "GET / HTTP/1.1\nCookie: $Version=1; sid=abc; $Path=/",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(pairs are separated by a semicolon and one space)"),
                snippet: "GET / HTTP/1.1\nCookie: SID=31d4d96e407aad42;lang=en-US",
            },
        ]
    }
}

impl Rule for CookiePairValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        if tx.request.headers.get("cookie").is_none() {
            return Vec::new();
        }
        // An echo is of what reached the client: an answer to a request that
        // left after this one handed it nothing.
        let handed = crate::helpers::cookie::pairs_handed(&history.handed_to(tx));
        // One finding per `cookie-pair`, not one per request. Every `Cookie`
        // field line is a separate `cookie-string` and every `;`-separated
        // segment on a line is a separate `cookie-pair`, and the comment that
        // stood here said `find_map` walked both "without one reading standing
        // in for the other" -- which is what `find_map` cannot do. It stops at
        // the first defect it finds, so a request carrying thirteen pairs, as
        // three of the browser leg's do, was answered for one of them.
        tx.request
            .headers
            .get_all("cookie")
            .iter()
            .flat_map(|hv| self.line_defects(&field_line_as_written(hv), &handed, ctx))
            .collect()
    }
}

impl CookiePairValid {
    /// One defect per defective `cookie-pair` on one `Cookie` field line.
    ///
    // cite(RFC 6265 § 4.2.1): "cookie-string = cookie-pair *( ";" SP cookie-pair )"
    fn line_defects(
        &self,
        line: &str,
        handed: &[String],
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // A line with nothing on it holds no `cookie-pair` and no separator,
        // so neither reader below has anything to say of it; a user agent with
        // no cookie to send omits the field instead.
        // cite(RFC 6265 § 5.4): "A user agent MAY omit the Cookie header in its entirety."
        if crate::helpers::headers::trim_ows(line).is_empty() {
            return vec![ctx.report_with(
                &COOKIE_EMPTY,
                "Cookie field line is empty, where RFC 6265 \u{a7}4.2.1's cookie-string holds at \
                 least one cookie-pair, so the line sends no cookie; a client with none to send \
                 omits the field, as \u{a7}5.4 lets a user agent do"
                    .into(),
            )];
        }
        // Every `;` on the line is a separator: neither a `cookie-name` nor a
        // `cookie-value` holds one.
        let segments: Vec<&str> = line.split(';').collect();
        let mut out: Vec<Violation> = segments
            .iter()
            // SP and HTAB only: `str::trim` would take the octets %xA0 and
            // %x85 as well, and a pair ending in one is a `cookie-value`
            // carrying an octet `cookie-octet` does not admit.
            .map(|segment| crate::helpers::headers::trim_ows(segment))
            // An empty segment is a separator with no pair after it, which
            // `separator_defects` reports; there is no pair here to judge.
            .filter(|segment| !segment.is_empty())
            .filter_map(|segment| self.pair_defect(segment, handed, ctx))
            .collect();
        out.extend(separator_defects(line, &segments, ctx));
        out
    }

    /// The defect in one `cookie-pair`, if it has one.
    ///
    /// `cookie-pair` and `cookie-name` are not defined in this field's own
    /// § 4.2.1: they are imported by name from `Set-Cookie`'s § 4.1.1, so both
    /// cites below name that section rather than this one.
    // cite(RFC 6265 § 4.1.1): "cookie-pair       = cookie-name "=" cookie-value cookie-name       = token"
    fn pair_defect(
        &self,
        segment: &str,
        handed: &[String],
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Option<Violation> {
        // A pair a `Set-Cookie` handed this client, sent back, is the
        // server's construction: § 5.4 outputs the stored name and value as
        // they are, so a conforming user agent echoes a malformed one
        // malformed, and the `Set-Cookie` that carried it drew the finding.
        // Asked of the whole segment and before the `=` is looked for, since
        // a cookie stored with no name comes back as its value alone: `abc`
        // after `Set-Cookie: abc` is the echo, not a pair that lost its `=`.
        // cite(RFC 6265 § 5.4): "Output the cookie's name, the %x3D ("=") character, and the cookie's value."
        // cite(draft-ietf-httpbis-rfc6265bis § 5.8.3): "If the cookies' value is not empty, output the cookie's value."
        if handed.iter().any(|sent| sent == segment) {
            return None;
        }

        let Some((name, value)) = segment.split_once('=') else {
            return Some(ctx.report_with(
                &COOKIE_PAIR_EQUALS_MISSING,
                format!("Cookie pair '{segment}' has no '=': `cookie-pair = cookie-name \"=\" cookie-value` requires one"),
            ));
        };

        // `cookie-name = token`, the same production `Set-Cookie`'s
        // cookie-name answers to, so a defect here reports under the id that
        // production's other reader already uses.
        if name.is_empty() {
            return Some(ctx.report_with(
                &COOKIE_NAME_EMPTY,
                format!("Cookie pair '{segment}' has an empty cookie-name"),
            ));
        }
        if let Some(c) = find_invalid_token_char(name) {
            return Some(ctx.report_with(
                &COOKIE_NAME_CHARACTER_FORBIDDEN,
                format!(
                    "Cookie cookie-name '{name}' holds {}, which is not a `tchar`, so it derives from no `token`",
                    crate::helpers::shown::describe_char(c)
                ),
            ));
        }

        // A user agent returns what it stored, so the repair is the setter's.
        // cite(RFC 6265 § 4.1.1): "To maximize compatibility with user agents, servers that wish to store arbitrary data in a cookie-value SHOULD encode that data, for example, using Base64 [RFC4648]."
        if let Some(c) = find_invalid_cookie_octet(value) {
            return Some(ctx.report_with(
                &COOKIE_VALUE_CHARACTER_FORBIDDEN,
                format!(
                    "Cookie value '{}' holds {}, which is outside cookie-octet; a user agent returns the value it was given, so whoever set this cookie wrote it so, and a server storing arbitrary data in a cookie should encode it, for example in Base64",
                    crate::helpers::shown::shown_in_finding(value),
                    crate::helpers::shown::describe_char(c)
                ),
            ));
        }

        // A pair that derives, named as RFC 2109 § 4.3.4 named the version and
        // the attributes a user agent returned beside each cookie.
        // cite(RFC 2109 § 4.3.4): "cookie-version = "$Version" "=" value"
        if ["$version", "$path", "$domain"]
            .iter()
            .any(|n| name.eq_ignore_ascii_case(n))
        {
            return Some(ctx.report_with(
                &COOKIE_NAME_OBSOLETE,
                format!(
                    "Cookie pair '{segment}' is RFC 2109's form, a document RFC 6265 \u{a7}1 moved to Historic: a server reading RFC 6265 receives a cookie named '{name}', and the client need not send it"
                ),
            ));
        }

        None
    }
}

/// One finding per `;` on a `Cookie` line that is not § 4.2.1's separator:
/// whitespace before it, or anything but one SP and the next pair after it.
///
/// `segments` is the line split at every `;`, and the text around each
/// split is what the production fixes.
// cite(RFC 6265 § 4.2.1): "cookie-string = cookie-pair *( ";" SP cookie-pair )"
fn separator_defects(
    line: &str,
    segments: &[&str],
    ctx: &crate::rules::RuleContext<'_>,
) -> Vec<Violation> {
    let last = segments.len() - 1;
    segments
        .iter()
        .enumerate()
        .filter_map(|(at, segment)| {
            let before = if at == 0 && at < last && segment.trim_matches([' ', '\t']).is_empty() {
                Some("no pair before it")
            } else {
                (at < last && segment.ends_with([' ', '\t'])).then_some("whitespace before it")
            };
            let after = (at > 0).then(|| {
                match segment.strip_prefix(' ') {
                    None if segment.is_empty() => Some("no pair after it"),
                    None => Some("no space after it"),
                    Some(rest) if rest.starts_with([' ', '\t']) => Some("more than one space after it"),
                    Some("") => Some("no pair after it"),
                    Some(_) => None,
                }
            }).flatten();
            let why = before.or(after)?;
            Some(ctx.report_with(
                &COOKIE_SEPARATOR_MALFORMED,
                format!(
                    "Cookie line '{}' has a ';' with {why}, where its pairs are separated by \"; \", a semicolon and one space",
                    crate::helpers::shown::shown_in_finding(line)
                ),
            ))
        })
        .collect()
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CookiePairValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn judge(cookie_values: &[&str]) -> Option<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction();
        let pairs: Vec<(&str, &str)> = cookie_values.iter().map(|v| ("cookie", *v)).collect();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&pairs);
        let config =
            crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_pair_valid"]);
        crate::test_helpers::run_rule(
            &CookiePairValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        )
    }

    fn judge_all(cookie_values: &[&str]) -> Vec<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction();
        let pairs: Vec<(&str, &str)> = cookie_values.iter().map(|v| ("cookie", *v)).collect();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&pairs);
        let config =
            crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_pair_valid"]);
        crate::test_helpers::run_rule_all(
            &CookiePairValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config,
        )
    }

    /// An octet `str::trim` takes for whitespace and § 5.2's WSP does not
    /// stays on the pair it ends: the client's own is reported, and the same
    /// octets handed to it by a `Set-Cookie` are an echo, as any other pair.
    #[test]
    fn an_obs_text_octet_at_a_pair_edge_is_read() -> anyhow::Result<()> {
        use hyper::header::HeaderValue;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request
            .headers
            .append("cookie", HeaderValue::from_bytes(b"a=1\xa0; b=2")?);
        let config =
            crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_pair_valid"]);
        let own = {
            let history = crate::transaction_history::TransactionHistory::empty();
            crate::test_helpers::run_rule_all(
                &CookiePairValid,
                &crate::test_helpers::recorded_after(tx.clone(), &history),
                &history,
                &config,
            )
        };
        assert_eq!(
            own.iter().map(|v| v.violation.as_str()).collect::<Vec<_>>(),
            ["cookie_value_character_forbidden"]
        );

        let mut handing = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        handing
            .response
            .as_mut()
            .unwrap()
            .headers
            .append("set-cookie", HeaderValue::from_bytes(b"a=1\xa0; Path=/")?);
        let echoed = {
            let history =
                crate::transaction_history::TransactionHistory::from_transactions(vec![handing]);
            crate::test_helpers::run_rule_all(
                &CookiePairValid,
                &crate::test_helpers::recorded_after(tx.clone(), &history),
                &history,
                &config,
            )
        };
        assert!(echoed.is_empty(), "{echoed:?}");
        Ok(())
    }

    /// **A pair a `Set-Cookie` handed this client is the server's.** § 5.4
    /// outputs the stored name and value as they are, so a conforming user
    /// agent echoes a malformed one malformed; the finding is the
    /// `Set-Cookie`'s. § 5.2 stores the pair trimmed, which is what comes back.
    /// A pair no response set, or a value the client changed, is still its own.
    #[rstest]
    #[case::a_space("a=x y; Path=/", "a=x y", 0)]
    #[case::a_json_value("g={\"k\":\"v\"}; Path=/", "g={\"k\":\"v\"}", 0)]
    #[case::stored_trimmed("a = x y ; Path=/", "a=x y", 0)]
    #[case::beside_a_pair_of_its_own("a=x y", "a=x y; b=c d", 1)]
    #[case::not_the_value_handed("a=xy", "a=x y", 1)]
    #[case::not_the_name_handed("b=x y", "a=x y", 1)]
    fn a_pair_the_server_handed_is_not_the_clients(
        #[case] set_cookie: &str,
        #[case] cookie: &str,
        #[case] expected: usize,
    ) {
        let handing = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("set-cookie", set_cookie)],
        );
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[("cookie", cookie)]);
        let found = crate::test_helpers::run_rule_all(
            &CookiePairValid,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![handing]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_pair_valid"]),
        );
        let seen: Vec<&str> = found.iter().map(|v| v.message.as_str()).collect();
        assert_eq!(
            found.len(),
            expected,
            "{cookie} after Set-Cookie: {set_cookie}: {seen:?}"
        );
        assert!(
            found
                .iter()
                .all(|v| v.violation == "cookie_value_character_forbidden"),
            "{seen:?}"
        );
    }

    /// **A cookie stored with no name comes back as its value.** RFC 6265bis
    /// § 5.6 keeps a `Set-Cookie` pair with no `=`, or with nothing before
    /// it, as a cookie whose name is empty, and § 5.8.3 writes it back with
    /// no `=`; § 4.1.1 forbids the cookie because user agents disagree on
    /// that, so the spelling with the `=` is the same echo. `=a=b c` comes
    /// back as `a=b c`, which reads as a cookie named `a` with a space in its
    /// value. A value no response set, a nameless value § 5.7 refuses to
    /// store, and a named cookie spelled as the pair are the client's own.
    #[rstest]
    #[case::no_equals("abc; Path=/", "abc", None)]
    #[case::nothing_before_the_equals("=abc; Path=/", "abc", None)]
    #[case::the_spelling_with_the_equals("abc; Path=/", "=abc", None)]
    #[case::a_value_holding_an_equals("=a=b c; Path=/", "a=b c", None)]
    #[case::not_the_value_set("abc; Path=/", "abd", Some("cookie_pair_equals_missing"))]
    #[case::a_prefix_is_not_stored(
        "__Host-abc; Path=/; Secure",
        "__Host-abc",
        Some("cookie_pair_equals_missing")
    )]
    #[case::a_prefix_in_any_case_is_not_stored(
        "__secure-abc; Path=/; Secure",
        "__secure-abc",
        Some("cookie_pair_equals_missing")
    )]
    #[case::named_is_not_nameless("abc=1; Path=/", "abc", Some("cookie_pair_equals_missing"))]
    fn a_nameless_cookie_comes_back_as_its_value(
        #[case] set_cookie: &str,
        #[case] cookie: &str,
        #[case] expected: Option<&str>,
    ) {
        let handing = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("set-cookie", set_cookie)],
        );
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[("cookie", cookie)]);
        let found = crate::test_helpers::run_rule_all(
            &CookiePairValid,
            &tx,
            &crate::transaction_history::TransactionHistory::from_transactions(vec![handing]),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_pair_valid"]),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            expected.into_iter().collect::<Vec<_>>(),
            "{cookie} after Set-Cookie: {set_cookie}"
        );
    }

    /// Every `cookie-pair` is answered for, not just the first defective one.
    ///
    /// `cookie-string = cookie-pair *( ";" SP cookie-pair )` puts as many
    /// pairs on one line as the store had for the host — three of the corpus's
    /// own requests carry thirteen — and `find_map` answered for one of them.
    /// The comment beside it claimed it walked every pair "without one reading
    /// standing in for the other", which is the one thing `find_map` cannot do.
    #[test]
    fn every_pair_on_the_line_is_answered_for() {
        let found = judge_all(&["novalue; sid=abc,def"]);
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            [
                "cookie_pair_equals_missing",
                "cookie_value_character_forbidden"
            ]
        );
    }

    /// And every field line, which is the same claim one level out: HTTP/2 and
    /// HTTP/3 let a `Cookie` be split across lines, so the pairs a browser
    /// sends arrive on several of them.
    #[test]
    fn every_line_of_the_field_is_answered_for() {
        let found = judge_all(&["novalue", "sid=abc,def"]);
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            [
                "cookie_pair_equals_missing",
                "cookie_value_character_forbidden"
            ]
        );
    }

    #[rstest]
    #[case("SID=31d4d96e407aad42")]
    #[case("SID=31d4d96e407aad42; lang=en-US")]
    #[case("SID=\"31d4d96e407aad42\"")]
    #[case("empty=")]
    #[case("$Versioned=1")]
    #[case("version=1")]
    fn conforming_values_are_silent(#[case] value: &str) {
        assert_eq!(judge(&[value]).map(|v| v.message), None);
    }

    #[rstest]
    #[case("SID", "cookie_pair_equals_missing")]
    #[case("a=1;SID;b=2", "cookie_pair_equals_missing")]
    #[case("=novalue", "cookie_name_empty")]
    #[case("S ID=31d4d96e407aad42", "cookie_name_character_forbidden")]
    #[case("$Version=1; sid=abc", "cookie_name_obsolete")]
    #[case("sid=abc; $Path=/", "cookie_name_obsolete")]
    #[case("sid=abc; $domain=.example.com", "cookie_name_obsolete")]
    #[case("S@ID=31d4d96e407aad42", "cookie_name_character_forbidden")]
    #[case("SID=31d4,d96e", "cookie_value_character_forbidden")]
    #[case("SID=31d4;d96e", "cookie_pair_equals_missing")]
    #[case("SID=31d4\\d96e", "cookie_value_character_forbidden")]
    #[case("SID=\"31d4 d96e\"", "cookie_value_character_forbidden")]
    // A lone stray quote does not match the wrapped form and is scanned as
    // written, so it is reported rather than silently unwrapped into nothing.
    #[case("SID=\"", "cookie_value_character_forbidden")]
    fn malformed_values_name_their_defect(#[case] value: &str, #[case] violation: &str) {
        let v = judge(&[value]).unwrap_or_else(|| panic!("expected a finding for {value:?}"));
        assert_eq!(v.violation, violation, "{}", v.message);
    }

    /// A value outside `cookie-octet` was set that way by whoever set it: the
    /// user agent returns what it was given, and § 4.1.1's repair is the
    /// setter's, which the sentence names.
    #[test]
    fn a_value_outside_cookie_octet_names_the_setters_repair() {
        let v = judge(&[r#"prefs={"a":true}"#]).expect("a finding");
        assert_eq!(v.violation, "cookie_value_character_forbidden");
        assert!(
            v.message.ends_with(
                "a user agent returns the value it was given, so whoever set this cookie wrote it so, and a server storing arbitrary data in a cookie should encode it, for example in Base64"
            ),
            "{}",
            v.message
        );
    }

    /// § 4.2.1's separator, `"; "`, once per `;` that is not it: a missing or
    /// doubled space, whitespace before the `;`, and an empty pair.
    #[rstest]
    #[case::no_space("a=1;b=2", 1)]
    #[case::two_spaces("a=1;  b=2", 1)]
    #[case::tab("a=1;\tb=2", 1)]
    #[case::space_before("a=1 ; b=2", 1)]
    #[case::empty_pair("a=1;; b=2", 1)]
    #[case::spaced_empty_pair("a=1; ;b=2", 2)]
    #[case::trailing("a=1; b=2;", 1)]
    #[case::leading("; a=1", 1)]
    #[case::two_missing("a=1;b=2;c=3", 2)]
    #[case::conforming("a=1; b=2; c=3", 0)]
    #[case::one_pair("a=1", 0)]
    #[case::empty_line("", 0)]
    fn each_separator_is_a_semicolon_and_one_space(#[case] value: &str, #[case] expected: usize) {
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[("cookie", value)]);
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &CookiePairValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_pair_valid"]),
        )
        .into_iter()
        .filter(|v| v.violation == "cookie_separator_malformed")
        .collect();
        assert_eq!(found.len(), expected, "{value}: {found:?}");
    }

    /// A line with nothing on it is its own entry, and the only one: there is
    /// no pair to judge and no separator to read. Whitespace alone is empty.
    #[rstest]
    #[case("")]
    #[case(" ")]
    fn an_empty_line_sends_no_cookie(#[case] value: &str) {
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[("cookie", value)]);
        let ids: Vec<String> = crate::test_helpers::run_rule_all(
            &CookiePairValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_pair_valid"]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(ids, ["cookie_empty"], "{value:?}");
    }

    /// `SID=31d4;d96e` above split on `;` into `SID=31d4` (fine) and `d96e`
    /// (no `=`) — this is the same value read as one `cookie-string`, which is
    /// the shape a semicolon inside an unquoted value actually produces on the
    /// wire and the reason the character is forbidden in the first place.
    #[test]
    fn a_semicolon_inside_a_value_is_read_as_a_second_pair() {
        let v = judge(&["SID=31d4;d96e"]).expect("a finding");
        assert_eq!(v.violation, "cookie_pair_equals_missing");
    }

    /// Each field line is its own `cookie-string`: a defect on the second line
    /// is still found even though the first is clean, and a clean second line
    /// does not hide a defect on the first.
    #[test]
    fn each_field_line_is_read_independently() {
        assert!(judge(&["SID=31d4d96e407aad42", "bad,name=1"]).is_some());
        assert!(judge(&["bad,name=1", "SID=31d4d96e407aad42"]).is_some());
    }

    #[test]
    fn a_request_with_no_cookie_is_silent() {
        assert!(judge(&[]).is_none());
    }

    #[test]
    fn needs_no_response() {
        assert!(!CookiePairValid.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_pair_valid"]);
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// Nothing runs a rule's own `examples()` through the engine, so a
    /// `Compliant` value the rule rejects is published as guidance.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::Compliance;
        let mut saw_a_finding = false;
        // A story -- a `Set-Cookie` and the `Cookie` that echoes it -- needs the
        // history this one-message judge does not build; the crate's
        // `published_examples` judge reads it with the rule's own query.
        for ex in CookiePairValid
            .examples()
            .iter()
            .filter(|ex| !ex.snippet.starts_with("> "))
        {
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
            let found = judge(&fields.iter().map(|(_, v)| *v).collect::<Vec<_>>());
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
