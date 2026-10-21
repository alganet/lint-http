// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::cookie::{
    path_defect, COOKIE_PATH_CONTROL_CHARACTER_FORBIDDEN, COOKIE_PATH_EMPTY,
    COOKIE_PATH_LEADING_SLASH_MISSING, COOKIE_PATH_MISSING, COOKIE_PATH_MISSING_WORDING,
    COOKIE_PATH_NON_ASCII_CHARACTER_FORBIDDEN, COOKIE_PATH_PERCENT_ENCODING_INVALID,
    COOKIE_PATH_WHITESPACE_INVALID, RFC_6265_4_1_1, RFC_6265_5_1_4, RFC_6265_5_2_4,
};
use crate::violations::uri::RFC_3986_2_1;
use crate::violations::ViolationDef;

pub struct CookiePathValid;

/// The defects this rule reports, in the order their severities resolve. A
/// named `static` because the engine finds a def in here by address, and an
/// array of references to statics is not const-promotable.
///
/// Their definitions — title, default severity, and the sentence each enforces
/// — are in `violations::cookie`. A `%` that two hex digits do not follow was
/// reported under `violations::uri`'s two entries, on the argument that a `%`
/// owes them wherever it is written; it does in a URI, and § 4.1.1's
/// `path-value` derives it, so it is the cookie's own entry at `info`.
static DECLARED: &[&ViolationDef] = &[
    &COOKIE_PATH_MISSING,
    &COOKIE_PATH_EMPTY,
    &COOKIE_PATH_LEADING_SLASH_MISSING,
    &COOKIE_PATH_NON_ASCII_CHARACTER_FORBIDDEN,
    &COOKIE_PATH_CONTROL_CHARACTER_FORBIDDEN,
    &COOKIE_PATH_WHITESPACE_INVALID,
    &COOKIE_PATH_PERCENT_ENCODING_INVALID,
];

/// The specification references this rule declares that no defect of its own
/// carries: the parsing algorithm the rule performs before any defect exists,
/// and the rationale for refusing whitespace the grammar admits.
/// `specifications()` below is these two plus the three the defects cite, so
/// the docs name every document the rule answers to.
const RFC_6265_5_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6265",
    section: Some("5.2"),
    url: "https://www.rfc-editor.org/rfc/rfc6265.html#section-5.2",
    note: "The Set-Cookie header parsing algorithm — where the `;` split, the WSP trim and the case-insensitive `Path` match come from",
};
const RFC_9110_5_6_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("5.6.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.3",
    note: "Whitespace — rationale for being conservative about whitespace in header fields; this rule adopts a stricter profile by disallowing unencoded whitespace in cookie paths",
};

impl RuleMeta for CookiePathValid {
    fn id(&self) -> &'static str {
        "cookie_path_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Validate the `Path` attribute in `Set-Cookie` header fields. The `Path` attribute should be a valid RFC 6265 `path-value` that begins with `/`, does not contain control characters or `;`. Raw non-ASCII characters are rejected by this rule — non-ASCII data should be percent-encoded (see RFC 3986 §2.1). This rule is intentionally stricter than RFC 6265 in two places, each reported at `info` under an entry of its own: it rejects unencoded whitespace in the `Path` attribute (spaces should be sent as `%20`) to reduce ambiguity in cookie scope, and it reports a `%` that two hex digits do not follow. RFC 6265 §4.1.1's `path-value` derives that `%`; what it costs is §5.1.4's path-match, which sends the cookie only with a request path holding the same octets, and no URI holds them (RFC 3986 §2.1)."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_3986_2_1,
            RFC_6265_4_1_1,
            RFC_6265_5_1_4,
            RFC_6265_5_2,
            RFC_6265_5_2_4,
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
                label: None,
                snippet:
                    "HTTP/1.1 200 OK\nSet-Cookie: SID=31d4d96e407aad42; Path=/; HttpOnly; Secure",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(percent-encoded)"),
                snippet: "HTTP/1.1 200 OK\nSet-Cookie: user=alice; Path=/users/alice%2Fprofile",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(missing leading slash)"),
                snippet: "HTTP/1.1 200 OK\nSet-Cookie: SID=abcd; Path=login",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(contains space)"),
                snippet: "HTTP/1.1 200 OK\nSet-Cookie: SID=abcd; Path=/has space",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(raw non-ASCII)"),
                snippet: "HTTP/1.1 200 OK\nSet-Cookie: SID=abcd; Path=/café",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(non-ASCII percent-encoded)"),
                snippet: "HTTP/1.1 200 OK\nSet-Cookie: SID=abcd; Path=/caf%C3%A9",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a tab, which the URL parser removes from every request path)"),
                snippet: "HTTP/1.1 200 OK\nSet-Cookie: SID=abcd; Path=/my\tapp",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a '%' no URI path holds, so no URI path-matches the cookie)"),
                snippet: "HTTP/1.1 200 OK\nSet-Cookie: SID=abcd; Path=/100%",
            },
        ]
    }
}

impl Rule for CookiePathValid {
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
        // One finding per cookie, not one per response: each `Set-Cookie` line
        // is a separate cookie with a `Path` of its own, and a walk that
        // stopped at the first bad one answered for a response about a cookie
        // it could not name.
        resp.headers
            .get_all("set-cookie")
            .iter()
            .flat_map(|hv| {
                // Read as octets, one field line at a time. `Set-Cookie` is
                // not a list -- § 5.3's recombination does not apply to it, so
                // the lines are never joined -- and § 4.1.1's grammar stops at
                // `CHAR`, %x01-7F, so an octet above that is a character the
                // production does not admit rather than a verdict about the
                // field's encoding. The readers below have an entry for it.
                self.line_defects(
                    crate::helpers::headers::field_line_as_written(hv).as_str(),
                    ctx,
                )
            })
            .collect()
    }
}

impl CookiePathValid {
    /// What is wrong with each `Path` of one cookie.
    ///
    /// One finding per `Path` the line writes, not one per line: a second
    /// `Path` is its own `path-av` and owes the grammar as much as the first
    /// does, so `Path=nope; Path=/x` with a control octet after the `x` is two
    /// defects in two places. The line writing it twice is
    /// `cookie_attribute_duplicated`'s, drawn by another rule.
    fn line_defects(&self, s: &str, ctx: &crate::rules::RuleContext<'_>) -> Vec<Violation> {
        let mut out = Vec::new();
        let cookie = crate::helpers::cookie::set_cookie_name(s);
        let about = |sentence: &str| crate::helpers::cookie::about_cookie(cookie, sentence);

        // The attributes as § 5.2 cuts them, from the reader every cookie
        // rule shares. This rule kept its own copy, trimmed with `str::trim`,
        // so a `Path` ending in the octet %xA0 was judged without it.
        //
        // cite(RFC 6265 § 5.2): "Consume the characters of the unparsed-attributes up to, but not including, the first %x3B (";") character."
        for attribute in crate::helpers::cookie::split_set_cookie(s).1 {
            // cite(RFC 6265 § 5.2): "If the attribute-name case-insensitively matches the string "Path", the user agent MUST process the cookie-av as follows."
            if attribute.is("path") {
                let Some(v) = attribute.value else {
                    out.push(
                        ctx.report_with(&COOKIE_PATH_MISSING, about(COOKIE_PATH_MISSING_WORDING)),
                    );
                    continue;
                };

                if let Err(defect) = crate::helpers::cookie::validate_cookie_path(v) {
                    // The message stays here, where its argument is;
                    // which defect it is comes from the helper's own
                    // answer, named in `violations::cookie`. Not called
                    // invalid: two of the defects are the rule's profile
                    // over a value § 4.1.1 derives, and each sentence says
                    // what it is about the path.
                    out.push(ctx.report_with(
                        path_defect(&defect),
                        about(&format!("Set-Cookie {}", defect.message())),
                    ));
                }
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CookiePathValid;

#[cfg(test)]
mod tests {
    use super::*;

    fn check_set_cookie(value: &str) -> Option<Violation> {
        use crate::test_helpers::make_test_transaction_with_response;
        let tx = make_test_transaction_with_response(200, &[("set-cookie", value)]);
        let rule = CookiePathValid;
        crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
    }

    /// Each `Path` a line writes is judged, and a defective second one is
    /// not hidden behind a first.
    #[rstest::rstest]
    #[case::two_defective("a=1; Path=nope; Path=", &["cookie_path_leading_slash_missing", "cookie_path_empty"])]
    #[case::one_defective_second("a=1; Path=/; Path=nope", &["cookie_path_leading_slash_missing"])]
    #[case::both_conforming("a=1; Path=/; Path=/x", &[])]
    fn every_path_on_a_line_is_judged(#[case] line: &str, #[case] expected: &[&str]) {
        let tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("set-cookie", line)]);
        let rule = CookiePathValid;
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, expected, "{line}");
    }

    /// An octet `str::trim` takes for whitespace and § 5.2's WSP does not is
    /// the attribute's last octet, and the value is judged with it.
    #[test]
    fn an_obs_text_octet_ending_the_path_is_read() -> anyhow::Result<()> {
        use hyper::header::HeaderValue;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response
            .as_mut()
            .unwrap()
            .headers
            .append("set-cookie", HeaderValue::from_bytes(b"a=1; Path=/x\xa0")?);
        let rule = CookiePathValid;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(
            v.map(|v| v.violation),
            Some("cookie_path_non_ascii_character_forbidden".to_string())
        );
        Ok(())
    }

    /// A response is allowed to set many cookies, and this rule answers for
    /// each of them, naming which.
    ///
    /// The walk used to stop at the first bad `Path`, so the second cookie's
    /// control character was reported nowhere while the first cookie's
    /// relative path stood in front of it.
    #[test]
    fn every_cookie_on_the_response_is_answered_for() {
        use crate::test_helpers::make_test_transaction_with_response;
        let tx = make_test_transaction_with_response(
            200,
            &[
                ("set-cookie", "a=1; Path=login"),
                ("set-cookie", "b=2; Path=/a b"),
            ],
        );
        let rule = CookiePathValid;
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids,
            [
                "cookie_path_leading_slash_missing",
                "cookie_path_whitespace_invalid"
            ]
        );
        assert!(
            found[0].message.ends_with("(cookie 'a')"),
            "{:?}",
            found[0].message
        );
        assert!(
            found[1].message.ends_with("(cookie 'b')"),
            "{:?}",
            found[1].message
        );
    }

    #[test]
    fn valid_paths_ok() {
        assert!(check_set_cookie("SID=1; Path=/").is_none());
        assert!(check_set_cookie("SID=1; Path=/login").is_none());
        assert!(check_set_cookie("SID=1; Path=/foo%20bar").is_none());
    }

    #[test]
    fn missing_value_reports() {
        let v = check_set_cookie("SID=1; Path");
        assert!(v.is_some());
        assert!(v
            .unwrap()
            .message
            .contains("so a user agent gives the cookie the default path"));
    }

    /// The rule still reports through a message, so the message is asserted —
    /// but the defect underneath is now named, and that is what this checks.
    /// It read `contains("should start with '/'") || contains("invalid")`, an
    /// `||` that passed if *any* defect fired, including one about a control
    /// character. A `String` gave it nothing better to ask.
    #[test]
    fn not_starting_with_slash_reports() {
        use crate::helpers::cookie::{validate_cookie_path, CookiePathDefect};
        assert_eq!(
            validate_cookie_path("login"),
            Err(CookiePathDefect::NotAbsolute("login"))
        );

        let v = check_set_cookie("SID=1; Path=login");
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("should start with '/'"));
    }

    #[test]
    fn invalid_percent_encoding_reports() {
        let v = check_set_cookie("SID=1; Path=/%ZZ");
        assert!(v.is_some());
    }

    #[test]
    fn message_and_id() {
        let rule = CookiePathValid;
        assert_eq!(rule.id(), "cookie_path_valid");
    }

    /// One rule, one message shape, different things said — which is what
    /// the catalogue buys. A path the user agent will silently replace is a
    /// warning, so is an octet the grammar refuses, and the whitespace this
    /// crate refuses past the grammar is information. None of it was
    /// expressible while `severity` was the rule's.
    #[test]
    fn each_defect_reports_under_its_own_name_and_severity() {
        for (path, violation, severity) in [
            (
                "/has space",
                "cookie_path_whitespace_invalid",
                crate::lint::Severity::Info,
            ),
            (
                "login",
                "cookie_path_leading_slash_missing",
                crate::lint::Severity::Warn,
            ),
            // HTAB is a `CTL`, not this rule's stricter-than-grammar
            // whitespace — the helper's variants say so and the two defects
            // report at different levels because of it. It is the grammar's
            // `warn`, as a raw non-ASCII octet is: the one control octet a
            // field value carries splits no header.
            (
                "/has\ttab",
                "cookie_path_control_character_forbidden",
                crate::lint::Severity::Warn,
            ),
            // `path-value` derives a `%` wherever it stands, and RFC 3986's
            // `pct-encoded` is a URI's: the cookie's own profile, at `info`.
            (
                "/100%",
                "cookie_path_percent_encoding_invalid",
                crate::lint::Severity::Info,
            ),
            (
                "/a%zz/b",
                "cookie_path_percent_encoding_invalid",
                crate::lint::Severity::Info,
            ),
            // Neither profile hides a grammar defect after it.
            (
                "/a%zz/caf\u{e9}",
                "cookie_path_non_ascii_character_forbidden",
                crate::lint::Severity::Warn,
            ),
            (
                "/a b/caf\u{e9}",
                "cookie_path_non_ascii_character_forbidden",
                crate::lint::Severity::Warn,
            ),
        ] {
            let v = check_set_cookie(&format!("SID=1; Path={path}"))
                .unwrap_or_else(|| panic!("{path} reports"));
            assert!(
                !v.message.contains("invalid"),
                "a profile over a derived value is not invalid: {}",
                v.message
            );
            assert_eq!(v.rule, "cookie_path_valid");
            assert_eq!(v.violation, violation);
            assert_eq!(v.severity, severity);
        }
    }

    /// The defect an operator tunes is the defect, not the rule: raising the
    /// whitespace profile to `error` leaves everything else this rule reports
    /// where it was.
    #[test]
    fn tuning_one_defect_leaves_the_others() {
        let rule = CookiePathValid;
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        crate::test_helpers::override_violation_severity(
            &mut cfg,
            "cookie_path_whitespace_invalid",
            "error",
        );

        let run = |value: &str| {
            let tx = crate::test_helpers::make_test_transaction_with_response(
                200,
                &[("set-cookie", value)],
            );
            crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            )
            .expect("reports")
        };

        assert_eq!(
            run("SID=1; Path=/has space").severity,
            crate::lint::Severity::Error,
        );
        assert_eq!(
            run("SID=1; Path=login").severity,
            crate::lint::Severity::Warn,
        );
    }

    /// The three defects about a discarded value carry § 5.2.4, and the
    /// citation reaches the finding from the def — the rule site attaches
    /// none.
    #[test]
    fn a_discarded_path_cites_the_substitution() {
        let cite = check_set_cookie("SID=1; Path=login")
            .expect("reports")
            .cite
            .expect("cited from the def");
        assert_eq!(cite.spec, "RFC 6265");
        assert_eq!(cite.section.as_deref(), Some("5.2.4"));
    }

    #[test]
    fn needs_a_response() {
        let rule = CookiePathValid;
        assert!(rule.needs_response());
    }

    #[test]
    fn incomplete_percent_encoding_reports() {
        let v = check_set_cookie("SID=1; Path=/%2");
        assert!(v.is_some());
    }

    #[test]
    fn path_with_space_reports() {
        let v = check_set_cookie("SID=1; Path=/has space");
        assert!(v.is_some());
    }

    #[test]
    fn empty_path_value_reports() {
        // Path= should be flagged as empty
        let v = check_set_cookie("SID=1; Path=");
        assert!(v.is_some());
        let msg = v.unwrap().message;
        assert!(msg.contains("empty") || msg.contains("invalid"));
    }

    #[test]
    fn an_obs_text_octet_in_a_path_is_the_paths_defect() -> anyhow::Result<()> {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;
        let judge = |value: &[u8]| {
            let mut tx = crate::test_helpers::make_test_transaction();
            let mut hm = HeaderMap::new();
            hm.insert(
                "set-cookie",
                HeaderValue::from_bytes(value).expect("a header value"),
            );
            tx.response = Some(crate::http_transaction::ResponseInfo {
                status: 200,
                version: "HTTP/1.1".into(),
                headers: hm,
                body_length: None,
                body_interrupted: false,
                trailers: None,
            });
            crate::test_helpers::run_rule(
                &CookiePathValid,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&["cookie_path_valid"]),
            )
        };

        // Inside the attribute this rule reads, the octet is one `path-value`
        // does not admit -- `CHAR` stops at %x7F. Outside it, this rule has
        // nothing to say: a cookie-name's octet is the attribute walk's
        // finding next door, and the verdict this replaces reported the field
        // for an encoding from either position.
        let v = judge(b"SID=1; Path=/a\xffb").expect("a finding");
        assert_eq!(v.violation, "cookie_path_non_ascii_character_forbidden");
        // The octet by its value, and the path it stands in.
        assert!(v.message.contains("holds 0xFF"), "{}", v.message);
        assert!(v.message.contains("Path '/a"), "{}", v.message);
        assert!(judge(b"\xff").is_none());
        Ok(())
    }

    #[test]
    fn multiple_set_cookie_headers_one_invalid_reports() {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = HeaderMap::new();
        hm.append("set-cookie", HeaderValue::from_static("SID=1; Path=/"));
        hm.append("set-cookie", HeaderValue::from_static("SID=1; Path=login"));
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hm,

            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let rule = CookiePathValid;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
    }

    #[test]
    fn no_path_attribute_no_violation() {
        let v = check_set_cookie("SID=1; Secure");
        assert!(v.is_none());
    }

    #[test]
    fn cookie_pair_missing_is_ignored() {
        let v = check_set_cookie("; Secure");
        assert!(v.is_none());
    }

    #[test]
    fn trailing_empty_attribute_ignored() {
        let v = check_set_cookie("SID=1; ; Secure");
        assert!(v.is_none());
    }

    /// A tab inside the path is the one control octet that reaches this rule,
    /// and § 4.1.1's grammar excludes it. One ending the line is not the
    /// path's: a field value carries no trailing whitespace.
    // cite(RFC 9110 § 5.5): "A field value does not include leading or trailing whitespace."
    #[rstest::rstest]
    #[case::inside(
        "SID=1; Path=/has\tTab",
        Some("cookie_path_control_character_forbidden")
    )]
    #[case::ending_the_line("SID=1; Path=/x\t", None)]
    fn a_tab_is_read_where_it_stands(#[case] line: &str, #[case] expected: Option<&str>) {
        let found = check_set_cookie(line).map(|v| v.violation);
        assert_eq!(found.as_deref(), expected, "{line:?}");
    }

    /// A finding names the path and the octet, and no offset: an operator
    /// searches the response for a value, and an offset into one it was not
    /// shown finds nothing.
    #[rstest::rstest]
    #[case::tab("SID=1; Path=/my\tapp", &["'/my\\tapp'", "a tab (0x09)", "no request path-matches"])]
    #[case::space("SID=1; Path=/has space", &["'/has space'", "unencoded space"])]
    fn a_character_finding_names_the_path_and_the_octet(#[case] line: &str, #[case] says: &[&str]) {
        let v = check_set_cookie(line).expect("a finding");
        for part in says {
            assert!(v.message.contains(part), "{part:?} not in {}", v.message);
        }
        assert!(!v.message.contains("byte"), "{}", v.message);
    }

    /// Every other control octet is refused before a rule sees the line, so
    /// its sentence is asked of the reader's answer directly.
    #[test]
    fn a_control_octet_other_than_the_tab_is_named_by_its_value() {
        let said =
            crate::helpers::cookie::CookiePathDefect::ControlCharacter("/a\u{7f}b", '\u{7f}')
                .message();
        assert!(said.contains("holds 0x7F"), "{said}");
        assert!(!said.contains("tab"), "{said}");
    }

    #[test]
    fn lowercase_path_is_accepted() {
        let v = check_set_cookie("SID=1; path=/lowercase");
        assert!(v.is_none());
    }

    #[test]
    fn spaces_around_equals_are_accepted() {
        let v = check_set_cookie("SID=1; Path = /login");
        assert!(v.is_none());
    }

    #[test]
    fn check_missing_response() {
        let tx = crate::test_helpers::make_test_transaction();
        let rule = CookiePathValid;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "cookie_path_valid");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
