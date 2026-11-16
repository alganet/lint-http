// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::auth_param::{
    AUTH_PARAM_EQUALS_MISSING, AUTH_PARAM_NAME_CHARACTER_FORBIDDEN, AUTH_PARAM_NAME_EMPTY,
    AUTH_PARAM_REALM_QUOTING_INVALID, AUTH_PARAM_VALUE_CHARACTER_FORBIDDEN, AUTH_PARAM_VALUE_EMPTY,
    RFC_9110_11_5,
};
use crate::violations::auth_scheme::{AUTH_SCHEME_CHARACTER_FORBIDDEN, RFC_9110_11_2};
use crate::violations::bws::{BWS_FORBIDDEN, RFC_9110_5_6_3};
use crate::violations::challenge::{
    CHALLENGE_MEMBER_EMPTY, CHALLENGE_PARAMETER_DUPLICATED, CHALLENGE_SCHEME_MISSING,
    CHALLENGE_TOKEN68_INVALID, RFC_9110_11_3, RFC_9110_11_6_1,
};
use crate::violations::list::LIST_MEMBER_EMPTY;
use crate::violations::list::RFC_9110_5_6_1_1;
use crate::violations::quoted_pair::QUOTED_PAIR_MALFORMED;
use crate::violations::quoted_string::{
    QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN, QUOTED_STRING_DELIMITER_MISSING,
    QUOTED_STRING_QUOTE_ESCAPE_MISSING, QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN, RFC_9110_5_6_4,
};
use crate::violations::token68::{
    TOKEN68_CHARACTER_FORBIDDEN, TOKEN68_PADDING_MALFORMED, TOKEN68_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::ViolationDef;

pub struct WwwAuthenticateChallengeSyntax;

/// The defects this rule reports, and none of them is its own. The
/// `challenge_*`, `token68_*` and `auth_param_*` belong to `challenge =
/// auth-scheme [ 1*SP ( token68 / #auth-param ) ]`, which `Proxy-Authenticate`
/// carries under another name and `Authorization` writes as `credentials`; the
/// four `quoted_string_*` belong to the production a parameter's value may
/// take, which seven other rules read through the same helper; and the scheme's
/// own defect is shared with the request side of the framework, where
/// `authorization_credentials_valid` reports it about an `Authorization`.
static DECLARED: &[&ViolationDef] = &[
    &crate::violations::auth_scheme::AUTH_SCHEME_SEPARATOR_MALFORMED,
    &CHALLENGE_MEMBER_EMPTY,
    &CHALLENGE_SCHEME_MISSING,
    &AUTH_SCHEME_CHARACTER_FORBIDDEN,
    &TOKEN68_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &TOKEN68_CHARACTER_FORBIDDEN,
    &TOKEN68_PADDING_MALFORMED,
    &CHALLENGE_TOKEN68_INVALID,
    &AUTH_PARAM_NAME_EMPTY,
    &AUTH_PARAM_EQUALS_MISSING,
    &AUTH_PARAM_VALUE_EMPTY,
    &AUTH_PARAM_NAME_CHARACTER_FORBIDDEN,
    &AUTH_PARAM_VALUE_CHARACTER_FORBIDDEN,
    &AUTH_PARAM_REALM_QUOTING_INVALID,
    &BWS_FORBIDDEN,
    &CHALLENGE_PARAMETER_DUPLICATED,
    &QUOTED_STRING_DELIMITER_MISSING,
    &QUOTED_STRING_TRAILING_CHARACTER_FORBIDDEN,
    &QUOTED_PAIR_MALFORMED,
    &QUOTED_STRING_QUOTE_ESCAPE_MISSING,
    &QUOTED_STRING_CONTROL_CHARACTER_FORBIDDEN,
    // Closure, not reach: a shared reader this rule calls can return the ids
    // below, and no value it reads arrives at them. Declared so an operator's
    // `[violations.<id>]` resolves against this rule rather than being dropped,
    // and so this list is not read as a claim about inputs. The narrowing:
    // LIST_MEMBER_EMPTY: same MemberEmptiness::AlreadyRefused gate as the proxy
    //   side, which is the same reader.
    &LIST_MEMBER_EMPTY,
];

impl RuleMeta for WwwAuthenticateChallengeSyntax {
    fn id(&self) -> &'static str {
        "www_authenticate_challenge_syntax"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "The `WWW-Authenticate` response header advertises authentication schemes that the server supports. Each challenge consists of an `auth-scheme` (a `token`) followed by optional parameters (`auth-param`) or a `token68` value.\n\nThis rule validates that each challenge:\n\n- Begins with a valid `auth-scheme` token (no illegal characters).\n- If parameters are present, each parameter is of the form `token=token` or `token=\"quoted-string\"` and quoted-strings are well-formed.\n- A `token68` value is one word of its alphabet -- letters, digits and `-._~+/` -- closed by any `=` padding; a word holding anything else, or something after its padding, is reported.\n- No `auth-param` name occurs twice in one challenge (RFC 9110 \u{a7}11.2), the names being folded before they are compared as the same sentence requires. The count is taken inside a challenge and never across the field line, because `WWW-Authenticate = #challenge` and \u{a7}11.6.1 prints two challenges each naming their own `realm` as the ordinary case.\n\n**A repeated parameter is not reported about an `Authorization`.** \u{a7}11.2's sentence counts per *challenge*, and \u{a7}11.4 gives `credentials` no such unit; RFC 7616 states nothing of its own about a Digest credential naming a parameter twice. So the silence there is the documents', not this reader's."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_11_6_1,
            RFC_9110_11_3,
            RFC_9110_11_2,
            RFC_9110_5_6_3,
            RFC_9110_11_5,
            RFC_9110_5_6_4,
            RFC_9110_5_6_1_1,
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
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic realm=\"example\"",
            },
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Bearer realm=\"example\", error=\"invalid_token\"",
            },
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: NewScheme abcdef123=",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: b@d realm=\"x\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a parameter with no scheme before it)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: realm=\"example\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a tab after the scheme, where the challenge writes spaces)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic\trealm=\"example\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic realm",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic realm=\"unfinished",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(text after the closing quote)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic realm=\"example\"x",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the realm derives from `auth-param`, and § 11.5 admits one spelling of it)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic realm=example",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(§ 11.2 admits a parameter name once per challenge, and folds the name before comparing it)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic realm=\"one\", REALM=\"two\"",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(two challenges, each naming its own realm — the count is per challenge and not per field line)"),
                snippet: "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic realm=\"a\", Bearer realm=\"b\"",
            },
        ]
    }
}

impl Rule for WwwAuthenticateChallengeSyntax {
    fn needs_response(&self) -> bool {
        // WWW-Authenticate is a response header field, so only responses are checked.
        // The challenge grammar and its validation are owned by helpers::auth (§11.3).
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // `WWW-Authenticate = #challenge`, and the reading is § 11.3's rather
        // than this field's: `challenge_list_defects` answers for both fields
        // defined as a list of it, and the name passed in is only how the
        // sentence spells what carried the value.
        //
        // **The body used to stop at the first member that failed**, and the
        // entry that most often stopped it is the one entry here the grammar
        // does not refuse. `Basic realm, Bearer realm="unfinished` reported the
        // `info` about the bare word and never the unterminated `quoted-string`
        // behind it -- the weakest claim in the file masking the strongest, and
        // invisible from the report because a finding *was* there.
        //
        // Read as octets and over the section. The reader this replaces
        // skipped a field line it could not read as text, which made an octet
        // outside visible US-ASCII invisible to the only rule that measures
        // this field's grammar -- where it belongs to whichever production it
        // landed in, and every one of them is declared here.
        // `WWW-Authenticate = #challenge` is also why the lines are joined:
        // they are one list.
        // cite(RFC 9110 § 11.6.1): "The "WWW-Authenticate" response header field indicates the authentication scheme(s) and parameters applicable to the target resource."
        let Some(resp) = &tx.response else {
            return Vec::new();
        };
        crate::helpers::headers::list_values_as_written(&resp.headers, "www-authenticate")
            .iter()
            .flat_map(|value| {
                crate::violations::challenge::challenge_list_defects(
                    "WWW-Authenticate",
                    value.as_str(),
                )
            })
            .map(|(def, message)| ctx.report_with(def, message))
            .collect()
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &WwwAuthenticateChallengeSyntax;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn make_resp(v: &str) -> crate::http_transaction::HttpTransaction {
        crate::test_helpers::make_test_transaction_with_response(401, &[("www-authenticate", v)])
    }

    /// `challenge = auth-scheme [ 1*SP ... ]`: a tab after the scheme is the
    /// separator's own finding, and the parameters after it are still read.
    #[rstest]
    #[case::tab("Basic\trealm=\"x\"", &["auth_scheme_separator_malformed"])]
    #[case::space_then_tab("Basic \trealm=\"x\"", &["auth_scheme_separator_malformed"])]
    #[case::tab_and_a_bad_param("Basic\trealm=", &["auth_scheme_separator_malformed", "auth_param_value_empty"])]
    #[case::spaces("Basic  realm=\"x\"", &[])]
    #[case::second_challenge("Basic realm=\"x\", Bearer\trealm=\"y\"", &["auth_scheme_separator_malformed"])]
    fn a_tab_after_the_scheme_is_reported(#[case] value: &str, #[case] ids: &[&str]) {
        let tx = make_resp(value);
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &WwwAuthenticateChallengeSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "www_authenticate_challenge_syntax",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, ids, "{value}");
    }

    /// Two parameters with their comma left out: the first quoted value
    /// closed before the space, whatever the second is spelled, and nothing
    /// asks its sender to escape a quote.
    #[rstest]
    #[case::second_quoted("Basic realm=\"a\" charset=\"UTF-8\"")]
    #[case::second_bare("Basic realm=\"a\" charset=UTF-8")]
    #[case::digest_nonce_opaque("Digest realm=\"r\", nonce=\"n\" opaque=\"o\", qop=\"auth\"")]
    fn a_missing_comma_follows_the_close(#[case] value: &str) {
        let tx = make_resp(value);
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &WwwAuthenticateChallengeSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "www_authenticate_challenge_syntax",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(
            found,
            ["quoted_string_trailing_character_forbidden"],
            "{value}"
        );
    }

    #[rstest]
    #[case("Basic realm=\"example\"", false)]
    #[case("Bearer realm=\"example\", error=\"invalid_token\"", false)]
    #[case("NewScheme abcdef123=", false)]
    // `auth-param` prints `BWS` beside its `=`, and § 5.6.3 forbids a sender
    // to write it; the parameter after a comma is still a parameter.
    #[case("Basic realm = \"example\"", true)]
    #[case("Digest realm=\"x\", nonce=\"n\", algorithm = SHA-256", true)]
    #[case("Basic realm=\"x\",\tcharset=\"UTF-8\"", false)]
    // `token68` closes with `*"="`, so a credential's padding is inside the
    // production. Both of these were an `error` about the second `=`, read as a
    // character where an `auth-param`'s value goes; `Negotiate <base64>==` is
    // how SPNEGO writes a challenge and the base64url row is how a JWS one does.
    #[case("NewScheme YIIFxAYGKwYBBQUCoIIFuDCCBbSgh==", false)]
    #[case("NewScheme eyJhbGciOiJFUzI1NiJ9-_abc==", false)]
    #[case("NewScheme abc===", false)]
    #[case("NewScheme a.b~c==", false)]
    // A padding octet does not excuse the value in front of it: `=` closes a
    // `token68` and nothing reopens it, so what follows the padding is outside
    // every alternative the production offers.
    #[case("NewScheme ab==cd", true)]
    // **The side is what decides a single padding octet, and this is the half
    // that reports it.** `Basic abc=` derives from `token68` and from an
    // `auth-param` written with its `=` and nothing after, and RFC 7617 § 2
    // writes this scheme's *challenge* as `realm` and `charset` parameters — so
    // on this side the parameter reading is the one the sender was reaching
    // for. The same octets in an `Authorization` are a credential's base64
    // padding and are accepted there.
    #[case("Basic abc=", true)]
    #[case("Bearer mF_9.B5f-4.1JqM=", true)]
    // A scheme whose own document writes no parameters for its challenge has
    // nothing for the padding to be mistaken for.
    #[case("Negotiate YIIFxAYGKwYBBQUCoIIFuDCCBbSgh=", false)]
    #[case("Basic realm=\"a,b\"", false)]
    #[case("Basic", false)]
    // `#challenge` is `[ 1#challenge ]`: an empty value is the list with no
    // members, and the 401 that sends it is the status rule's finding.
    #[case("", false)]
    #[case(",", true)]
    #[case(", Basic realm=\"x\"", true)]
    #[case("b@d realm=\"x\"", true)]
    #[case("Basic realm", true)]
    #[case("Basic realm=\"unfinished", true)]
    fn check_www_authenticate_cases(#[case] val: &str, #[case] expect_violation: bool) {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = make_resp(val);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(v.is_some(), "val='{}' expected violation", val);
        } else {
            assert!(v.is_none(), "val='{}' expected no violation", val);
        }
    }

    /// One word closing on one `=` is a `token68` for a scheme whose challenge
    /// writes no parameters -- unless whitespace stands before the `=`, which
    /// no `token68` holds. Then only `auth-param` derives it, and its value is
    /// missing: the finding the same member draws second in a list, which is
    /// the third row. Alone it drew nothing, and with a tab it drew the
    /// `token68` entry for an octet that is `BWS` where it stands. The last row
    /// is the control.
    #[rstest]
    #[case("NewScheme abc =", &["auth_param_value_empty"])]
    #[case("NewScheme abc\t=", &["auth_param_value_empty"])]
    #[case("NewScheme a=1, abc =", &["auth_param_value_empty"])]
    #[case("NewScheme abc=", &[])]
    fn whitespace_before_a_lone_equals_leaves_only_a_parameter(
        #[case] value: &str,
        #[case] expected: &[&str],
    ) {
        let all = crate::test_helpers::run_rule_all(
            &WwwAuthenticateChallengeSyntax,
            &make_resp(value),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "www_authenticate_challenge_syntax",
            ]),
        );
        let ids: Vec<&str> = all.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, expected, "{value:?}");
    }

    /// Fifteen names where the rule had one, and two severities among the rows
    /// below where it had one: the bare word after a scheme is `info`, because
    /// `token68` admits it and only this crate finds it suspicious, while
    /// everything else here is a grammar failure at `warn`. The last two rows
    /// leave the subject entirely — a value between DQUOTEs is a
    /// `quoted-string` defect wherever it is read, and reports under the id
    /// seven other rules will report it under.
    #[rstest]
    #[case(
        ", Basic realm=\"x\"",
        "challenge_member_empty",
        crate::lint::Severity::Error
    )]
    #[case(
        "realm=\"x\"",
        "challenge_scheme_missing",
        crate::lint::Severity::Error
    )]
    #[case(
        "Basic realm=\"x\", , error=\"y\"",
        "challenge_member_empty",
        crate::lint::Severity::Error
    )]
    #[case("Basic =\"x\"", "auth_param_name_empty", crate::lint::Severity::Error)]
    #[case("Basic realm=", "auth_param_value_empty", crate::lint::Severity::Error)]
    #[case(
        "Basic re@alm=\"x\"",
        "auth_param_name_character_forbidden",
        crate::lint::Severity::Error
    )]
    #[case(
        "NewScheme word",
        "challenge_token68_invalid",
        crate::lint::Severity::Info
    )]
    #[case(
        "Basic realm=\"unfinished",
        "quoted_string_delimiter_missing",
        crate::lint::Severity::Error
    )]
    #[case(
        "Basic realm=\"a\\\"",
        "quoted_string_delimiter_missing",
        crate::lint::Severity::Error
    )]
    fn each_finding_names_the_defect_and_carries_its_severity(
        #[case] val: &str,
        #[case] violation: &str,
        #[case] severity: crate::lint::Severity,
    ) {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = make_resp(val);
        let v = crate::test_helpers::run_rule(
            &WwwAuthenticateChallengeSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .unwrap_or_else(|| panic!("expected a finding for {val:?}"));
        assert_eq!(v.violation, violation, "{}", v.message);
        assert_eq!(v.severity, severity, "{}", v.message);
    }

    /// This used to assert that a value the string reader refuses is
    /// *ignored*, which was the reader's behaviour dressed as a reading: the
    /// field's own grammar has a place for every octet — the scheme's `token`,
    /// a `token68`, an `auth-param`'s two halves — and an octet outside
    /// visible US-ASCII is outside all of them.
    #[test]
    fn an_obs_text_octet_is_the_productions_defect() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);

        let judge = |value: &[u8]| {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(401, &[]);
            let mut hm = hyper::HeaderMap::new();
            hm.insert(
                "www-authenticate",
                hyper::header::HeaderValue::from_bytes(value).unwrap(),
            );
            tx.response.as_mut().unwrap().headers = hm;
            crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            )
        };

        // Where the octet lands decides what is said about it. In a word with
        // no `=`, where a challenge begins, it is the scheme's character, as
        // it would be in a credential's scheme: the member is a challenge
        // whatever its scheme holds, since only an `=` makes it a parameter.
        // In the `token68`, it is outside that production's alphabet. Inside
        // a `quoted-string` it is `qdtext` and conforming, which the reader
        // that refused the whole value could not say.
        assert_eq!(
            judge(b"B\xffasic realm=\"x\"")
                .expect("a finding")
                .violation,
            "auth_scheme_character_forbidden"
        );
        assert_eq!(
            judge(b"\xff").expect("a finding").violation,
            "auth_scheme_character_forbidden"
        );
        assert_eq!(
            judge(b"Basic ab\xffcd").expect("a finding").violation,
            "token68_character_forbidden"
        );
        assert!(judge(b"Basic realm=\"a\xffb\"").is_none());
    }

    /// A list can offer several challenges, so the scheme's character is
    /// reported with the scheme it sits in: the second one here, and not the
    /// first.
    #[test]
    fn a_schemes_character_names_the_scheme() {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "Basic realm=\"x\", B{earer realm=\"y\"")],
        );
        let v = crate::test_helpers::run_rule(
            &WwwAuthenticateChallengeSyntax,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("a finding");
        assert_eq!(v.violation, "auth_scheme_character_forbidden");
        assert!(v.message.contains("auth-scheme 'B{earer'"), "{}", v.message);
    }

    #[test]
    fn parameter_before_scheme_is_violation() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "error=\"x\"")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v
            .unwrap()
            .message
            .contains("auth-param before any auth-scheme"));
    }

    #[test]
    fn trailing_empty_parameter_is_violation() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "Basic realm=\"x\", ")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if let Some(vv) = v {
            assert!(
                vv.message.contains("empty parameter") || vv.message.contains("empty list member")
            );
        } else {
            panic!("expected violation for trailing empty parameter");
        }
    }

    #[test]
    fn multiple_challenges_and_token68_ok() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "Basic realm=\"a\", NewScheme abcdef=")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    #[test]
    fn token68_with_control_char_is_not_constructible() {
        // Header values containing raw control characters are rejected by hyper's HeaderValue
        // constructor; assert that such invalid header values cannot be constructed here.
        assert!(hyper::header::HeaderValue::from_bytes(b"NewScheme abc\x01").is_err());
    }

    #[test]
    fn invalid_auth_param_name_is_violation() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "Basic re@alm=\"x\"")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("auth-param name"));
    }

    #[test]
    fn invalid_auth_param_value_token_is_violation() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "Basic realm=abc@")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if let Some(vv) = v {
            assert!(
                vv.message.contains("auth-param value") || vv.message.contains("Invalid character")
            );
        } else {
            panic!("expected violation for invalid auth-param value token");
        }
    }

    #[test]
    fn auth_param_without_equals_reports_the_absent_delimiter() {
        // This case is not representable as a single header field (top-level commas separate
        // challenges), but the per-challenge validation should detect a parameter without '='
        // when run against an assembled challenge string.
        let r = crate::helpers::auth::validate_challenge_syntax("Basic realm=\"x\", flag");
        assert_eq!(
            r,
            vec![crate::helpers::auth::AuthDefect::ParameterEqualsMissing(
                "flag"
            )]
        );
    }

    #[test]
    fn auth_param_name_empty_is_violation() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "Basic =\"x\"")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("auth-param name is empty"));
    }

    #[test]
    fn invalid_quoted_string_reports_message() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "Basic realm=\"unfinished")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        let vv = v.unwrap();
        assert!(
            vv.message.contains("Quoted-string") || vv.message.contains("Invalid quoted-string")
        );
    }

    #[test]
    fn quoted_string_with_extra_chars_reports_invalid() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "Basic a=\"good\"extra")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        let vv = v.unwrap();
        assert!(
            vv.message.contains("Invalid quoted-string") || vv.message.contains("Quoted-string")
        );
    }

    #[test]
    fn consecutive_commas_produce_empty_param_violation() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "Basic realm=\"x\", , error=\"y\"")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if let Some(vv) = v {
            assert!(
                vv.message.contains("empty parameter") || vv.message.contains("empty list member")
            );
        } else {
            panic!("expected violation for consecutive commas");
        }
    }

    #[test]
    fn challenge_missing_auth_scheme_is_violation() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        // The leading space is `#challenge`'s `OWS`, so this is a parameter
        // with no challenge in front of it — which is what it was without the
        // space too. The two used to draw different messages.
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", " realm=\"x\"")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v
            .unwrap()
            .message
            .contains("auth-param before any auth-scheme"));
    }

    #[test]
    fn empty_member_is_violation() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", ",")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("empty"));
    }

    #[test]
    fn multiple_header_fields_checked() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(401, &[]);
        let mut hm = hyper::HeaderMap::new();
        hm.append(
            "www-authenticate",
            hyper::header::HeaderValue::from_static("Basic realm=\"x\""),
        );
        hm.append(
            "www-authenticate",
            hyper::header::HeaderValue::from_static("NewScheme abc="),
        );
        tx.response.as_mut().unwrap().headers = hm;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    #[test]
    fn invalid_among_multiple_headers_reports_violation() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(401, &[]);
        let mut hm = hyper::HeaderMap::new();
        hm.append(
            "www-authenticate",
            hyper::header::HeaderValue::from_static("error=\"x\""),
        );
        hm.append(
            "www-authenticate",
            hyper::header::HeaderValue::from_static("Basic realm=\"x\""),
        );
        tx.response.as_mut().unwrap().headers = hm;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
    }

    #[test]
    fn empty_auth_param_value_is_violation() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "Basic realm=")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        if let Some(vv) = v {
            assert!(vv.message.contains("has nothing after its '='"));
        }
    }

    #[test]
    fn quoted_string_with_escaped_quote_is_accepted() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        // realm with escaped quote inside quoted-string
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "Basic realm=\"a\\\"b\"")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    /// **This test asserted the opposite, and the assertion was the defect.**
    /// `Basic realm=token123` derives from `auth-param` — the production offers
    /// `token / quoted-string` and this is the first alternative — so a reader
    /// checking only the grammar is right to pass it, and that is what the test
    /// was checking. § 11.5 is a second sentence about the same value: "For
    /// historical reasons, a sender MUST only generate the quoted-string
    /// syntax", and it takes the choice away for this one parameter.
    ///
    /// The row below it is the ordering that keeps the historical reason from
    /// masking the grammar: `realm=a[b]` is unquoted *and* holds an octet no
    /// `token` admits, and the character is what a recipient chokes on.
    #[rstest]
    #[case("Basic realm=token123", Some("auth_param_realm_quoting_invalid"))]
    #[case("Basic realm=\"token123\"", None)]
    // Except under `Digest`, whose own document says it about a challenge in
    // § 3.3 and about a credential in § 3.4. This rule reads the framework and
    // reports nothing here; `digest_challenge_valid` does.
    #[case("Digest realm=r, nonce=\"n\"", None)]
    // A defect of the production outranks it, and the walk holds the realm back
    // until every member has been read for exactly this case.
    #[case("Basic realm=a[b]", Some("auth_param_value_character_forbidden"))]
    #[case(
        "Basic realm=foo, bad@name=x",
        Some("auth_param_name_character_forbidden")
    )]
    // Case-insensitive: the parameter name is a `token`, and § 11.2 gives a
    // `token` no case.
    #[case("Basic REALM=foo", Some("auth_param_realm_quoting_invalid"))]
    fn realm_written_as_a_token_is_reported(#[case] value: &str, #[case] expected: Option<&str>) {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", value)],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(v.map(|v| v.violation), expected.map(str::to_string));
    }

    /// § 11.2 admits an `auth-param` name once per challenge, and the scope
    /// term is the whole of the reading: `WWW-Authenticate = #challenge`, so
    /// two challenges each naming their own `realm` is § 11.6.1's ordinary case
    /// and not a repetition. A walk counting names per field line reports the
    /// specification's own example, which is what the third row pins.
    ///
    /// The last row is two facts about one subject. Both are § 11.x sentences
    /// about a well-formed value, and the duplication alone answers because the
    /// realm reading takes the first realm and can only do that by assuming
    /// there is one — told to quote a realm the recipient may not be using, a
    /// sender repairs a value that was never the subject.
    ///
    /// The row before it is the one that changed. The walk used to return on
    /// the first member failing `auth-param`, so the duplicate behind it was
    /// never counted; every member answers for itself now, and a malformed
    /// name and a repeated one are two repairs.
    #[rstest]
    #[case("Basic realm=\"a\", realm=\"b\"", &["challenge_parameter_duplicated"])]
    // Folded before comparison, because the same sentence folds the name.
    #[case("Basic realm=\"a\", REALM=\"b\"", &["challenge_parameter_duplicated"])]
    // Two challenges, one realm each: § 11.6.1 prints this shape itself.
    #[case("Basic realm=\"a\", Bearer realm=\"b\"", &[])]
    // A parameter that is not `realm` counts the same; the sentence names none.
    #[case("Bearer error=\"x\", error=\"y\"", &["challenge_parameter_duplicated"])]
    // A defect of the production beside it is a second repair, not a reason
    // to stop counting.
    #[case(
        "Basic realm=\"a\", bad@name=x, realm=\"b\"",
        &["auth_param_name_character_forbidden", "challenge_parameter_duplicated"]
    )]
    // And the duplication answers for § 11.5's spelling of the same realm.
    #[case("Basic realm=a, realm=\"b\"", &["challenge_parameter_duplicated"])]
    fn a_parameter_name_written_twice_in_one_challenge_is_reported(
        #[case] value: &str,
        #[case] expected: &[&str],
    ) {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", value)],
        );
        let all = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let ids: Vec<&str> = all.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, expected, "{value:?}");
    }

    #[test]
    fn token68_with_common_chars_is_accepted() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "NewScheme abc+/.-_123==")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    /// `token68` closes with its padding, so an `=` inside the word is no
    /// `token68` octet: everything after it is padding by position. The test
    /// above held `abc+/.=-_123` for a conforming word, which it is not.
    #[test]
    fn an_equals_inside_a_token68_is_malformed_padding() {
        let v = crate::test_helpers::run_rule(
            &WwwAuthenticateChallengeSyntax,
            &crate::test_helpers::make_test_transaction_with_response(
                401,
                &[("www-authenticate", "NewScheme abc+/.=-_123")],
            ),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "www_authenticate_challenge_syntax",
            ]),
        );
        assert_eq!(
            v.map(|v| v.violation),
            Some("token68_padding_malformed".into())
        );
    }

    #[test]
    fn first_part_invalid_but_rhs_is_quoted_reports_invalid_name() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        // left side contains '/', RHS starts with '"' -> should be parsed as auth-param and reported
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "New abc/def=\"x\"")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("auth-param name"));
    }

    /// A first part no `token` derives, before an unquoted value, is read by
    /// its alphabet. This test used to hold `New abc/def=xyz` conforming as a
    /// `token68`; it is one with something after its padding. `re@lm=foo`
    /// holds an octet `token68` refuses too, and is the `auth-param` it looks
    /// like; `abc/def=` is the `token68` it looks like.
    #[rstest]
    #[case("New abc/def=xyz", Some("token68_padding_malformed"))]
    #[case("Basic re@lm=foo", Some("auth_param_name_character_forbidden"))]
    #[case("New abc/def=", None)]
    fn first_part_invalid_before_an_unquoted_value_is_read_by_its_alphabet(
        #[case] value: &str,
        #[case] expected: Option<&str>,
    ) {
        let v = crate::test_helpers::run_rule(
            &WwwAuthenticateChallengeSyntax,
            &crate::test_helpers::make_test_transaction_with_response(
                401,
                &[("www-authenticate", value)],
            ),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "www_authenticate_challenge_syntax",
            ]),
        );
        assert_eq!(
            v.as_ref().map(|v| v.violation.as_str()),
            expected,
            "{value:?}"
        );
    }

    #[test]
    fn non_common_scheme_trailing_eq_accepted_as_token68() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "NonCommon abc=")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    #[test]
    fn common_scheme_trailing_eq_reports_missing_value() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "Basic abc=")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        if let Some(vv) = v {
            assert!(vv.message.contains("has nothing after its '='"));
        }
    }

    /// `#challenge` makes every member a subject, and the body used to stop at
    /// the first one that failed. The order here is what makes the loss
    /// visible: the entry the grammar does not refuse comes first and is the
    /// one that was reported, so an unterminated `quoted-string` at `error`
    /// went unsaid behind an `info` -- and the report showed a finding, which
    /// is why nothing about it looked wrong.
    #[rstest]
    #[case(
        "Basic realm, Bearer realm=\"unfinished",
        &["challenge_token68_invalid", "quoted_string_delimiter_missing"]
    )]
    #[case(
        "Basic realm, Bearer re@alm=\"x\"",
        &["challenge_token68_invalid", "auth_param_name_character_forbidden"]
    )]
    #[case(
        "Basic re@alm=\"x\", Bearer realm",
        &["auth_param_name_character_forbidden", "challenge_token68_invalid"]
    )]
    // A member that is well formed contributes nothing, so the count follows
    // the defects and not the commas.
    #[case("Basic realm=\"x\", Bearer realm", &["challenge_token68_invalid"])]
    fn every_defective_challenge_in_the_list_is_reported(
        #[case] val: &str,
        #[case] expected: &[&str],
    ) {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let found: Vec<String> = crate::test_helpers::run_rule_all(
            &WwwAuthenticateChallengeSyntax,
            &make_resp(val),
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, expected, "val={val:?}");
    }

    /// The name this test carried said the word was not a `token68`, which is
    /// the one thing the value settles: `realm` derives from the production,
    /// and what the finding reports is that an `auth-param` missing its value
    /// derives from it too. The message it pinned said `token68 or auth-param
    /// expected` -- a parser's sentence about a value that failed neither
    /// alternative, and the opposite of the entry it belongs to.
    #[test]
    fn a_bare_word_after_the_scheme_is_read_as_both_alternatives() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "NewScheme realm")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        let message = v.unwrap().message;
        assert!(message.contains("the single word 'realm'"), "{message}");
        assert!(message.contains("the grammar refuses nothing"), "{message}");
    }

    #[test]
    fn first_invalid_with_comma_parses_as_auth_param_and_reports_name() {
        let rule = WwwAuthenticateChallengeSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        let tx = crate::test_helpers::make_test_transaction_with_response(
            401,
            &[("www-authenticate", "New abc/def=\"x\", realm=\"y\"")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        assert!(v.unwrap().message.contains("auth-param name"));
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "www_authenticate_challenge_syntax",
        ]);
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    #[test]
    fn message_and_id() {
        let rule = WwwAuthenticateChallengeSyntax;
        assert_eq!(rule.id(), "www_authenticate_challenge_syntax");
        assert!(rule.needs_response());
    }

    #[test]
    fn needs_a_response() {
        let rule = WwwAuthenticateChallengeSyntax;
        assert!(rule.needs_response());
    }

    /// **No defect ends the reading of a `#challenge` list.** The member walk
    /// returned at the first `auth-param` that failed the production, the
    /// held-back readings waited for a clean challenge, and a defect of the
    /// list itself -- an empty member, a parameter before any scheme -- ended
    /// the reading of every challenge after it, though § 5.6.1.2 has a
    /// recipient ignore the empty member and the challenges around it are
    /// still challenges. Each row carries two defects and draws both, in the
    /// order written; the list's own come first. The last two rows are the
    /// controls: two empty members are one finding, since its sentence names
    /// none, and a conforming pair draws nothing.
    #[rstest]
    #[case("Basic realm=a b, charset=", &["auth_param_value_character_forbidden", "auth_param_value_empty"])]
    #[case("Basic charset=, realm=a b", &["auth_param_value_empty", "auth_param_value_character_forbidden"])]
    #[case("Basic realm=\"a\", realm=\"b\", x=a b", &["auth_param_value_character_forbidden", "challenge_parameter_duplicated"])]
    #[case("Basic realm=foo, x=", &["auth_param_value_empty", "auth_param_realm_quoting_invalid"])]
    #[case("Basic x = \"1\", y=", &["auth_param_value_empty", "bws_forbidden"])]
    #[case("Basic realm=\"a\", , Bearer error=", &["challenge_member_empty", "auth_param_value_empty"])]
    #[case("realm=\"x\", Basic charset=", &["challenge_scheme_missing", "auth_param_value_empty"])]
    #[case("Basic, realm=\"x\", Bearer charset=", &["challenge_scheme_missing", "auth_param_value_empty"])]
    #[case("Basic , realm=\"x\", Bearer charset=", &["challenge_member_empty", "auth_param_value_empty"])]
    #[case("Basic realm=\"a\", , , Bearer", &["challenge_member_empty"])]
    #[case("Basic realm=\"a\", charset=\"UTF-8\", Bearer realm=\"b\"", &[])]
    fn every_defect_in_a_challenge_list_is_reported(
        #[case] value: &str,
        #[case] expected: &[&str],
    ) {
        let all = crate::test_helpers::run_rule_all(
            &WwwAuthenticateChallengeSyntax,
            &crate::test_helpers::make_test_transaction_with_response(
                401,
                &[("www-authenticate", value)],
            ),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "www_authenticate_challenge_syntax",
            ]),
        );
        let ids: Vec<&str> = all.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, expected, "{value:?}");
    }

    /// A scheme followed by a comma took no parameters, so the one after the
    /// comma is in no challenge. The grouping joined it to the scheme and read
    /// `Basic,` as one, so this drew `auth_scheme_character_forbidden` for a
    /// comma no scheme was written with; the repair is a space, and the
    /// sentence says where.
    #[test]
    fn a_parameter_after_a_scheme_written_alone_is_in_no_challenge() {
        let all = crate::test_helpers::run_rule_all(
            &WwwAuthenticateChallengeSyntax,
            &crate::test_helpers::make_test_transaction_with_response(
                401,
                &[("www-authenticate", "Basic, realm=\"x\", charset=\"UTF-8\"")],
            ),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "www_authenticate_challenge_syntax",
            ]),
        );
        let found: Vec<(&str, &str)> = all
            .iter()
            .map(|v| (v.violation.as_str(), v.message.as_str()))
            .collect();
        assert_eq!(
            found,
            [(
                "challenge_scheme_missing",
                "WWW-Authenticate writes the scheme 'Basic' alone and then ', realm=\"x\"': a challenge's parameters follow its scheme after a space, and after a comma they belong to no challenge -- 'Basic realm=\"x\"' gives them to it"
            )]
        );
    }

    /// Two findings of one id in one challenge have to say which member each
    /// is about, and the character sentences named none: both of these read
    /// "Invalid character ' ' in WWW-Authenticate auth-param value".
    #[test]
    fn two_character_findings_name_their_own_parameters() {
        let all = crate::test_helpers::run_rule_all(
            &WwwAuthenticateChallengeSyntax,
            &crate::test_helpers::make_test_transaction_with_response(
                401,
                &[("www-authenticate", "Basic realm=a b, charset=u tf")],
            ),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "www_authenticate_challenge_syntax",
            ]),
        );
        let messages: Vec<&str> = all.iter().map(|v| v.message.as_str()).collect();
        assert_eq!(
            messages,
            [
                "Invalid character ' ' in WWW-Authenticate auth-param value 'a b' for 'realm': a value written without quotes is a token, which admits no ' '; the quoted-string form admits it: write realm=\"a b\"",
                "Invalid character ' ' in WWW-Authenticate auth-param value 'u tf' for 'charset': a value written without quotes is a token, which admits no ' '; the quoted-string form admits it: write charset=\"u tf\"",
            ]
        );
    }

    /// A token value whose space is followed by another `name=`: quoting it
    /// alone would fold the second parameter into the first value, so the
    /// sentence names the comma too. Where nothing after the space is shaped
    /// like a parameter, quoting is the one repair.
    #[rstest]
    #[case::second_param(
        "Basic realm=r charset=UTF-8",
        "; what follows the space reads as a second auth-param, 'charset=UTF-8', with no comma before it: write realm=r, charset=UTF-8, or realm=\"r charset=UTF-8\" if the space belongs to the value"
    )]
    #[case::second_param_quoted(
        "Basic unknown_token=foobar realm=\"test_realm\"",
        "with no comma before it: write unknown_token=foobar, realm="
    )]
    #[case::words(
        "Basic realm=My Realm",
        "; the quoted-string form admits it: write realm=\"My Realm\""
    )]
    #[case::equals_not_after_a_token(
        "Basic realm=a b@c=d",
        "; the quoted-string form admits it: write realm=\"a b@c=d\""
    )]
    fn a_space_before_a_second_parameter_names_the_comma(#[case] value: &str, #[case] tail: &str) {
        // `tail` is a part of the sentence the case must contain.
        let all = crate::test_helpers::run_rule_all(
            &WwwAuthenticateChallengeSyntax,
            &crate::test_helpers::make_test_transaction_with_response(
                401,
                &[("www-authenticate", value)],
            ),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "www_authenticate_challenge_syntax",
            ]),
        );
        let found: Vec<_> = all
            .iter()
            .filter(|v| v.violation == "auth_param_value_character_forbidden")
            .collect();
        assert_eq!(found.len(), 1, "{value}: {all:?}");
        assert!(
            found[0].message.contains(tail),
            "{value}: {}",
            found[0].message
        );
    }
}
