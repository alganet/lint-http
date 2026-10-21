// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::comment::{
    COMMENT_CHARACTER_FORBIDDEN, COMMENT_DELIMITER_MISSING, RFC_9110_5_6_5,
};
use crate::violations::product::{
    product_defect, PRODUCT_MISSING, PRODUCT_SEPARATOR_MISSING, RFC_9110_5_6_3, RFC_9110_A,
};
use crate::violations::quoted_pair::QUOTED_PAIR_MALFORMED;
use crate::violations::quoted_string::RFC_9110_5_6_4;
use crate::violations::token::{
    RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN, TOKEN_EMPTY, TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::ViolationDef;

/// Both halves of a `product` are a `token`, and that is all this rule borrows.
///
/// `product = token [ "/" product-version ]` with `product-version = token`, so
/// a name and a version are one production at two positions — the same shape
/// `Upgrade`'s `protocol-name` and `protocol-version` have — and the mirror
/// rule on the other field answers with the same ids.
///
/// The comment the repetition admits is § 5.6.5's construct, borrowed the same
/// way: an unterminated one and an octet `ctext` refuses are the comment's, and
/// the escape inside it is `quoted-pair`'s, which a `quoted-string` reads too.
///
/// **The assembly is the [`product`](crate::violations::product) subject's**,
/// and it is what the borrowed productions cannot answer: a value that opens
/// with a comment, an empty value, two elements with no `RWS` between them.
/// One reader measures all of it, and the mapping it feeds is total — which is
/// what a converted reader is supposed to reach.
static DECLARED: &[&ViolationDef] = &[
    &TOKEN_EMPTY,
    &TOKEN_CHARACTER_FORBIDDEN,
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &COMMENT_DELIMITER_MISSING,
    &COMMENT_CHARACTER_FORBIDDEN,
    &QUOTED_PAIR_MALFORMED,
    &PRODUCT_MISSING,
    &PRODUCT_SEPARATOR_MISSING,
];

pub struct ServerHeaderProductValid;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_10_2_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("10.2.4"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.4",
    note: "`Server = product *( RWS ( product / comment ) )`; the section defines the field and defers the product syntax itself to Section 10.1.5",
};
const RFC_9110_10_1_5: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("10.1.5"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-10.1.5",
    note: "`product = token [\"/\" product-version]` and `product-version = token`, defined once under `User-Agent` and shared by `Server`",
};

impl RuleMeta for ServerHeaderProductValid {
    fn id(&self) -> &'static str {
        "server_header_product_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Validate a `Server` response header against `Server = product *( RWS ( product / comment ) )`. Each product is a `token` with an optional `/`-separated version token; parenthesized comments may nest and may hold a `quoted-pair`, but a comment can only follow a product, so a value that opens with one — or holds nothing else — does not match the grammar. Required whitespace between elements is enforced, and `obs-text` is accepted inside a comment, where `ctext` allows it, and nowhere else."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_10_2_4,
            RFC_9110_10_1_5,
            RFC_9110_5_6_5,
            RFC_9110_5_6_2,
            RFC_9110_5_6_4,
            RFC_9110_A,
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
                snippet: "HTTP/1.1 200 OK\nServer: nginx/1.18.0",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("the example RFC 9110 prints for the field"),
                snippet: "HTTP/1.1 200 OK\nServer: CERN/3.0 libwww/2.17",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("a comment following a product"),
                snippet: "HTTP/1.1 200 OK\nServer: Apache/2.4.41 (Ubuntu)",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("no leading product identifier"),
                snippet: "HTTP/1.1 200 OK\nServer: /1.0",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a comment before the first product"),
                snippet: "HTTP/1.1 200 OK\nServer: (Ubuntu) Apache/2.4.41",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("illegal character in the product token"),
                snippet: "HTTP/1.1 200 OK\nServer: Bad@Srv/1.0",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("illegal character in the product version"),
                snippet: "HTTP/1.1 200 OK\nServer: Srv/1@0",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("unterminated comment"),
                snippet: "HTTP/1.1 200 OK\nServer: Bad (unbalanced comment",
            },
        ]
    }
}

impl Rule for ServerHeaderProductValid {
    fn needs_response(&self) -> bool {
        // `Server` is defined for responses only, so a request carrying one is
        // not this rule's subject -- there is no sentence giving the field a
        // meaning in that direction to measure the value against.
        // cite(RFC 9110 § 10.2.4): "An origin server MAY generate a Server header field in its responses."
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
        let finding = || -> Option<Violation> {
            let resp = tx.response.as_ref()?;

            // The response trailer section is deliberately not walked. §10.2.4
            // permits `Server` in a response and says nothing about trailers, which
            // makes a `Server` trailer a violation of the sentence below rather than
            // a value for this rule to grammar-check; the trailer rules own it.
            // cite(RFC 9110 § 6.5.1): "A sender MUST NOT generate a trailer field unless the sender knows the corresponding header field name's definition permits the field to be sent in trailers."
            //
            // Each field line is parsed on its own, and deliberately not joined
            // first. No alternative of `Server` is a comma-separated list, so the
            // recombination the note in §5.5 assumes does not apply here and the
            // comma a recipient would insert is not a `tchar` -- joining would turn
            // a second field line into a grammar finding, which blames the wrong
            // sentence. The second line is a violation of §5.3 as a whole message,
            // which `singleton_fields_not_repeated` owns and reports.
            // cite(RFC 9110 § 5.3): "a sender MUST NOT generate multiple field lines with the same name in a message (whether in the headers or trailers)"
            for hv in resp.headers.get_all("server").iter() {
                // The raw octets, not `to_str()`: `ctext` admits `obs-text`, so a
                // conforming `Server` value is not always visible US-ASCII and the
                // decode would reject the field before the grammar could accept it.
                // cite(RFC 9110 § 5.5): "A recipient SHOULD treat other allowed octets in field content (i.e., obs-text) as opaque data."
                if let Err(defect) = crate::helpers::product::check_product_list(hv.as_bytes()) {
                    // The value is quoted back. `check_product_list` names the
                    // part of the production that failed and not the octets it
                    // failed on, so the finding without it says a `Server`
                    // somewhere in the capture is malformed and leaves the
                    // reader to find which -- and a value read as raw octets is
                    // exactly the one a reader cannot reconstruct by guessing.
                    let message = format!(
                        "Invalid Server header '{}': {}",
                        crate::helpers::shown::shown_in_finding(&String::from_utf8_lossy(
                            hv.as_bytes()
                        )),
                        defect.sentence(hv.as_bytes())
                    );
                    return Some(ctx.report_with(product_defect(defect), message));
                }
            }

            None
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ServerHeaderProductValid;

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;
    use rstest::rstest;

    /// One production at two positions of one member, and two fields reading
    /// it: `we@bsocket`-shaped defects in a product name and in a product
    /// version draw the same id, and so does the same value in a `User-Agent`.
    /// The last three rows are the assembly, which is the `product` subject's:
    /// a value that opens with a comment, two elements with no whitespace
    /// between them, and an octet after a comment that closed — the last of
    /// which the reader used to file *inside* the comment.
    ///
    /// **And every row is checked for naming the value it refused.** The defect
    /// names the part of the production that failed, never the octets it failed
    /// on, so a finding without the value says only that some `Server` in the
    /// capture is malformed — and this is a field read as raw octets precisely
    /// because a conforming value need not be visible US-ASCII, which is the
    /// case a reader has no hope of reconstructing by guessing.
    #[rstest]
    #[case("Bad@Srv/1.0", "token_character_forbidden")]
    #[case("Srv/1@0", "token_character_forbidden")]
    #[case("Srv/", "token_empty")]
    #[case("Srv/ 1.0", "token_empty")]
    #[case("Srv/{1.0", "token_character_forbidden")]
    #[case("Srv//1.0", "token_character_forbidden")]
    #[case("(Apache)", "product_missing")]
    #[case("/1.0", "product_missing")]
    // An octet no `tchar` admits, written where a product's name begins, is
    // that name's character -- the reading one position later gives it -- and
    // not a product or a token that was never written.
    #[case("{Srv/1.0", "token_character_forbidden")]
    #[case("Srv/1.0 {Mod/2", "token_character_forbidden")]
    #[case("Srv/1.0 /2", "token_empty")]
    #[case("nginx/1.0(Ubuntu)", "product_separator_missing")]
    #[case("nginx/1.0 (Ubuntu)@", "product_separator_missing")]
    // The shape servers actually ship it in: a comment closed up against the
    // product with no `RWS` between them.
    #[case("Jetty(12.1.12)", "product_separator_missing")]
    fn both_halves_of_a_product_are_one_token(#[case] value: &str, #[case] id: &str) {
        for (rule, field) in [
            (
                &ServerHeaderProductValid as &dyn crate::rules::Rule,
                "server",
            ),
            (
                &super::super::user_agent_token_valid::UserAgentTokenValid,
                "user-agent",
            ),
        ] {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
            let headers = crate::test_helpers::make_headers_from_pairs(&[(field, value)]);
            if field == "server" {
                tx.response.as_mut().expect("a response").headers = headers;
            } else {
                tx.request.headers = headers;
            }
            let found = crate::test_helpers::run_rule(
                rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
            )
            .expect("a finding");
            assert_eq!(found.violation, id, "{field}: {value}");
            assert!(
                found.message.contains(value),
                "{field} finding names no value: {}",
                found.message
            );
        }
    }

    #[rstest]
    #[case(Some("nginx/1.18.0"), false)]
    #[case(Some("nginx"), false)]
    #[case(Some("Apache/2.4.41 (Ubuntu)"), false)]
    #[case(Some("MySrv/1.0 Another/2.0"), false)]
    #[case(Some("CERN/3.0 libwww/2.17"), false)]
    #[case(Some("/1.0"), true)]
    #[case(Some("Bad@Srv/1.0"), true)]
    #[case(Some("Srv/1@0"), true)]
    #[case(Some("Srv//1.0"), true)]
    #[case(Some("nginx/1.18.0(Ubuntu)"), true)]
    #[case(None, false)]
    fn check_server_header_response(
        #[case] server: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = ServerHeaderProductValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "server_header_product_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        let mut resp = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        if let Some(v) = server {
            resp.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&[("server", v)]);
        }
        tx.response = resp.response;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(v.is_some());
        } else {
            assert!(v.is_none());
        }
        Ok(())
    }

    #[test]
    fn multiple_server_fields_checked() -> anyhow::Result<()> {
        let rule = ServerHeaderProductValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "server_header_product_valid",
        ]);

        let mut hm = crate::test_helpers::make_headers_from_pairs(&[("server", "nginx/1.18.0")]);
        hm.append("server", HeaderValue::from_static("Bad@Srv/1.0"));
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        Ok(())
    }

    /// `obs-text` is `ctext`, so the same octet is a conforming comment
    /// character and a non-`tchar` outside one. The rule reads the raw octets
    /// precisely so the two cases can be told apart.
    #[rstest]
    #[case(b"\xff".as_slice(), true)]
    #[case(b"Apache (U\xdcnix)".as_slice(), false)]
    #[case(b"Apac\xdche".as_slice(), true)]
    fn obs_text_is_judged_by_where_it_sits(
        #[case] value: &[u8],
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = ServerHeaderProductValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "server_header_product_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = crate::test_helpers::make_headers_from_pairs(&[]);
        hm.insert("server", HeaderValue::from_bytes(value).unwrap());
        tx.response.as_mut().unwrap().headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(v.is_some(), expect_violation, "{value:?} -> {v:?}");
        Ok(())
    }

    #[test]
    fn unterminated_comment_reports_violation() -> anyhow::Result<()> {
        let rule = ServerHeaderProductValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "server_header_product_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("server", "Bad (unbalanced")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        Ok(())
    }

    #[test]
    fn server_only_comments_is_reported() -> anyhow::Result<()> {
        let rule = ServerHeaderProductValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "server_header_product_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("server", "(Apache)")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        Ok(())
    }

    /// A comment is only reachable through the repetition that follows the
    /// first product, so a leading one is a grammar violation however
    /// product-like the rest of the value looks. The rule used to strip
    /// comments before parsing and so could not see the difference.
    #[test]
    fn comment_before_the_first_product_is_reported() -> anyhow::Result<()> {
        let rule = ServerHeaderProductValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "server_header_product_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("server", "(test) nginx/1.18.0")]);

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
            .contains("does not begin with a product identifier"));
        Ok(())
    }

    /// A comment may follow a product, and may nest.
    #[test]
    fn nested_comment_after_a_product_is_accepted() -> anyhow::Result<()> {
        let rule = ServerHeaderProductValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "server_header_product_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[(
            "server",
            "Apache/2.4.41 (Ubuntu (LTS)) mod_x/1.0",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none(), "{v:?}");
        Ok(())
    }

    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = ServerHeaderProductValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "server_header_product_valid",
        ]);

        let mut saw_a_finding = false;
        for ex in rule.examples() {
            let pairs: Vec<(&str, &str)> = ex
                .snippet
                .lines()
                .skip(1)
                .filter(|l| !l.trim().is_empty())
                .map(|l| {
                    l.split_once(": ")
                        .unwrap_or_else(|| panic!("not a header line: {l:?}"))
                })
                .collect();

            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&pairs);
            let found = crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            );

            match ex.compliance {
                Compliance::Compliant => assert!(
                    found.is_none(),
                    "rule rejects its Compliant example {:?}: {found:?}",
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
        assert!(saw_a_finding, "the guard never produced a finding");
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "server_header_product_valid");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
