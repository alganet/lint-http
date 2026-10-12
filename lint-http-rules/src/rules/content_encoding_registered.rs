// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::content_coding::{
    CONTENT_CODING_IDENTITY_FORBIDDEN, CONTENT_CODING_UNREGISTERED,
    CONTENT_CODING_WILDCARD_FORBIDDEN, RFC_9110_12_5_3, RFC_9110_8_4, RFC_9110_8_4_1,
};
use crate::violations::token::{
    token_character, RFC_9110_5_6_2, TOKEN_CHARACTER_FORBIDDEN,
    TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
};
use crate::violations::ViolationDef;

pub struct ContentEncodingRegistered;

/// `content-coding = token`, and the two defects a `token` has.
///
/// RFC 9110 § 8.4.1 writes the production and adds no character to it, so an
/// octet outside `tchar` in a coding name is the same defect it is in a field
/// name, a method or a subtype. The rule reads two fields with it —
/// `Content-Encoding` and `Accept-Encoding` — and the mirror rule reads
/// `Transfer-Encoding` and `TE` off the same production.
///
/// **This rule owns the coding vocabulary, so a `Content-Encoding` member's
/// `token` is read here and nowhere else**, on both sides of the exchange:
/// `content_encoding_and_type_consistent` read the same members for the same
/// defects and reported them under the same ids, so one coding name
/// written wrong was one defect stated twice. An `Accept-Encoding` member is
/// the other way round: `accept_encoding_parameter_valid` reads that field's
/// grammar, weights and all, and a member it refuses is passed over here.
///
/// What stays is everything the rule is named for: a coding the operator's list
/// does not hold, and `identity` written where it is reserved away. Both are
/// about which names exist rather than about how one is spelled, and the second
/// is a SHOULD NOT that has no business sharing a level with a mangled octet.
static DECLARED: &[&ViolationDef] = &[
    &TOKEN_WHITESPACE_OR_CONTROL_FORBIDDEN,
    &TOKEN_CHARACTER_FORBIDDEN,
    &CONTENT_CODING_WILDCARD_FORBIDDEN,
    &CONTENT_CODING_IDENTITY_FORBIDDEN,
    &CONTENT_CODING_UNREGISTERED,
];

/// The registry this rule is named after, and the only reference here the
/// catalogue does not hold: the three RFC 9110 sections a finding cites live
/// on the `content_coding` defects. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const IANA_HTTP_PARAMETERS: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "IANA HTTP Parameters",
    section: None,
    url: "https://www.iana.org/assignments/http-parameters/http-parameters.xhtml#content-coding",
    note: "The registry this rule is named after but does not read; the configured `allowed` array stands in for it",
};

impl RuleMeta for ContentEncodingRegistered {
    fn id(&self) -> &'static str {
        "content_encoding_registered"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
allowed = ["aes128gcm", "br", "compress", "dcb", "dcz", "deflate", "exi", "gzip", "identity", "pack200-gzip", "x-compress", "x-gzip", "zstd"]
"#
    }

    fn prepare(&self, cfg: &crate::config::Config) -> anyhow::Result<crate::rules::ResolvedRule> {
        let allowed = crate::helpers::rule_config::parse_lowercased_list(
            cfg,
            self.id(),
            "allowed",
            "acceptable content-coding tokens",
            "['gzip','br','deflate']",
        )?;
        // The two standard keys, **after** this rule's own options, so a config
        // naming a bad option still fails on that option.
        crate::rules::validate_rule_table(cfg, self.id())?;
        Ok(crate::rules::ResolvedRule {
            state: Box::new(crate::helpers::rule_config::AllowedList { allowed }),
        })
    }

    fn description(&self) -> &'static str {
        "Validate `Content-Encoding` and `Accept-Encoding` header values: each content-coding must appear in the `allowed` array you configure, and in `Content-Encoding`, on a request or a response, it must be a `token`. A malformed `Accept-Encoding` member is `accept_encoding_parameter_valid`'s finding, and this rule reads past it.\n\n**It does not consult the IANA registry**, despite the rule's name. RFC 9110 says content codings *ought to* be registered, which is the motivation, but a coding is recognised here exactly when your `allowed` array covers it. Comparisons are case-insensitive.\n\nThe two headers do not share a vocabulary. `Accept-Encoding` additionally admits `*` (matching any coding not listed) and `identity` (meaning no encoding); both are preference vocabulary and neither is a content-coding, so in `Content-Encoding` they are flagged — `identity` explicitly so, since RFC 9110 §8.4 reserves it for its Accept-Encoding role and says it SHOULD NOT be included.\n\n**Both fields are read as octets and over the whole field section.** A coding name holding an octet outside visible US-ASCII is not a `token` and is reported as that; the reader this replaces refused such a value outright, so the field went unread and unreported. It also took only the first field line, where `#content-coding` makes every line of a section one list.\n\n**An empty list element is not reported here.** §5.6.1.1 forbids a sender to generate one, and it is the list's defect rather than a coding's: `content_encoding_and_type_consistent` reports it in `Content-Encoding` and `accept_encoding_parameter_valid` in `Accept-Encoding`."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9110_8_4,
            RFC_9110_8_4_1,
            RFC_9110_12_5_3,
            IANA_HTTP_PARAMETERS,
            RFC_9110_5_6_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **Two fields, one vocabulary, two writers each way.** A `Content-Encoding`
    /// states what its sender applied to the content it sent, and either peer
    /// may send content; the request's `Accept-Encoding` states what the client
    /// will take. Whichever peer wrote the field is the one a finding is about.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "Content-Encoding: gzip\nContent-Encoding: gzip, br\nAccept-Encoding: gzip;q=0.8, br;q=1.0\nAccept-Encoding: *",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "Content-Encoding: x-custom\nAccept-Encoding: x-custom;q=0.5\nContent-Encoding: g@zip  # '@' is no `tchar`",
            },
        ]
    }
}

impl Rule for ContentEncodingRegistered {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each section is read on its own and the finding it yields is kept. The
        // coding a response applied to its content and the codings a request
        // said it would accept are two peers' values, and an unlisted name in
        // each is two defects. Within a section the first unlisted coding is
        // still the one reported.
        let mut out = Vec::new();
        {
            let config: &crate::helpers::rule_config::AllowedList = ctx.state();
            // Helper to check a single header value against allowed list
            // `is_accept` distinguishes the two grammars. They are not the same vocabulary:
            // Content-Encoding is a list of plain content-codings, while Accept-Encoding
            // adds two alternatives of its own, and letting those leak into
            // Content-Encoding is what this parameter exists to prevent.
            // cite(RFC 9110 § 8.4): "Content-Encoding = #content-coding"
            // cite(RFC 9110 § 12.5.3): "codings = content-coding / "identity" / "*""
            let check_value = |hdr_name: &str,
                               val: &str,
                               allowed: &Vec<String>,
                               is_accept: bool,
                               party: crate::lint::Party|
             -> Vec<Violation> {
                // One finding per member. `#content-coding` names one coding per
                // position -- in `Content-Encoding` one transformation that was
                // applied, in `Accept-Encoding` one the sender will take -- so a
                // value naming two the recipient cannot act on is two names to
                // correct, and a walk that returned at the first named one.
                let mut found = Vec::new();
                for part in crate::helpers::list::list_members(val) {
                    // `Accept-Encoding = #( codings [ weight ] )`, so a member there
                    // is cut at its `;` and the weight is that field's grammar.
                    // `Content-Encoding = #content-coding` gives a member nothing
                    // after the name, so the whole member is the name: `gzip;q=1`
                    // is a coding no `tchar` admits, where cutting it read `gzip`
                    // and reported nothing. `OWS` is all the trim may take:
                    // `str::trim` also took %xA0 and %x85, so a member that was one
                    // of them asked about a coding ''.
                    let token = if is_accept {
                        crate::helpers::headers::trim_ows(part.split(';').next().unwrap())
                    } else {
                        crate::helpers::headers::trim_ows(part)
                    };
                    // An `Accept-Encoding` member whose coding is no `token` is
                    // that field's grammar, and `accept_encoding_parameter_valid`
                    // reads it with the weight beside it. Asking it against the
                    // list as well called a missing name an unlisted one:
                    // `;q=0.5` drew "Unrecognized content-coding ''".
                    if is_accept
                        && (token.is_empty()
                            || crate::helpers::token::find_invalid_token_char(token).is_some())
                    {
                        continue;
                    }
                    if token == "*" {
                        // A wildcard is a preference, so it means something only where
                        // preferences are expressed. In Content-Encoding there is
                        // nothing for it to match: that field states what was actually
                        // applied.
                        if is_accept {
                            continue;
                        }
                        found.push(ctx.by(party).report_with(&CONTENT_CODING_WILDCARD_FORBIDDEN, format!(
                                    "'*' is not a content-coding and is only meaningful in Accept-Encoding, not in {}",
                                    hdr_name
                                )));
                        continue;
                    }
                    // `identity` is likewise Accept-Encoding vocabulary — the way to say
                    // "no encoding". Naming it in Content-Encoding claims a transformation
                    // that by definition does nothing, so the spec reserves it away.
                    if !is_accept && token.eq_ignore_ascii_case("identity") {
                        found.push(ctx.by(party).report_with(&CONTENT_CODING_IDENTITY_FORBIDDEN, format!(
                                    "'identity' is reserved for Accept-Encoding and SHOULD NOT be sent in {}",
                                    hdr_name
                                )));
                        continue;
                    }
                    // cite(RFC 9110 § 8.4.1): "content-coding = token"
                    if let Some(c) = crate::helpers::token::find_invalid_token_char(token) {
                        // `content-coding = token` adds nothing to the
                        // production, so which of the two ids the octet draws is
                        // `token`'s question and not this field's. Rendered for
                        // the reason its neighbour renders it: the value is read
                        // as octets and an `obs-text` byte is named, not shown.
                        found.push(ctx.by(party).report_with(
                            token_character(c),
                            format!(
                                "Invalid token {} in member '{}' of the {} header",
                                crate::helpers::shown::describe_char(c),
                                crate::helpers::shown::shown_in_finding(token),
                                hdr_name
                            ),
                        ));
                        continue;
                    }
                    // Folded to lowercase because the codings are case-insensitive. As
                    // in the media-type sibling, "registered" here means "in the
                    // operator's list": nothing consults the registry the rule is named
                    // after, and the sentence below is an "ought to" in any case.
                    if !allowed.contains(&token.to_ascii_lowercase()) {
                        found.push(ctx.by(party).report_with(
                            &CONTENT_CODING_UNREGISTERED,
                            format!(
                                "Unrecognized content-coding '{}' in {} header",
                                token, hdr_name
                            ),
                        ));
                        continue;
                    }
                }
                found
            };

            // **The empty list element is not reported here.** It is the list's
            // defect and not a coding's: `content_encoding_and_type_consistent`
            // reports it in `Content-Encoding`, and
            // `accept_encoding_parameter_valid` in `Accept-Encoding`.
            // cite(RFC 9110 § 5.6.1.1): "In any production that uses the list construct, a sender MUST NOT generate empty list elements."

            // Both fields are read as octets and over the whole section. The
            // reader this replaces took the first field line and refused every
            // value outside visible US-ASCII, so a coding name holding an
            // `obs-text` byte was not reported at all -- the field simply
            // stopped existing for this rule -- and a second field line was
            // never looked at, though `#content-coding` makes the lines one
            // list.
            //
            // `Content-Encoding` on both sides: a request that encloses content
            // states its codings in the same field, under the same vocabulary,
            // and `identity` names no coding applied to it any more than to a
            // response's.
            // cite(RFC 9110 § 8.4): "The "Content-Encoding" header field indicates what content codings have been applied to the representation, beyond those inherent in the media type, and thus what decoding mechanisms have to be applied in order to obtain data in the media type referenced by the Content-Type header field."
            let request = Some((&tx.request.headers, crate::lint::Party::Client));
            let response = tx
                .response
                .as_ref()
                .map(|resp| (&resp.headers, crate::lint::Party::Server));
            for (headers, party) in [request, response].into_iter().flatten() {
                if let Some(val) = crate::helpers::headers::combined_field_value_as_written(
                    headers,
                    "content-encoding",
                ) {
                    out.extend(check_value(
                        "Content-Encoding",
                        &val,
                        &config.allowed,
                        false,
                        party,
                    ));
                }
            }

            // Check request Accept-Encoding
            if let Some(val) = crate::helpers::headers::combined_field_value_as_written(
                &tx.request.headers,
                "accept-encoding",
            ) {
                out.extend(check_value(
                    "Accept-Encoding",
                    &val,
                    &config.allowed,
                    true,
                    crate::lint::Party::Client,
                ));
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ContentEncodingRegistered;

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;
    use rstest::rstest;

    /// **Every coding the response named is answered.** `#content-coding` names
    /// one coding per position, so a value naming two the recipient cannot act
    /// on is two names to correct — and a walk that returned at the first named
    /// one.
    #[test]
    fn every_defective_coding_is_reported() {
        let rule = ContentEncodingRegistered;
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_encoding_registered",
        ]);
        cfg.rules
            .get_mut("content_encoding_registered")
            .expect("the rule's section")
            .as_table_mut()
            .expect("a table")
            .insert(
                "allowed".into(),
                toml::Value::Array(vec![toml::Value::String("gzip".into())]),
            );
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("content-encoding", "identity, notacoding, *")],
        );
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert!(
            ids.contains(&"content_coding_identity_forbidden"),
            "{ids:?}"
        );
        assert!(ids.contains(&"content_coding_unregistered"), "{ids:?}");
        assert!(
            ids.contains(&"content_coding_wildcard_forbidden"),
            "{ids:?}"
        );
    }

    /// `Content-Encoding = #content-coding` puts nothing after a coding's name,
    /// so `gzip;q=1` there is one name no `tchar` admits, on either side; the
    /// rule cut the member at its `;` and read `gzip`. In `Accept-Encoding` the
    /// same text is a coding and its weight, and draws nothing.
    #[rstest]
    #[case::response_coding("content-encoding", false, "gzip;q=1", &["token_character_forbidden"])]
    #[case::request_coding("content-encoding", true, "gzip;q=1", &["token_character_forbidden"])]
    #[case::no_name_before_it("content-encoding", false, ";q=1", &["token_character_forbidden"])]
    #[case::a_weight("accept-encoding", true, "gzip;q=1", &[])]
    fn a_parameter_is_no_part_of_a_content_coding(
        #[case] field: &str,
        #[case] on_request: bool,
        #[case] value: &str,
        #[case] ids: &[&str],
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let section = crate::test_helpers::make_headers_from_pairs(&[(field, value)]);
        if on_request {
            tx.request.headers = section;
        } else {
            tx.response.as_mut().unwrap().headers = section;
        }
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &ContentEncodingRegistered,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &make_cfg(),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, ids, "{field}: {value}");
    }

    fn make_cfg() -> crate::config::Config {
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "content_encoding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![
                        toml::Value::String("gzip".into()),
                        toml::Value::String("br".into()),
                        toml::Value::String("deflate".into()),
                        toml::Value::String("zstd".into()),
                    ]),
                );
                t
            }),
        );
        cfg
    }

    /// A coding name is a `token` and nothing more, and four fields over two
    /// documents say so with one id.
    ///
    /// `Content-Encoding` and `Accept-Encoding` are read here,
    /// `Transfer-Encoding` and `TE` by the mirror rule out of a body that
    /// shares no line with this one, and `content-coding = token` /
    /// `transfer-coding = token …` are the whole of what either field adds. The
    /// split inside the pair is the token's too: a control octet is something
    /// that happened to the value, a `<` is a sender that meant it.
    #[test]
    fn a_coding_name_is_a_token_in_all_four_fields() {
        let content_encoding = |value: &str| {
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
            tx.response.as_mut().expect("a response").headers =
                crate::test_helpers::make_headers_from_pairs(&[("content-encoding", value)]);
            crate::test_helpers::run_rule(
                &ContentEncodingRegistered,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &make_cfg(),
            )
            .expect("a finding")
            .violation
        };
        assert_eq!(content_encoding("gz<ip"), "token_character_forbidden");
        // A `HeaderValue` refuses DEL outright, so the invisible half of the
        // pair is reached here by the octet that *is* admitted and is still no
        // `tchar`: the SP inside a member, left there after the list's `OWS`
        // has been trimmed off both ends.
        assert_eq!(
            content_encoding("gz ip"),
            "token_whitespace_or_control_forbidden"
        );

        let transfer_encoding = |value: &str| {
            let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
                "transfer_coding_registered",
            ]);
            let table = cfg
                .rules
                .get_mut("transfer_coding_registered")
                .expect("the rule's section")
                .as_table_mut()
                .expect("a table");
            table.insert(
                "allowed".into(),
                toml::Value::Array(vec![toml::Value::String("chunked".into())]),
            );
            let mut tx = crate::test_helpers::make_test_transaction();
            tx.request.headers =
                crate::test_helpers::make_headers_from_pairs(&[("transfer-encoding", value)]);
            crate::test_helpers::run_rule(
                &crate::rules::transfer_coding_registered::TransferCodingRegistered,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            )
            .expect("a finding")
            .violation
        };
        assert_eq!(transfer_encoding("chu<nked"), "token_character_forbidden");
        assert_eq!(
            transfer_encoding("chu nked"),
            "token_whitespace_or_control_forbidden"
        );
        // The floor is the mirror rule's alone: a `Content-Encoding` member
        // with no name reaches the registry check, where the finding is that
        // nothing is registered under that name.
        assert_eq!(transfer_encoding(";ext=1"), "token_empty");
    }

    #[rstest]
    #[case(Some("gzip"), false)]
    #[case(Some("br"), false)]
    #[case(Some("gZiP"), false)]
    #[case(Some("x-custom"), true)]
    #[case(Some("gzip, x-custom"), true)]
    #[case(Some("gzip;q=0.8"), true)]
    // `*` and `identity` belong to Accept-Encoding, not Content-Encoding.
    #[case(Some("*"), true)]
    #[case(Some("identity"), true)]
    #[case(Some("gzip, identity"), true)]
    #[case(None, false)]
    fn check_response_cases(
        #[case] ce: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = ContentEncodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        if let Some(v) = ce {
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&[("content-encoding", v)]);
        }

        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(violation.is_some());
        } else {
            assert!(violation.is_none());
        }
        Ok(())
    }

    #[rstest]
    #[case(Some("gzip"), false)]
    #[case(Some("br;q=1.0"), false)]
    #[case(Some("x-custom;q=0.1"), true)]
    #[case(Some("*, gzip"), false)]
    #[case(Some("x!bad"), true)]
    #[case(None, false)]
    fn check_request_cases(
        #[case] ae: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = ContentEncodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction();
        if let Some(v) = ae {
            tx.request.headers =
                crate::test_helpers::make_headers_from_pairs(&[("accept-encoding", v)]);
        }

        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(violation.is_some());
        } else {
            assert!(violation.is_none());
        }
        Ok(())
    }

    #[test]
    fn config_parse_allows_custom_list() -> anyhow::Result<()> {
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_encoding_registered",
        ]);
        cfg.rules.insert(
            "content_encoding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::String("x-custom".into())]),
                );
                t
            }),
        );

        let parsed = ContentEncodingRegistered.prepare(&cfg)?;
        let parsed: &crate::helpers::rule_config::AllowedList =
            parsed.state.downcast_ref().expect("allowed list state");
        assert_eq!(parsed.allowed, vec!["x-custom".to_string()]);
        Ok(())
    }

    #[test]
    fn parse_config_rejects_empty_allowed_array() {
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_encoding_registered",
        ]);
        cfg.rules.insert(
            "content_encoding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert("allowed".into(), toml::Value::Array(vec![]));
                t
            }),
        );

        let res = ContentEncodingRegistered.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn parse_config_rejects_non_string_allowed_item() {
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_encoding_registered",
        ]);
        cfg.rules.insert(
            "content_encoding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::Integer(1)]),
                );
                t
            }),
        );

        let res = ContentEncodingRegistered.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn parse_config_requires_allowed_array() {
        // When the rule is enabled but 'allowed' key missing, parsing should fail
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_encoding_registered",
        ]);
        let res = ContentEncodingRegistered.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn parse_allowed_config_missing_rule_errors() {
        // If the entire rule is not present in the config, parsing should fail
        let cfg = crate::config::Config::default();
        let res = ContentEncodingRegistered.prepare(&cfg);
        assert!(res.is_err());
        let msg = res.unwrap_err().to_string();
        // Different helper functions compose different error strings; accept either form.
        assert!(
            msg.contains("requires configuration")
                || msg.contains("missing configuration")
                || msg.contains("missing")
        );
    }

    #[test]
    fn validate_fails_when_allowed_missing() {
        let rule = ContentEncodingRegistered;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_encoding_registered",
        ]);
        let res = rule.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn parse_config_rejects_non_table_rule_cfg() {
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_encoding_registered",
        ]);
        cfg.rules.insert(
            "content_encoding_registered".into(),
            toml::Value::String("not-a-table".into()),
        );
        let res = ContentEncodingRegistered.prepare(&cfg);
        assert!(res.is_err());
    }

    #[test]
    fn parse_config_rejects_allowed_not_array() {
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_encoding_registered",
        ]);
        cfg.rules.insert(
            "content_encoding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                // 'allowed' present but not an array
                t.insert("allowed".into(), toml::Value::String("gzip".into()));
                t
            }),
        );
        let res = ContentEncodingRegistered.prepare(&cfg);
        assert!(res.is_err());
        let msg = res.unwrap_err().to_string();
        assert!(msg.contains("'allowed' must be an array"));
    }

    #[test]
    fn validate_parses_config() -> anyhow::Result<()> {
        let mut full_cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_encoding_registered",
        ]);
        full_cfg.rules.insert(
            "content_encoding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::String("gzip".into())]),
                );
                t
            }),
        );

        let arc = ContentEncodingRegistered.prepare(&full_cfg)?;
        let arc: &crate::helpers::rule_config::AllowedList =
            arc.state.downcast_ref().expect("allowed list state");
        assert!(arc.allowed.contains(&"gzip".to_string()));
        Ok(())
    }

    #[test]
    fn needs_no_response() {
        let rule = ContentEncodingRegistered;
        assert!(!rule.needs_response());
    }

    #[test]
    fn invalid_token_in_content_encoding_is_reported() -> anyhow::Result<()> {
        let rule = ContentEncodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-encoding", "x!bad")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        let v = v.unwrap();
        assert_eq!(v.rule, "content_encoding_registered");
        // Message should indicate either an invalid token or an unrecognized coding
        assert!(
            v.message.contains("Invalid token")
                || v.message.contains("Unrecognized content-coding")
        );
        Ok(())
    }

    /// %xA0 and %x85 are `obs-text` as %xFF is, and the member holding one is
    /// a token defect where it holds %xFF. Read as U+00A0 and U+0085, both were
    /// taken by `str::trim`: alone they left a coding '' that no `allowed` list
    /// names, and before a name they left the name.
    ///
    /// In `Accept-Encoding` the defect is the field grammar's, which
    /// `accept_encoding_parameter_valid` reads, and this rule passes the member
    /// over: asserted both ways, since the silence here is only right while
    /// that rule still says it.
    #[rstest]
    #[case::content_alone("content-encoding", b"\xa0")]
    #[case::content_head("content-encoding", b"\x85gzip")]
    #[case::accept_alone("accept-encoding", b"\xa0")]
    #[case::accept_head("accept-encoding", b"\xa0gzip;q=1.0")]
    fn an_obs_text_octet_str_trim_would_take_is_a_token_defect(
        #[case] field: &str,
        #[case] value: &[u8],
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let headers = crate::test_helpers::make_headers_from_octet_pairs(&[(field, value)]);
        if field == "accept-encoding" {
            tx.request.headers = headers;
        } else {
            tx.response.as_mut().unwrap().headers = headers;
        }
        let ids = |rule: &dyn crate::rules::Rule, cfg: &crate::config::Config| -> Vec<String> {
            crate::test_helpers::run_rule_all(
                rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                cfg,
            )
            .into_iter()
            .map(|v| v.violation)
            .collect()
        };
        let here = ids(&ContentEncodingRegistered, &make_cfg());
        if field == "accept-encoding" {
            assert!(here.is_empty(), "{field}: {value:?} drew {here:?}");
            let grammar =
                crate::rules::accept_encoding_parameter_valid::AcceptEncodingParameterValid;
            let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[grammar.id()]);
            assert_eq!(
                ids(&grammar, &cfg),
                ["token_character_forbidden"],
                "{field}: {value:?}"
            );
        } else {
            assert_eq!(here, ["token_character_forbidden"], "{field}: {value:?}");
        }
    }

    /// This used to assert the opposite -- that a value outside visible
    /// US-ASCII is *ignored* -- which was the reader's behaviour rather than a
    /// reading of the field: `content-coding = token`, and no `tchar` is above
    /// %x7E, so an `obs-text` octet in a coding name is a defect of the name
    /// and not a property of the field. Both directions now say so, with the
    /// id every other reader of the production uses.
    #[test]
    fn an_obs_text_octet_in_a_coding_name_is_a_token_defect() {
        let rule = ContentEncodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = hyper::HeaderMap::new();
        hm.insert(
            "content-encoding",
            HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        tx.response.as_mut().unwrap().headers = hm;
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("a finding");
        assert_eq!(v.violation, "token_character_forbidden");
        assert_eq!(
            v.message,
            "Invalid token 0xFF in member 'ÿ' of the Content-Encoding header"
        );

        // The request's own `Content-Encoding` is the same vocabulary, read
        // the same way.
        let mut tx2 = crate::test_helpers::make_test_transaction();
        let mut hm2 = hyper::HeaderMap::new();
        hm2.insert(
            "content-encoding",
            HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        tx2.request.headers = hm2;
        let v2 = crate::test_helpers::run_rule(
            &rule,
            &tx2,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("a finding");
        assert_eq!(v2.violation, "token_character_forbidden");
        assert_eq!(v2.party, Some(crate::lint::Party::Client));
        assert_eq!(
            v2.message,
            "Invalid token 0xFF in member 'ÿ' of the Content-Encoding header"
        );
    }
    #[test]
    fn request_custom_allowed_is_accepted() -> anyhow::Result<()> {
        let rule = ContentEncodingRegistered;
        let mut full_cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_encoding_registered",
        ]);
        full_cfg.rules.insert(
            "content_encoding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::String("x-custom".into())]),
                );
                t
            }),
        );

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("accept-encoding", "x-custom;q=0.5")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &full_cfg,
        );
        assert!(v.is_none());
        Ok(())
    }

    #[test]
    fn response_custom_allowed_is_accepted() -> anyhow::Result<()> {
        let rule = ContentEncodingRegistered;
        let mut full_cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_encoding_registered",
        ]);
        full_cfg.rules.insert(
            "content_encoding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::String("x-custom".into())]),
                );
                t
            }),
        );

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-encoding", "x-custom")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &full_cfg,
        );
        assert!(v.is_none());
        Ok(())
    }

    /// Neither field's stray comma is answered here, and that is an ownership
    /// claim rather than a verdict on the value. This rule reads only the
    /// response's `Content-Encoding` and the request's `Accept-Encoding`, so a
    /// finding made here would leave the other half of each field silent:
    /// `content_encoding_and_type_consistent` walks `Content-Encoding` in both
    /// directions and reports it, and `accept_encoding_parameter_valid` owns
    /// `Accept-Encoding`'s.
    ///
    /// What this rule does take off the value is the `OWS` the list construct
    /// prints around its commas, which is what this test was named for.
    #[test]
    fn the_stray_comma_belongs_to_the_rules_that_read_both_halves() -> anyhow::Result<()> {
        let rule = ContentEncodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-encoding", "gzip, ")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none(), "the stray comma is not this rule's");

        // The `OWS` the list construct prints around its commas is still
        // trimmed off the coding.
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-encoding", " gzip , br ")]);
        let trimmed = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(trimmed.is_none(), "the OWS is not part of the coding");

        let mut tx2 = crate::test_helpers::make_test_transaction();
        tx2.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("accept-encoding", "gzip, ")]);
        let v2 = crate::test_helpers::run_rule(
            &rule,
            &tx2,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(
            v2.is_none(),
            "Accept-Encoding's stray comma is not this rule's"
        );
        Ok(())
    }

    /// `content-coding = token`, and the field gives a coding nothing after
    /// its name: the `;` is the first octet of `gzip; param=1` no `tchar`
    /// admits. This test used to assert the value was "supported", which was
    /// the reader cutting the member at its `;` and not a reading of § 8.4.
    #[test]
    fn content_encoding_with_parameters_is_no_coding_name() -> anyhow::Result<()> {
        let rule = ContentEncodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-encoding", "gzip; param=1")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("a finding");
        assert_eq!(v.violation, "token_character_forbidden");
        Ok(())
    }

    #[test]
    fn iana_registry_entries_are_accepted() -> anyhow::Result<()> {
        let rule = ContentEncodingRegistered;
        let codings: Vec<String> = vec![
            "aes128gcm",
            "br",
            "compress",
            "dcb",
            "dcz",
            "deflate",
            "exi",
            "gzip",
            "identity",
            "pack200-gzip",
            "x-compress",
            "x-gzip",
            "zstd",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "content_encoding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(
                        codings
                            .iter()
                            .map(|s| toml::Value::String(s.clone()))
                            .collect(),
                    ),
                );
                t
            }),
        );

        for coding in &codings {
            // `identity` is in the registry but reserved for Accept-Encoding, so it
            // is exercised only on the request side below.
            if coding == "identity" {
                continue;
            }
            // response
            let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
            tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(
                &[("content-encoding", coding.as_str())],
            );
            let v = crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            );
            assert!(
                v.is_none(),
                "coding {} produced violation in response",
                coding
            );

            // request
            let mut tx2 = crate::test_helpers::make_test_transaction();
            tx2.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
                "accept-encoding",
                coding.as_str(),
            )]);
            let v2 = crate::test_helpers::run_rule(
                &rule,
                &tx2,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            );
            assert!(
                v2.is_none(),
                "coding {} produced violation in request",
                coding
            );
        }
        Ok(())
    }

    #[test]
    fn parse_config_accepts_uppercase_allowed_entries() -> anyhow::Result<()> {
        let mut cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_encoding_registered",
        ]);
        cfg.rules.insert(
            "content_encoding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::String("GZIP".into())]),
                );
                t
            }),
        );

        let parsed = ContentEncodingRegistered.prepare(&cfg)?;
        let parsed: &crate::helpers::rule_config::AllowedList =
            parsed.state.downcast_ref().expect("allowed list state");
        assert_eq!(parsed.allowed, vec!["gzip".to_string()]);
        Ok(())
    }

    #[test]
    fn unrecognized_content_coding_message_and_severity() -> anyhow::Result<()> {
        let rule = ContentEncodingRegistered;
        let mut cfg = crate::config::Config::default();
        cfg.rules.insert(
            "content_encoding_registered".into(),
            toml::Value::Table({
                let mut t = toml::map::Map::new();
                t.insert("enabled".into(), toml::Value::Boolean(true));
                t.insert(
                    "allowed".into(),
                    toml::Value::Array(vec![toml::Value::String("gzip".into())]),
                );
                t
            }),
        );

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-encoding", "x-foo")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let v = v.expect("a finding");
        assert_eq!(v.violation, "content_coding_unregistered");
        assert_eq!(
            v.message,
            "Unrecognized content-coding 'x-foo' in Content-Encoding header"
        );
        // The rule's own `severity = "error"` above is no longer what this
        // finding reports at: a converted site takes the entry's default, and
        // an operator who wants it louder says so under the id.
        assert_eq!(v.severity, crate::lint::Severity::Warn);

        crate::test_helpers::override_violation_severity(
            &mut cfg,
            "content_coding_unregistered",
            "error",
        );
        let raised = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        )
        .expect("a finding");
        assert_eq!(raised.severity, crate::lint::Severity::Error);
        Ok(())
    }

    #[test]
    fn invalid_token_message_exact() -> anyhow::Result<()> {
        let rule = ContentEncodingRegistered;
        let cfg = make_cfg();

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        // use '@' which is not a tchar to trigger the invalid-token branch
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-encoding", "x@bad")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        let v = v.unwrap();
        assert_eq!(
            v.message,
            "Invalid token '@' in member 'x@bad' of the Content-Encoding header"
        );
        Ok(())
    }
}
