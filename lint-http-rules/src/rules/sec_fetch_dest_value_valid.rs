// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::sec_fetch::{
    FETCH_METADATA_2_1, SEC_FETCH_DEST_VALUE_INVALID, SEC_FETCH_VALUE_EMPTY,
    SEC_FETCH_VALUE_MALFORMED,
};
use crate::violations::structured_fields::RFC_9651_4_2_1_2;
use crate::violations::structured_fields::{
    structured_field_defect, RFC_9651_4_2_2, RFC_9651_4_2_3_1, RFC_9651_4_2_3_3,
    STRUCTURED_FIELD_KEY_MALFORMED, STRUCTURED_FIELD_MEMBER_EMPTY,
    STRUCTURED_FIELD_VALUE_MALFORMED,
};
use crate::violations::structured_fields::{
    STRUCTURED_FIELD_INNER_LIST_MALFORMED, STRUCTURED_FIELD_VALUE_EMPTY,
};
use crate::violations::ViolationDef;

/// The one entry a field with no list form always has available: its own
/// repetition. The value on each line here is measured by the checks below;
/// what § 5.3 forbids is there being two lines at all.
static DECLARED: &[&ViolationDef] = &[
    &FIELD_LINE_DUPLICATED,
    &SEC_FETCH_VALUE_EMPTY,
    &SEC_FETCH_VALUE_MALFORMED,
    &SEC_FETCH_DEST_VALUE_INVALID,
    &STRUCTURED_FIELD_MEMBER_EMPTY,
    &STRUCTURED_FIELD_KEY_MALFORMED,
    &STRUCTURED_FIELD_VALUE_MALFORMED,
    &crate::violations::structured_fields::STRUCTURED_FIELD_PARAMETER_DUPLICATED,
    // Closure, not reach: a shared reader this rule calls can return the ids
    // below, and no value it reads arrives at them. Declared so an operator's
    // `[violations.<id>]` resolves against this rule rather than being dropped,
    // and so this list is not read as a claim about inputs. The narrowing:
    // STRUCTURED_FIELD_INNER_LIST_MALFORMED: The mapper is called only on
    //   split_item's parameter defect, which is parse_parameters' answer, and
    //   parse_parameters reads a parameter value with is_bare_item alone: an Inner
    //   List is a value no bare item derives (ValueMalformed), never an unterminated
    //   list.
    // STRUCTURED_FIELD_VALUE_EMPTY: Same caller: parse_parameters has no
    //   ValueEmpty site, and ';x=' reaches is_bare_item('') and answers
    //   ValueMalformed.
    &STRUCTURED_FIELD_INNER_LIST_MALFORMED,
    &STRUCTURED_FIELD_VALUE_EMPTY,
];

/// `Sec-Fetch-Dest` header must be one of the canonical destination tokens
/// defined by Fetch (`empty`, `audio`, `audioworklet`, `document`, `embed`,
/// `font`, `frame`, `iframe`, `image`, `json`, `manifest`, `object`,
/// `paintworklet`, `report`, `script`, `serviceworker`, `sharedworker`,
/// `style`, `track`, `video`, `webidentity`, `worker`, `xslt`). The match is
/// exact: destinations are lowercase tokens and the structured-field token
/// carries no case folding; token syntax is validated.
pub struct SecFetchDestValueValid;

// Every reference this rule names lives on the subject it reports through and
// is imported back for `specifications()`, so a def's citation and the rule's
// documented reading are the same value rather than two copies of it.

impl RuleMeta for SecFetchDestValueValid {
    fn id(&self) -> &'static str {
        "sec_fetch_dest_value_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Validate the `Sec-Fetch-Dest` request header follows the Fetch Metadata specification: the header value must be a token matching one of the recognized request destinations (e.g., `image`, `document`, `script`, `worker`, `empty`, etc.): Fetch's list, and `speculationrules`, the destination HTML gives the request that fetches a `Speculation-Rules` header's rules. The match is exact — destinations are lowercase tokens and structured-field tokens carry no case folding, so `Image` is not a valid value. Token syntax is enforced. Multiple header fields are treated as a violation."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            FETCH_METADATA_2_1,
            crate::violations::structured_fields::RFC_9651_4_2_3_2,
            RFC_9110_5_3,
            RFC_9651_4_2_2,
            RFC_9651_4_2_3_3,
            RFC_9651_4_2_3_1,
            RFC_9651_4_2_1_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Client)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "GET /image.png HTTP/1.1\nHost: example.com\nSec-Fetch-Dest: image",
            },
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "GET /script.js HTTP/1.1\nHost: example.com\nSec-Fetch-Dest: script",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("destination tokens are lowercase; the match is exact"),
                snippet: "GET /script.js HTTP/1.1\nHost: example.com\nSec-Fetch-Dest: Script",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "GET /something HTTP/1.1\nHost: example.com\nSec-Fetch-Dest: invalid-dest",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a Structured Field token begins with a letter or `*`, so this is no token at all"),
                snippet: "GET /img HTTP/1.1\nHost: example.com\nSec-Fetch-Dest: -image",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "GET /img HTTP/1.1\nHost: example.com\nSec-Fetch-Dest: image\nSec-Fetch-Dest: script",
            },
        ]
    }
}

impl Rule for SecFetchDestValueValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: `?` ends it early, and the
        // one finding (or none) becomes the vector.
        let finding = || -> Option<Violation> {
            // Sec-Fetch-* are request-sent headers; check only requests
            // cite(Fetch Metadata § 2.1): "HTTP request header exposes a request’s destination to a server"
            let headers = &tx.request.headers;
            let count = headers.get_all("sec-fetch-dest").iter().count();
            if count == 0 {
                return None;
            }

            // A single structured-field item, never a list, so a sender may not repeat
            // the field.
            // cite(RFC 9110 § 5.3): "a sender MUST NOT generate multiple field lines with the same name in a message (whether in the headers or trailers) or append a field line when a field line of the same name already exists in the message, unless that field's definition allows multiple field line values to be recombined as a comma-separated list"
            if count > 1 {
                return Some(ctx.report_with(
                    &FIELD_LINE_DUPLICATED,
                    crate::helpers::structured_fields::repeated_item_field_sentence(
                        headers,
                        "Sec-Fetch-Dest",
                        count,
                    ),
                ));
            }

            // Read as the octets the sender wrote. Every character an `sf-token`
            // generates is inside visible US-ASCII, so a value the string reader
            // refuses is a value the token check below refuses — and that check
            // can say which octet, where a verdict about the whole value could
            // only say that one was in there somewhere.
            let hv = headers
                .get_all("sec-fetch-dest")
                .iter()
                .next()
                .expect("a field line, since the count above is one");
            let line = crate::helpers::headers::field_line_as_written(hv);
            let val = crate::helpers::headers::trim_ows(&line);

            // An empty value cannot be a token.
            // cite(Fetch Metadata § 2.1): "It is a Structured Field whose value MUST be a token."
            if val.is_empty() {
                return Some(ctx.report_with(
                    &SEC_FETCH_VALUE_EMPTY,
                    format!(
                        "Sec-Fetch-Dest header is empty{}",
                        crate::violations::sec_fetch::SEC_FETCH_VALUE_IGNORED_WORDING
                    ),
                ));
            }

            // The field is an Item, so what follows the token at its first `;`
            // outside a String is the Item's parameters: none is defined for
            // this field, and RFC 9651 § 2.3 admits them anyway. The token is
            // what is left, and the parameters are judged after it, in the
            // order § 4.2.3 parses them. A value that opens on its `;` has no
            // token for them to follow, and the character check names that `;`.
            // cite(RFC 9651 § 2.3): "Fields that erroneously defined as another type (e.g., Integer) are assumed to be Items (i.e., they allow Parameters)."
            let written = val;
            let (val, parameters) =
                match crate::helpers::structured_fields::split_item_as_parsed(val) {
                    ("", _) => (val, None),
                    item => item,
                };

            // The bare item is RFC 9651's `sf-token`, not RFC 9110's `token`: it
            // begins with ALPHA or `*` and admits `:` and `/` past that. Read with
            // `tchar`, a Token holding `/` was called malformed and a value no
            // Token begins with reached the closed set below as an unknown one.
            // cite(Fetch Metadata § 2.1): "It is a Structured Field whose value MUST be a token."
            if let Some(reason) = crate::helpers::structured_fields::sf_token_refusal(val) {
                return Some(ctx.report_with(
                    &SEC_FETCH_VALUE_MALFORMED,
                    format!(
                        "Sec-Fetch-Dest value '{}' is no Structured Field token: {reason}{}{}",
                        crate::helpers::shown::shown_in_finding(written),
                        crate::violations::sec_fetch::written_otherwise(written, VALUES),
                        crate::violations::sec_fetch::SEC_FETCH_VALUE_IGNORED_WORDING
                    ),
                ));
            }

            if let Some(defect) = parameters {
                return Some(ctx.report_with(
                    structured_field_defect(defect.kind),
                    format!(
                        "Sec-Fetch-Dest header carries a parameter that does not parse: {}{}",
                        defect.message,
                        crate::violations::sec_fetch::SEC_FETCH_VALUE_IGNORED_WORDING
                    ),
                ));
            }

            // The value set is not Fetch Metadata's own — it defers to Fetch, which grows as
            // new destinations are defined. `"text"` was added to Fetch and missing here until
            // the citation below was written against the live document. That growth is also
            // why the spec tells servers to ignore unknown values; this rule lints the
            // *sender*, where an unknown value means a non-conforming (or non-browser)
            // origin of the header, so it flags instead.
            // cite(Fetch Metadata § 2.1): "In order to support forward-compatibility with as-yet-unknown request types, servers SHOULD ignore this header if it contains an invalid value."
            // cite(Fetch Metadata § 2.1): "Valid Sec-Fetch-Dest values include the set of valid request destinations defined by [Fetch]."
            // cite(Fetch § 2.2.5): "A destination type is one of: the empty string, "audio", "audioworklet", "document", "embed", "font", "frame", "iframe", "image", "json", "manifest", "object", "paintworklet", "report", "script", "serviceworker", "sharedworker", "style", "text", "track", "video", "webidentity", "worker", or "xslt"."
            // Fetch's "the empty string" destination is carried as the literal token
            // `empty`, which is why the arm below accepts it.
            // cite(Fetch Metadata § 2.1): "If r’s destination is the empty string, set header’s value to the string "empty""
            //
            // **And the field carries whatever destination the request was built with**,
            // which is not always one Fetch's list names. HTML builds the request that
            // fetches a `Speculation-Rules` header's rules with its own destination, and
            // Chrome sends it on every page whose response names that header; read against
            // Fetch's list alone, a browser doing what HTML says drew this entry.
            // cite(Fetch Metadata § 2.1): "Otherwise, set header’s value to r’s destination."
            // cite(HTML Speculative Loading § 7.6.3): "Let request be a new request whose URL is url, destination is "speculationrules", and mode is "cors"."
            match val {
                v if VALUES.contains(&v) => None,
                _ => Some(ctx.report_with(
                    &SEC_FETCH_DEST_VALUE_INVALID,
                    format!(
                        "Unrecognized Sec-Fetch-Dest value: '{}'{}{}",
                        crate::helpers::shown::shown_in_finding(val),
                        crate::violations::sec_fetch::written_otherwise(val, VALUES),
                        crate::violations::sec_fetch::SEC_FETCH_VALUE_IGNORED_WORDING
                    ),
                )),
            }
        };
        // Beside the value's verdict and not instead of it: the value is
        // judged whatever its parameters say, and a parameter written twice
        // is dead text whatever the value is.
        // cite(RFC 9651 § 4.2.3.2): "If parameters already contains a key param_key (comparing character for character), overwrite its value with param_value."
        let mut out = Vec::from_iter(finding());
        if let Some(headers) = Some(&tx.request.headers) {
            out.extend(
                crate::helpers::structured_fields::item_line_repeated_parameter_keys(
                    headers, "sec-fetch-dest",
                )
                .into_iter()
                .map(|key| {
                    ctx.report_with(
                        &crate::violations::structured_fields::STRUCTURED_FIELD_PARAMETER_DUPLICATED,
                        format!(
                            "Sec-Fetch-Dest gives the parameter '{}' more than once; a server keeps the last \
                             and ignores the others, so the earlier ones have no effect",
                            crate::helpers::shown::shown_in_finding(&key)
                        ),
                    )
                }),
            );
        }
        out
    }
}

/// The values the match below admits, kept as a list so a value spelling one
/// of them otherwise can be told which.
const VALUES: &[&str] = &[
    "empty",
    "audio",
    "audioworklet",
    "document",
    "embed",
    "font",
    "frame",
    "iframe",
    "image",
    "json",
    "manifest",
    "object",
    "paintworklet",
    "report",
    "script",
    "serviceworker",
    "sharedworker",
    "style",
    "text",
    "track",
    "video",
    "webidentity",
    "worker",
    "xslt",
    "speculationrules",
];

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &SecFetchDestValueValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// RFC 9651 § 4.2.3.2 keeps the last of a parameter key written twice, so the
    /// first is dead text, once per key however many times it repeats. A value
    /// that does not parse is the reader's other finding, and keys it would have
    /// kept are not reported beside it.
    #[rstest]
    #[case("image;a=1;a=2", true)]
    #[case("image;a;a;a", true)]
    #[case("image;a;b", false)]
    #[case("image", false)]
    fn a_parameter_written_twice_is_reported(#[case] value: &str, #[case] reported: bool) {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("sec-fetch-dest", value)]);
        let found = crate::test_helpers::run_rule_all(
            &SecFetchDestValueValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "sec_fetch_dest_value_valid",
            ]),
        );
        let drawn = found
            .iter()
            .filter(|v| v.violation == "structured_field_parameter_duplicated")
            .count();
        assert_eq!(drawn, usize::from(reported), "{value}: {found:?}");
    }

    /// %xA0 after the token is an octet the sender wrote, read as U+00A0, and
    /// no `tchar`. Cutting the Item at its parameters must not trim it away:
    /// the cut once used `str::trim`, which takes U+00A0, and read the value as
    /// `empty`.
    #[test]
    fn an_obs_text_octet_after_the_token_is_not_trimmed_by_the_cut() {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_octet_pairs(&[("sec-fetch-dest", b"empty\xa0")]);
        let v = crate::test_helpers::run_rule(
            &SecFetchDestValueValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "sec_fetch_dest_value_valid",
            ]),
        )
        .expect("a finding for a value that is not `empty`");
        assert_eq!(v.violation, "sec_fetch_value_malformed");
    }

    #[rstest]
    #[case(Some("audio"), false)]
    // An Item carries parameters its field never names (RFC 9651 § 2.3), so the
    // token is what precedes the first `;` outside a String and a comma or a
    // semicolon inside the String is data; only a parameter that is not one is
    // reported, and a value that opens on its `;` has no token at all.
    #[case(Some("empty;x=\"a, b;c\""), false)]
    #[case(Some("image;x=1;y=?0"), false)]
    #[case(Some("image;X=1"), true)]
    #[case(Some("image;"), true)]
    #[case(Some(";x=1"), true)]
    #[case(Some("images;x=1"), true)]
    #[case(Some("audioworklet"), false)]
    #[case(Some("document"), false)]
    #[case(Some("embed"), false)]
    #[case(Some("font"), false)]
    #[case(Some("frame"), false)]
    #[case(Some("iframe"), false)]
    #[case(Some("image"), false)]
    #[case(Some("json"), false)]
    #[case(Some("manifest"), false)]
    #[case(Some("object"), false)]
    #[case(Some("paintworklet"), false)]
    #[case(Some("report"), false)]
    #[case(Some("script"), false)]
    #[case(Some("serviceworker"), false)]
    #[case(Some("sharedworker"), false)]
    #[case(Some("style"), false)]
    // A destination Fetch added after this rule was written, and rejected here until the
    // citation was checked against the live standard.
    #[case(Some("text"), false)]
    #[case(Some("track"), false)]
    #[case(Some("video"), false)]
    #[case(Some("webidentity"), false)]
    #[case(Some("speculationrules"), false)]
    #[case(Some("worker"), false)]
    #[case(Some("xslt"), false)]
    #[case(Some("empty"), false)]
    #[case(Some("Image"), true)] // destinations are lowercase; the match is exact
    #[case(Some(""), true)]
    #[case(Some("invalid"), true)]
    #[case(None, false)]
    fn sec_fetch_dest_cases(#[case] header: Option<&str>, #[case] expect_violation: bool) {
        let rule = SecFetchDestValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_dest_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        if let Some(v) = header {
            tx.request.headers =
                crate::test_helpers::make_headers_from_pairs(&[("sec-fetch-dest", v)]);
        }

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            assert!(v.is_some(), "expected violation for header={:?}", header);
        } else {
            assert!(
                v.is_none(),
                "unexpected violation for header={:?}: {:?}",
                header,
                v
            );
        }
    }

    #[test]
    fn an_obs_text_octet_is_named_by_the_token_check() {
        use hyper::header::HeaderValue;
        use hyper::HeaderMap;

        let rule = SecFetchDestValueValid;
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = HeaderMap::new();
        let bad = HeaderValue::from_bytes(&[0xff]).expect("should construct non-utf8 header");
        hm.insert("sec-fetch-dest", bad);
        tx.request.headers = hm;

        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_dest_value_valid",
        ]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert_eq!(
            v.expect("a finding").message,
            format!(
                "Sec-Fetch-Dest value 'ÿ' is no Structured Field token: an sf-token begins with a letter or '*', and this one begins with 0xFF{}",
                crate::violations::sec_fetch::SEC_FETCH_VALUE_IGNORED_WORDING
            )
        );
    }

    #[test]
    fn invalid_token_char_reports_violation() {
        let rule = SecFetchDestValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_dest_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("sec-fetch-dest", "b@d")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        let msg = v.unwrap().message;
        assert!(msg.contains("is no character an sf-token holds"));
    }

    #[test]
    fn whitespace_around_value_is_accepted() {
        let rule = SecFetchDestValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_dest_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("sec-fetch-dest", " image ")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(
            v.is_none(),
            "whitespace around token should be trimmed and accepted"
        );
    }

    #[test]
    fn multiple_header_fields_first_valid_second_invalid() {
        let rule = SecFetchDestValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_dest_value_valid",
        ]);

        let tx = crate::test_helpers::make_test_transaction_with_headers(&[
            ("sec-fetch-dest", "image"),
            ("sec-fetch-dest", "invalid"),
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some(), "expected violation for multiple header fields");
        let msg = v.unwrap().message;
        assert!(msg.contains("Sec-Fetch-Dest is written on"));
        // The joined value is no Item, so the finding says the field is lost.
        assert!(msg.contains("discards the whole field"), "{msg}");
    }

    #[test]
    fn multiple_header_fields_both_invalid_reports_violation() {
        let rule = SecFetchDestValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_dest_value_valid",
        ]);

        let tx = crate::test_helpers::make_test_transaction_with_headers(&[
            ("sec-fetch-dest", "bad1"),
            ("sec-fetch-dest", "bad2"),
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(
            v.is_some(),
            "expected violation when all header field values are invalid"
        );
    }

    #[test]
    fn unrecognized_value_reports_unrecognized_message() {
        let rule = SecFetchDestValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_dest_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("sec-fetch-dest", "bogus")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some(), "expected violation for unrecognized token");
        let msg = v.unwrap().message;
        assert!(msg.contains("Unrecognized Sec-Fetch-Dest value"));
        assert!(msg.contains("bogus"));
    }

    #[test]
    fn comma_in_value_reports_invalid_token_char() {
        let rule = SecFetchDestValueValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "sec_fetch_dest_value_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("sec-fetch-dest", "image,script")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some(), "expected violation for comma-separated value");
        let msg = v.unwrap().message;
        assert!(msg.contains("is no character an sf-token holds"));
        assert!(msg.contains(","));
    }

    #[test]
    fn message_and_id() {
        let rule = SecFetchDestValueValid;
        assert_eq!(rule.id(), "sec_fetch_dest_value_valid");
        assert!(!rule.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "sec_fetch_dest_value_valid");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// The value is RFC 9651's `sf-token`, so the alphabet depends on the
    /// position: a Token holding `/` or `:` past its first character is one,
    /// and names no value the closed set has; a value whose first character
    /// is not ALPHA or `*` is no Token, though RFC 9110's `tchar` admits it.
    #[rstest]
    #[case("document/x", "sec_fetch_dest_value_invalid")]
    #[case("script:x", "sec_fetch_dest_value_invalid")]
    #[case("*x", "sec_fetch_dest_value_invalid")]
    #[case("-image", "sec_fetch_value_malformed")]
    #[case("1image", "sec_fetch_value_malformed")]
    #[case("/document", "sec_fetch_value_malformed")]
    fn the_value_is_read_as_an_sf_token(#[case] value: &str, #[case] id: &str) {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("sec-fetch-dest", value)]);
        let v = crate::test_helpers::run_rule(
            &SecFetchDestValueValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "sec_fetch_dest_value_valid",
            ]),
        )
        .expect("a finding");
        assert_eq!(v.violation, id, "{value}");
    }
}
