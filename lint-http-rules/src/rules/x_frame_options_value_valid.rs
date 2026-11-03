// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::x_frame_options::{
    HTML_SPECULATIVE_LOADING_7_7, X_FRAME_OPTIONS_ALLOW_FROM_OBSOLETE,
    X_FRAME_OPTIONS_ALLOW_FROM_REDUNDANT, X_FRAME_OPTIONS_INVALID,
};
use crate::violations::ViolationDef;

/// The field's two values, the third it used to have, and the entry a field
/// with no list form always has available — its own repetition. What § 5.3
/// forbids is there being two lines at all; the value on the one line is the
/// other two entries' business.
static DECLARED: &[&ViolationDef] = &[
    &FIELD_LINE_DUPLICATED,
    &X_FRAME_OPTIONS_INVALID,
    &X_FRAME_OPTIONS_ALLOW_FROM_OBSOLETE,
    &X_FRAME_OPTIONS_ALLOW_FROM_REDUNDANT,
];

pub struct XFrameOptionsValueValid;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_7034_2_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 7034",
    section: Some("2.1"),
    url: "https://www.rfc-editor.org/rfc/rfc7034.html#section-2.1",
    note: "Historical definition (including the dropped `ALLOW-FROM` variant); superseded by the HTML Standard",
};

impl RuleMeta for XFrameOptionsValueValid {
    fn id(&self) -> &'static str {
        "x_frame_options_value_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "The `X-Frame-Options` response header protects content from being embedded in frames by other origins. This rule validates that the header, when present, uses one of the two values in the HTML Standard's conformance ABNF: `DENY` or `SAMEORIGIN` (matched case-insensitively). The `ALLOW-FROM` variant from RFC 7034 is flagged: the HTML Standard supersedes that document, browsers do not implement it, and a resource relying on it is unprotected — use the CSP `frame-ancestors` directive instead. Multiple header occurrences are also rejected.\n\n**Every finding says what a browser applies**, because HTML's processing model answers for any value, not only a conforming one. It reads several lines as the one comma-separated list they join into, and folds the list into a set of distinct values: more than one naming `DENY`, `SAMEORIGIN` or `ALLOWALL` refuses every frame, more than one naming none of them is treated as an absent field, and a lone unrecognised value is too. So `DENY` and `SAMEORIGIN` on two lines leave the resource unframeable from any origin, which is `DENY`'s policy, and two `SAMEORIGIN` lines are one `SAMEORIGIN`. Where an enforced Content-Security-Policy `frame-ancestors` directive sits beside the field, the model returns before it reads the field at all, and the finding says that instead: the field then speaks only to a user agent that predates the directive. An `ALLOW-FROM` there leaves nothing unprotected — the directive is already doing what it tried to do — so it is reported as redundant, at `info`, and not as the retired value a resource relies on; a report-only policy enforces nothing and changes neither.\n\n**On the answer to a subresource request** (a `Sec-Fetch-Dest` naming a script, an image, `empty` or another of Fetch's subresource destinations) the header is not read, since the response becomes no Document: each finding stands, and says no browser reads the header there in place of what one would embed."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            HTML_SPECULATIVE_LOADING_7_7,
            RFC_7034_2_1,
            RFC_9110_5_3,
            crate::violations::content_security_policy::CSP3_6_4_2,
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
                snippet: "HTTP/1.1 200 OK\nX-Frame-Options: DENY\n\n...response body...",
            },
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nX-Frame-Options: SAMEORIGIN\n\n...response body...",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("`ALLOW-FROM` is obsolete and not implemented"),
                snippet: "HTTP/1.1 200 OK\nX-Frame-Options: ALLOW-FROM https://example.com/\n\n...response body...",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("Beside an enforced `frame-ancestors` the directive decides, and the obsolete value is reported at `info`"),
                snippet: "HTTP/1.1 200 OK\nContent-Security-Policy: frame-ancestors https://example.com\nX-Frame-Options: ALLOW-FROM https://example.com/\n\n...response body...",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— a list, which a browser reads as refusing every frame"),
                snippet: "HTTP/1.1 200 OK\nX-Frame-Options: DENY, SAMEORIGIN\n\n...response body...",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— the same list on two lines, and the same policy"),
                snippet: "HTTP/1.1 200 OK\nX-Frame-Options: DENY\nX-Frame-Options: SAMEORIGIN\n\n...response body...",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nX-Frame-Options: SOMETHINGELSE\n\n...response body...",
            },
        ]
    }
}

impl Rule for XFrameOptionsValueValid {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // The repetition and each distinct line's value, collected.
        let finding = || -> Vec<Violation> {
            // It is a response header, so only the response side is inspected. RFC 7034
            // originally defined it; the HTML Standard's §7.7 definition governs now.
            // cite(HTML Speculative Loading § 7.7): "It was originally defined in HTTP Header Field X-Frame-Options, but the definition and processing model here supersedes that document."
            // cite(HTML Speculative Loading § 7.7): "HTTP response header is a way of controlling whether and how a Document may be loaded inside of a child navigable"
            let Some(resp) = tx.response.as_ref() else {
                return Vec::new();
            };

            let headers = &resp.headers;

            let count = headers.get_all("x-frame-options").iter().count();
            if count == 0 {
                return Vec::new();
            }

            // The value ABNF is a single token, not a list, so a sender may not repeat
            // the field.
            // cite(RFC 9110 § 5.3): "a sender MUST NOT generate multiple field lines with the same name in a message (whether in the headers or trailers) or append a field line when a field line of the same name already exists in the message, unless that field's definition allows multiple field line values to be recombined as a comma-separated list"
            //
            // What the lines leave in force is not a matter of reading them
            // against each other: HTML's model reads them as the one list their
            // join spells, and says what that list does.
            let Some(read) = crate::helpers::framing::frame_options(headers) else {
                return Vec::new();
            };
            let overridden = crate::helpers::framing::FrameAncestors::of(headers).is_some();
            // The header is read only where the response becomes a Document,
            // so on the answer to a subresource request no browser frames
            // anything by it, and that is the consequence each finding states.
            // cite(Fetch § 2.2.5): "A subresource request is a request whose destination is "audio", "audioworklet", "font", "image", "json", "manifest", "paintworklet", "script", "style", "text", "track", "video", "xslt", or the empty string."
            let subresource = crate::helpers::fetch_destination::subresource(&tx.request.headers);
            let applies = |repeated: bool| match &subresource {
                Some(dest) => format!(
                    "{} answers a subresource request (Sec-Fetch-Dest: {dest}), which becomes no \
                     Document, so no browser reads the header here",
                    if repeated { "It" } else { "it" }
                ),
                None => what_a_user_agent_applies(&read, repeated, overridden),
            };
            let mut out = Vec::new();
            if count > 1 {
                out.push(ctx.report_with(
                    &FIELD_LINE_DUPLICATED,
                    format!(
                        "{}. {}",
                        crate::helpers::headers::singleton_field_preamble(
                            "X-Frame-Options",
                            count,
                            &crate::helpers::headers::joined_field_lines_shown(
                                headers,
                                "x-frame-options",
                            ),
                            "the value is a single keyword and not a comma-separated list",
                        ),
                        applies(true)
                    ),
                ));
            }

            // Read as the octets the sender wrote. Both conforming spellings are
            // inside visible US-ASCII, so a value the string reader refuses is a
            // value that is neither of them — which the unsupported-value finding
            // at the end says, and it can quote what arrived.
            // Each distinct line is a value its sender wrote, read beside the
            // repetition. What a user agent applies is stated in the single
            // line's wording, which describes the section's joined values
            // without opening a sentence of its own.
            let judge = |line: &str| -> Option<Violation> {
                let val = crate::helpers::headers::trim_ows(line);

                // The two conforming values; the match is case-insensitive because the
                // processing model lowercases each value before comparing.
                if val.eq_ignore_ascii_case("DENY") || val.eq_ignore_ascii_case("SAMEORIGIN") {
                    return None;
                }

                // ALLOW-FROM was RFC 7034's third variant, and it reports its own id
                // rather than the unsupported-value one beside it: the repair is not
                // in this field at all.
                // `get` rather than `[..10]`: one `char` per octet is not one *byte*
                // per octet once an `obs-text` octet is in the value, so a byte index
                // can land inside a code point and the slice would panic.
                if val
                    .get(..10)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ALLOW-FROM"))
                {
                    // Beside an enforced `frame-ancestors` nothing reads it, and the
                    // directive it would be replaced by is already there: the
                    // response is protected, and the value is only obsolete.
                    return Some(ctx.report_with(
                    match overridden {
                        true => &X_FRAME_OPTIONS_ALLOW_FROM_REDUNDANT,
                        false => &X_FRAME_OPTIONS_ALLOW_FROM_OBSOLETE,
                    },
                    format!(
                        "X-Frame-Options: ALLOW-FROM is obsolete and not implemented by browsers{}: \
                         '{}', {}",
                        match overridden {
                            true => "",
                            false => " (use the Content-Security-Policy frame-ancestors directive instead)",
                        },
                        crate::helpers::shown::shown_in_finding(val),
                        applies(false)
                    ),
                ));
                }

                Some(ctx.report_with(
                    &X_FRAME_OPTIONS_INVALID,
                    format!(
                        "X-Frame-Options contains unsupported value: '{}', {}",
                        crate::helpers::shown::shown_in_finding(val),
                        applies(false)
                    ),
                ))
            };
            let mut seen: Vec<String> = Vec::new();
            for hv in headers.get_all("x-frame-options") {
                let line = crate::helpers::headers::field_line_as_written(hv);
                if !seen.contains(&line) {
                    out.extend(judge(&line));
                    seen.push(line);
                }
            }
            out
        };
        finding()
    }
}

/// What a user agent does with the field as it arrived, for a finding to say
/// in place of leaving the operator to work it out.
///
/// **The model decides it, and the lines do not have to agree for there to be
/// an answer.** A list of more than one distinct value naming `DENY`,
/// `SAMEORIGIN` or `ALLOWALL` refuses every frame — which is `DENY`'s policy
/// where `DENY` is one of the values, and nobody's where it is not — and one
/// naming none of them is the field left out. `repeated` says whether the
/// sender wrote several lines, which the clause opens by naming, or one value,
/// which the finding has just quoted and the clause continues.
///
/// **And where an enforced `frame-ancestors` sits beside it, the model reads
/// none of this.** It returns before it gets the field, so what the values
/// would have done is true of no browser that follows it; `overridden` says
/// so, and the clause says what decides instead. CSP3 keeps the field for the
/// user agent that predates the directive, which is the only reader left.
// cite(HTML Speculative Loading § 7.7): "If policy's directive set contains a frame-ancestors directive, then return true."
// cite(CSP3 § 6.4.2.2): "In order to allow backwards-compatible deployment, the frame-ancestors directive overrides the ``X-Frame-Options`` header."
// cite(HTML Speculative Loading § 7.7): "If xFrameOptions's size is greater than 1, and xFrameOptions contains any of "deny", "allowall", or "sameorigin", then return false."
// cite(HTML Speculative Loading § 7.7): "This means it contains multiple invalid values, which we treat the same way as if the header was omitted entirely."
// cite(HTML Speculative Loading § 7.7): "These are treated as if the header were omitted entirely."
fn what_a_user_agent_applies(
    read: &crate::helpers::framing::FrameOptions,
    repeated: bool,
    overridden: bool,
) -> String {
    use crate::helpers::framing::Framing;
    if overridden {
        let (subject, beside) = if repeated {
            ("HTML's processing model reads none of the lines", "them")
        } else {
            ("which HTML's processing model does not read", "it")
        };
        return format!(
            "{subject}: an enforced Content-Security-Policy frame-ancestors directive beside \
             {beside} decides the framing instead, and this field speaks only to a user agent \
             that predates that directive"
        );
    }
    const LEFT_OUT: &str =
        "treats as if the field were left out, so any origin may embed this response";
    let n = read.values.len();
    let opening = match (repeated, read.is_list()) {
        (true, false) => "Every line writes the same value, ".to_string(),
        (true, true) => format!("The lines join into one list of {n} distinct values, "),
        (false, false) => String::new(),
        (false, true) => format!("a list of {n} distinct values, "),
    };
    let only = crate::helpers::shown::shown_in_finding(
        read.values.first().map(String::as_str).unwrap_or(""),
    );
    let rest = match (read.is_list(), read.framing) {
        (false, Framing::Unrestricted) => format!(
            "which HTML's processing model reads as '{only}' alone, neither DENY nor \
             SAMEORIGIN, and {LEFT_OUT}"
        ),
        (false, _) => {
            format!(
                "which HTML's processing model reads as '{only}' alone and applies: write it once"
            )
        }
        (true, Framing::Unrestricted) => format!(
            "which HTML's processing model, finding none of DENY, SAMEORIGIN or ALLOWALL among \
             them, {LEFT_OUT}"
        ),
        (true, _) => format!(
            "which HTML's processing model reads as refusing embedding from every origin, as it \
             does any list of more than one value naming DENY, SAMEORIGIN or ALLOWALL: {}. Write \
             the one value meant, once",
            if read.names_deny() {
                "that is the policy DENY states on its own, whatever the other values permit"
            } else {
                "a policy none of the values states"
            }
        ),
    };
    format!("{opening}{rest}")
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &XFrameOptionsValueValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    use crate::test_helpers::make_test_transaction;

    #[rstest]
    #[case(Some("DENY"), false)]
    #[case(Some("deny"), false)]
    #[case(Some("SAMEORIGIN"), false)]
    #[case(Some("sameorigin"), false)]
    // ALLOW-FROM is obsolete: the HTML Standard's conformance ABNF admits only
    // DENY / SAMEORIGIN, and browsers do not implement ALLOW-FROM.
    #[case(Some("ALLOW-FROM https://example.com"), true)]
    #[case(Some("ALLOW-FROM https://example.com/"), true)]
    #[case(Some("allow-from https://example.com"), true)]
    #[case(Some("ALLOW-FROM\thttps://example.com"), true)]
    #[case(Some("ALLOW-FROM example.com"), true)]
    #[case(Some("ALLOW-FROM"), true)]
    // combined / comma-separated values in a single header
    #[case(Some("ALLOW-FROM https://a, ALLOW-FROM https://b"), true)]
    #[case(Some("DENY, SAMEORIGIN"), true)]
    #[case(Some("SOMETHINGELSE"), true)]
    #[case(Some("ALLOWALL"), true)]
    fn x_frame_cases(#[case] header_val: Option<&str>, #[case] expect_violation: bool) {
        let rule = XFrameOptionsValueValid;
        let mut tx = make_test_transaction();
        if let Some(h) = header_val {
            tx = crate::test_helpers::make_test_transaction_with_response(
                200,
                &[("x-frame-options", h)],
            );
        }
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        if expect_violation {
            assert!(
                v.is_some(),
                "expected violation for header '{:?}', got none",
                header_val
            );
        } else {
            assert!(
                v.is_none(),
                "did not expect violation for header '{:?}', got {:?}",
                header_val,
                v
            );
        }
    }

    /// On the answer to a subresource request the header frames nothing, and
    /// each finding says so in place of what a browser would embed; a
    /// navigation keeps the framing consequence.
    #[rstest]
    #[case(&["ALLOWALL"], Some("image"), "'ALLOWALL', it answers a subresource request (Sec-Fetch-Dest: image), which becomes no Document, so no browser reads the header here")]
    #[case(&["ALLOW-FROM https://a.example"], Some("script"), "'ALLOW-FROM https://a.example', it answers a subresource request (Sec-Fetch-Dest: script)")]
    #[case(&["DENY", "DENY"], Some("empty"), ". It answers a subresource request (Sec-Fetch-Dest: empty)")]
    #[case(&["ALLOWALL"], Some("document"), "so any origin may embed this response")]
    #[case(&["ALLOWALL"], None, "so any origin may embed this response")]
    fn a_subresource_answer_is_framed_by_nothing(
        #[case] lines: &[&str],
        #[case] dest: Option<&str>,
        #[case] said: &str,
    ) {
        let pairs: Vec<(&str, &str)> = lines.iter().map(|v| ("x-frame-options", *v)).collect();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &pairs);
        if let Some(dest) = dest {
            tx.request.headers.insert(
                "sec-fetch-dest",
                hyper::header::HeaderValue::from_str(dest).unwrap(),
            );
        }
        let rule = XFrameOptionsValueValid;
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(
            found.iter().any(|v| v.message.contains(said)),
            "{said:?} not in {found:?}"
        );
    }

    /// The retired variant and the value that was never one report two ids at
    /// one rank, which is the pair's whole argument: the resource is equally
    /// embeddable either way, and only the repair differs.
    ///
    /// A list on one line reports the unsupported-value id too, at the same
    /// rank, and is *not* embeddable: HTML reads `DENY, SAMEORIGIN` as refusing
    /// every frame. The rank is the grammar's, which admits neither; what the
    /// value does is the sentence's, and
    /// `each_sentence_says_what_a_browser_applies` holds that.
    #[rstest]
    #[case(
        "ALLOW-FROM https://example.com",
        "x_frame_options_allow_from_obsolete"
    )]
    #[case(
        "allow-from https://example.com",
        "x_frame_options_allow_from_obsolete"
    )]
    #[case("SOMETHINGELSE", "x_frame_options_invalid")]
    #[case("DENY, SAMEORIGIN", "x_frame_options_invalid")]
    fn a_value_the_algorithm_does_not_read_reports_which_kind_it_is(
        #[case] value: &str,
        #[case] id: &str,
    ) {
        let rule = XFrameOptionsValueValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("x-frame-options", value)],
        );
        let found = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(found.violation, id, "{value}");
        assert_eq!(found.severity, crate::lint::Severity::Error, "{value}");
    }
    /// The repetition is one finding and each distinct line is still read: a
    /// malformed first line beside a good one draws its own finding.
    #[test]
    fn a_repeated_field_is_still_read_line_by_line() {
        let ids = |lines: &[&str]| -> Vec<String> {
            let pairs: Vec<(&str, &str)> = lines.iter().map(|l| ("x-frame-options", *l)).collect();
            let tx = crate::test_helpers::make_test_transaction_with_response(200, &pairs);
            crate::test_helpers::run_rule_all(
                &XFrameOptionsValueValid,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_test_config_with_enabled_rules(&[
                    "x_frame_options_value_valid",
                ]),
            )
            .into_iter()
            .map(|v| v.violation)
            .collect()
        };
        let bad = ids(&["ALLOWALL", "DENY"]);
        assert!(bad.iter().any(|v| v == "field_line_duplicated"), "{bad:?}");
        assert!(
            bad.iter().any(|v| v == "x_frame_options_invalid"),
            "{bad:?}"
        );
        let good = ids(&["DENY", "DENY"]);
        assert_eq!(good, ["field_line_duplicated"], "{good:?}");
    }

    #[test]
    fn allow_from_violation_names_the_replacement() {
        let rule = XFrameOptionsValueValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("x-frame-options", "ALLOW-FROM https://example.com")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let v = v.expect("ALLOW-FROM must be flagged");
        assert!(v.message.contains("obsolete"));
        assert!(v.message.contains("frame-ancestors"));
    }

    #[test]
    fn an_octet_inside_the_obsolete_prefix_is_measured_not_sliced() {
        use hyper::header::HeaderValue;

        let rule = XFrameOptionsValueValid;
        let mut tx = make_test_transaction();
        let mut hdrs = hyper::HeaderMap::new();
        // The tenth octet is inside a code point that takes two bytes in the
        // decoded line, which is what a byte-indexed slice would have split.
        hdrs.insert(
            "x-frame-options",
            HeaderValue::from_bytes(b"ALLOW-FRO\xffM https://example.com").expect("a field line"),
        );
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hdrs,
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let msg = v.expect("a finding").message;
        assert!(
            msg.starts_with("X-Frame-Options contains unsupported value:"),
            "{msg}"
        );
    }

    #[test]
    fn multiple_headers_violation() {
        use crate::test_helpers::make_headers_from_pairs;
        use hyper::header::HeaderValue;

        let rule = XFrameOptionsValueValid;
        let mut tx = make_test_transaction();
        // simulate two header occurrences by appending
        let mut hdrs = make_headers_from_pairs(&[("x-frame-options", "DENY")]);
        hdrs.append("x-frame-options", HeaderValue::from_static("SAMEORIGIN"));
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hdrs,

            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        // Both values, and what a browser makes of them: HTML reads the two
        // lines as one list, and a list naming DENY refuses every frame, as
        // DENY on its own does. This comment used to say that neither line was
        // the policy, and the sentence said so on every such response.
        let msg = v.expect("must be reported").message;
        assert!(
            msg.contains("X-Frame-Options is written on 2 header lines")
                && msg.contains("'DENY, SAMEORIGIN'")
                && msg.contains("refusing embedding from every origin")
                && msg.contains("the policy DENY states on its own"),
            "{msg}"
        );
    }

    #[test]
    fn an_obs_text_octet_is_a_value_none_of_them_spell() {
        use crate::test_helpers::make_headers_from_pairs;
        use hyper::header::HeaderValue;

        let rule = XFrameOptionsValueValid;
        let mut tx = make_test_transaction();

        let mut hdrs = make_headers_from_pairs(&[("x-frame-options", "DENY")]);
        // insert a non-utf8 header value
        hdrs.insert("x-frame-options", HeaderValue::from_bytes(&[0xff]).unwrap());

        tx.response = Some(crate::http_transaction::ResponseInfo {
            status: 200,
            version: "HTTP/1.1".into(),
            headers: hdrs,

            body_length: None,
            body_interrupted: false,
            trailers: None,
        });

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(
            v.expect("a finding").message,
            "X-Frame-Options contains unsupported value: 'ÿ', which HTML's processing model \
             reads as 'ÿ' alone, neither DENY nor SAMEORIGIN, and treats as if the field were \
             left out, so any origin may embed this response"
        );
    }

    /// One row per answer HTML's model gives, on one line and on several: the
    /// sentence names the policy a browser applies, and never leaves the
    /// operator to read the values against each other.
    #[rstest]
    #[case(&["DENY", "SAMEORIGIN"], "field_line_duplicated", "the policy DENY states on its own")]
    #[case(&["SAMEORIGIN", "ALLOWALL"], "field_line_duplicated", "a policy none of the values states")]
    #[case(&["INVALID", "OTHER"], "field_line_duplicated", "any origin may embed this response")]
    #[case(&["SAMEORIGIN", "sameorigin"], "field_line_duplicated", "reads as 'SAMEORIGIN' alone and applies")]
    #[case(&["ALLOWALL", "ALLOWALL"], "field_line_duplicated", "any origin may embed this response")]
    #[case(&["SAMEORIGIN", ""], "field_line_duplicated", "a policy none of the values states")]
    #[case(&["ALLOWALL", ""], "field_line_duplicated", "refusing embedding from every origin")]
    #[case(&["INVALID", ""], "field_line_duplicated", "any origin may embed this response")]
    #[case(&["DENY, SAMEORIGIN"], "x_frame_options_invalid", "the policy DENY states on its own")]
    #[case(&["SAMEORIGIN,"], "x_frame_options_invalid", "a policy none of the values states")]
    #[case(&["SAMEORIGIN, SAMEORIGIN"], "x_frame_options_invalid", "reads as 'SAMEORIGIN' alone and applies")]
    #[case(&["ALLOWALL"], "x_frame_options_invalid", "any origin may embed this response")]
    #[case(&["ALLOW-FROM https://a"], "x_frame_options_allow_from_obsolete", "any origin may embed this response")]
    #[case(&["ALLOW-FROM https://a, SAMEORIGIN"], "x_frame_options_allow_from_obsolete", "refusing embedding from every origin")]
    fn each_sentence_says_what_a_browser_applies(
        #[case] lines: &[&str],
        #[case] id: &str,
        #[case] says: &str,
    ) {
        use hyper::header::HeaderValue;

        let rule = XFrameOptionsValueValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let headers = &mut tx.response.as_mut().expect("a response").headers;
        for line in lines {
            headers.append(
                "x-frame-options",
                HeaderValue::from_str(line).expect("a line"),
            );
        }
        let found = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(found.violation, id, "{lines:?}");
        assert!(found.message.contains(says), "{lines:?}: {}", found.message);
    }

    /// An enforced `frame-ancestors` has HTML's model return before it reads
    /// the field, so no sentence may say what the values do: two agreeing
    /// `SAMEORIGIN` lines beside `'self'` are lines nothing reads, and a
    /// sentence saying they apply would be untrue of that response. A
    /// report-only policy decides nothing and leaves the reading standing.
    #[rstest]
    #[case("content-security-policy", &["SAMEORIGIN", "SAMEORIGIN"], "reads none of the lines")]
    #[case("content-security-policy", &["DENY", "SAMEORIGIN"], "reads none of the lines")]
    #[case("content-security-policy", &["ALLOWALL"], "which HTML's processing model does not read")]
    #[case("content-security-policy-report-only", &["SAMEORIGIN", "SAMEORIGIN"], "alone and applies")]
    fn a_frame_ancestors_beside_it_is_what_decides(
        #[case] policy_field: &str,
        #[case] lines: &[&str],
        #[case] says: &str,
    ) {
        use hyper::header::HeaderValue;

        let rule = XFrameOptionsValueValid;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let headers = &mut tx.response.as_mut().expect("a response").headers;
        *headers = crate::test_helpers::make_headers_from_pairs(&[(
            policy_field,
            "default-src 'self'; frame-ancestors 'self'",
        )]);
        for line in lines {
            headers.append(
                "x-frame-options",
                HeaderValue::from_str(line).expect("a line"),
            );
        }
        let message = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding")
        .message;
        assert!(message.contains(says), "{lines:?}: {message}");
    }

    /// `ALLOW-FROM` beside an enforced `frame-ancestors` is redundant, not a
    /// missing protection: the directive decides the framing. Beside a
    /// report-only policy, which decides nothing, it is still the retired value
    /// that leaves the response unprotected, and the advice to move to the
    /// directive is given only there.
    #[rstest]
    #[case(
        "content-security-policy",
        "x_frame_options_allow_from_redundant",
        false
    )]
    #[case(
        "content-security-policy-report-only",
        "x_frame_options_allow_from_obsolete",
        true
    )]
    fn an_allow_from_beside_frame_ancestors_is_redundant_where_it_is_enforced(
        #[case] policy_field: &str,
        #[case] id: &str,
        #[case] advises_the_directive: bool,
    ) {
        let rule = XFrameOptionsValueValid;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[
                (policy_field, "frame-ancestors https://a.example"),
                ("x-frame-options", "ALLOW-FROM https://a.example"),
            ],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(v.violation, id);
        assert_eq!(
            v.message
                .contains("use the Content-Security-Policy frame-ancestors directive"),
            advises_the_directive,
            "{}",
            v.message
        );
    }

    #[test]
    fn needs_a_response() {
        let rule = XFrameOptionsValueValid;
        assert!(rule.needs_response());
    }
}
