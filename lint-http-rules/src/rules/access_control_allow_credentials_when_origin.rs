// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::access_control_allow_credentials::{
    ACCESS_CONTROL_ALLOW_CREDENTIALS_CONFLICTING, ACCESS_CONTROL_ALLOW_CREDENTIALS_INVALID,
    ACCESS_CONTROL_ALLOW_CREDENTIALS_REDUNDANT, FETCH_3_3_4, FETCH_4_10,
};
use crate::violations::access_control_wildcard::{
    ACCESS_CONTROL_WILDCARD_IGNORED, FETCH_4_1, FETCH_4_8,
};
use crate::violations::ViolationDef;

/// All three findings are this field's: the value that meant to share and
/// shares nothing, the `false` that states the default, and the `true` that is
/// dead beside a wildcard origin — and the fourth is the `*` in a list field
/// that the same `true` makes dead. The origin field is scanned for a `*` and
/// never reported on — what its value may be is
/// `access_control_allow_origin_valid`'s.
static DECLARED: &[&ViolationDef] = &[
    &ACCESS_CONTROL_ALLOW_CREDENTIALS_INVALID,
    &ACCESS_CONTROL_ALLOW_CREDENTIALS_REDUNDANT,
    &ACCESS_CONTROL_ALLOW_CREDENTIALS_CONFLICTING,
    &ACCESS_CONTROL_WILDCARD_IGNORED,
];

pub struct AccessControlAllowCredentialsWhenOrigin;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const MDN_ACCESS_CONTROL_ALLOW_CREDENTIALS: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "MDN Access-Control-Allow-Credentials",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Credentials",
    note: "Access-Control-Allow-Credentials",
};
const MDN_ACCESS_CONTROL_ALLOW_ORIGIN: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "MDN Access-Control-Allow-Origin",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin",
    note: "Access-Control-Allow-Origin",
};

impl RuleMeta for AccessControlAllowCredentialsWhenOrigin {
    fn id(&self) -> &'static str {
        "access_control_allow_credentials_when_origin"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Access-Control Allow Credentials When Origin")
    }

    fn description(&self) -> &'static str {
        "This rule reads the Cross-Origin Resource Sharing (CORS) response headers that decide whether a response may be shared with credentials, and asks two things.\n\n**The value.** `Access-Control-Allow-Credentials` carries one value and the CORS check compares it as bytes: `true` returns success and every other value falls through to the algorithm's failure. So `TRUE`, `false`, `1` or anything else is a header that is present and shares nothing, and is reported as that. The comparison here used to be case-insensitive, which told an operator that `TRUE` had enabled credentialed sharing. Without an `Access-Control-Allow-Origin` the check fails before it reads this field, so such a value is a dead line and is reported as one; `true` or `false` alone is left to the field that is missing.\n\n**The pairing.** A value of `true` beside an `Access-Control-Allow-Origin` of `*` turns nothing on. No sentence forbids the pair, and the wildcard still shares with a request that carries no credentials, for which the CORS check never reads this field. A credentialed request must match the byte-serialized origin instead, which `*` never is. A server sending both is advertising a sharing it will never get, and the repair depends on what it wanted: the requesting origin in place of `*` to share with credentials, or no credentials line to share without them. The pairing is asked only of a response the CORS check may read: every request it reads carries `Origin`, and a server that echoes the requesting origin when one is sent commonly answers `*` when none is. Carrying `Origin` is not enough, because Fetch appends it to every request whose method is neither `GET` nor `HEAD`: a same-origin `POST`, a form posted from another origin (`Sec-Fetch-Mode: navigate`) and a beacon (`no-cors`) carry it, and no CORS check reads their responses.\n\nThe origin header is only compared with `*` here, as the CORS check compares it: the whole value, its lines joined. A list holding a `*` member, or `*` written on two lines, is not the wildcard and shares with no request, credentialed or not; what its value may be is `access_control_allow_origin_valid`'s finding.\n\n**The wildcard in a list.** A `true` beside an origin that is not `*` shares with credentialed requests, and for exactly those a `*` in `Access-Control-Allow-Headers`, `Access-Control-Allow-Methods` or `Access-Control-Expose-Headers` is no wildcard: Fetch counts it as one only for a request without credentials, so it matches a name `*` and nothing else. Each field is asked of the response it is read from: the two `Allow` fields of the ok answer to a preflight, `Expose-Headers` of every other response a CORS check may read."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            MDN_ACCESS_CONTROL_ALLOW_CREDENTIALS,
            MDN_ACCESS_CONTROL_ALLOW_ORIGIN,
            FETCH_3_3_4,
            FETCH_4_10,
            FETCH_4_8,
            FETCH_4_1,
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
                snippet: "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://example.com\nAccess-Control-Allow-Credentials: true",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(no credentials)"),
                snippet: "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: *",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(wildcard with credentials)"),
                snippet: "GET /data HTTP/1.1\nHost: api.example.com\nOrigin: https://app.example.com\n\nHTTP/1.1 200 OK\nAccess-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(no `Origin`: no CORS check reads the response)"),
                snippet: "GET /data HTTP/1.1\nHost: api.example.com\n\nHTTP/1.1 200 OK\nAccess-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a same-origin `POST` carries `Origin`, and no CORS check reads its response)"),
                snippet: "POST /data HTTP/1.1\nHost: api.example.com\nOrigin: https://api.example.com\n\nHTTP/1.1 200 OK\nAccess-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: true",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(`false` is what omitting the field already says)"),
                snippet: "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://example.com\nAccess-Control-Allow-Credentials: false",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(with credentials, `*` names a header called `*`, so `X-Token` is refused)"),
                snippet: "OPTIONS /data HTTP/1.1\nHost: api.example.com\nOrigin: https://app.example.com\nAccess-Control-Request-Method: POST\nAccess-Control-Request-Headers: x-token\n\nHTTP/1.1 204 No Content\nAccess-Control-Allow-Origin: https://app.example.com\nAccess-Control-Allow-Credentials: true\nAccess-Control-Allow-Methods: POST\nAccess-Control-Allow-Headers: *",
            },
        ]
    }
}

impl Rule for AccessControlAllowCredentialsWhenOrigin {
    fn needs_response(&self) -> bool {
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

            let headers = &resp.headers;

            // With no Access-Control-Allow-Origin the CORS check fails at its
            // first comparison and never gets to this field. Only a value the
            // production does not generate is still read then: the line is dead
            // whatever it says, and its sender wrote it to share and missed the
            // one value that does. `true` and `false` alone are each what they
            // say, and are left to the field that is missing.
            // cite(Fetch § 4.10, label: the origin is read first): "If origin is null, then return failure."
            let acao_count = headers
                .get_all("access-control-allow-origin")
                .iter()
                .count();

            // The only question asked of Access-Control-Allow-Origin here is
            // whether it is `*`, so the lines are read as the octets the sender
            // wrote and nothing is said about what they hold: an octet is not a
            // `*`, and the value belongs to `access_control_allow_origin_valid`,
            // which measures it against the three alternatives. Reporting it
            // from inside a reading this narrow was a claim about a field this
            // rule only scans.
            //
            // **The value, as the CORS check gets it, and not a member of it.**
            // The check gets the field (its lines joined with ", ") and compares
            // the whole with `*`, so `*, https://a.example`, or `*` on two
            // lines, is not the wildcard: it is neither `*` nor the requester's
            // origin, and shares with no request at all. Asked whether any
            // member was `*`, this read such a list as the wildcard and told
            // its sender the check shared on it without credentials.
            // cite(Fetch § 2.2.2): "Return the values of all headers in list whose name is a byte-case-insensitive match for name, separated from each other by 0x2C 0x20"
            // cite(Fetch § 4.10): "If request’s credentials mode is not "include" and origin is `*`, then return success."
            let acao_lines = crate::helpers::headers::field_lines_as_written(
                headers,
                "access-control-allow-origin",
            );
            let acao_has_star = acao_lines
                .iter()
                .map(|line| crate::helpers::headers::trim_ows(line))
                .collect::<Vec<_>>()
                .join(", ")
                == "*";

            let acc_count = headers
                .get_all("access-control-allow-credentials")
                .iter()
                .count();
            if acc_count == 0 {
                return None; // nothing to check
            }

            // Same reading, same reason: the question is whether this value is
            // the word `true`, and an octet is not it. **Every line, joined**,
            // because the CORS check *gets* the field, and getting joins the
            // lines with ", " before anything is compared. Two `true` lines are
            // the value `true, true`, which shares with no credentialed request;
            // the first line alone answered that they had turned sharing on.
            // cite(Fetch § 2.2.2): "Return the values of all headers in list whose name is a byte-case-insensitive match for name, separated from each other by 0x2C 0x20"
            let acc_joined = crate::helpers::headers::field_lines_as_written(
                headers,
                "access-control-allow-credentials",
            )
            .join(", ");
            let acc_val = crate::helpers::headers::trim_ows(&acc_joined);

            // The production generates one value and the CORS check compares
            // against it as bytes, so `TRUE`, `false`, `1` and an octet all
            // fall through to the failure at the end of the algorithm. They do
            // not all mean the same thing, and the split here is what the
            // sender still believes afterwards.
            //
            // `false` first, because it is the one value outside the grammar
            // whose sender got what they asked for: no sharing, which is what
            // omitting the field would also have given them. Nothing downstream
            // differs and the repair is to delete the line, so it is reported
            // as the redundancy it is and not as a header that failed.
            if acao_count == 0 && (acc_val == "false" || acc_val == "true") {
                return None;
            }
            if acc_val == "false" {
                return Some(ctx.report(&ACCESS_CONTROL_ALLOW_CREDENTIALS_REDUNDANT));
            }

            // Everything else is a server that wrote the field to turn
            // credentialed sharing on and missed the one value that does it.
            // **The comparison used to be case-insensitive**, which told an
            // operator that `TRUE` had worked, and reported the `*` pairing for
            // a combination no user agent ever reaches.
            // cite(Fetch § 3.3.4, label: the value the production generates): "Access-Control-Allow-Credentials = %s"true" ; case-sensitive"
            // cite(Fetch § 4.10, label: CORS check reads the field): "Let credentials be the result of getting `Access-Control-Allow-Credentials` from response’s header list."
            if acc_val != "true" {
                // Several lines are named as lines: the sender wrote `true`
                // on each, and the value the check compares is one they never
                // typed.
                let written = if acc_count > 1 {
                    format!(
                        "written on {acc_count} field lines, which the CORS check gets as '{}'",
                        crate::helpers::shown::shown_in_finding(acc_val)
                    )
                } else {
                    format!("'{}'", crate::helpers::shown::shown_in_finding(acc_val))
                };
                let cost = if acao_count == 0 {
                    "; with no Access-Control-Allow-Origin beside it the CORS check fails before \
                     reading this field, so the line shares nothing whatever it says"
                } else {
                    ": the CORS check shares nothing with credentials for any other value"
                };
                return Some(ctx.report_with(
                    &ACCESS_CONTROL_ALLOW_CREDENTIALS_INVALID,
                    format!(
                        "Access-Control-Allow-Credentials is {written}, which is not the byte sequence `true`{cost}"
                    ),
                ));
            }

            // The value is `true`. `*` and credentials are mutually exclusive by
            // construction: the CORS check only returns success on `*` for a
            // request whose credentials mode is *not* "include", and a
            // credentialed request must instead match the byte-serialized origin
            // — which `*` is not. A server sending both is advertising a sharing
            // it will never get.
            //
            // **Only to a request the CORS check may read.** It runs on a
            // request whose response tainting is "cors", so a response to any
            // other is read by no check: there is no credentialed request for
            // the `*` to refuse and no requesting origin to answer with. A
            // server that echoes the origin with `true` when one is sent
            // commonly answers `*` without one, and reporting that response
            // told it to make the repair it already makes. **`Origin` alone
            // was the test, and it is not the antecedent**: a same-origin
            // `POST`, a cross-origin form post and a beacon carry it too, and
            // none is tainted "cors" — which `response_tainting` reads. What
            // the two answers cost a cache is `vary_origin_missing`'s, read
            // from two responses.
            if acao_has_star && crate::helpers::response_tainting::cors_check_may_read(&tx.request)
            {
                return Some(ctx.report(&ACCESS_CONTROL_ALLOW_CREDENTIALS_CONFLICTING));
            }

            None
        };
        let mut out = Vec::from_iter(finding());
        out.extend(wildcard_findings(tx, ctx));
        out
    }
}

/// The three list fields whose `*` a credentialed request does not read as a
/// wildcard, each with whether it is read from a preflight's answer and what a
/// credentialed request loses.
///
/// **What it loses is bounded by the safelists.** The preflight asks the list
/// only of the CORS-unsafe request-header names, so `Accept`, a safelisted
/// `Content-Type` and the rest pass unnamed; and a CORS filtered response
/// keeps the CORS-safelisted response-header names whatever the list says.
/// The headers clause said "every request header the list does not name" and
/// the expose clause "no response header the list does not name", and both
/// lists have members a credentialed request keeps without being named.
// cite(Fetch § 2.2.2): "A CORS-safelisted response-header name, given a list of header names list, is a header name that is a byte-case-insensitive match for one of"
const WILDCARD_FIELDS: [(&str, &str, bool, &str); 3] = [
    (
        "access-control-allow-headers",
        "Access-Control-Allow-Headers",
        true,
        "the preflight refuses every request header beyond the CORS-safelisted ones that the list does not name",
    ),
    (
        "access-control-allow-methods",
        "Access-Control-Allow-Methods",
        true,
        "the preflight refuses every method beyond the CORS-safelisted ones that the list does not name",
    ),
    (
        "access-control-expose-headers",
        "Access-Control-Expose-Headers",
        false,
        "no response header beyond the CORS-safelisted ones is exposed unless the list names it",
    ),
];

/// A `*` member in a list field of a response that shares with credentials:
/// `Access-Control-Allow-Credentials` gets as `true` and
/// `Access-Control-Allow-Origin` is present and not `*`.
///
/// One finding per field, whatever the number of `*` members in it, since the
/// repair is one per field: name what the `*` was meant to cover. Each field is
/// asked only of the response it is read from — the two `Allow` fields of the
/// ok answer to a preflight, `Expose-Headers` of every other response a CORS
/// check may read.
// cite(Fetch § 4.8, label: the preflight's status): "If a CORS check for request and response returns success and response’s status is an ok status, then:"
// cite(Fetch § 3.3.2): "A CORS-preflight request is a CORS request that checks to see if the CORS protocol is understood. It uses `OPTIONS` as method and includes the following header:"
fn wildcard_findings(
    tx: &crate::http_transaction::HttpTransaction,
    ctx: &crate::rules::RuleContext<'_>,
) -> Vec<Violation> {
    let Some(resp) = tx.response.as_ref() else {
        return Vec::new();
    };
    let joined = |name: &str| {
        crate::helpers::headers::trim_ows(
            &crate::helpers::headers::field_lines_as_written(&resp.headers, name).join(", "),
        )
        .to_owned()
    };
    let origin = joined("access-control-allow-origin");
    if joined("access-control-allow-credentials") != "true"
        || origin.is_empty()
        || origin == "*"
        || !crate::helpers::response_tainting::cors_check_may_read(&tx.request)
    {
        return Vec::new();
    }
    let preflight = tx.request.method == "OPTIONS"
        && tx
            .request
            .headers
            .contains_key("access-control-request-method");
    if preflight && !(200..=299).contains(&resp.status) {
        return Vec::new();
    }
    WILDCARD_FIELDS
        .iter()
        .filter(|(_, _, read_on_preflight, _)| *read_on_preflight == preflight)
        .filter(|(key, ..)| {
            crate::helpers::headers::field_lines_as_written(&resp.headers, key)
                .iter()
                .flat_map(|line| crate::helpers::list::sender_list_members(line))
                .any(|member| member == "*")
        })
        .map(|(_, shown, _, lost)| {
            ctx.report_with(
                &ACCESS_CONTROL_WILDCARD_IGNORED,
                format!(
                    "{shown} lists '*' beside Access-Control-Allow-Credentials: true and an \
                     Access-Control-Allow-Origin of '{}', and '*' is a wildcard only for a request \
                     without credentials: for the credentialed requests this response shares with, \
                     it is a name '*', and {lost}. Name them, or drop the credentials",
                    crate::helpers::shown::shown_in_finding(&origin)
                ),
            )
        })
        .collect()
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &AccessControlAllowCredentialsWhenOrigin;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    use crate::test_helpers::make_test_transaction;

    /// A `*` in a list field is no wildcard for a credentialed request, so it is
    /// reported where the response shares with credentials and the field is
    /// read: the two `Allow` fields on an ok preflight answer, `Expose-Headers`
    /// on any other response a CORS check may read.
    #[rstest]
    #[case::preflight_headers("OPTIONS", true, 204, "https://a.example", &[("access-control-allow-headers", "Content-Type, *")], &["Access-Control-Allow-Headers"])]
    #[case::preflight_methods("OPTIONS", true, 200, "https://a.example", &[("access-control-allow-methods", "*")], &["Access-Control-Allow-Methods"])]
    #[case::preflight_both("OPTIONS", true, 200, "https://a.example", &[("access-control-allow-methods", "*"), ("access-control-allow-headers", "*")], &["Access-Control-Allow-Headers", "Access-Control-Allow-Methods"])]
    #[case::second_line("OPTIONS", true, 200, "https://a.example", &[("access-control-allow-headers", "x-a"), ("access-control-allow-headers", "*")], &["Access-Control-Allow-Headers"])]
    #[case::actual_expose("GET", false, 200, "https://a.example", &[("access-control-expose-headers", "*")], &["Access-Control-Expose-Headers"])]
    #[case::named_only("OPTIONS", true, 200, "https://a.example", &[("access-control-allow-headers", "Content-Type")], &[])]
    #[case::star_inside_a_name("OPTIONS", true, 200, "https://a.example", &[("access-control-allow-headers", "x-*")], &[])]
    #[case::expose_on_a_preflight("OPTIONS", true, 200, "https://a.example", &[("access-control-expose-headers", "*")], &[])]
    #[case::allow_on_an_actual_response("GET", false, 200, "https://a.example", &[("access-control-allow-headers", "*")], &[])]
    #[case::preflight_refused("OPTIONS", true, 403, "https://a.example", &[("access-control-allow-headers", "*")], &[])]
    #[case::wildcard_origin("OPTIONS", true, 200, "*", &[("access-control-allow-headers", "*")], &[])]
    fn a_wildcard_beside_credentials_is_reported_where_it_is_read(
        #[case] method: &str,
        #[case] asks_method: bool,
        #[case] status: u16,
        #[case] origin: &str,
        #[case] fields: &[(&str, &str)],
        #[case] named: &[&str],
    ) {
        let mut tx = make_test_transaction();
        tx.request.method = method.into();
        tx.request.uri = "https://api.example/data".into();
        let mut request = vec![("origin", "https://a.example")];
        if asks_method {
            request.push(("access-control-request-method", "POST"));
        }
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&request);
        let mut response = vec![
            ("access-control-allow-origin", origin),
            ("access-control-allow-credentials", "true"),
        ];
        response.extend_from_slice(fields);
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status,
            version: "HTTP/1.1".into(),
            headers: crate::test_helpers::make_headers_from_pairs(&response),
            body_length: None,
            body_interrupted: false,
            trailers: None,
        });
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &AccessControlAllowCredentialsWhenOrigin,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "access_control_allow_credentials_when_origin",
            ]),
        )
        .into_iter()
        .filter(|v| v.violation == "access_control_wildcard_ignored")
        .collect();
        assert_eq!(found.len(), named.len(), "{found:?}");
        for (v, named) in found.iter().zip(named) {
            assert!(v.message.starts_with(named), "{}", v.message);
            // What is lost stops at the safelists, which a credentialed
            // request keeps unnamed (Fetch § 2.2.2, § 4.8).
            if *named != "Access-Control-Allow-Methods" {
                assert!(
                    v.message.contains("beyond the CORS-safelisted ones"),
                    "{}",
                    v.message
                );
            }
        }
    }

    /// **`Origin` rides on more requests than the CORS check reads.** Fetch
    /// appends it to every request whose method is neither `GET` nor `HEAD`,
    /// so a same-origin `POST`, a form posted from another origin and a beacon
    /// carry one; main fetch answers them "basic" or "opaque", and the pair
    /// refuses nobody there. Each row is the wildcard beside `true`.
    #[rstest]
    #[case::same_origin_post("http://example/", &[("origin", "http://example")], false)]
    #[case::same_origin_origin_form("/p", &[("host", "api.example"), ("origin", "https://api.example")], false)]
    #[case::cross_origin_navigation("http://example/", &[("origin", "https://b.example"), ("sec-fetch-mode", "navigate")], false)]
    #[case::cross_origin_beacon("http://example/", &[("origin", "https://b.example"), ("sec-fetch-mode", "no-cors")], false)]
    #[case::cross_origin_cors_mode("http://example/", &[("origin", "https://b.example"), ("sec-fetch-mode", "cors")], true)]
    #[case::another_port("http://example/", &[("origin", "http://example:8080")], true)]
    fn the_pairing_is_asked_only_where_the_cors_check_may_read(
        #[case] uri: &str,
        #[case] request: &[(&str, &str)],
        #[case] reported: bool,
    ) {
        let rule = AccessControlAllowCredentialsWhenOrigin;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[
                ("access-control-allow-origin", "*"),
                ("access-control-allow-credentials", "true"),
            ],
        );
        tx.request.method = "POST".into();
        tx.request.uri = uri.into();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(request);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(
            v.as_ref().map(|v| v.violation.as_str()),
            reported.then_some("access_control_allow_credentials_conflicting"),
            "{request:?}"
        );
    }

    #[rstest]
    #[case(Some("https://b.example"), Some("*"), Some("true"), true)]
    #[case(Some("null"), Some("*"), Some("true"), true)]
    // No `Origin`, so no CORS check reads the response: the pair refuses
    // nobody, and the server may well echo the origin when one is sent.
    #[case(None, Some("*"), Some("true"), false)]
    #[case(None, Some("https://a.example, *"), Some("true"), false)]
    // `false` is not the byte sequence `true`, so the header shares nothing —
    // a finding about the value rather than about the pairing, and the value
    // is the same whoever asked.
    #[case(Some("https://b.example"), Some("*"), Some("false"), true)]
    #[case(None, Some("*"), Some("false"), true)]
    #[case(None, Some("*"), Some("TRUE"), true)]
    #[case(
        Some("https://b.example"),
        Some("https://a.example"),
        Some("true"),
        false
    )]
    #[case(Some("https://b.example"), Some("https://a.example"), None, false)]
    // A list holding `*` is not the wildcard: the CORS check compares the
    // whole value, which is neither `*` nor the requester's origin, so it
    // shares with nobody and there is no wildcard sharing for `true` to miss.
    #[case(
        Some("https://b.example"),
        Some("https://a.example, *"),
        Some("true"),
        false
    )]
    #[case(
        Some("https://b.example"),
        Some("*, https://a.example"),
        Some("true"),
        false
    )]
    #[case(Some("https://b.example"), Some(" * "), Some("true"), true)]
    fn check_acl_credentials_cases(
        #[case] origin: Option<&str>,
        #[case] acao: Option<&str>,
        #[case] acc: Option<&str>,
        #[case] expect_violation: bool,
    ) {
        let rule = AccessControlAllowCredentialsWhenOrigin;
        let mut tx = make_test_transaction();
        let mut pairs = vec![];
        if let Some(a) = acao {
            pairs.push(("access-control-allow-origin", a));
        }
        if let Some(c) = acc {
            pairs.push(("access-control-allow-credentials", c));
        }
        if !pairs.is_empty() {
            tx = crate::test_helpers::make_test_transaction_with_response(200, &pairs);
        }
        tx.request.headers = match origin {
            Some(o) => crate::test_helpers::make_headers_from_pairs(&[("origin", o)]),
            None => hyper::HeaderMap::new(),
        };

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        if expect_violation {
            assert!(v.is_some(), "expected violation for {:?} & {:?}", acao, acc);
        } else {
            assert!(
                v.is_none(),
                "did not expect violation for {:?} & {:?}: got {:?}",
                acao,
                acc,
                v
            );
        }
    }

    #[test]
    fn an_obs_text_octet_in_the_origin_is_not_a_wildcard() {
        use crate::test_helpers::make_headers_from_pairs;
        use hyper::header::HeaderValue;

        let rule = AccessControlAllowCredentialsWhenOrigin;
        let mut tx = make_test_transaction();
        let mut hdrs = make_headers_from_pairs(&[("access-control-allow-origin", "*")]);
        hdrs.insert(
            "access-control-allow-origin",
            HeaderValue::from_bytes(&[0xff]).unwrap(),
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
        assert!(
            v.is_none(),
            "the value is this rule's business only if it is `*`, and the octet's own \
             finding is access_control_allow_origin_valid's: {:?}",
            v
        );
    }

    #[test]
    fn an_obs_text_octet_in_the_credentials_is_a_value_that_is_not_true() {
        use crate::test_helpers::make_headers_from_pairs;
        use hyper::header::HeaderValue;

        let rule = AccessControlAllowCredentialsWhenOrigin;
        let mut tx = make_test_transaction();
        let mut hdrs = make_headers_from_pairs(&[("access-control-allow-origin", "*")]);
        hdrs.insert(
            "access-control-allow-credentials",
            HeaderValue::from_bytes(&[0xff]).unwrap(),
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
        // The octet reaches the value check, which is where the field's one
        // finding lives; nothing here is a claim about an encoding.
        assert_eq!(
            v.expect("a finding").message,
            "Access-Control-Allow-Credentials is 'ÿ', which is not the byte sequence `true`: the CORS check shares nothing with credentials for any other value"
        );
    }

    /// The three findings, and which field each one asks to change.
    ///
    /// A value that meant to enable sharing and did not is the field's own; a
    /// `true` beside a wildcard origin is the pairing, and it is reported on
    /// this field because deleting this field is what makes the response
    /// correct again.
    ///
    /// **`false` is the row that pins the split.** It fails the same production
    /// as `TRUE`, and it is the value real servers actually send — a
    /// deployment that turned credentials off and said so. Reporting it as a
    /// field that failed says a deployment is wrong about itself when it is
    /// not, so it draws the redundancy and never `_invalid`. `FALSE` is not
    /// that value: the comparison is byte-exact in both directions, so a sender
    /// who meant `false` and shouted it missed the grammar like any other
    /// miss, and lands back on `_invalid`.
    #[rstest]
    #[case::states_the_default("false", "access_control_allow_credentials_redundant")]
    #[case::case_folded_default("FALSE", "access_control_allow_credentials_invalid")]
    #[case::case_folded("TRUE", "access_control_allow_credentials_invalid")]
    #[case::not_a_boolean("1", "access_control_allow_credentials_invalid")]
    #[case::blank("", "access_control_allow_credentials_invalid")]
    #[case::wildcard("true", "access_control_allow_credentials_conflicting")]
    fn each_finding_names_its_entry(#[case] value: &str, #[case] id: &str) {
        let rule = AccessControlAllowCredentialsWhenOrigin;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[
                ("access-control-allow-origin", "*"),
                ("access-control-allow-credentials", value),
            ],
        );
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("origin", "https://b.example")]);
        let found = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .unwrap_or_else(|| panic!("a finding for {value:?}"));
        assert_eq!(found.violation, id, "{value:?}");
    }

    #[test]
    fn no_response_no_violation() {
        let rule = AccessControlAllowCredentialsWhenOrigin;
        let tx = make_test_transaction();
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn credentials_header_without_origin_returns_none() {
        let rule = AccessControlAllowCredentialsWhenOrigin;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("access-control-allow-credentials", "true")],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[test]
    fn multiple_origins_without_star_and_credentials_true_ok() {
        let rule = AccessControlAllowCredentialsWhenOrigin;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[
                ("access-control-allow-origin", "https://a, https://b"),
                ("access-control-allow-credentials", "true"),
            ],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    /// With no `Access-Control-Allow-Origin` the CORS check fails before it
    /// reads this field, so a value outside the production is a dead line and
    /// says so; `true` and `false` alone are each what they say.
    #[rstest]
    #[case("TRUE", true)]
    #[case("yes", true)]
    #[case("true", false)]
    #[case("false", false)]
    fn a_value_without_an_origin_line_is_dead(#[case] value: &str, #[case] reported: bool) {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("access-control-allow-credentials", value)],
        );
        let found = crate::test_helpers::run_rule_all(
            &AccessControlAllowCredentialsWhenOrigin,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "access_control_allow_credentials_when_origin",
            ]),
        );
        if reported {
            assert_eq!(found.len(), 1, "{found:?}");
            assert_eq!(
                found[0].violation,
                "access_control_allow_credentials_invalid"
            );
            assert_eq!(
                found[0].message,
                format!(
                    "Access-Control-Allow-Credentials is '{value}', which is not the byte sequence \
                     `true`; with no Access-Control-Allow-Origin beside it the CORS check fails \
                     before reading this field, so the line shares nothing whatever it says"
                )
            );
        } else {
            assert!(found.is_empty(), "{found:?}");
        }
    }

    #[test]
    fn uppercase_true_is_not_the_byte_sequence() {
        let rule = AccessControlAllowCredentialsWhenOrigin;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[
                ("access-control-allow-origin", "*"),
                ("access-control-allow-credentials", "TRUE"),
            ],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        // Not the pairing finding: a user agent never reads `TRUE` as credentials
        // at all, so what is wrong is the value.
        let message = v.expect("a finding").message;
        assert!(
            message.starts_with("Access-Control-Allow-Credentials is 'TRUE'"),
            "{message}"
        );
    }

    /// **The CORS check gets the field, and getting joins its lines.** Two
    /// `true` lines are `true, true`, which is not the byte sequence, so no
    /// credentialed request is shared with. The first line alone drew nothing
    /// beside a named origin, the pairing finding beside `*`, and the
    /// redundancy finding for `false` followed by `true`.
    #[rstest]
    #[case::two_true("https://a.example", &["true", "true"], "true, true")]
    #[case::two_true_beside_star("*", &["true", "true"], "true, true")]
    #[case::false_then_true("https://a.example", &["false", "true"], "false, true")]
    #[case::true_then_other("https://a.example", &["true", "yes"], "true, yes")]
    fn several_lines_are_read_as_the_check_gets_them(
        #[case] acao: &str,
        #[case] lines: &[&str],
        #[case] got: &str,
    ) {
        let rule = AccessControlAllowCredentialsWhenOrigin;
        let mut pairs = vec![("access-control-allow-origin", acao)];
        pairs.extend(
            lines
                .iter()
                .map(|l| ("access-control-allow-credentials", *l)),
        );
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &pairs);
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            found[0].violation,
            "access_control_allow_credentials_invalid"
        );
        assert_eq!(
            found[0].message,
            format!(
                "Access-Control-Allow-Credentials is written on 2 field lines, which the CORS \
                 check gets as '{got}', which is not the byte sequence `true`: the CORS check \
                 shares nothing with credentials for any other value"
            )
        );
    }

    #[test]
    fn star_with_whitespace_true_is_violation() {
        let rule = AccessControlAllowCredentialsWhenOrigin;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[
                ("access-control-allow-origin", "*"),
                ("access-control-allow-credentials", "  true  "),
            ],
        );
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("origin", "https://b.example")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
    }

    /// Two lines are one value to the CORS check, which gets the field with its
    /// lines joined by ", ": `https://a, *` is not `*`, and the pairing's
    /// sentence, a wildcard that shares without credentials, is untrue of it.
    /// `*` on both lines is `*, *`, no wildcard either.
    #[rstest]
    #[case::an_origin_then_a_star("https://a")]
    #[case::a_star_then_a_star("*")]
    fn a_star_on_a_second_line_is_not_the_wildcard(#[case] first: &str) {
        use crate::test_helpers::make_headers_from_pairs;
        use hyper::header::HeaderValue;

        let rule = AccessControlAllowCredentialsWhenOrigin;
        let mut tx = make_test_transaction();
        tx.request.headers = make_headers_from_pairs(&[("origin", "https://b.example")]);
        let mut hdrs = make_headers_from_pairs(&[("access-control-allow-origin", first)]);
        // append separate header value containing '*'
        hdrs.append("access-control-allow-origin", HeaderValue::from_static("*"));
        hdrs.insert(
            "access-control-allow-credentials",
            HeaderValue::from_static("true"),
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
        assert!(v.is_none(), "{first}, *: {v:?}");
    }

    #[test]
    fn a_credentials_value_that_is_not_true_is_its_own_finding() {
        let rule = AccessControlAllowCredentialsWhenOrigin;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[
                ("access-control-allow-origin", "*"),
                ("access-control-allow-credentials", "1"),
            ],
        );
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        let message = v.expect("a finding").message;
        assert!(
            message.starts_with("Access-Control-Allow-Credentials is '1'"),
            "{message}"
        );
    }

    #[test]
    fn needs_a_response() {
        let rule = AccessControlAllowCredentialsWhenOrigin;
        assert!(rule.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let rule = AccessControlAllowCredentialsWhenOrigin;
        let mut cfg = crate::config::Config::default();
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(true));
        cfg.rules.insert(
            "access_control_allow_credentials_when_origin".into(),
            toml::Value::Table(table),
        );

        // validate should succeed without error
        rule.prepare(&cfg)?;
        Ok(())
    }
}
