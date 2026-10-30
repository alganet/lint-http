// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::activate_storage_access::{
    ACTIVATE_STORAGE_ACCESS_ALLOWED_ORIGIN_CONFLICTING,
    ACTIVATE_STORAGE_ACCESS_ALLOWED_ORIGIN_MALFORMED,
    ACTIVATE_STORAGE_ACCESS_ALLOWED_ORIGIN_MISSING, ACTIVATE_STORAGE_ACCESS_VALUE_INVALID,
    ACTIVATE_STORAGE_ACCESS_VALUE_MALFORMED, STORAGE_ACCESS_HEADERS_4_2,
};
use crate::violations::ViolationDef;

/// Five entries, all this field's: the value of the wrong type or outside the
/// two words, and for a `retry`, the `allowed-origin` absent, of the wrong
/// type, or naming another origin. A line that does not parse as an Item, or
/// two lines, are `structured_headers_valid`'s, since the field is on its list.
static DECLARED: &[&ViolationDef] = &[
    &ACTIVATE_STORAGE_ACCESS_VALUE_MALFORMED,
    &ACTIVATE_STORAGE_ACCESS_VALUE_INVALID,
    &ACTIVATE_STORAGE_ACCESS_ALLOWED_ORIGIN_MISSING,
    &ACTIVATE_STORAGE_ACCESS_ALLOWED_ORIGIN_MALFORMED,
    &ACTIVATE_STORAGE_ACCESS_ALLOWED_ORIGIN_CONFLICTING,
];

/// `Activate-Storage-Access`, the response half of the pair whose request half
/// `sec_fetch_storage_access_value_valid` reads, modelled on it: a Token from a
/// closed set, matched exactly. It is the only member of this corner that takes
/// a parameter, and § 4.2's retry check reads that parameter as closely as the
/// value, so the rule reads it too.
pub struct ActivateStorageAccessValid;

impl RuleMeta for ActivateStorageAccessValid {
    fn id(&self) -> &'static str {
        "activate_storage_access_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Validate the `Activate-Storage-Access` response header, with which a server asks the user agent to activate an existing storage-access permission: `load` before loading a document, or `retry` to send the request again with unpartitioned cookies. Storage Access Headers § 4.2 makes it a Structured Field Item whose value is a Token, and defines one parameter, `allowed-origin`, a String.\n\nThe rule reads what § 4.2's two checks do with an Item that parsed, and reports each header the user agent reads and then ignores:\n\n- a value that is not a Token (`\"load\"`), or a Token other than `load` and `retry` (`Load`: Tokens keep their case);\n- a `retry` with no `allowed-origin`, which the retry check refuses outright;\n- an `allowed-origin` that is neither a String nor the Token `*`;\n- an `allowed-origin` String that is the String `\"*\"`, which matches no origin (the wildcard is the Token `*`), or that is not the request origin's serialization, asked only of a request whose `Sec-Fetch-Storage-Access` is `inactive`, the one the retry check runs for; an `Origin` writing a default port out or a capital is compared as it serializes.\n\nWhether the line parses as an Item at all is `structured_headers_valid`'s finding, as is the field written on two lines."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[STORAGE_ACCESS_HEADERS_4_2]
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
                label: Some("activate storage access before loading the document"),
                snippet: "HTTP/1.1 200 OK\nActivate-Storage-Access: load",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("retry with unpartitioned cookies, for any embedder"),
                snippet: "HTTP/1.1 401 Unauthorized\nActivate-Storage-Access: retry; allowed-origin=*",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("Tokens keep their case, so `Load` is not `load`"),
                snippet: "HTTP/1.1 200 OK\nActivate-Storage-Access: Load",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("the value is a Token, and a String is read by neither check"),
                snippet: "HTTP/1.1 200 OK\nActivate-Storage-Access: \"load\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an allowed-origin is a String or the Token `*`"),
                snippet: "HTTP/1.1 401 Unauthorized\nActivate-Storage-Access: retry; allowed-origin=example",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a retry names the embedder it trusts, and this one names none"),
                snippet: "HTTP/1.1 401 Unauthorized\nActivate-Storage-Access: retry",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("the wildcard is the Token `*`, and the String matches no origin"),
                snippet: "HTTP/1.1 401 Unauthorized\nActivate-Storage-Access: retry; allowed-origin=\"*\"",
            },
        ]
    }
}

/// A String's value: the text between its quotes, with each `\` escape taken.
// cite(RFC 9651 § 4.2.5): "If char is a backslash ("\"):"
fn string_value(written: &str) -> String {
    let inner = &written[1..written.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        out.push(if c == '\\' {
            chars.next().unwrap_or(c)
        } else {
            c
        });
    }
    out
}

impl Rule for ActivateStorageAccessValid {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Single-finding body behind an Option: each check of § 4.2 stops at
        // its first failure, and the first failure is the finding.
        let finding = || -> Option<Violation> {
            let resp = tx.response.as_ref()?;
            // One line, or nothing to read here: two lines are joined before
            // the Item is parsed, and the joined value fails it, which is
            // `structured_headers_valid`'s finding.
            // cite(Storage Access Headers § 4.2): "Let parsedHeader be the result of getting a structured field value given "Activate-Storage-Access" and "item" from response’s header list."
            let lines = crate::helpers::headers::field_lines_as_written(
                &resp.headers,
                "activate-storage-access",
            );
            let [line] = lines.as_slice() else {
                return None;
            };
            let val = crate::helpers::headers::trim_ows(line);
            if crate::helpers::structured_fields::parse_item(val).is_some() {
                return None;
            }
            let bare = crate::helpers::structured_fields::item_bare(val)?;
            let written = crate::helpers::structured_fields::bare_item_type(bare)?;

            // cite(Storage Access Headers § 4.2): "If value is not a token, return failure."
            if written != "Token" {
                return Some(ctx.report_with(
                    &ACTIVATE_STORAGE_ACCESS_VALUE_MALFORMED,
                    format!(
                        "Activate-Storage-Access is the {written} {}, and both checks read only a Token: the header activates nothing{}",
                        crate::helpers::shown::shown_in_finding(bare),
                        match written {
                            "String" => format!("; write {}", string_value(bare)),
                            _ => String::new(),
                        }
                    ),
                ));
            }
            match bare {
                "load" => return None,
                "retry" => {}
                _ => {
                    return Some(ctx.report_with(
                        &ACTIVATE_STORAGE_ACCESS_VALUE_INVALID,
                        format!(
                            "Activate-Storage-Access is '{}', and the checks act only on `load` and `retry`, compared as written: the header activates nothing{}",
                            crate::helpers::shown::shown_in_finding(bare),
                            // A Token keeps its case, so a recased keyword is
                            // the one its sender meant, and is told it.
                            ["load", "retry"]
                                .iter()
                                .find(|keyword| keyword.eq_ignore_ascii_case(bare))
                                .map_or_else(String::new, |keyword| format!("; write {keyword}"))
                        ),
                    ));
                }
            }

            // A `retry`: the parameter is how the server names the embedder
            // it trusts, and the check refuses the retry without one.
            // cite(Storage Access Headers § 4.2): "If params["allowed-origin"] does not exist, return failure."
            let Some(allowed) =
                crate::helpers::structured_fields::item_parameter(val, "allowed-origin")
            else {
                return Some(ctx.report_with(
                    &ACTIVATE_STORAGE_ACCESS_ALLOWED_ORIGIN_MISSING,
                    "Activate-Storage-Access is 'retry' with no allowed-origin parameter, and the retry check refuses a retry without one: name the embedder's origin, or `*`".into(),
                ));
            };
            let kind = crate::helpers::structured_fields::bare_item_type(allowed)?;
            // cite(Storage Access Headers § 4.2): "If allowedOrigin is a token whose value is "*", return success."
            if kind == "Token" && allowed == "*" {
                return None;
            }
            // cite(Storage Access Headers § 4.2): "If allowedOrigin is not a string, return failure."
            if kind != "String" {
                return Some(ctx.report_with(
                    &ACTIVATE_STORAGE_ACCESS_ALLOWED_ORIGIN_MALFORMED,
                    format!(
                        "Activate-Storage-Access's allowed-origin is the {kind} {}, and the retry check accepts only a String naming an origin or the Token `*`, so nothing is retried: write the embedder's origin in quotes, or `*`",
                        crate::helpers::shown::shown_in_finding(allowed),
                    ),
                ));
            }
            let named = string_value(allowed);
            if named == "*" {
                return Some(ctx.report_with(
                    &ACTIVATE_STORAGE_ACCESS_ALLOWED_ORIGIN_CONFLICTING,
                    "Activate-Storage-Access's allowed-origin is the String \"*\", which the retry check compares with the request's origin and no origin is; the wildcard is the Token: write allowed-origin=*".into(),
                ));
            }
            // The origin is compared only where the check runs: the request's
            // storage access is "inactive", which a user agent states in
            // Sec-Fetch-Storage-Access, and the value compared is the request
            // origin's serialization, which an `Origin` writing a default port
            // out or a capital does not spell.
            // cite(Storage Access Headers § 4.2): "If storageAccessStatus is not "inactive", return failure."
            // cite(Storage Access Headers § 4.2): "If the result of byte-serializing a request origin with request is not allowedOrigin’s value, then return failure."
            let status = crate::helpers::headers::first_field_line_as_written(
                &tx.request.headers,
                "sec-fetch-storage-access",
            )?;
            if crate::helpers::structured_fields::item_bare(&status)? != "inactive" {
                return None;
            }
            let origins =
                crate::helpers::headers::field_lines_as_written(&tx.request.headers, "origin");
            let [origin] = origins.as_slice() else {
                return None;
            };
            let origin = crate::helpers::headers::trim_ows(origin);
            let serialized = crate::helpers::origin::ascii_serialized_origin(origin)
                .unwrap_or_else(|| origin.to_string());
            (serialized != named).then(|| {
                ctx.report_with(
                    &ACTIVATE_STORAGE_ACCESS_ALLOWED_ORIGIN_CONFLICTING,
                    format!(
                        "Activate-Storage-Access's allowed-origin is '{}', and the request's origin serializes to '{}': the retry check compares the two as bytes, so this request is not retried",
                        crate::helpers::shown::shown_in_finding(&named),
                        crate::helpers::shown::shown_in_finding(&serialized)
                    ),
                )
            })
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ActivateStorageAccessValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// A recased keyword is told the keyword; another token is told nothing
    /// to write, since no keyword is the one it meant.
    #[rstest]
    #[case("Load", Some("; write load"))]
    #[case("RETRY", Some("; write retry"))]
    #[case("granted", None)]
    fn a_recased_keyword_is_told_the_keyword(#[case] value: &str, #[case] said: Option<&str>) {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("activate-storage-access", value)],
        );
        let found = crate::test_helpers::run_rule_all(
            &ActivateStorageAccessValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "activate_storage_access_valid",
            ]),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        match said {
            Some(said) => assert!(found[0].message.ends_with(said), "{}", found[0].message),
            None => assert!(
                found[0].message.ends_with("the header activates nothing"),
                "{}",
                found[0].message
            ),
        }
    }

    #[rstest]
    #[case::load("load", None, None)]
    #[case::retry_wildcard("retry; allowed-origin=*", None, None)]
    #[case::retry_named(
        "retry; allowed-origin=\"https://a.example\"",
        Some("https://a.example"),
        None
    )]
    #[case::retry_named_no_origin("retry; allowed-origin=\"https://a.example\"", None, None)]
    #[case::load_with_parameter("load; allowed-origin=x", None, None)]
    #[case::string("\"load\"", None, Some("activate_storage_access_value_malformed"))]
    #[case::integer("1", None, Some("activate_storage_access_value_malformed"))]
    #[case::case("Load", None, Some("activate_storage_access_value_invalid"))]
    #[case::unknown("granted", None, Some("activate_storage_access_value_invalid"))]
    #[case::retry_bare("retry", None, Some("activate_storage_access_allowed_origin_missing"))]
    #[case::retry_other_key(
        "retry; allowed_origin=*",
        None,
        Some("activate_storage_access_allowed_origin_missing")
    )]
    #[case::retry_token(
        "retry; allowed-origin=example",
        None,
        Some("activate_storage_access_allowed_origin_malformed")
    )]
    #[case::retry_boolean(
        "retry; allowed-origin",
        None,
        Some("activate_storage_access_allowed_origin_malformed")
    )]
    #[case::retry_integer(
        "retry; allowed-origin=1",
        None,
        Some("activate_storage_access_allowed_origin_malformed")
    )]
    #[case::retry_string_star(
        "retry; allowed-origin=\"*\"",
        None,
        Some("activate_storage_access_allowed_origin_conflicting")
    )]
    #[case::retry_other_origin(
        "retry; allowed-origin=\"https://a.example\"",
        Some("https://b.example"),
        Some("activate_storage_access_allowed_origin_conflicting")
    )]
    #[case::retry_trailing_slash(
        "retry; allowed-origin=\"https://a.example/\"",
        Some("https://a.example"),
        Some("activate_storage_access_allowed_origin_conflicting")
    )]
    #[case::unparsed("load;;", None, None)]
    // The origin is compared as the request origin serializes.
    #[case::retry_default_port_written(
        "retry; allowed-origin=\"https://a.example\"",
        Some("https://a.example:443"),
        None
    )]
    #[case::retry_capital_host(
        "retry; allowed-origin=\"https://a.example\"",
        Some("https://A.EXAMPLE"),
        None
    )]
    fn each_check_failure_is_reported(
        #[case] value: &str,
        #[case] origin: Option<&str>,
        #[case] expected: Option<&str>,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("activate-storage-access", value)],
        );
        if let Some(origin) = origin {
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
                ("origin", origin),
                ("sec-fetch-storage-access", "inactive"),
            ]);
        }
        let found = crate::test_helpers::run_rule_all(
            &ActivateStorageAccessValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "activate_storage_access_valid",
            ]),
        );
        assert_eq!(
            found
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            Vec::from_iter(expected),
            "{value:?} {origin:?}: {found:?}"
        );
    }

    /// The retry check runs only for a request whose storage access is
    /// inactive, so the origin is compared only there: a request stating no
    /// status, or another one, is not retried whatever the origin.
    #[rstest]
    #[case(None, false)]
    #[case(Some("none"), false)]
    #[case(Some("active"), false)]
    #[case(Some("inactive"), true)]
    fn the_origin_is_asked_only_where_the_retry_check_runs(
        #[case] status: Option<&str>,
        #[case] reported: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[(
                "activate-storage-access",
                "retry; allowed-origin=\"https://a.example\"",
            )],
        );
        let mut pairs = vec![("origin", "https://b.example")];
        if let Some(status) = status {
            pairs.push(("sec-fetch-storage-access", status));
        }
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&pairs);
        let found = crate::test_helpers::run_rule_all(
            &ActivateStorageAccessValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "activate_storage_access_valid",
            ]),
        );
        assert_eq!(!found.is_empty(), reported, "{status:?}: {found:?}");
        if reported {
            assert!(
                found[0]
                    .message
                    .contains("serializes to 'https://b.example'"),
                "{}",
                found[0].message
            );
        }
    }

    #[test]
    fn two_lines_are_left_to_the_structured_field_reader() {
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[
                ("activate-storage-access", "Load"),
                ("activate-storage-access", "Load"),
            ],
        );
        assert!(crate::test_helpers::run_rule_all(
            &ActivateStorageAccessValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "activate_storage_access_valid",
            ]),
        )
        .is_empty());
    }
}
