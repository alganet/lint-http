// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::headers::combined_field_value_as_written;
use crate::helpers::shown::shown_in_finding;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::critical_ch::{
    CLIENT_HINT_RELIABILITY_3, CRITICAL_CH_ACCEPT_CH_MISSING, CRITICAL_CH_MEMBER_INVALID,
    CRITICAL_CH_VARY_MISSING,
};
use crate::violations::structured_fields::{
    STRUCTURED_FIELD_CHARACTER_FORBIDDEN, STRUCTURED_FIELD_INNER_LIST_MALFORMED,
    STRUCTURED_FIELD_KEY_MALFORMED, STRUCTURED_FIELD_MEMBER_EMPTY, STRUCTURED_FIELD_VALUE_EMPTY,
    STRUCTURED_FIELD_VALUE_MALFORMED,
};
use crate::violations::ViolationDef;

/// The value's own grammar first: a parse failure is the shared
/// structured-field entries', since no registry types the field for the rule
/// that reads them, and a member of another type is this field's. Then two
/// entries from one sentence, split by the field the hint is missing from,
/// since the cost and the repair differ.
static DECLARED: &[&ViolationDef] = &[
    &CRITICAL_CH_MEMBER_INVALID,
    &CRITICAL_CH_ACCEPT_CH_MISSING,
    &CRITICAL_CH_VARY_MISSING,
    &STRUCTURED_FIELD_CHARACTER_FORBIDDEN,
    &STRUCTURED_FIELD_MEMBER_EMPTY,
    &STRUCTURED_FIELD_KEY_MALFORMED,
    &STRUCTURED_FIELD_VALUE_EMPTY,
    &STRUCTURED_FIELD_VALUE_MALFORMED,
    &STRUCTURED_FIELD_INNER_LIST_MALFORMED,
];

/// Reads a response's `Critical-CH` against its own `Accept-CH` and `Vary`.
pub struct CriticalChValid;

impl RuleMeta for CriticalChValid {
    fn id(&self) -> &'static str {
        "critical_ch_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Critical-CH Hints Opted In and Varied On")
    }

    fn description(&self) -> &'static str {
        "Reads a response's `Critical-CH`, the hints its content depends on, against the same response's `Accept-CH` and `Vary`: the draft defining the field asks each hint it names to be in both.\n\n**The value is read first.** The draft's §3 has it be an sf-list whose members are Tokens, the sentence RFC 8942 §3.1 states for `Accept-CH`. A value that fails RFC 9651 parsing is discarded by a user agent, so it is reported once, under the structured-field entry for the failure, and its hints are not read; a member that parses as a String, an Inner List or a number is `critical_ch_member_invalid`, since no hint is found in it.\n\n**Missing from `Accept-CH`**, the hint is one a user agent does not send, so the retry `Critical-CH` exists to cause never happens. **Missing from `Vary`**, the response varies on a request field it does not name, and a cache serves the variant chosen for one client's hint to every other; a `Vary: *` names every field, and a response no cache may store (RFC 9111 §3: an OPTIONS answer, a `no-store`, a 403 stating no lifetime) is not asked, since it mixes no variants. Each is one finding per response, naming every hint it concerns. Over a plain `http` target to a host other than the user agent's own machine, RFC 8942 §3.1 has the opt-in ignored as well, so the `Accept-CH` finding's repair also says to serve the response over https. A user agent asks whether to retry only on the answer to a top-level navigation (Client Hints Infrastructure §3.3), so on the answer to a request whose `Sec-Fetch-Dest` names a subresource, a frame or a worker, each finding about the value or the opt-in says no browser reads the field there, in place of the retry it would cost, and the transport is not added to the repair; the `Vary` finding is a cache's and reads the same on any answer.\n\n**Only hints are read.** A member that is neither `save-data` nor a `sec-ch-` name is no client hints token, so no user agent sends it and neither absence costs anything; its `Accept-CH` copy is `accept_ch_member_ignored`'s. The seven legacy names Chromium still decodes (`DPR`, `Width`, `Viewport-Width`, `Device-Memory`, `RTT`, `Downlink`, `ECT`) are the exception, and are read as hints. Names are compared without regard to case, and whether `Critical-CH` parses as a List is `structured_headers_valid`'s question."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            CLIENT_HINT_RELIABILITY_3,
            crate::violations::accept_ch::RFC_8942_3_1,
            crate::violations::structured_fields::RFC_9651_4_2,
            crate::violations::structured_fields::RFC_9651_4_2_1_2,
            crate::violations::structured_fields::RFC_9651_4_2_2,
            crate::violations::structured_fields::RFC_9651_4_2_3_1,
            crate::violations::structured_fields::RFC_9651_4_2_3_3,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The server**, which names the hints its own content depends on.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nAccept-CH: Sec-CH-Prefers-Color-Scheme\nCritical-CH: Sec-CH-Prefers-Color-Scheme\nVary: Sec-CH-Prefers-Color-Scheme",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(caches do not learn the response varies on the hint)"),
                snippet: "HTTP/1.1 200 OK\nAccept-CH: Sec-CH-Prefers-Color-Scheme\nCritical-CH: Sec-CH-Prefers-Color-Scheme\nVary: Accept-Encoding",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a critical hint the response does not opt in to)"),
                snippet: "HTTP/1.1 200 OK\nAccept-CH: Sec-CH-UA-Platform\nCritical-CH: Sec-CH-UA-Model\nVary: Sec-CH-UA-Model",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(a critical hint written as a String, which names no hint)"),
                snippet: "HTTP/1.1 200 OK\nAccept-CH: Sec-CH-UA-Model\nCritical-CH: \"Sec-CH-UA-Model\"\nVary: Sec-CH-UA-Model",
            },
        ]
    }
}

/// The lowercased Tokens a client-hints List names, a member's parameters
/// left off: both fields are an `sf-list` of Tokens.
fn hint_names(value: &str) -> Vec<String> {
    crate::helpers::list::list_members(value)
        .map(|m| {
            crate::helpers::structured_fields::split_item(m)
                .0
                .to_ascii_lowercase()
        })
        .collect()
}

impl Rule for CriticalChValid {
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
        let Some(critical) = combined_field_value_as_written(&resp.headers, "critical-ch") else {
            return Vec::new();
        };
        // The value's own grammar, read over the joined lines as RFC 9651
        // § 4.2 parses them. A failure discards the field, so it is the one
        // finding: no hint in it is read, and a hint reading would name a
        // member the parse never produced.
        // cite(draft-davidben-http-client-hint-reliability-03 § 3): "It is a Structured Header [RFC8941] whose value MUST be an sf-list (Section 3.1 of [RFC8941]) whose members are tokens (Section 3.3.4 of [RFC8941])."
        // cite(RFC 9651 § 4.2): "If parsing fails, either the entire field value MUST be ignored (i.e., treated as if the field were not present in the section), or alternatively the complete HTTP message MUST be treated as malformed."
        let joined =
            crate::helpers::structured_fields::joined_input_string(&resp.headers, "critical-ch")
                .unwrap_or_default();
        // A user agent asks whether to retry only for the answer to a
        // top-level navigation, so on any other answer what the value costs
        // is that nothing reads it, and the finding says that instead.
        // cite(Client Hints Infrastructure § 3.3): "If the top-level browsing context does not equal browsingContext, abort these steps."
        let beneath = crate::helpers::fetch_destination::beneath_top_level(&tx.request.headers);
        let unread = beneath
            .as_deref()
            .map(crate::helpers::fetch_destination::no_top_level_reader);
        let unparsed = |def: &'static ViolationDef, why: &str| {
            vec![ctx.report_with(
                def,
                format!(
                    "Critical-CH '{}' fails Structured Fields parsing: {why}; {}",
                    shown_in_finding(&joined),
                    unread
                        .clone()
                        .unwrap_or_else(|| "a user agent discards the field, so no \
                         hint in it is critical and the request is never retried for one"
                            .to_string()),
                ),
            )]
        };
        if let Some(why) = crate::helpers::structured_fields::sf_field_bytes_invalid(&joined) {
            return unparsed(&STRUCTURED_FIELD_CHARACTER_FORBIDDEN, why);
        }
        if let Some(defect) = crate::helpers::structured_fields::parse_list(&joined) {
            return unparsed(
                crate::violations::structured_fields::structured_field_defect(defect.kind),
                &defect.message,
            );
        }
        let mut out = invalid_members(&joined, unread.as_deref(), ctx);
        let accept_ch = combined_field_value_as_written(&resp.headers, "accept-ch")
            .map(|v| hint_names(&v))
            .unwrap_or_default();
        let vary = crate::helpers::vary::vary_nomination(&resp.headers);

        // Only hints: a member of neither client-hints-token shape is sent by
        // no user agent, so neither absence costs anything for it -- except
        // the seven legacy names Chromium still decodes, for Critical-CH as
        // for Accept-CH (`accept_ch_valid` reads them the same way). This
        // said no user agent sends them, so `Critical-CH: DPR` with no `DPR`
        // in Accept-CH lost the retry and drew nothing.
        // cite(Client Hints Infrastructure § 7.1): "A client hints token is a byte-lowercase representation of one of Save-Data"
        const LEGACY: [&str; 7] = [
            "dpr",
            "width",
            "viewport-width",
            "device-memory",
            "rtt",
            "downlink",
            "ect",
        ];
        let hints: Vec<String> = hint_names(&critical)
            .into_iter()
            .filter(|n| {
                n == "save-data" || n.starts_with("sec-ch-") || LEGACY.contains(&n.as_str())
            })
            .collect();
        let listed = |missing: &[&String]| {
            missing
                .iter()
                .map(|h| format!("'{}'", shown_in_finding(h)))
                .collect::<Vec<_>>()
                .join(", ")
        };

        // cite(draft-davidben-http-client-hint-reliability-03 § 3): "Each token listed in the Critical-CH header SHOULD additionally be present in the Accept-CH and Vary response headers."
        let not_opted: Vec<&String> = hints.iter().filter(|h| !accept_ch.contains(h)).collect();
        if !not_opted.is_empty() {
            // Over a plain `http` target the opt-in is ignored as well, so
            // adding the hint there changes nothing on its own, and the repair
            // says what does.
            // cite(RFC 8942 § 3.1): "The opt-in MUST be ignored if delivered over non-secure transport (using a scheme different from HTTPS)."
            let transport = if unread.is_none()
                && crate::helpers::request_target::target_is_known_insecure(
                    &tx.request.uri,
                    &tx.request.headers,
                ) {
                " and serve the response over https, since RFC 8942 \u{a7}3.1 has a user agent \
                 ignore an Accept-CH answering this http request"
            } else {
                ""
            };
            out.push(ctx.report_with(
                &CRITICAL_CH_ACCEPT_CH_MISSING,
                format!(
                    "Critical-CH names {} and the response's Accept-CH does not{}: add {} to \
                     Accept-CH{transport}",
                    listed(&not_opted),
                    unread.as_ref().map_or_else(
                        || {
                            ", so a user agent sends no such hint and never retries the request \
                            for it"
                                .to_string()
                        },
                        |clause| format!("; {clause}"),
                    ),
                    if not_opted.len() == 1 { "it" } else { "each" },
                ),
            ));
        }
        // A `*` names every field, so nothing is missing from it. And the cost
        // is a cache's: a response no cache may store (a 403 with no stated
        // lifetime, an OPTIONS answer, a `no-store`) mixes no variants, so the
        // question is asked only of a response one could keep.
        let storable = crate::helpers::stored_response::response_is_storable(
            &tx.request.method,
            &tx.request.headers,
            resp.status,
            &resp.headers,
        );
        let unvaried: Vec<&String> = match &vary {
            _ if !storable => Vec::new(),
            crate::helpers::vary::VaryNomination::Wildcard => Vec::new(),
            crate::helpers::vary::VaryNomination::Fields(fields) => {
                hints.iter().filter(|h| !fields.contains(h)).collect()
            }
        };
        if !unvaried.is_empty() {
            out.push(ctx.report_with(
                &CRITICAL_CH_VARY_MISSING,
                format!(
                    "Critical-CH says this response's content depends on {} and its Vary does \
                     not name {}, so a cache storing it serves the variant chosen for one \
                     client's hint to a client whose hint differs: add {} to Vary",
                    listed(&unvaried),
                    if unvaried.len() == 1 { "it" } else { "them" },
                    if unvaried.len() == 1 { "it" } else { "each" },
                ),
            ));
        }
        out
    }
}

/// Each member of a parsed `Critical-CH` that is not a Token: a String, an
/// Inner List, a number. A user agent matching the members against the hints
/// it would send finds none in one of these, so the request is not retried
/// for it. The reading `accept_ch_valid` gives `Accept-CH`'s members, from
/// the same sentence.
fn invalid_members(
    value: &str,
    unread: Option<&str>,
    ctx: &crate::rules::RuleContext<'_>,
) -> Vec<Violation> {
    use crate::helpers::structured_fields::{
        bare_item_type, split_commas_outside_quotes, split_item,
    };
    let mut out = Vec::new();
    for member in split_commas_outside_quotes(value) {
        let member = crate::helpers::headers::trim_ows(member);
        if member.is_empty() {
            continue;
        }
        let (bare, kind) = if member.starts_with('(') {
            (
                member.find(')').map_or(member, |at| &member[..=at]),
                Some("Inner List"),
            )
        } else {
            let bare = split_item(member).0;
            (bare, bare_item_type(bare))
        };
        if kind == Some("Token") {
            continue;
        }
        let repair = match bare.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
            Some(inner) if crate::helpers::structured_fields::is_valid_token_like(inner) => {
                format!(": write it as the Token {}", shown_in_finding(inner))
            }
            _ if kind == Some("Inner List") => {
                ": write each hint as a member of its own, separated by commas".to_string()
            }
            _ => String::new(),
        };
        out.push(ctx.report_with(
            &CRITICAL_CH_MEMBER_INVALID,
            format!(
                "Critical-CH writes the {} {} as a member, where the draft defining it has every \
                 member be a Token naming a hint{}{repair}",
                kind.unwrap_or("item"),
                shown_in_finding(bare),
                unread.map_or_else(
                    || {
                        ", so a user agent finds no hint in this one and never retries the \
                        request for it"
                            .to_string()
                    },
                    |clause| format!("; {clause}"),
                ),
            ),
        ));
    }
    out
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &CriticalChValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn ids(headers: &[(&str, &str)]) -> Vec<String> {
        crate::test_helpers::run_rule_all(
            &CriticalChValid,
            &crate::test_helpers::make_test_transaction_with_response(200, headers),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["critical_ch_valid"]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect()
    }

    /// A user agent asks whether to retry only on the answer to a top-level
    /// navigation, so on a frame's or a subresource's answer each finding
    /// says nothing reads the field, and the transport is not added to the
    /// repair; the cache's question is the same on any answer.
    #[rstest]
    #[case(Some("iframe"), "https://example/", "Sec-CH-A", &["critical_ch_accept_ch_missing", "critical_ch_vary_missing"], true)]
    #[case(Some("script"), "http://example/", "\"Sec-CH-A\"", &["critical_ch_member_invalid"], true)]
    #[case(Some("image"), "https://example/", "Sec-CH-A Sec-CH-B", &["structured_field_value_malformed"], true)]
    #[case(Some("document"), "https://example/", "Sec-CH-A", &["critical_ch_accept_ch_missing", "critical_ch_vary_missing"], false)]
    fn beneath_a_top_level_navigation_nothing_retries(
        #[case] dest: Option<&str>,
        #[case] target: &str,
        #[case] value: &str,
        #[case] expected: &[&str],
        #[case] unread: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("critical-ch", value)],
        );
        tx.request.uri = target.into();
        if let Some(dest) = dest {
            tx.request
                .headers
                .insert("sec-fetch-dest", dest.parse().unwrap());
        }
        let found = crate::test_helpers::run_rule_all(
            &CriticalChValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["critical_ch_valid"]),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, expected, "{found:?}");
        for v in found
            .iter()
            .filter(|v| v.violation != "critical_ch_vary_missing")
        {
            assert_eq!(
                v.message.contains("no top-level navigation"),
                unread,
                "{}",
                v.message
            );
            assert_eq!(v.message.contains("retr"), !unread, "{}", v.message);
            assert!(
                !v.message.contains("serve the response over https"),
                "{}",
                v.message
            );
        }
    }

    /// Each field's absence is its own entry; a `Vary: *` names every field;
    /// a member that is no hint by its shape is not read; names compare
    /// without regard to case.
    #[rstest]
    #[case::both(&[("critical-ch", "Sec-CH-A"), ("accept-ch", "sec-ch-a"), ("vary", "Sec-CH-A")], &[])]
    #[case::no_vary(&[("critical-ch", "Sec-CH-A"), ("accept-ch", "Sec-CH-A"), ("vary", "Accept-Encoding")], &["critical_ch_vary_missing"])]
    #[case::vary_star(&[("critical-ch", "Sec-CH-A"), ("accept-ch", "Sec-CH-A"), ("vary", "*")], &[])]
    #[case::no_accept_ch(&[("critical-ch", "Sec-CH-A"), ("vary", "Sec-CH-A")], &["critical_ch_accept_ch_missing"])]
    #[case::neither(&[("critical-ch", "Sec-CH-A")], &["critical_ch_accept_ch_missing", "critical_ch_vary_missing"])]
    #[case::no_hint(&[("critical-ch", "UA-Arch"), ("accept-ch", "UA-Arch")], &[])]
    // A legacy name Chromium still decodes is a hint here too (A630).
    #[case::legacy_dpr(&[("critical-ch", "DPR")], &["critical_ch_accept_ch_missing", "critical_ch_vary_missing"])]
    #[case::legacy_both(&[("critical-ch", "DPR, ECT"), ("accept-ch", "DPR, ECT"), ("vary", "DPR, ECT")], &[])]
    #[case::legacy_no_vary(&[("critical-ch", "Device-Memory"), ("accept-ch", "Device-Memory")], &["critical_ch_vary_missing"])]
    #[case::absent(&[("accept-ch", "Sec-CH-A")], &[])]
    #[case::not_storable(&[("critical-ch", "Sec-CH-A"), ("accept-ch", "Sec-CH-A"), ("cache-control", "no-store")], &[])]
    fn each_field_is_asked_for_each_hint(
        #[case] headers: &[(&str, &str)],
        #[case] expected: &[&str],
    ) {
        assert_eq!(ids(headers), expected, "{headers:?}");
    }

    /// Over a plain `http` target an added `Accept-CH` is ignored too, so the
    /// repair names the transport; over `https` it does not.
    #[rstest]
    #[case("http://example.com/", true)]
    #[case("https://example.com/", false)]
    #[case("http://localhost/", false)]
    fn the_repair_names_the_transport_it_needs(#[case] target: &str, #[case] named: bool) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("critical-ch", "Sec-CH-A"), ("vary", "Sec-CH-A")],
        );
        tx.request.uri = target.into();
        let found = crate::test_helpers::run_rule_all(
            &CriticalChValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["critical_ch_valid"]),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            found[0].message.contains("serve the response over https"),
            named,
            "{target}: {}",
            found[0].message
        );
    }

    /// The value's own grammar: a parse failure is the one finding, and a
    /// member of another type names no hint. Accept-CH and Vary name both
    /// hints on every row, so the hint entries have nothing to say.
    #[rstest]
    #[case::string("\"Sec-CH-A\"", &["critical_ch_member_invalid"])]
    #[case::inner_list("(Sec-CH-A)", &["critical_ch_member_invalid"])]
    #[case::integer("1", &["critical_ch_member_invalid"])]
    #[case::comma_missing("Sec-CH-A Sec-CH-B", &["structured_field_value_malformed"])]
    #[case::member_empty("Sec-CH-A,,Sec-CH-B", &["structured_field_member_empty"])]
    #[case::trailing_comma("Sec-CH-A,", &["structured_field_member_empty"])]
    #[case::outside_ascii("Sec-CH-\u{e9}", &["structured_field_character_forbidden"])]
    #[case::parameter("Sec-CH-A;x=1", &[])]
    #[case::two_hints("Sec-CH-A, Sec-CH-B", &[])]
    fn the_value_is_an_sf_list_of_tokens(#[case] value: &str, #[case] expected: &[&str]) {
        assert_eq!(
            ids(&[
                ("critical-ch", value),
                ("accept-ch", "Sec-CH-A, Sec-CH-B"),
                ("vary", "Sec-CH-A, Sec-CH-B"),
            ]),
            expected,
            "{value}"
        );
    }

    /// The member finding names the member and the Token to write.
    #[test]
    fn a_member_finding_names_what_to_write() {
        let found = crate::test_helpers::run_rule_all(
            &CriticalChValid,
            &crate::test_helpers::make_test_transaction_with_response(
                200,
                &[
                    ("critical-ch", "\"Sec-CH-A\""),
                    ("accept-ch", "Sec-CH-A"),
                    ("vary", "Sec-CH-A"),
                ],
            ),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["critical_ch_valid"]),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].message.contains("String \"Sec-CH-A\" as a member")
                && found[0].message.ends_with("write it as the Token Sec-CH-A"),
            "{}",
            found[0].message
        );
    }

    /// One finding per response, naming every hint it concerns.
    #[test]
    fn a_finding_names_every_hint_it_concerns() {
        let found = crate::test_helpers::run_rule_all(
            &CriticalChValid,
            &crate::test_helpers::make_test_transaction_with_response(
                200,
                &[
                    ("critical-ch", "Sec-CH-A, Sec-CH-B"),
                    ("accept-ch", "Sec-CH-A, Sec-CH-B"),
                ],
            ),
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["critical_ch_valid"]),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].message.contains("'sec-ch-a', 'sec-ch-b'"),
            "{}",
            found[0].message
        );
    }
}
