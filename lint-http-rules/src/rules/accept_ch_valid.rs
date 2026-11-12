// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::shown::shown_in_finding;
use crate::helpers::structured_fields::{bare_item_type, split_commas_outside_quotes, split_item};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::accept_ch::{
    ACCEPT_CH_CONFLICTING, ACCEPT_CH_MEMBER_IGNORED, ACCEPT_CH_MEMBER_INVALID,
    ACCEPT_CH_MEMBER_OBSOLETE, ACCEPT_CH_MEMBER_REDUNDANT, CLIENT_HINTS_3_2, CLIENT_HINTS_7_1,
    CLIENT_HINTS_7_3, MDN_DEVICE_MEMORY, MDN_DPR, MDN_VIEWPORT_WIDTH, MDN_WIDTH, RFC_8942_3_1,
};
use crate::violations::ViolationDef;

/// The type of a member, and the transport the response answered. Whether the
/// field parses as a List is `structured_headers_valid`'s.
static DECLARED: &[&ViolationDef] = &[
    &ACCEPT_CH_MEMBER_INVALID,
    &ACCEPT_CH_CONFLICTING,
    &ACCEPT_CH_MEMBER_IGNORED,
    &ACCEPT_CH_MEMBER_OBSOLETE,
    &ACCEPT_CH_MEMBER_REDUNDANT,
];

/// An `Accept-CH` response header read for the members RFC 8942 § 3.1 gives
/// it.
pub struct AcceptChValid;

impl RuleMeta for AcceptChValid {
    fn id(&self) -> &'static str {
        "accept_ch_valid"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("Accept-CH Members Are Tokens")
    }

    fn description(&self) -> &'static str {
        "Reads each member of an `Accept-CH` response header for the type RFC 8942 §3.1 gives it: \"Its value MUST be an sf-list (Section 3.1 of [RFC8941]) whose members are Tokens\". A member of another type — a hint written as a String, an Inner List of hints, a number — is reported, with the Token to write, since a user agent matching the members against the hints it knows finds none there.\n\n**What this rule does not decide.** Whether the field parses as a List is `structured_headers_valid`'s finding, and a field that does not parse is not read here. Whether a Token names a hint is read by its shape alone: Client Hints Infrastructure §3.2 keeps a member only if it is a client hints token, and every one of those is `save-data` or a `sec-ch-` name (§7.1, and the documents that add hints add prefixed ones), so a Token of neither shape — `ua-model`, `platform` — is dropped, and is reported at `warn` with the prefixed name where the member reads as one. A prefixed name no document defines is not read: that is a question about a list that grows.\n\n**The hints sent by default.** `ua`, `ua-mobile` and `ua-platform` are dropped too, but each reads as a hint in §7.3's low-entropy table, which a user agent sends on every request with no opt-in: these are reported at `info` as redundant, with deleting the member as the repair.\n\n**The legacy names a browser still sends.** Chromium, the engine that sends client hints, still decodes `dpr`, `width`, `viewport-width` and `device-memory` and sends the old header for each, and MDN marks each name deprecated, standardized under a `Sec-CH-` one that is now preferred: these are reported at `info` as obsolete, with the prefixed name. `rtt`, `downlink` and `ect` are not reported: no engine sends a prefixed form of the network hints, and MDN documents the opt-in by the unprefixed name, so renaming them would turn the hint off.\n\n**The transport.** §3.1: \"The opt-in MUST be ignored if delivered over non-secure transport\". An `Accept-CH` answering a request whose target is a plain `http` URL to a host other than the user agent's own machine is reported, since no hint it names will be sent; an origin-form target states no scheme and is not read for this, and `http://localhost` is a secure context browsers act on the field in.\n\n**Only a top-level navigation's answer is read by a browser.** Client Hints Infrastructure §3.2 updates the hint set from the response to a navigation and aborts unless the context is top-level, so on the answer to a request whose `Sec-Fetch-Dest` names a subresource, a frame (`iframe`, `frame`, `embed`, `object`) or a worker, nothing reads the field. A member's finding still stands there and says no browser reads the header, in place of what one would send; the transport is not asked, since the opt-in it costs is never read either."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_8942_3_1,
            CLIENT_HINTS_3_2,
            CLIENT_HINTS_7_1,
            CLIENT_HINTS_7_3,
            MDN_DPR,
            MDN_DEVICE_MEMORY,
            MDN_VIEWPORT_WIDTH,
            MDN_WIDTH,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// A response header: the server opts in to the hints it names.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 200 OK\nAccept-CH: Sec-CH-UA-Model, Sec-CH-UA-Platform-Version",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a hint written as a String"),
                snippet: "HTTP/1.1 200 OK\nAccept-CH: Sec-CH-UA-Platform, \"Sec-CH-UA-Model\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an early draft's hint name, which is no client hints token"),
                snippet: "HTTP/1.1 200 OK\nAccept-CH: Sec-CH-UA-Platform, UA-Model",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an early draft's name for a hint a user agent sends by default"),
                snippet: "HTTP/1.1 200 OK\nAccept-CH: Sec-CH-UA-Model, UA-Mobile",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a legacy hint name, standardized under a Sec-CH- one"),
                snippet: "HTTP/1.1 200 OK\nAccept-CH: Sec-CH-UA-Platform, DPR",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("a network hint, which no engine sends under a Sec-CH- name"),
                snippet: "HTTP/1.1 200 OK\nAccept-CH: Sec-CH-UA-Platform, RTT, ECT",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("hints grouped in an Inner List"),
                snippet: "HTTP/1.1 200 OK\nAccept-CH: (Sec-CH-UA-Platform Sec-CH-UA-Model)",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an opt-in on a response to a plain http request, which a user agent ignores"),
                snippet: "> GET http://example.com/ HTTP/1.1\n> Host: example.com\n\n< HTTP/1.1 200 OK\n< Accept-CH: Sec-CH-UA-Model",
            },
        ]
    }
}

impl Rule for AcceptChValid {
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
        // A List is a structure over the whole field, so the lines are joined
        // before it is parsed, as RFC 9651 § 4.2 has a parser do.
        // cite(RFC 9651 § 4.2): "When generating input_bytes, parsers MUST combine all field lines in the same section (header or trailer) that case-insensitively match the field name into one comma-separated field-value, as per Section 5.2 of [HTTP]; this assures that the entire field value is processed correctly."
        let Some(value) =
            crate::helpers::structured_fields::joined_input_string(&resp.headers, "accept-ch")
        else {
            return Vec::new();
        };
        // An empty value parses, as a List naming no hint: there is no opt-in
        // for a user agent to ignore, over any transport.
        // cite(RFC 9651 § 4.2.1): "No structured data has been found; return members (which is empty)."
        if crate::helpers::structured_fields::parse_list(&value).is_some()
            || crate::helpers::headers::trim_ows(&value).is_empty()
        {
            return Vec::new();
        }
        let mut out = Vec::new();
        // A user agent reads the field only from the answer to a top-level
        // navigation: a subresource's, a frame's or a worker's answer updates
        // no hint set, so what a member costs is said only where one is read,
        // and the transport, whose cost is that opt-in, is not asked at all.
        // cite(Client Hints Infrastructure § 3.2): "If the top-level browsing context does not equal browsingContext, abort these steps."
        let beneath = crate::helpers::fetch_destination::beneath_top_level(&tx.request.headers);
        let consequence = |otherwise: &str| match &beneath {
            Some(dest) => format!(
                "; {}",
                crate::helpers::fetch_destination::no_top_level_reader(dest)
            ),
            None => otherwise.to_string(),
        };
        // cite(RFC 8942 § 3.1): "The opt-in MUST be ignored if delivered over non-secure transport (using a scheme different from HTTPS)."
        if beneath.is_none()
            && crate::helpers::request_target::target_is_known_insecure(
                &tx.request.uri,
                &tx.request.headers,
            )
        {
            out.push(ctx.report_with(
                &ACCEPT_CH_CONFLICTING,
                format!(
                    "Accept-CH answers the http request '{}', and RFC 8942 \u{a7}3.1 has a user agent ignore an opt-in delivered over a transport that is not secure, so none of the hints it names is sent on later requests: serve the response over https",
                    shown_in_finding(&tx.request.uri)
                ),
            ));
        }
        // cite(RFC 8942 § 3.1): "Its value MUST be an sf-list (Section 3.1 of [RFC8941]) whose members are Tokens (Section 3.3.4 of [RFC8941])."
        for member in split_commas_outside_quotes(&value) {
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
                // Every client hints token is `save-data` or a `sec-ch-` name,
                // in § 7.1's list and in the documents that add to it, so a
                // Token of neither shape is one a user agent drops, but for
                // the legacy names Chromium still decodes, read first. A
                // prefixed name no document defines is left alone: that is a
                // question about a list that grows.
                // cite(Client Hints Infrastructure § 3.2): "If hint is a client hints token add it to hintSet"
                // cite(Client Hints Infrastructure § 7.1): "A client hints token is a byte-lowercase representation of one of Save-Data"
                let name = bare.to_ascii_lowercase();
                // The network hints: Chromium sends `RTT`, `Downlink` and
                // `ECT` for these names and decodes no prefixed form, so the
                // unprefixed name is the one that gets the hint sent.
                // cite(MDN RTT): "A server first needs to opt in to receive the RTT header by sending the Accept-CH response header containing RTT."
                if matches!(name.as_str(), "rtt" | "downlink" | "ect") {
                    continue;
                }
                // cite(MDN DPR): "The DPR header was standardized as Sec-CH-DPR and the new name is now preferred."
                if matches!(
                    name.as_str(),
                    "dpr" | "width" | "viewport-width" | "device-memory"
                ) {
                    let shown = shown_in_finding(bare);
                    out.push(ctx.report_with(
                        &ACCEPT_CH_MEMBER_OBSOLETE,
                        format!(
                            "Accept-CH names '{shown}', the legacy name of the hint standardized as \
                             'sec-ch-{name}'{}: write 'sec-ch-{name}', and read the hint from the \
                             Sec-CH-{} request header",
                            consequence(&format!(
                                ", which Chromium still sends as a '{shown}' request header, \
                                 while a user agent keeping only client hints tokens drops the member"
                            )),
                            legacy_header_suffix(&name),
                        ),
                    ));
                    continue;
                }
                // The early-draft names of the low-entropy hints: the member is
                // dropped, and the hint it reads as is sent without it.
                // cite(Client Hints Infrastructure § 5): "For each client hints token lowEntropyHint in the registry’s low entropy hint table, append lowEntropyHint to hintSet."
                if matches!(name.as_str(), "ua" | "ua-mobile" | "ua-platform") {
                    out.push(ctx.report_with(
                        &ACCEPT_CH_MEMBER_REDUNDANT,
                        format!(
                            "Accept-CH names '{}', which is no client hints token: every one is \
                             Save-Data or a Sec-CH- name{}; the hint it reads as, 'sec-ch-{name}', \
                             is in the low-entropy hint table and is sent on every request with no \
                             opt-in, so the member asks for nothing: delete it",
                            shown_in_finding(bare),
                            consequence(", so a user agent drops the member"),
                        ),
                    ));
                    continue;
                }
                if name != "save-data" && !name.starts_with("sec-ch-") {
                    out.push(ctx.report_with(
                        &ACCEPT_CH_MEMBER_IGNORED,
                        format!(
                            "Accept-CH names '{}', which is no client hints token: every one is \
                             Save-Data or a Sec-CH- name{}{}",
                            shown_in_finding(bare),
                            consequence(
                                ", so a user agent adds this member to no hint set and sends \
                                 nothing for it"
                            ),
                            prefixed_hint(&name)
                                .map(|h| format!("; the hint is named '{h}'"))
                                .unwrap_or_default()
                        ),
                    ));
                }
                continue;
            }
            let shown = shown_in_finding(bare);
            let repair = match bare.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
                Some(inner) if crate::helpers::structured_fields::is_valid_token_like(inner) => {
                    format!(": write it as the Token {}", shown_in_finding(inner))
                }
                _ if kind == Some("Inner List") => {
                    ": write each hint as a member of its own, separated by commas".to_string()
                }
                _ => String::new(),
            };
            // What it costs is not this member alone where the user agent is
            // Chromium: its client-hints parser reads the field as a List of
            // Tokens and returns no hint at all when any member is not one, so
            // `Sec-CH-UA-Platform, "Sec-CH-UA-Model"` opts in to neither.
            // Client Hints Infrastructure § 3.2 does not say which, so the
            // sentence names both readings.
            out.push(ctx.report_with(
                &ACCEPT_CH_MEMBER_INVALID,
                format!(
                    "Accept-CH writes the {} {shown} as a member, where RFC 8942 \u{a7}3.1 has every member be a Token naming a hint{}{repair}",
                    kind.unwrap_or("item"),
                    consequence(", so a user agent matching the members against the hints it knows opts in to nothing for this one, and Chromium's, which drops the whole field when a member is no Token, opts in to none of the hints it names"),
                ),
            ));
        }
        out
    }
}

/// The request header a legacy hint is standardized as, after `Sec-CH-`,
/// spelled as MDN spells it.
fn legacy_header_suffix(name: &str) -> &'static str {
    match name {
        "dpr" => "DPR",
        "width" => "Width",
        "viewport-width" => "Viewport-Width",
        _ => "Device-Memory",
    }
}

/// The `Sec-CH-` name an unprefixed member reads as, when it reads as one:
/// `viewport-height` is `sec-ch-viewport-height` and `ua-model` is
/// `sec-ch-ua-model`. A bare `platform` could be `sec-ch-ua-platform` or a
/// hint meant by another name, and is offered nothing. The legacy names a
/// user agent still sends, and the names of the hints it sends by default,
/// are read before this, and are not here.
fn prefixed_hint(name: &str) -> Option<String> {
    const SUFFIXES: &[&str] = &[
        "viewport-height",
        "prefers-color-scheme",
        "prefers-reduced-motion",
        "ua-arch",
        "ua-bitness",
        "ua-form-factors",
        "ua-full-version",
        "ua-full-version-list",
        "ua-model",
        "ua-platform-version",
        "ua-wow64",
    ];
    SUFFIXES.contains(&name).then(|| format!("sec-ch-{name}"))
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &AcceptChValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// Over `https`, so the member is the only question asked.
    fn run(value: &str) -> Vec<Violation> {
        let mut tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("accept-ch", value)]);
        tx.request.uri = "https://example.com/".into();
        crate::test_helpers::run_rule_all(
            &AcceptChValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&AcceptChValid),
        )
    }

    /// A Token of neither client-hints-token shape is reported, with the
    /// prefixed name where the member reads as one; `save-data` and every
    /// `sec-ch-` name are not, a name no document defines included.
    #[rstest]
    #[case("Viewport-Height", Some("'sec-ch-viewport-height'"))]
    #[case("ua-model", Some("'sec-ch-ua-model'"))]
    #[case("platform", None)]
    #[case("mobile", None)]
    fn an_unprefixed_member_is_dropped(#[case] member: &str, #[case] hint: Option<&str>) {
        let found = run(&format!("Sec-CH-UA, {member}"));
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, ["accept_ch_member_ignored"], "{found:?}");
        match hint {
            Some(h) => assert!(found[0].message.contains(h), "{}", found[0].message),
            None => assert!(
                !found[0].message.contains("the hint is named"),
                "{}",
                found[0].message
            ),
        }
    }

    /// A legacy name Chromium still sends the old header for is obsolete, not
    /// dropped, and the finding names the prefixed member and request header.
    #[rstest]
    #[case("DPR", "'sec-ch-dpr'", "Sec-CH-DPR request header")]
    #[case("width", "'sec-ch-width'", "Sec-CH-Width request header")]
    #[case(
        "Viewport-Width",
        "'sec-ch-viewport-width'",
        "Sec-CH-Viewport-Width request header"
    )]
    #[case(
        "device-memory",
        "'sec-ch-device-memory'",
        "Sec-CH-Device-Memory request header"
    )]
    fn a_legacy_name_still_sent_is_obsolete(
        #[case] member: &str,
        #[case] token: &str,
        #[case] header: &str,
    ) {
        let found = run(&format!("Sec-CH-UA, {member}"));
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, ["accept_ch_member_obsolete"], "{found:?}");
        let m = &found[0].message;
        assert!(m.contains(token) && m.contains(header), "{m}");
        assert!(m.contains(&format!("still sends as a '{member}'")), "{m}");
    }

    /// The early-draft name of a hint sent by default is dropped, and the
    /// finding says the hint is sent all the same and the member can go.
    #[rstest]
    #[case("UA", "'sec-ch-ua'")]
    #[case("ua-mobile", "'sec-ch-ua-mobile'")]
    #[case("UA-Platform", "'sec-ch-ua-platform'")]
    fn a_default_hint_s_draft_name_is_redundant(#[case] member: &str, #[case] hint: &str) {
        let found = run(&format!("Sec-CH-UA-Model, {member}"));
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, ["accept_ch_member_redundant"], "{found:?}");
        let m = &found[0].message;
        assert!(
            m.contains(&format!("'{member}'")) && m.contains(hint),
            "{m}"
        );
        assert!(m.ends_with("delete it"), "{m}");
    }

    /// The network hints are sent under their unprefixed names and under no
    /// other, so the name is the one to write.
    #[rstest]
    #[case("RTT")]
    #[case("downlink")]
    #[case("ECT")]
    fn a_network_hint_is_not_read(#[case] member: &str) {
        assert!(run(&format!("Sec-CH-UA, {member}")).is_empty(), "{member}");
    }

    #[rstest]
    #[case("Save-Data")]
    #[case("Sec-CH-UA-Form-Factors")]
    #[case("sec-ch-no-document-defines-this")]
    fn a_token_of_either_shape_is_not_read(#[case] member: &str) {
        assert!(run(member).is_empty(), "{member}");
    }

    /// An empty line joins like any other (RFC 9651 § 4.2), so a defective
    /// member beside one is in a field that fails parsing and is not read.
    #[rstest]
    #[case(&["Sec-CH-UA-Platform, \"Sec-CH-UA-Model\"", ""])]
    fn an_empty_line_fails_the_field(#[case] lines: &[&str]) {
        let pairs: Vec<(&str, &str)> = lines.iter().map(|l| ("accept-ch", *l)).collect();
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &pairs);
        tx.request.uri = "https://example.com/".into();
        let found = crate::test_helpers::run_rule_all(
            &AcceptChValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&AcceptChValid),
        );
        assert!(found.is_empty(), "{lines:?}: {found:?}");
    }

    #[rstest]
    #[case::rfc_example("Sec-CH-Example, Sec-CH-Example-2", 0)]
    #[case::one("Sec-CH-UA-Model", 0)]
    #[case::with_parameter("Sec-CH-UA-Model;x=1", 0)]
    #[case::empty_field("", 0)]
    #[case::string("Sec-CH-UA-Platform, \"Sec-CH-UA-Model\"", 1)]
    #[case::inner_list("Sec-CH-UA-Platform, (Sec-CH-UA)", 1)]
    #[case::only_inner_list("(Sec-CH-UA-Platform)", 1)]
    #[case::integer("1", 1)]
    #[case::two("\"a\", \"b\"", 2)]
    fn every_member_is_a_token(#[case] value: &str, #[case] n: usize) {
        let found = run(value);
        assert_eq!(found.len(), n, "{value}: {found:?}");
        assert!(found
            .iter()
            .all(|v| v.violation == "accept_ch_member_invalid"));
        // Each says what the member costs, before any repair it offers.
        assert!(
            found
                .iter()
                .all(|v| v.message.contains("opts in to nothing for this one")
                    && v.message
                        .contains("Chromium's, which drops the whole field")),
            "{found:?}"
        );
    }

    /// Over a plain `http` target the opt-in is ignored; over `https`, to the
    /// user agent's own machine, or on a target stating no scheme, it is not
    /// this entry.
    /// An empty `Accept-CH` names no hint, so there is no opt-in to ignore.
    #[rstest]
    #[case("http://example.com/", "Sec-CH-UA-Model", true)]
    #[case("https://example.com/", "Sec-CH-UA-Model", false)]
    #[case("http://localhost:3000/", "Sec-CH-UA-Model", false)]
    #[case("http://127.0.0.1/", "Sec-CH-UA-Model", false)]
    #[case("/", "Sec-CH-UA-Model", false)]
    #[case("http://example.com/", "", false)]
    fn an_opt_in_over_http_is_ignored(
        #[case] target: &str,
        #[case] value: &str,
        #[case] reported: bool,
    ) {
        let mut tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("accept-ch", value)]);
        tx.request.uri = target.into();
        let found = crate::test_helpers::run_rule_all(
            &AcceptChValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&AcceptChValid),
        );
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(
            ids.contains(&"accept_ch_conflicting"),
            reported,
            "{target}: {ids:?}"
        );
    }

    /// A user agent reads the field only from the answer to a top-level
    /// navigation, so on a subresource's, a frame's or a worker's answer a
    /// member's finding says nothing reads it, and the transport is not asked.
    #[rstest]
    #[case(Some("image"), "https://example.com/", "Arch", &["accept_ch_member_ignored"], true)]
    #[case(Some("iframe"), "https://example.com/", "\"Sec-CH-UA\"", &["accept_ch_member_invalid"], true)]
    #[case(Some("worker"), "https://example.com/", "Arch", &["accept_ch_member_ignored"], true)]
    #[case(Some("document"), "https://example.com/", "Arch", &["accept_ch_member_ignored"], false)]
    #[case(Some("script"), "https://example.com/", "UA", &["accept_ch_member_redundant"], true)]
    #[case(Some("document"), "https://example.com/", "UA", &["accept_ch_member_redundant"], false)]
    #[case(None, "https://example.com/", "Arch", &["accept_ch_member_ignored"], false)]
    #[case(Some("image"), "http://example.com/", "Sec-CH-UA", &[], true)]
    #[case(Some("document"), "http://example.com/", "Sec-CH-UA", &["accept_ch_conflicting"], false)]
    fn beneath_a_top_level_navigation_nothing_reads_it(
        #[case] dest: Option<&str>,
        #[case] target: &str,
        #[case] value: &str,
        #[case] expected: &[&str],
        #[case] unread: bool,
    ) {
        let mut tx =
            crate::test_helpers::make_test_transaction_with_response(200, &[("accept-ch", value)]);
        tx.request.uri = target.into();
        if let Some(dest) = dest {
            tx.request
                .headers
                .insert("sec-fetch-dest", dest.parse().unwrap());
        }
        let found = crate::test_helpers::run_rule_all(
            &AcceptChValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&AcceptChValid),
        );
        let ids: Vec<&str> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, expected, "{dest:?} {target}: {found:?}");
        for v in &found {
            assert_eq!(
                v.message.contains("no top-level navigation"),
                unread,
                "{}",
                v.message
            );
            assert_eq!(v.message.contains("a user agent"), !unread, "{}", v.message);
        }
    }

    /// The finding names the member and what to write.
    #[rstest]
    #[case("\"Sec-CH-UA-Model\"", &["String \"Sec-CH-UA-Model\"", "write it as the Token Sec-CH-UA-Model"])]
    #[case("(Sec-CH-UA)", &["Inner List (Sec-CH-UA)", "a member of its own"])]
    fn the_finding_names_what_to_write(#[case] value: &str, #[case] said: &[&str]) {
        let found = run(value);
        let message = &found.first().expect("a finding").message;
        for s in said {
            assert!(message.contains(s), "{s:?} not in {message}");
        }
    }

    /// A field that does not parse as a List is `structured_headers_valid`'s.
    #[rstest]
    #[case("Sec-CH-UA,")]
    #[case("\"unterminated")]
    fn a_field_that_does_not_parse_is_not_read(#[case] value: &str) {
        assert!(run(value).is_empty(), "{value}");
    }

    /// The published examples, under the configuration that ships beside them.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::Compliance;
        for ex in AcceptChValid.examples() {
            let value = ex
                .snippet
                .lines()
                .find_map(|l| l.trim_start_matches("< ").strip_prefix("Accept-CH: "))
                .expect("each example writes the field");
            let mut tx = crate::test_helpers::make_test_transaction_with_response(
                200,
                &[("accept-ch", value)],
            );
            tx.request.uri = ex
                .snippet
                .lines()
                .find_map(|l| l.strip_prefix("> GET ").and_then(|r| r.split(' ').next()))
                .unwrap_or("https://example.com/")
                .into();
            let found = crate::test_helpers::run_rule_all(
                &AcceptChValid,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_shipped_config(&AcceptChValid),
            );
            match ex.compliance {
                Compliance::Compliant => assert!(found.is_empty(), "{value}: {found:?}"),
                Compliance::NonCompliant => assert!(!found.is_empty(), "{value}"),
            }
        }
    }
}
