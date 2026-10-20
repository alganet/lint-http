// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::headers::{combined_field_value_as_written, trim_ows};
use crate::helpers::list::{split_commas_respecting_quotes, split_semicolons_respecting_quotes};
use crate::helpers::shown::shown_in_finding;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::permessage_deflate::{
    PERMESSAGE_DEFLATE_ACCEPTANCE_FORBIDDEN, PERMESSAGE_DEFLATE_CLIENT_MAX_WINDOW_BITS_FORBIDDEN,
    PERMESSAGE_DEFLATE_PARAMETER_DUPLICATED, PERMESSAGE_DEFLATE_PARAMETER_INVALID, RFC_7692_7,
    RFC_7692_7_1_1_1, RFC_7692_7_1_1_2, RFC_7692_7_1_2_1, RFC_7692_7_1_2_2,
};
use crate::violations::ViolationDef;

/// The three things RFC 7692 says of the parameters a server accepts the
/// extension with: each defined and with its value, each once, and
/// `client_max_window_bits` only where the offer carried it. And a fourth,
/// of the offers it accepts from: none the server had to decline.
static DECLARED: &[&ViolationDef] = &[
    &PERMESSAGE_DEFLATE_PARAMETER_DUPLICATED,
    &PERMESSAGE_DEFLATE_PARAMETER_INVALID,
    &PERMESSAGE_DEFLATE_CLIENT_MAX_WINDOW_BITS_FORBIDDEN,
    &PERMESSAGE_DEFLATE_ACCEPTANCE_FORBIDDEN,
];

/// The extension token, compared without regard to case.
const EXTENSION: &str = "permessage-deflate";

/// The `permessage-deflate` a `101` accepts, read for its parameters.
pub struct PermessageDeflateResponseValid;

impl RuleMeta for PermessageDeflateResponseValid {
    fn id(&self) -> &'static str {
        "permessage_deflate_response_valid"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("permessage-deflate Response Parameters Valid")
    }

    fn description(&self) -> &'static str {
        "Reads the `permessage-deflate` extension a `101` accepts in `Sec-WebSocket-Extensions` for the parameters RFC 7692 §7 gives it. RFC 6455 §9.1 leaves an extension's parameters to the extension's own document, and RFC 7692 has the client *Fail the WebSocket Connection* over a response meeting any of three conditions this rule reads: **a parameter not defined for a response**, **a parameter with an invalid value**, and **one parameter written twice**. The four defined parameters are `server_no_context_takeover` and `client_no_context_takeover`, which take no value, and `server_max_window_bits` and `client_max_window_bits`, which in a response take a decimal from 8 to 15 without leading zeroes. Names are compared without regard to case, and a value written as a `quoted-string` is read after unescaping.\n\n**And `client_max_window_bits` only where the offer carried it.** §7.1.2.2: a response to an offer without the parameter MUST NOT include it, since carrying it is how a client says it supports being limited. This is read only when the request offered `permessage-deflate` at all, and a response is compared with every such offer it could be answering: the finding needs none of them to carry the parameter.\n\n**What this rule does not decide.** Whether the field derives from §9.1's grammar is `sec_websocket_extensions_syntax`'s finding, and a value that does not unescape is not read here; whether the server accepted an extension the client never offered is `websocket_handshake_valid`'s. A response that is not a `101` accepts nothing.\n\n**And no offer the server had to decline is accepted.** §7 has a server decline an offer naming a parameter twice, one not defined for an offer, or a value it does not take — the same four parameters, where `client_max_window_bits` may be written bare. A `101` accepting `permessage-deflate` when every offer of it the request made is such an offer is reported, naming why each had to be declined; a second offer the server could accept is the one the response may be accepting, and is not reported. The fourth condition, a configuration the server does not support, is the server's own to know."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_7692_7,
            RFC_7692_7_1_1_1,
            RFC_7692_7_1_1_2,
            RFC_7692_7_1_2_1,
            RFC_7692_7_1_2_2,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The `101` is the server's.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "HTTP/1.1 101 Switching Protocols\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; server_max_window_bits=10",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("one parameter written twice, which the client fails the connection over"),
                snippet: "HTTP/1.1 101 Switching Protocols\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; server_no_context_takeover",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a window of 2^16 bytes, where RFC 7692 allows 8 to 15"),
                snippet: "HTTP/1.1 101 Switching Protocols\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Extensions: permessage-deflate; server_max_window_bits=16",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an offer of a window of 2^16 bytes, which the server had to decline and accepted"),
                snippet: "GET /chat HTTP/1.1\nHost: example.com\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\nSec-WebSocket-Version: 13\nSec-WebSocket-Extensions: permessage-deflate; server_max_window_bits=16\n\nHTTP/1.1 101 Switching Protocols\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\nSec-WebSocket-Extensions: permessage-deflate",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a limit on the client's window, which an offer without client_max_window_bits did not let the server set"),
                snippet: "GET /chat HTTP/1.1\nHost: example.com\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\nSec-WebSocket-Version: 13\nSec-WebSocket-Extensions: permessage-deflate\n\nHTTP/1.1 101 Switching Protocols\nUpgrade: websocket\nConnection: Upgrade\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits=10",
            },
        ]
    }
}

/// One `extension-param`: its name, and its value after unescaping, or the
/// whole parameter as `Err` when the value does not unescape.
fn parameter(param: &str) -> Result<(&str, Option<String>), ()> {
    match param.split_once('=') {
        None => Ok((trim_ows(param), None)),
        Some((name, value)) => crate::helpers::word::token_or_quoted_string(trim_ows(value))
            .map(|v| (trim_ows(name), Some(v.into_owned())))
            .map_err(|_| ()),
    }
}

/// The parameters of each `permessage-deflate` member of a list, as written.
/// The split is quote-aware, since a `quoted-string` value may hold a comma.
fn deflate_members(list: &str) -> Vec<Vec<&str>> {
    split_commas_respecting_quotes(list)
        .into_iter()
        .map(split_semicolons_respecting_quotes)
        .filter(|parts| {
            parts
                .first()
                .is_some_and(|token| trim_ows(token).eq_ignore_ascii_case(EXTENSION))
        })
        .map(|parts| {
            parts
                .into_iter()
                .skip(1)
                .map(trim_ows)
                .filter(|p| !p.is_empty())
                .collect()
        })
        .collect()
}

/// Why a parameter and value are not one § 7 defines for a response, or
/// `None` when they are.
// cite(RFC 7692 § 7.1.1.2): "The "client_no_context_takeover" extension parameter in an extension negotiation response has no value."
// cite(RFC 7692 § 7.1.2.2): "The "client_max_window_bits" extension parameter in an extension negotiation response has a decimal integer value without leading zeroes between 8 to 15 inclusive indicating the base-2 logarithm of the LZ77 sliding window size and MUST conform to the ABNF below."
fn invalid(name: &str, value: Option<&str>) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    match (lower.as_str(), value) {
        ("server_no_context_takeover" | "client_no_context_takeover", None) => None,
        ("server_no_context_takeover" | "client_no_context_takeover", Some(_)) => {
            Some("takes no value")
        }
        ("server_max_window_bits" | "client_max_window_bits", Some(v)) if window_bits(v) => None,
        ("server_max_window_bits" | "client_max_window_bits", _) => {
            Some("takes a decimal from 8 to 15 without leading zeroes in a response")
        }
        _ => Some("is not one of the four parameters RFC 7692 defines for a response"),
    }
}

/// A decimal from 8 to 15, written without leading zeroes.
fn window_bits(value: &str) -> bool {
    matches!(value, "8" | "9" | "10" | "11" | "12" | "13" | "14" | "15")
}

/// Why § 7 has a server decline this offer, or `None` when it need not: a
/// parameter named twice, one not defined for an offer, or a value it does
/// not take.
fn decline_reason(params: &[&str]) -> Option<String> {
    let mut seen: Vec<String> = Vec::new();
    for param in params {
        let Ok((name, value)) = parameter(param) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if seen.contains(&lower) {
            return Some(format!("names '{}' twice", shown_in_finding(name)));
        }
        let defined = match (lower.as_str(), value.as_deref()) {
            ("server_no_context_takeover" | "client_no_context_takeover", None) => true,
            ("client_max_window_bits", None) => true,
            ("server_max_window_bits" | "client_max_window_bits", Some(v)) => window_bits(v),
            _ => false,
        };
        if !defined {
            return Some(format!(
                "carries '{}', which is no parameter and value RFC 7692 defines for an offer",
                shown_in_finding(param)
            ));
        }
        seen.push(lower);
    }
    None
}

/// The acceptance itself, when every `permessage-deflate` the request offered
/// is one the server had to decline.
fn acceptance_finding(
    offers: &[Vec<&str>],
    ctx: &crate::rules::RuleContext<'_>,
) -> Option<Violation> {
    let reasons = offers
        .iter()
        .map(|offer| decline_reason(offer))
        .collect::<Option<Vec<_>>>()?;
    (!reasons.is_empty()).then(|| {
        ctx.report_with(
            &PERMESSAGE_DEFLATE_ACCEPTANCE_FORBIDDEN,
            format!(
                "The 101 accepts permessage-deflate, but every offer of it the request made is one RFC 7692 has the server decline: the offer {}",
                reasons.join("; another ")
            ),
        )
    })
}

impl Rule for PermessageDeflateResponseValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let Some(resp) = tx.response.as_ref().filter(|r| r.status == 101) else {
            return Vec::new();
        };
        let Some(raw) = combined_field_value_as_written(&resp.headers, "sec-websocket-extensions")
        else {
            return Vec::new();
        };
        let offered_raw =
            combined_field_value_as_written(&tx.request.headers, "sec-websocket-extensions")
                .unwrap_or_default();
        let offers = deflate_members(&offered_raw);
        let accepted = deflate_members(&raw);
        let mut out = Vec::new();
        if !accepted.is_empty() {
            out.extend(acceptance_finding(&offers, ctx));
        }
        for params in accepted {
            let mut seen: Vec<String> = Vec::new();
            for param in params {
                let Ok((name, value)) = parameter(param) else {
                    continue;
                };
                let lower = name.to_ascii_lowercase();
                if seen.contains(&lower) {
                    out.push(ctx.report_with(
                        &PERMESSAGE_DEFLATE_PARAMETER_DUPLICATED,
                        format!(
                            "The 101 accepts permessage-deflate with '{}' a second time; a client fails the connection over a response naming one parameter twice",
                            shown_in_finding(name)
                        ),
                    ));
                    continue;
                }
                seen.push(lower.clone());
                if let Some(why) = invalid(name, value.as_deref()) {
                    out.push(ctx.report_with(
                        &PERMESSAGE_DEFLATE_PARAMETER_INVALID,
                        format!(
                            "The 101 accepts permessage-deflate with '{}', and '{}' {why}; a client fails the connection over it",
                            shown_in_finding(param),
                            shown_in_finding(name)
                        ),
                    ));
                    continue;
                }
                let offered_it = offers.iter().any(|offer| {
                    offer.iter().any(|p| {
                        parameter(p)
                            .is_ok_and(|(n, _)| n.eq_ignore_ascii_case("client_max_window_bits"))
                    })
                });
                if lower == "client_max_window_bits" && !offers.is_empty() && !offered_it {
                    out.push(ctx.report_with(
                        &PERMESSAGE_DEFLATE_CLIENT_MAX_WINDOW_BITS_FORBIDDEN,
                        format!(
                            "The 101 limits the client's window with '{}', but no permessage-deflate the request offered carries client_max_window_bits, which is how a client says it supports the limit",
                            shown_in_finding(param)
                        ),
                    ));
                }
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &PermessageDeflateResponseValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn run(offer: Option<&str>, accepted: &str, status: u16) -> Vec<String> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            status,
            &[("sec-websocket-extensions", accepted)],
        );
        if let Some(offer) = offer {
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
                "sec-websocket-extensions",
                offer,
            )]);
        }
        crate::test_helpers::run_rule_all(
            &PermessageDeflateResponseValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "permessage_deflate_response_valid",
            ]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect()
    }

    const OFFER: Option<&str> = Some("permessage-deflate; client_max_window_bits");

    /// § 7's three conditions on a response, each once per parameter.
    #[rstest]
    #[case::bare("permessage-deflate", &[])]
    #[case::all_four("permessage-deflate; server_no_context_takeover; client_no_context_takeover; server_max_window_bits=10; client_max_window_bits=15", &[])]
    #[case::quoted(r#"permessage-deflate; server_max_window_bits="10""#, &[])]
    #[case::twice("permessage-deflate; server_no_context_takeover; server_no_context_takeover", &["permessage_deflate_parameter_duplicated"])]
    #[case::twice_by_case("permessage-deflate; server_max_window_bits=10; Server_Max_Window_Bits=9", &["permessage_deflate_parameter_duplicated"])]
    #[case::undefined("permessage-deflate; level=9", &["permessage_deflate_parameter_invalid"])]
    #[case::flag_with_value("permessage-deflate; server_no_context_takeover=1", &["permessage_deflate_parameter_invalid"])]
    #[case::too_wide("permessage-deflate; server_max_window_bits=16", &["permessage_deflate_parameter_invalid"])]
    #[case::too_narrow("permessage-deflate; server_max_window_bits=7", &["permessage_deflate_parameter_invalid"])]
    #[case::leading_zero("permessage-deflate; server_max_window_bits=010", &["permessage_deflate_parameter_invalid"])]
    #[case::client_bits_bare("permessage-deflate; client_max_window_bits", &["permessage_deflate_parameter_invalid"])]
    #[case::comma_in_quotes(r#"permessage-deflate; level="a,b""#, &["permessage_deflate_parameter_invalid"])]
    #[case::other_extension("x-webkit-deflate-frame; level=9; level=9", &[])]
    #[case::unescapes_to_nothing(r#"permessage-deflate; server_max_window_bits="1"0""#, &[])]
    fn the_accepted_parameters_are_read(#[case] accepted: &str, #[case] ids: &[&str]) {
        assert_eq!(run(OFFER, accepted, 101), ids, "{accepted}");
    }

    /// § 7.1.2.2: `client_max_window_bits` only where an offer carried it,
    /// and read only where the request offered the extension at all.
    #[rstest]
    #[case::not_offered(Some("permessage-deflate"), &["permessage_deflate_client_max_window_bits_forbidden"])]
    #[case::offered_bare(Some("permessage-deflate; client_max_window_bits"), &[])]
    #[case::offered_with_value(Some("permessage-deflate; client_max_window_bits=12"), &[])]
    #[case::second_offer_carries_it(Some("permessage-deflate, permessage-deflate; client_max_window_bits"), &[])]
    #[case::no_offer(None, &[])]
    fn client_max_window_bits_needs_an_offer_that_carried_it(
        #[case] offer: Option<&str>,
        #[case] ids: &[&str],
    ) {
        assert_eq!(
            run(offer, "permessage-deflate; client_max_window_bits=10", 101),
            ids,
            "{offer:?}"
        );
    }

    /// § 7's MUST decline: the acceptance is reported only when every offer
    /// is one the server had to decline.
    #[rstest]
    #[case::too_wide(Some("permessage-deflate; server_max_window_bits=16"), &["permessage_deflate_acceptance_forbidden"])]
    #[case::twice(Some("permessage-deflate; client_max_window_bits; client_max_window_bits"), &["permessage_deflate_acceptance_forbidden"])]
    #[case::undefined(Some("permessage-deflate; level=9"), &["permessage_deflate_acceptance_forbidden"])]
    #[case::server_bits_bare(Some("permessage-deflate; server_max_window_bits"), &["permessage_deflate_acceptance_forbidden"])]
    #[case::a_good_second_offer(Some("permessage-deflate; level=9, permessage-deflate"), &[])]
    #[case::client_bits_bare(Some("permessage-deflate; client_max_window_bits"), &[])]
    #[case::chromium(Some("permessage-deflate; client_max_window_bits=15"), &[])]
    #[case::no_offer(None, &[])]
    fn an_offer_the_server_had_to_decline_is_not_accepted(
        #[case] offer: Option<&str>,
        #[case] ids: &[&str],
    ) {
        assert_eq!(run(offer, "permessage-deflate", 101), ids, "{offer:?}");
    }

    /// A response that is not a `101` accepts nothing.
    #[test]
    fn only_a_101_is_read() {
        assert!(run(OFFER, "permessage-deflate; level=9", 400).is_empty());
    }
}
