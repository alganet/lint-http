// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::shown::shown_in_finding;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::content_type::{
    CONTENT_TYPE_DESTINATION_CONFLICTING, FETCH_2_10, FETCH_3_6_1,
};
use crate::violations::ViolationDef;

static DECLARED: &[&ViolationDef] = &[&CONTENT_TYPE_DESTINATION_CONFLICTING];

/// A response to a script or stylesheet load from its own site, typed as
/// something that load refuses.
pub struct ContentTypeAndDestinationConsistent;

/// The destinations Fetch calls script-like.
// cite(Fetch § 2.2.5): "A request’s destination is script-like if it is "audioworklet", "paintworklet", "script", "serviceworker", "sharedworker", or "worker"."
const SCRIPT_LIKE: [&str; 6] = [
    "audioworklet",
    "paintworklet",
    "script",
    "serviceworker",
    "sharedworker",
    "worker",
];

/// The essence of the MIME type Fetch extracts from the response's
/// `Content-Type`, lowercased; `None` where it extracts failure.
///
/// Every value of the joined lines is parsed, and the last that parses and is
/// not `*/*` is the one a browser uses, so `text/plain, text/javascript` is a
/// script and `text/javascript, x` is too. A value parses when its type and
/// its subtype are each a non-empty run of token code points around the `/`,
/// with nothing but whitespace after the subtype before a `;`: the media-type
/// reader's split, with both halves held to the token alphabet.
// cite(Fetch § 3.5): "If temporaryMimeType is failure or its essence is "*/*", then continue."
// cite(MIME Sniffing § 4.4): "If type is the empty string or does not solely contain HTTP token code points, then return failure."
// cite(MIME Sniffing § 4.4): "If subtype is the empty string or does not solely contain HTTP token code points, then return failure."
fn extracted_essence(headers: &hyper::HeaderMap) -> Option<String> {
    let joined = crate::helpers::headers::combined_field_value_as_written(headers, "content-type")?;
    let is_token = |s: &str| !s.is_empty() && s.chars().all(crate::helpers::token::is_tchar);
    let mut essence = None;
    for value in crate::helpers::list::split_commas_respecting_quotes(&joined) {
        let Ok(parsed) = crate::helpers::media_type::parse_media_type(value) else {
            continue;
        };
        let (type_, subtype) = (parsed.type_, parsed.subtype);
        if !is_token(type_) || !is_token(subtype) {
            continue;
        }
        let parsed = format!("{type_}/{subtype}").to_ascii_lowercase();
        if parsed != "*/*" {
            essence = Some(parsed);
        }
    }
    essence
}

/// Whether the response opts into nosniff: the first value of the joined
/// lines is `nosniff` in any case.
// cite(Fetch § 3.6): "If values[0] is an ASCII case-insensitive match for "nosniff", then return true."
fn nosniff(headers: &hyper::HeaderMap) -> bool {
    crate::helpers::headers::combined_field_value_as_written(headers, "x-content-type-options")
        .is_some_and(|joined| {
            crate::helpers::list::split_commas_respecting_quotes(&joined)
                .first()
                .is_some_and(|first| {
                    crate::helpers::headers::trim_ows(first).eq_ignore_ascii_case("nosniff")
                })
        })
}

/// Why Fetch refuses this response to this destination, as the clause the
/// finding gives, and the type to serve instead; `None` where it allows it.
// cite(Fetch § 3.6.1): "If destination is script-like and mimeType is failure or is not a JavaScript MIME type, then return blocked."
// cite(Fetch § 3.6.1): "If destination is "style" and mimeType is failure or its essence is not "text/css", then return blocked."
// cite(Fetch § 2.10): "If mimeType is failure, then return allowed."
fn refusal(dest: &str, essence: Option<&str>, nosniff: bool) -> Option<(String, &'static str)> {
    let script_like = SCRIPT_LIKE.contains(&dest);
    let shown = essence.map_or_else(
        || "no Content-Type a browser extracts a MIME type from".to_string(),
        |e| format!("Content-Type '{}'", shown_in_finding(e)),
    );
    // cite(Fetch § 2.10): "mimeType’s essence starts with "audio/", "image/", or "video/"."
    // cite(Fetch § 2.10): "mimeType’s essence is "text/csv"."
    if script_like
        && essence.is_some_and(|e| {
            ["audio/", "image/", "video/"]
                .iter()
                .any(|p| e.starts_with(p))
                || e == "text/csv"
        })
    {
        return Some((
            format!(
                "{shown}, and Fetch \u{a7}2.10 refuses a script load every audio, image, video \
                 and text/csv type whatever X-Content-Type-Options says"
            ),
            "a JavaScript MIME type, `text/javascript`",
        ));
    }
    if !nosniff {
        return None;
    }
    if script_like && !essence.is_some_and(crate::helpers::media_type::is_javascript_mime_type) {
        return Some((
            format!(
                "{shown} beside `X-Content-Type-Options: nosniff`, and Fetch \u{a7}3.6.1 refuses \
                 a script load under nosniff anything but a JavaScript MIME type"
            ),
            "a JavaScript MIME type, `text/javascript`",
        ));
    }
    if dest == "style" && essence != Some("text/css") {
        return Some((
            format!(
                "{shown} beside `X-Content-Type-Options: nosniff`, and Fetch \u{a7}3.6.1 refuses \
                 a stylesheet load under nosniff anything but `text/css`"
            ),
            "`text/css`",
        ));
    }
    None
}

impl RuleMeta for ContentTypeAndDestinationConsistent {
    fn id(&self) -> &'static str {
        "content_type_and_destination_consistent"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("A Script or Stylesheet Load Gets a Type It Accepts")
    }

    fn description(&self) -> &'static str {
        "Reads a successful response to a script or stylesheet load against the two steps Fetch runs on every response before a page sees it.\n\n**What is refused.** Fetch \u{a7}3.6.1: a response carrying `X-Content-Type-Options: nosniff` is refused to a script-like destination unless its type is a JavaScript MIME type, and to a stylesheet unless it is `text/css`. Fetch \u{a7}2.10: a script-like destination is refused every `audio/`, `image/` and `video/` type and `text/csv`, with or without the field. Either way main fetch turns the response into a network error, so the script never runs and the stylesheet never applies. The type is the one Fetch extracts from every `Content-Type` line, the last value that parses; a response with none that parses is refused under nosniff too.\n\n**Which loads are read.** The destination is the request's `Sec-Fetch-Dest`, and the load must be from the response's own site: `Sec-Fetch-Site` `same-origin` or `same-site`. Refusing another site's page the response as script is what nosniff exists for \u{2014} an API's JSON or a page's HTML loaded by a `<script>` elsewhere is refused by design \u{2014} and nothing in the exchange tells that load from a third party's broken embed. A request without either field is not read, and neither is a `204` or `205`, which has no content to run.\n\n**What this rule does not decide.** Whether a response should carry nosniff at all is `x_content_type_options_present`'s; whether its `Content-Type` is well formed is `content_type_valid`'s."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[FETCH_3_6_1, FETCH_2_10]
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
                snippet: "GET /app.js HTTP/1.1\nSec-Fetch-Dest: script\nSec-Fetch-Site: same-origin\n\nHTTP/1.1 200 OK\nContent-Type: text/javascript\nX-Content-Type-Options: nosniff",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a page's own script served as text/plain under nosniff"),
                snippet: "GET /app.js HTTP/1.1\nSec-Fetch-Dest: script\nSec-Fetch-Site: same-origin\n\nHTTP/1.1 200 OK\nContent-Type: text/plain\nX-Content-Type-Options: nosniff",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a stylesheet served as text/html under nosniff"),
                snippet: "GET /site.css HTTP/1.1\nSec-Fetch-Dest: style\nSec-Fetch-Site: same-site\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nX-Content-Type-Options: nosniff",
            },
        ]
    }
}

impl Rule for ContentTypeAndDestinationConsistent {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let finding = || -> Option<Violation> {
            let resp = tx.response.as_ref()?;
            if !(200..300).contains(&resp.status) || matches!(resp.status, 204 | 205) {
                return None;
            }
            let dest = crate::helpers::fetch_destination::beneath_top_level(&tx.request.headers)?;
            let site = crate::helpers::headers::first_field_line_as_written(
                &tx.request.headers,
                "sec-fetch-site",
            )?;
            let site = crate::helpers::structured_fields::item_bare(&site)?;
            if !matches!(site, "same-origin" | "same-site") {
                return None;
            }
            let essence = extracted_essence(&resp.headers);
            let (why, serve) = refusal(&dest, essence.as_deref(), nosniff(&resp.headers))?;
            let load = if dest == "style" {
                "stylesheet"
            } else {
                "script"
            };
            let effect = if dest == "style" {
                "the stylesheet never applies"
            } else {
                "the script never runs"
            };
            Some(ctx.report_with(
                &CONTENT_TYPE_DESTINATION_CONFLICTING,
                format!(
                    "Response answers a {site} {load} load (Sec-Fetch-Dest: {dest}) with {why}: a browser turns it into a network error, so {effect}; serve it as {serve}"
                ),
            ))
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ContentTypeAndDestinationConsistent;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn run(request: &[(&str, &str)], status: u16, response: &[(&str, &str)]) -> Vec<String> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, response);
        for (k, v) in request {
            tx.request.headers.append(
                hyper::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                hyper::header::HeaderValue::from_str(v).unwrap(),
            );
        }
        crate::test_helpers::run_rule_all(
            &ContentTypeAndDestinationConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&ContentTypeAndDestinationConsistent),
        )
        .into_iter()
        .map(|v| v.message)
        .collect()
    }

    #[rstest]
    // nosniff refuses a script load anything but a JavaScript MIME type.
    #[case("script", "same-origin", 200, &[("content-type", "text/plain"), ("x-content-type-options", "nosniff")], Some("Content-Type 'text/plain' beside"))]
    #[case("script", "same-site", 200, &[("content-type", "application/json; charset=utf-8"), ("x-content-type-options", "NoSniff")], Some("'application/json'"))]
    #[case("worker", "same-origin", 200, &[("content-type", "text/html"), ("x-content-type-options", "nosniff")], Some("(Sec-Fetch-Dest: worker)"))]
    #[case("script", "same-origin", 200, &[("x-content-type-options", "nosniff")], Some("no Content-Type a browser extracts"))]
    #[case("script", "same-origin", 200, &[("content-type", "text /javascript"), ("x-content-type-options", "nosniff")], Some("no Content-Type a browser extracts"))]
    // ... and a stylesheet load anything but text/css.
    #[case("style", "same-origin", 200, &[("content-type", "text/html"), ("x-content-type-options", "nosniff")], Some("the stylesheet never applies"))]
    #[case("style", "same-origin", 200, &[("content-type", "TEXT/CSS; charset=utf-8"), ("x-content-type-options", "nosniff")], None)]
    // Fetch § 2.10 refuses a script these types with or without nosniff.
    #[case("script", "same-origin", 200, &[("content-type", "image/gif")], Some("\u{a7}2.10"))]
    #[case("script", "same-origin", 200, &[("content-type", "text/csv")], Some("\u{a7}2.10"))]
    // The last value that parses is the type, as Fetch extracts it.
    #[case("script", "same-origin", 200, &[("content-type", "text/plain, text/javascript"), ("x-content-type-options", "nosniff")], None)]
    #[case("script", "same-origin", 200, &[("content-type", "text/javascript, */*"), ("x-content-type-options", "nosniff")], None)]
    #[case("script", "same-origin", 200, &[("content-type", "text/javascript, text/plain"), ("x-content-type-options", "nosniff")], Some("'text/plain'"))]
    // Allowed: a JavaScript MIME type, no nosniff, nosniff not first.
    #[case("script", "same-origin", 200, &[("content-type", "application/x-javascript"), ("x-content-type-options", "nosniff")], None)]
    #[case("script", "same-origin", 200, &[("content-type", "text/plain")], None)]
    #[case("script", "same-origin", 200, &[("content-type", "text/plain"), ("x-content-type-options", "sniff, nosniff")], None)]
    // A destination neither script-like nor style is not refused.
    #[case("image", "same-origin", 200, &[("content-type", "text/plain"), ("x-content-type-options", "nosniff")], None)]
    // Another site's load refused is the protection working.
    #[case("script", "cross-site", 200, &[("content-type", "application/json"), ("x-content-type-options", "nosniff")], None)]
    #[case("script", "none", 200, &[("content-type", "text/plain"), ("x-content-type-options", "nosniff")], None)]
    // A failed load and an empty one are not this rule's.
    #[case("script", "same-origin", 404, &[("content-type", "text/html"), ("x-content-type-options", "nosniff")], None)]
    #[case("script", "same-origin", 204, &[("x-content-type-options", "nosniff")], None)]
    fn a_load_is_refused_a_type_its_destination_does_not_accept(
        #[case] dest: &str,
        #[case] site: &str,
        #[case] status: u16,
        #[case] response: &[(&str, &str)],
        #[case] expected: Option<&str>,
    ) {
        let found = run(
            &[("sec-fetch-dest", dest), ("sec-fetch-site", site)],
            status,
            response,
        );
        match expected {
            Some(part) => {
                assert_eq!(found.len(), 1, "{found:?}");
                assert!(found[0].contains(part), "{}", found[0]);
            }
            None => assert!(found.is_empty(), "{found:?}"),
        }
    }

    /// Without the request's destination or its site, nothing is read.
    #[rstest]
    #[case(&[("sec-fetch-site", "same-origin")])]
    #[case(&[("sec-fetch-dest", "script")])]
    fn a_request_that_does_not_say_is_not_read(#[case] request: &[(&str, &str)]) {
        let found = run(
            request,
            200,
            &[
                ("content-type", "text/plain"),
                ("x-content-type-options", "nosniff"),
            ],
        );
        assert!(found.is_empty(), "{found:?}");
    }
}
