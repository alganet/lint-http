// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::headers::combined_field_value_as_written;
use crate::helpers::list::list_members;
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::method::{METHOD_HEAD_STATUS_CONFLICTING, RFC_9110_9_1, RFC_9110_9_3_2};
use crate::violations::status::RFC_9110_15_5_6;
use crate::violations::ViolationDef;

/// A `HEAD` refused for a target resource that answers `GET`.
pub struct HeadStatusMatchesGet;

/// The defects this rule may report.
static DECLARED: &[&ViolationDef] = &[&METHOD_HEAD_STATUS_CONFLICTING];

/// The two statuses that say the method itself is what the server will not
/// do: the method is not supported by the target resource, or by the server.
// cite(RFC 9110 § 15.5.6): "The 405 (Method Not Allowed) status code indicates that the method received in the request-line is known by the origin server but not supported by the target resource."
// cite(RFC 9110 § 15.6.2): "The 501 (Not Implemented) status code indicates that the server does not support the functionality required to fulfill the request."
fn refuses_the_method(status: u16) -> bool {
    matches!(status, 405 | 501)
}

impl RuleMeta for HeadStatusMatchesGet {
    fn id(&self) -> &'static str {
        "head_status_matches_get"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("HEAD is answered where GET is")
    }

    fn description(&self) -> &'static str {
        "Reports a `405 (Method Not Allowed)` or `501 (Not Implemented)` answering `HEAD` for a target resource the server shows it serves `GET` for. RFC 9110 §9.3.2 defines `HEAD` as `GET` without the content, and §9.1 has every general-purpose server support both.\n\n**The evidence is the server's own.** Either the refusal's `Allow` names `GET`, which §15.5.6 makes the list of the resource's currently supported methods, or this client's `GET` for the same target was answered with a `2xx` or a `3xx` since the last write to it. A `GET` answered `4xx` or `5xx` shows nothing about support: a `404` has no resource, and a `401` or `412` was refused for the request, not the method.\n\n**Not an error, though §9.1 says MUST.** The sentence binds a \"general-purpose server\", and nothing on the wire says a server is one: an object store's or an API's front end may answer only the methods its application defines. What the finding states is what the refusal costs a client that asks `HEAD` about a resource before fetching it."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9110_9_1, RFC_9110_9_3_2, RFC_9110_15_5_6]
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
                label: Some("HEAD answered as GET is, without the content"),
                snippet: "HEAD /items/42 HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK\nContent-Type: text/html\nContent-Length: 512\n\n",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("a resource that answers neither method is not asked"),
                snippet: "HEAD /upload HTTP/1.1\nHost: example.com\n\nHTTP/1.1 405 Method Not Allowed\nAllow: POST\n\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("the refusal's own Allow names GET"),
                snippet: "HEAD / HTTP/1.1\nHost: example.com\n\nHTTP/1.1 405 Method Not Allowed\nAllow: GET\nContent-Type: application/xml\n\n",
            },
        ]
    }
}

impl Rule for HeadStatusMatchesGet {
    fn needs_response(&self) -> bool {
        true
    }

    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // A single-finding body behind an Option: `?` ends it early.
        let finding = || -> Option<Violation> {
            // The method token is case-sensitive, so `head` is another method.
            if tx.request.method != "HEAD" {
                return None;
            }
            let resp = tx.response.as_ref()?;
            if !refuses_the_method(resp.status) {
                return None;
            }

            // The refusal's own list of what the resource supports.
            // cite(RFC 9110 § 15.5.6): "The origin server MUST generate an Allow header field in a 405 response containing a list of the target resource's currently supported methods."
            if let Some(allow) = combined_field_value_as_written(&resp.headers, "allow")
                .filter(|allow| list_members(allow).any(|method| method == "GET"))
            {
                return Some(ctx.report_with(
                    &METHOD_HEAD_STATUS_CONFLICTING,
                    format!(
                        "HEAD is answered {}, and the response's own Allow ('{}') names GET; a HEAD is a GET without the content (RFC 9110 § 9.3.2), so a client asking HEAD about a resource before fetching it is told the resource does not support the request a GET is answered for",
                        resp.status,
                        crate::helpers::shown::shown_in_finding(&allow)
                    ),
                ));
            }

            // Or this client's GET for the same target, since the last write
            // to it from any client, was answered. A 4xx or a 5xx shows nothing
            // about the method: the resource was absent, or the request was
            // refused for something else it carried.
            let served = crate::helpers::stored_response::own_responses_since_replacement(
                history, &tx.client,
            )
            .filter(|(t, _)| t.request.method == "GET" && t.request.uri == tx.request.uri)
            .map(|(_, r)| r.status)
            .find(|status| (200..400).contains(status))?;
            Some(ctx.report_with(
                &METHOD_HEAD_STATUS_CONFLICTING,
                format!(
                    "HEAD is answered {} where this client's GET for the same target was answered {}; a HEAD is a GET without the content (RFC 9110 § 9.3.2), so a client asking HEAD about a resource before fetching it is told the resource does not support the request a GET is answered for",
                    resp.status, served
                ),
            ))
        };
        finding().into_iter().collect()
    }
}

#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &HeadStatusMatchesGet;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn exchange(
        method: &str,
        status: u16,
        headers: &[(&str, &str)],
    ) -> crate::http_transaction::HttpTransaction {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, headers);
        tx.request.method = method.into();
        tx
    }

    fn run(
        head: &crate::http_transaction::HttpTransaction,
        earlier: Vec<crate::http_transaction::HttpTransaction>,
    ) -> Vec<Violation> {
        crate::test_helpers::run_rule_all(
            &HeadStatusMatchesGet,
            head,
            &crate::transaction_history::TransactionHistory::from_transactions(earlier),
            &crate::test_helpers::make_test_config_with_enabled_rules(&["head_status_matches_get"]),
        )
    }

    /// The refusal's own `Allow` naming `GET` is evidence enough, and one that
    /// names neither method, or a refusal of something other than `HEAD`, is
    /// not asked.
    #[rstest]
    #[case::s3("HEAD", 405, "GET", true)]
    #[case::an_api("HEAD", 405, "GET,POST,PUT,DELETE,PATCH", true)]
    #[case::not_implemented("HEAD", 501, "GET, POST", true)]
    #[case::neither_method("HEAD", 405, "POST", false)]
    #[case::get_in_another_case("HEAD", 405, "get", false)]
    #[case::a_post_refused("POST", 405, "GET, HEAD", false)]
    #[case::a_head_refused_for_another_reason("HEAD", 403, "GET", false)]
    fn the_refusal_s_own_allow(
        #[case] method: &str,
        #[case] status: u16,
        #[case] allow: &str,
        #[case] reported: bool,
    ) {
        let found = run(&exchange(method, status, &[("allow", allow)]), Vec::new());
        assert_eq!(found.len(), usize::from(reported), "{found:?}");
        if reported {
            assert_eq!(found[0].violation, "method_head_status_conflicting");
            assert!(
                found[0].message.contains(&format!("('{allow}') names GET")),
                "{}",
                found[0].message
            );
        }
    }

    /// With no `Allow`, a `GET` for the same target that was answered `2xx` or
    /// `3xx` is the evidence; one answered `4xx` or `5xx` is not.
    #[rstest]
    #[case::served(200, true)]
    #[case::redirected(307, true)]
    #[case::not_modified(304, true)]
    #[case::absent(404, false)]
    #[case::refused_for_its_precondition(412, false)]
    #[case::a_server_error(500, false)]
    fn this_client_s_get(#[case] get_status: u16, #[case] reported: bool) {
        let get = exchange("GET", get_status, &[]);
        let mut head = exchange("HEAD", 405, &[]);
        head.request.uri = get.request.uri.clone();
        let found = run(&head, vec![get]);
        assert_eq!(found.len(), usize::from(reported), "{found:?}");
        if reported {
            assert_eq!(
                found[0].message,
                format!("HEAD is answered 405 where this client's GET for the same target was answered {get_status}; a HEAD is a GET without the content (RFC 9110 § 9.3.2), so a client asking HEAD about a resource before fetching it is told the resource does not support the request a GET is answered for")
            );
        }
    }

    /// A `GET` for another target says nothing about this one.
    #[test]
    fn another_target_s_get_is_not_read() {
        let mut get = exchange("GET", 200, &[]);
        get.request.uri = "http://example.com/other".into();
        let mut head = exchange("HEAD", 405, &[]);
        head.request.uri = "http://example.com/".into();
        assert!(run(&head, vec![get]).is_empty());
    }
}
