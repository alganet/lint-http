// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::access_control_allow_origin::{
    ACCESS_CONTROL_ALLOW_ORIGIN_CONFLICTING, ACCESS_CONTROL_ALLOW_ORIGIN_MALFORMED, FETCH_3_3_3,
    FETCH_3_3_4, FETCH_4_10,
};
use crate::violations::field::{FIELD_LINE_DUPLICATED, RFC_9110_5_3};
use crate::violations::origin::{
    origin_defect, FETCH_3_2, ORIGIN_MALFORMED, ORIGIN_PATH_FORBIDDEN, ORIGIN_PORT_INVALID,
    RFC_6454_7_1, URL_4_1,
};
use crate::violations::uri::{
    RFC_3986_2, RFC_3986_3_1, URI_CHARACTER_FORBIDDEN, URI_SCHEME_CHARACTER_FORBIDDEN,
    URI_SCHEME_EMPTY, URI_SCHEME_LEADING_LETTER_MISSING,
};
use crate::violations::vary::FETCH_CORS_HTTP_CACHES;
use crate::violations::ViolationDef;

/// Ten, across four subjects, and the spread is the rule's subject matter: it
/// reads an `Origin` and an `Access-Control-Allow-Origin` and asks whether they
/// agree.
///
/// The two productions an `Origin` borrows are RFC 3986's — a scheme name, and
/// the alphabet a URI is composed from — and the three verdicts left over are
/// the field's own, on the `origin` subject that now holds them: a path where
/// the production has no path component, a port no sixteen-bit integer holds,
/// and a value deriving from neither alternative. The response field's two are what the CORS check refuses,
/// and the repeated field line is § 5.3's wherever it happens.
///
/// **A `*` beside a credentials `true` is not among them.** It had an entry
/// here quoting the Fetch sentence `access_control_allow_credentials_when_origin`
/// quotes for the same condition, and that rule reports it on every response
/// where this one did, and on the ones with no `Origin` this one never reads:
/// one fact, two findings on every exchange that carried an `Origin`. The
/// credentials rule owns it because its field is the one whose `true` turns
/// nothing on.
static DECLARED: &[&ViolationDef] = &[
    &URI_SCHEME_EMPTY,
    &URI_SCHEME_LEADING_LETTER_MISSING,
    &URI_SCHEME_CHARACTER_FORBIDDEN,
    &URI_CHARACTER_FORBIDDEN,
    &FIELD_LINE_DUPLICATED,
    &ORIGIN_PATH_FORBIDDEN,
    &ORIGIN_MALFORMED,
    &ORIGIN_PORT_INVALID,
    &ACCESS_CONTROL_ALLOW_ORIGIN_MALFORMED,
    &ACCESS_CONTROL_ALLOW_ORIGIN_CONFLICTING,
];

pub struct OriginMatchingForCors;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_6454: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6454",
    section: None,
    url: "https://www.rfc-editor.org/rfc/rfc6454.html",
    note: "The Web Origin Concept",
};
/// The serializer § 4.10's left-hand side runs, and the one step of it that
/// makes a serialization differ from a `serialized-origin` a sender wrote.
const RFC_6454_6_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 6454",
    section: Some("6.2"),
    url: "https://www.rfc-editor.org/rfc/rfc6454.html#section-6.2",
    note: "ASCII Serialization of an Origin — the algorithm the CORS check compares its left-hand side against, whose port step is conditional on the port differing from the scheme's default",
};
const MDN_ACCESS_CONTROL_ALLOW_ORIGIN: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "MDN Access-Control-Allow-Origin",
    section: None,
    url: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin",
    note: "Access-Control-Allow-Origin",
};

impl RuleMeta for OriginMatchingForCors {
    fn id(&self) -> &'static str {
        "origin_matching_for_cors"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Origin Matching for CORS Responses")
    }

    fn description(&self) -> &'static str {
        "When a server shares a response with the origin that asked, its `Access-Control-Allow-Origin`\nrepeats that origin or uses the wildcard `*`; a response it does not share is answered with\nanything else, and the CORS check refuses it, as configured. Fetch names a static origin as one\nof the configurations it describes, and tells a server using one to send it on every response,\nCORS requests from other origins included, so a well-formed value naming another origin draws\nnothing here. What is reported is a value naming the origin that asked in a spelling the check\ndoes not match — the default port written out, a scheme or host in upper case — because there the\nserver meant to share and the response is refused.\n\nThe wildcard matches every origin, so this rule has nothing to compare it against;\nbeside `Access-Control-Allow-Credentials: true` it leaves that `true` turning nothing\non, which `access_control_allow_credentials_when_origin` reports.\n\nThis rule looks at transactions where the client supplied an `Origin` header\nand the server returned an `Access-Control-Allow-Origin` header.  It\nvalidates that the header set is semantically consistent with the request\norigin.  If the request's `Origin` value is syntactically invalid the rule\nalso raises a violation.\n\n**The comparison is asymmetric, because Fetch §4.10 names two different things on its two sides.** The check compares *the result of byte-serializing the request's origin* against the response field's value as it arrived. The left-hand side is an algorithm run over an origin triple — RFC 6454 §6.2, whose port step is conditional on the port differing from the scheme's default, over a triple §4 has already lower-cased — and the right-hand side is not normalised at all. So the request's `Origin` is serialized before it is compared and the response's value is not, and the two directions are genuinely different findings: `Origin: https://a.example:443` answered with `Access-Control-Allow-Origin: https://a.example` is *correct* and draws nothing, because 443 is the `https` default port and no user agent would have serialized it; the same pair the other way round — a canonical `Origin` answered by a value that writes the port out — fails the check in every user agent and is reported.\n\n**Only a value that is one of the alternatives is compared.** A value deriving from none of Fetch §3.3.4's `origin-or-null / wildcard` — `(null)`, a host with no scheme, an upper-case `NULL` — matches no request's origin, and `access_control_allow_origin_valid` reports it as `access_control_allow_origin_malformed`; reporting a conflict as well would restate that finding as a disagreement with the request.\n\n**Only a response the CORS check reads is compared.** Fetch appends `Origin` to every request whose method is neither `GET` nor `HEAD`, not only to the ones the check runs for, so a same-origin `POST`, a form posted from another origin (`Sec-Fetch-Mode: navigate`) and a beacon (`no-cors`) carry it and are answered without the check: the response is shared, or kept opaque, whatever this field says. A request whose `Origin` names the target's own origin, or whose `Sec-Fetch-Mode` names a mode other than `cors`, is not compared.\n\nThis check applies to server responses."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_6454,
            RFC_6454_7_1,
            FETCH_3_2,
            URL_4_1,
            RFC_6454_6_2,
            FETCH_3_3_3,
            FETCH_3_3_4,
            FETCH_4_10,
            MDN_ACCESS_CONTROL_ALLOW_ORIGIN,
            RFC_3986_2,
            RFC_3986_3_1,
            RFC_9110_5_3,
            FETCH_CORS_HTTP_CACHES,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **This rule reads a field from each peer, so it answers one finding at
    /// a time.** The `Origin` it validates first is the request's, written by
    /// the client; every finding after it is about the
    /// `Access-Control-Allow-Origin` the origin server sent back. One
    /// presumption would have been wrong for one side or the other.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("(exact echo)"),
                snippet: "GET /foo HTTP/1.1\nHost: example.com\nOrigin: https://example.org\n\nHTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://example.org",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(wildcard, no credentials)"),
                snippet: "GET /foo HTTP/1.1\nHost: example.com\nOrigin: https://example.org\n\nHTTP/1.1 200 OK\nAccess-Control-Allow-Origin: *",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a static origin answering another: the response is not shared, as configured)"),
                snippet: "GET /foo HTTP/1.1\nHost: example.com\nOrigin: https://foo.example\n\nHTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://bar.example",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a same-origin `POST` carries `Origin` too, and no CORS check reads its response)"),
                snippet: "POST /foo HTTP/1.1\nHost: example.org\nOrigin: https://example.org\n\nHTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://EXAMPLE.org",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the origin that asked, with its host in upper case)"),
                snippet: "GET /foo HTTP/1.1\nHost: example.com\nOrigin: https://example.org\n\nHTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://EXAMPLE.org",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(the scheme's default port is not in the serialization the check compares)"),
                snippet: "GET /foo HTTP/1.1\nHost: example.com\nOrigin: https://example.org:443\n\nHTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://example.org",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(the response writes a port the serialization does not, so the check fails)"),
                snippet: "GET /foo HTTP/1.1\nHost: example.com\nOrigin: https://example.org\n\nHTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://example.org:443",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(multiple header fields or list)"),
                snippet: "GET /foo HTTP/1.1\nHost: example.com\nOrigin: https://example.org\n\nHTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://a, https://b",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(multiple header fields or list)"),
                snippet: "GET /foo HTTP/1.1\nHost: example.com\nOrigin: https://example.org\n\nHTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://a\nAccess-Control-Allow-Origin: https://b",
            },
        ]
    }
}

impl Rule for OriginMatchingForCors {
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
            let req = &tx.request;
            let headers = &req.headers;

            // Nothing to do if request did not include Origin header. The line is
            // read as the octets the sender wrote: `Origin` is `null` or a
            // serialized origin, both inside visible US-ASCII, so a value the
            // string reader refuses is a value the syntax check below refuses —
            // and refusing it here first meant the rule said nothing at all.
            let origin_line = crate::helpers::headers::field_lines_as_written(headers, "origin")
                .into_iter()
                .next()?;
            let origin = crate::helpers::headers::trim_ows(&origin_line);

            // Validate origin syntax using shared helper (handles "null" and
            // serialized origins). Two of its four verdicts are productions the
            // catalogue names — the scheme and the URI alphabet — and two are
            // this field's own: a path where the production has no component for
            // one, and a value deriving from neither alternative.
            //
            // **This `return` ends the reading of the response, and that is a
            // decline rather than a slip.** One finding about the client's
            // `Origin` stands in front of three the response could have earned,
            // and they are attributed to the other peer — so `--about server`
            // shows nothing about this exchange. What makes it safe is not the
            // shape of the body; it is that two of the three are said
            // somewhere else and the third cannot be computed, and
            // [`Self::the_response_side_findings_this_decline_rests_on_are_declared_elsewhere`]
            // asserts each of those declarations by name so the day one of them
            // moves, this silence becomes visible instead of staying quiet:
            //
            // - `field_line_duplicated` and `access_control_allow_origin_
            //   malformed` are `access_control_allow_origin_valid`'s, which
            //   counts the lines and reads the value whatever the request said —
            //   and says more about each than this rule does;
            // - `access_control_allow_origin_conflicting` has no second declarer
            //   and needs none here, because it cannot be computed: the check
            //   compares against the *serialization* of the request's origin,
            //   and a value deriving from neither alternative of
            //   `origin-or-null` has none. Reported past this point it
            //   would be a comparison against a string no user agent would ever
            //   produce.
            if let Err(defect) = crate::helpers::origin::validate_origin_value(origin) {
                let message = format!(
                    "Invalid Origin header value '{}': {}",
                    crate::helpers::shown::shown_in_finding(origin),
                    defect.message()
                );
                return Some(ctx.by_client().report_with(origin_defect(defect), message));
            }

            let resp = tx.response.as_ref()?;

            // Check for Access-Control-Allow-Origin header in response. Read as
            // written for the same reason as the request's `Origin`: this rule
            // compares the two byte for byte, so a value it cannot read is a
            // value that does not match, which the finding at the end says.
            let acao_values = crate::helpers::headers::field_lines_as_written(
                &resp.headers,
                "access-control-allow-origin",
            );
            if acao_values.is_empty() {
                return None;
            }

            // Multiple header fields are not permitted; treat as violation early
            // cite(Fetch § 3.3.3): "Indicates whether the response can be shared, via returning the literal value of the `Origin` request header (which can be `null`) or `*` in a response."
            if acao_values.len() > 1 {
                return Some(ctx.by_server().report_with(&FIELD_LINE_DUPLICATED, "Multiple Access-Control-Allow-Origin header fields present; only a single value is allowed".into()));
            }

            // Now we have exactly one header field; validate its value semantics
            let acao_raw = crate::helpers::headers::trim_ows(&acao_values[0]);
            // Must be a single value (not a comma-separated list)
            let members: Vec<String> = crate::helpers::list::list_members(acao_raw)
                .map(|m| m.to_string())
                .collect();
            // A field written with no value yields no members, and `!= 1` used
            // to answer that with the entry written for the opposite case. The
            // malformity entry's own definition opens "A value on the line, and
            // it derives from none of the three alternatives" — an empty field
            // puts no value on the line — and the sentence below says the field
            // "must be a single value", which is untrue of a value that is not
            // there at all: nothing here is multiple.
            //
            // What the empty field is, is `access_control_allow_origin_empty`,
            // and this rule is not the one that says so. It reads the pair, and
            // an absent value gives it nothing to compare the request's `Origin`
            // against; the field's own grammar rule declares that entry and
            // already reports it. So this declines rather than renaming the
            // finding, which would be the same defect drawn twice.
            if members.is_empty() {
                return None;
            }
            if members.len() != 1 {
                // Not a list defect: the field has no list form for a comma to
                // break, so what a second member produces is a value the CORS
                // check matches against no origin — the same thing
                // `example.com` produces, and the same entry.
                return Some(ctx.by_server().report_with(
                    &ACCESS_CONTROL_ALLOW_ORIGIN_MALFORMED,
                    "Access-Control-Allow-Origin must be a single value".into(),
                ));
            }

            let acao_val = members.into_iter().next().unwrap();
            let acao_val = crate::helpers::headers::trim_ows(&acao_val).to_string();

            // `*` matches every origin, so there is nothing here to compare the
            // request's against. Beside a credentials `true` the wildcard is what
            // stands in front of credentialed sharing, and that pairing is
            // `access_control_allow_credentials_when_origin`'s: it reports it on
            // every response carrying both fields, `Origin` or not, and this rule
            // used to report it again under an entry of its own that quoted the
            // same Fetch sentence. `TRUE` or two `true` lines beside `*` are that
            // rule's `_invalid`.
            // cite(Fetch § 4.10): "If request’s credentials mode is not "include" and origin is `*`, then return success."
            if acao_val == "*" {
                return None;
            }

            // A value deriving from none of the three alternatives -- `(null)`,
            // a host with no scheme, an upper-case `NULL` -- is not compared.
            // `access_control_allow_origin_conflicting` is the entry for a
            // well-formed value naming the origin that asked in a spelling the
            // check does not match; no request's
            // origin serializes to a value outside the production, so the
            // comparison could only restate that the value is malformed, and
            // the field's own grammar rule says that under the entry that names
            // it. This is the same decline the `Origin` guard above makes from
            // the other side.
            // cite(Fetch § 3.3.4): "Access-Control-Allow-Origin = origin-or-null / wildcard"
            if acao_val != "null" && !crate::helpers::origin::is_valid_serialized_origin(&acao_val)
            {
                return None;
            }

            // For any other value, the comparison is byte-for-byte and it is
            // **asymmetric**, because the sentence below names two different
            // things on its two sides: on the left, the *result of
            // byte-serializing the request's origin* — an algorithm run over an
            // origin triple — and on the right, `origin`, which is the response
            // field's value as it arrived.
            //
            // So the request side is serialized and the response side is not.
            // The `Origin` field text is only what a client *wrote*, and RFC
            // 6454's serializer would not write every string its grammar admits:
            // `https://a.example:443` derives from `serialized-origin` and is
            // never produced, because § 6.2's port step is conditional on the
            // port differing from the scheme's default, and § 4 has the scheme
            // and host lower-cased before the triple exists. Comparing that text
            // against the response's value reported a conflict on exactly the
            // requests a browser shares the response with: the two default
            // ports written out, and an upper-case scheme or host.
            //
            // **The reasoning that licensed the byte compare was about the other
            // alternative.** It said no case normalisation applies because
            // byte-serializing an *opaque* origin yields the lowercase literal
            // `null` — true, and about the one alternative that has nothing to
            // fold. A tuple origin is the alternative this branch is for.
            //
            // Normalising the response side too would be the opposite error, and
            // a worse one: a canonical `Origin` answered by an
            // `Access-Control-Allow-Origin` that writes the default port out is a
            // check that fails in every user agent, because the serializer
            // produced no port and the field carries one. That finding is true
            // and stays.
            //
            // cite(Fetch § 4.10): "If the result of byte-serializing a request origin with request is not origin, then return failure."
            // cite(RFC 6454 § 6.2): "If the port part of the origin triple is different from the default port for the protocol given by the scheme part of the origin triple:"
            // The guard at the top of this body has already established that the
            // value is `null` or a `serialized-origin`, which is exactly what
            // the serializer accepts, so the fallback is unreachable from here
            // and is the value as written rather than a panic — the two readers
            // agreeing on what an origin is is the invariant, and an `expect`
            // would turn a future disagreement between them into a crash in a
            // linter.
            let serialized = crate::helpers::origin::ascii_serialized_origin(origin)
                .unwrap_or_else(|| origin.to_string());
            if acao_val == serialized {
                return None;
            }

            // **A value naming another origin is the server declining, not a
            // conflict.** A response the server does not share with the origin
            // that asked carries anything but that origin, and the check
            // refusing it is the configuration working: Fetch names "a static
            // origin" beside `*` as the configurations needing no `Vary`, and
            // tells a server with one to send it on every response, CORS
            // requests included -- from every other origin too. Reporting that
            // told a server doing what Fetch asks that its sharing had failed,
            // when it had offered the origin that asked nothing. `null`
            // answering a tuple origin, a scheme or a non-default port that
            // differs, all name another origin and are this decline.
            //
            // What is left is the response naming the origin that asked, in a
            // spelling the byte comparison does not match: the serializer run
            // over the response's value gives the request's serialization
            // back, so the server meant this origin, and the check refuses the
            // sharing it meant.
            // cite(Fetch): "However, if `Access-Control-Allow-Origin` is set to * or a static origin for a particular resource, then configure the server to always send `Access-Control-Allow-Origin` in responses for the resource — for non-CORS requests as well as CORS requests — and do not use `Vary`."
            if crate::helpers::origin::ascii_serialized_origin(&acao_val).as_deref()
                != Some(serialized.as_str())
            {
                return None;
            }

            // **And the check has to read this response for its refusal to be
            // this response's.** `Origin` rides on every request whose method
            // is neither `GET` nor `HEAD`, so a same-origin `POST` or a form
            // posted from another origin carries one and is answered "basic",
            // shared whatever this field says. `response_tainting` reads
            // which requests the check may run for.
            if !crate::helpers::response_tainting::cors_check_may_read(req) {
                return None;
            }

            Some(ctx.by_server().report_with(
                &ACCESS_CONTROL_ALLOW_ORIGIN_CONFLICTING,
                // The sentence names the serialization when it is not the
                // text the client wrote, because that is the value the
                // comparison was made against and an operator reading the
                // request line would otherwise see two strings that look
                // equal and a finding saying they are not.
                if serialized == origin {
                    format!(
                        "Access-Control-Allow-Origin '{}' names the origin that asked, '{}', \
                         in another spelling, and the CORS check compares the two byte for \
                         byte, so the response is not shared with it; write '{}'",
                        crate::helpers::shown::shown_in_finding(&acao_val),
                        crate::helpers::shown::shown_in_finding(origin),
                        crate::helpers::shown::shown_in_finding(&serialized)
                    )
                } else {
                    format!(
                        "Access-Control-Allow-Origin '{}' names the origin that asked in \
                         Origin '{}', which serializes to '{}' — the value the CORS check \
                         compares the field against byte for byte, so the response is not \
                         shared with it; write '{}'",
                        crate::helpers::shown::shown_in_finding(&acao_val),
                        crate::helpers::shown::shown_in_finding(origin),
                        crate::helpers::shown::shown_in_finding(&serialized),
                        crate::helpers::shown::shown_in_finding(&serialized)
                    )
                },
            ))
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &OriginMatchingForCors;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    use crate::test_helpers::{
        make_headers_from_pairs, make_test_transaction, make_test_transaction_with_response,
    };

    #[rstest]
    fn no_origin_header_ignored() {
        let rule = OriginMatchingForCors;
        let tx = make_test_transaction_with_response(200, &[]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    /// An `Access-Control-Allow-Origin` written with no value is the field's
    /// own grammar rule's finding — `access_control_allow_origin_empty` — and
    /// not this rule's. `list_members` yields no members for it, so the
    /// `!= 1` test that separates one member from several used to answer the
    /// empty field with the entry written for the several: "must be a single
    /// value", said of a value that is not there and is therefore not
    /// multiple. Both directions are pinned, because renaming the finding here
    /// would be the same defect drawn twice.
    #[rstest]
    #[case("", None)]
    #[case("  ", None)]
    #[case(
        "https://a.example, https://b.example",
        Some("access_control_allow_origin_malformed")
    )]
    fn an_empty_allow_origin_is_not_a_value_that_is_multiple(
        #[case] acao: &str,
        #[case] expected: Option<&str>,
    ) {
        let rule = OriginMatchingForCors;
        let mut tx =
            make_test_transaction_with_response(200, &[("access-control-allow-origin", acao)]);
        tx.request.headers = make_headers_from_pairs(&[("origin", "https://a.example")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(
            v.as_ref().map(|v| v.violation.as_str()),
            expected,
            "{acao:?}: {:?}",
            v.as_ref().map(|v| &v.message)
        );
    }

    /// The two productions the shared reader borrows report under their own
    /// ids, and the three verdicts about the field's own grammar under the
    /// field's — the mapping is total now, where it used to hand half the
    /// answers back for the caller to word. Two origins separated by a space
    /// are the space, not a path: the second one's `//` is past it. A port of
    /// digits too wide for sixteen bits derives from the grammar and is named
    /// as the number it is.
    #[rstest]
    #[case("1http://example.com", Some("uri_scheme_leading_letter_missing"))]
    #[case("https://exa<mple.com", Some("uri_character_forbidden"))]
    #[case("https://example.com/p", Some("origin_path_forbidden"))]
    #[case("https://a.example https://b.example", Some("uri_character_forbidden"))]
    #[case("https://example.com:99999", Some("origin_port_invalid"))]
    #[case("invalid-origin", Some("origin_malformed"))]
    fn an_origin_defect_reports_under_the_production_it_broke(
        #[case] origin: &str,
        #[case] expected: Option<&str>,
    ) {
        let rule = OriginMatchingForCors;
        let mut tx = make_test_transaction_with_response(
            200,
            &[("access-control-allow-origin", "https://example.com")],
        );
        tx.request.headers = make_headers_from_pairs(&[("origin", origin)]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .expect("a finding");
        assert_eq!(v.violation, expected.unwrap_or_default(), "{}", v.message);
    }

    #[test]
    fn an_obs_text_octet_in_the_origin_is_a_syntax_finding() {
        use hyper::header::HeaderValue;

        let rule = OriginMatchingForCors;
        let mut tx = make_test_transaction_with_response(
            200,
            &[("access-control-allow-origin", "https://example.com")],
        );
        let mut hdrs = hyper::HeaderMap::new();
        hdrs.insert(
            "origin",
            HeaderValue::from_bytes(b"https://exa\xffmple.com").expect("a field line"),
        );
        tx.request.headers = hdrs;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        // The rule used to say nothing here: the value never reached the origin
        // syntax check, because the reader refused it first.
        let msg = v.expect("a finding").message;
        assert!(
            msg.starts_with("Invalid Origin header value 'https://exa\u{ff}mple.com'"),
            "{msg}"
        );
    }

    /// An octet above visible US-ASCII is inside none of the three
    /// alternatives, so the value is the field's grammar rule's
    /// `access_control_allow_origin_malformed`, and nothing here compares it.
    /// The line is still read as written: refusing it at the reader would be
    /// a silence with no rule behind it.
    #[test]
    fn an_obs_text_octet_in_the_allowed_origin_is_not_compared() {
        use hyper::header::HeaderValue;

        let rule = OriginMatchingForCors;
        let mut tx = make_test_transaction();
        tx.request.headers = make_headers_from_pairs(&[("origin", "https://example.com")]);
        let mut hdrs = hyper::HeaderMap::new();
        hdrs.insert(
            "access-control-allow-origin",
            HeaderValue::from_bytes(b"https://exa\xffmple.com").expect("a field line"),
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
        assert!(v.is_none(), "{v:?}");
    }

    #[rstest]
    fn no_acao_header_ignored() {
        let rule = OriginMatchingForCors;
        let mut tx = make_test_transaction();
        tx.request.headers = make_headers_from_pairs(&[("origin", "https://example.com")]);
        // response has no ACAO
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[rstest]
    fn valid_matching_origin_ok() {
        let rule = OriginMatchingForCors;
        let mut tx = make_test_transaction_with_response(
            200,
            &[("access-control-allow-origin", "https://example.com")],
        );
        tx.request.headers = make_headers_from_pairs(&[("origin", "https://example.com")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    #[rstest]
    fn wildcard_without_credentials_ok() {
        let rule = OriginMatchingForCors;
        let mut tx =
            make_test_transaction_with_response(200, &[("access-control-allow-origin", "*")]);
        tx.request.headers = make_headers_from_pairs(&[("origin", "https://example.com")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    /// **A value naming another origin is a response the server does not share
    /// with the one that asked**, and the check refusing it is the
    /// configuration working. Fetch tells a server with a static origin to send
    /// it on every response, CORS requests included; each row here was a `warn`
    /// telling such a server its sharing had failed.
    ///
    /// The scheme, a port that is not the default and the `null` alternative
    /// are each part of what names an origin, so each row names another one.
    #[rstest]
    #[case::a_static_origin("https://example.com", "https://other.com")]
    #[case::the_other_scheme("https://example.com", "http://example.com")]
    #[case::a_port_that_is_not_the_default("https://example.com:8443", "https://example.com")]
    #[case::null_answering_a_tuple_origin("https://example.com", "null")]
    #[case::a_tuple_origin_answering_null("null", "https://example.com")]
    #[case::another_origin_in_upper_case("https://example.com", "https://OTHER.com")]
    fn a_value_naming_another_origin_is_not_a_conflict(#[case] origin: &str, #[case] acao: &str) {
        assert!(
            ids_and_messages(origin, acao).is_empty(),
            "{origin:?} and {acao:?}: {:?}",
            ids_and_messages(origin, acao)
        );
    }

    /// **A same-origin `POST` carries `Origin` too**, and so does a form
    /// posted from another origin; main fetch answers both "basic", so the
    /// response is shared whatever its grant says, and a respelled one refuses
    /// nobody. The control is the same pair in `cors` mode.
    #[rstest]
    #[case::same_origin_post("https://example.org/p", &[("origin", "https://example.org")], false)]
    #[case::cross_origin_navigation("http://example/", &[("origin", "https://example.org"), ("sec-fetch-mode", "navigate")], false)]
    #[case::cross_origin_cors_mode("http://example/", &[("origin", "https://example.org"), ("sec-fetch-mode", "cors")], true)]
    fn a_respelled_grant_is_compared_only_where_the_cors_check_may_read(
        #[case] uri: &str,
        #[case] request: &[(&str, &str)],
        #[case] reported: bool,
    ) {
        let rule = OriginMatchingForCors;
        let mut tx = make_test_transaction_with_response(
            200,
            &[("access-control-allow-origin", "https://EXAMPLE.org")],
        );
        tx.request.method = "POST".into();
        tx.request.uri = uri.into();
        tx.request.headers = make_headers_from_pairs(request);
        let ids: Vec<String> = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        let expected: Vec<String> = if reported {
            vec!["access_control_allow_origin_conflicting".into()]
        } else {
            vec![]
        };
        assert_eq!(ids, expected, "{request:?}");
    }

    #[rstest]
    fn origin_null_matches_null() {
        let rule = OriginMatchingForCors;
        let mut tx =
            make_test_transaction_with_response(200, &[("access-control-allow-origin", "null")]);
        tx.request.headers = make_headers_from_pairs(&[("origin", "null")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }

    /// A `*` beside any credentials value draws nothing here, and exactly one
    /// finding from `access_control_allow_credentials_when_origin`: the
    /// pairing for the byte sequence `true`, which is the only value that
    /// turns credentialed sharing on, and `_invalid` for every other. This rule
    /// reported the pairing too, under an entry of its own quoting the same
    /// Fetch sentence, so an exchange carrying an `Origin` drew it twice.
    #[rstest]
    #[case::the_literal(&["true"], true)]
    #[case::padded_with_ows(&["  true "], true)]
    #[case::upper_case(&["TRUE"], false)]
    #[case::title_case(&["True"], false)]
    #[case::a_digit(&["1"], false)]
    // The check gets the field, joining its lines: `true, true`.
    #[case::two_true_lines(&["true", "true"], false)]
    fn wildcard_beside_credentials_is_the_credentials_rules_finding(
        #[case] credentials: &[&str],
        #[case] pairs: bool,
    ) {
        let rule = OriginMatchingForCors;
        let mut headers = vec![("access-control-allow-origin", "*")];
        headers.extend(
            credentials
                .iter()
                .map(|c| ("access-control-allow-credentials", *c)),
        );
        let mut tx = make_test_transaction_with_response(200, &headers);
        tx.request.headers = make_headers_from_pairs(&[("origin", "https://example.com")]);
        let v = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_empty(), "{credentials:?}: {v:?}");

        let owner = crate::rules::access_control_allow_credentials_when_origin::AccessControlAllowCredentialsWhenOrigin;
        let by_owner = crate::test_helpers::run_rule_all(
            &owner,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[owner.id()]),
        );
        assert_eq!(
            by_owner
                .iter()
                .map(|v| v.violation.as_str())
                .collect::<Vec<_>>(),
            vec![if pairs {
                "access_control_allow_credentials_conflicting"
            } else {
                "access_control_allow_credentials_invalid"
            }],
            "{credentials:?}"
        );
        if pairs {
            assert!(
                by_owner[0]
                    .message
                    .contains("answer with the requesting origin"),
                "the repair keeps the uncredentialed sharing `*` already gives: {}",
                by_owner[0].message
            );
        }
    }

    #[rstest]
    fn acao_comma_list_violation() {
        let rule = OriginMatchingForCors;
        let mut tx = make_test_transaction_with_response(
            200,
            &[("access-control-allow-origin", "https://a, https://b")],
        );
        tx.request.headers = make_headers_from_pairs(&[("origin", "https://a")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .unwrap();
        assert!(v.message.contains("single value"));
    }

    #[rstest]
    fn multiple_header_fields_violation() {
        let rule = OriginMatchingForCors;
        let mut tx = make_test_transaction();
        tx.request.headers = make_headers_from_pairs(&[("origin", "https://a")]);
        let mut hdrs = make_headers_from_pairs(&[("access-control-allow-origin", "https://a")]);
        hdrs.append(
            "access-control-allow-origin",
            hyper::header::HeaderValue::from_static("https://b"),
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
        )
        .unwrap();
        assert!(v.message.contains("Multiple Access-Control-Allow-Origin"));
    }

    #[rstest]
    fn uppercase_null_origin_is_invalid() {
        let rule = OriginMatchingForCors;
        let mut tx =
            make_test_transaction_with_response(200, &[("access-control-allow-origin", "null")]);
        tx.request.headers = make_headers_from_pairs(&[("origin", "NULL")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
    }
    /// `null` is case-sensitive, so `NULL` is no alternative of the
    /// production and is not compared, even against an opaque origin whose
    /// serialization is `null`: it is `access_control_allow_origin_malformed`.
    #[rstest]
    fn uppercase_null_acao_is_not_compared_with_a_null_origin() {
        let rule = OriginMatchingForCors;
        let mut tx =
            make_test_transaction_with_response(200, &[("access-control-allow-origin", "NULL")]);
        tx.request.headers = make_headers_from_pairs(&[("origin", "null")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none(), "{v:?}");
    }
    #[rstest]
    fn lowercase_null_matches_null_origin() {
        let rule = OriginMatchingForCors;
        let mut tx =
            make_test_transaction_with_response(200, &[("access-control-allow-origin", "null")]);
        tx.request.headers = make_headers_from_pairs(&[("origin", "null")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
    }
    #[rstest]
    fn invalid_origin_header_violation() {
        let rule = OriginMatchingForCors;
        let mut tx =
            make_test_transaction_with_response(200, &[("access-control-allow-origin", "*")]);
        tx.request.headers = make_headers_from_pairs(&[("origin", "bad://")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .unwrap();
        // The helper now returns a generic message for missing authority,
        // so we simply check for the word "Origin" to avoid brittle tests.
        assert!(v.message.contains("Origin"));
    }

    /// The origin a value names, as the CORS check's left-hand side computes it.
    fn ids_and_messages(origin: &str, acao: &str) -> Vec<(String, String)> {
        let rule = OriginMatchingForCors;
        let mut tx =
            make_test_transaction_with_response(200, &[("access-control-allow-origin", acao)]);
        tx.request.headers = make_headers_from_pairs(&[("origin", origin)]);
        crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        )
        .iter()
        .map(|v| (v.violation.clone(), v.message.clone()))
        .collect()
    }

    /// **A value the grammar admits is not a value the serializer emits**, and
    /// the check compares against the serializer's output.
    ///
    /// `serialized-origin = scheme "://" host [ ":" port ]` derives
    /// `https://a.example:443` happily; RFC 6454 § 6.2 appends a port only where
    /// it differs from the scheme's default, and § 4 lower-cases the scheme and
    /// the host before the triple exists. So each request below asks from the
    /// same origin as the response answers, and the pair is correct.
    ///
    /// Every one of these was a `warn` attributed to the **server** — telling an
    /// origin its CORS configuration was broken because a client wrote a legal
    /// spelling of the same origin.
    #[rstest]
    #[case::https_default_port("https://a.example:443", "https://a.example")]
    #[case::http_default_port("http://a.example:80", "http://a.example")]
    #[case::upper_case_scheme_and_host("HTTPS://A.EXAMPLE", "https://a.example")]
    #[case::upper_case_host_only("https://A.Example", "https://a.example")]
    fn a_request_origin_is_compared_as_the_check_serializes_it(
        #[case] origin: &str,
        #[case] acao: &str,
    ) {
        assert!(
            ids_and_messages(origin, acao).is_empty(),
            "{origin:?} and {acao:?}: {:?}",
            ids_and_messages(origin, acao)
        );
    }

    /// **The other direction, and it is not the same question.** § 4.10 compares
    /// the serialization of the *request's* origin against the response field's
    /// value *as sent*, so nothing normalises the response side: a canonical
    /// `Origin` answered by a line that writes the default port out, or that
    /// upper-cases the host, is a check that fails in every user agent.
    ///
    /// This is what a repair normalising both sides would have silenced, and it
    /// is why the fold above is on one side only.
    #[rstest]
    #[case::response_writes_the_default_port("https://a.example", "https://a.example:443")]
    #[case::response_upper_cases_the_host("https://a.example", "https://A.EXAMPLE")]
    fn the_response_value_is_not_normalised(#[case] origin: &str, #[case] acao: &str) {
        let found = ids_and_messages(origin, acao);
        assert_eq!(
            found.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
            vec!["access_control_allow_origin_conflicting"],
            "{origin:?} and {acao:?}"
        );
    }

    /// **A value outside the production is not compared.** `_conflicting` is a
    /// well-formed value naming the origin that asked in another spelling;
    /// `(null)`, a bare host and an upper-case `NULL` derive from none of
    /// `origin-or-null / wildcard`, and `access_control_allow_origin_valid`
    /// reports them under the entry that says so.
    #[rstest]
    #[case::a_null_pointer_printed("(null)", &[])]
    #[case::a_host_with_no_scheme("a.example", &[])]
    #[case::null_in_upper_case("NULL", &[])]
    fn a_value_outside_the_production_is_not_compared(
        #[case] acao: &str,
        #[case] expected: &[&str],
    ) {
        let found = ids_and_messages("https://a.example", acao);
        assert_eq!(
            found.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
            expected,
            "{acao:?}"
        );
    }

    /// A port that is not a default is part of the origin, so it stays in the
    /// serialization: an upper-case host beside it still names the origin that
    /// asked, and the repair the sentence offers keeps the port.
    #[test]
    fn a_port_that_is_not_a_default_stays_in_the_serialization() {
        let found = ids_and_messages("https://a.example:8443", "https://A.EXAMPLE:8443");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].0, "access_control_allow_origin_conflicting");
        assert!(
            found[0].1.contains("write 'https://a.example:8443'"),
            "{found:?}"
        );
        assert!(!found[0].1.contains("serializes to"), "{found:?}");
    }

    /// Where the serialization is **not** the text the client wrote, the
    /// sentence names it: the comparison was made against that value, and an
    /// operator reading the request line would otherwise have to run § 6.2 by
    /// hand to see why the two strings printed are the ones that were compared.
    #[test]
    fn the_sentence_names_the_serialization_where_it_differs_from_the_line() {
        let found = ids_and_messages("HTTPS://A.EXAMPLE:8443", "https://A.example:8443");
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0]
                .1
                .contains("serializes to 'https://a.example:8443'"),
            "{found:?}"
        );
    }

    /// And where the serialization *is* the text the client wrote, the sentence
    /// does not print it twice.
    #[test]
    fn a_canonical_origin_needs_no_second_spelling_in_the_sentence() {
        let found = ids_and_messages("https://a.example", "https://a.example:443");
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(!found[0].1.contains("serializes to"), "{found:?}");
    }

    /// The fold belongs to the two schemes RFC 9110 gives a default port to.
    /// Under any other scheme there is nothing for a document here to elide the
    /// port against, so it stays part of the origin, and a response writing it
    /// names another origin rather than misspelling this one. Under `https` the
    /// same pair is the misspelling.
    #[rstest]
    #[case::no_default_to_elide("ftp://a.example", "ftp://a.example:443", &[])]
    #[case::the_https_default(
        "https://a.example",
        "https://a.example:443",
        &["access_control_allow_origin_conflicting"]
    )]
    fn a_scheme_with_no_default_port_here_keeps_its_port(
        #[case] origin: &str,
        #[case] acao: &str,
        #[case] expected: &[&str],
    ) {
        let found = ids_and_messages(origin, acao);
        assert_eq!(
            found.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
            expected,
            "{origin:?} and {acao:?}"
        );
    }

    /// **The two declines this body makes rest on three other declarations, and
    /// a decline resting on somebody else's declaration is only as good as an
    /// assertion about it.**
    ///
    /// A client's `Origin` defect ends the reading here, so the three
    /// response-side entries below it are not asked on that exchange — and they
    /// are the *server's*, so the peer that could act on them is told nothing.
    /// That is safe exactly while each is said somewhere else, which is a fact
    /// about another rule's `violations()` and not about this file. Asserted
    /// by name, in the direction that fails: remove one of these from its own
    /// rule and this test goes red rather than the silence going unnoticed.
    ///
    /// The third, `access_control_allow_origin_conflicting`, is deliberately
    /// not in the list. It has no second declarer and needs none: the check
    /// compares against the serialization of the request's origin, and a value
    /// deriving from neither alternative of `origin-or-null` has none.
    ///
    /// The other decline is the `*`, which this rule never reports: the
    /// wildcard beside a credentials `true` is the credentials rule's alone.
    #[test]
    fn the_response_side_findings_this_decline_rests_on_are_declared_elsewhere() {
        let by_the_field_rule: Vec<&str> =
            crate::rules::access_control_allow_origin_valid::AccessControlAllowOriginValid
                .violations()
                .iter()
                .map(|d| d.id)
                .collect();
        for id in [
            "field_line_duplicated",
            "access_control_allow_origin_malformed",
        ] {
            assert!(
                by_the_field_rule.contains(&id),
                "{id} is no longer declared by access_control_allow_origin_valid, so this rule's \
                 decline on a malformed Origin now loses it outright: {by_the_field_rule:?}"
            );
        }

        let by_the_credentials_rule: Vec<&str> =
            crate::rules::access_control_allow_credentials_when_origin::AccessControlAllowCredentialsWhenOrigin
                .violations()
                .iter()
                .map(|d| d.id)
                .collect();
        assert!(
            by_the_credentials_rule.contains(&"access_control_allow_credentials_conflicting"),
            "the wildcard-with-credentials fact is no longer stated by \
             access_control_allow_credentials_when_origin, which is the only rule that states \
             it: {by_the_credentials_rule:?}"
        );
    }

    #[test]
    fn needs_a_response() {
        let rule = OriginMatchingForCors;
        assert!(rule.needs_response());
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let rule = OriginMatchingForCors;
        let mut cfg = crate::config::Config::default();
        let mut table = toml::map::Map::new();
        table.insert("enabled".to_string(), toml::Value::Boolean(true));
        cfg.rules
            .insert("origin_matching_for_cors".into(), toml::Value::Table(table));
        rule.prepare(&cfg)?;
        Ok(())
    }
}
