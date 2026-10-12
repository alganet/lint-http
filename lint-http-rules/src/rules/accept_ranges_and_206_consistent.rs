// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::accept_ranges::{
    ACCEPT_RANGES_MISSING, ACCEPT_RANGES_NONE_CONFLICTING, ACCEPT_RANGES_UNIT_MISSING,
    RFC_9110_14_2, RFC_9110_14_3,
};
use crate::violations::ViolationDef;

pub struct AcceptRangesAnd206Consistent;

/// Every finding this rule makes is `Accept-Ranges`' own, and none of it is
/// this rule's alone.
///
/// The three entries are ranked apart where the rule's one severity could not
/// rank them: a response that advertises nothing and a response whose
/// advertisement omits the unit it just used are both thin advice, and a
/// response that says `none` while fulfilling a range request states the
/// opposite of what it did. `accept_ranges_values_valid` reaches that middle
/// entry from the field value instead of from the status code, which is what
/// makes it one entry with two declarers rather than two.
static DECLARED: &[&ViolationDef] = &[
    &ACCEPT_RANGES_MISSING,
    &ACCEPT_RANGES_NONE_CONFLICTING,
    &ACCEPT_RANGES_UNIT_MISSING,
];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9110_15_3_7: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("15.3.7"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.7",
    note: "`206 Partial Content`: the server successfully fulfilling a range request, which is what makes `Accept-Ranges: none` in the same response a contradiction. The section also lists the header fields a 206 MUST carry, and `Accept-Ranges` is not among them. RFC 7233 §4.1 defined the status code; RFC 9110 obsoleted RFC 7233",
};
const RFC_9110_14_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("14.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1",
    note: "Range units: `range-unit = token`, one construct shared by `Accept-Ranges`, `Range` and `Content-Range`, and case-insensitive — which is why both sides of the comparison are folded",
};

impl RuleMeta for AcceptRangesAnd206Consistent {
    fn id(&self) -> &'static str {
        "accept_ranges_and_206_consistent"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Advice about one field, and one contradiction. `Accept-Ranges` tells a client which range units a resource supports, and a 206 (Partial Content) response is proof that it supports at least one — so what the two say together is worth reading, even though almost none of it is required.\n\n**No `Accept-Ranges` on a 206** is reported as advice rather than as a violation. RFC 9110 §14.3 says a client \"MAY generate range requests regardless of having received an Accept-Ranges field\" and that the field \"only provides advice for the sake of improving performance and reducing unnecessary network transfers\"; §14 makes range requests an OPTIONAL feature of HTTP altogether. A server that omits the field is conforming, and this rule used to describe it as a SHOULD that no sentence supports. §15.3.7 does list the header fields a 206 MUST carry — Date, Cache-Control, ETag, Expires, Content-Location and Vary — and `Accept-Ranges` is not one of them. That list is `status_206_required_fields`'s reading; here it is quoted only to place `Accept-Ranges` outside it.\n\n**`Accept-Ranges: none` on a 206** is the contradiction. The permission to send `none` is granted to \"a server that does not support any kind of range request for the target resource\", and a 206 is that server successfully fulfilling one. The range unit `none` is reserved for saying that. Beside a real unit it contradicts the field itself on any status, which `accept_ranges_values_valid` reports, so here it is reported when it stands alone.\n\n**A `Content-Range` unit the field does not advertise** sits on the same advisory footing as the first finding: a 206 is sent when the request's range unit is supported for the target resource (§14.2), so an advertisement that leaves that unit out is incomplete advice, not a violation.\n\n**The trailer section counts.** §14.3 permits `Accept-Ranges` in a trailer section — the rule reads both sections, so a response that advertises after its content is not reported for advertising nothing.\n\n**Not this rule's findings.** Whether the value is a well-formed list of range units belongs to `accept_ranges_values_valid`; whether a 206 carries a `Content-Range` at all, and whether that value parses, belong to `range_and_content_range_consistent`. Where a field line cannot be read as range units — an octet outside US-ASCII, a character `token` excludes, a list with no elements — this rule declines rather than reporting the field a second time, and stays quiet about a unit it may not have seen. A value it cannot read is still counted as present: the message on the wire carries the field."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9110_14_3, RFC_9110_15_3_7, RFC_9110_14_2, RFC_9110_14_1]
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
                snippet: "HTTP/1.1 206 Partial Content\nContent-Range: bytes 0-499/1234\nAccept-Ranges: bytes",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— unit names are case-insensitive"),
                snippet: "HTTP/1.1 206 Partial Content\nContent-Range: bytes 0-499/1234\nAccept-Ranges: BYTES",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("— one list split across two field lines"),
                snippet: "HTTP/1.1 206 Partial Content\nContent-Range: bytes 0-499/1234\nAccept-Ranges: pages\nAccept-Ranges: bytes",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— `none` contradicts the 206 that fulfilled a range request"),
                snippet: "HTTP/1.1 206 Partial Content\nContent-Range: bytes 0-499/1234\nAccept-Ranges: none",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— advice: no field to resume from"),
                snippet: "HTTP/1.1 206 Partial Content\nContent-Range: bytes 0-499/1234",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("— advice: the unit served is not among those advertised"),
                snippet: "HTTP/1.1 206 Partial Content\nContent-Range: bytes 0-499/1234\nAccept-Ranges: pages",
            },
        ]
    }
}

impl Rule for AcceptRangesAnd206Consistent {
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
            // `Accept-Ranges` is a response field, which is the sentence behind
            // reading one side only -- not the scope enum, which in this engine only
            // decides when the rule is dispatched.
            //
            // cite(RFC 9110 § 14.3): "The "Accept-Ranges" field in a response indicates whether an upstream server supports range requests for the target resource."
            let resp = tx.response.as_ref()?;

            // Everything below reads the 206 as evidence about the resource, so no
            // other status has anything to contradict.
            //
            // cite(RFC 9110 § 15.3.7): "The 206 (Partial Content) status code indicates that the server is successfully fulfilling a range request for the target resource by transferring one or more parts of the selected representation."
            if resp.status != 206 {
                return None;
            }

            // What the response advertises, read by the code that both readers of
            // this field share -- including the trailer section, which is part of
            // the field's definition.
            let advertised = crate::helpers::accept_ranges::read_advertisement(resp);

            // Advice, and the sentences that keep it advice. The field is worth
            // sending -- it is what a client restarting this transfer would read --
            // and no sentence asks for it, which is what the finding says. The
            // quotation that settles it is the last one: §15.3.7 does say which
            // fields a 206 MUST carry, names six of them, and `Accept-Ranges` is
            // not among them.
            //
            // **The cite below is used here only to exclude, and for a long time
            // that was the only use it had anywhere.** Four rules quoted this
            // sentence to say what is not on its list and none read the list;
            // `status_206_required_fields` is the rule that reads it.
            //
            // cite(RFC 9110 § 14): "Range requests are an OPTIONAL feature of HTTP, designed so that recipients not implementing this feature (or not supporting it for the target resource) can respond as if it is a normal GET request without impacting interoperability."
            // cite(RFC 9110 § 14.3): "A client MAY generate range requests regardless of having received an Accept-Ranges field.  The information only provides advice for the sake of improving performance and reducing unnecessary network transfers."
            // cite(RFC 9110 § 14.3): "to indicate that it supports byte range requests for that target resource, thereby encouraging its use by the client for future partial requests on the same request path."
            // cite(RFC 9110 § 15.3.7): "A server that generates a 206 response MUST generate the following header fields, in addition to those required in the subsections below, if the field would have been sent in a 200 (OK) response to the same request: Date, Cache-Control, ETag, Expires, Content-Location, and Vary."
            if !advertised.present {
                return Some(ctx.report_with(&ACCEPT_RANGES_MISSING, "206 Partial Content response carries no Accept-Ranges field, so a client resuming this transfer has nothing telling it which range units the resource supports (advice: nothing requires the field)".into()));
            }

            // The permission to send `none` belongs to a server that supports no kind
            // of range request for the target resource; a 206 is that same server
            // fulfilling one. **Beside a real unit it is not read here**: `none`
            // with another unit is a field contradicting itself whatever the status,
            // and `accept_ranges_values_valid` reports exactly that under this
            // entry, so a 206 carrying `bytes, none` drew it twice.
            //
            // cite(RFC 9110 § 14.3): "A server that does not support any kind of range request for the target resource MAY send"
            // cite(RFC 9110 § 14.3): "to advise the client not to attempt a range request on the same request path.  The range unit "none" is reserved for this purpose."
            if advertised.advertises("none") && advertised.units.iter().all(|u| u == "none") {
                return Some(ctx.report_with(&ACCEPT_RANGES_NONE_CONFLICTING, "Accept-Ranges: none says this resource supports no kind of range request, in the very response that fulfilled one (206 Partial Content)".into()));
            }

            // A unit that could not be read may be the one the Content-Range names,
            // so there is nothing to conclude from a mismatch below.
            if !advertised.complete {
                return None;
            }

            // The field's syntax, and whether a 206 carries it at all, belong to
            // `range_and_content_range_consistent`; what is wanted here is
            // one construct out of it, the range unit, parsed by the code that owns
            // the production rather than by a second reading of it. A value this
            // rule cannot parse is that rule's finding, reported there.
            //
            // cite(RFC 9110 § 14.1): "This general notion of a "range unit" is used in the Accept-Ranges (Section 14.3) response header field to advertise support for range requests, the Range (Section 14.2) request header field to delineate the parts of a representation that are requested, and the Content-Range (Section 14.4) header field to describe which part of a representation is being transferred."
            let content_range =
                crate::helpers::headers::get_header_str(&resp.headers, "content-range")?;
            let content_range =
                crate::helpers::content_range::parse_content_range(content_range).ok()?;
            let unit = content_range.unit();

            // What makes the omission worth reporting: the 206 is the answer a server
            // sends when the request's unit is one it supports for this resource, so
            // the response is evidence about a unit its own advice leaves out. Also
            // advice -- the sentence below is about which status to send, and says
            // nothing about which units the field lists.
            //
            // cite(RFC 9110 § 14.2): "If all of the preconditions are true, the server supports the Range header field for the target resource, the received Range field-value contains a valid ranges-specifier with a range-unit supported for that target resource, and that ranges-specifier is satisfiable with respect to the selected representation, the server SHOULD send a 206 (Partial Content) response with content containing one or more partial representations that correspond to the satisfiable range-spec(s) requested."
            if !advertised.advertises(unit) {
                return Some(ctx.report_with(&ACCEPT_RANGES_UNIT_MISSING, format!(
                        "Content-Range describes a range in '{}', a unit this response's Accept-Ranges does not advertise (advice: nothing requires the two to agree)",
                        unit
                    )));
            }

            None
        };
        Vec::from_iter(finding())
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &AcceptRangesAnd206Consistent;

#[cfg(test)]
mod tests {
    use super::*;

    use rstest::rstest;

    fn config() -> crate::config::Config {
        crate::test_helpers::make_test_config_with_enabled_rules(&[
            "accept_ranges_and_206_consistent",
        ])
    }

    /// Every fixture is built here. The rule reads two field sections and treats
    /// a field line it cannot decode differently from one that is absent, so a
    /// constructor that can only express a header section of valid US-ASCII
    /// cannot state what half of these tests are about.
    fn response(
        status: u16,
        headers: &[(&str, &[u8])],
        trailers: &[(&str, &[u8])],
    ) -> crate::http_transaction::HttpTransaction {
        use crate::test_helpers::make_headers_from_octet_pairs as section;

        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &[]);
        tx.response = Some(crate::http_transaction::ResponseInfo {
            status,
            version: "HTTP/1.1".into(),
            headers: section(headers),
            body_length: None,
            body_interrupted: false,
            trailers: (!trailers.is_empty()).then(|| section(trailers)),
        });
        tx
    }

    fn judge(tx: &crate::http_transaction::HttpTransaction) -> Option<Violation> {
        crate::test_helpers::run_rule(
            &AcceptRangesAnd206Consistent,
            tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &config(),
        )
    }

    /// The three findings and the ids they draw, so the ranking the subject
    /// argues for is asserted somewhere a change would trip over it: two of
    /// them are thin advice and one states the opposite of what the response
    /// did.
    #[rstest]
    #[case::nothing_advertised(&[][..], "accept_ranges_missing")]
    #[case::none(&[("content-range", b"bytes 0-0/1".as_slice()), ("accept-ranges", b"none".as_slice())][..], "accept_ranges_none_conflicting")]
    #[case::unit_not_advertised(&[("content-range", b"bytes 0-0/1".as_slice()), ("accept-ranges", b"pages".as_slice())][..], "accept_ranges_unit_missing")]
    fn each_finding_names_its_own_entry(#[case] headers: &[(&str, &[u8])], #[case] id: &str) {
        let found = judge(&response(206, headers, &[])).expect("a finding");
        assert_eq!(found.violation, id, "{headers:?}");
    }

    /// One defect, two rules, two kinds of evidence: this rule reads `none`
    /// beside the status code that fulfilled a range request, and
    /// `accept_ranges_values_valid` reads it beside a real unit in the value.
    /// The fix is the same in both — delete `none` — so the id is too.
    #[test]
    fn the_none_contradiction_is_one_id_from_either_side() {
        let from_the_status = judge(&response(
            206,
            &[
                ("content-range", b"bytes 0-0/1".as_slice()),
                ("accept-ranges", b"none".as_slice()),
            ],
            &[],
        ))
        .expect("a finding");

        let tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut tx = tx;
        tx.response.as_mut().expect("a response").headers =
            crate::test_helpers::make_headers_from_pairs(&[("accept-ranges", "bytes, none")]);
        let from_the_value = crate::test_helpers::run_rule(
            &super::super::accept_ranges_values_valid::AcceptRangesValuesValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "accept_ranges_values_valid",
            ]),
        )
        .expect("a finding");

        assert_eq!(from_the_status.violation, from_the_value.violation);
        assert_eq!(from_the_status.violation, "accept_ranges_none_conflicting");
    }

    #[rstest]
    #[case::not_a_206(200, &[][..], false)]
    #[case::advertised(206, &[("content-range", b"bytes 0-0/1".as_slice()), ("accept-ranges", b"bytes".as_slice())][..], false)]
    #[case::none(206, &[("content-range", b"bytes 0-0/1".as_slice()), ("accept-ranges", b"none".as_slice())][..], true)]
    #[case::nothing_advertised(206, &[][..], true)]
    #[case::unit_not_advertised(206, &[("content-range", b"bytes 0-0/1".as_slice()), ("accept-ranges", b"pages".as_slice())][..], true)]
    fn check_accept_ranges_and_206_cases(
        #[case] status: u16,
        #[case] headers: &[(&str, &[u8])],
        #[case] expect_violation: bool,
    ) {
        let found = judge(&response(status, headers, &[]));
        assert_eq!(
            found.is_some(),
            expect_violation,
            "status={status} headers={headers:?} gave {found:?}"
        );
    }

    /// § 14.1 says range unit names are case-insensitive, so the fold is the
    /// spec's and not a tolerance this rule chose.
    #[test]
    fn unit_names_are_compared_case_insensitively() {
        let tx = response(
            206,
            &[
                ("content-range", b"bytes 0-0/1".as_slice()),
                ("accept-ranges", b"BYTES".as_slice()),
            ],
            &[],
        );
        assert!(judge(&tx).is_none());
    }

    #[test]
    fn one_list_may_be_split_across_field_lines() {
        let tx = response(
            206,
            &[
                ("content-range", b"bytes 0-0/1".as_slice()),
                ("accept-ranges", b"pages".as_slice()),
                ("accept-ranges", b"bytes".as_slice()),
            ],
            &[],
        );
        assert!(judge(&tx).is_none());
    }

    /// **`none` beside a real unit is one finding, and it is the field's value
    /// rule's.** The field contradicts itself on any status, and
    /// `accept_ranges_values_valid` reports exactly that under this entry, so a
    /// 206 carrying it drew the entry twice. Asserted both ways, over one line
    /// and over two; `none` alone stays this rule's, below.
    #[rstest]
    #[case::two_lines(&[b"bytes".as_slice(), b"none".as_slice()][..])]
    #[case::one_line(&[b"bytes, none".as_slice()][..])]
    fn none_beside_a_unit_is_the_value_rules_finding(#[case] lines: &[&[u8]]) {
        let mut headers = vec![("content-range", b"bytes 0-0/1".as_slice())];
        headers.extend(lines.iter().map(|l| ("accept-ranges", *l)));
        let tx = response(206, &headers, &[]);
        assert!(judge(&tx).is_none(), "{:?}", judge(&tx));
        let values = crate::rules::accept_ranges_values_valid::AcceptRangesValuesValid;
        let found: Vec<_> = crate::test_helpers::run_rule_all(
            &values,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[values.id()]),
        )
        .into_iter()
        .map(|v| v.violation)
        .collect();
        assert_eq!(found, ["accept_ranges_none_conflicting"]);
    }

    #[test]
    fn none_alone_on_a_206_is_reported() {
        let tx = response(
            206,
            &[
                ("content-range", b"bytes 0-0/1".as_slice()),
                ("accept-ranges", b"none".as_slice()),
            ],
            &[],
        );
        assert_eq!(
            judge(&tx).map(|v| v.violation),
            Some("accept_ranges_none_conflicting".to_string())
        );
    }

    /// § 14.3 permits the field in a trailer section. A response that advertises
    /// there is advertising, and used to be reported for carrying no field at all.
    #[test]
    fn a_trailer_section_advertises() {
        let tx = response(
            206,
            &[("content-range", b"bytes 0-0/1".as_slice())],
            &[("accept-ranges", b"bytes".as_slice())],
        );
        assert!(judge(&tx).is_none());
    }

    #[test]
    fn none_in_a_trailer_section_contradicts_the_206_too() {
        let tx = response(
            206,
            &[("content-range", b"bytes 0-0/1".as_slice())],
            &[("accept-ranges", b"none".as_slice())],
        );
        assert!(judge(&tx).is_some());
    }

    /// A field line the rule cannot decode is still a field line. The finding it
    /// used to produce -- "carries no Accept-Ranges field" -- was false about the
    /// message on the wire, and two tests asserted it.
    #[rstest]
    #[case::not_ascii(&[("accept-ranges", &[0xff][..])][..])]
    #[case::every_line_unreadable(&[("accept-ranges", &[0xff][..]), ("accept-ranges", &[0xfe][..])][..])]
    #[case::not_a_token(&[("accept-ranges", b"x@bad".as_slice())][..])]
    #[case::no_elements(&[("accept-ranges", b",".as_slice())][..])]
    #[case::empty_value(&[("accept-ranges", b"".as_slice())][..])]
    fn a_value_this_rule_cannot_read_is_left_to_the_rule_that_owns_it(
        #[case] fields: &[(&str, &[u8])],
    ) {
        let mut headers = vec![("content-range", b"bytes 0-0/1".as_slice())];
        headers.extend_from_slice(fields);
        assert!(judge(&response(206, &headers, &[])).is_none());
    }

    /// The unreadable line may have been the one naming the unit, so the
    /// mismatch finding has nothing to rest on.
    #[test]
    fn an_unreadable_line_silences_the_unit_comparison() {
        let tx = response(
            206,
            &[
                ("content-range", b"bytes 0-0/1".as_slice()),
                ("accept-ranges", b"pages".as_slice()),
                ("accept-ranges", &[0xff][..]),
            ],
            &[],
        );
        assert!(judge(&tx).is_none());
    }

    /// ... but a `none` that *was* read still says what it says.
    #[test]
    fn an_unreadable_line_does_not_silence_none() {
        let tx = response(
            206,
            &[
                ("content-range", b"bytes 0-0/1".as_slice()),
                ("accept-ranges", b"none".as_slice()),
                ("accept-ranges", &[0xff][..]),
            ],
            &[],
        );
        assert!(judge(&tx).is_some());
    }

    /// Whether a 206 carries a `Content-Range`, and whether it parses, belongs to
    /// `range_and_content_range_consistent`. This rule wants one
    /// construct out of a value it can trust.
    #[rstest]
    #[case::absent(None)]
    #[case::malformed(Some(b"bytes 5-3/10".as_slice()))]
    #[case::two_spaces(Some(b"bytes  0-499/1234".as_slice()))]
    #[case::not_ascii(Some(&[0xff][..]))]
    fn a_content_range_its_owner_reports_is_not_read_here(#[case] value: Option<&[u8]>) {
        let mut headers = vec![("accept-ranges", b"pages".as_slice())];
        if let Some(value) = value {
            headers.push(("content-range", value));
        }
        assert!(judge(&response(206, &headers, &[])).is_none());
    }

    /// The multipart form of a 206 carries no `Content-Range` in its header
    /// section at all, so there is no unit here to compare.
    #[test]
    fn a_multipart_206_advertising_something_else_is_not_reported() {
        let tx = response(
            206,
            &[
                (
                    "content-type",
                    b"multipart/byteranges; boundary=THIS_STRING_SEPARATES".as_slice(),
                ),
                ("accept-ranges", b"pages".as_slice()),
            ],
            &[],
        );
        assert!(judge(&tx).is_none());
    }

    /// Nothing else runs a rule's published examples through it, and every
    /// example here is a response whose two fields are read together.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::{Compliance, RuleMeta as _};

        let mut saw_a_finding = false;
        for ex in AcceptRangesAnd206Consistent.examples() {
            let mut lines = ex.snippet.lines();
            let status_line = lines.next().expect("a response has a status line");
            let status: u16 = status_line
                .strip_prefix("HTTP/1.1 ")
                .and_then(|rest| rest.split(' ').next())
                .and_then(|code| code.parse().ok())
                .unwrap_or_else(|| panic!("not a status line: {status_line:?}"));
            let fields: Vec<(&str, &[u8])> = lines
                .map(|line| {
                    let (name, value) = line
                        .split_once(": ")
                        .unwrap_or_else(|| panic!("not a field line: {line:?}"));
                    (name, value.as_bytes())
                })
                .collect();

            let found = judge(&response(status, &fields, &[]));
            match ex.compliance {
                Compliance::Compliant => assert!(
                    found.is_none(),
                    "rule reports its Compliant example {:?}: {found:?}",
                    ex.snippet
                ),
                Compliance::NonCompliant => {
                    assert!(
                        found.is_some(),
                        "rule accepts its NonCompliant example {:?}",
                        ex.snippet
                    );
                    saw_a_finding = true;
                }
            }
        }
        assert!(saw_a_finding, "the guard ran without exercising a finding");
    }

    /// This rule reads a range unit and nothing else, so every published value
    /// goes past the code that owns its syntax.
    #[test]
    fn published_examples_hold_values_their_owners_accept() {
        use crate::rules::RuleMeta as _;

        for ex in AcceptRangesAnd206Consistent.examples() {
            for line in ex.snippet.lines() {
                let Some((name, value)) = line.split_once(": ") else {
                    continue;
                };
                match name.to_ascii_lowercase().as_str() {
                    "content-range" => assert!(
                        crate::helpers::content_range::parse_content_range(value).is_ok(),
                        "Content-Range {value:?} does not parse"
                    ),
                    "accept-ranges" => {
                        for token in crate::helpers::list::list_members(value) {
                            assert!(
                                crate::helpers::token::find_invalid_token_char(token).is_none(),
                                "Accept-Ranges holds {token:?}, which is not a token"
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    #[test]
    fn validate_rules_with_valid_config() -> anyhow::Result<()> {
        let mut cfg = crate::config::Config::default();
        crate::test_helpers::enable_rule(&mut cfg, "accept_ranges_and_206_consistent");
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }

    /// Two mechanisms keep this rule off a request — the scope enum, which is
    /// what the engine dispatches on, and the `?` on the response — and the enum
    /// alone has never meant anything to a rule that is handed a transaction.
    #[test]
    fn a_transaction_with_no_response_is_not_read() {
        assert!(judge(&crate::test_helpers::make_test_transaction()).is_none());
    }

    #[test]
    fn needs_a_response() {
        assert!(AcceptRangesAnd206Consistent.needs_response());
    }
}
