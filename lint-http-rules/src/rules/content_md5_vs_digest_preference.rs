// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::digest::CONTENT_MD5_REDUNDANT;
use crate::violations::ViolationDef;

pub struct ContentMd5VsDigestPreference;

/// One entry, and deliberately not `digest_header_syntax`'s
/// `content_md5_obsolete` even though every message this rule reports is one
/// that rule reports too. The two say different things about the same field
/// and an operator silences them for different reasons: that the field is not
/// part of HTTP, and that this message states its integrity twice with nothing
/// to choose between the answers.
static DECLARED: &[&ViolationDef] = &[&CONTENT_MD5_REDUNDANT];

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_9530_2: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9530",
    section: Some("2"),
    url: "https://www.rfc-editor.org/rfc/rfc9530.html#section-2",
    note: "`Content-Digest`, the field to keep — defined for both requests and responses, which is why both are checked. Note it does not mention `Content-MD5`, so it is not what retired it",
};
const RFC_7231_APPENDIX_B: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 7231",
    section: Some("Appendix B"),
    url: "https://www.rfc-editor.org/rfc/rfc7231.html#appendix-B",
    note: "Where `Content-MD5` was removed from HTTP, and the reason: inconsistent implementation with respect to partial responses",
};
const RFC_2616_14_15: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 2616",
    section: Some("14.15"),
    url: "https://www.rfc-editor.org/rfc/rfc2616.html#section-14.15",
    note: "`Content-MD5`, where it was defined — and from where RFC 7231 removed it. This reference said RFC 7231 §3.3.2, a section that does not exist in RFC 7231",
};

impl RuleMeta for ContentMd5VsDigestPreference {
    fn id(&self) -> &'static str {
        "content_md5_vs_digest_preference"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "This rule flags messages (requests or responses) that carry both `Content-Digest` (the RFC 9530 structured field) and the legacy `Content-MD5` header.\n\nCarrying both is a hazard in its own right: they are independent integrity values over the same content, computed by different algorithms, and no specification says which one a recipient validates — so a mismatch between them has no defined resolution. A response whose content is not the representation — a `206`, or one with no content such as the answer to `HEAD` — is not read: there `Content-Digest` digests the enclosed ranges or nothing, a range server's `Content-MD5` is the whole representation's, and the two are digests of different octets. `digest_header_syntax` still reports the `Content-MD5`, naming `Repr-Digest` for such a value.\n\n`Content-MD5` should simply be dropped. It is not merely discouraged but absent from HTTP: RFC 7231 removed it, for being inconsistently implemented with respect to partial responses. (RFC 9530, which defines `Content-Digest`, does not mention `Content-MD5` at all and so is not the document that retired it.)\n\nA message's two field sections are read together. RFC 9530 §2 lets `Content-Digest` be sent in a trailer section, where a digest computed while the content streams arrives, and a pair split across the two sections is the same two integrity values."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9530_2, RFC_7231_APPENDIX_B, RFC_2616_14_15]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **Two integrity values on one message is the framing sender's doing**,
    /// and either peer can enclose content — so the `which` this reader words
    /// its finding with is the answer.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "Content-Digest: sha-256=:dGVzdA==:",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: None,
                snippet: "Content-Digest: sha-256=:dGVzdA==:\nContent-MD5: dGVzdA==",
            },
        ]
    }
}

impl Rule for ContentMd5VsDigestPreference {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Each section is read on its own and the finding it yields is kept. A
        // request offering the obsolete digest beside the current one says
        // nothing about whether the response does, and the redundancy is the
        // choice of whichever peer wrote the pair.
        let mut out = Vec::new();
        {
            // Helper to check a header map for both Content-Digest and Content-MD5.
            // The same check runs over the request and the response below, which is
            // what this sentence licenses — Content-Digest is defined for both
            // directions, so neither side is out of scope.
            // cite(RFC 9530 § 2): "The Content-Digest HTTP field can be used in requests and responses"
            //
            // Both field sections of the message. RFC 9530 lets `Content-Digest`
            // follow the content, and a digest there is a second integrity value
            // as much as one before it; a `Content-MD5` written there is still one
            // too, whatever `trailer_fields_valid` says about where it went.
            // cite(RFC 9530 § 2): "Content-Digest can be sent in a trailer section."
            let check_map = |which: &str,
                             headers: &hyper::HeaderMap,
                             trailers: Option<&hyper::HeaderMap>,
                             party: crate::lint::Party|
             -> Option<Violation> {
                let carries = |name: &str| {
                    std::iter::once(headers)
                        .chain(trailers)
                        .any(|section| section.contains_key(name))
                };
                let has_new = carries("content-digest");
                let has_md5 = carries("content-md5");

                // No sentence anywhere says "prefer Content-Digest over Content-MD5":
                // RFC 9530 never mentions Content-MD5, so it cannot rank them. What is
                // citable is that Content-MD5 is not part of HTTP at all — removed by
                // RFC 7231, years before RFC 9530 existed. The preference is this
                // linter's judgement resting on that fact.
                //
                // The distinct hazard here, and the reason this rule earns its keep
                // beside `digest_header_syntax` (which reports a lone
                // Content-MD5 already), is *disagreement*: two integrity values over
                // the same content, computed by different algorithms, with nothing
                // saying which a recipient validates. The message names that rather
                // than repeating the sibling's obsolescence report.
                // cite(RFC 7231): "The Content-MD5 header field has been removed because it was inconsistently implemented with respect to partial responses."
                if has_new && has_md5 {
                    return Some(ctx.by(party).report_with(&CONTENT_MD5_REDUNDANT, format!(
                            "Both Content-Digest and Content-MD5 present in {}; they are independent integrity values that can disagree, and nothing specifies which a recipient validates. Content-MD5 was removed from HTTP by RFC 7231 — send only Content-Digest",
                            which
                        )));
                }
                None
            };

            // Check request
            out.extend(check_map(
                "request",
                &tx.request.headers,
                tx.request.trailers.as_ref(),
                crate::lint::Party::Client,
            ));

            // Check response -- where its content is the representation. On a
            // `206` the content is the enclosed ranges, and with no content
            // (`HEAD`, `304`) `Content-Digest` digests nothing, while a range
            // server's `Content-MD5` there is the whole representation's: two
            // digests of different octets, not two values over one content, and
            // "send only Content-Digest" would discard the one that was the
            // representation's. `content_md5_obsolete` still reports the field,
            // and names `Repr-Digest` for that value.
            // cite(RFC 9530 § 3): "The Repr-Digest HTTP field can be used in requests and responses to communicate digests that are calculated using a hashing algorithm applied to the entire selected representation data"
            let content_is_the_representation = |resp: &crate::http_transaction::ResponseInfo| {
                use crate::helpers::response_content::{response_content, ResponseContent};
                resp.status != 206
                    && response_content(&tx.request.method, resp.status, &resp.headers)
                        != ResponseContent::Absent
            };
            if let Some(resp) = tx
                .response
                .as_ref()
                .filter(|r| content_is_the_representation(r))
            {
                out.extend(check_map(
                    "response",
                    &resp.headers,
                    resp.trailers.as_ref(),
                    crate::lint::Party::Server,
                ));
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ContentMd5VsDigestPreference;

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    /// `gendocs` publishes `examples()` to users, but nothing runs a rule's own
    /// snippets through the rules, so a malformed one can survive there
    /// indefinitely — and this rule's did. Both examples carried
    /// `Content-Digest: sha-256=":dGVzdA==:"`, whose quotes make the value a
    /// structured-field String rather than the Byte Sequence the field requires;
    /// the rule that owns that syntax rejects it. This rule checks only header
    /// presence, so it could never have caught its own bad example.
    #[test]
    fn published_content_digest_examples_are_valid_syntax() {
        use crate::rules::digest_header_syntax::DigestHeaderSyntax;

        let syntax_rule = DigestHeaderSyntax;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[syntax_rule.id()]);

        for example in ContentMd5VsDigestPreference.examples() {
            for line in example.snippet.lines() {
                let Some(value) = line.strip_prefix("Content-Digest: ") else {
                    continue;
                };
                let tx = crate::test_helpers::make_test_transaction_with_response(
                    200,
                    &[("content-digest", value)],
                );
                let v = crate::test_helpers::run_rule(
                    &syntax_rule,
                    &tx,
                    &crate::transaction_history::TransactionHistory::empty(),
                    &cfg,
                );
                assert!(
                    v.is_none(),
                    "published example carries a Content-Digest the syntax rule rejects: \
                     {value:?} -> {v:?}"
                );
            }
        }
    }

    #[test]
    fn both_headers_in_request_reports_violation() {
        let rule = ContentMd5VsDigestPreference;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_md5_vs_digest_preference",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("content-digest", "sha-256=:\tdGVzdA==:"),
            ("content-md5", "dGVzdA=="),
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        let v = v.unwrap();
        assert_eq!(v.rule, "content_md5_vs_digest_preference");
        // Not `content_md5_obsolete`, which `digest_header_syntax` reports for
        // this same message: that one is about the field, this one about the
        // message stating its integrity twice.
        assert_eq!(v.violation, "content_md5_redundant");
        assert!(v.message.contains("send only Content-Digest"));
        assert!(v.message.contains("can disagree"));
        // The obsolescence is attributed to the document that actually removed
        // the field, not to RFC 9530, which never mentions it.
        assert!(v.message.contains("RFC 7231"));
        assert!(!v.message.contains("deprecated (RFC 9530)"));
    }

    #[test]
    fn both_headers_in_response_reports_violation() {
        let rule = ContentMd5VsDigestPreference;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_md5_vs_digest_preference",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[
            ("content-digest", "sha-256=:\tdGVzdA==:"),
            ("content-md5", "dGVzdA=="),
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
    }

    /// The pair is two values over one content only where the content is the
    /// representation. A `206` encloses ranges and a `HEAD` or `304` answer
    /// none, while a range server's `Content-MD5` is the whole
    /// representation's: not one content, and `Content-Digest` alone would
    /// drop the value that was the representation's.
    #[rstest::rstest]
    #[case::full("GET", 200, &[], true)]
    #[case::head("HEAD", 200, &[], false)]
    #[case::not_modified("GET", 304, &[], false)]
    #[case::range("GET", 206, &[("content-range", "bytes 0-1/9272")], false)]
    #[case::whole_range("GET", 206, &[("content-range", "bytes 0-9271/9272")], false)]
    fn the_pair_is_one_content_only_where_the_content_is_the_representation(
        #[case] method: &str,
        #[case] status: u16,
        #[case] beside: &[(&str, &str)],
        #[case] reported: bool,
    ) {
        let mut headers = vec![
            (
                "content-digest",
                "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:",
            ),
            ("content-md5", "FBe5rDE194l9Z4/A477S+A=="),
        ];
        headers.extend_from_slice(beside);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, &headers);
        tx.request.method = method.into();
        let v = crate::test_helpers::run_rule(
            &ContentMd5VsDigestPreference,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "content_md5_vs_digest_preference",
            ]),
        );
        // Any finding, not only this rule's one entry.
        assert_eq!(v.is_some(), reported, "{method} {status}: {v:?}");
    }

    /// RFC 9530 § 2 lets `Content-Digest` follow the content, so a pair split
    /// across the two field sections is the same two integrity values.
    #[rstest::rstest]
    #[case(&[("content-md5", "Q2hlY2sgSW50ZWdyaXR5IQ==")], &[("content-digest", "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:")], true)]
    #[case(&[("content-digest", "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:")], &[("content-md5", "Q2hlY2sgSW50ZWdyaXR5IQ==")], true)]
    #[case(&[], &[("content-digest", "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:")], false)]
    fn a_pair_split_across_the_field_sections_is_a_pair(
        #[case] header: &[(&str, &str)],
        #[case] trailer: &[(&str, &str)],
        #[case] expect_finding: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, header);
        tx.response.as_mut().expect("a response").trailers =
            Some(crate::test_helpers::make_headers_from_pairs(trailer));
        let v = crate::test_helpers::run_rule(
            &ContentMd5VsDigestPreference,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                ContentMd5VsDigestPreference.id(),
            ]),
        );
        assert_eq!(v.is_some(), expect_finding, "{v:?}");
    }

    #[test]
    fn only_content_digest_is_ok() {
        let rule = ContentMd5VsDigestPreference;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_md5_vs_digest_preference",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-digest",
            "sha-256=:\tdGVzdA==:",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    #[test]
    fn only_content_md5_is_ok_for_this_specific_rule() {
        // Content-MD5 alone is handled by the digest header syntax rule for deprecation. This rule only flags when both are present.
        let rule = ContentMd5VsDigestPreference;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_md5_vs_digest_preference",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-md5", "dGVzdA==")]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_none());
    }

    #[test]
    fn non_utf8_content_md5_but_content_digest_present_reports_violation() {
        let rule = ContentMd5VsDigestPreference;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_md5_vs_digest_preference",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        // Insert non-utf8 for content-md5
        let bad = hyper::header::HeaderValue::from_bytes(b"\xff").unwrap();
        tx.response
            .as_mut()
            .unwrap()
            .headers
            .insert("content-md5", bad);
        // But also have content-digest present as normal
        tx.response.as_mut().unwrap().headers.append(
            "content-digest",
            HeaderValue::from_static("sha-256=:\tdGVzdA==:"),
        );

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
    }

    #[test]
    fn id_and_scope_are_expected() {
        let rule = ContentMd5VsDigestPreference;
        assert_eq!(rule.id(), "content_md5_vs_digest_preference");
        assert!(!rule.needs_response());
    }

    #[test]
    fn request_precedence_over_response() {
        let rule = ContentMd5VsDigestPreference;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_md5_vs_digest_preference",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("content-digest", "sha-256=:\tdGVzdA==:"),
            ("content-md5", "dGVzdA=="),
        ]);
        tx.response.as_mut().unwrap().headers = crate::test_helpers::make_headers_from_pairs(&[
            ("content-digest", "sha-256=:\tdGVzdA==:"),
            ("content-md5", "dGVzdA=="),
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());
        let v = v.unwrap();
        // Ensure the message refers to the request (i.e., the rule returned early on request)
        assert!(v.message.contains("request"));
    }

    #[test]
    fn validate_parses_rule_config() -> anyhow::Result<()> {
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_md5_vs_digest_preference",
        ]);
        crate::rules::validate_rules(&cfg)?;
        Ok(())
    }
}
