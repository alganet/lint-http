// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::content_transfer_encoding::{
    CONTENT_TRANSFER_ENCODING_FORBIDDEN, CONTENT_TRANSFER_ENCODING_REDUNDANT, RFC_2045_6_2,
    RFC_9112_B_5,
};
use crate::violations::ViolationDef;

/// One entry, and the value is not what it is about: the field survived a hop
/// that was asked to strip it.
static DECLARED: &[&ViolationDef] = &[
    &CONTENT_TRANSFER_ENCODING_FORBIDDEN,
    &CONTENT_TRANSFER_ENCODING_REDUNDANT,
];

pub struct ContentTransferEncodingValid;

/// The specification references this rule declares, each named so a finding
/// site can cite the one it enforces. `specifications()` below is built from
/// exactly these, so the docs and the citations cannot name different text.
const RFC_2045_5_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 2045",
    section: Some("5.1"),
    url: "https://www.rfc-editor.org/rfc/rfc2045.html#section-5.1",
    note: "The `token` an `x-token` is made of, and the fifteen `tspecials` it excludes — `(` `)` `<` `>` `@` `,` `;` `:` `\\` `\"` `/` `[` `]` `?` `=`. This is not HTTP's `token`: MIME subtracts those delimiters from the visible US-ASCII and keeps `{` and `}`, which `tchar` does not admit",
};
const RFC_2045_6_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 2045",
    section: Some("6.1"),
    url: "https://www.rfc-editor.org/rfc/rfc2045.html#section-6.1",
    note: "The MIME `mechanism` grammar the value is described against — five named encodings plus `ietf-token` / `x-token`, all case-insensitive",
};
const RFC_2045_6_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 2045",
    section: Some("6.3"),
    url: "https://www.rfc-editor.org/rfc/rfc2045.html#section-6.3",
    note: "Private mechanisms must be spelled with an `X-` prefix, which is why an `x-` value is well-formed MIME rather than an unrecognized one",
};

impl RuleMeta for ContentTransferEncodingValid {
    fn id(&self) -> &'static str {
        "content_transfer_encoding_valid"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn description(&self) -> &'static str {
        "Flags any `Content-Transfer-Encoding` header in an HTTP message. HTTP does not use this field: it belongs to MIME, and a gateway from a MIME-compliant protocol is required to remove it before the message reaches an HTTP client, so one arriving over HTTP means that removal did not happen.\n\nThe consequence is silent corruption rather than a mere style problem — an HTTP recipient ignores the field, so a body that was (say) base64-encoded for MIME transport is read without being decoded.\n\n**Except for the identity mechanisms.** `7bit`, `8bit` and `binary` mean no transformation was performed (RFC 2045 §6.2), so a recipient ignoring the field reads the content exactly as meant; a download script writing `Content-Transfer-Encoding: binary` corrupts nothing. Those are reported under `content_transfer_encoding_redundant`, at `info`: the field still means nothing in HTTP and can be removed.\n\nThe value is reported as detail: a single `token` naming one of `7bit`, `8bit`, `binary`, `quoted-printable`, `base64` (case-insensitive), or a private `x-` mechanism, is well-formed MIME — but being well-formed MIME does not make the field belong in HTTP."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9112_B_5,
            RFC_2045_5_1,
            RFC_2045_6_1,
            RFC_2045_6_2,
            RFC_2045_6_3,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **A MIME field HTTP does not use, and either peer can leave one
    /// behind.** The single defect is reported once for a response carrying it
    /// and once for a request, and the sender named in the message is the
    /// sender answerable for it.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("HTTP carries no transfer encoding of its own here"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: application/octet-stream\n\n<response body>",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("well-formed MIME, but HTTP does not use the field"),
                snippet: "HTTP/1.1 200 OK\nContent-Transfer-Encoding: base64\n\n<response body>",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("an identity mechanism: the field means nothing in HTTP and the content is as written, reported at `info`"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: binary\n\n<response body>",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("not a MIME mechanism either"),
                snippet: "HTTP/1.1 200 OK\nContent-Transfer-Encoding: no-such-mechanism\n\n<response body>",
            },
        ]
    }
}

impl Rule for ContentTransferEncodingValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let findings = || -> Vec<Violation> {
            // The five named mechanisms. The grammar admits two more alternatives —
            // `ietf-token` and `x-token` — so this list is not the whole of it; see the
            // x-token branch below.
            let allowed = ["7bit", "8bit", "binary", "quoted-printable", "base64"];

            // Describe what is wrong with the *value*, if anything. This is diagnostic
            // detail only: no value can make the field belong in an HTTP message, so the
            // verdict is decided by presence alone (below), not by this.
            let describe_value = |val: &str| -> Option<String> {
                let s = val.trim();
                if s.is_empty() {
                    return Some("the value is empty".into());
                }

                // RFC 2045 defines a single token value here; if commas are present it's likely malformed
                let parts: Vec<&str> = crate::helpers::list::list_members(s).collect();
                // cite(RFC 2045 § 6.1): "mechanism := "7bit" / "8bit" / "binary" / "quoted-printable" / "base64" / ietf-token / x-token"
                if parts.len() > 1 {
                    return Some(
                        "the value is a comma-separated list, but a mechanism is a single token"
                            .into(),
                    );
                }

                // `parts[0]` was an index, and `,` is the value that makes it panic:
                // every member of that value is empty, none of them is an element, so
                // the walk hands back nothing at all. The length test above only
                // refuses *more* than one member. A value listing no member says the
                // same thing as one with nothing in it, which is the branch above.
                // cite(RFC 9110 § 5.6.1.2): "Empty elements do not contribute to the count of elements present."
                let Some(tok) = parts.first().copied() else {
                    return Some("the value is empty".into());
                };
                // The `token` here is RFC 2045's and not HTTP's, which are two
                // different character sets: `x-token` is "X-" followed by any
                // token of *this* document, and § 5.1 builds one by subtracting
                // fifteen `tspecials` from the visible US-ASCII rather than by
                // listing what it keeps. `{` and `}` survive that subtraction
                // and are not `tchar`, so reading the value with the HTTP
                // helper reported `Content-Transfer-Encoding: x-my{new}encoding`
                // for characters its own grammar admits.
                // cite(RFC 2045 § 5.1): "x-token := <The two characters "X-" or "x-" followed, with no intervening white space, by any token>"
                if let Some(c) = crate::helpers::token::find_invalid_mime_token_char(tok) {
                    return Some(format!(
                        "the value contains an invalid character: {}",
                        crate::helpers::shown::describe_char(c)
                    ));
                }

                let lower = tok.to_ascii_lowercase();
                // `x-token` is a first-class alternative in the mechanism grammar, and
                // §6.3 spells out how to use it: a private encoding *must* carry the `X-`
                // prefix precisely so it is recognizable as non-standard. So an `x-`
                // value is the conforming way to name a private mechanism, not an
                // unrecognized one — rejecting it contradicted the grammar quoted above.
                // cite(RFC 2045 § 6.3): "Implementors may, if necessary, define private Content-Transfer-Encoding values, but must use an x-token, which is a name prefixed by "X-", to indicate its non-standard status"
                // cite(RFC 2045 § 6.1): "These values are not case sensitive"
                if !allowed.contains(&lower.as_str()) && !lower.starts_with("x-") {
                    return Some(format!("'{}' is not a MIME transfer mechanism either", tok));
                }

                None
            };

            // The field's *presence* is the finding, whatever it carries. HTTP has no
            // Content-Transfer-Encoding: a gateway from a MIME-compliant protocol is
            // required to strip it before the message reaches an HTTP client, so one
            // arriving over HTTP means that strip did not happen. A recipient that
            // ignores the field (as an HTTP recipient will) reads the body without
            // decoding it, which silently yields the wrong bytes — the reason this is
            // worth reporting even when the value is a perfectly good MIME mechanism.
            // cite(RFC 9112 § B.5): "HTTP does not use the Content-Transfer-Encoding field of MIME."
            // cite(RFC 9112 § B.5): "Proxies and gateways from MIME-compliant protocols to HTTP need to remove any Content-Transfer-Encoding prior to delivering the response message to an HTTP client."
            let report = |which: &str,
                          headers: &hyper::HeaderMap,
                          party: crate::lint::Party|
             -> Option<Violation> {
                let hv = headers.get_all("content-transfer-encoding").iter().next()?;
                let shown = hv.to_str().unwrap_or("<non-UTF-8>");
                // An identity mechanism transforms nothing, so a recipient ignoring
                // the field reads the octets the sender meant: what is left is a
                // field HTTP gives no meaning, and nothing is read wrongly.
                // cite(RFC 2045 § 6.2): "The Content-Transfer-Encoding values "7bit", "8bit", and "binary" all mean that the identity (i.e. NO) encoding transformation has been performed."
                let mechanism = crate::helpers::headers::trim_ows(shown);
                let identity = ["7bit", "8bit", "binary"]
                    .iter()
                    .any(|m| mechanism.eq_ignore_ascii_case(m));
                if identity {
                    return Some(ctx.by(party).report_with(
                        &CONTENT_TRANSFER_ENCODING_REDUNDANT,
                        format!(
                            "Content-Transfer-Encoding: {mechanism} present in {which}; HTTP gives \
                             this field no meaning, and '{mechanism}' names MIME's identity \
                             transformation, so the content is read as written and the field can \
                             be removed"
                        ),
                    ));
                }
                let detail = describe_value(shown).map(|d| format!("; {}", d));
                Some(ctx.by(party).report_with(&CONTENT_TRANSFER_ENCODING_FORBIDDEN, format!(
                        "Content-Transfer-Encoding: {} present in {}; HTTP does not use this field and a gateway is required to remove it{}",
                        shown.trim(),
                        which,
                        detail.unwrap_or_default()
                    )))
            };

            // One finding per section. The field's presence is the finding, and a
            // gateway that failed to strip it from the response is not the same
            // sender as a client that wrote one into its request.
            let mut out = Vec::new();
            if let Some(resp) = &tx.response {
                out.extend(report(
                    "response",
                    &resp.headers,
                    crate::lint::Party::Server,
                ));
            }
            out.extend(report(
                "request",
                &tx.request.headers,
                crate::lint::Party::Client,
            ));
            out
        };
        findings()
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &ContentTransferEncodingValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// The identity mechanisms transform nothing, so a recipient ignoring the
    /// field reads the content as meant: those take the `info` entry, and every
    /// value that encodes, or names nothing an HTTP recipient could know, keeps
    /// the `warn` one. Request and response alike.
    #[rstest]
    #[case("binary", "content_transfer_encoding_redundant")]
    #[case("7bit", "content_transfer_encoding_redundant")]
    #[case(" 8BIT ", "content_transfer_encoding_redundant")]
    #[case("base64", "content_transfer_encoding_forbidden")]
    #[case("quoted-printable", "content_transfer_encoding_forbidden")]
    #[case("x-binary", "content_transfer_encoding_forbidden")]
    #[case("binary, 8bit", "content_transfer_encoding_forbidden")]
    fn an_identity_mechanism_is_redundant_and_an_encoding_is_not(
        #[case] value: &str,
        #[case] id: &str,
        #[values(true, false)] in_response: bool,
    ) {
        let rule = ContentTransferEncodingValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-transfer-encoding", value)]);
        match in_response {
            true => tx.response.as_mut().unwrap().headers = headers,
            false => tx.request.headers = headers,
        }
        let found = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let ids: Vec<_> = found.iter().map(|v| v.violation.as_str()).collect();
        assert_eq!(ids, [id], "{value:?}");
    }

    /// Only absence is compliant: HTTP does not use the field, so every value —
    /// including a perfectly well-formed MIME mechanism — is reported. The
    /// identity mechanisms take an entry of their own, pinned above.
    #[rstest]
    #[case(None, false)]
    #[case(Some("BASE64"), true)]
    #[case(Some("quoted-printable"), true)]
    // `x-token` is how RFC 2045 §6.3 says to spell a private mechanism: it is
    // valid MIME, and still does not belong in an HTTP message.
    #[case(Some("x-custom"), true)]
    #[case(Some("X-My-New-Encoding"), true)]
    #[case(Some("base64, gzip"), true)]
    #[case(Some("bad@token"), true)]
    // A value of nothing but commas listed no member and indexed the walk's
    // empty result: the linter panicked rather than reporting the field. The
    // length test above only refused *more* than one member.
    #[case(Some(","), true)]
    #[case(Some(" , "), true)]
    fn content_transfer_encoding_cases(
        #[case] hdr: Option<&str>,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = ContentTransferEncodingValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_transfer_encoding_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        if let Some(v) = hdr {
            tx.response.as_mut().unwrap().headers =
                crate::test_helpers::make_headers_from_pairs(&[("content-transfer-encoding", v)]);
        }

        let violation = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        if expect_violation {
            // One entry however a value that is no identity mechanism reads:
            // what is wrong is that the field survived a hop that was asked to
            // strip it, and the content may still be encoded.
            let found = violation.expect("a finding");
            assert_eq!(found.violation, "content_transfer_encoding_forbidden");
            assert_eq!(found.severity, crate::lint::Severity::Warn);
        } else {
            assert!(violation.is_none());
        }
        Ok(())
    }

    /// The value is a MIME token, and MIME's alphabet is two characters wider
    /// than HTTP's. A private mechanism spelled with braces derives from
    /// § 5.1's `token` exactly, so the detail must say nothing about its
    /// characters — while a SPACE, which neither document admits, still does.
    /// The field is reported either way: presence is the finding.
    #[rstest]
    #[case("x-my{new}encoding", None)]
    #[case("x-my new encoding", Some(' '))]
    fn the_value_is_read_against_mimes_token(
        #[case] value: &str,
        #[case] bad: Option<char>,
    ) -> anyhow::Result<()> {
        let rule = ContentTransferEncodingValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_transfer_encoding_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-transfer-encoding", value)]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let v = v.expect("presence is reported whatever the value");
        match bad {
            Some(c) => assert!(v.message.contains(&format!(
                "invalid character: {}",
                crate::helpers::shown::describe_char(c)
            ))),
            None => assert!(!v.message.contains("invalid character")),
        }
        Ok(())
    }

    #[test]
    fn non_utf8_header_values_are_ignored() -> anyhow::Result<()> {
        let rule = ContentTransferEncodingValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_transfer_encoding_valid",
        ]);

        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        let mut hm = hyper::HeaderMap::new();
        hm.insert(
            "content-transfer-encoding",
            hyper::header::HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        tx.response.as_mut().unwrap().headers = hm;

        // The value cannot be decoded, but presence is what is reported, so a
        // non-UTF-8 value is still a finding rather than a silent skip.
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let v = v.expect("presence is reported regardless of the value");
        assert!(v.message.contains("<non-UTF-8>"));
        Ok(())
    }

    #[test]
    fn request_header_valid_and_request_scoped_is_checked() -> anyhow::Result<()> {
        let rule = ContentTransferEncodingValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_transfer_encoding_valid",
        ]);

        // A well-formed MIME mechanism on a request is still reported: the field
        // does not belong in an HTTP message at all.
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-transfer-encoding", "8bit")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        let v = v.expect("presence in a request is reported");
        assert!(v.message.contains("present in request"));
        assert!(!v.message.contains("is not a MIME transfer mechanism"));

        // invalid request header should produce a violation
        let mut tx2 = crate::test_helpers::make_test_transaction();
        tx2.request.headers = crate::test_helpers::make_headers_from_pairs(&[(
            "content-transfer-encoding",
            "xcodec",
        )]);
        let v2 = crate::test_helpers::run_rule(
            &rule,
            &tx2,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v2.is_some());
        Ok(())
    }

    #[test]
    fn empty_header_value_is_violation_and_multiple_headers_with_one_invalid_is_reported(
    ) -> anyhow::Result<()> {
        let rule = ContentTransferEncodingValid;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[
            "content_transfer_encoding_valid",
        ]);

        // empty header value
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().unwrap().headers =
            crate::test_helpers::make_headers_from_pairs(&[("content-transfer-encoding", " ")]);
        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v.is_some());

        // multiple header fields where one is invalid -> should report violation
        let tx2 = crate::test_helpers::make_test_transaction_with_headers(&[
            ("content-transfer-encoding", "base64"),
            // Not `x-bad`: an `x-` name is a conforming private mechanism.
            ("content-transfer-encoding", "no-such-mechanism"),
        ]);
        let v2 = crate::test_helpers::run_rule(
            &rule,
            &tx2,
            &crate::transaction_history::TransactionHistory::empty(),
            &cfg,
        );
        assert!(v2.is_some());
        Ok(())
    }

    #[test]
    fn needs_no_response() {
        let rule = ContentTransferEncodingValid;
        assert!(!rule.needs_response());
    }
}
