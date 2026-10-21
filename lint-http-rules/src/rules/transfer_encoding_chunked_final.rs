// SPDX-FileCopyrightText: 2025 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::transfer_encoding::{
    RFC_9112_6_1, TRANSFER_ENCODING_CHUNKED_DUPLICATED, TRANSFER_ENCODING_CHUNKED_MISSING,
    TRANSFER_ENCODING_CHUNKED_POSITION_INVALID,
};
use crate::violations::ViolationDef;

/// § 6.1's paragraph, one entry per way of getting the sequence wrong: the
/// coding applied twice, the coding applied and not last, and the coding never
/// applied where something else was. The section itself is the catalogue's, so
/// the quotes sit on the defs and this rule cites the readings it makes.
static DECLARED: &[&ViolationDef] = &[
    &TRANSFER_ENCODING_CHUNKED_DUPLICATED,
    &TRANSFER_ENCODING_CHUNKED_POSITION_INVALID,
    &TRANSFER_ENCODING_CHUNKED_MISSING,
];

pub struct TransferEncodingChunkedFinal;

/// The specification references this rule declares beyond the catalogue's
/// § 6.1, each named so a finding site can cite the one it enforces.
/// `specifications()` below is built from exactly these, so the docs and the
/// citations cannot name different text.
const RFC_9112_6_3: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9112",
    section: Some("6.3"),
    url: "https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3",
    note: "Message Body Length — a response whose last coding is not chunked is read until the server closes, which is the alternative §6.1 gives a response; and the responses that have no body at all",
};
const RFC_9113_8_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9113",
    section: Some("8.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1",
    note: "HTTP/2 carries content in DATA frames, and chunked cannot be used in it; no_connection_specific_fields reports the field there",
};
const RFC_9114_4_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9114",
    section: Some("4.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1",
    note: "HTTP/3 defines no transfer codings and the field must not be used; no_connection_specific_fields reports it there",
};
const RFC_9112_7_1: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9112",
    section: Some("7.1"),
    url: "https://www.rfc-editor.org/rfc/rfc9112.html#section-7.1",
    note: "Chunked Transfer Coding — what chunked is, and why nothing may follow it. It does NOT contain the ordering requirement this rule's SpecRef used to attribute to it",
};
const RFC_9110_10_1_4: crate::rules::SpecRef = crate::rules::SpecRef {
    spec: "RFC 9110",
    section: Some("10.1.4"),
    url: "https://www.rfc-editor.org/rfc/rfc9110.html#section-10.1.4",
    note: "The transfer-coding grammar the members are parsed with, including the quoted-string a parameter may carry",
};

impl RuleMeta for TransferEncodingChunkedFinal {
    fn id(&self) -> &'static str {
        "transfer_encoding_chunked_final"
    }

    fn config_example(&self) -> &'static str {
        r#"enabled = true
"#
    }

    fn title(&self) -> Option<&'static str> {
        Some("Message Transfer-Encoding Chunked Final")
    }

    fn description(&self) -> &'static str {
        "Enforces RFC 9112 §6.1's requirements on the sequence of transfer codings: `chunked` may be applied at most once, and when any other coding is applied to a request `chunked` must come last. Codings are read in wire order across every `Transfer-Encoding` field line.\n\n**Three sentences, and a response can fail only the first.**\n\n- *\"A sender MUST NOT apply the chunked transfer coding more than once to a message body (i.e., chunking an already chunked message is not allowed).\"* — `chunked, chunked` is reported as duplication, not as a position problem, in either message.\n- *\"If any transfer coding other than chunked is applied to a request's content, the sender MUST apply chunked as the final transfer coding to ensure that the message is properly framed.\"* — this is unconditional, so a request reading `Transfer-Encoding: gzip` is reported (it applies a coding and never frames the result), and so is one reading `chunked, gzip`.\n- *\"If any transfer coding other than chunked is applied to a response's content, the sender MUST either apply chunked as the final transfer coding or terminate the message by closing the connection.\"* — a **response** has a second way to comply.\n\n**Why a response is never reported under the third.** §6.3 says how a response whose last coding is not `chunked` is framed: *\"the message body length is determined by reading the connection until it is closed by the server.\"* That is the alternative the sentence offers, met by the framing itself, whether or not a `Connection: close` announced it — §9.6 makes announcing a close a SHOULD, and an unannounced close is still a close. The rule used to read the alternative from that announcement, and reported `Transfer-Encoding: chunked, gzip` at `error` on every response that did not make it.\n\n**A response with no body is not judged.** §6.1 permits `Transfer-Encoding` on a response to `HEAD` and on a `304 (Not Modified)`, \"neither of which includes a message body\", where it indicates what the origin *would have* applied to an unconditional `GET`. §6.3 names the rest: a `1xx` or `204` ends at its header section, and a `2xx` to `CONNECT` is followed by the tunnel. The field is forbidden in those three, and `status_transfer_encoding_forbidden` and `method_connect_framing_forbidden` report it there; a coding sequence in one frames nothing for this rule to judge. The *request's* own field is judged as usual, whatever its method.\n\n**HTTP/1.x only.** §6.1 is HTTP/1.1's. HTTP/2 carries content in DATA frames, and *\"The chunked transfer encoding defined in Section 7.1 of [HTTP/1.1] cannot be used in HTTP/2\"* (RFC 9113 §8.1); HTTP/3 defines no transfer codings, and *\"the Transfer-Encoding header field MUST NOT be used\"* (RFC 9114 §4.1). `no_connection_specific_fields` reports the field on both, and telling its sender to apply `chunked` last would be advice the version forbids.\n\n**§7.1 does not say `chunked` must be last.** It defines the chunked coding — its grammar, its role in framing, and (at the end) that it takes no parameters. This rule's specifications used to cite §7.1 for the ordering requirement, which lives in §6.1.\n\n**Parsing.** Members are split on commas outside quoted-strings, the coding *name* is taken from in front of any parameters (so `chunked;ext=1` is still `chunked`), names are folded case-insensitively per §7, and values are decoded from raw octets — dropping a field line here would not merely lose a finding, it would silently reorder the sequence being judged. A value whose quoting never closes is declined, because its members cannot be delimited; `transfer_coding_registered` is the rule that reports it."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9112_6_1,
            RFC_9112_6_3,
            RFC_9112_7_1,
            RFC_9110_10_1_4,
            RFC_9113_8_1,
            RFC_9114_4_1,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// **The `is_request` this reader already branches on is the answer.** A
    /// `Transfer-Encoding` names the codings its own sender applied, and this
    /// rule reads the request's section and then the response's — two of its
    /// three findings are asked only of a request, and all three belong to
    /// whoever wrote the field.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            // These were not HTTP messages. One jammed two field lines together
            // with a blank line between them and no start-line; the other
            // carried `#` comments, which no HTTP message has. `gendocs`
            // published both.
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "POST /upload HTTP/1.1\nHost: example.com\nTransfer-Encoding: gzip, chunked\n",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(response closes the connection instead of chunking)"),
                snippet: "HTTP/1.1 200 OK\nTransfer-Encoding: gzip\nConnection: close\n",
            },
            Example {
                compliance: Compliance::Compliant,
                label: Some("(a response whose last coding is not chunked ends when the server closes, announced or not)"),
                snippet: "HTTP/1.1 200 OK\nTransfer-Encoding: chunked, gzip\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(request applies gzip and never frames the result)"),
                snippet: "POST /upload HTTP/1.1\nHost: example.com\nTransfer-Encoding: gzip\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(nothing may follow chunked)"),
                snippet: "POST /upload HTTP/1.1\nHost: example.com\nTransfer-Encoding: chunked, gzip\n",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("(chunking an already chunked message)"),
                snippet: "POST /upload HTTP/1.1\nHost: example.com\nTransfer-Encoding: chunked, chunked\n",
            },
        ]
    }
}

impl Rule for TransferEncodingChunkedFinal {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // Collect the coding names in wire order across every field line.
        //
        // `None` means the value could not be read as a list at all: quoting
        // that never closes leaves every later comma inside it, and an order
        // derived from members that cannot be delimited would be a guess.
        // Unlike the ordering questions below, that one has an owner --
        // `transfer_coding_registered` reports a malformed
        // `Transfer-Encoding` -- so declining here loses nothing.
        // cite(RFC 9110 § 5.6.4): "quoted-string  = DQUOTE *( qdtext / quoted-pair ) DQUOTE"
        let collect = |headers: &hyper::HeaderMap| -> Option<Vec<String>> {
            let mut codings: Vec<String> = Vec::new();
            for hv in headers.get_all(hyper::header::TRANSFER_ENCODING).iter() {
                // Decoded from the raw octets. `to_str` refuses everything
                // outside visible US-ASCII, and a single such byte -- legal in
                // this grammar only inside a `quoted-string` in a parameter
                // value, which this rule never reads -- used to drop the whole
                // field line. Dropping a line here does not merely miss a
                // finding: it silently reorders the sequence this rule exists
                // to judge, because the codings on that line are the ones
                // between the lines that remain.
                let val = crate::helpers::headers::field_line_as_written(hv);
                if !crate::helpers::list::quoting_is_balanced(&val) {
                    return None;
                }
                // Quote-aware: a comma inside a transfer-parameter's
                // quoted-string value is not a list separator.
                // cite(RFC 9110 § 10.1.4): "transfer-parameter = token BWS "=" BWS ( token / quoted-string )"
                for part in crate::helpers::list::split_commas_respecting_quotes(&val) {
                    // cite(RFC 9110 § 5.6.1.2): "Empty elements do not contribute to the count of elements present."
                    if part.is_empty() {
                        continue;
                    }
                    // The name, not the member. The old code pushed the whole
                    // member, so `chunked;ext=1` never equalled `"chunked"` and
                    // a parameterised chunked in a non-final position was
                    // invisible to every check below -- the one place where
                    // being lax about parameters changes the answer rather than
                    // just the message. Whether the parameter should be there at
                    // all is `transfer_coding_registered`'s finding.
                    // The trim is `OWS` because that is the whitespace the
                    // production prints around the `;`. `str::trim` would take
                    // more, and on a value read one `char` per octet there is
                    // more to take: %xA0 arrives as U+00A0, which
                    // `char::is_whitespace` admits and no `token` does.
                    // cite(RFC 9110 § 10.1.4): "transfer-coding    = token *( OWS ";" OWS transfer-parameter )"
                    // cite(RFC 9110 § 5.6.3, label: OWS grammar): "OWS            = *( SP / HTAB )"
                    let name = crate::helpers::headers::trim_ows(part.split(';').next().unwrap());
                    if name.is_empty() {
                        continue;
                    }
                    // cite(RFC 9112 § 7): "All transfer-coding names are case-insensitive and ought to be registered within the HTTP Transfer Coding registry, as defined in Section 7.3."
                    codings.push(name.to_ascii_lowercase());
                }
            }
            Some(codings)
        };

        // § 6.1 is HTTP/1.1's, and so is each of its three sentences. HTTP/2 and
        // HTTP/3 carry content in their own frames and do not have the field: a
        // sender there is told not to write it at all, and
        // `no_connection_specific_fields` reports it on both. Telling that sender
        // to apply `chunked` last would be advice the version forbids, and a
        // second finding about one field.
        // cite(RFC 9113 § 8.1): "HTTP/2 uses DATA frames to carry message content. The chunked transfer encoding defined in Section 7.1 of [HTTP/1.1] cannot be used in HTTP/2; see Section 8.2.2."
        // cite(RFC 9114 § 4.1): "Transfer codings (see Section 7 of [HTTP/1.1]) are not defined for HTTP/3; the Transfer-Encoding header field MUST NOT be used."
        // The major digit decides which versions define transfer codings at all;
        // `http_version` owns the production that reads it.
        let has_transfer_codings =
            |version: &str| !matches!(crate::http_version::major(version), Some(2 | 3));

        let check = |headers: &hyper::HeaderMap, is_request: bool| -> Option<Violation> {
            // Which half this reading is of, which for a field naming what its
            // own sender applied is also who is answerable for it.
            let party = if is_request {
                crate::lint::Party::Client
            } else {
                crate::lint::Party::Server
            };
            let codings = collect(headers)?;

            if codings.is_empty() {
                return None;
            }

            // This sentence was cited on the collection loop from the day the
            // rule was written, and nothing implemented it. `chunked, chunked`
            // did produce a finding -- the position check below sees the
            // *first* one is not last -- but it said "chunked must be the final
            // coding" about a value whose final coding is chunked. The right
            // answer for the wrong reason, and unreadable to anyone trying to
            // fix it. Counted here, ahead of the position check, so the more
            // specific defect wins -- and ahead of the response's return below,
            // because this sentence offers no alternative: however a response is
            // framed, a body chunked twice was chunked twice.
            let chunked_count = codings.iter().filter(|c| *c == "chunked").count();
            if chunked_count > 1 {
                return Some(ctx.by(party).report_with(
                    &TRANSFER_ENCODING_CHUNKED_DUPLICATED,
                    format!(
                        "The chunked transfer coding must not be applied more than once: \
                             codings found '{}'",
                        crate::helpers::shown::shown_in_finding(&codings.join(", "))
                    ),
                ));
            }

            // A response is done here. § 6.1 lets it satisfy the ordering
            // requirement by closing the connection instead of chunking last,
            // and § 6.3 says that is how such a response is framed, whatever its
            // fields announce: a recipient reads it until the server closes. So
            // a response with a coding after `chunked`, or with no `chunked` at
            // all, has met § 6.1 the second way by being a message at all.
            //
            // The rule used to read the alternative from a `Connection: close`,
            // which § 9.6 makes a SHOULD, and reported every response that did
            // not announce one: `Transfer-Encoding: chunked, gzip` drew an
            // `error` about a message whose framing was the close, while
            // `Transfer-Encoding: gzip`, framed the same way, drew nothing. The
            // announcement says the sender means to close; the framing says it
            // did.
            // cite(RFC 9112 § 6.1, label: chunked last or the connection closes): "If any transfer coding other than chunked is applied to a response's content, the sender MUST either apply chunked as the final transfer coding or terminate the message by closing the connection."
            // cite(RFC 9112 § 6.3): "If a Transfer-Encoding header field is present in a response and the chunked transfer coding is not the final encoding, the message body length is determined by reading the connection until it is closed by the server."
            if !is_request {
                return None;
            }

            // A request has no second way. § 6.3 says a server cannot find where
            // such a request ends, which is why the sentence is unconditional.
            // cite(RFC 9112 § 6.3): "If a Transfer-Encoding header field is present in a request and the chunked transfer coding is not the final encoding, the message body length cannot be determined reliably; the server MUST respond with the 400 (Bad Request) status code and then close the connection."
            if let Some(pos) = codings.iter().position(|c| c == "chunked") {
                if pos != codings.len() - 1 {
                    return Some(ctx.by(party).report_with(&TRANSFER_ENCODING_CHUNKED_POSITION_INVALID, format!(
                            "Transfer-Encoding 'chunked' must be the final coding: codings found '{}'",
                            crate::helpers::shown::shown_in_finding(&codings.join(", "))
                        )));
                }
            }

            // The rule was named for where `chunked` goes when it is present,
            // and so only ever asked that. § 6.1 states the requirement the
            // other way round -- it is about what must be there at all -- and
            // that half went unchecked, so a request reading
            //
            //     Transfer-Encoding: gzip
            //
            // passed. It applies a transfer coding other than chunked and never
            // frames the result, which is the case the sentence exists for —
            // and the sentence is quoted on
            // `transfer_encoding_chunked_missing`, which is what this reports.
            // (A test asserted this was fine.)
            if codings.iter().any(|c| c != "chunked")
                && codings.last().map(String::as_str) != Some("chunked")
            {
                return Some(ctx.by(party).report_with(
                    &TRANSFER_ENCODING_CHUNKED_MISSING,
                    format!(
                        "A request that applies any transfer coding other than chunked must apply \
                             chunked as the final coding: codings found '{}'",
                        crate::helpers::shown::shown_in_finding(&codings.join(", "))
                    ),
                ));
            }

            None
        };

        // Two messages, two findings. `check` answers for one message and
        // deliberately answers once — the three requirements are ordered so
        // the most specific one wins for a single coding sequence — but the
        // request's sequence and the response's are separate sequences
        // framing separate bodies. Reporting only the first meant a request
        // that applied a coding and never framed the result concealed a
        // response that chunked twice.
        let mut out = Vec::new();
        if has_transfer_codings(&tx.request.version) {
            out.extend(check(&tx.request.headers, true));
        }

        if let Some(resp) = &tx.response {
            // All three of § 6.1's requirements speak of a coding *applied to*
            // content or to a message body. In these two responses there is no
            // body for one to have been applied to, and the field means
            // something else entirely -- what the origin would have done for an
            // unconditional GET. Judging the sequence for how it frames a body
            // that does not exist would report an advisory value for failing at
            // a job it was never doing.
            // cite(RFC 9112 § 6.1): "Transfer-Encoding MAY be sent in a response to a HEAD request or in a 304 (Not Modified) response (Section 15.4.5 of [HTTP]) to a GET request, neither of which includes a message body, to indicate that the origin server would have applied a transfer coding to the message body if the request had been an unconditional GET."
            //
            // § 6.3's first two rules name the rest of the responses with no
            // body: a 1xx and a 204 end at their header section, and a 2xx to
            // CONNECT is followed by the tunnel. The field is forbidden in all
            // three and reported there by its own entry
            // (`status_transfer_encoding_forbidden`,
            // `method_connect_framing_forbidden`), so a sequence written in one
            // frames nothing this rule could judge, and a finding here was a
            // second `error` about the one field.
            // cite(RFC 9112 § 6.3): "Any response to a HEAD request and any response with a 1xx (Informational), 204 (No Content), or 304 (Not Modified) status code is always terminated by the first empty line after the header fields, regardless of the header fields present in the message, and thus cannot contain a message body or trailer section."
            // cite(RFC 9112 § 6.3): "Any 2xx (Successful) response to a CONNECT request implies that the connection will become a tunnel immediately after the empty line that concludes the header fields."
            //
            // Methods compared exactly: the method token is case-sensitive, so a
            // response to `Head` or `Connect` is not one of these messages and its
            // transfer coding is framing something.
            // cite(RFC 9110 § 9.1): "The method token is case-sensitive because it might be used as a gateway to object-based systems with case-sensitive method names."
            let bodiless = tx.request.method == "HEAD"
                || resp.status < 200
                || resp.status == 204
                || resp.status == 304
                || (tx.request.method == "CONNECT" && (200..300).contains(&resp.status));
            if !bodiless && has_transfer_codings(&resp.version) {
                out.extend(check(&resp.headers, false));
            }
        }

        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &TransferEncodingChunkedFinal;

#[cfg(test)]
mod tests {
    use super::*;

    use hyper::header::HeaderValue;
    use rstest::rstest;

    #[rstest]
    #[case("chunked", false)]
    #[case("gzip, chunked", false)]
    #[case("chunked, gzip", true)]
    #[case("compress, chunked", false)]
    #[case("compress, chunked, gzip", true)]
    #[case("gzip, chunked, gzip", true)]
    #[case("gzip, chunked, identity", true)]
    // § 6.1: a request applying any coding other than chunked MUST apply
    // chunked last. This asserted the opposite.
    #[case("gzip, compress", true)]
    #[case("gzip", true)]
    #[case("chunked", false)]
    fn request_transfer_encoding_cases(
        #[case] value: &str,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = TransferEncodingChunkedFinal;

        let tx = crate::test_helpers::make_test_transaction_with_headers(&[(
            "transfer-encoding",
            value,
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        if expect_violation {
            assert!(v.is_some(), "request '{}' expected violation", value);
        } else {
            assert!(v.is_none(), "request '{}' expected no violation", value);
        }

        Ok(())
    }

    /// One paragraph, three ids, and in a request the sequence decides which.
    /// The entries are named after the sequence because that is what the
    /// sender has to change; a response can draw only the first of them, since
    /// § 6.3 frames the other two shapes by the close.
    #[rstest]
    #[case("chunked, chunked", "transfer_encoding_chunked_duplicated")]
    #[case("chunked, gzip", "transfer_encoding_chunked_position_invalid")]
    #[case("gzip", "transfer_encoding_chunked_missing")]
    fn each_sequence_reports_its_own_id(#[case] value: &str, #[case] id: &str) {
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[(
            "transfer-encoding",
            value,
        )]);
        let found = crate::test_helpers::run_rule(
            &TransferEncodingChunkedFinal,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "transfer_encoding_chunked_final",
            ]),
        )
        .expect("a finding");
        assert_eq!(found.violation, id, "{value}");
    }

    #[test]
    fn request_no_transfer_encoding_header_returns_none() -> anyhow::Result<()> {
        let rule = TransferEncodingChunkedFinal;

        let tx = crate::test_helpers::make_test_transaction();

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none());
        Ok(())
    }

    /// A response whose last coding is not `chunked` is read until the server
    /// closes (§ 6.3), which is the alternative § 6.1 gives it. Only chunking
    /// twice is a defect a response can carry here.
    #[rstest]
    #[case("chunked", false)]
    #[case("gzip, chunked", false)]
    #[case("chunked, gzip", false)]
    #[case("gzip, compress", false)]
    #[case("gzip", false)]
    #[case("chunked, chunked", true)]
    #[case("chunked, gzip, chunked", true)]
    #[case("chunked, chunked, gzip", true)]
    fn response_transfer_encoding_cases(
        #[case] value: &str,
        #[case] expect_violation: bool,
    ) -> anyhow::Result<()> {
        let rule = TransferEncodingChunkedFinal;

        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("transfer-encoding", value)],
        );

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        if expect_violation {
            assert!(v.is_some(), "response '{}' expected violation", value);
        } else {
            assert!(v.is_none(), "response '{}' expected no violation", value);
        }

        Ok(())
    }

    /// § 6.1's requirement stated the way the sentence states it: not "where
    /// does chunked go" but "chunked must be there at all". The rule was named
    /// for the first question and only ever asked that one.
    #[rstest]
    #[case("gzip")]
    #[case("gzip, compress")]
    #[case("deflate;q=1")]
    fn a_request_that_never_frames_its_content_is_reported(#[case] value: &str) {
        let rule = TransferEncodingChunkedFinal;
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[(
            "transfer-encoding",
            value,
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(
            v.is_some_and(|v| v.message.contains("must apply chunked as the final coding")),
            "request {value:?} applies a coding other than chunked and never frames it"
        );
    }

    /// The sentence is conditioned on a coding *other than* chunked being
    /// applied, so a request carrying only chunked does not engage it.
    #[test]
    fn a_request_carrying_only_chunked_is_not_reported() {
        let rule = TransferEncodingChunkedFinal;
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[(
            "transfer-encoding",
            "chunked",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none(), "{v:?}");
    }

    /// Every published snippet is run through the rule, each NonCompliant one
    /// pinned to the finding it illustrates. The examples this replaces were
    /// not HTTP messages at all -- no start-line, `#` comments, two field lines
    /// separated by a blank one -- and nothing had ever tried to parse them.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::{Compliance, RuleMeta as _};
        let rule = TransferEncodingChunkedFinal;
        let cfg = crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]);
        let reasons: [(&str, &str); 3] = [
            ("gzip", "must apply chunked as the final coding"),
            ("chunked, gzip", "must be the final coding"),
            ("chunked, chunked", "must not be applied more than once"),
        ];

        for ex in rule.examples() {
            let mut lines = ex.snippet.lines();
            let start = lines.next().expect("empty snippet");
            let is_response = start.starts_with("HTTP/");
            let pairs: Vec<(&str, &str)> = lines
                .take_while(|l| !l.trim().is_empty())
                .map(|l| {
                    l.split_once(": ")
                        .unwrap_or_else(|| panic!("not a header line: {l:?}"))
                })
                .collect();
            let te = pairs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
                .map(|(_, v)| *v)
                .unwrap_or_else(|| panic!("example has no Transfer-Encoding: {:?}", ex.snippet));

            let mut tx = if is_response {
                crate::test_helpers::make_test_transaction_with_response(200, &[])
            } else {
                crate::test_helpers::make_test_transaction()
            };
            let headers = crate::test_helpers::make_headers_from_pairs(&pairs);
            if is_response {
                tx.response.as_mut().unwrap().headers = headers;
            } else {
                tx.request.headers = headers;
            }

            let found = crate::test_helpers::run_rule(
                &rule,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &cfg,
            );
            match ex.compliance {
                Compliance::Compliant => assert!(
                    found.is_none(),
                    "rule rejects its Compliant example {te:?}: {found:?}"
                ),
                Compliance::NonCompliant => {
                    let found = found
                        .unwrap_or_else(|| panic!("rule accepts its NonCompliant example {te:?}"));
                    let expected = *reasons
                        .iter()
                        .find(|(v, _)| *v == te)
                        .map(|(_, reason)| reason)
                        .unwrap_or_else(|| {
                            panic!("NonCompliant example {te:?} has no expected finding here")
                        });
                    assert!(
                        found.message.contains(expected),
                        "NonCompliant example {te:?} should fail with {expected:?}: {found:?}"
                    );
                }
            }
        }
    }

    /// Chunking an already chunked message is its own MUST NOT, and it was the
    /// one sentence this rule had cited since it was written. `chunked,
    /// chunked` used to be reported for `chunked` not being final, about a
    /// value whose final coding is chunked.
    #[rstest]
    #[case("chunked, chunked")]
    #[case("gzip, chunked, chunked")]
    #[case("chunked, gzip, chunked")]
    #[case("CHUNKED, chunked;ext=1")]
    fn chunked_applied_twice_is_reported_as_such(#[case] value: &str) {
        let rule = TransferEncodingChunkedFinal;
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[(
            "transfer-encoding",
            value,
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(
            v.is_some_and(|v| v.message.contains("must not be applied more than once")),
            "{value:?} chunks an already chunked message"
        );
    }

    /// § 6.1 permits `Transfer-Encoding` on a HEAD response and on a 304, where
    /// it describes what the origin *would have* applied to a body that is not
    /// there, and § 6.3 adds the 1xx, the 204 and the 2xx to CONNECT, where the
    /// field is forbidden and reported by its own entry. Every requirement here
    /// is about a coding applied to content, so none of them engage -- not even
    /// the one a response can otherwise fail.
    #[rstest]
    #[case("HEAD", 200)]
    #[case("GET", 304)]
    #[case("GET", 204)]
    #[case("GET", 101)]
    #[case("CONNECT", 200)]
    #[case("CONNECT", 299)]
    fn a_response_with_no_body_is_not_judged_for_framing_one(
        #[case] method: &str,
        #[case] status: u16,
    ) {
        let rule = TransferEncodingChunkedFinal;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            status,
            &[("transfer-encoding", "chunked, chunked")],
        );
        tx.request.method = method.to_string();

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none(), "{method} -> {status}: {v:?}");
    }

    /// The exemptions belong to the HEAD and CONNECT methods, and the method
    /// token is case-sensitive: a response to `Head` or `Connect` frames a body
    /// like any other, so `chunked, chunked` on it chunks that body twice. So
    /// does a CONNECT the server refused, which establishes no tunnel.
    #[rstest]
    #[case("Head", 200)]
    #[case("head", 200)]
    #[case("Connect", 200)]
    #[case("CONNECT", 407)]
    fn a_method_spelled_in_another_case_is_not_head(#[case] method: &str, #[case] status: u16) {
        let rule = TransferEncodingChunkedFinal;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            status,
            &[("transfer-encoding", "chunked, chunked")],
        );
        tx.request.method = method.to_string();

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some(), "{method} -> {status} frames a body");
    }

    /// The exemption is the *response's*. A HEAD request that itself carries a
    /// body-framing coding is judged like any other request.
    #[test]
    fn a_head_request_is_still_judged_on_its_own_field() {
        let rule = TransferEncodingChunkedFinal;
        let mut tx = crate::test_helpers::make_test_transaction_with_headers(&[(
            "transfer-encoding",
            "gzip",
        )]);
        tx.request.method = "HEAD".to_string();

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
    }

    /// The duplication MUST NOT has no second alternative, so closing the
    /// connection, announced or not, must not excuse it. An announced close
    /// briefly did.
    #[test]
    fn announcing_close_does_not_excuse_chunking_twice() {
        let rule = TransferEncodingChunkedFinal;
        let tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[
                ("transfer-encoding", "chunked, chunked"),
                ("connection", "close"),
            ],
        );

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(
            v.is_some_and(|v| v.message.contains("must not be applied more than once")),
            "closing the connection is not one of this sentence's alternatives"
        );
    }

    /// Spread across field lines, which is the same message.
    #[test]
    fn chunked_twice_across_field_lines_is_reported() {
        let rule = TransferEncodingChunkedFinal;
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[
            ("transfer-encoding", "chunked"),
            ("transfer-encoding", "chunked"),
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some_and(|v| v.message.contains("must not be applied more than once")));
    }

    /// A response has a second way to satisfy § 6.1, and § 6.3 says a response
    /// whose last coding is not `chunked` takes it: it is read until the server
    /// closes. Announcing the close is a SHOULD (§ 9.6) and not the close, so a
    /// response that does not announce it was reported, at `error`, for a
    /// framing it had.
    #[rstest]
    #[case("chunked, gzip", None)]
    #[case("chunked, gzip", Some("close"))]
    #[case("chunked, gzip", Some("keep-alive"))]
    #[case("gzip", None)]
    #[case("gzip", Some("close"))]
    fn a_response_framed_by_the_close_is_not_reported(
        #[case] te: &str,
        #[case] connection: Option<&str>,
    ) {
        let rule = TransferEncodingChunkedFinal;
        let mut fields = vec![("transfer-encoding", te)];
        fields.extend(connection.map(|c| ("connection", c)));
        let tx = crate::test_helpers::make_test_transaction_with_response(200, &fields);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none(), "{te:?} with Connection {connection:?}: {v:?}");
    }

    /// § 6.1 is HTTP/1.1's. HTTP/2 and HTTP/3 forbid the field and cannot use
    /// `chunked` at all, and `no_connection_specific_fields` reports the field
    /// there; advising `chunked` last would be advice the version forbids.
    #[rstest]
    #[case("HTTP/2.0", "gzip")]
    #[case("HTTP/2.0", "chunked, gzip")]
    #[case("HTTP/3.0", "chunked, chunked")]
    fn a_version_without_transfer_codings_is_not_judged(#[case] version: &str, #[case] te: &str) {
        let rule = TransferEncodingChunkedFinal;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("transfer-encoding", te)],
        );
        tx.request.version = version.to_string();
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("transfer-encoding", te)]);
        tx.response.as_mut().unwrap().version = version.to_string();

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none(), "{version} {te:?}: {v:?}");
    }

    /// The gate reads each message's own version, and HTTP/1.0 and HTTP/1.1
    /// both have the field.
    #[rstest]
    #[case("HTTP/1.0")]
    #[case("HTTP/1.1")]
    fn a_version_with_transfer_codings_is_judged(#[case] version: &str) {
        let rule = TransferEncodingChunkedFinal;
        let mut tx = crate::test_helpers::make_test_transaction_with_headers(&[(
            "transfer-encoding",
            "gzip",
        )]);
        tx.request.version = version.to_string();

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(
            v.is_some_and(|v| v.violation == "transfer_encoding_chunked_missing"),
            "{version}"
        );
    }

    /// A request whose only coding is `chunked<%xA0>` has applied something
    /// that is not `chunked` and never framed the result. The name in front of
    /// the `;` is `OWS`-trimmed, and `str::trim` used to take the octet, read as
    /// U+00A0, and hand back the bare token.
    #[test]
    fn an_obs_text_octet_is_not_whitespace_in_the_coding_name() {
        let rule = TransferEncodingChunkedFinal;
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_octet_pairs(&[(
            "transfer-encoding",
            b"chunked\xA0".as_slice(),
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(
            v.as_ref()
                .is_some_and(|v| v.message.contains("must apply chunked as the final coding")),
            "{v:?}"
        );
    }

    /// A request has no second alternative in § 6.1, so its own `Connection:
    /// close` changes nothing.
    #[test]
    fn a_request_gets_no_exemption_from_announcing_close() {
        let rule = TransferEncodingChunkedFinal;
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[
            ("transfer-encoding", "gzip"),
            ("connection", "close"),
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some(), "the request MUST is unconditional");
    }

    #[test]
    fn multiple_header_fields_ordering_is_preserved() -> anyhow::Result<()> {
        let rule = TransferEncodingChunkedFinal;

        // Two header fields: first 'chunked', second 'gzip' -> should violate
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[
            ("transfer-encoding", "chunked"),
            ("transfer-encoding", "gzip"),
        ]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some());
        Ok(())
    }

    /// A line carrying an octet outside visible US-ASCII used to be dropped,
    /// which does not merely lose a finding here -- it removes codings from the
    /// middle of the sequence whose order is the rule's whole subject. The
    /// decoded line keeps its place, so `chunked` is still seen not to be last.
    #[test]
    fn a_line_with_a_stray_octet_still_takes_its_place_in_the_sequence() -> anyhow::Result<()> {
        let rule = TransferEncodingChunkedFinal;
        let mut tx = crate::test_helpers::make_test_transaction();
        let mut hm = hyper::HeaderMap::new();
        hm.append(
            hyper::header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        hm.append(
            hyper::header::TRANSFER_ENCODING,
            HeaderValue::from_bytes(b"\xff")?,
        );
        tx.request.headers = hm;

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(
            v.is_some(),
            "the second line was dropped and chunked read as final"
        );
        Ok(())
    }

    /// A parameterised `chunked` is still `chunked`. Pushing the whole member
    /// meant `chunked;ext=1` never matched, so it slipped past the ordering
    /// check entirely.
    #[rstest]
    #[case("chunked;ext=1, gzip")]
    #[case("chunked ; ext=1, gzip")]
    #[case("CHUNKED;ext=1, gzip")]
    fn a_parameterised_chunked_is_still_chunked(#[case] value: &str) {
        let rule = TransferEncodingChunkedFinal;
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[(
            "transfer-encoding",
            value,
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_some(), "{value:?}: chunked is not final");
    }

    /// A comma inside a quoted parameter value is not a separator, so it must
    /// not manufacture a coding that follows `chunked`.
    #[test]
    fn a_comma_inside_a_quoted_parameter_value_is_not_a_separator() {
        let rule = TransferEncodingChunkedFinal;
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[(
            "transfer-encoding",
            "gzip;ext=\"a,b\", chunked",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none(), "{v:?}");
    }

    /// Quoting that never closes leaves the members undelimitable, so no claim
    /// about their order is available. Declined here; the coding-name rule is
    /// the one that reports the malformed field.
    #[test]
    fn unterminated_quoting_is_declined() {
        let rule = TransferEncodingChunkedFinal;
        let tx = crate::test_helpers::make_test_transaction_with_headers(&[(
            "transfer-encoding",
            "chunked;ext=\"a, gzip",
        )]);

        let v = crate::test_helpers::run_rule(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert!(v.is_none(), "{v:?}");
    }

    /// One coding sequence still gets one finding — the three requirements are
    /// ordered so the most specific wins — but the request's sequence and the
    /// response's are two sequences framing two bodies, and each answers for
    /// itself. The request here never frames its content; the response chunks
    /// twice. Reporting only the first hid the second.
    #[test]
    fn each_side_of_the_exchange_is_its_own_finding() {
        let rule = TransferEncodingChunkedFinal;
        let mut tx = crate::test_helpers::make_test_transaction_with_response(
            200,
            &[("transfer-encoding", "chunked, chunked")],
        );
        tx.request.headers =
            crate::test_helpers::make_headers_from_pairs(&[("transfer-encoding", "gzip")]);

        let all = crate::test_helpers::run_rule_all(
            &rule,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[rule.id()]),
        );
        assert_eq!(all.len(), 2, "{all:?}");
        assert!(all[0].message.contains("must apply"), "{}", all[0].message);
        assert!(
            all[1].message.contains("more than once"),
            "{}",
            all[1].message
        );
    }

    #[test]
    fn needs_no_response() {
        let rule = TransferEncodingChunkedFinal;
        assert!(!rule.needs_response());
    }
}
