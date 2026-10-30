// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::digest::{DIGEST_VALUE_CONFLICTING, RFC_9530_2, RFC_9530_3};
use crate::violations::ViolationDef;
use base64::Engine;
use sha2::Digest;

/// One entry: a digest that is not the hash of what its field covers. Whether
/// the member is a Byte Sequence, and whether its algorithm is registered, is
/// `digest_header_syntax`'s.
static DECLARED: &[&ViolationDef] = &[&DIGEST_VALUE_CONFLICTING];

/// A response's `Content-Digest` and `Repr-Digest`, each `sha-256` and
/// `sha-512` member recomputed over the octets the capture holds.
pub struct DigestAndContentConsistent;

impl RuleMeta for DigestAndContentConsistent {
    fn id(&self) -> &'static str {
        "digest_and_content_consistent"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("Content-Digest and Repr-Digest Match What They Cover")
    }

    fn description(&self) -> &'static str {
        "Recomputes each `sha-256` and `sha-512` member of a response's `Content-Digest` and `Repr-Digest` over the octets the capture holds, and reports a member that is not their hash.\n\n**`Content-Digest` covers the content as sent.** RFC 9530 §2 computes it over the actual message content, a content coding included, so a gzip response's digest is of the gzip octets, and a `HEAD` answer's is of empty content (Appendix B.2): one carrying the digest of the representation a `GET` would carry is told the content is empty and that the representation's digest is `Repr-Digest`'s, since RFC 9110 §9.3.2 lets a `HEAD` answer omit a field whose value comes from the content. It is compared wherever the content was captured whole: not where the capture is a prefix, the reading stopped early, or a transfer coding other than `chunked` is still on the octets.\n\n**`Repr-Digest` covers the representation**, which the content is wherever the exchange hands over what `Content-Type` labels, all of it (no `Content-Range`, no `multipart/byteranges`), in no content coding; it is compared there and nowhere else, since a decoder or the rest of the representation would be needed. Either field is read in the header section and in the trailer section, which RFC 9530 §6.4 lets both use.\n\n**What this rule does not decide.** A member whose value is no Byte Sequence or decodes to nothing, and a key naming no registered algorithm, are `digest_header_syntax`'s; only the two registered active algorithms are recomputed. A repeated key is read by the value RFC 9651 keeps, the last. A request's digests are not read."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[RFC_9530_2, RFC_9530_3]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The server, which computed the digest over what it sent.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::Presumed(crate::lint::Party::Server)
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: Some("the SHA-256 of the content as sent"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Digest: sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:\n\n{\"hello\": \"world\"}",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a digest of other content"),
                snippet: "HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Digest: sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:\n\n{\"hello\": \"there\"}",
            },
        ]
    }
}

/// A count of octets, in the number it is.
fn octets_counted(n: usize) -> String {
    if n == 1 {
        "1 octet".to_string()
    } else {
        format!("{n} octets")
    }
}

/// The digest an algorithm this rule recomputes gives over `octets`. The two
/// active algorithms RFC 9530 § 5 registers are the ones recomputed; any other
/// key is `digest_header_syntax`'s to name, and is not compared here.
fn digest_of(algorithm: &str, octets: &[u8]) -> Option<Vec<u8>> {
    match algorithm {
        "sha-256" => Some(sha2::Sha256::digest(octets).to_vec()),
        "sha-512" => Some(sha2::Sha512::digest(octets).to_vec()),
        _ => None,
    }
}

/// Each recomputable member of one digest field whose digest is not the
/// hash of `octets`, as `(algorithm, written, computed)` in base64.
fn mismatches(
    headers: &hyper::HeaderMap,
    field: &str,
    octets: &[u8],
) -> Vec<(String, String, String)> {
    let Some(value) = crate::helpers::structured_fields::joined_input_string(headers, field) else {
        return Vec::new();
    };
    let Ok(members) = crate::helpers::structured_fields::parse_dictionary(&value) else {
        return Vec::new();
    };
    // A repeated key keeps its last value, so that is the one compared.
    // cite(RFC 9651 § 4.2.2): "If dictionary already contains a key this_key (comparing character for character), overwrite its value"
    let mut kept: Vec<(&str, &str)> = Vec::new();
    for member in &members {
        let Some(value) = member.value else { continue };
        kept.retain(|(key, _)| *key != member.key);
        kept.push((member.key, value));
    }
    let engine = base64::engine::general_purpose::STANDARD;
    kept.into_iter()
        .filter_map(|(algorithm, value)| {
            let bare = crate::helpers::structured_fields::split_item(value).0;
            let inner = bare.strip_prefix(':')?.strip_suffix(':')?;
            // A value that decodes to nothing is `digest_value_empty`'s.
            let written = engine.decode(inner).ok().filter(|w| !w.is_empty())?;
            let computed = digest_of(algorithm, octets)?;
            (written != computed).then(|| {
                (
                    algorithm.to_string(),
                    inner.to_string(),
                    engine.encode(&computed),
                )
            })
        })
        .collect()
}

impl Rule for DigestAndContentConsistent {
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
        // The content as the capture holds it, and only where it is all of
        // it: a prefix, a reading that stopped early, or a transfer coding
        // still on the octets is not the content the digest was computed
        // over. A 304 carries none of the representation it describes.
        // cite(RFC 9110 § 6.4): "This abstract definition of content reflects the data after it has been extracted from the message framing."
        let Some(octets) = tx
            .response_body
            .as_ref()
            .filter(|_| !tx.response_body_over_limit && !resp.body_interrupted)
        else {
            return Vec::new();
        };
        if resp.status == 304
            || crate::helpers::content_coding::captured_octets_transfer_coded(&resp.headers)
        {
            return Vec::new();
        }
        let mut out = Vec::new();
        // Either section may carry the fields: a digest is often known only
        // once the content has been sent.
        // cite(RFC 9530 § 6.4): "When Integrity fields are used in a trailer section, the field-values are received after the content."
        let sections: Vec<&hyper::HeaderMap> = std::iter::once(&resp.headers)
            .chain(resp.trailers.as_ref())
            .collect();
        // cite(RFC 9530 § 2): "The Content-Digest HTTP field can be used in requests and responses to communicate digests that are calculated using a hashing algorithm applied to the actual message content (see Section 6.4 of [HTTP])."
        // An exchange that gives the response no content -- a HEAD, a 204, a
        // 1xx -- carries empty content, and its Content-Digest is of that; a
        // digest of the representation a GET would carry is Repr-Digest's, and
        // a HEAD answer may omit a field whose value comes from the content.
        // cite(RFC 9110 § 9.3.2): "However, a server MAY omit header fields for which a value is determined only while generating the content."
        let contentless = crate::helpers::response_content::response_content(
            &tx.request.method,
            resp.status,
            &resp.headers,
        ) == crate::helpers::response_content::ResponseContent::Absent;
        for (algorithm, written, computed) in sections
            .iter()
            .flat_map(|section| mismatches(section, "content-digest", octets))
        {
            if contentless && octets.is_empty() {
                out.push(ctx.report_with(
                    &DIGEST_VALUE_CONFLICTING,
                    format!(
                        "Content-Digest's {algorithm} is :{written}:, where this answer carries \
                         no content and the {algorithm} of empty content is :{computed}:: RFC \
                         9530 \u{a7}2 computes the field over the content the message carries, \
                         as its Appendix B.2 does for a HEAD answer; the digest of the \
                         representation is Repr-Digest's to state, or the field can be left out"
                    ),
                ));
                continue;
            }
            out.push(ctx.report_with(
                &DIGEST_VALUE_CONFLICTING,
                format!(
                    "Content-Digest's {algorithm} is :{written}:, and the {algorithm} of the {} \
                     of content this response carries is :{computed}:: RFC 9530 \u{a7}2 \
                     has the field carry the digest of the message content as sent, so a \
                     recipient validating it finds the content altered",
                    octets_counted(octets.len())
                ),
            ));
        }
        // The content is the representation's data where the exchange hands
        // over what Content-Type labels, all of it (no Content-Range), and in
        // no content coding: a response's content is a representation of
        // something on any status, and a HEAD's, a 204's or a range's is not
        // the whole of one.
        // cite(RFC 9530 § 3): "The Repr-Digest HTTP field can be used in requests and responses to communicate digests that are calculated using a hashing algorithm applied to the entire selected representation data (see Section 8.1 of [HTTP])."
        let whole = crate::helpers::response_content::response_content(
            &tx.request.method,
            resp.status,
            &resp.headers,
        ) == crate::helpers::response_content::ResponseContent::Labelled
            && !resp.headers.contains_key("content-range")
            && !crate::helpers::headers::first_field_line_as_written(&resp.headers, "content-type")
                .is_some_and(|ct| {
                    crate::helpers::media_type::parse_media_type(&ct).is_ok_and(|mt| {
                        mt.type_.eq_ignore_ascii_case("multipart")
                            && mt.subtype.eq_ignore_ascii_case("byteranges")
                    })
                })
            && crate::helpers::content_coding::applied_codings(&resp.headers).is_empty();
        if whole {
            for (algorithm, written, computed) in sections
                .iter()
                .flat_map(|section| mismatches(section, "repr-digest", octets))
            {
                out.push(ctx.report_with(
                    &DIGEST_VALUE_CONFLICTING,
                    format!(
                        "Repr-Digest's {algorithm} is :{written}:, and the {algorithm} of the \
                         representation this response carries, {} in no coding, is \
                         :{computed}:: RFC 9530 \u{a7}3 has the field carry the digest of the \
                         selected representation, so a recipient validating it finds the \
                         representation altered",
                        octets_counted(octets.len())
                    ),
                ));
            }
        }
        out
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &DigestAndContentConsistent;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    /// RFC 9530's own example's digests, of `{"hello": "world"}` and an LF.
    const HELLO: &[u8] = b"{\"hello\": \"world\"}\n";
    const HELLO_256: &str = "sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:";

    fn run(method: &str, status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(status, headers);
        tx.request.method = method.to_string();
        tx.response_body = Some(bytes::Bytes::copy_from_slice(body));
        crate::test_helpers::run_rule_all(
            &DigestAndContentConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_and_content_consistent",
            ]),
        )
    }

    #[rstest]
    #[case::content_matches("GET", 200, &[("content-digest", HELLO_256)], HELLO, 0)]
    #[case::content_differs("GET", 200, &[("content-digest", HELLO_256)], b"{\"hello\": \"there\"}\n", 1)]
    #[case::repr_matches("GET", 200, &[("repr-digest", HELLO_256)], HELLO, 0)]
    #[case::repr_differs("GET", 200, &[("repr-digest", HELLO_256)], b"other", 1)]
    // A coded representation's Repr-Digest is of the decoded octets, which
    // the capture does not hold; its Content-Digest is of the coded ones.
    #[case::repr_under_a_coding("GET", 200, &[("repr-digest", HELLO_256), ("content-encoding", "gzip")], b"\x1f\x8b", 0)]
    #[case::content_under_a_coding("GET", 200, &[("content-digest", HELLO_256), ("content-encoding", "gzip")], b"\x1f\x8b", 1)]
    // A range's content is the range, and the representation is not here.
    #[case::repr_on_a_range("GET", 206, &[("repr-digest", HELLO_256), ("content-range", "bytes 0-4/19")], b"{\"hel", 0)]
    #[case::repr_on_head("HEAD", 200, &[("repr-digest", HELLO_256)], b"", 0)]
    #[case::repr_on_lower_case_head("head", 200, &[("repr-digest", HELLO_256)], b"other", 1)]
    #[case::repr_on_a_404("GET", 404, &[("repr-digest", HELLO_256)], b"not found", 1)]
    // A HEAD answer's content is empty, and so is what its digest covers.
    #[case::content_on_head("HEAD", 200, &[("content-digest", HELLO_256)], b"", 1)]
    #[case::a_304("GET", 304, &[("content-digest", HELLO_256)], b"", 0)]
    // Only the registered active algorithms are recomputed; a repeated key
    // is read by its last value.
    #[case::unregistered("GET", 200, &[("content-digest", "sha256=:AAAA:")], HELLO, 0)]
    #[case::repeated_last_wins("GET", 200, &[("content-digest", "sha-256=:AAAA:, sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:")], HELLO, 0)]
    #[case::undecodable("GET", 200, &[("content-digest", "sha-256=:!!:")], HELLO, 0)]
    #[case::no_bytes("GET", 200, &[("content-digest", "sha-256=::")], HELLO, 0)]
    #[case::transfer_coded("GET", 200, &[("content-digest", HELLO_256), ("transfer-encoding", "gzip, chunked")], b"\x1f\x8b", 0)]
    fn each_member_is_recomputed_over_what_it_covers(
        #[case] method: &str,
        #[case] status: u16,
        #[case] headers: &[(&str, &str)],
        #[case] body: &[u8],
        #[case] expected: usize,
    ) {
        let found = run(method, status, headers, body);
        assert_eq!(found.len(), expected, "{headers:?}: {found:?}");
        assert!(found
            .iter()
            .all(|v| v.violation == "digest_value_conflicting"));
    }

    /// A digest in the trailer section covers the same content.
    #[test]
    fn a_trailer_digest_is_read() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response_body = Some(bytes::Bytes::from_static(b"x"));
        let mut trailers = hyper::HeaderMap::new();
        trailers.insert("content-digest", HELLO_256.parse().unwrap());
        tx.response.as_mut().unwrap().trailers = Some(trailers);
        let found = crate::test_helpers::run_rule_all(
            &DigestAndContentConsistent,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "digest_and_content_consistent",
            ]),
        );
        assert_eq!(found.len(), 1, "{found:?}");
    }

    /// On an answer with no content, the sentence says so and names the field
    /// a representation's digest belongs in.
    #[test]
    fn a_head_answer_is_told_its_content_is_empty() {
        let found = run("HEAD", 200, &[("content-digest", HELLO_256)], b"");
        assert_eq!(found.len(), 1, "{found:?}");
        let message = &found[0].message;
        assert!(message.contains("carries no content"), "{message}");
        assert!(
            message.contains(":47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"),
            "{message}"
        );
        assert!(message.contains("Repr-Digest's to state"), "{message}");
    }

    /// The finding names what was written and what the octets hash to.
    #[test]
    fn the_finding_names_both_digests() {
        let found = run("GET", 200, &[("content-digest", HELLO_256)], b"x");
        let message = &found[0].message;
        assert!(
            message.contains(":RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:"),
            "{message}"
        );
        assert!(
            message.contains("the sha-256 of the 1 octet of content"),
            "{message}"
        );
    }
}
