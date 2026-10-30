// SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>
//
// SPDX-License-Identifier: ISC

use crate::helpers::shown::shown_in_finding;
use crate::helpers::structured_fields::{
    bare_item_type, find_char_outside_quotes, is_byte_sequence, is_integer, is_quoted_string,
    split_commas_outside_quotes, split_item, split_semicolons_outside_quotes,
    split_spaces_outside_quotes,
};
use crate::lint::Violation;
use crate::rules::{Rule, RuleMeta};
use crate::violations::digest::{DIGEST_ALGORITHM_FORBIDDEN, RFC_9530_5};
use crate::violations::message_signature::{
    ACCEPT_SIGNATURE_MEMBER_INVALID, RFC_9421_2, RFC_9421_2_1, RFC_9421_2_3, RFC_9421_4_1,
    RFC_9421_4_2, RFC_9421_5_1, SIGNATURE_COMPONENT_CASE_INVALID, SIGNATURE_COMPONENT_DUPLICATED,
    SIGNATURE_INPUT_MEMBER_INVALID, SIGNATURE_MEMBER_INVALID, SIGNATURE_PARAMETER_INVALID,
    SIGNATURE_PARAMS_COMPONENT_FORBIDDEN,
};
use crate::violations::ViolationDef;

static DECLARED: &[&ViolationDef] = &[
    &DIGEST_ALGORITHM_FORBIDDEN,
    &SIGNATURE_INPUT_MEMBER_INVALID,
    &ACCEPT_SIGNATURE_MEMBER_INVALID,
    &SIGNATURE_MEMBER_INVALID,
    &SIGNATURE_PARAMETER_INVALID,
    &SIGNATURE_COMPONENT_DUPLICATED,
    &SIGNATURE_COMPONENT_CASE_INVALID,
    &SIGNATURE_PARAMS_COMPONENT_FORBIDDEN,
];

/// The members of RFC 9421's three fields, read for the types it gives them.
pub struct MessageSignatureFieldsValid;

/// Which of the three fields a member is from.
#[derive(Clone, Copy, PartialEq)]
enum Field {
    SignatureInput,
    Signature,
    AcceptSignature,
}

impl Field {
    const ALL: [Field; 3] = [
        Field::SignatureInput,
        Field::Signature,
        Field::AcceptSignature,
    ];

    fn key(self) -> &'static str {
        match self {
            Field::SignatureInput => "signature-input",
            Field::Signature => "signature",
            Field::AcceptSignature => "accept-signature",
        }
    }

    fn shown(self) -> &'static str {
        match self {
            Field::SignatureInput => "Signature-Input",
            Field::Signature => "Signature",
            Field::AcceptSignature => "Accept-Signature",
        }
    }
}

/// The signature parameters § 2.3 defines, and whether each is an Integer
/// (otherwise a String).
// cite(RFC 9421 § 2.3): "expires: Expiration time as a UNIX timestamp value of type Integer."
// cite(RFC 9421 § 2.3): "nonce: A random unique value generated for this signature as a String value."
// cite(RFC 9421 § 2.3): "alg: The HTTP message signature algorithm from the "HTTP Signature Algorithms" registry, as a String value."
// cite(RFC 9421 § 2.3): "tag: An application-specific tag for the signature as a String value."
const PARAMETERS: &[(&str, bool)] = &[
    ("created", true),
    ("expires", true),
    ("nonce", false),
    ("alg", false),
    ("keyid", false),
    ("tag", false),
];

/// A parameter list's `(key, value)` pairs, a bare key's value being the
/// Boolean true's text, `?1`.
fn pairs<'a>(parts: &[&'a str]) -> Vec<(&'a str, &'a str, bool)> {
    parts
        .iter()
        .map(|p| match find_char_outside_quotes(p, '=') {
            Some(eq) => (
                crate::helpers::headers::trim_ows(&p[..eq]),
                crate::helpers::headers::trim_ows(&p[eq + 1..]),
                false,
            ),
            None => (crate::helpers::headers::trim_ows(p), "?1", true),
        })
        .collect()
}

/// The items of an Inner List's text, `(` to `)`, each with its parameters,
/// as § 4.2.1.2 reads them: a space after a `;` belongs to the parameters.
fn inner_list_items(list: &str) -> Vec<String> {
    let inner = &list[1..list.len() - 1];
    let mut items: Vec<String> = Vec::new();
    for part in split_spaces_outside_quotes(inner) {
        let part = crate::helpers::headers::trim_ows(part);
        if part.is_empty() {
            continue;
        }
        match items.last_mut() {
            Some(prev) if prev.ends_with(';') => prev.push_str(part),
            _ => items.push(part.to_string()),
        }
    }
    items
}

fn type_of(value: &str, bare: bool) -> String {
    if bare {
        return "the Boolean true, written with no value".to_string();
    }
    match bare_item_type(value) {
        Some(kind) => format!("the {kind} {}", shown_in_finding(value)),
        None => shown_in_finding(value),
    }
}

impl RuleMeta for MessageSignatureFieldsValid {
    fn id(&self) -> &'static str {
        "message_signature_fields_valid"
    }

    fn config_example(&self) -> &'static str {
        "enabled = true\n"
    }

    fn title(&self) -> Option<&'static str> {
        Some("HTTP Message Signature Fields Typed")
    }

    fn description(&self) -> &'static str {
        "Reads the members of `Signature-Input`, `Signature` and `Accept-Signature` against the types RFC 9421 gives them, in the header section and in the trailer section, each on its own.\n\n**The members.** `Signature-Input` (§4.1) and `Accept-Signature` (§5.1) carry a signature's covered components, which §2.3 serializes \"as an ordered Inner List of String values\"; `Signature` (§4.2) carries a Byte Sequence. A member of another type — a component list written as one String, a signature written as base64 in a String or a Token, a bare label — is reported.\n\n**The parameters.** §2.3 types each signature parameter: `created` and `expires` Integers, `nonce`, `alg`, `keyid` and `tag` Strings. In an `Accept-Signature`, §5.1 has `created` and `expires` carry no value, so there the bare parameter and an Integer are both read as asking, and only a third type is reported. A parameter a registry adds is not judged.\n\n**The covered components.** §2.3 has `@signature-params` never be one, §2 has each component identifier \"occur only once\" in a list, an identifier being its name with its parameters, and §2.1 has a field named as a component be lowercased; all three are MUSTs and are reported at `error`. A derived component (`@method`) is not a field name and is not read for its case.\n\n**What this rule does not decide.** Whether a field parses as a Dictionary is `structured_headers_valid`'s finding, and a field that does not parse is not read here. Whether a signature verifies, whether `Signature-Input` and `Signature` name the same labels, and whether the components exist in the message are not read: each needs the key, or the signature base."
    }

    fn specifications(&self) -> &'static [crate::rules::SpecRef] {
        &[
            RFC_9421_2,
            RFC_9421_2_1,
            RFC_9421_2_3,
            RFC_9421_4_1,
            RFC_9421_4_2,
            RFC_9421_5_1,
            RFC_9530_5,
        ]
    }

    fn violations(&self) -> &'static [&'static ViolationDef] {
        DECLARED
    }

    /// The fields are each message's own: a signature over a request is its
    /// client's, over a response its server's, and either may ask the other
    /// for one.
    fn party(&self) -> crate::rules::RuleParty {
        crate::rules::RuleParty::PerSite
    }

    fn examples(&self) -> &'static [crate::rules::Example] {
        use crate::rules::{Compliance, Example};
        &[
            Example {
                compliance: Compliance::Compliant,
                label: None,
                snippet: "POST /foo HTTP/1.1\nSignature-Input: sig1=(\"@method\" \"@authority\" \"content-digest\");created=1618884475;keyid=\"test-key-rsa-pss\"\nSignature: sig1=:P0wLUszWQjoi54udOtydf9IWTfNhy+r53jGFj9XZuP4=:",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a creation time written as a String, and a field name in upper case"),
                snippet: "POST /foo HTTP/1.1\nSignature-Input: sig1=(\"@method\" \"Content-Digest\");created=\"1618884475\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a signature written as base64 in a String, where § 4.2 has a Byte Sequence"),
                snippet: "POST /foo HTTP/1.1\nSignature: sig1=\"P0wLUszWQjoi54udOtydf9IWTfNhy+r53jGFj9XZuP4=\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("the covered components written as one String, where § 4.1 has an Inner List"),
                snippet: "POST /foo HTTP/1.1\nSignature-Input: sig1=\"@method @authority\";created=1618884475",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("one component named twice in a list of covered components"),
                snippet: "POST /foo HTTP/1.1\nSignature-Input: sig1=(\"@method\" \"date\" \"date\");created=1618884475",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("the signature parameters listed as a covered component"),
                snippet: "POST /foo HTTP/1.1\nSignature-Input: sig1=(\"@method\" \"@signature-params\");created=1618884475",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a request for a signature whose components are one String"),
                snippet: "POST /foo HTTP/1.1\nAccept-Signature: sig1=\"@method\"",
            },
            Example {
                compliance: Compliance::NonCompliant,
                label: Some("a signature covering a digest made with a Deprecated algorithm"),
                snippet: "POST /foo HTTP/1.1\nContent-Digest: md5=:YWJj:\nSignature-Input: sig1=(\"content-digest\");created=1618884475\nSignature: sig1=:YWJj:",
            },
        ]
    }
}

impl MessageSignatureFieldsValid {
    /// Every finding one field's value states, in one section of one message.
    fn read(
        field: Field,
        value: &str,
        message: &[&hyper::HeaderMap],
        party: crate::lint::Party,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        // A field that does not parse is `structured_headers_valid`'s, and one
        // that parses to no member -- an empty value is an empty Dictionary --
        // has no member to read: the walk below splits the text, and would read
        // the empty value as one member labelled ''.
        // cite(RFC 9651 § 4.2.2): "No structured data has been found; return dictionary (which is empty)."
        if crate::helpers::structured_fields::parse_dictionary(value)
            .map_or(true, |members| members.is_empty())
        {
            return Vec::new();
        }
        let mut out = Vec::new();
        for member in split_commas_outside_quotes(value) {
            let parts = split_semicolons_outside_quotes(member);
            let head = parts.first().copied().unwrap_or("");
            let (label, written) = match find_char_outside_quotes(head, '=') {
                Some(eq) => (
                    crate::helpers::headers::trim_ows(&head[..eq]),
                    Some(crate::helpers::headers::trim_ows(&head[eq + 1..])),
                ),
                None => (head, None),
            };
            let shown = |v: Option<&str>| match v {
                None => "the Boolean true, written with no value".to_string(),
                Some(v) => type_of(v, false),
            };
            if field == Field::Signature {
                // cite(RFC 9421 § 4.2): "The member's value is a Byte Sequence containing the signature value for the message signature identified by the label:"
                if !written.is_some_and(is_byte_sequence) {
                    out.push(ctx.by(party).report_with(
                        &SIGNATURE_MEMBER_INVALID,
                        format!(
                            "Signature member '{label}' is {}, where RFC 9421 \u{a7}4.2 has the signature be a Byte Sequence, written between colons: {}",
                            shown(written),
                            signature_repair(label, written)
                        ),
                    ));
                }
                continue;
            }
            let list = written.filter(|v| v.starts_with('(') && v.ends_with(')'));
            let items = list.map(inner_list_items).unwrap_or_default();
            let entry = if field == Field::SignatureInput {
                &SIGNATURE_INPUT_MEMBER_INVALID
            } else {
                &ACCEPT_SIGNATURE_MEMBER_INVALID
            };
            let section = if field == Field::SignatureInput {
                "4.1"
            } else {
                "5.1"
            };
            match list {
                None => {
                    out.push(ctx.by(party).report_with(
                        entry,
                        format!(
                            "{} member '{label}' is {}, where RFC 9421 \u{a7}{section} has the covered components be an Inner List of Strings: {}",
                            field.shown(),
                            shown(written),
                            components_repair(label, written)
                        ),
                    ));
                }
                Some(_) => {
                    if let Some(item) = items
                        .iter()
                        .find(|item| !is_quoted_string(split_item(item).0))
                    {
                        let bare = split_item(item).0;
                        out.push(ctx.by(party).report_with(
                            entry,
                            format!(
                                "{} member '{label}' lists {}, where RFC 9421 \u{a7}2.3 has each covered component be a String",
                                field.shown(),
                                type_of(bare, false)
                            ),
                        ));
                    }
                }
            }
            // The covered components, by name and parameters.
            let mut seen: Vec<(String, Vec<String>)> = Vec::new();
            for item in &items {
                let (bare, _) = split_item(item);
                if !is_quoted_string(bare) {
                    continue;
                }
                let name = &bare[1..bare.len() - 1];
                let mut params: Vec<String> = split_semicolons_outside_quotes(item)
                    .into_iter()
                    .skip(1)
                    .map(|p| crate::helpers::headers::trim_ows(p).to_string())
                    .collect();
                params.sort();
                // cite(RFC 9421 § 2): "Within a single list of covered components, each component identifier MUST occur only once."
                let id = (name.to_string(), params);
                if seen.contains(&id) {
                    out.push(ctx.by(party).report_with(
                        &SIGNATURE_COMPONENT_DUPLICATED,
                        format!(
                            "{} member '{label}' names the component {} twice, and RFC 9421 \u{a7}2 has each component identifier occur only once in a list of covered components",
                            field.shown(),
                            shown_in_finding(item)
                        ),
                    ));
                } else {
                    seen.push(id);
                }
                // A digest field the signature covers is signed for its
                // authenticity, which a Deprecated algorithm may not serve.
                out.extend(deprecated_digests(field, label, name, message, party, ctx));
                // cite(RFC 9421 § 2.3): "Specifically, the signature parameters message component is REQUIRED as the last line of the signature base (Section 2.5), and the component identifier MUST NOT be enumerated within the set of covered components for any signature, including itself."
                if name == "@signature-params" {
                    out.push(ctx.by(party).report_with(
                        &SIGNATURE_PARAMS_COMPONENT_FORBIDDEN,
                        format!(
                            "{} member '{label}' lists \"@signature-params\" among its covered components, and RFC 9421 \u{a7}2.3 has that identifier be the signature base's last line and never a covered component: remove it from the list",
                            field.shown()
                        ),
                    ));
                }
                // cite(RFC 9421 § 2.1): "While HTTP field names are case insensitive, implementations MUST use lowercased field names (e.g., content-type, date, etag) when using them as component names."
                if !name.starts_with('@') && name.bytes().any(|b| b.is_ascii_uppercase()) {
                    out.push(ctx.by(party).report_with(
                        &SIGNATURE_COMPONENT_CASE_INVALID,
                        format!(
                            "{} member '{label}' names the field {} as a component, and RFC 9421 \u{a7}2.1 has a field's component name be its lowercased name: write \"{}\"",
                            field.shown(),
                            shown_in_finding(bare),
                            shown_in_finding(&name.to_ascii_lowercase())
                        ),
                    ));
                }
            }
            // The signature parameters, on the member.
            for (key, value, bare) in pairs(&parts[1..]) {
                let Some((_, integer)) = PARAMETERS.iter().find(|(name, _)| *name == key) else {
                    continue;
                };
                let ok = if *integer {
                    // cite(RFC 9421 § 5.1): "created: The signer is requested to generate and include a creation time. This parameter has no associated value when sent as a signature request."
                    (!bare && is_integer(value)) || (bare && field == Field::AcceptSignature)
                } else {
                    !bare && is_quoted_string(value)
                };
                if !ok {
                    let wanted = if *integer { "an Integer" } else { "a String" };
                    out.push(ctx.by(party).report_with(
                        &SIGNATURE_PARAMETER_INVALID,
                        format!(
                            "{} member '{label}' writes '{key}' as {}, where RFC 9421 \u{a7}2.3 has it be {wanted}",
                            field.shown(),
                            type_of(value, bare)
                        ),
                    ));
                }
            }
        }
        out
    }
}

impl Rule for MessageSignatureFieldsValid {
    fn findings(
        &self,
        tx: &crate::http_transaction::HttpTransaction,
        _history: &crate::transaction_history::TransactionHistory,
        ctx: &crate::rules::RuleContext<'_>,
    ) -> Vec<Violation> {
        let mut out = Vec::new();
        // Each section on its own: § 4.1 and § 4.2 let a signer put either
        // field in the trailers, and a field in each section is two values.
        // cite(RFC 9421 § 4.1): "The signer MAY include the Signature-Input field as a trailer to facilitate signing a message after its content has been processed by the signer."
        let mut sections: Vec<(&hyper::HeaderMap, crate::lint::Party)> =
            vec![(&tx.request.headers, crate::lint::Party::Client)];
        if let Some(t) = tx.request.trailers.as_ref() {
            sections.push((t, crate::lint::Party::Client));
        }
        if let Some(resp) = &tx.response {
            sections.push((&resp.headers, crate::lint::Party::Server));
            if let Some(t) = resp.trailers.as_ref() {
                sections.push((t, crate::lint::Party::Server));
            }
        }
        // The message a signature belongs to: both of its sections, where a
        // covered digest field may be in either.
        let message_of = |party: crate::lint::Party| -> Vec<&hyper::HeaderMap> {
            sections
                .iter()
                .filter(|(_, p)| *p == party)
                .map(|(h, _)| *h)
                .collect()
        };
        for (headers, party) in sections.iter().copied() {
            let message = message_of(party);
            for field in Field::ALL {
                // A Dictionary is a structure over the whole field, so the lines
                // are joined before it is parsed, as RFC 9651 § 4.2 has a parser do.
                // cite(RFC 9651 § 4.2): "When generating input_bytes, parsers MUST combine all field lines in the same section (header or trailer) that case-insensitively match the field name into one comma-separated field-value, as per Section 5.2 of [HTTP]; this assures that the entire field value is processed correctly."
                if let Some(value) =
                    crate::helpers::structured_fields::joined_input_string(headers, field.key())
                {
                    out.extend(Self::read(field, &value, &message, party, ctx));
                }
            }
        }
        out
    }
}

/// One finding per Deprecated key in a digest field a `Signature-Input`
/// member covers.
// cite(RFC 9530 § 5): "These algorithms MAY be used to preserve integrity against corruption, but MUST NOT be used in a potentially adversarial setting, for example, when signing Integrity fields' values for authenticity."
fn deprecated_digests(
    field: Field,
    label: &str,
    name: &str,
    message: &[&hyper::HeaderMap],
    party: crate::lint::Party,
    ctx: &crate::rules::RuleContext<'_>,
) -> Vec<Violation> {
    if field != Field::SignatureInput || !matches!(name, "content-digest" | "repr-digest") {
        return Vec::new();
    }
    deprecated_keys(message, name)
        .into_iter()
        .map(|algorithm| {
            ctx.by(party).report_with(
                &DIGEST_ALGORITHM_FORBIDDEN,
                format!(
                    "Signature-Input member '{label}' covers {name}, whose '{algorithm}' key names an algorithm the registry lists as Deprecated, and RFC 9530 \u{a7}5 has such an algorithm never be used when signing an Integrity field's value for authenticity: digest with sha-256 or sha-512"
                ),
            )
        })
        .collect()
}

/// The keys of a digest field in `message` that name a Deprecated algorithm,
/// each once, from both of the message's sections.
fn deprecated_keys(message: &[&hyper::HeaderMap], field: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for section in message {
        let Some(value) = crate::helpers::structured_fields::joined_input_string(section, field)
        else {
            continue;
        };
        let Ok(members) = crate::helpers::structured_fields::parse_dictionary(&value) else {
            continue;
        };
        for member in members {
            if crate::registries::digest_algorithm_deprecated(member.key)
                && !found.iter().any(|k| k == member.key)
            {
                found.push(member.key.to_string());
            }
        }
    }
    found
}

/// The member to write in place of a covered-component list of the wrong
/// type, made from what was written where it can be.
///
/// A String of identifiers separated by spaces is the list written as one
/// String, and its words are the Strings the Inner List holds; a Token is one
/// identifier written unquoted. Anything else says nothing about which
/// components were meant, so the repair is an example.
fn components_repair(label: &str, written: Option<&str>) -> String {
    let words: Option<Vec<&str>> = match written {
        Some(v) if is_quoted_string(v) && !v.contains('\\') => Some(
            split_spaces_outside_quotes(&v[1..v.len() - 1])
                .into_iter()
                .filter(|w| !w.is_empty())
                .collect(),
        ),
        Some(v) if crate::helpers::structured_fields::is_valid_token_like(v) => Some(vec![v]),
        _ => None,
    };
    match words.filter(|w| !w.is_empty()) {
        Some(words) => {
            let items: Vec<String> = words
                .iter()
                .map(|w| format!("\"{}\"", shown_in_finding(w)))
                .collect();
            format!("{label}=({})", items.join(" "))
        }
        None => format!("for example {label}=(\"@method\" \"@authority\")"),
    }
}

/// The member to write in place of a signature of the wrong type: the base64
/// written as a String or a Token, between colons, and otherwise the form.
fn signature_repair(label: &str, written: Option<&str>) -> String {
    let base64 = |v: &str| {
        !v.is_empty()
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    };
    let inner = match written {
        Some(v) if is_quoted_string(v) => Some(&v[1..v.len() - 1]),
        Some(v) => Some(v),
        None => None,
    };
    match inner.filter(|v| base64(v)) {
        Some(v) if is_byte_sequence(&format!(":{v}:")) => format!("{label}=:{v}:"),
        _ => format!("{label}=:...:"),
    }
}

/// Registers this rule into the engine's auto-collected catalogue.
#[linkme::distributed_slice(crate::rules::REGISTERED_RULES)]
static REGISTRATION: &dyn crate::rules::Rule = &MessageSignatureFieldsValid;

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    fn run(field: &str, value: &str) -> Vec<Violation> {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[(field, value)]);
        crate::test_helpers::run_rule_all(
            &MessageSignatureFieldsValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&MessageSignatureFieldsValid),
        )
    }

    /// An empty line joins like any other (RFC 9651 § 4.2), so a defective
    /// member beside one is in a field that fails parsing and is not read.
    #[rstest]
    #[case(&[r#"a=("@method");created=abc"#, ""])]
    fn an_empty_line_fails_the_field(#[case] lines: &[&str]) {
        let mut tx = crate::test_helpers::make_test_transaction();
        let pairs: Vec<(&str, &str)> = lines.iter().map(|l| ("signature-input", *l)).collect();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&pairs);
        let found = crate::test_helpers::run_rule_all(
            &MessageSignatureFieldsValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&MessageSignatureFieldsValid),
        );
        assert!(found.is_empty(), "{lines:?}: {found:?}");
    }

    const SI: &str = "signature-input";
    const SIG: &str = "signature";
    const AS: &str = "accept-signature";

    /// The repair is made from the value where the value says what was meant:
    /// a String of identifiers is the list, a Token is one identifier, base64
    /// in a String or a Token is the signature. Otherwise it is an example.
    #[rstest]
    #[case::list_as_one_string(
        SI,
        r#"sig1="@method @authority""#,
        r#"sig1=("@method" "@authority")"#
    )]
    #[case::one_string(AS, r#"sig1="@method""#, r#"sig1=("@method")"#)]
    #[case::token(SI, "sig1=content-type", r#"sig1=("content-type")"#)]
    #[case::integer(SI, "sig1=5", r#"for example sig1=("@method" "@authority")"#)]
    #[case::signature_string(SIG, r#"sig1="YWJj""#, "sig1=:YWJj:")]
    #[case::signature_token(SIG, "sig1=YWJj", "sig1=:YWJj:")]
    #[case::signature_bare(SIG, "sig1", "sig1=:...:")]
    fn the_repair_is_made_from_the_value(
        #[case] field: &str,
        #[case] value: &str,
        #[case] repair: &str,
    ) {
        let found = run(field, value);
        assert_eq!(found.len(), 1, "{value}: {found:?}");
        assert!(
            found[0].message.ends_with(repair),
            "{value}: {}",
            found[0].message
        );
    }

    /// An empty value is an empty Dictionary, with no member labelled ''.
    #[rstest]
    #[case(SI)]
    #[case(SIG)]
    #[case(AS)]
    fn an_empty_dictionary_has_no_member_to_read(#[case] field: &str) {
        assert!(run(field, "").is_empty(), "{field}");
    }

    /// Each member, parameter and component against what RFC 9421 gives it.
    #[rstest]
    #[case::rfc_input(SI, r#"sig1=("@method" "@target-uri" "@authority" "content-digest" "cache-control");created=1618884475;keyid="test-key-rsa-pss""#, &[])]
    #[case::rfc_signature(SIG, "sig1=:P0wLUszWQjoi54udOtydf9IWTfNhy+r53jGFj9XZuP4=:", &[])]
    #[case::rfc_accept(AS, r#"sig1=("@method" "@target-uri" "@authority" "content-digest" "cache-control");keyid="test-key-rsa-pss";created;tag="app-123""#, &[])]
    #[case::accept_created_integer(AS, r#"sig1=("@method");created=1"#, &[])]
    #[case::component_with_parameter(SI, r#"sig1=("content-digest" "content-digest";req)"#, &[])]
    #[case::extension_parameter_unread(SI, r#"sig1=("@method");x=1"#, &[])]
    #[case::input_as_string(SI, r#"sig1="@method""#, &["signature_input_member_invalid"])]
    #[case::input_bare(SI, "sig1", &["signature_input_member_invalid"])]
    #[case::input_token_item(SI, r#"sig1=("@method" date)"#, &["signature_input_member_invalid"])]
    #[case::accept_as_string(AS, r#"sig1="@method""#, &["accept_signature_member_invalid"])]
    #[case::signature_as_string(SIG, r#"sig1="P0wLUsz=""#, &["signature_member_invalid"])]
    #[case::signature_bare(SIG, "sig1", &["signature_member_invalid"])]
    #[case::created_string(SI, r#"sig1=("@method");created="1618884475""#, &["signature_parameter_invalid"])]
    #[case::created_bare_in_input(SI, r#"sig1=("@method");created"#, &["signature_parameter_invalid"])]
    #[case::keyid_token(SI, r#"sig1=("@method");keyid=test"#, &["signature_parameter_invalid"])]
    #[case::accept_created_string(AS, r#"sig1=("@method");created="1""#, &["signature_parameter_invalid"])]
    #[case::component_twice(SI, r#"sig1=("@method" "date" "date")"#, &["signature_component_duplicated"])]
    #[case::component_uppercase(SI, r#"sig1=("@method" "Content-Type")"#, &["signature_component_case_invalid"])]
    #[case::derived_uppercase_unread(SI, r#"sig1=("@Method")"#, &[])]
    #[case::signature_params_listed(SI, r#"sig1=("@method" "@signature-params")"#, &["signature_params_component_forbidden"])]
    #[case::signature_params_requested(AS, r#"sig1=("@signature-params")"#, &["signature_params_component_forbidden"])]
    fn each_member_is_read_against_its_types(
        #[case] field: &str,
        #[case] value: &str,
        #[case] ids: &[&str],
    ) {
        let found: Vec<_> = run(field, value).into_iter().map(|v| v.violation).collect();
        assert_eq!(found, ids, "{field}: {value}");
    }

    /// A field that does not parse as a Dictionary is `structured_headers_valid`'s.
    #[rstest]
    #[case(SI, r#"sig1=("@method""#)]
    #[case(SIG, "sig1=:abc")]
    #[case(AS, "sig1=(")]
    fn a_field_that_does_not_parse_is_not_read(#[case] field: &str, #[case] value: &str) {
        assert!(run(field, value).is_empty(), "{value}");
    }

    /// A field in the trailer section is read on its own, as its sender's.
    #[test]
    fn a_trailer_section_is_read_on_its_own() {
        let mut tx = crate::test_helpers::make_test_transaction_with_response(200, &[]);
        tx.response.as_mut().expect("a response").trailers = Some(
            crate::test_helpers::make_headers_from_pairs(&[(SIG, r#"sig1="abc""#)]),
        );
        let found = crate::test_helpers::run_rule_all(
            &MessageSignatureFieldsValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_shipped_config(&MessageSignatureFieldsValid),
        );
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].violation, "signature_member_invalid");
    }

    /// The published examples, under the configuration that ships beside them.
    #[test]
    fn published_examples_are_judged_the_way_they_are_labelled() {
        use crate::rules::Compliance;
        for ex in MessageSignatureFieldsValid.examples() {
            let mut tx = crate::test_helpers::make_test_transaction();
            let pairs: Vec<(String, String)> = ex
                .snippet
                .lines()
                .skip(1)
                .filter_map(|l| l.split_once(": "))
                .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
                .collect();
            tx.request.headers = crate::test_helpers::make_headers_from_pairs(
                &pairs
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect::<Vec<_>>(),
            );
            let found = crate::test_helpers::run_rule_all(
                &MessageSignatureFieldsValid,
                &tx,
                &crate::transaction_history::TransactionHistory::empty(),
                &crate::test_helpers::make_shipped_config(&MessageSignatureFieldsValid),
            );
            match ex.compliance {
                Compliance::Compliant => assert!(found.is_empty(), "{}: {found:?}", ex.snippet),
                Compliance::NonCompliant => assert!(!found.is_empty(), "{}", ex.snippet),
            }
        }
    }

    /// A covered digest field with a Deprecated key is signed for its
    /// authenticity with a weak hash; an Active key, an uncovered field, and
    /// a covered field with no weak key are not reported.
    #[rstest]
    #[case(
        r#"sig1=("@method" "content-digest");created=1"#,
        "content-digest",
        "md5=:YWJj:",
        true
    )]
    #[case(
        r#"sig1=("repr-digest");created=1"#,
        "repr-digest",
        "sha=:YWJj:, sha-256=:YWJj:",
        true
    )]
    #[case(
        r#"sig1=("content-digest");created=1"#,
        "content-digest",
        "sha-256=:YWJj:",
        false
    )]
    #[case(r#"sig1=("@method");created=1"#, "content-digest", "md5=:YWJj:", false)]
    #[case(
        r#"sig1=("content-digest");created=1"#,
        "repr-digest",
        "md5=:YWJj:",
        false
    )]
    fn a_signed_digest_names_no_deprecated_algorithm(
        #[case] input: &str,
        #[case] field: &str,
        #[case] digest: &str,
        #[case] reported: bool,
    ) {
        let mut tx = crate::test_helpers::make_test_transaction();
        tx.request.headers = crate::test_helpers::make_headers_from_pairs(&[
            ("signature-input", input),
            ("signature", "sig1=:YWJj:"),
            (field, digest),
        ]);
        let found = crate::test_helpers::run_rule_all(
            &MessageSignatureFieldsValid,
            &tx,
            &crate::transaction_history::TransactionHistory::empty(),
            &crate::test_helpers::make_test_config_with_enabled_rules(&[
                "message_signature_fields_valid",
            ]),
        );
        let hits: Vec<&Violation> = found
            .iter()
            .filter(|v| v.violation == "digest_algorithm_forbidden")
            .collect();
        assert_eq!(!hits.is_empty(), reported, "{input} / {digest}: {found:?}");
        if reported {
            assert!(
                hits[0].message.contains("listed as Deprecated")
                    || hits[0].message.contains("as Deprecated"),
                "{}",
                hits[0].message
            );
        }
    }
}
