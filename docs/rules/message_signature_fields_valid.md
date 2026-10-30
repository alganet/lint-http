<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# HTTP Message Signature Fields Typed

## Description

Reads the members of `Signature-Input`, `Signature` and `Accept-Signature` against the types RFC 9421 gives them, in the header section and in the trailer section, each on its own.

**The members.** `Signature-Input` (§4.1) and `Accept-Signature` (§5.1) carry a signature's covered components, which §2.3 serializes "as an ordered Inner List of String values"; `Signature` (§4.2) carries a Byte Sequence. A member of another type — a component list written as one String, a signature written as base64 in a String or a Token, a bare label — is reported.

**The parameters.** §2.3 types each signature parameter: `created` and `expires` Integers, `nonce`, `alg`, `keyid` and `tag` Strings. In an `Accept-Signature`, §5.1 has `created` and `expires` carry no value, so there the bare parameter and an Integer are both read as asking, and only a third type is reported. A parameter a registry adds is not judged.

**The covered components.** §2.3 has `@signature-params` never be one, §2 has each component identifier "occur only once" in a list, an identifier being its name with its parameters, and §2.1 has a field named as a component be lowercased; all three are MUSTs and are reported at `error`. A derived component (`@method`) is not a field name and is not read for its case.

**What this rule does not decide.** Whether a field parses as a Dictionary is `structured_headers_valid`'s finding, and a field that does not parse is not read here. Whether a signature verifies, whether `Signature-Input` and `Signature` name the same labels, and whether the components exist in the message are not read: each needs the key, or the signature base.

## Violations

- [accept_signature_member_invalid](../violations/accept_signature_member_invalid.md) — An Accept-Signature member is not an Inner List of Strings
- [digest_algorithm_forbidden](../violations/digest_algorithm_forbidden.md) — A digest field a message signature covers names a Deprecated algorithm
- [signature_component_case_invalid](../violations/signature_component_case_invalid.md) — A field is named as a covered component in upper case
- [signature_component_duplicated](../violations/signature_component_duplicated.md) — A list of covered components names one component twice
- [signature_input_member_invalid](../violations/signature_input_member_invalid.md) — A Signature-Input member is not an Inner List of Strings
- [signature_member_invalid](../violations/signature_member_invalid.md) — A Signature member is not a Byte Sequence
- [signature_parameter_invalid](../violations/signature_parameter_invalid.md) — A signature parameter is written in a type RFC 9421 does not give it
- [signature_params_component_forbidden](../violations/signature_params_component_forbidden.md) — A list of covered components names @signature-params

## Specifications

- [RFC 9421 §2](https://www.rfc-editor.org/rfc/rfc9421.html#section-2): HTTP Message Components — a component identifier is a component name and its parameters, and within a single list of covered components each MUST occur only once
- [RFC 9421 §2.1](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.1): HTTP Fields — the component name for a field is its field name lowercased, which implementations MUST use
- [RFC 9421 §2.3](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.3): Signature Parameters — the covered components serialized as an ordered Inner List of String values, with created and expires Integers and nonce, alg, keyid and tag Strings
- [RFC 9421 §4.1](https://www.rfc-editor.org/rfc/rfc9421.html#section-4.1): The Signature-Input HTTP Field — a Dictionary whose member values are the covered components serialized as an Inner List, with the signature parameters
- [RFC 9421 §4.2](https://www.rfc-editor.org/rfc/rfc9421.html#section-4.2): The Signature HTTP Field — a Dictionary whose member values are Byte Sequences holding the signature values
- [RFC 9421 §5.1](https://www.rfc-editor.org/rfc/rfc9421.html#section-5.1): The Accept-Signature Field — a Dictionary whose member values are the requested covered components, serialized as Section 2.3 serializes them
- [RFC 9530 §5](https://www.rfc-editor.org/rfc/rfc9530.html#section-5): Hash Algorithm Considerations and Registration: the "Hash Algorithms for HTTP Digest Fields" registry, keyed by the Dictionary key the four fields write, and the recommendation to use its `Active` algorithms

## Configuration

```toml
[rules.message_signature_fields_valid]
enabled = true
```

## Examples

### ✅ Good

```http
POST /foo HTTP/1.1
Signature-Input: sig1=("@method" "@authority" "content-digest");created=1618884475;keyid="test-key-rsa-pss"
Signature: sig1=:P0wLUszWQjoi54udOtydf9IWTfNhy+r53jGFj9XZuP4=:
```

### ❌ Bad a creation time written as a String, and a field name in upper case

```http
POST /foo HTTP/1.1
Signature-Input: sig1=("@method" "Content-Digest");created="1618884475"
```

### ❌ Bad a signature written as base64 in a String, where § 4.2 has a Byte Sequence

```http
POST /foo HTTP/1.1
Signature: sig1="P0wLUszWQjoi54udOtydf9IWTfNhy+r53jGFj9XZuP4="
```

### ❌ Bad the covered components written as one String, where § 4.1 has an Inner List

```http
POST /foo HTTP/1.1
Signature-Input: sig1="@method @authority";created=1618884475
```

### ❌ Bad one component named twice in a list of covered components

```http
POST /foo HTTP/1.1
Signature-Input: sig1=("@method" "date" "date");created=1618884475
```

### ❌ Bad the signature parameters listed as a covered component

```http
POST /foo HTTP/1.1
Signature-Input: sig1=("@method" "@signature-params");created=1618884475
```

### ❌ Bad a request for a signature whose components are one String

```http
POST /foo HTTP/1.1
Accept-Signature: sig1="@method"
```

### ❌ Bad a signature covering a digest made with a Deprecated algorithm

```http
POST /foo HTTP/1.1
Content-Digest: md5=:YWJj:
Signature-Input: sig1=("content-digest");created=1618884475
Signature: sig1=:YWJj:
```
