<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Basic Auth Base64 Valid

## Description

Validate that `Basic` credentials are syntactically valid Base64-encoded `user-id:password` octet sequences as defined by RFC 7617, in either field that carries them: RFC 7617 §2 prints `Proxy-Authorization: Basic ...` beside the `Authorization` spelling of the same value, so the two are one reading and the finding names which field it read. The rule ensures the credentials decode successfully, include the required `:` separator, and that neither the user-id nor the password contains control characters.

## Violations

- [base64_character_forbidden](../violations/base64_character_forbidden.md) — Value holds an octet outside the base64 alphabet
- [base64_pad_bits_invalid](../violations/base64_pad_bits_invalid.md) — Final base64 symbol carries bits a conforming encoder zeroes
- [base64_quantum_malformed](../violations/base64_quantum_malformed.md) — Value is not a whole number of base64 groups
- [basic_credentials_control_character_forbidden](../violations/basic_credentials_control_character_forbidden.md) — Basic credentials hold a control character
- [basic_credentials_separator_missing](../violations/basic_credentials_separator_missing.md) — Basic credentials hold no ':' separator
- [credentials_missing](../violations/credentials_missing.md) — Credentials are absent after the scheme

## Specifications

- [RFC 7617 §2](https://www.rfc-editor.org/rfc/rfc7617.html#section-2): The 'Basic' Authentication Scheme — a challenge's REQUIRED realm, and `user-pass = userid ":" password`, base64-encoded, with control characters forbidden in either half
- [RFC 4648 §4](https://www.rfc-editor.org/rfc/rfc4648.html#section-4): Base 64 Encoding — the 24-bit group written as four characters, and the padding that completes a final group of fewer bits
- [RFC 4648 §3.3](https://www.rfc-editor.org/rfc/rfc4648.html#section-3.3): Interpretation of non-alphabet characters — a MUST to reject data outside the base alphabet, unless the referring specification says otherwise
- [RFC 4648 §3.5](https://www.rfc-editor.org/rfc/rfc4648.html#section-3.5): Canonical encoding — the discarded bits of a final symbol MUST be zero in what an encoder writes, and a decoder MAY reject an encoding where they are not
- [RFC 9110 §11.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-11.6.2): Authorization — the field's value *consists of* credentials, which is stricter than § 11.4's optional second half

## Configuration

```toml
[rules.basic_auth_base64_valid]
enabled = true
```

## Examples

### ✅ Good

```http
GET /protected HTTP/1.1
Host: example.com
Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==
```

### ❌ Bad

```http
GET /protected HTTP/1.1
Host: example.com
Authorization: Basic not-base64
```

```http
GET /protected HTTP/1.1
Host: example.com
Authorization: Basic YWJj
```

### ❌ Bad (the same credential in the field RFC 7617 §2 prints it in for a proxy)

```http
GET /protected HTTP/1.1
Host: example.com
Proxy-Authorization: Basic YWJj
```
