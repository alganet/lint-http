<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Sec-CH-UA Fields Are Their Types

## Description

Reads the User-Agent Client Hints request fields for the structures and types the WICG draft gives them, each "a Structured Header whose value MUST be" one. `Sec-CH-UA-Mobile` and `Sec-CH-UA-WoW64` are Booleans (`?0`, `?1`); `Sec-CH-UA-Arch`, `-Bitness`, `-Full-Version`, `-Model`, `-Platform` and `-Platform-Version` are Strings; and `Sec-CH-UA` is a List whose items MUST be Strings, each a brand with its `v` parameter. A value of another type — `Sec-CH-UA-Mobile: 1`, `Sec-CH-UA-Platform: Linux`, a brand written as a Token — is reported once per field or member, naming the type it is and the one it should be.

**Each field is parsed first.** No registry lists these fields, so `structured_headers_valid` does not read them, and a field that does not parse as its structure — `Sec-CH-UA: (`, `Sec-CH-UA: "Chromium";v=` — is reported here, through the Structured Fields entries, joined across its lines as RFC 9651 §4.2 has a parser join it. The draft's lists are `Sec-CH-UA`, `-Full-Version-List` and `-Form-Factors`; the rest are Items.

**What this rule does not decide.** `Sec-CH-UA-Full-Version-List` and `Sec-CH-UA-Form-Factors` are Lists whose items no sentence types, so their members' types are not read; `Sec-CH-UA-Form-Factors`' values are read for the lexical order §3.4 requires of them, compared case-sensitively; nor is the `v` parameter, which the draft asks for with a SHOULD, nor which platform or brand is named.

## Violations

- [sec_ch_ua_form_factors_order_invalid](../violations/sec_ch_ua_form_factors_order_invalid.md) — Sec-CH-UA-Form-Factors values are not in lexical order
- [sec_ch_ua_value_invalid](../violations/sec_ch_ua_value_invalid.md) — A Sec-CH-UA field is written in a type the draft does not give it
- [structured_field_inner_list_malformed](../violations/structured_field_inner_list_malformed.md) — Structured field Inner List has no closing parenthesis
- [structured_field_key_malformed](../violations/structured_field_key_malformed.md) — Structured field key is not a key production
- [structured_field_member_empty](../violations/structured_field_member_empty.md) — Structured field writes a separator with nothing after it to separate
- [structured_field_value_empty](../violations/structured_field_value_empty.md) — Structured field writes a value slot with nothing in it
- [structured_field_value_malformed](../violations/structured_field_value_malformed.md) — Structured field value is none of the bare item types

## Specifications

- [UA Client Hints §3](https://wicg.github.io/ua-client-hints/#http-ua-hints): User Agent Hints — each Sec-CH-UA request field is a Structured Header whose value MUST be a list, a string or a boolean, and Sec-CH-UA's list items MUST be strings
- [RFC 9651 §4.2.1.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.1.2): Parsing an Inner List — space-separated Items between a `(` and a `)`, and the failure when the closing parenthesis never arrives
- [RFC 9651 §4.2.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.2): Parsing a Dictionary: a member is a key and, optionally, an `=` and a value — a bare key carries the Boolean true rather than being a member without one — and the loop fails on a comma with nothing after it
- [RFC 9651 §4.2.3.1](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.1): Parsing a Bare Item — seven types chosen by the value's first character, and a single step for a value that is none of them
- [RFC 9651 §4.2.3.3](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.3): Parsing a Key: a `key` opens with `lcalpha` or `*` and continues with `lcalpha`, DIGIT, `_`, `-`, `.` or `*` — the production every Dictionary member name and every parameter name is written in, and the one an uppercase letter fails

## Configuration

```toml
[rules.sec_ch_ua_valid]
enabled = true
```

## Examples

### ✅ Good

```http
GET / HTTP/1.1
Sec-CH-UA: "Chromium";v="130", "Not?A_Brand";v="99"
Sec-CH-UA-Mobile: ?0
Sec-CH-UA-Platform: "Linux"
```

### ❌ Bad the platform written as a Token, where the draft has a String

```http
GET / HTTP/1.1
Sec-CH-UA-Platform: Linux
```

### ❌ Bad form-factors out of lexical order, which the draft fixes against fingerprinting

```http
GET / HTTP/1.1
Sec-CH-UA-Form-Factors: "XR", "Desktop"
```

### ❌ Bad a brand written as a Token, where each Sec-CH-UA item is a String

```http
GET / HTTP/1.1
Sec-CH-UA: Chromium;v="130"
```
