<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Sec Fetch Dest Value Valid

## Description

Validate the `Sec-Fetch-Dest` request header follows the Fetch Metadata specification: the header value must be a token matching one of the recognized request destinations (e.g., `image`, `document`, `script`, `worker`, `empty`, etc.): Fetch's list, and `speculationrules`, the destination HTML gives the request that fetches a `Speculation-Rules` header's rules. The match is exact — destinations are lowercase tokens and structured-field tokens carry no case folding, so `Image` is not a valid value. Token syntax is enforced. Multiple header fields are treated as a violation.

## Violations

- [field_line_duplicated](../violations/field_line_duplicated.md) — A field is written on more lines than its definition allows
- [sec_fetch_dest_value_invalid](../violations/sec_fetch_dest_value_invalid.md) — Sec-Fetch-Dest names no request destination Fetch defines
- [sec_fetch_value_empty](../violations/sec_fetch_value_empty.md) — A Sec-Fetch-* field is written with no value on it
- [sec_fetch_value_malformed](../violations/sec_fetch_value_malformed.md) — A Sec-Fetch-* value is no Structured Field token
- [structured_field_inner_list_malformed](../violations/structured_field_inner_list_malformed.md) — Structured field Inner List has no closing parenthesis
- [structured_field_key_malformed](../violations/structured_field_key_malformed.md) — Structured field key is not a key production
- [structured_field_member_empty](../violations/structured_field_member_empty.md) — Structured field writes a separator with nothing after it to separate
- [structured_field_parameter_duplicated](../violations/structured_field_parameter_duplicated.md) — Structured field gives one parameter key more than once on a member
- [structured_field_value_empty](../violations/structured_field_value_empty.md) — Structured field writes a value slot with nothing in it
- [structured_field_value_malformed](../violations/structured_field_value_malformed.md) — Structured field value is none of the bare item types

## Specifications

- [Fetch Metadata §2.1](https://www.w3.org/TR/fetch-metadata/#sec-fetch-dest-header): Fetch Metadata (W3C) — `Sec-Fetch-Dest`: an sf-token whose valid values are Fetch's request destinations
- [RFC 9651 §4.2.3.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.2): Parsing Parameters — a key the parameters already hold has its value overwritten by the later one
- [RFC 9110 §5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3): Field Order — a sender MUST NOT write multiple field lines of one name, in the headers or the trailers, unless at least one alternative of the field's definition allows the lines to be recombined as a comma-separated list
- [RFC 9651 §4.2.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.2): Parsing a Dictionary: a member is a key and, optionally, an `=` and a value — a bare key carries the Boolean true rather than being a member without one — and the loop fails on a comma with nothing after it
- [RFC 9651 §4.2.3.3](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.3): Parsing a Key: a `key` opens with `lcalpha` or `*` and continues with `lcalpha`, DIGIT, `_`, `-`, `.` or `*` — the production every Dictionary member name and every parameter name is written in, and the one an uppercase letter fails
- [RFC 9651 §4.2.3.1](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.1): Parsing a Bare Item — seven types chosen by the value's first character, and a single step for a value that is none of them
- [RFC 9651 §4.2.1.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.1.2): Parsing an Inner List — space-separated Items between a `(` and a `)`, and the failure when the closing parenthesis never arrives

## Configuration

```toml
[rules.sec_fetch_dest_value_valid]
enabled = true
```

## Examples

### ✅ Good

```http
GET /image.png HTTP/1.1
Host: example.com
Sec-Fetch-Dest: image
```

```http
GET /script.js HTTP/1.1
Host: example.com
Sec-Fetch-Dest: script
```

### ❌ Bad destination tokens are lowercase; the match is exact

```http
GET /script.js HTTP/1.1
Host: example.com
Sec-Fetch-Dest: Script
```

### ❌ Bad

```http
GET /something HTTP/1.1
Host: example.com
Sec-Fetch-Dest: invalid-dest
```

### ❌ Bad a Structured Field token begins with a letter or `*`, so this is no token at all

```http
GET /img HTTP/1.1
Host: example.com
Sec-Fetch-Dest: -image
```

### ❌ Bad

```http
GET /img HTTP/1.1
Host: example.com
Sec-Fetch-Dest: image
Sec-Fetch-Dest: script
```
