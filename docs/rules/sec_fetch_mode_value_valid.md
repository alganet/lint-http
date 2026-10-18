<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Sec Fetch Mode Value Valid

## Description

Requests that include the `Sec-Fetch-Mode` request header must carry a request mode: Fetch Metadata sets the field to the request's mode, and Fetch defines six — `cors`, `no-cors`, `same-origin`, `navigate`, `websocket` and `webtransport` (Fetch Metadata's own list, which it says the valid values "include", stops at the fifth). This rule validates the header token syntax and that the value is exactly one of the accepted identifiers — modes are lowercase tokens and structured-field tokens carry no case folding, so `CORS` is not a valid value. Multiple header fields (repeated `Sec-Fetch-Mode`) are treated as a violation (possible header injection) and will be flagged.

## Violations

- [field_line_duplicated](../violations/field_line_duplicated.md) — A field is written on more lines than its definition allows
- [sec_fetch_mode_value_invalid](../violations/sec_fetch_mode_value_invalid.md) — Sec-Fetch-Mode names no request mode the document defines
- [sec_fetch_value_empty](../violations/sec_fetch_value_empty.md) — A Sec-Fetch-* field is written with no value on it
- [sec_fetch_value_malformed](../violations/sec_fetch_value_malformed.md) — A Sec-Fetch-* value is no Structured Field token
- [structured_field_inner_list_malformed](../violations/structured_field_inner_list_malformed.md) — Structured field Inner List has no closing parenthesis
- [structured_field_key_malformed](../violations/structured_field_key_malformed.md) — Structured field key is not a key production
- [structured_field_member_empty](../violations/structured_field_member_empty.md) — Structured field writes a separator with nothing after it to separate
- [structured_field_value_empty](../violations/structured_field_value_empty.md) — Structured field writes a value slot with nothing in it
- [structured_field_value_malformed](../violations/structured_field_value_malformed.md) — Structured field value is none of the bare item types

## Specifications

- [Fetch Metadata §2.2](https://www.w3.org/TR/fetch-metadata/#sec-fetch-mode-header): Fetch Metadata (W3C) — `Sec-Fetch-Mode`: an sf-token whose valid values are the five request modes
- [RFC 9110 §5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3): Field Order — a sender MUST NOT write multiple field lines of one name, in the headers or the trailers, unless at least one alternative of the field's definition allows the lines to be recombined as a comma-separated list
- [RFC 9651 §4.2.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.2): Parsing a Dictionary: a member is a key and, optionally, an `=` and a value — a bare key carries the Boolean true rather than being a member without one — and the loop fails on a comma with nothing after it
- [RFC 9651 §4.2.3.3](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.3): Parsing a Key: a `key` opens with `lcalpha` or `*` and continues with `lcalpha`, DIGIT, `_`, `-`, `.` or `*` — the production every Dictionary member name and every parameter name is written in, and the one an uppercase letter fails
- [RFC 9651 §4.2.3.1](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.1): Parsing a Bare Item — seven types chosen by the value's first character, and a single step for a value that is none of them
- [RFC 9651 §4.2.1.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.1.2): Parsing an Inner List — space-separated Items between a `(` and a `)`, and the failure when the closing parenthesis never arrives

## Configuration

```toml
[rules.sec_fetch_mode_value_valid]
enabled = true
```

## Examples

### ✅ Good

```http
Sec-Fetch-Mode: cors
```

```http
Sec-Fetch-Mode: navigate
```

### ❌ Bad

```http
Sec-Fetch-Mode: invalid
```

```http
Sec-Fetch-Mode:
```
