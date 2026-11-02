<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Http2 Field Values Valid

## Description

Reports an HTTP/2 field value that starts or ends with a space or a tab. RFC 9113 §8.2.1: "A field value MUST NOT start or end with an ASCII whitespace character (ASCII SP or HTAB, 0x20 or 0x09)", and a message that does is malformed, which §8.1.1 has an intermediary refuse to forward. Every field line of the request and the response is read, trailers included, each section against the version it arrived on.

HTTP/1.1 is not read: its parser removes the optional whitespace around a value, so none reaches a field value. HTTP/3 is not read either: RFC 9114 has no sentence of its own about whitespace at a value's ends. The characters HTTP/2 refuses everywhere in a value (NUL, CR, LF) never reach a rule, since a capture holding one cannot be read.

## Violations

- [field_value_whitespace_forbidden](../violations/field_value_whitespace_forbidden.md) — An HTTP/2 field value starts or ends with whitespace

## Specifications

- [RFC 9113 §8.2.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.1): Field Validity — a field value MUST NOT start or end with SP or HTAB, and a message that does is malformed

## Configuration

```toml
[rules.http2_field_values_valid]
enabled = true
```

## Examples

### ✅ Good (the value written without whitespace at its ends)

```http
HTTP/2 200
cache-control: public, max-age=14400
```

### ❌ Bad (the value ends in a tab)

```http
HTTP/2 200
cache-control: public, max-age=14400	
```
