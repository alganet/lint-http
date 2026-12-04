<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Header Field Names Token Valid

## Description

This rule validates that **field names** conform to the `token` grammar. Field names containing control characters, spaces, or other separator characters are invalid and can indicate protocol violations or injection attempts.

The rule flags field names that contain characters outside the allowed `tchar` set (letters, digits, and the following characters: ``! # $ % & ' * + - . ^ _ ` | ~``). One grammar governs every field section, so the request and response header sections are checked and so are their trailer sections when the message framing carried one.

No message the proxy reads delivers such a name today. An HTTP/1.1 field name that is not a `token` is rejected by the message parser, and the HTTP/2 and HTTP/3 decoders the proxy is built on refuse one too, as RFC 9113 §8.2.1 asks a recipient to: the HTTP/2 decoder treats the refusal as an error of the whole connection, so the client or origin that sent the name sees the connection close, every stream on it with it. The rule reads every name a field section holds, so it would report one a capture or a later decoder carried.

## Violations

- [token_character_forbidden](../violations/token_character_forbidden.md) — Token holds a character outside tchar
- [token_whitespace_or_control_forbidden](../violations/token_whitespace_or_control_forbidden.md) — Token holds whitespace or a control character

## Specifications

- [RFC 9110 §5.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.1): Field Names (field-name = token)
- [RFC 9110 §5.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2): Tokens — `token = 1*tchar`, and the fifteen punctuation marks besides the digits and letters that `tchar` admits
- [RFC 9110 §6.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-6.5): Trailer Fields
- [RFC 9113 §8.2.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.1): Field Validity (HTTP/2 recipients validate names against §5.1)
- [RFC 9114 §4.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2): HTTP Fields (HTTP/3 defers field-name properties to §5.1)

## Configuration

```toml
[rules.header_field_names_token_valid]
enabled = true
```

## Examples

### ✅ Good

```http
Host: example.com
Content-Type: text/plain
X-Custom-Header: v
```
