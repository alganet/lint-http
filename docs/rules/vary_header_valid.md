<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Vary Header Valid

## Description

Validate the `Vary` response header against its grammar `Vary = #( "*" / field-name )` (RFC 9110 §12.5.5). This rule enforces that:

- Each field-name conforms to the `token` grammar (RFC `tchar`).
- The list contains no empty elements (a stray, leading, or trailing comma).

It also reports, at `info`, a field-name the IANA HTTP Field Name Registry records as `deprecated` or `obsoleted` (RFC 9110 §16.3.1), such as `Accept-Charset` or `Cookie2`: the member is legal, and it says the response was selected by reading a field the registry has retired. The registry is read from the snapshot `just genregistries` writes, not from a list in this rule.

Because `Vary` is a comma-separated (`#`) list, an entirely empty value is a legal zero-element list and is not flagged. The wildcard `*` is an ordinary list member: under RFC 9110 it may appear alongside field-names, so the combination is not reported (RFC 7231's `"*" / 1#field-name` exclusivity no longer applies).

## Violations

- [list_member_empty](../violations/list_member_empty.md) — List holds an empty element
- [token_character_forbidden](../violations/token_character_forbidden.md) — Token holds a character outside tchar
- [token_whitespace_or_control_forbidden](../violations/token_whitespace_or_control_forbidden.md) — Token holds whitespace or a control character
- [vary_field_obsolete](../violations/vary_field_obsolete.md) — Vary names a field the registry has retired

## Specifications

- [RFC 9110 §12.5.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.5): Vary = #( "*" / field-name ) — a comma-separated list; "*" is an ordinary member (RFC 7231's "*"-or-a-list form is obsolete). Not checked: the same section's "A proxy MUST NOT generate \"*\"", since a forwarded "*" is indistinguishable from a generated one in an observed response
- [RFC 9110 §5.6.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.1): The list construct — `1#element => element *( OWS "," OWS element )`, and the sender's MUST NOT against an empty element
- [RFC 9110 §5.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2): Tokens — `token = 1*tchar`, and the fifteen punctuation marks besides the digits and letters that `tchar` admits
- [RFC 9110 §16.3.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-16.3.1): Field Name Registry — every registration carries a status, "permanent", "provisional", "deprecated" or "obsoleted"; the last two are the registry saying a field is retired

## Configuration

```toml
[rules.vary_header_valid]
enabled = true
```

## Examples

### ✅ Good

```http
Vary: Accept-Encoding
Vary: User-Agent
```

```http
Vary: Accept-Encoding, User-Agent
```

```http
Vary: *
```

### ✅ Good — '*' may accompany field-names under RFC 9110

```http
Vary: *, Accept-Encoding
```

### ❌ Bad

```http
Vary: x@bad                # invalid token characters in field-name
Vary: Accept-Encoding,     # empty element (trailing comma) is invalid
```

### ❌ Bad — a field the registry has retired

```http
Vary: Accept-Encoding, Accept-Charset    # Accept-Charset is deprecated
```
