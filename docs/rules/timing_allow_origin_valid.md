<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Message Timing-Allow-Origin Header Validity

## Description

Validate the `Timing-Allow-Origin` response header values. The header's value
must be `*` (wildcard), the lowercase literal `null` (the grammar's `%s"null"`
is case-sensitive), or one or more serialized origins (`scheme://host[:port]`).
Multiple header fields are allowed and their values are combined using HTTP
list semantics, so the rule reads the combined value as one list. It reports a
value naming no member at all (an empty value, or nothing but commas), an
empty list element anywhere in it (a leading, doubled or trailing comma on any
line; an empty line beside a full one is a list of no origins, and the comma
between them is the recipient's), and every member that is not a serialized
origin.

**A member that is an origin and that no request origin's serialization equals** is `timing_allow_origin_conflicting`. Fetch's TAO check compares each member with `*` and then with the requesting origin's serialization, byte for byte, and serializing lowercases the scheme and host and leaves a default port out: `HTTPS://A.EXAMPLE` and `https://a.example:443` name `https://a.example` and never equal it, and `https://*.example.com` equals only an origin whose host is literally `*.example.com`. A document on the origin the member meant gets an opaque entry, its timing attributes zero.

## Violations

- [list_member_empty](../violations/list_member_empty.md) — List holds an empty element
- [list_member_missing](../violations/list_member_missing.md) — List with a one-element floor holds no element
- [origin_malformed](../violations/origin_malformed.md) — An Origin derives from neither null nor a serialized origin
- [origin_path_forbidden](../violations/origin_path_forbidden.md) — An Origin names a path the production has no component for
- [origin_port_invalid](../violations/origin_port_invalid.md) — A serialized origin names a port no URL has
- [timing_allow_origin_conflicting](../violations/timing_allow_origin_conflicting.md) — A Timing-Allow-Origin member is an origin no request origin's serialization equals
- [uri_character_forbidden](../violations/uri_character_forbidden.md) — Value holds a character no URI is written with
- [uri_scheme_character_forbidden](../violations/uri_scheme_character_forbidden.md) — URI scheme holds a character outside letters, digits, '+', '-' and '.'
- [uri_scheme_empty](../violations/uri_scheme_empty.md) — URI scheme is empty
- [uri_scheme_leading_letter_missing](../violations/uri_scheme_leading_letter_missing.md) — URI scheme does not begin with a letter

## Specifications

- [Resource Timing §3.6.2](https://www.w3.org/TR/resource-timing/#sec-timing-allow-origin): `Timing-Allow-Origin` response header and its ABNF
- [Fetch §3.2](https://fetch.spec.whatwg.org/#origin-header): The `Origin` request header — where a fetch originates from, sent for CORS fetches and for any request whose method is neither GET nor HEAD; its value is `origin-or-null`, one `serialized-origin` or the case-sensitive `null`, which supplants RFC 6454's `origin-list-or-null`
- [RFC 6454 §7.1](https://www.rfc-editor.org/rfc/rfc6454.html#section-7.1): Origin header field syntax — `origin-list-or-null` is the literal `null` or a list of `serialized-origin`, and a `serialized-origin` is a scheme, `://`, a host and an optional port, with no path component
- [URL §4.1](https://url.spec.whatwg.org/#url-representation): URL representation — a URL's port is null or a 16-bit unsigned integer, which bounds the digits a serialized origin's port may hold
- [RFC 9110 §5.6.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.1): The list construct — `1#element => element *( OWS "," OWS element )`, and the sender's MUST NOT against an empty element
- [RFC 9110 §5.6.1.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.2): The values a `1#element` production does not generate — the empty value among them — beside the recipient's instruction to ignore empty elements
- [RFC 3986 §3.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.1): Scheme — `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`, the name before the first colon
- [RFC 3986 §2](https://www.rfc-editor.org/rfc/rfc3986.html#section-2): Characters — the limited set a URI is composed from, every other octet being percent-encoded before the reference is formed
- [Fetch §4.11](https://fetch.spec.whatwg.org/#concept-tao-check): TAO check — success when the field's values contain `*` or the result of serializing the request origin
- [Resource Timing §3.6.1](https://www.w3.org/TR/resource-timing/#sec-cross-origin-resources): a cross-origin resource failing the timing allow check is an opaque entry, its timing attributes zero

## Configuration

```toml
[rules.timing_allow_origin_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Timing-Allow-Origin: *
```

```http
HTTP/1.1 200 OK
Timing-Allow-Origin: https://example.com
```

```http
HTTP/1.1 200 OK
Timing-Allow-Origin: https://a, https://b
```

### ❌ Bad

```http
HTTP/1.1 200 OK
Timing-Allow-Origin: https:///foo
```

### ❌ Bad `null` is case-sensitive

```http
HTTP/1.1 200 OK
Timing-Allow-Origin: NULL
```

### ❌ Bad the check compares the serialization, which is lowercase

```http
HTTP/1.1 200 OK
Timing-Allow-Origin: https://Example.com
```

### ❌ Bad a port is a 16-bit integer

```http
HTTP/1.1 200 OK
Timing-Allow-Origin: https://example.com:99999
```

### ❌ Bad members are separated by commas, not spaces

```http
HTTP/1.1 200 OK
Timing-Allow-Origin: https://a.example https://b.example
```

### ❌ Bad

```http
HTTP/1.1 200 OK
Timing-Allow-Origin: 
```

```http
HTTP/1.1 200 OK
Timing-Allow-Origin: 	
```

### ❌ Bad A trailing comma is an empty member

```http
HTTP/1.1 200 OK
Timing-Allow-Origin: https://a.example, 
```

### ❌ Bad A lone comma names no origin

```http
HTTP/1.1 200 OK
Timing-Allow-Origin: ,
```
