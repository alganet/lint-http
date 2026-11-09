<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Access-Control-Allow-Origin Syntax

## Description

This rule checks that the `Access-Control-Allow-Origin` response header is syntactically valid: it must be a single value and that value must be either `*`, `null`, or a valid serialized-origin (scheme://host[:port]).

The field has no list form, so a comma-separated value is not a broken list — it is a value the CORS check's byte comparison matches against no origin at all, which is what a bare host such as `example.com` is too. Both are reported as the same defect, and the message names the shape that arrived.

A line written with nothing on it is reported separately: that sender meant to state an origin and stated none. Repeated field lines are the field-order defect twenty other fields report.

**A spelling no user agent serializes.** A value that is a serialized origin by the grammar and that RFC 6454's serializer writes another way -- a capital in the scheme or the host, or a default port written out (`https://A.EXAMPLE`, `https://a.example:443`) -- equals no request's origin, since the CORS check compares the field with the request origin's serialization byte for byte. It is `access_control_allow_origin_conflicting`, naming the origin it spells and how to write it; beside an `Origin` that serializes to that origin it is `origin_matching_for_cors`'s question, which names the origin that asked and declines where the check does not read the response. A `*` inside the host (`https://*.example.com`) serializes to itself and is the same entry, saying it matches only an origin whose host is literally `*.example.com`: the wildcard is the entire value or nothing.

**`null`.** It is grammatical, and it names no single origin: every opaque origin, a sandboxed document's or a `data:` document's, serializes to it, and any site can create one. MDN says the value should be avoided. It is reported as `access_control_allow_origin_null_invalid`, saying whom the response is shared with: every such document where the value answers a real origin, whoever framed one where it echoes `Origin: null`, and with the user's cookies where `Access-Control-Allow-Credentials` is `true`.

## Violations

- [access_control_allow_origin_conflicting](../violations/access_control_allow_origin_conflicting.md) — Access-Control-Allow-Origin is an origin no requesting origin's serialization equals
- [access_control_allow_origin_empty](../violations/access_control_allow_origin_empty.md) — Access-Control-Allow-Origin is written with no value on it
- [access_control_allow_origin_malformed](../violations/access_control_allow_origin_malformed.md) — Access-Control-Allow-Origin states a value that is none of `*`, `null` and a serialized origin
- [access_control_allow_origin_null_invalid](../violations/access_control_allow_origin_null_invalid.md) — Access-Control-Allow-Origin is null, which every opaque origin serializes to
- [field_line_duplicated](../violations/field_line_duplicated.md) — A field is written on more lines than its definition allows
- [origin_port_invalid](../violations/origin_port_invalid.md) — A serialized origin names a port no URL has

## Specifications

- [MDN Access-Control-Allow-Origin](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin): Access-Control-Allow-Origin — its `null` value should be avoided, since sandboxed documents and `data:` or `file:` resources all serialize their origin as `null`, and any origin can create such a document
- [Fetch §3.3.3](https://fetch.spec.whatwg.org/#http-access-control-allow-origin): `Access-Control-Allow-Origin` carries one value: an echoed origin, `null`, or `*`
- [Fetch §3.3.4](https://fetch.spec.whatwg.org/#http-new-header-syntax): `Access-Control-Allow-Origin = origin-or-null / wildcard` — one value, no list form, and `null` case-sensitive through `origin-or-null`
- [Fetch §3.2](https://fetch.spec.whatwg.org/#origin-header): Governing origin syntax: `serialized-origin` ends at its authority, so a path (not even a trailing slash), a query or a fragment all disqualify it; the host inside it is a `reg-name` or a bracketed `IP-literal`, so a character outside those productions or a malformed percent-encoding disqualifies it too; and `origin-or-null`'s `null` is case-sensitive
- [Fetch §4.10](https://fetch.spec.whatwg.org/#concept-cors-check): Fetch CORS check — `*` succeeds only where the request's credentials mode is not `include`, and every other value is compared against the byte-serialized request origin
- [RFC 6454 §7.1](https://www.rfc-editor.org/rfc/rfc6454.html#section-7.1): Historical origin syntax the non-`*` value is validated against — `serialized-origin = scheme "://" host [ ":" port ]`, and `null` via origin-list-or-null; Fetch §3.2 supplants it
- [URL §4.1](https://url.spec.whatwg.org/#url-representation): URL representation — a URL's port is null or a 16-bit unsigned integer, which bounds the digits a serialized origin's port may hold
- [RFC 9110 §5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3): Field Order — a sender MUST NOT write multiple field lines of one name, in the headers or the trailers, unless at least one alternative of the field's definition allows the lines to be recombined as a comma-separated list

## Configuration

```toml
[rules.access_control_allow_origin_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
```

### ❌ Bad null, which every sandboxed or data: document's origin serializes to

```http
HTTP/1.1 200 OK
Access-Control-Allow-Origin: null
```

### ✅ Good

```http
HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://example.com
```

### ❌ Bad

```http
HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://a, https://b
```

```http
HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://a
Access-Control-Allow-Origin: https://b
```

```http
HTTP/1.1 200 OK
Access-Control-Allow-Origin: example.com
```

### ❌ Bad a serialized origin has no path, not even a trailing slash

```http
HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://example.com/
```
