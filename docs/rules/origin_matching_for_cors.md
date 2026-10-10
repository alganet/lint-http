<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Origin Matching for CORS Responses

## Description

When a server shares a response with the origin that asked, its `Access-Control-Allow-Origin`
repeats that origin or uses the wildcard `*`; a response it does not share is answered with
anything else, and the CORS check refuses it, as configured. Fetch names a static origin as one
of the configurations it describes, and tells a server using one to send it on every response,
CORS requests from other origins included, so a well-formed value naming another origin draws
nothing here. What is reported is a value naming the origin that asked in a spelling the check
does not match — the default port written out, a scheme or host in upper case — because there the
server meant to share and the response is refused.

The wildcard matches every origin, so this rule has nothing to compare it against;
beside `Access-Control-Allow-Credentials: true` it leaves that `true` turning nothing
on, which `access_control_allow_credentials_when_origin` reports.

This rule looks at transactions where the client supplied an `Origin` header
and the server returned an `Access-Control-Allow-Origin` header.  It
validates that the header set is semantically consistent with the request
origin.  If the request's `Origin` value is syntactically invalid the rule
also raises a violation.

**The comparison is asymmetric, because Fetch §4.10 names two different things on its two sides.** The check compares *the result of byte-serializing the request's origin* against the response field's value as it arrived. The left-hand side is an algorithm run over an origin triple — RFC 6454 §6.2, whose port step is conditional on the port differing from the scheme's default, over a triple §4 has already lower-cased — and the right-hand side is not normalised at all. So the request's `Origin` is serialized before it is compared and the response's value is not, and the two directions are genuinely different findings: `Origin: https://a.example:443` answered with `Access-Control-Allow-Origin: https://a.example` is *correct* and draws nothing, because 443 is the `https` default port and no user agent would have serialized it; the same pair the other way round — a canonical `Origin` answered by a value that writes the port out — fails the check in every user agent and is reported.

**Only a value that is one of the alternatives is compared.** A value deriving from none of Fetch §3.3.4's `origin-or-null / wildcard` — `(null)`, a host with no scheme, an upper-case `NULL` — matches no request's origin, and `access_control_allow_origin_valid` reports it as `access_control_allow_origin_malformed`; reporting a conflict as well would restate that finding as a disagreement with the request.

**Only a response the CORS check reads is compared.** Fetch appends `Origin` to every request whose method is neither `GET` nor `HEAD`, not only to the ones the check runs for, so a same-origin `POST`, a form posted from another origin (`Sec-Fetch-Mode: navigate`) and a beacon (`no-cors`) carry it and are answered without the check: the response is shared, or kept opaque, whatever this field says. A request whose `Origin` names the target's own origin, or whose `Sec-Fetch-Mode` names a mode other than `cors`, is not compared.

This check applies to server responses.

## Violations

- [access_control_allow_origin_conflicting](../violations/access_control_allow_origin_conflicting.md) — Access-Control-Allow-Origin names the origin that asked in a spelling the CORS check does not match
- [access_control_allow_origin_malformed](../violations/access_control_allow_origin_malformed.md) — Access-Control-Allow-Origin states a value that is none of `*`, `null` and a serialized origin
- [field_line_duplicated](../violations/field_line_duplicated.md) — A field is written on more lines than its definition allows
- [origin_malformed](../violations/origin_malformed.md) — An Origin derives from neither null nor a serialized origin
- [origin_path_forbidden](../violations/origin_path_forbidden.md) — An Origin names a path the production has no component for
- [origin_port_invalid](../violations/origin_port_invalid.md) — A serialized origin names a port no URL has
- [uri_character_forbidden](../violations/uri_character_forbidden.md) — Value holds a character no URI is written with
- [uri_scheme_character_forbidden](../violations/uri_scheme_character_forbidden.md) — URI scheme holds a character outside letters, digits, '+', '-' and '.'
- [uri_scheme_empty](../violations/uri_scheme_empty.md) — URI scheme is empty
- [uri_scheme_leading_letter_missing](../violations/uri_scheme_leading_letter_missing.md) — URI scheme does not begin with a letter

## Specifications

- [RFC 6454](https://www.rfc-editor.org/rfc/rfc6454.html): The Web Origin Concept
- [RFC 6454 §7.1](https://www.rfc-editor.org/rfc/rfc6454.html#section-7.1): Origin header field syntax — `origin-list-or-null` is the literal `null` or a list of `serialized-origin`, and a `serialized-origin` is a scheme, `://`, a host and an optional port, with no path component
- [Fetch §3.2](https://fetch.spec.whatwg.org/#origin-header): The `Origin` request header — where a fetch originates from, sent for CORS fetches and for any request whose method is neither GET nor HEAD; its value is `origin-or-null`, one `serialized-origin` or the case-sensitive `null`, which supplants RFC 6454's `origin-list-or-null`
- [URL §4.1](https://url.spec.whatwg.org/#url-representation): URL representation — a URL's port is null or a 16-bit unsigned integer, which bounds the digits a serialized origin's port may hold
- [RFC 6454 §6.2](https://www.rfc-editor.org/rfc/rfc6454.html#section-6.2): ASCII Serialization of an Origin — the algorithm the CORS check compares its left-hand side against, whose port step is conditional on the port differing from the scheme's default
- [Fetch §3.3.3](https://fetch.spec.whatwg.org/#http-access-control-allow-origin): `Access-Control-Allow-Origin` carries one value: an echoed origin, `null`, or `*`
- [Fetch §3.3.4](https://fetch.spec.whatwg.org/#http-new-header-syntax): `Access-Control-Allow-Origin = origin-or-null / wildcard` — one value, no list form, and `null` case-sensitive through `origin-or-null`
- [Fetch §4.10](https://fetch.spec.whatwg.org/#concept-cors-check): Fetch CORS check — `*` succeeds only where the request's credentials mode is not `include`, and every other value is compared against the byte-serialized request origin
- [MDN Access-Control-Allow-Origin](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin): Access-Control-Allow-Origin
- [RFC 3986 §2](https://www.rfc-editor.org/rfc/rfc3986.html#section-2): Characters — the limited set a URI is composed from, every other octet being percent-encoded before the reference is formed
- [RFC 3986 §3.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.1): Scheme — `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`, the name before the first colon
- [RFC 9110 §5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3): Field Order — a sender MUST NOT write multiple field lines of one name, in the headers or the trailers, unless at least one alternative of the field's definition allows the lines to be recombined as a comma-separated list
- [Fetch](https://fetch.spec.whatwg.org/#cors-protocol-and-http-caches): CORS protocol and HTTP caches (informative) — where Access-Control-Allow-Origin depends on the request's Origin, Vary is to be used, or a cached non-CORS response is handed to a later CORS request

## Configuration

```toml
[rules.origin_matching_for_cors]
enabled = true
```

## Examples

### ✅ Good (exact echo)

```http
GET /foo HTTP/1.1
Host: example.com
Origin: https://example.org

HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://example.org
```

### ✅ Good (wildcard, no credentials)

```http
GET /foo HTTP/1.1
Host: example.com
Origin: https://example.org

HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
```

### ✅ Good (a static origin answering another: the response is not shared, as configured)

```http
GET /foo HTTP/1.1
Host: example.com
Origin: https://foo.example

HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://bar.example
```

### ✅ Good (a same-origin `POST` carries `Origin` too, and no CORS check reads its response)

```http
POST /foo HTTP/1.1
Host: example.org
Origin: https://example.org

HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://EXAMPLE.org
```

### ❌ Bad (the origin that asked, with its host in upper case)

```http
GET /foo HTTP/1.1
Host: example.com
Origin: https://example.org

HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://EXAMPLE.org
```

### ✅ Good (the scheme's default port is not in the serialization the check compares)

```http
GET /foo HTTP/1.1
Host: example.com
Origin: https://example.org:443

HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://example.org
```

### ❌ Bad (the response writes a port the serialization does not, so the check fails)

```http
GET /foo HTTP/1.1
Host: example.com
Origin: https://example.org

HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://example.org:443
```

### ❌ Bad (multiple header fields or list)

```http
GET /foo HTTP/1.1
Host: example.com
Origin: https://example.org

HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://a, https://b
```

```http
GET /foo HTTP/1.1
Host: example.com
Origin: https://example.org

HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://a
Access-Control-Allow-Origin: https://b
```
