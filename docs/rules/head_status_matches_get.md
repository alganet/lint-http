<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# HEAD is answered where GET is

## Description

Reports a `405 (Method Not Allowed)` or `501 (Not Implemented)` answering `HEAD` for a target resource the server shows it serves `GET` for. RFC 9110 §9.3.2 defines `HEAD` as `GET` without the content, and §9.1 has every general-purpose server support both.

**The evidence is the server's own.** Either the refusal's `Allow` names `GET`, which §15.5.6 makes the list of the resource's currently supported methods, or this client's `GET` for the same target was answered with a `2xx` or a `3xx` since the last write to it. A `GET` answered `4xx` or `5xx` shows nothing about support: a `404` has no resource, and a `401` or `412` was refused for the request, not the method.

**Not an error, though §9.1 says MUST.** The sentence binds a "general-purpose server", and nothing on the wire says a server is one: an object store's or an API's front end may answer only the methods its application defines. What the finding states is what the refusal costs a client that asks `HEAD` about a resource before fetching it.

## Violations

- [method_head_status_conflicting](../violations/method_head_status_conflicting.md) — A HEAD is refused for a resource that answers GET

## Specifications

- [RFC 9110 §9.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.1): `method = token`, the token's case-sensitivity, the convention that standardized methods are defined in all-uppercase US-ASCII letters, the 501 an origin server gives an unrecognized method, and the MUST that every general-purpose server support GET and HEAD
- [RFC 9110 §9.3.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2): HEAD — the SHOULD to send the same header fields a GET would have carried, the MAY that excuses fields whose value is determined only while generating the content, and GET's content paragraph repeated word for word
- [RFC 9110 §15.5.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.6): The status code and its MUST — including the clause after "containing", which asks the field to hold the methods the target resource supports and so contradicts a list naming the method this response refuses

## Configuration

```toml
[rules.head_status_matches_get]
enabled = true
```

## Examples

### ✅ Good HEAD answered as GET is, without the content

```http
HEAD /items/42 HTTP/1.1
Host: example.com

HTTP/1.1 200 OK
Content-Type: text/html
Content-Length: 512
```

### ✅ Good a resource that answers neither method is not asked

```http
HEAD /upload HTTP/1.1
Host: example.com

HTTP/1.1 405 Method Not Allowed
Allow: POST
```

### ❌ Bad the refusal's own Allow names GET

```http
HEAD / HTTP/1.1
Host: example.com

HTTP/1.1 405 Method Not Allowed
Allow: GET
Content-Type: application/xml
```
