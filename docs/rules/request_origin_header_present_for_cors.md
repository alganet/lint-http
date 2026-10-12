<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Origin Header Presence for CORS Preflight Requests

## Description

This rule enforces that a CORS preflight request includes an `Origin` header: an `OPTIONS` request with `Access-Control-Request-Method` or `Access-Control-Request-Headers` MUST include one. This rule applies to client requests. Whether the value is a serialized origin such as `https://example.com` or the literal `null` is `origin_matching_for_cors`'s finding, which reads every request's `Origin`.

**A `Host` that disagrees with the request-target is not a cross-origin request.** `Origin` names where a fetch was initiated — the origin of the document or worker that made it — and nothing about the request's own target and `Host` can say what that was. This rule used to treat an absolute-form target whose authority differs from `Host` as cross-origin and ask for an `Origin` header, which is a requirement no specification states and a repair that fixes nothing: the two fields naming different authorities is its own defect, RFC 9112 §3.2's over HTTP/1.1 and RFC 9113 §8.3.1's and RFC 9114 §4.3.1's over the later versions, and `host_and_authority_consistent` reports it for all three.

## Violations

- [origin_missing](../violations/origin_missing.md) — A request that must say where it came from carries no Origin

## Specifications

- [RFC 6454 §7.1](https://www.rfc-editor.org/rfc/rfc6454.html#section-7.1): Origin header field syntax — `origin-list-or-null` is the literal `null` or a list of `serialized-origin`, and a `serialized-origin` is a scheme, `://`, a host and an optional port, with no path component
- [Fetch §3.2](https://fetch.spec.whatwg.org/#origin-header): The `Origin` request header — where a fetch originates from, sent for CORS fetches and for any request whose method is neither GET nor HEAD; its value is `origin-or-null`, one `serialized-origin` or the case-sensitive `null`, which supplants RFC 6454's `origin-list-or-null`
- [MDN Origin](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Origin): Origin

## Configuration

```toml
[rules.request_origin_header_present_for_cors]
enabled = true
```

## Examples

### ✅ Good (preflight)

```http
OPTIONS /resource HTTP/1.1
Host: example.com
Origin: https://example.org
Access-Control-Request-Method: POST
```

### ✅ Good (absolute-form same origin)

```http
GET http://example.com/resource HTTP/1.1
Host: example.com
```

### ❌ Bad (preflight missing Origin)

```http
OPTIONS /resource HTTP/1.1
Host: example.com
Access-Control-Request-Method: POST
```
