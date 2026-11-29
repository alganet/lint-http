<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Stateful s-maxage Enforcement

## Description

Responses that include a `Cache-Control: s-maxage=<seconds>` directive are intended to limit how long **shared** caches may consider the representation fresh.  Private caches (e.g. in a browser or single-client proxy) **must ignore** `s-maxage` and instead rely on the ordinary freshness lifetime (`max-age`, `Expires`, heuristics, etc.).  Misinterpreting `s-maxage` on the client side can lead to unnecessary conditional requests and wasted network traffic.

This rule watches a series of transactions from the same client and examines the most recent prior response for the same resource that the request now presented could have been answered from, and asks whether it carried both an `<s-maxage>` value and a larger `max-age`: when more than one stored response suits, §4 has a cache use the most recent, so an older one carrying them behind a newer entry is not the one the request met.  If the client subsequently issues a conditional request **after** the `s-maxage` interval but **before** the `max-age` interval has elapsed, the cached entry was still fresh according to the private-cache semantics and revalidation was premature.  A warning is issued in that case.

A request that carries `Via` is not reported: a proxy and a gateway each send it in the requests they forward (RFC 9110 §7.6.3), either may be the shared cache §5.2.2.10 binds, and for that cache the revalidation is owed. And a stored response whose `Date` was already old when it arrived without an `Age` is as old as that `Date` says: the age is §4.2.3's, the larger of the stated `Age` (aged by the time the exchange took to arrive) and the apparent age, so such an entry may already be past `max-age`, and its revalidation is owed.

A request that refused the entry itself is not reported: `no-cache` (or `Pragma: no-cache` with no `Cache-Control`), a `max-age` the entry has outlived, or a `min-fresh` the private lifetime cannot meet (RFC 9111 §5.2.1). Such a request has stated why it revalidated, and it was not `s-maxage`.

**Nor is a revalidation after the client's own write.** A `2xx` or `3xx` answer to an unsafe method — `POST`, `PUT`, `PATCH`, `DELETE`, or any method whose safety is unknown — sent by the same client to the same URI makes its cache invalidate the stored responses for that URI (RFC 9111 §4.4): remove them, or mark them as needing validation before they are used. Either way the fresh entry is not one the next request could be served from, and the conditional request is owed. An entry stored after the write is fresh again and is read as before.

**Nor after a write elsewhere that names the URI.** A `2xx` or `3xx` to an unsafe method on another URI of the same origin whose `Location` or `Content-Location` names this one lets a cache invalidate this one too (RFC 9111 §4.4, a MAY). A cache that did holds no fresh entry, so the revalidation may be owed, and it is not reported. A field naming a URI on another origin invalidates nothing there.

**Nor after a `HEAD` that staled the entry.** A `HEAD` answered `200` whose response matches the stored one in no validator field it carries (`ETag`, `Last-Modified`), or states another `Content-Length`, makes a cache consider the stored response stale (RFC 9111 §4.3.5), so the revalidation that follows is owed. A `HEAD` that matches freshens the entry rather than staling it, and the revalidation after it is read as before.

## Violations

- [cache_control_s_maxage_ignored](../violations/cache_control_s_maxage_ignored.md) — A cache that s-maxage does not address used it for freshness

## Specifications

- [RFC 9111 §5.2.2.10](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2.10): `s-maxage` — the directive is defined for a shared cache, where it overrides the maximum age given by `max-age` or `Expires`; it says nothing to any other kind of cache

## Configuration

```toml
[rules.s_max_age_enforced]
enabled = true
```

## Examples

### ✅ Good — a variant this request did not select

```http
> GET /resource HTTP/1.1
> Host: example.com
> Accept-Encoding: gzip

< HTTP/1.1 200 OK
< Cache-Control: max-age=3600, s-maxage=60
< Vary: Accept-Encoding
< ETag: "v1"

# after 120s, the same resource asked for without a coding preference:
> GET /resource HTTP/1.1
> Host: example.com
> If-None-Match: "v1"

# the entry holding both directives is the gzip variant, which could not have
# answered this request, so no cache read s-maxage as its freshness limit
```

### ✅ Good — a request that refused the entry itself

```http
> GET /resource HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: max-age=3600, s-maxage=60
< Age: 120
< ETag: "v1"

# a reload, after s-maxage and inside max-age
> GET /resource HTTP/1.1
> Host: example.com
> Cache-Control: max-age=0
> If-None-Match: "v1"

# the request says why it revalidated, and it was not s-maxage
```

### ✅ Good — a revalidation after the client's own write

```http
> GET /items/7 HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: max-age=600, s-maxage=10
< ETag: "v1"

> PUT /items/7 HTTP/1.1
> Host: example.com
> Content-Length: 12

< HTTP/1.1 204 No Content

# a minute later, the client asks for the item again:
> GET /items/7 HTTP/1.1
> Host: example.com
> If-None-Match: "v1"

# the PUT made the cache invalidate its entry for /items/7, so validating
# it before use is required, not early
```

### ❌ Bad — premature revalidation based on `s-maxage`

```http
> GET /resource HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: max-age=3600, s-maxage=60
< ETag: "v1"

# seconds later, same client revalidates after 120s (s-maxage expired but
# max-age still valid)
> GET /resource HTTP/1.1
> Host: example.com
> If-None-Match: "v1"
```
