<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Stateful immutable cache never stale

## Description

The `immutable` cache-control directive (RFC 8246) signals that the representation is not expected to change.  Clients and caches are therefore encouraged to treat the response as fresh for the duration of its advertised freshness lifetime and to avoid revalidation during that period.  Revalidating (issuing a conditional request) while the entry is still fresh is wasteful and undermines the purpose of `immutable`.

This rule reconstructs a small piece of cache state for a given client and resource by locating the most recent prior response the request now presented could have been answered from, and asking whether it bears an `immutable` directive that does not simultaneously forbid caching (`no-store` or `no-cache`): when more than one stored response suits, §4 has a cache use the most recent, so an older `immutable` response behind a newer entry is not the one the request met.  It estimates the "age" of that response as RFC 9111 §4.2.3 does with what a capture carries: the larger of its `Age`, aged by the time its own exchange took to arrive, and the apparent age its `Date` gives against the moment it arrived, plus the time elapsed since.  The advertised freshness lifetime is computed using the shared helper in `helpers::headers`, which honours `Cache-Control: max-age` and falls back to an `Expires` header if necessary.  If a subsequent request for the same resource includes a conditional header (`If-None-Match` or `If-Modified-Since`) **and** the calculated age is still less than the freshness lifetime, a warning is produced.  Unconditional requests and conditional requests made after the freshness lifetime expires are permitted, since `immutable` entries may still be reused without revalidation once stale.

**The lifetime is the one the sender's cache keeps.** A request carrying `Via` came through a proxy or a gateway (RFC 9110 §7.6.3), which may be a shared cache, and for a shared cache `s-maxage` overrides `max-age` (RFC 9111 §5.2.2.10). RFC 8246 §2 confines `immutable` to the freshness lifetime, so such a request is reported only while the entry is fresh under both.

**A reload is still reported, and a force reload is not.** RFC 8246 §2 names a reload as a case in which the client should still not revalidate, so a request carrying `Cache-Control: max-age=0` is reported like any other. The exception it makes is an explicit override by the user, such as a force reload, which reaches the wire as a request `no-cache` (or `Pragma: no-cache` with no `Cache-Control`).

**Nor is a revalidation after the client's own write.** A `2xx` or `3xx` answer to an unsafe method — `POST`, `PUT`, `PATCH`, `DELETE`, or any method whose safety is unknown — sent by the same client to the same URI makes its cache invalidate the stored responses for that URI (RFC 9111 §4.4): remove them, or mark them as needing validation before they are used. Either way the fresh entry is not one the next request could be served from, and the conditional request is owed. An entry stored after the write is fresh again and is read as before.

**Nor after a write elsewhere that names the URI.** A `2xx` or `3xx` to an unsafe method on another URI of the same origin whose `Location` or `Content-Location` names this one lets a cache invalidate this one too (RFC 9111 §4.4, a MAY). A cache that did holds no fresh entry, so the revalidation may be owed, and it is not reported. A field naming a URI on another origin invalidates nothing there.

**Nor after a `HEAD` that staled the entry.** A `HEAD` answered `200` whose response matches the stored one in no validator field it carries (`ETag`, `Last-Modified`), or states another `Content-Length`, makes a cache consider the stored response stale (RFC 9111 §4.3.5), so the revalidation that follows is owed. A `HEAD` that matches freshens the entry rather than staling it, and the revalidation after it is read as before.

## Violations

- [cache_control_immutable_ignored](../violations/cache_control_immutable_ignored.md) — A still-fresh immutable response is revalidated anyway

## Specifications

- [RFC 8246 §2](https://www.rfc-editor.org/rfc/rfc8246.html#section-2): `immutable` — clients SHOULD NOT revalidate during the response's freshness lifetime, and the extension applies during that lifetime only, so a response with none is outside it entirely
- [RFC 9111 §4.2](https://www.rfc-editor.org/rfc/rfc9111.html#section-4.2): Freshness — Calculating Freshness Lifetime (§4.2.1) and Calculating Age (§4.2.3)

## Configuration

```toml
[rules.immutable_cache_never_stale]
enabled = true
```

## Examples

### ✅ Good — fresh response reused without revalidation

```http
> GET /static.css HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: max-age=3600, immutable

# thirty seconds later the cache is still fresh; no conditional request is sent
```

### ✅ Good — conditional request after expiry is allowed

```http
> GET /static.css HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: max-age=1, immutable
< ETag: "v1"

# later, after expiry:
> GET /static.css HTTP/1.1
> Host: example.com
> If-None-Match: "v1"    # revalidation after freshness is fine
```

### ✅ Good — a method the stored entry could not have answered

```http
> OPTIONS /asset.js HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: max-age=31536000, immutable

# later, a GET for the same resource:
> GET /asset.js HTTP/1.1
> Host: example.com
> If-None-Match: "v1"

# no cache stores an OPTIONS response, so nothing promised this GET that the
# representation would not change and nothing was revalidated against it
```

### ✅ Good — a force reload, which the user asked for

```http
> GET /image.png HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: max-age=600, immutable
< ETag: "a"

# the user forces a reload
> GET /image.png HTTP/1.1
> Host: example.com
> Cache-Control: no-cache
> If-None-Match: "a"
```

### ✅ Good — a revalidation after the client's own write

```http
> GET /items/7 HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: max-age=31536000, immutable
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

### ❌ Bad — a plain reload is still owed no revalidation

```http
> GET /image.png HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: max-age=600, immutable
< Age: 5
< ETag: "a"

# the user reloads
> GET /image.png HTTP/1.1
> Host: example.com
> Cache-Control: max-age=0
> If-None-Match: "a"
```

### ❌ Bad — unnecessary revalidation while still fresh

```http
> GET /image.png HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: max-age=600, immutable
< ETag: "a"

# still within the advertised lifetime
> GET /image.png HTTP/1.1
> Host: example.com
> If-None-Match: "a"        # unnecessary conditional request
```
