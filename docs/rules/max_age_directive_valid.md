<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Stateful max-age directive validity

## Description

Responses tagged with a `Cache-Control` `max-age=<seconds>` directive promise that the representation may safely be reused without revalidation for `<seconds>` seconds after it was stored.

This rule reconstructs a very small piece of cache state for a given client+resource by examining the most recent prior response the request now presented could have been answered from, and reading a parseable `max-age` directive off it: when more than one stored response suits, §4 has a cache use the most recent, so an older fresh response behind a newer entry that carries none, or carries `no-cache`, is not the one the request met.  It then computes the stored response's age the way RFC 9111 §4.2.3 does with what a capture carries: the larger of the `Age` it stated, aged by the time its own exchange took to arrive, and the apparent age its own `Date` gives against the moment it arrived, plus the time elapsed since. An entry with no `Age` whose `Date` was already old on arrival is that old.

One thing is reported: sending a **conditional request** (`If-None-Match` or `If-Modified-Since`) while the cached copy is still fresh (age < max‑age).  Revalidation at this point is a redundant round‑trip — a fresh response can be reused without contacting the origin at all.

**Fresh for the cache that sent the request.** A request carrying `Via` came through a proxy or a gateway (RFC 9110 §7.6.3), which may be a shared cache, and for a shared cache `s-maxage` overrides `max-age` (RFC 9111 §5.2.2.10). Such a request is reported only while the entry is fresh under both.

**Unless the request refused the stored response itself.** A request carrying `no-cache` (or `Pragma: no-cache` with no `Cache-Control`), a `max-age` the entry has outlived, or a `min-fresh` it cannot meet has told the cache not to reuse the entry unvalidated (RFC 9111 §5.2.1). That is what a browser sends on a reload, and it is not reported: the round-trip is the one the client asked for.

It is an efficiency finding rather than a protocol violation: RFC 9111 §4.2 frames fresh reuse as something a cache *can* do, not an obligation, so the entry names no sentence.  The exception is `Cache-Control: immutable`, which does turn early revalidation into a SHOULD NOT; that is [a separate rule](immutable_cache_never_stale.md).

**The other side of the comparison is not reported here.** A stale entry refetched without a conditional request is [`cached_validators_reused`](cached_validators_reused.md)'s finding, from the same evidence: that rule asks for a validator on the stored response and no precondition on this request, without consulting freshness at all, so it makes every report this rule could make and does not need the freshness estimate to make it.

**Nor is a revalidation after the client's own write.** A `2xx` or `3xx` answer to an unsafe method — `POST`, `PUT`, `PATCH`, `DELETE`, or any method whose safety is unknown — sent by the same client to the same URI makes its cache invalidate the stored responses for that URI (RFC 9111 §4.4): remove them, or mark them as needing validation before they are used. Either way the fresh entry is not one the next request could be served from, and the conditional request is owed. An entry stored after the write is fresh again and is read as before.

**Nor after a write elsewhere that names the URI.** A `2xx` or `3xx` to an unsafe method on another URI of the same origin whose `Location` or `Content-Location` names this one lets a cache invalidate this one too (RFC 9111 §4.4, a MAY). A cache that did holds no fresh entry, so the revalidation may be owed, and it is not reported. A field naming a URI on another origin invalidates nothing there.

**Nor after a `HEAD` that staled the entry.** A `HEAD` answered `200` whose response matches the stored one in no validator field it carries (`ETag`, `Last-Modified`), or states another `Content-Length`, makes a cache consider the stored response stale (RFC 9111 §4.3.5), so the revalidation that follows is owed. A `HEAD` that matches freshens the entry rather than staling it, and the revalidation after it is read as before.

## Violations

- [conditional_redundant](../violations/conditional_redundant.md) — A still-fresh stored response is revalidated anyway

## Specifications

- [RFC 9111 §4.2](https://www.rfc-editor.org/rfc/rfc9111.html#section-4.2): Freshness — fresh/stale definitions, and reuse without contacting the origin as an efficiency opportunity (age itself is calculated per §4.2.3)

## Configuration

```toml
[rules.max_age_directive_valid]
enabled = true
```

## Examples

### ✅ Good — fresh entry reused without conditional headers

```http
> GET /data HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: max-age=60

# thirty seconds later, no request is even sent (cache hit), so linter
# never observes a transaction.  If a request were visible, it would not
# include conditional headers during the freshness window.
```

### ✅ Good — stale entry revalidated

```http
> GET /data HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: max-age=1
< ETag: "v1"

# later, after expiry:
> GET /data HTTP/1.1
> Host: example.com
> If-None-Match: "v1"    # conditional request used
```

### ✅ Good — a method the stored entry could not have answered

```http
> OPTIONS /data HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: max-age=600

# later, a GET for the same resource, carrying a validator from an entry
# this linter never saw:
> GET /data HTTP/1.1
> Host: example.com
> If-None-Match: "v1"

# no cache stores an OPTIONS response, so its max-age describes no entry and
# this GET revalidated nothing early
```

### ✅ Good — a validator for a variant this request did not select

```http
> GET /style.css HTTP/1.1
> Host: example.com
> Accept-Encoding: gzip

< HTTP/1.1 200 OK
< Cache-Control: max-age=600
< Vary: Accept-Encoding
< ETag: "v1"

# later, the same resource asked for without a coding preference:
> GET /style.css HTTP/1.1
> Host: example.com
> If-None-Match: "v1"

# the fresh entry is the gzip variant, which could not have answered this
# request, so the round trip was not spent confirming a copy it could use
```

### ✅ Good — a reload, which refuses the stored response itself

```http
> GET /data HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: max-age=60
< Age: 5
< ETag: "v1"

# the user reloads: the browser asks for a response no older than 0s
> GET /data HTTP/1.1
> Host: example.com
> Cache-Control: max-age=0
> If-None-Match: "v1"

# the stored response is older than the request accepts, so validating it is
# what the client asked for
```

### ✅ Good — a revalidation after the client's own write

```http
> GET /items/7 HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: max-age=60
< ETag: "v1"

> PUT /items/7 HTTP/1.1
> Host: example.com
> Content-Length: 12

< HTTP/1.1 204 No Content

# ten seconds later, the client asks for the item again:
> GET /items/7 HTTP/1.1
> Host: example.com
> If-None-Match: "v1"

# the PUT made the cache invalidate its entry for /items/7, so validating
# it before use is required, not early
```

### ❌ Bad — unnecessary revalidation while still fresh

```http
> GET /data HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: max-age=60
< ETag: "v1"

# ten seconds later, client inexplicably revalidates
> GET /data HTTP/1.1
> Host: example.com
> If-None-Match: "v1"    # age 10 < 60, should not revalidate yet
```
