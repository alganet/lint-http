<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Stateful no-cache revalidation

## Description

The `no-cache` cache-control directive (RFC 9111 §5.2.2.4) permits a cache to store a response, but it **must not** use that stored entry to satisfy a subsequent request without first validating it with the origin server.  In practice, caches are expected to issue a conditional request using a validator (usually an `ETag` or `Last-Modified` value) when they have one; if no validator is available the cache may perform an unconditional request, which still contacts the origin server.

This stateful rule reconstructs a small portion of cache state for the current client+resource by locating the most recent prior response that the request now presented was allowed to be answered from, and asking whether it included `Cache-Control: no-cache`: when more than one stored response suits, §4 has a cache use the most recent, so an earlier `no-cache` response behind a newer entry is not the one the request met. Allowed to be answered from (§4) means the same method, or a `HEAD` against a stored `GET`, presenting the same selecting header fields under the response's `Vary` (§4.1) — an entry stored for one variant could not have answered a request for another, so no validator was declined. A response no cache was allowed to keep at all is no entry either, whatever validator or directive it carries: §3 also asks that the status be final and that the response advertise a freshness lifetime, or be `public` or `private`, or have a status defined as heuristically cacheable — a `412` with an `ETag` satisfies none of those, and the search reads past it.  Only GET, HEAD and POST have caching semantics at all, so a response to an `OPTIONS` or a `TRACE` is no stored entry even against a later request of its own method, and a stored `GET` is no candidate for an `OPTIONS`, a `TRACE`, or an unsafe method — where nothing could have been reused there is no reuse to report. A stored `POST` answers nothing here: RFC 9110 §9.3.3 lets no later `POST` be served from it, and the `GET` or `HEAD` it may answer only where it carried a `Content-Location` equal to the target, which this pairing does not compare.  If that response also carried a validator and the current request is unconditional, the rule emits a warning. Unconditional here means carrying none of `If-None-Match`, `If-Modified-Since` or `If-Range`: the last is a third place to send the very entity tag the entry holds (RFC 9110 §13.1.5 writes `If-Range = entity-tag / HTTP-date`, and a client that has a tag must put that there rather than a date), so a client resuming a download has sent its validator and is not withholding one.  The presence of validators is required to avoid false alarms in cases where the entry could not possibly be revalidated.

The check deliberately ignores request-side `Cache-Control: no-cache` clauses and makes no attempt to calculate freshness; it simply tracks whether a conditional header was omitted.  Only the unqualified directive is enforced: a qualified `no-cache="field"` response may be reused (revalidating only the named fields) and is not flagged.  **What this rule does not observe is the reuse itself.** §5.2.2.4 bars using a stored `no-cache` response *without forwarding it for validation*, and this implementation reads the seam between a client and an origin — a cache that had answered from its stored entry would have put nothing on that seam. Every request reaching this rule is one the cache declined to answer, so the forwarding the directive requires has happened, and §4.3 says a cache *can* use the conditional mechanism rather than that it must. The finding is therefore the narrower one the wire supports: a validator was held and not sent, costing a body where a `304` would have done. That is why it is a `warn` whose obligation is recorded as unstated — the `MUST NOT` is addressed to the cache, not to the client the finding names. **And the cost has to be one this exchange could have paid.** A `304` stands in for a `200` and for nothing else (RFC 9110 §15.4.5), so a request the origin refused — a `412`, a `400`, anything that never reached the representation — resent no body for a validator to have spared; and a `HEAD` answer carries no content at any status (RFC 9110 §9.3.2), so there too the precondition would have bought nothing. On those shapes the rule is silent, because the sentence would otherwise name a body that never crossed the wire. **And `no-store` beside it is answered first.** The two directives arrive together on more than half the responses that carry either — `no-cache, no-store, must-revalidate` is the line — and they say different things: `no-cache` forbids reuse without validation, while `no-store` (RFC 9111 §3, and §5.2.1.5 for the request's copy of it) forbids the storing that would have given the client something to validate. Where both are present nothing was stored, so the rule skips that response and looks past it for an entry an earlier exchange did leave. This rule complements `max_age_directive_valid` and `must_revalidate_enforced` by focussing on the specific behaviour mandated by the `no-cache` directive.

## Violations

- [cache_control_no_cache_ignored](../violations/cache_control_no_cache_ignored.md) — A no-cache response is re-requested without its validator

## Specifications

- [RFC 9111 §5.2.2.4](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2.4): no-cache — the unqualified form's prohibition on reuse without forwarding for validation, the argument syntax `#field-name`, the qualified form defined as an argument listing one or more field names, and the Note that caches often handle it as an unqualified no-cache
- [RFC 9111 §4.3](https://www.rfc-editor.org/rfc/rfc9111.html#section-4.3): Validation (the conditional request that satisfies no-cache)
- [RFC 9110 §9.2.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.2.3): Methods and Caching (which methods leave a stored response behind at all)
- [RFC 9111 §4](https://www.rfc-editor.org/rfc/rfc9111.html#section-4): Constructing Responses from Caches (which stored response may answer a presented request)

## Configuration

```toml
[rules.no_cache_revalidation]
enabled = true
```

## Examples

### ✅ Good — conditional request satisfies no-cache requirement

```http
> GET /resource HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: no-cache
< ETag: "v1"

# later:
> GET /resource HTTP/1.1
> Host: example.com
> If-None-Match: "v1"    # conditional request used; no violation
```

### ✅ Good — no validator means unconditional request is acceptable

```http
> GET /resource HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: no-cache

# client cannot compose a conditional request; unconditional fetch is fine
> GET /resource HTTP/1.1
> Host: example.com
```

### ✅ Good — a method the stored entry could not have answered

```http
> GET /resource HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: no-cache
< ETag: "v1"

# later, a different method on the same resource:
> OPTIONS /resource HTTP/1.1
> Host: example.com

< HTTP/1.1 405 Method Not Allowed

# no cache answers an OPTIONS from a stored GET, so nothing was reused
```

### ✅ Good — the validator sent, as If-Range

```http
> GET /resource HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: no-cache
< ETag: "v1"
< Accept-Ranges: bytes

# later, the client resumes with the tag it was handed:
> GET /resource HTTP/1.1
> Host: example.com
> Range: bytes=0-9
> If-Range: "v1"

< HTTP/1.1 200 OK
< ETag: "v2"

# If-Range carries the entity tag, so the client sent its validator; that
# the tag no longer matches is why a whole representation came back
```

### ✅ Good — a request the origin refused, so no body was resent

```http
> GET /resource HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: no-cache
< ETag: "v1"

# later, an If-Match the origin declines:
> GET /resource HTTP/1.1
> Host: example.com
> If-Match: "other"

< HTTP/1.1 412 Precondition Failed

# the origin never reached the representation, so nothing was resent and
# no 304 could have replaced what came back
```

### ✅ Good — a HEAD, whose answer carries no content either way

```http
> GET /resource HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: no-cache
< ETag: "v1"

# later, the client asks for metadata only:
> HEAD /resource HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK

# a HEAD response sends no content, so the validator would have spared
# no body and there is no saving to report
```

### ❌ Bad — a no-cache entry's validator held back

```http
> GET /resource HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: no-cache
< ETag: "v1"

# later, client repeats request but omits validator
> GET /resource HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Cache-Control: no-cache
< ETag: "v1"

# violation: the client held "v1" and forwarded without it, so the origin
# resent the body where a 304 would have done
```
