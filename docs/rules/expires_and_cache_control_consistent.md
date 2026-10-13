<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Expires And Cache Control Consistent

## Description

If a response includes both an `Expires` header and a `Cache-Control` freshness directive
(such as `max-age`/`s-maxage`), `Cache-Control` takes precedence for every cache that
implements it, and `Expires` is read only by caches that do not (RFC 9111 §5.3). This rule
flags an `Expires` that tells those caches the response is fresh for longer than the
directives tell every other one: a future `Expires` beside `no-cache`, `no-store` or a
`max-age` already spent, or an `Expires` later than `Date` plus `max-age`. Those caches
then keep reusing a response the sender has told everyone else to stop reusing.

The other direction is not flagged. An `Expires` already past, naming no instant (the
common `Expires: 0` or `-1`), or earlier than `Date` plus `max-age` gives the older
caches a shorter lifetime than the newer ones, and that is what the precedence was
written for: RFC 2616 §14.9.3 introduced it so that an origin server could give an
HTTP/1.1 cache a longer lifetime than an HTTP/1.0 cache, many of which read an `Expires`
at or before `Date` as `no-cache`. Beside `Vary`, which those caches cannot read either,
it is what keeps them from serving one variant to every request. That an `Expires` names
no instant is reported separately.

A response no cache keeps is not asked. A method that defines no caching semantics, such as a
CORS preflight's `OPTIONS`, and a `POST` answered without a `Content-Location` naming its target
leave nothing for either kind of cache to reuse, so the two fields have nothing to disagree about.

A `no-store` written beside `must-understand` is not read as one: RFC 9111 §5.2.2.3 has a
cache that implements `must-understand` ignore it when it understands the status code, and
keep the response for the lifetime `Expires` states.

The comparison is made against the instant the sender wrote, not the one a recipient
can read: a value refused only for its spelling — a zone token of `UTC`, a weekday that
is not the day its own date falls on — still names its instant, and naming the same
instant `Date` plus `max-age` names is agreement however it is spelled.

The lifetime a directive advertises is compared after the age the response arrived
with is taken off it. A response served out of a cache has spent part of its
`max-age` already, and an origin behind such a cache commonly writes `Expires` as
the instant the lifetime actually runs out — `Date` plus `max-age` minus `Age` —
which is agreement, not contradiction. A `max-age` the `Age` has consumed entirely
is a response stale on arrival, exactly as `max-age=0` is.

Beside `private`, the line falls at `Date`. The caches `Expires` is written for cannot
read `private` either, so to them the response is shareable: an already-expired date is
what keeps a shared one among them from storing a response meant for one user, and any
future `Expires` that is not the directive's own instant is flagged, with a message
asking for one at or before `Date` rather than for agreement.

## Violations

- [expires_conflicting](../violations/expires_conflicting.md) — Expires gives the caches that read only it a longer lifetime than Cache-Control gives the rest

## Specifications

- [RFC 9111 §5.3](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.3): `Expires` — a recipient MUST ignore it when `max-age` is present and a shared cache when `s-maxage` is, an invalid date ("0" above all) MUST be read as already expired, and the field is only intended for recipients that have not implemented Cache-Control
- [RFC 9111 §4.2](https://www.rfc-editor.org/rfc/rfc9111.html#section-4.2): Freshness and age calculations using `max-age`, `s-maxage`, and `Expires`

## Configuration

```toml
[rules.expires_and_cache_control_consistent]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Date: Wed, 21 Oct 2015 07:28:00 GMT
Cache-Control: max-age=3600
Expires: Wed, 21 Oct 2015 08:28:00 GMT

<...>
```

### ❌ Bad

```http
HTTP/1.1 200 OK
Date: Wed, 21 Oct 2015 07:28:00 GMT
Cache-Control: max-age=0
Expires: Wed, 21 Oct 2015 08:28:00 GMT

<...>
```

```http
HTTP/1.1 200 OK
Date: Wed, 21 Oct 2015 07:28:00 GMT
Cache-Control: no-cache
Expires: Wed, 21 Oct 2015 08:28:00 GMT

<...>
```

### ✅ Good Served from a cache: 3600 seconds of lifetime with 2805 spent, and an Expires 795 seconds out. Both populations stop at 07:41:15

```http
HTTP/1.1 200 OK
Date: Wed, 21 Oct 2015 07:28:00 GMT
Age: 2805
Cache-Control: max-age=3600
Expires: Wed, 21 Oct 2015 07:41:15 GMT

<...>
```

### ❌ Bad An Age that has consumed the whole max-age is a response stale on arrival, so an Expires an hour out is freshness no cache has

```http
HTTP/1.1 200 OK
Date: Wed, 21 Oct 2015 07:28:00 GMT
Age: 900
Cache-Control: max-age=600
Expires: Wed, 21 Oct 2015 08:28:00 GMT

<...>
```

### ✅ Good Already expired for the caches that read only Expires, many of which take that as no-cache and none of which can read Vary, and fresh for fifteen minutes in every other

```http
HTTP/1.1 200 OK
Date: Wed, 21 Oct 2015 07:28:00 GMT
Cache-Control: public, max-age=900
Expires: Sun, 19 Nov 1978 05:00:00 GMT
Vary: Cookie

<...>
```

### ❌ Bad Ten minutes for a cache reading the directive, four hours for one reading only Expires

```http
HTTP/1.1 200 OK
Date: Wed, 21 Oct 2015 07:28:00 GMT
Cache-Control: public, max-age=600
Expires: Wed, 21 Oct 2015 11:28:00 GMT

<...>
```

### ✅ Good A private response already expired for the caches that cannot read `private`, and fresh for an hour in the user's own

```http
HTTP/1.1 200 OK
Date: Wed, 21 Oct 2015 07:28:00 GMT
Cache-Control: private, max-age=3600
Expires: Wed, 21 Oct 2015 07:28:00 GMT

<...>
```
