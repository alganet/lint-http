<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Cookie Lifecycle

## Description

Cookies sent by servers via the `Set-Cookie` header establish state that a client is expected to retain and present on subsequent requests. This rule reconstructs a simplistic cookie store from every response the client received and verifies that outgoing requests are consistent with that store.  It flags three broad classes of client misbehaviour:

* Sending cookies after they have clearly expired or been removed.
* Continuing to send an old value after a newer cookie with the same name/domain/path has been observed. Two cookies of one name at two paths, or at a host and its parent domain, are both sent (RFC 6265 §5.4), so a value either of them holds is not an old one.
* Transmitting a cookie marked `Secure` over an insecure (HTTP) transport.  The rule only flags this if the actual name/value pair sent corresponds to a known secure cookie, which avoids false positives when a non‑secure cookie with the same name is used.  A request to the user agent's own machine — `localhost`, a name under it, or a loopback address — is not one: RFC 6265 §5.4 leaves a secure protocol "as defined by the user agent", and RFC 6265bis §5.8.3 says user agents count a connection secure "if the host is trusted", naming "localhost".

The store is the client's, not one origin's: a cookie is scoped by host and path and crosses schemes and ports (RFC 6265 §8.5), so a `Secure` cookie set over https and sent over http is seen whole, and the store's own domain, path and channel tests decide which cookies a request may carry. The check relies solely on the captured traffic for a given client; if a cookie appears in a request but the linter has never seen it set in the past, the rule assumes it pre‑dates the capture and does not complain. A cookie is the name *and* value sent: a value no `Set-Cookie` wrote is one a script wrote, or the client held from before, and a deletion of its name — which removes only the cookie of that name, domain and path — is not shown to have covered it.

**The store is the one the request left with.** A browser has many requests in flight at once, and a response rotating or deleting a cookie reaches the store after the cookie-strings of requests already on the wire were computed (RFC 6265 §5.4 computes one "from a cookie store and a request-uri" as the request is made). An exchange is recorded once its response is in, and its duration runs from the request's departure, so the store a request is judged against holds only the answers that had arrived when it left, and a cookie's expiry is judged at that instant too: the old value in a request sent before the new one arrived is not a stale one. The duration is a whole number of milliseconds, truncated, so the departure is known to the millisecond: the store is the one at that millisecond's start, and an answer stamped inside it may have completed after the request left.

**An answer to a request sent without credentials is not in the store.** Fetch stores a response's `Set-Cookie` only when its request included credentials, so a `fetch` omitting them, or a script loaded `crossorigin="anonymous"`, re-sets nothing the user agent holds. The capture keeps one trace of that: a request with no `Cookie` field although the store held a `SameSite=None` cookie it would have carried from any site. A CORS-preflight request — `OPTIONS` carrying `Access-Control-Request-Method` — never includes credentials, so it is one whatever the store held. Such a request's answer is left out of the store, and the value the client goes on sending is not reported as stale.

## Violations

- [cookie_scope_ignored](../violations/cookie_scope_ignored.md) — A cookie is sent where the store's own rules exclude it
- [cookie_secure_ignored](../violations/cookie_secure_ignored.md) — A Secure cookie is sent over a scheme that is not secure
- [cookie_value_conflicting](../violations/cookie_value_conflicting.md) — A cookie carries a value the observed exchange did not set

## Specifications

- [RFC 6265 §5.3](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.3): Storage Model — what a user agent stores about each cookie, and the MUST to evict every expired cookie from the store as soon as one exists in it
- [RFC 6265 §5.4](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.4): The Cookie Header — the algorithm a user agent MUST use to compute the cookie-string, whose first step excludes a cookie whose path does not path-match and one whose secure-only-flag is set on a scheme that is not secure
- [RFC 6265 §5.1.3](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.1.3): Domain matching — a cookie-domain that is not a host name matches only the identical string, so an IP address scopes the cookie to nothing it can be sent for
- [RFC 6265 §5.1.4](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.1.4): Paths and Path-Match — the comparison § 5.4's first step runs a request-uri's path through

## Configuration

```toml
[rules.cookie_lifecycle]
enabled = true
```

## Examples

### ✅ Good

```http
> GET /foo HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Set-Cookie: session=abc; Max-Age=3600; Path=/

> GET /bar HTTP/1.1
> Host: example.com
> Cookie: session=abc
```

### ✅ Good — different non-secure cookie over HTTP

```http
> GET https://example.com/login HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Set-Cookie: id=secure; Secure; Path=/login

> GET http://example.com/ HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Set-Cookie: id=plain; Path=/

> GET http://example.com/login HTTP/1.1
> Host: example.com
> Cookie: id=plain           # only the non-secure value is sent over HTTP
```

### ✅ Good — one name at two paths, both sent

```http
> GET /shop/ HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Set-Cookie: id=cart; Path=/shop

> GET / HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Set-Cookie: id=site; Path=/

> GET /shop/item HTTP/1.1
> Host: example.com
> Cookie: id=cart; id=site   # two cookies, longer path first; neither is stale
```

### ✅ Good — an answer to a request sent without credentials

```http
> GET https://a.example.com/ HTTP/1.1
> Host: a.example.com

< HTTP/1.1 200 OK
< Set-Cookie: k=1; Domain=example.com; Path=/; Secure; SameSite=None

> GET https://b.example.com/api HTTP/1.1
> Host: b.example.com
> Origin: https://www.example.org   # credentials omitted: no Cookie

< HTTP/1.1 200 OK
< Set-Cookie: k=2; Domain=example.com; Path=/; Secure; SameSite=None

> GET https://a.example.com/next HTTP/1.1
> Host: a.example.com
> Cookie: k=1                 # the answer above was never stored
```

### ✅ Good — an answer to a page's manifest request

```http
> GET https://www.example.com/ HTTP/1.1
> Host: www.example.com

< HTTP/1.1 200 OK
< Set-Cookie: id=1; Domain=example.com; Path=/; Secure; HttpOnly

> GET https://www.example.com/manifest.json HTTP/1.1
> Host: www.example.com
> Sec-Fetch-Site: same-origin
> Sec-Fetch-Dest: manifest     # credentials omitted: no Cookie

< HTTP/1.1 200 OK
< Set-Cookie: id=2; Domain=example.com; Path=/; Secure; HttpOnly

> GET https://www.example.com/app.js HTTP/1.1
> Host: www.example.com
> Cookie: id=1                # the answer above was never stored
```

### ✅ Good — an answer to a CORS preflight

```http
> GET https://api.example.com/ HTTP/1.1
> Host: api.example.com

< HTTP/1.1 200 OK
< Set-Cookie: k=1; Domain=example.com; Path=/; Secure; SameSite=Strict

> OPTIONS https://api.example.com/items HTTP/1.1
> Host: api.example.com
> Origin: https://www.example.com
> Access-Control-Request-Method: PUT   # a preflight: never credentials

< HTTP/1.1 204 No Content
< Set-Cookie: k=2; Domain=example.com; Path=/; Secure; SameSite=Strict

> PUT https://api.example.com/items HTTP/1.1
> Host: api.example.com
> Origin: https://www.example.com
> Cookie: k=1                 # the preflight's answer was never stored
```

### ✅ Good — a value a script wrote after the server's deletion

```http
> GET https://www.example.com/ HTTP/1.1
> Host: www.example.com
> Cookie: _ga=1.1.17

< HTTP/1.1 200 OK
< Set-Cookie: _ga=; Domain=example.com; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT

> GET https://www.example.com/app.js HTTP/1.1
> Host: www.example.com
> Cookie: _ga=1.1.18          # written by the page's script, not by an answer
```

### ❌ Bad — expired cookie sent

```http
> GET /foo HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Set-Cookie: session=abc; Max-Age=1

# five minutes later, the cookie long expired:
> GET /bar HTTP/1.1
> Host: example.com
> Cookie: session=abc
```

### ❌ Bad — stale value

```http
> GET /foo HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Set-Cookie: id=1; Path=/

> GET /bar HTTP/1.1
> Host: example.com
> Cookie: id=1

< HTTP/1.1 200 OK
< Set-Cookie: id=2; Path=/

> GET /baz HTTP/1.1
> Host: example.com
> Cookie: id=1               # old value should have been replaced
```

### ❌ Bad — two cookies, two separate mistakes

```http
> GET https://example.com/login HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Set-Cookie: sid=abc; Secure; Path=/
< Set-Cookie: theme=dark; Path=/

> GET http://example.com/dashboard HTTP/1.1
> Host: example.com
> Cookie: sid=abc; theme=light   # a leaked Secure cookie and a stale value, reported separately
```

### ❌ Bad — secure cookie over HTTP

```http
> GET https://example.com/login HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Set-Cookie: sid=123; Secure

> GET http://example.com/dashboard HTTP/1.1
> Host: example.com
> Cookie: sid=123            # insecure transport
```

### ✅ Good — a Secure cookie on a target that states no scheme

```http
> GET https://example.com/login HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Set-Cookie: sid=123; Secure

> GET /dashboard HTTP/1.1
> Host: example.com
> Cookie: sid=123            # origin-form: the scheme is the connection's, not the target's
```
