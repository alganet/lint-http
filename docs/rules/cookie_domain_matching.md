<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Cookie Domain Matching

## Description

A client should only send a cookie back to a server when the request URI satisfies the cookie's domain and path constraints.  Browsers build the `Cookie` header with the cookie-list algorithm of [RFC 6265 §5.4](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.4), which sends only cookies meeting the domain-match ([§5.1.3](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.1.3)) and path-match ([§5.1.4](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.1.4)) requirements; this rule flags instances where the observed `Cookie` header contains a name/value pair that corresponds to a previously set cookie whose attributes would *not* allow it to be sent for the current host/path.

To avoid spurious warnings the check only considers cookies that have been seen in the capture history and matches on the exact value.  Unknown cookies are assumed to pre‑date the capture and are ignored. A value is not an identity, though: two sites setting `lang=en` hold one pair between them, so a pair the request's own host set itself, and has since replaced or deleted, is that host's stale cookie (which `cookie_lifecycle` reports) and not the other host's. The store read is the one the request left with. A user agent that runs script is not judged at all: it stores cookies its scripts write for the page's own site, which no record shows, and an ID-sync script writes the very value a third party set for its own domain, so the client holds two cookies of one name and value and the pair cannot say which one a request carried. A request carrying Fetch metadata (`Sec-Fetch-*`), or one from a client whose history holds a navigation, is such a user agent's.  The related `cookie_lifecycle` rule already handles path‑mismatch diagnostics and secure‑cookie checks; this rule is primarily intended to catch domain mismatches that the other rule overlooks.

## Violations

- [cookie_scope_ignored](../violations/cookie_scope_ignored.md) — A cookie is sent where the store's own rules exclude it

## Specifications

- [RFC 6265 §5.4](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.4): The Cookie Header — the algorithm a user agent MUST use to compute the cookie-string, whose first step excludes a cookie whose path does not path-match and one whose secure-only-flag is set on a scheme that is not secure
- [RFC 6265 §5.3](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.3): Storage Model — what a user agent stores about each cookie, and the MUST to evict every expired cookie from the store as soon as one exists in it
- [RFC 6265 §5.1.3](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.1.3): Domain matching
- [RFC 6265 §5.1.4](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.1.4): Path matching

## Configuration

```toml
[rules.cookie_domain_matching]
enabled = true
```

## Examples

### ✅ Good

```http
> GET / HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Set-Cookie: session=abc; Path=/

> GET /foo HTTP/1.1
> Host: example.com
> Cookie: session=abc
```

### ❌ Bad — domain mismatch

```http
> GET / HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Set-Cookie: sid=123; Domain=example.com

> GET / HTTP/1.1
> Host: other.com
> Cookie: sid=123               # invalid; domain does not match
```

### ✅ Good — a value a page's script copied to its own site

```http
> GET https://sync.example/id HTTP/1.1
> Host: sync.example

< HTTP/1.1 200 OK
< Set-Cookie: uid=753e; Domain=sync.example; Secure; SameSite=None

> GET https://news.example/img HTTP/1.1
> Host: news.example
> Sec-Fetch-Site: same-origin
> Cookie: uid=753e               # the page's own copy, written by its script
```
