<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Caching Directive Interaction

## Description

Detect contradictions in `Cache-Control` directives that affect caching semantics: `public` and `private` together (contradictory visibility), `no-store` with `public`, differing repeated `max-age`/`s-maxage` values, and empty list elements. `no-cache` together with `max-age=0`, and `private` together with `no-store`, are legal combinations in which one directive is contained in the other, and are not flagged. Nor is a response's `no-store` with `public` beside `must-understand`: RFC 9111 §5.2.2.3 asks for the `no-store` there as a fallback for caches that do not implement `must-understand`, and has one that does ignore it, so to that cache the `public` is live.

## Violations

- [cache_control_freshness_conflicting](../violations/cache_control_freshness_conflicting.md) — A Cache-Control freshness directive is given more than one value
- [cache_control_storage_conflicting](../violations/cache_control_storage_conflicting.md) — Two Cache-Control directives disagree about storing the response

## Specifications

- [RFC 9111 §5.2.2](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2): Response directives: public (§5.2.2.9), private (§5.2.2.7), no-store (§5.2.2.5), max-age/s-maxage
- [RFC 9111 §5.2.2.5](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2.5): `no-store` — a cache MUST NOT store any part of the request or the response, and MUST NOT use the response to satisfy another request
- [RFC 9111 §5.2.2.7](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2.7): private — the unqualified form's prohibition on a shared cache storing the response at all, the argument syntax `#field-name`, the qualified form defined as an argument listing one or more field names, and the Note that caches often handle it as an unqualified private
- [RFC 9111 §5.2.2.9](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2.9): `public` — a cache MAY store the response even where it would otherwise be prohibited
- [RFC 9111 §4.2.1](https://www.rfc-editor.org/rfc/rfc9111.html#section-4.2.1): Calculating Freshness Lifetime — the order a cache consults `s-maxage`, `max-age` and `Expires` in, and what it may do when one directive is present more than once
- [RFC 9110 §5.6.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.1): The list construct — `1#element => element *( OWS "," OWS element )`, and the sender's MUST NOT against an empty element

## Configuration

```toml
[rules.caching_directive_interaction]
enabled = true
```

## Examples

### ✅ Good

```http
Cache-Control: public, max-age=3600
```

### ✅ Good (`private` is contained in `no-store`; the pair agrees)

```http
Cache-Control: private, no-store
```

### ✅ Good (the `no-store` is for caches that do not implement `must-understand`)

```http
HTTP/1.1 200 OK
Cache-Control: max-age=600, must-understand, no-store, public
```

### ❌ Bad

```http
Cache-Control: public, private
Cache-Control: no-store, public
Cache-Control: max-age=60, max-age=30
```
