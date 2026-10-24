<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Cache Control And Pragma Consistent

## Description

Reports the deprecated `Pragma` field wherever it appears, and one contradiction it takes part in.

**The deprecation is not direction-specific.** RFC 9111 § 5.4 opens by naming the `Pragma` *request* header field and closes with "this specification deprecates Pragma"; the field registry in § 11 records its status as `deprecated` with no direction attached. So a request carrying one is reported, which is the deprecated thing being done, and a response carrying one is reported too — there the field was never given a meaning at all, which § 5.4's Note states when it says `Pragma: no-cache` cannot stand in for `Cache-Control: no-cache` in a response. One entry, one retired field, and the message names which side wrote it.

**Except where a later specification requires it.** RFC 6749 § 5.1 obliges an OAuth 2.0 authorization server to write `Pragma: no-cache` beside `Cache-Control: no-store` on any response containing tokens, and RFC 9111 deprecates the field without updating that sentence. So a response whose content is a token response, a JSON object carrying the `access_token` and `token_type` members § 5.1 makes required, each a non-empty string, is not reported for a `Pragma` of `no-cache`. A token response whose `Pragma` says something else is still reported, and so is one the capture cannot read as that object.

**Nor where Fetch writes it.** Fetch's HTTP-network-or-cache fetch appends `Pragma: no-cache` to a request sent for a reload, and `Cache-Control: no-cache` beside it when the request has none, so a browser's reload carries both. A request whose `Pragma` says `no-cache` and nothing else, beside a `Cache-Control` holding `no-cache`, is that pair and is not reported; a `Pragma` beside any other `Cache-Control`, or alone, still is.

**The contradiction is a heuristic and says so.** `Pragma: no-cache` asks a cache to validate with the origin and `Cache-Control: only-if-cached` asks it to answer from what it holds or fail, so a request carrying both asks for opposite things. No sentence forbids the combination.

What a `Pragma` value may contain is `pragma_token_valid`'s question, not this rule's.

## Violations

- [pragma_conflicting](../violations/pragma_conflicting.md) — A request asks for no-cache and only-if-cached at once
- [pragma_obsolete](../violations/pragma_obsolete.md) — A message carries a field this specification deprecates

## Specifications

- [RFC 9111 §5.4](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.4): Pragma — defined for HTTP/1.0 caches so a client could ask for `no-cache`, superseded by `Cache-Control`, deprecated by this specification, and never given a meaning in a response at all
- [RFC 6749 §5.1](https://www.rfc-editor.org/rfc/rfc6749.html#section-5.1): Successful Response — the token parameters at the top level of a JSON object, and the authorization server's MUST to write `Cache-Control: no-store` and `Pragma: no-cache` on any response containing tokens
- [Fetch §4.6](https://fetch.spec.whatwg.org/#http-network-or-cache-fetch): HTTP-network-or-cache fetch — for the "no-store" and "reload" cache modes a user agent appends `Pragma: no-cache` and, where the request has none, `Cache-Control: no-cache`, and selects no stored response

## Configuration

```toml
[rules.cache_control_and_pragma_consistent]
enabled = true
```

## Examples

### ✅ Good

```http
GET /resource HTTP/1.1
Host: example.com
Cache-Control: no-cache, max-age=0

HTTP/1.1 200 OK
Cache-Control: no-cache
```

### ✅ Good (an OAuth 2.0 token response, which RFC 6749 § 5.1 requires to carry the field)

```http
HTTP/1.1 200 OK
Content-Type: application/json;charset=UTF-8
Cache-Control: no-store
Pragma: no-cache

{"access_token":"2YotnFZFEjr1zCsicMWpAA","token_type":"example","expires_in":3600}
```

### ✅ Good (a browser's reload, which Fetch writes with both fields)

```http
GET /resource HTTP/1.1
Host: example.com
Pragma: no-cache
Cache-Control: no-cache
```

### ❌ Bad — a request carries the deprecated field

```http
GET /resource HTTP/1.1
Host: example.com
Pragma: no-cache

# The direction § 5.4 defines, and the one it deprecates
```

### ❌ Bad — and the two directives ask for opposite things

```http
GET /resource HTTP/1.1
Host: example.com
Pragma: no-cache
Cache-Control: only-if-cached

# Contradictory directives: 'no-cache' requests should not force 'only-if-cached'
```

### ❌ Bad

```http
HTTP/1.1 200 OK
Pragma: no-cache

# 'Pragma' in responses has unspecified semantics; state the policy in 'Cache-Control'
```

```http
HTTP/1.1 200 OK
Pragma: foo

# Any Pragma in responses is discouraged; prefer Cache-Control
```
