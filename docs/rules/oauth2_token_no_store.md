<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# OAuth 2.0 Token Response Not Stored

## Description

Reports an OAuth 2.0 token response whose `Cache-Control` does not carry `no-store`. RFC 6749 §5.1 binds the authorization server: it "MUST include the HTTP \"Cache-Control\" response header field with a value of \"no-store\" in any response containing tokens". An access token is a bearer credential, and `no-store` is the directive that forbids every cache to keep any part of the response, so a token response without it can leave the token with a cache that hands it to whoever asks next.

**What a token response is, is read from the content**, because the sentence is about the content: a JSON object carrying `access_token` and `token_type` at its top level, the two members §5.1 makes REQUIRED, each a non-empty string as §5.1's values are. A §5.2 error a serializer wrote with `"access_token": null` holds no token. The status and the `Content-Type` do not decide it, and neither does the request that asked for it. A body the capture cannot read as that object — none for the exchange, octets under a coding the capture did not undo, a body cut short, a body that is not an object — is not reported.

**Any `Cache-Control` carrying `no-store` answers the sentence**, whatever else it carries: `no-cache, no-store, max-age=0, must-revalidate` is a common spelling and says the same thing to a cache. That includes `must-understand, no-store`, which is the value the sentence names and is not reported, though it does not say the same thing to every cache: RFC 9111 §5.2.2.3 has a cache that implements `must-understand` ignore the `no-store` when it understands the status code, so such a cache may keep the token. A response that is not storable for other reasons is still reported, because the MUST is about what the server writes.

**The sentence's other half is not reported.** It also asks for `Pragma: no-cache`, a field RFC 9111 §5.4 deprecates and never defined for a response; `cache_control_and_pragma_consistent` declines its `pragma_obsolete` finding on a token response carrying that field, and no entry reports its absence.

## Violations

- [oauth2_token_no_store_missing](../violations/oauth2_token_no_store_missing.md) — A token response does not forbid caches to store it

## Specifications

- [RFC 6749 §5.1](https://www.rfc-editor.org/rfc/rfc6749.html#section-5.1): Successful Response — the token parameters at the top level of a JSON object, and the authorization server's MUST to write `Cache-Control: no-store` and `Pragma: no-cache` on any response containing tokens
- [RFC 9111 §5.2.2.5](https://www.rfc-editor.org/rfc/rfc9111.html#section-5.2.2.5): no-store: a cache MUST NOT store any part of the response, which is what keeps a token out of it

## Configuration

```toml
[rules.oauth2_token_no_store]
enabled = true
```

## Examples

### ✅ Good RFC 6749 §5.1's own example

```http
HTTP/1.1 200 OK
Content-Type: application/json;charset=UTF-8
Cache-Control: no-store
Pragma: no-cache

{"access_token":"2YotnFZFEjr1zCsicMWpAA","token_type":"example","expires_in":3600}
```

### ✅ Good (other directives beside `no-store` say the same thing to a cache)

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: no-cache, no-store, max-age=0, must-revalidate

{"access_token":"2YotnFZFEjr1zCsicMWpAA","token_type":"Bearer"}
```

### ❌ Bad — no Cache-Control at all

```http
HTTP/1.1 200 OK
Content-Type: application/json

{"access_token":"2YotnFZFEjr1zCsicMWpAA","token_type":"Bearer"}
```

### ❌ Bad — a lifetime a cache may store the token for

```http
HTTP/1.1 200 OK
Content-Type: application/json
Cache-Control: private, max-age=3600

{"access_token":"2YotnFZFEjr1zCsicMWpAA","token_type":"Bearer"}
```
