<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Access-Control Allow Credentials When Origin

## Description

This rule reads the Cross-Origin Resource Sharing (CORS) response headers that decide whether a response may be shared with credentials, and asks two things.

**The value.** `Access-Control-Allow-Credentials` carries one value and the CORS check compares it as bytes: `true` returns success and every other value falls through to the algorithm's failure. So `TRUE`, `false`, `1` or anything else is a header that is present and shares nothing, and is reported as that. The comparison here used to be case-insensitive, which told an operator that `TRUE` had enabled credentialed sharing. Without an `Access-Control-Allow-Origin` the check fails before it reads this field, so such a value is a dead line and is reported as one; `true` or `false` alone is left to the field that is missing.

**The pairing.** A value of `true` beside an `Access-Control-Allow-Origin` of `*` turns nothing on. No sentence forbids the pair, and the wildcard still shares with a request that carries no credentials, for which the CORS check never reads this field. A credentialed request must match the byte-serialized origin instead, which `*` never is. A server sending both is advertising a sharing it will never get, and the repair depends on what it wanted: the requesting origin in place of `*` to share with credentials, or no credentials line to share without them. The pairing is asked only of a response the CORS check may read: every request it reads carries `Origin`, and a server that echoes the requesting origin when one is sent commonly answers `*` when none is. Carrying `Origin` is not enough, because Fetch appends it to every request whose method is neither `GET` nor `HEAD`: a same-origin `POST`, a form posted from another origin (`Sec-Fetch-Mode: navigate`) and a beacon (`no-cors`) carry it, and no CORS check reads their responses.

The origin header is only compared with `*` here, as the CORS check compares it: the whole value, its lines joined. A list holding a `*` member, or `*` written on two lines, is not the wildcard and shares with no request, credentialed or not; what its value may be is `access_control_allow_origin_valid`'s finding.

**The wildcard in a list.** A `true` beside an origin that is not `*` shares with credentialed requests, and for exactly those a `*` in `Access-Control-Allow-Headers`, `Access-Control-Allow-Methods` or `Access-Control-Expose-Headers` is no wildcard: Fetch counts it as one only for a request without credentials, so it matches a name `*` and nothing else. Each field is asked of the response it is read from: the two `Allow` fields of the ok answer to a preflight, `Expose-Headers` of every other response a CORS check may read.

## Violations

- [access_control_allow_credentials_conflicting](../violations/access_control_allow_credentials_conflicting.md) — Access-Control-Allow-Credentials claims `true` beside a wildcard origin
- [access_control_allow_credentials_invalid](../violations/access_control_allow_credentials_invalid.md) — Access-Control-Allow-Credentials was written to share with credentials and shares nothing
- [access_control_allow_credentials_redundant](../violations/access_control_allow_credentials_redundant.md) — Access-Control-Allow-Credentials states the `false` its own absence states
- [access_control_wildcard_ignored](../violations/access_control_wildcard_ignored.md) — A CORS `*` is written beside credentials, for which it is no wildcard

## Specifications

- [MDN Access-Control-Allow-Credentials](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Credentials): Access-Control-Allow-Credentials
- [MDN Access-Control-Allow-Origin](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin): Access-Control-Allow-Origin
- [Fetch §3.3.4](https://fetch.spec.whatwg.org/#http-new-header-syntax): `Access-Control-Allow-Credentials` value ABNF — one literal, byte case-sensitive, among the CORS header productions
- [Fetch §4.10](https://fetch.spec.whatwg.org/#concept-cors-check): Fetch CORS check — `*` succeeds only for non-credentialed requests, so `*` paired with `Access-Control-Allow-Credentials: true` can never authorize a credentialed request (the two cited steps)
- [Fetch §4.8](https://fetch.spec.whatwg.org/#cors-preflight-fetch): CORS-preflight fetch — a `*` in the allowed methods or headers matches only when the request's credentials mode is not "include"
- [Fetch §4.1](https://fetch.spec.whatwg.org/#main-fetch): Main fetch — `Access-Control-Expose-Headers: *` exposes every header only when the request's credentials mode is not "include"

## Configuration

```toml
[rules.access_control_allow_credentials_when_origin]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://example.com
Access-Control-Allow-Credentials: true
```

### ✅ Good (no credentials)

```http
HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
```

### ❌ Bad (wildcard with credentials)

```http
GET /data HTTP/1.1
Host: api.example.com
Origin: https://app.example.com

HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
Access-Control-Allow-Credentials: true
```

### ✅ Good (no `Origin`: no CORS check reads the response)

```http
GET /data HTTP/1.1
Host: api.example.com

HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
Access-Control-Allow-Credentials: true
```

### ✅ Good (a same-origin `POST` carries `Origin`, and no CORS check reads its response)

```http
POST /data HTTP/1.1
Host: api.example.com
Origin: https://api.example.com

HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
Access-Control-Allow-Credentials: true
```

### ❌ Bad (`false` is what omitting the field already says)

```http
HTTP/1.1 200 OK
Access-Control-Allow-Origin: https://example.com
Access-Control-Allow-Credentials: false
```

### ❌ Bad (with credentials, `*` names a header called `*`, so `X-Token` is refused)

```http
OPTIONS /data HTTP/1.1
Host: api.example.com
Origin: https://app.example.com
Access-Control-Request-Method: POST
Access-Control-Request-Headers: x-token

HTTP/1.1 204 No Content
Access-Control-Allow-Origin: https://app.example.com
Access-Control-Allow-Credentials: true
Access-Control-Allow-Methods: POST
Access-Control-Allow-Headers: *
```
