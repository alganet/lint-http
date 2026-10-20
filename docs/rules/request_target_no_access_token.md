<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Request Target No Access Token

## Description

Reports a request whose target carries an `access_token` parameter in its query: an OAuth access token sent the way RFC 6750 §2.3 described. RFC 9700 §4.3.2, which updates RFC 6750, takes the method away: "Clients MUST NOT pass access tokens in a URI query parameter in the way described in Section 2.3 of [RFC6750]." The reason is where a URI goes — browser history, every proxy's and server's access log, a `Referer` sent onward — and none of those records `Authorization`.

**A WebSocket handshake or an `EventSource` request is reported too.** A browser cannot set `Authorization` on either, which is why client libraries put the token in the query, and RFC 6750 §2.3 had excused the method where the header was impossible; RFC 9700 does not, and the handshake's URI is logged like any other. A short-lived single-use ticket in the query, or a cookie, is the repair there.

The parameter is found by its name in the query component (after the first `?`, before any `#`, members separated by `&`). A token in the fragment, as an implicit-grant redirect carries one, is not in the request target and is not read; the finding shows the parameter's length, not the token.

**And the server's half of §2.3.** "Server success (2XX status) responses to these requests SHOULD contain a Cache-Control header with the "private" option": a shared cache keys the response by a URI holding the token. A `2xx` answering such a request whose `Cache-Control` holds neither `private` nor `no-store` is reported at `warn`, about the server.

**And one method per request.** RFC 6750 §2: "Clients MUST NOT use more than one method to transmit the token in each request", so a request carrying `Authorization: Bearer` beside the query parameter is reported at `error` as well.

## Violations

- [access_token_methods_conflicting](../violations/access_token_methods_conflicting.md) — A request sends a bearer token both in Authorization and in its query
- [access_token_response_private_missing](../violations/access_token_response_private_missing.md) — A success answering an access_token in the query is not marked private
- [request_target_access_token_forbidden](../violations/request_target_access_token_forbidden.md) — A request target carries an access token in its query

## Specifications

- [RFC 9700 §4.3.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.3.2): Access Token in Browser History — clients MUST NOT pass access tokens in a URI query parameter as RFC 6750 §2.3 described
- [RFC 6750 §2.3](https://www.rfc-editor.org/rfc/rfc6750.html#section-2.3): URI Query Parameter — the access_token parameter in the request URI's query, which the document already advised against for the logging it invites
- [RFC 6750 §2](https://www.rfc-editor.org/rfc/rfc6750.html#section-2): Authenticated Requests — three methods of sending a bearer token, and a client MUST NOT use more than one in a request

## Configuration

```toml
[rules.request_target_no_access_token]
enabled = true
```

## Examples

### ✅ Good (the token in the header)

```http
GET /resource HTTP/1.1
Host: server.example.com
Authorization: Bearer mF_9.B5f-4.1JqM
```

### ❌ Bad (the token in the query, among other parameters)

```http
GET /resource?access_token=mF_9.B5f-4.1JqM&p=q HTTP/1.1
Host: server.example.com
```

### ❌ Bad (a WebSocket handshake is not excepted)

```http
GET /hub?id=1&access_token=mF_9.B5f-4.1JqM HTTP/1.1
Host: server.example.com
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
Sec-WebSocket-Version: 13
```

### ❌ Bad (the server's half: a success to a query token, cacheable by anyone)

```http
GET /resource?access_token=mF_9.B5f-4.1JqM HTTP/1.1
Host: server.example.com

HTTP/1.1 200 OK
Cache-Control: public, max-age=3600
```

### ❌ Bad (a token in Authorization and another in the query: one method per request)

```http
GET /resource?access_token=mF_9.B5f-4.1JqM HTTP/1.1
Host: server.example.com
Authorization: Bearer mF_9.B5f-4.1JqM
```
