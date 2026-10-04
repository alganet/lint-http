<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Bearer Challenge Valid

## Description

Reports a `Bearer` challenge that breaks what RFC 6750 §3 and §3.1 say of it. §3 writes the challenge as RFC 9110 §11.2's auth-param list and narrows it: "This scheme MUST be followed by one or more auth-param values", so a bare `Bearer` or a `Bearer` followed by a `token68` is reported; and the `scope`, `error`, `error_description` and `error_uri` attributes admit only printable US-ASCII without DQUOTE or backslash (and `error_uri` no space), measured after `quoted-string` processing, so an escaped quote or a description in another script is reported though the field's grammar carries it.

**§3.1 ties each error code to a status**: `invalid_request` to 400, `invalid_token` to 401, `insufficient_scope` to 403, each a SHOULD, because a client acts on the status first and a 401 invites it to fetch a new token. An extension code names no status and is not read. **A 401 refusing a token the request sent owes the `error` attribute**, which the server SHOULD include to give the client "the reason why the access request was declined"; and **a request that presented no access token gets no error information**: "the resource server SHOULD NOT include an error code or other error information". A token counts as presented in `Authorization` (under `Bearer`, or `DPoP`), in the query's `access_token` parameter, or possibly in a form-encoded body or a cookie, which this rule does not read and so treats as presented.

Both `WWW-Authenticate` and `Proxy-Authenticate` are read for the challenge's shape and characters, since RFC 6750 §1 declines to preclude the scheme's use for proxy authentication. The error-code readings are about a resource server's statuses and read `WWW-Authenticate` only. The challenge's grammar — an unclosed `quoted-string`, a parameter written twice — is `www_authenticate_challenge_syntax`'s and is not reported here.

## Violations

- [bearer_challenge_attribute_character_forbidden](../violations/bearer_challenge_attribute_character_forbidden.md) — A Bearer challenge attribute holds a character outside the set its definition allows
- [bearer_challenge_parameter_missing](../violations/bearer_challenge_parameter_missing.md) — A Bearer challenge carries no auth-param
- [bearer_error_missing](../violations/bearer_error_missing.md) — A Bearer challenge refusing a presented token does not say why
- [bearer_error_status_conflicting](../violations/bearer_error_status_conflicting.md) — A Bearer error code is sent on a status its definition does not name
- [bearer_error_unsolicited](../violations/bearer_error_unsolicited.md) — A Bearer challenge reports an error to a request that presented no access token

## Specifications

- [RFC 6750 §3](https://www.rfc-editor.org/rfc/rfc6750.html#section-3): The WWW-Authenticate Response Header Field — a Bearer challenge is one or more auth-params, and the characters its scope, error, error_description and error_uri attributes may carry
- [RFC 6750 §3.1](https://www.rfc-editor.org/rfc/rfc6750.html#section-3.1): Error Codes — invalid_request on a 400, invalid_token on a 401, insufficient_scope on a 403, and no error information answering a request that carried no authentication

## Configuration

```toml
[rules.bearer_challenge_valid]
enabled = true
```

## Examples

### ✅ Good (a request with no token, and the challenge alone)

```http
> GET /resource HTTP/1.1
> Host: server.example.com

< HTTP/1.1 401 Unauthorized
< WWW-Authenticate: Bearer realm="example"
```

### ✅ Good (an expired token, reported on the status its code names)

```http
> GET /resource HTTP/1.1
> Host: server.example.com
> Authorization: Bearer mF_9.B5f-4.1JqM

< HTTP/1.1 401 Unauthorized
< WWW-Authenticate: Bearer realm="example", error="invalid_token", error_description="The access token expired"
```

### ❌ Bad (the scheme with no auth-param after it)

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer
```

### ❌ Bad (a DQUOTE the quoted-string carries and the attribute's set does not)

```http
> GET /resource HTTP/1.1
> Host: server.example.com
> Authorization: Bearer mF_9.B5f-4.1JqM

< HTTP/1.1 401 Unauthorized
< WWW-Authenticate: Bearer error="invalid_token", error_description="token \"mF_9\" expired"
```

### ❌ Bad (insufficient_scope belongs on a 403)

```http
> GET /resource HTTP/1.1
> Host: server.example.com
> Authorization: Bearer mF_9.B5f-4.1JqM

< HTTP/1.1 401 Unauthorized
< WWW-Authenticate: Bearer error="insufficient_scope", scope="admin"
```

### ❌ Bad (a token refused with no word on why)

```http
> GET /resource HTTP/1.1
> Host: server.example.com
> Authorization: Bearer mF_9.B5f-4.1JqM

< HTTP/1.1 401 Unauthorized
< WWW-Authenticate: Bearer realm="example"
```

### ❌ Bad (an error reported to a request that sent no token)

```http
> GET /resource HTTP/1.1
> Host: server.example.com

< HTTP/1.1 401 Unauthorized
< WWW-Authenticate: Bearer realm="example", error="invalid_token"
```
