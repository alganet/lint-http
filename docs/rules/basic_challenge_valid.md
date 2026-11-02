<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Basic Challenge Valid

## Description

Reports a `Basic` challenge that breaks what RFC 7617 §2 and §2.1 say of it. §2 lists what a challenge carries, and "The authentication parameter 'realm' is REQUIRED": a bare `Basic`, a `Basic` followed by a `token68`, and a `Basic` whose parameters name no realm are reported, since the realm is the protection space a user agent prompts for and keeps credentials under. §2.1's `charset` parameter is advisory and "The only allowed value is \"UTF-8\"", matched without regard to case after `quoted-string` processing; any other value is reported at `warn`, as other values are reserved.

Both `WWW-Authenticate` and `Proxy-Authenticate` are read, since §2 describes a proxy answering with the same challenge on a 407. A parameter §2 does not define is ignored by recipients and is not reported. The challenge's grammar — a realm written as a `token`, an unclosed `quoted-string`, a parameter written twice, a realm whose value is missing — is `www_authenticate_challenge_syntax`'s and `proxy_authenticate_challenge_syntax`'s, and a challenge that grammar refuses is not read for its realm here.

## Violations

- [basic_challenge_charset_invalid](../violations/basic_challenge_charset_invalid.md) — A Basic challenge's charset is a value RFC 7617 does not allow
- [basic_challenge_realm_missing](../violations/basic_challenge_realm_missing.md) — A Basic challenge carries no realm

## Specifications

- [RFC 7617 §2](https://www.rfc-editor.org/rfc/rfc7617.html#section-2): The 'Basic' Authentication Scheme — a challenge's REQUIRED realm, and `user-pass = userid ":" password`, base64-encoded, with control characters forbidden in either half
- [RFC 7617 §2.1](https://www.rfc-editor.org/rfc/rfc7617.html#section-2.1): The 'charset' auth-param — advisory, and "UTF-8" is the only value it allows; others are reserved

## Configuration

```toml
[rules.basic_challenge_valid]
enabled = true
```

## Examples

### ✅ Good (the realm, and the one charset §2.1 allows)

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Basic realm="foo", charset="UTF-8"
```

### ❌ Bad (the scheme with no realm)

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Basic
```

### ❌ Bad (a charset other than UTF-8)

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Basic realm="foo", charset="ISO-8859-1"
```
