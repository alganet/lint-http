<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Clear Site Data Present

## Description

Checks that configured logout paths include a `Clear-Site-Data` header so client-side storage (cookies, cache, storage) is cleared on logout.

A user agent acts on the header only for a response whose URL is potentially trustworthy, so a sign-out reached over plain `http` on a host other than this machine (`localhost` and the loopback addresses are trusted) is not asked: the header would clear nothing there.

## Violations

- [clear_site_data_missing](../violations/clear_site_data_missing.md) — A sign-out response does not ask the client to clear its storage

## Specifications

- [Clear-Site-Data §3.1](https://www.w3.org/TR/clear-site-data/#header): The `Clear-Site-Data` HTTP response header field (its purpose; §1.1.1 is the sign-out example this finding encodes)
- [MDN Clear-Site-Data](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Clear-Site-Data): Clear-Site-Data

## Configuration

```toml
[rules.clear_site_data_present]
enabled = true
paths = ["/logout", "/signout", "/auth/logout", "/api/v1/logout"]

# Correctness rules examples
```

## Examples

### ✅ Good Response

```http
POST /logout HTTP/1.1
Host: example.com

HTTP/1.1 200 OK
Content-Type: application/json
Clear-Site-Data: "*"
```

### ❌ Bad Response

```http
POST /logout HTTP/1.1
Host: example.com

HTTP/1.1 200 OK
Content-Type: application/json
# Missing Clear-Site-Data
```

### ✅ Good Response over plain http, where a user agent would clear nothing

```http
POST http://example.com/logout HTTP/1.1
Host: example.com

HTTP/1.1 200 OK
Content-Type: application/json
```
