<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Activate Storage Access Valid

## Description

Validate the `Activate-Storage-Access` response header, with which a server asks the user agent to activate an existing storage-access permission: `load` before loading a document, or `retry` to send the request again with unpartitioned cookies. Storage Access Headers § 4.2 makes it a Structured Field Item whose value is a Token, and defines one parameter, `allowed-origin`, a String.

The rule reads what § 4.2's two checks do with an Item that parsed, and reports each header the user agent reads and then ignores:

- a value that is not a Token (`"load"`), or a Token other than `load` and `retry` (`Load`: Tokens keep their case);
- a `retry` with no `allowed-origin`, which the retry check refuses outright;
- an `allowed-origin` that is neither a String nor the Token `*`;
- an `allowed-origin` String that is the String `"*"`, which matches no origin (the wildcard is the Token `*`), or that is not the request origin's serialization, asked only of a request whose `Sec-Fetch-Storage-Access` is `inactive`, the one the retry check runs for; an `Origin` writing a default port out or a capital is compared as it serializes.

Whether the line parses as an Item at all is `structured_headers_valid`'s finding, as is the field written on two lines.

## Violations

- [activate_storage_access_allowed_origin_conflicting](../violations/activate_storage_access_allowed_origin_conflicting.md) — An allowed-origin names another origin than the request's, so nothing is retried
- [activate_storage_access_allowed_origin_malformed](../violations/activate_storage_access_allowed_origin_malformed.md) — An allowed-origin is neither a String nor the Token *, so nothing is retried
- [activate_storage_access_allowed_origin_missing](../violations/activate_storage_access_allowed_origin_missing.md) — Activate-Storage-Access: retry names no allowed-origin, so nothing is retried
- [activate_storage_access_value_invalid](../violations/activate_storage_access_value_invalid.md) — Activate-Storage-Access names neither load nor retry
- [activate_storage_access_value_malformed](../violations/activate_storage_access_value_malformed.md) — Activate-Storage-Access is not a Token, so neither check reads it

## Specifications

- [Storage Access Headers §4.2](https://privacycg.github.io/storage-access-headers/#activate-storage-access-header): Storage Access Headers (Privacy CG) — `Activate-Storage-Access`: an sf-token, `load` or `retry`, with an `allowed-origin` parameter the retry check requires

## Configuration

```toml
[rules.activate_storage_access_valid]
enabled = true
```

## Examples

### ✅ Good activate storage access before loading the document

```http
HTTP/1.1 200 OK
Activate-Storage-Access: load
```

### ✅ Good retry with unpartitioned cookies, for any embedder

```http
HTTP/1.1 401 Unauthorized
Activate-Storage-Access: retry; allowed-origin=*
```

### ❌ Bad Tokens keep their case, so `Load` is not `load`

```http
HTTP/1.1 200 OK
Activate-Storage-Access: Load
```

### ❌ Bad the value is a Token, and a String is read by neither check

```http
HTTP/1.1 200 OK
Activate-Storage-Access: "load"
```

### ❌ Bad an allowed-origin is a String or the Token `*`

```http
HTTP/1.1 401 Unauthorized
Activate-Storage-Access: retry; allowed-origin=example
```

### ❌ Bad a retry names the embedder it trusts, and this one names none

```http
HTTP/1.1 401 Unauthorized
Activate-Storage-Access: retry
```

### ❌ Bad the wildcard is the Token `*`, and the String matches no origin

```http
HTTP/1.1 401 Unauthorized
Activate-Storage-Access: retry; allowed-origin="*"
```
