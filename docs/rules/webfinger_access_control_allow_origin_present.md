<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# WebFinger Answers Cross-Origin Requests with CORS

## Description

Reads a `2xx` answering a `GET` for `/.well-known/webfinger` whose request carried `Origin`, the request a browser's cross-origin fetch makes. RFC 7033 §5 has every WebFinger server include `Access-Control-Allow-Origin`, allowing any origin with `*` unless it means to restrict access, in which case it sends a more restrictive value rather than none. A response without the field fails the CORS check for every origin, so a web client served from anywhere else cannot read the JRD. Reported at `error`, from the MUST.

**Only a request carrying `Origin` is asked.** The servers that do send the field, Mastodon and Lemmy among them, add it to a CORS request alone; a request without `Origin` is not one a browser's cross-origin fetch sends, and reading it would report them for a header their browser clients get. What the value allows is not judged here.

## Violations

- [webfinger_access_control_allow_origin_missing](../violations/webfinger_access_control_allow_origin_missing.md) — A WebFinger response to a cross-origin request carries no Access-Control-Allow-Origin

## Specifications

- [RFC 7033 §5](https://www.rfc-editor.org/rfc/rfc7033.html#section-5): Cross-Origin Resource Sharing (CORS) — servers MUST include Access-Control-Allow-Origin in responses, SHOULD allow any origin, and a server restricting access SHOULD send a more restrictive value

## Configuration

```toml
[rules.webfinger_access_control_allow_origin_present]
enabled = true
```

## Examples

### ✅ Good

```http
GET /.well-known/webfinger?resource=acct:alice@example.com HTTP/1.1
Host: example.com
Origin: https://client.example

HTTP/1.1 200 OK
Content-Type: application/jrd+json
Access-Control-Allow-Origin: *
```

### ❌ Bad (a web client on another origin cannot read the JRD)

```http
GET /.well-known/webfinger?resource=acct:alice@example.com HTTP/1.1
Host: example.com
Origin: https://client.example

HTTP/1.1 200 OK
Content-Type: application/jrd+json
```
