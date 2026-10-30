<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# A Script or Stylesheet Load Gets a Type It Accepts

## Description

Reads a successful response to a script or stylesheet load against the two steps Fetch runs on every response before a page sees it.

**What is refused.** Fetch §3.6.1: a response carrying `X-Content-Type-Options: nosniff` is refused to a script-like destination unless its type is a JavaScript MIME type, and to a stylesheet unless it is `text/css`. Fetch §2.10: a script-like destination is refused every `audio/`, `image/` and `video/` type and `text/csv`, with or without the field. Either way main fetch turns the response into a network error, so the script never runs and the stylesheet never applies. The type is the one Fetch extracts from every `Content-Type` line, the last value that parses; a response with none that parses is refused under nosniff too.

**Which loads are read.** The destination is the request's `Sec-Fetch-Dest`, and the load must be from the response's own site: `Sec-Fetch-Site` `same-origin` or `same-site`. Refusing another site's page the response as script is what nosniff exists for — an API's JSON or a page's HTML loaded by a `<script>` elsewhere is refused by design — and nothing in the exchange tells that load from a third party's broken embed. A request without either field is not read, and neither is a `204` or `205`, which has no content to run.

**What this rule does not decide.** Whether a response should carry nosniff at all is `x_content_type_options_present`'s; whether its `Content-Type` is well formed is `content_type_valid`'s.

## Violations

- [content_type_destination_conflicting](../violations/content_type_destination_conflicting.md) — A script or stylesheet load is answered with a type it refuses

## Specifications

- [Fetch §3.6.1](https://fetch.spec.whatwg.org/#should-response-to-request-be-blocked-due-to-nosniff?): Should response to request be blocked due to nosniff? — a script-like destination refused anything but a JavaScript MIME type, a style destination anything but `text/css`
- [Fetch §2.10](https://fetch.spec.whatwg.org/#should-response-to-request-be-blocked-due-to-mime-type?): Should response to request be blocked due to its MIME type? — a script-like destination refused `audio/*`, `image/*`, `video/*` and `text/csv`

## Configuration

```toml
[rules.content_type_and_destination_consistent]
enabled = true
```

## Examples

### ✅ Good

```http
GET /app.js HTTP/1.1
Sec-Fetch-Dest: script
Sec-Fetch-Site: same-origin

HTTP/1.1 200 OK
Content-Type: text/javascript
X-Content-Type-Options: nosniff
```

### ❌ Bad a page's own script served as text/plain under nosniff

```http
GET /app.js HTTP/1.1
Sec-Fetch-Dest: script
Sec-Fetch-Site: same-origin

HTTP/1.1 200 OK
Content-Type: text/plain
X-Content-Type-Options: nosniff
```

### ❌ Bad a stylesheet served as text/html under nosniff

```http
GET /site.css HTTP/1.1
Sec-Fetch-Dest: style
Sec-Fetch-Site: same-site

HTTP/1.1 200 OK
Content-Type: text/html
X-Content-Type-Options: nosniff
```
