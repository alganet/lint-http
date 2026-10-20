<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# 205 Reset Content Carries No Content

## Description

Reports a `205 (Reset Content)` response that carries content. RFC 9110 §15.3.6: "Since the 205 status code implies that no additional content will be provided, a server MUST NOT generate content in a 205 response." The status asks the user agent to reset the view its request was submitted from, and content handed with it is something to show instead.

**Content generated, not framing.** Unlike `1xx`, `204` and `304`, which end at their header section whatever their fields say (`no_body_for_1xx_204_304`), a `205` is framed as any response is, so `Content-Length: 0` on it conforms. What is reported is content octets received or, where the capture holds none, a `Content-Length` above zero on a response that does not answer `HEAD`, whose content is never sent.

## Violations

- [status_205_content_forbidden](../violations/status_205_content_forbidden.md) — A 205 Reset Content response carries content

## Specifications

- [RFC 9110 §15.3.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.6): 205 Reset Content — the server desires that the user agent reset the document view, and MUST NOT generate content; the framing is ordinary, so a Content-Length of 0 conforms

## Configuration

```toml
[rules.status_205_reset_content]
enabled = true
```

## Examples

### ✅ Good (a Content-Length of 0 is ordinary framing on a 205)

```http
HTTP/1.1 205 Reset Content
Content-Length: 0
```

### ❌ Bad (a 205 declaring content it generated)

```http
HTTP/1.1 205 Reset Content
Content-Type: text/plain
Content-Length: 2

ok
```
