<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Change Password URL Redirects Temporarily

## Description

Reads the response to a GET or HEAD for `/.well-known/change-password`, the URL a password manager opens to send a user to the page where a password is changed.

**The draft has the server redirect it with 302, 303 or 307**, and its note says that restricts servers to temporary codes: the URL is an indirection, so the page behind it can move while clients keep asking the same URL. A `301` or `308` says the well-known URL itself has moved, and RFC 9110 §15.4.2 has a 301 suggest that a user agent with link-editing capability replace its reference with the target. Reported at `warn`, from the draft's "should", which its conformance section reads as RFC 2119's SHOULD.

**Nothing else is judged.** A `404` is an origin with no such URL, which is allowed. A `200` may be the HTML page with a refresh the draft permits, and a capture cannot tell it from the change password page itself, which the draft forbids there. Where the redirect points is not read either.

## Violations

- [change_password_status_invalid](../violations/change_password_status_invalid.md) — The change password URL redirects permanently, where the draft asks for a temporary redirect

## Specifications

- [Change Password URL §3](https://w3c.github.io/webappsec-change-password-url/#semantics): Change Password URLs — the server redirects the URL with 302, 303 or 307, and its note says that restricts it to temporary codes
- [RFC 9110 §15.4.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4.2): 301 Moved Permanently — future references ought to use the target, and a user agent with link-editing capability can replace its reference

## Configuration

```toml
[rules.change_password_url_redirect_valid]
enabled = true
```

## Examples

### ✅ Good

```http
GET /.well-known/change-password HTTP/1.1
Host: example.com

HTTP/1.1 302 Found
Location: /settings/password
```

### ❌ Bad (a permanent redirect says the well-known URL itself moved)

```http
GET /.well-known/change-password HTTP/1.1
Host: example.com

HTTP/1.1 301 Moved Permanently
Location: /settings/password
```
