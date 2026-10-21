<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# cookie_secure_ignored

A Secure cookie is sent over a scheme that is not secure

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

**It departs from that level.** The MUST is § 5.4's and binds the user agent that sent the field. The store it is judged against is the proxy's rebuilding of the Set-Cookie lines it saw, and a replacement without Secure on an exchange that did not pass through here would make the request right, the doubt that holds `cookie_scope_ignored` at info. What is lost here is the value itself, in clear text, so it stops one level above that sibling.

## Specifications

- [RFC 6265 §5.4](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.4): The Cookie Header — the algorithm a user agent MUST use to compute the cookie-string, whose first step excludes a cookie whose path does not path-match and one whose secure-only-flag is set on a scheme that is not secure

## Configuration

```toml
[violations.cookie_secure_ignored]
# A Secure cookie is sent over a scheme that is not secure
# MUST obliges the sender, so this defaults to error.
# Departs from that: The MUST is § 5.4's and binds the user agent that sent the field. The store it is judged against is the proxy's rebuilding of the Set-Cookie lines it saw, and a replacement without Secure on an exchange that did not pass through here would make the request right, the doubt that holds `cookie_scope_ignored` at info. What is lost here is the value itself, in clear text, so it stops one level above that sibling.
severity = "warn"
```

## Reported By

- [cookie_lifecycle](../rules/cookie_lifecycle.md)
