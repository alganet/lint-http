<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# uri_userinfo_character_forbidden

An authority holds an '@' its userinfo does not admit

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**A value that does not derive from the ABNF production it cites.** The production states no keyword; what obliges it is RFC 9110 §2.2 — "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules" — which binds the sender, so a finding here reports at `error` by default.

## Specifications

- [RFC 3986 §3.2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.1): User Information — `userinfo = *( unreserved / pct-encoded / sub-delims / ":" )`, followed by the one `@` that delimits it from the host

## Configuration

```toml
[violations.uri_userinfo_character_forbidden]
# An authority holds an '@' its userinfo does not admit
# GRAMMAR obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [content_location_and_uri_consistent](../rules/content_location_and_uri_consistent.md)
- [link_header_valid](../rules/link_header_valid.md)
- [location_header_uri_valid](../rules/location_header_uri_valid.md)
