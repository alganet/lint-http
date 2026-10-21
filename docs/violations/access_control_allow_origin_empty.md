<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# access_control_allow_origin_empty

Access-Control-Allow-Origin is written with no value on it

## Message

Access-Control-Allow-Origin is written with no value, which matches no origin, so the CORS check shares the response with nobody: write the requesting origin, or *

## Obligation

**A value that does not derive from the ABNF production it cites.** The production states no keyword; what obliges it is RFC 9110 §2.2 — "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules" — which binds the sender, so a finding here reports at `error` by default.

## Specifications

- [Fetch §3.3.4](https://fetch.spec.whatwg.org/#http-new-header-syntax): `Access-Control-Allow-Origin = origin-or-null / wildcard` — one value, no list form, and `null` case-sensitive through `origin-or-null`

## Configuration

```toml
[violations.access_control_allow_origin_empty]
# Access-Control-Allow-Origin is written with no value on it
# GRAMMAR obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [access_control_allow_origin_valid](../rules/access_control_allow_origin_valid.md)
