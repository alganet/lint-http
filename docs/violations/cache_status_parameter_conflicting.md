<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# cache_status_parameter_conflicting

A Cache-Status member says its cache both satisfied the request and forwarded it

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 9211 §2](https://www.rfc-editor.org/rfc/rfc9211.html#section-2): The Cache-Status HTTP Response Header Field — a List whose members each identify a cache, an identifier that MUST be a String or Token, and the eight parameters (hit, fwd, fwd-status, ttl, stored, collapsed, key, detail) with the type of each

## Configuration

```toml
[violations.cache_status_parameter_conflicting]
# A Cache-Status member says its cache both satisfied the request and forwarded it
severity = "warn"
```

## Reported By

- [cache_status_valid](../rules/cache_status_valid.md)
