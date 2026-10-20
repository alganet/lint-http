<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# cache_status_member_invalid

A Cache-Status member identifies its cache with something other than a String or Token

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9211 §2](https://www.rfc-editor.org/rfc/rfc9211.html#section-2): The Cache-Status HTTP Response Header Field — a List whose members each identify a cache, an identifier that MUST be a String or Token, and the eight parameters (hit, fwd, fwd-status, ttl, stored, collapsed, key, detail) with the type of each

## Configuration

```toml
[violations.cache_status_member_invalid]
# A Cache-Status member identifies its cache with something other than a String or Token
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [cache_status_valid](../rules/cache_status_valid.md)
