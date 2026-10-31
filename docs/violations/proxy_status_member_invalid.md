<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# proxy_status_member_invalid

A Proxy-Status member identifies its intermediary with something other than a String or Token

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9209 §2](https://www.rfc-editor.org/rfc/rfc9209.html#section-2): The Proxy-Status HTTP Response Header Field — a List whose members each identify an intermediary, an identifier that MUST be a String or Token, the parameters error, next-hop, next-protocol, received-status and details with the type of each, and the parameters each proxy error type defines in §2.3

## Configuration

```toml
[violations.proxy_status_member_invalid]
# A Proxy-Status member identifies its intermediary with something other than a String or Token
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [proxy_status_valid](../rules/proxy_status_valid.md)
