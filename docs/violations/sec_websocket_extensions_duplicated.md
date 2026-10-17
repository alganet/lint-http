<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# sec_websocket_extensions_duplicated

A 101 writes Sec-WebSocket-Extensions on more than one line

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 6455 §11.3.2](https://www.rfc-editor.org/rfc/rfc6455.html#section-11.3.2): Sec-WebSocket-Extensions — may appear on several lines of a request, and MUST NOT appear more than once in a response

## Configuration

```toml
[violations.sec_websocket_extensions_duplicated]
# A 101 writes Sec-WebSocket-Extensions on more than one line
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [websocket_handshake_valid](../rules/websocket_handshake_valid.md)
