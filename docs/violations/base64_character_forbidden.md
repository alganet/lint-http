<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# base64_character_forbidden

Value holds an octet outside the base64 alphabet

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 4648 §3.3](https://www.rfc-editor.org/rfc/rfc4648.html#section-3.3): Interpretation of non-alphabet characters — a MUST to reject data outside the base alphabet, unless the referring specification says otherwise

## Configuration

```toml
[violations.base64_character_forbidden]
# Value holds an octet outside the base64 alphabet
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [basic_auth_base64_valid](../rules/basic_auth_base64_valid.md)
- [digest_header_syntax](../rules/digest_header_syntax.md)
- [sec_websocket_headers_consistent](../rules/sec_websocket_headers_consistent.md)
