<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# webfinger_access_control_allow_origin_missing

A WebFinger response to a cross-origin request carries no Access-Control-Allow-Origin

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 7033 §5](https://www.rfc-editor.org/rfc/rfc7033.html#section-5): Cross-Origin Resource Sharing (CORS) — servers MUST include Access-Control-Allow-Origin in responses, SHOULD allow any origin, and a server restricting access SHOULD send a more restrictive value

## Configuration

```toml
[violations.webfinger_access_control_allow_origin_missing]
# A WebFinger response to a cross-origin request carries no Access-Control-Allow-Origin
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [webfinger_access_control_allow_origin_present](../rules/webfinger_access_control_allow_origin_present.md)
