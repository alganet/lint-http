<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# access_token_methods_conflicting

A request sends a bearer token both in Authorization and in its query

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 6750 §2](https://www.rfc-editor.org/rfc/rfc6750.html#section-2): Authenticated Requests — three methods of sending a bearer token, and a client MUST NOT use more than one in a request

## Configuration

```toml
[violations.access_token_methods_conflicting]
# A request sends a bearer token both in Authorization and in its query
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [request_target_no_access_token](../rules/request_target_no_access_token.md)
