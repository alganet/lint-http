<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# bearer_error_unsolicited

A Bearer challenge reports an error to a request that presented no access token

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [RFC 6750 §3.1](https://www.rfc-editor.org/rfc/rfc6750.html#section-3.1): Error Codes — invalid_request on a 400, invalid_token on a 401, insufficient_scope on a 403, and no error information answering a request that carried no authentication

## Configuration

```toml
[violations.bearer_error_unsolicited]
# A Bearer challenge reports an error to a request that presented no access token
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [bearer_challenge_valid](../rules/bearer_challenge_valid.md)
