<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# bearer_error_missing

A Bearer challenge refusing a presented token does not say why

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [RFC 6750 §3](https://www.rfc-editor.org/rfc/rfc6750.html#section-3): The WWW-Authenticate Response Header Field — a Bearer challenge is one or more auth-params, and the characters its scope, error, error_description and error_uri attributes may carry

## Configuration

```toml
[violations.bearer_error_missing]
# A Bearer challenge refusing a presented token does not say why
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [bearer_challenge_valid](../rules/bearer_challenge_valid.md)
