<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# bearer_challenge_attribute_character_forbidden

A Bearer challenge attribute holds a character outside the set its definition allows

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 6750 §3](https://www.rfc-editor.org/rfc/rfc6750.html#section-3): The WWW-Authenticate Response Header Field — a Bearer challenge is one or more auth-params, and the characters its scope, error, error_description and error_uri attributes may carry

## Configuration

```toml
[violations.bearer_challenge_attribute_character_forbidden]
# A Bearer challenge attribute holds a character outside the set its definition allows
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [bearer_challenge_valid](../rules/bearer_challenge_valid.md)
