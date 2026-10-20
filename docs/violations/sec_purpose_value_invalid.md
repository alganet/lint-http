<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# sec_purpose_value_invalid

Sec-Purpose is not a Token

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [Fetch §3.8](https://fetch.spec.whatwg.org/#sec-purpose-header): `Sec-Purpose` — a structured header whose value must be a token; the sole token defined is `prefetch`

## Configuration

```toml
[violations.sec_purpose_value_invalid]
# Sec-Purpose is not a Token
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [sec_purpose_valid](../rules/sec_purpose_valid.md)
