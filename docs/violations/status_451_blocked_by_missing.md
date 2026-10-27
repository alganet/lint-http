<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# status_451_blocked_by_missing

A 451 does not name the entity blocking access

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [RFC 7725 §4](https://www.rfc-editor.org/rfc/rfc7725.html#section-4): Identifying Blocking Entities — the entity returning a 451 SHOULD name itself in a Link whose rel is blocked-by

## Configuration

```toml
[violations.status_451_blocked_by_missing]
# A 451 does not name the entity blocking access
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [status_451_blocking_valid](../rules/status_451_blocking_valid.md)
