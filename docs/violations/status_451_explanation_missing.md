<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# status_451_explanation_missing

A 451 carries no explanation of the legal demand

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [RFC 7725 §3](https://www.rfc-editor.org/rfc/rfc7725.html#section-3): 451 Unavailable For Legal Reasons — the explanation of the legal demand a response SHOULD carry in its body

## Configuration

```toml
[violations.status_451_explanation_missing]
# A 451 carries no explanation of the legal demand
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [status_451_blocking_valid](../rules/status_451_blocking_valid.md)
