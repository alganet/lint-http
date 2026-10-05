<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# problem_details_status_conflicting

A problem details status member names another status than the response's

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9457 §3.1.2](https://www.rfc-editor.org/rfc/rfc9457.html#section-3.1.2): The "status" member — a JSON number indicating the status code, which the generator MUST also use in the actual HTTP response

## Configuration

```toml
[violations.problem_details_status_conflicting]
# A problem details status member names another status than the response's
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [problem_details_structure_valid](../rules/problem_details_structure_valid.md)
