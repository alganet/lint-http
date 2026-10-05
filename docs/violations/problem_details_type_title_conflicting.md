<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# problem_details_type_title_conflicting

A problem type is titled differently from one occurrence to the next

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [RFC 9457 §3.1.3](https://www.rfc-editor.org/rfc/rfc9457.html#section-3.1.3): The "title" member — a short summary of the problem type, which SHOULD NOT change from occurrence to occurrence of the problem except for localization

## Configuration

```toml
[violations.problem_details_type_title_conflicting]
# A problem type is titled differently from one occurrence to the next
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [problem_details_structure_valid](../rules/problem_details_structure_valid.md)
