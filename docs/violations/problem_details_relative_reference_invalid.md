<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# problem_details_relative_reference_invalid

A problem details type or instance is a relative reference without its full path

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [RFC 9457 §3.1.5](https://www.rfc-editor.org/rfc/rfc9457.html#section-3.1.5): The "instance" member — a URI reference, resolved against the document's base URI when relative, and RECOMMENDED absolute or, when relative, carrying the full path; § 3.1.1 says the same of "type"

## Configuration

```toml
[violations.problem_details_relative_reference_invalid]
# A problem details type or instance is a relative reference without its full path
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [problem_details_structure_valid](../rules/problem_details_structure_valid.md)
