<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# problem_details_extension_name_invalid

A problem details extension member's name is not letters, digits and "_", from a letter, three or more long

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [RFC 9457 §4](https://www.rfc-editor.org/rfc/rfc9457.html#section-4): Defining New Problem Types — what a definition documents, and the three SHOULDs on the name of an extension member it adds: a letter first, then letters, digits and "_", three characters or more

## Configuration

```toml
[violations.problem_details_extension_name_invalid]
# A problem details extension member's name is not letters, digits and "_", from a letter, three or more long
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [problem_details_structure_valid](../rules/problem_details_structure_valid.md)
