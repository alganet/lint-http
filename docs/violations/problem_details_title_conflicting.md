<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# problem_details_title_conflicting

An about:blank problem is titled with something other than its status code's phrase

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [RFC 9457 §4.2.1](https://www.rfc-editor.org/rfc/rfc9457.html#section-4.2.1): `about:blank`, the registered problem type for a problem with no semantics beyond the status code — the sentence saying an object carrying no explicit `type` implicitly uses it, which is why an empty object is conforming, and the SHOULD that its title be the status code's recommended phrase

## Configuration

```toml
[violations.problem_details_title_conflicting]
# An about:blank problem is titled with something other than its status code's phrase
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [problem_details_structure_valid](../rules/problem_details_structure_valid.md)
