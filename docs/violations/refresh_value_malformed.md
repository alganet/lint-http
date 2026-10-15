<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# refresh_value_malformed

A Refresh value is neither of the two forms

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [HTML Semantics §4.2.5.3](https://html.spec.whatwg.org/multipage/semantics.html#attr-meta-http-equiv-refresh): Refresh state: the shared declarative refresh steps, and the authoring conformance requirement this subject enforces — the only sentence in HTML that says what a conforming value looks like

## Configuration

```toml
[violations.refresh_value_malformed]
# A Refresh value is neither of the two forms
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [refresh_header_syntax](../rules/refresh_header_syntax.md)
