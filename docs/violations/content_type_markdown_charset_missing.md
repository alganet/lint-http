<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# content_type_markdown_charset_missing

A text/markdown response names no charset, which its registration requires

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 7763 §2](https://www.rfc-editor.org/rfc/rfc7763.html#section-2): Markdown Media Type Registration Application — charset is REQUIRED, with no default

## Configuration

```toml
[violations.content_type_markdown_charset_missing]
# A text/markdown response names no charset, which its registration requires
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [charset_present](../rules/charset_present.md)
