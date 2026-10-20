<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# status_205_content_forbidden

A 205 Reset Content response carries content

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9110 §15.3.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.6): 205 Reset Content — the server desires that the user agent reset the document view, and MUST NOT generate content; the framing is ordinary, so a Content-Length of 0 conforms

## Configuration

```toml
[violations.status_205_content_forbidden]
# A 205 Reset Content response carries content
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [status_205_reset_content](../rules/status_205_reset_content.md)
