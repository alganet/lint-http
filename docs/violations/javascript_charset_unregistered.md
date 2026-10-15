<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# javascript_charset_unregistered

A JavaScript type's charset is not a registered charset

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9239 §4.1](https://www.rfc-editor.org/rfc/rfc9239.html#section-4.1): Charset Parameter: on a JavaScript type the value MUST be a registered charset, and it is read only for a Script goal source, a Module goal source being UTF-8 whatever it says

## Configuration

```toml
[violations.javascript_charset_unregistered]
# A JavaScript type's charset is not a registered charset
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [charset_registered](../rules/charset_registered.md)
