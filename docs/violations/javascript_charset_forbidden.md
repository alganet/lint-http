<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# javascript_charset_forbidden

A JavaScript type is labelled with an encoding other than UTF-8

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [RFC 9239 §4](https://www.rfc-editor.org/rfc/rfc9239.html#section-4): Encoding: a Source goal source SHOULD be UTF-8 and other schemes are discouraged, a Module goal source MUST be, and the charset parameter is optional

## Configuration

```toml
[violations.javascript_charset_forbidden]
# A JavaScript type is labelled with an encoding other than UTF-8
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [media_type_charset_valid](../rules/media_type_charset_valid.md)
