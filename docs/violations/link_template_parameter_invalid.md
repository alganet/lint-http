<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# link_template_parameter_invalid

A Link-Template parameter is written in a type RFC 9652 refuses it

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9652 §2](https://www.rfc-editor.org/rfc/rfc9652.html#section-2): The Link-Template Header Field — a List of Strings, each a URI Template; the 'anchor' and 'rel' Parameters MUST be Strings, and the target attributes MUST be Strings unless non-ASCII, when they MUST be Display Strings

## Configuration

```toml
[violations.link_template_parameter_invalid]
# A Link-Template parameter is written in a type RFC 9652 refuses it
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [link_template_valid](../rules/link_template_valid.md)
