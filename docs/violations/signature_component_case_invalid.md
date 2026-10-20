<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# signature_component_case_invalid

A field is named as a covered component in upper case

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9421 §2.1](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.1): HTTP Fields — the component name for a field is its field name lowercased, which implementations MUST use

## Configuration

```toml
[violations.signature_component_case_invalid]
# A field is named as a covered component in upper case
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [message_signature_fields_valid](../rules/message_signature_fields_valid.md)
