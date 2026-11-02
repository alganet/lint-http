<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# field_value_whitespace_forbidden

An HTTP/2 field value starts or ends with whitespace

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9113 §8.2.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.1): Field Validity — a field value MUST NOT start or end with SP or HTAB, and a message that does is malformed

## Configuration

```toml
[violations.field_value_whitespace_forbidden]
# An HTTP/2 field value starts or ends with whitespace
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [http2_field_values_valid](../rules/http2_field_values_valid.md)
