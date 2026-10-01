<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# content_disposition_form_data_missing

A form-data part carries no form-data Content-Disposition

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 7578 §4.2](https://www.rfc-editor.org/rfc/rfc7578.html#section-4.2): Each multipart/form-data *part* MUST contain a `Content-Disposition` header with disposition-type `form-data` and MUST also contain a `name` parameter — a requirement on the parts of the body, not on the message's own field

## Configuration

```toml
[violations.content_disposition_form_data_missing]
# A form-data part carries no form-data Content-Disposition
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [form_data_content_disposition_valid](../rules/form_data_content_disposition_valid.md)
