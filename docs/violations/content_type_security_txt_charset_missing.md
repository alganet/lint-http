<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# content_type_security_txt_charset_missing

A security.txt is served as text/plain with no charset, which RFC 9116 requires to be utf-8

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9116 §3](https://www.rfc-editor.org/rfc/rfc9116.html#section-3): Location of the security.txt File — under `/.well-known/`, accessed over `https`, with a Content-Type of `text/plain` and the charset parameter set to `utf-8`

## Configuration

```toml
[violations.content_type_security_txt_charset_missing]
# A security.txt is served as text/plain with no charset, which RFC 9116 requires to be utf-8
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [charset_present](../rules/charset_present.md)
