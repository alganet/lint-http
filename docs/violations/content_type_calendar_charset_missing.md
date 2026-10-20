<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# content_type_calendar_charset_missing

A text/calendar response names no charset, which iCalendar requires in MIME transports

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 5545 §3.1.4](https://www.rfc-editor.org/rfc/rfc5545.html#section-3.1.4): Character Set — the charset Content-Type parameter MUST be used in MIME transports

## Configuration

```toml
[violations.content_type_calendar_charset_missing]
# A text/calendar response names no charset, which iCalendar requires in MIME transports
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [charset_present](../rules/charset_present.md)
