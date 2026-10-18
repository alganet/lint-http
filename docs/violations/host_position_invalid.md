<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# host_position_invalid

A request sends Host after another field, where it should be the first

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [RFC 9110 §7.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.2): Host and :authority — `Host = uri-host [ ":" port ]`, the MUST to generate the field, and the `:authority` pseudo-header the MUST excepts

## Configuration

```toml
[violations.host_position_invalid]
# A request sends Host after another field, where it should be the first
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [host_header](../rules/host_header.md)
