<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# cdn_cache_control_directive_invalid

A CDN-Cache-Control directive's value violates the type its definition infers

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9213 §2.1](https://www.rfc-editor.org/rfc/rfc9213.html#section-2.1): Parsing targeted fields — a Dictionary whose members are cache directives, each value mapped onto the Structured Fields type its directive infers, and a sender bound not to generate any other

## Configuration

```toml
[violations.cdn_cache_control_directive_invalid]
# A CDN-Cache-Control directive's value violates the type its definition infers
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [cdn_cache_control_valid](../rules/cdn_cache_control_valid.md)
