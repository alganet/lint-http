<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# signature_component_duplicated

A list of covered components names one component twice

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9421 §2](https://www.rfc-editor.org/rfc/rfc9421.html#section-2): HTTP Message Components — a component identifier is a component name and its parameters, and within a single list of covered components each MUST occur only once

## Configuration

```toml
[violations.signature_component_duplicated]
# A list of covered components names one component twice
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [message_signature_fields_valid](../rules/message_signature_fields_valid.md)
