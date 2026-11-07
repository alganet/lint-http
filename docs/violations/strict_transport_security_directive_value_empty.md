<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# strict_transport_security_directive_value_empty

A directive is written with an '=' and no value

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**A value that does not derive from the ABNF production it cites.** The production states no keyword; what obliges it is RFC 9110 §2.2 — "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules" — which binds the sender, so a finding here reports at `error` by default.

## Specifications

- [RFC 6797 §6.1](https://www.rfc-editor.org/rfc/rfc6797.html#section-6.1): Strict-Transport-Security header

## Configuration

```toml
[violations.strict_transport_security_directive_value_empty]
# A directive is written with an '=' and no value
# GRAMMAR obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [strict_transport_security_valid](../rules/strict_transport_security_valid.md)
