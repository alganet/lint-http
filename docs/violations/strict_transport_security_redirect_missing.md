<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# strict_transport_security_redirect_missing

An HSTS host answers plain http without a permanent redirect to https

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [RFC 6797 §7.2](https://www.rfc-editor.org/rfc/rfc6797.html#section-7.2): HTTP Request Type

## Configuration

```toml
[violations.strict_transport_security_redirect_missing]
# An HSTS host answers plain http without a permanent redirect to https
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [strict_transport_security_redirect_present](../rules/strict_transport_security_redirect_present.md)
