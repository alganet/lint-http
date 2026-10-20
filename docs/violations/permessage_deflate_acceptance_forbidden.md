<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# permessage_deflate_acceptance_forbidden

A 101 accepts a permessage-deflate offer the server had to decline

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 7692 §7](https://www.rfc-editor.org/rfc/rfc7692.html#section-7): The "permessage-deflate" Extension — four extension parameters, and the response a client MUST fail the connection over

## Configuration

```toml
[violations.permessage_deflate_acceptance_forbidden]
# A 101 accepts a permessage-deflate offer the server had to decline
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [permessage_deflate_response_valid](../rules/permessage_deflate_response_valid.md)
