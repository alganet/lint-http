<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# permessage_deflate_client_max_window_bits_forbidden

A permessage-deflate response limits a client window the offer did not let it limit

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 7692 §7.1.2.2](https://www.rfc-editor.org/rfc/rfc7692.html#section-7.1.2.2): The "client_max_window_bits" Extension Parameter — in a response, a decimal integer from 8 to 15, and never when the offer lacked it

## Configuration

```toml
[violations.permessage_deflate_client_max_window_bits_forbidden]
# A permessage-deflate response limits a client window the offer did not let it limit
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [permessage_deflate_response_valid](../rules/permessage_deflate_response_valid.md)
