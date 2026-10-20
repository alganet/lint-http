<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# accept_ch_member_invalid

An Accept-CH member is not a Token

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 8942 §3.1](https://www.rfc-editor.org/rfc/rfc8942.html#section-3.1): The Accept-CH Response Header Field — its value MUST be an sf-list whose members are Tokens, each a hint the server opts in to receive

## Configuration

```toml
[violations.accept_ch_member_invalid]
# An Accept-CH member is not a Token
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [accept_ch_valid](../rules/accept_ch_valid.md)
