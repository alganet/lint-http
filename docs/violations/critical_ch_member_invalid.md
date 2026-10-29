<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# critical_ch_member_invalid

A Critical-CH member is not a Token, so it names no hint

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [draft-davidben-http-client-hint-reliability-03 §3](https://datatracker.ietf.org/doc/html/draft-davidben-http-client-hint-reliability-03#section-3): The Critical-CH Response Header Field: an sf-list of tokens naming the client hints a response's content depends on, each of which SHOULD also be in Accept-CH and Vary

## Configuration

```toml
[violations.critical_ch_member_invalid]
# A Critical-CH member is not a Token, so it names no hint
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [critical_ch_valid](../rules/critical_ch_valid.md)
