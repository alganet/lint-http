<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# sec_ch_ua_form_factors_order_invalid

Sec-CH-UA-Form-Factors values are not in lexical order

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [UA Client Hints §3](https://wicg.github.io/ua-client-hints/#http-ua-hints): User Agent Hints — each Sec-CH-UA request field is a Structured Header whose value MUST be a list, a string or a boolean, and Sec-CH-UA's list items MUST be strings

## Configuration

```toml
[violations.sec_ch_ua_form_factors_order_invalid]
# Sec-CH-UA-Form-Factors values are not in lexical order
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [sec_ch_ua_valid](../rules/sec_ch_ua_valid.md)
