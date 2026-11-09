<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# accept_ch_member_redundant

An Accept-CH member names no client hint, and the hint it reads as is sent by default

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [Client Hints Infrastructure §7.3](https://wicg.github.io/client-hints-infrastructure/#low-entropy-table): Low-entropy hint table: Save-Data, Sec-CH-UA, Sec-CH-UA-Mobile and Sec-CH-UA-Platform, the hints safe to send by default, which the request steps add to every hint set before the opted-in ones
- [Client Hints Infrastructure §3.2](https://wicg.github.io/client-hints-infrastructure/#accept-ch-cache-definition): Integration with HTML: the steps that read each Accept-CH member as a field-name and keep it only if it is a client hints token

## Configuration

```toml
[violations.accept_ch_member_redundant]
# An Accept-CH member names no client hint, and the hint it reads as is sent by default
severity = "info"
```

## Reported By

- [accept_ch_valid](../rules/accept_ch_valid.md)
