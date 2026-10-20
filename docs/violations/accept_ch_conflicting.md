<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# accept_ch_conflicting

Accept-CH is sent on a response a user agent ignores it on

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 8942 §3.1](https://www.rfc-editor.org/rfc/rfc8942.html#section-3.1): The Accept-CH Response Header Field — its value MUST be an sf-list whose members are Tokens, each a hint the server opts in to receive

## Configuration

```toml
[violations.accept_ch_conflicting]
# Accept-CH is sent on a response a user agent ignores it on
severity = "warn"
```

## Reported By

- [accept_ch_valid](../rules/accept_ch_valid.md)
