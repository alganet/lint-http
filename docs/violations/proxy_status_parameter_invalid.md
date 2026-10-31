<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# proxy_status_parameter_invalid

A Proxy-Status parameter defined with no keyword is written in another type

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 9209 §2](https://www.rfc-editor.org/rfc/rfc9209.html#section-2): The Proxy-Status HTTP Response Header Field — a List whose members each identify an intermediary, an identifier that MUST be a String or Token, the parameters error, next-hop, next-protocol, received-status and details with the type of each, and the parameters each proxy error type defines in §2.3

## Configuration

```toml
[violations.proxy_status_parameter_invalid]
# A Proxy-Status parameter defined with no keyword is written in another type
severity = "warn"
```

## Reported By

- [proxy_status_valid](../rules/proxy_status_valid.md)
