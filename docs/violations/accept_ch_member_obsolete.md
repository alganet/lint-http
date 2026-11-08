<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# accept_ch_member_obsolete

An Accept-CH member is a hint's legacy name, standardized under a Sec-CH- one

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [MDN DPR](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/DPR): DPR — a request header marked Deprecated and Non-standard, standardized as `Sec-CH-DPR`, the name now preferred; a server opts in to it with `Accept-CH: DPR`
- [MDN Device-Memory](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Device-Memory): Device-Memory — a request header marked Deprecated, standardized as `Sec-CH-Device-Memory`, the name now preferred; a server opts in to it with `Accept-CH: Device-Memory`
- [MDN Viewport-Width](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Viewport-Width): Viewport-Width — a request header marked Deprecated, standardized as `Sec-CH-Viewport-Width`, the name now preferred; a server opts in to it with `Accept-CH: Viewport-Width`
- [MDN Width](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Width): Width — a request header marked Deprecated, standardized as `Sec-CH-Width`, the name now preferred; a server opts in to it with `Accept-CH: Width`
- [Client Hints Infrastructure §7.1](https://wicg.github.io/client-hints-infrastructure/#client-hints-token-definition): Client hints token: the byte-lowercase form of Save-Data or of a `Sec-CH-` hint name, the list this document and the UA Client Hints one extend, every member of it either `save-data` or prefixed

## Configuration

```toml
[violations.accept_ch_member_obsolete]
# An Accept-CH member is a hint's legacy name, standardized under a Sec-CH- one
severity = "info"
```

## Reported By

- [accept_ch_valid](../rules/accept_ch_valid.md)
