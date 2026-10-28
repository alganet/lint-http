<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# status_412_unsolicited

412 Precondition Failed answers a GET or HEAD whose If-Match the server's own tag makes true

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 9110 §15.5.13](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.13): 412 Precondition Failed — one or more conditions given in the request header fields evaluated to false when tested on the server

## Configuration

```toml
[violations.status_412_unsolicited]
# 412 Precondition Failed answers a GET or HEAD whose If-Match the server's own tag makes true
severity = "warn"
```

## Reported By

- [conditional_request_handling](../rules/conditional_request_handling.md)
