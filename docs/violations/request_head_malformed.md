<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# request_head_malformed

The client sent a request head no HTTP/1.1 parser reads

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 9112 §2.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-2.2): Message Parsing — a request-line or field line no parser reads is answered 400, or the message rejected as invalid

## Configuration

```toml
[violations.request_head_malformed]
# The client sent a request head no HTTP/1.1 parser reads
severity = "error"
```

## Reported By

- [request_head_parseable](../rules/request_head_parseable.md)
