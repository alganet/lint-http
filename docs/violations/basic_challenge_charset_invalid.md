<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# basic_challenge_charset_invalid

A Basic challenge's charset is a value RFC 7617 does not allow

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 7617 §2.1](https://www.rfc-editor.org/rfc/rfc7617.html#section-2.1): The 'charset' auth-param — advisory, and "UTF-8" is the only value it allows; others are reserved

## Configuration

```toml
[violations.basic_challenge_charset_invalid]
# A Basic challenge's charset is a value RFC 7617 does not allow
severity = "warn"
```

## Reported By

- [basic_challenge_valid](../rules/basic_challenge_valid.md)
