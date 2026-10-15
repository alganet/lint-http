<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# vcard_charset_forbidden

A vCard is labelled with a charset other than UTF-8

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 6350 §3.1](https://www.rfc-editor.org/rfc/rfc6350.html#section-3.1): Charset: a vCard is UTF-8, there is no way to override this, and any other value of the charset parameter is invalid

## Configuration

```toml
[violations.vcard_charset_forbidden]
# A vCard is labelled with a charset other than UTF-8
severity = "error"
```

## Reported By

- [media_type_charset_valid](../rules/media_type_charset_valid.md)
