<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# content_transfer_encoding_redundant

A MIME field HTTP does not use names the identity transformation

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 9112 §B.5](https://www.rfc-editor.org/rfc/rfc9112.html#appendix-B.5): Why the field is reported at all: HTTP does not use Content-Transfer-Encoding, and gateways from MIME-compliant protocols must remove it
- [RFC 2045 §6.2](https://www.rfc-editor.org/rfc/rfc2045.html#section-6.2): `7bit`, `8bit` and `binary` all mean the identity transformation: they name the domain of the data and encode nothing

## Configuration

```toml
[violations.content_transfer_encoding_redundant]
# A MIME field HTTP does not use names the identity transformation
severity = "info"
```

## Reported By

- [content_transfer_encoding_valid](../rules/content_transfer_encoding_valid.md)
