<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# link_template_uri_template_malformed

A Link-Template String is no URI Template

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 9652 §2](https://www.rfc-editor.org/rfc/rfc9652.html#section-2): The Link-Template Header Field — a List of Strings, each a URI Template; the 'anchor' and 'rel' Parameters MUST be Strings, and the target attributes MUST be Strings unless non-ASCII, when they MUST be Display Strings

## Configuration

```toml
[violations.link_template_uri_template_malformed]
# A Link-Template String is no URI Template
severity = "warn"
```

## Reported By

- [link_template_valid](../rules/link_template_valid.md)
