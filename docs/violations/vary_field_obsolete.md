<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# vary_field_obsolete

Vary names a field the registry has retired

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 9110 §16.3.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-16.3.1): Field Name Registry — every registration carries a status, "permanent", "provisional", "deprecated" or "obsoleted"; the last two are the registry saying a field is retired

## Configuration

```toml
[violations.vary_field_obsolete]
# Vary names a field the registry has retired
severity = "info"
```

## Reported By

- [vary_header_valid](../rules/vary_header_valid.md)
