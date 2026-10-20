<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# media_type_parameter_duplicated

A media type names one parameter twice

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 6838 §4.3](https://www.rfc-editor.org/rfc/rfc6838.html#section-4.3): Parameter Requirements: parameter names are case-insensitive, their order carries no meaning, and it is an error for a specific parameter to be specified more than once

## Configuration

```toml
[violations.media_type_parameter_duplicated]
# A media type names one parameter twice
severity = "warn"
```

## Reported By

- [content_type_valid](../rules/content_type_valid.md)
