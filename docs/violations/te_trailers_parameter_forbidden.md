<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# te_trailers_parameter_forbidden

TE hangs a parameter or a weight off the trailers keyword

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 9110 §10.1.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.1.4): TE — what a member states, the grammar of its parameters, and the `TE` connection option a sender of the field MUST also send
- [RFC 9112 §12.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-12.3): The coding name `trailers` is reserved, so a `TE` member spelled so is always the keyword

## Configuration

```toml
[violations.te_trailers_parameter_forbidden]
# TE hangs a parameter or a weight off the trailers keyword
severity = "error"
```

## Reported By

- [te_header_valid](../rules/te_header_valid.md)
