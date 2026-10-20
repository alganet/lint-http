<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# permessage_deflate_parameter_invalid

An accepted permessage-deflate carries a parameter or value RFC 7692 does not define

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 7692 §7](https://www.rfc-editor.org/rfc/rfc7692.html#section-7): The "permessage-deflate" Extension — four extension parameters, and the response a client MUST fail the connection over

## Configuration

```toml
[violations.permessage_deflate_parameter_invalid]
# An accepted permessage-deflate carries a parameter or value RFC 7692 does not define
severity = "error"
```

## Reported By

- [permessage_deflate_response_valid](../rules/permessage_deflate_response_valid.md)
