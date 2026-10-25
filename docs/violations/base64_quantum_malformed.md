<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# base64_quantum_malformed

Value is not a whole number of base64 groups

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 4648 §4](https://www.rfc-editor.org/rfc/rfc4648.html#section-4): Base 64 Encoding — the 24-bit group written as four characters, and the padding that completes a final group of fewer bits

## Configuration

```toml
[violations.base64_quantum_malformed]
# Value is not a whole number of base64 groups
severity = "error"
```

## Reported By

- [basic_auth_base64_valid](../rules/basic_auth_base64_valid.md)
- [digest_header_syntax](../rules/digest_header_syntax.md)
- [sec_websocket_headers_consistent](../rules/sec_websocket_headers_consistent.md)
