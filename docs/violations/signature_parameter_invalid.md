<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# signature_parameter_invalid

A signature parameter is written in a type RFC 9421 does not give it

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 9421 §2.3](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.3): Signature Parameters — the covered components serialized as an ordered Inner List of String values, with created and expires Integers and nonce, alg, keyid and tag Strings

## Configuration

```toml
[violations.signature_parameter_invalid]
# A signature parameter is written in a type RFC 9421 does not give it
severity = "warn"
```

## Reported By

- [message_signature_fields_valid](../rules/message_signature_fields_valid.md)
