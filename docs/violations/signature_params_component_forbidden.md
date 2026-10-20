<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# signature_params_component_forbidden

A list of covered components names @signature-params

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9421 §2.3](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.3): Signature Parameters — the covered components serialized as an ordered Inner List of String values, with created and expires Integers and nonce, alg, keyid and tag Strings

## Configuration

```toml
[violations.signature_params_component_forbidden]
# A list of covered components names @signature-params
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [message_signature_fields_valid](../rules/message_signature_fields_valid.md)
