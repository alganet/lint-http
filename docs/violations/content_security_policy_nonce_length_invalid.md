<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# content_security_policy_nonce_length_invalid

A CSP nonce is too short to hold 128 bits

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [CSP3 §7.1](https://www.w3.org/TR/CSP3/#security-nonces): Nonce Reuse — a nonce overrides the other restrictions of its directive, so the server generates a unique value each time it transmits a policy, of at least 128 bits before encoding

## Configuration

```toml
[violations.content_security_policy_nonce_length_invalid]
# A CSP nonce is too short to hold 128 bits
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [content_security_policy_nonce_valid](../rules/content_security_policy_nonce_valid.md)
