<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# content_security_policy_nonce_duplicated

A CSP nonce repeats one an earlier response carried

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [CSP3 §7.1](https://www.w3.org/TR/CSP3/#security-nonces): Nonce Reuse — a nonce overrides the other restrictions of its directive, so the server generates a unique value each time it transmits a policy, of at least 128 bits before encoding

## Configuration

```toml
[violations.content_security_policy_nonce_duplicated]
# A CSP nonce repeats one an earlier response carried
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [content_security_policy_nonce_valid](../rules/content_security_policy_nonce_valid.md)
