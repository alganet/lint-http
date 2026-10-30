<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# digest_algorithm_forbidden

A digest field a message signature covers names a Deprecated algorithm

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9530 §5](https://www.rfc-editor.org/rfc/rfc9530.html#section-5): Hash Algorithm Considerations and Registration: the "Hash Algorithms for HTTP Digest Fields" registry, keyed by the Dictionary key the four fields write, and the recommendation to use its `Active` algorithms

## Configuration

```toml
[violations.digest_algorithm_forbidden]
# A digest field a message signature covers names a Deprecated algorithm
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [message_signature_fields_valid](../rules/message_signature_fields_valid.md)
