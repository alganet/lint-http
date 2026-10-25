<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# digest_algorithm_unregistered

Digest field names an algorithm the IANA registry does not hold

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [RFC 9530 §5](https://www.rfc-editor.org/rfc/rfc9530.html#section-5): Hash Algorithm Considerations and Registration: the "Hash Algorithms for HTTP Digest Fields" registry, keyed by the Dictionary key the four fields write, and the recommendation to use its `Active` algorithms

## Configuration

```toml
[violations.digest_algorithm_unregistered]
# Digest field names an algorithm the IANA registry does not hold
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [digest_header_syntax](../rules/digest_header_syntax.md)
