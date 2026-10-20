<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# digest_challenge_algorithm_duplicated

Two Digest challenges for one realm offer the same algorithm

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 7616 §3.7](https://www.rfc-editor.org/rfc/rfc7616.html#section-3.7): Hash Algorithms for HTTP Digest Authentication — a server offering several Digest challenges MUST use a different digest algorithm in each and MUST list them most preferred first; a client SHOULD use the first it supports

## Configuration

```toml
[violations.digest_challenge_algorithm_duplicated]
# Two Digest challenges for one realm offer the same algorithm
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [digest_challenge_valid](../rules/digest_challenge_valid.md)
