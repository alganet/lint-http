<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# status_201_missing

A PUT whose If-None-Match: * held created its target, and is answered without 201

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9110 §9.3.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.4): PUT — the MUST asking an origin server whose PUT created the target's representation to answer 201, and the 200 or 204 it reserves for one that was modified

## Configuration

```toml
[violations.status_201_missing]
# A PUT whose If-None-Match: * held created its target, and is answered without 201
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [conditional_request_handling](../rules/conditional_request_handling.md)
