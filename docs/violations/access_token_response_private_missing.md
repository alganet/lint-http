<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# access_token_response_private_missing

A success answering an access_token in the query is not marked private

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [RFC 6750 §2.3](https://www.rfc-editor.org/rfc/rfc6750.html#section-2.3): URI Query Parameter — the access_token parameter in the request URI's query, which the document already advised against for the logging it invites

## Configuration

```toml
[violations.access_token_response_private_missing]
# A success answering an access_token in the query is not marked private
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [request_target_no_access_token](../rules/request_target_no_access_token.md)
