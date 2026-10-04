<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# request_target_access_token_forbidden

A request target carries an access token in its query

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9700 §4.3.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.3.2): Access Token in Browser History — clients MUST NOT pass access tokens in a URI query parameter as RFC 6750 §2.3 described

## Configuration

```toml
[violations.request_target_access_token_forbidden]
# A request target carries an access token in its query
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [request_target_no_access_token](../rules/request_target_no_access_token.md)
