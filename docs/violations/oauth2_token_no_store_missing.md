<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# oauth2_token_no_store_missing

A token response does not forbid caches to store it

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 6749 §5.1](https://www.rfc-editor.org/rfc/rfc6749.html#section-5.1): Successful Response — the token parameters at the top level of a JSON object, and the authorization server's MUST to write `Cache-Control: no-store` and `Pragma: no-cache` on any response containing tokens

## Configuration

```toml
[violations.oauth2_token_no_store_missing]
# A token response does not forbid caches to store it
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [oauth2_token_no_store](../rules/oauth2_token_no_store.md)
