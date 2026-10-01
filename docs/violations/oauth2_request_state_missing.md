<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# oauth2_request_state_missing

An authorization request carries no state to bind against

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 9700 §2.1](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1): Protecting Redirect-Based Flows — clients MUST prevent CSRF; PKCE or an OpenID Connect nonce may provide it, and otherwise a one-time CSRF token in state MUST be used (the basis for every entry in this subject)

## Configuration

```toml
[violations.oauth2_request_state_missing]
# An authorization request carries no state to bind against
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [oauth2_code_flow](../rules/oauth2_code_flow.md)
