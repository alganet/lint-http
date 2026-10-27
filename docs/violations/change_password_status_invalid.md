<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# change_password_status_invalid

The change password URL redirects permanently, where the draft asks for a temporary redirect

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`SHOULD`** binding the sender of the message — advice the specification gives in its own voice and the sender declined — so a finding here reports at `warn` by default.

## Specifications

- [Change Password URL §3](https://w3c.github.io/webappsec-change-password-url/#semantics): Change Password URLs — the server redirects the URL with 302, 303 or 307, and its note says that restricts it to temporary codes

## Configuration

```toml
[violations.change_password_status_invalid]
# The change password URL redirects permanently, where the draft asks for a temporary redirect
# SHOULD obliges the sender, so this defaults to warn.
severity = "warn"
```

## Reported By

- [change_password_url_redirect_valid](../rules/change_password_url_redirect_valid.md)
