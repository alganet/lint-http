<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# upgrade_insecure_requests_malformed

Upgrade-Insecure-Requests carries a value other than 1

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**A value that does not derive from the ABNF production it cites.** The production states no keyword; what obliges it is RFC 9110 §2.2 — "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules" — which binds the sender, so a finding here reports at `error` by default.

## Specifications

- [Upgrade Insecure Requests §3.2.1](https://www.w3.org/TR/upgrade-insecure-requests/#preference): The Upgrade-Insecure-Requests HTTP Request Header Field — `*WSP "1" *WSP`, a client's preference for an encrypted and authenticated response

## Configuration

```toml
[violations.upgrade_insecure_requests_malformed]
# Upgrade-Insecure-Requests carries a value other than 1
# GRAMMAR obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [upgrade_insecure_requests_valid](../rules/upgrade_insecure_requests_valid.md)
