<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# clear_site_data_member_malformed

A Clear-Site-Data member is no quoted-string

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**A value that does not derive from the ABNF production it cites.** The production states no keyword; what obliges it is RFC 9110 §2.2 — "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules" — which binds the sender, so a finding here reports at `error` by default.

## Specifications

- [Clear-Site-Data §3.1](https://www.w3.org/TR/clear-site-data/#header): The `Clear-Site-Data` HTTP response header field (its purpose; §1.1.1 is the sign-out example this finding encodes)

## Configuration

```toml
[violations.clear_site_data_member_malformed]
# A Clear-Site-Data member is no quoted-string
# GRAMMAR obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [clear_site_data_syntax_valid](../rules/clear_site_data_syntax_valid.md)
