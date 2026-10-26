<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# content_security_policy_directive_obsolete

A CSP policy carries a directive its specification retired

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [Mixed Content §6.1](https://www.w3.org/TR/mixed-content/#strict-checking): Strict Mixed Content Checking, under Obsolescences: the `block-all-mixed-content` directive an earlier version defined, obsolete because a user agent now blocks all mixed content it cannot upgrade

## Configuration

```toml
[violations.content_security_policy_directive_obsolete]
# A CSP policy carries a directive its specification retired
severity = "info"
```

## Reported By

- [content_security_policy_valid](../rules/content_security_policy_valid.md)
