<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# content_security_policy_directive_duplicated

A CSP policy names one directive twice, and the second is ignored

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [CSP3 §2.2.1](https://www.w3.org/TR/CSP3/#parse-serialized-policy): Parse a serialized CSP — a directive value is the token split on ASCII whitespace, directive names are case-insensitive, and a name already in the directive set makes the later occurrence be skipped

## Configuration

```toml
[violations.content_security_policy_directive_duplicated]
# A CSP policy names one directive twice, and the second is ignored
severity = "warn"
```

## Reported By

- [content_security_policy_valid](../rules/content_security_policy_valid.md)
