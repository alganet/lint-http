<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# feature_policy_obsolete

A response writes its policy in Feature-Policy, a field its specification renamed

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [Permissions Policy §1](https://w3c.github.io/webappsec-permissions-policy/#introduction): Introduction, and its note that the document used to be named Feature Policy — the sentence that makes a `Feature-Policy` field one its own specification no longer defines
- [Permissions Policy §6.1](https://w3c.github.io/webappsec-permissions-policy/#permissions-policy-http-header-field): The `Permissions-Policy` HTTP header field: the field a response communicates its policy in, and the only one this document defines

## Configuration

```toml
[violations.feature_policy_obsolete]
# A response writes its policy in Feature-Policy, a field its specification renamed
severity = "info"
```

## Reported By

- [feature_policy_field_obsolete](../rules/feature_policy_field_obsolete.md)
