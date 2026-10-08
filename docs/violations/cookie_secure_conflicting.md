<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# cookie_secure_conflicting

A Secure cookie is set over a connection that is not secure

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [draft-ietf-httpbis-rfc6265bis](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis): `SameSite` value grammar, the `SameSite=None` requires `Secure` rule, the `__Secure-` and `__Host-` name prefixes, and the storage model's other refusals. No section: a draft renumbers between revisions

## Configuration

```toml
[violations.cookie_secure_conflicting]
# A Secure cookie is set over a connection that is not secure
severity = "error"
```

## Reported By

- [cookie_attribute_consistent](../rules/cookie_attribute_consistent.md)
