<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# cookie_partitioned_conflicting

A Partitioned cookie is not Secure

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [draft-cutler-httpbis-partitioned-cookies-01 §2.3](https://datatracker.ietf.org/doc/html/draft-cutler-httpbis-partitioned-cookies-01#section-2.3): Cookies Having Independent Partitioned State — an expired individual Internet-Draft (revision -01, 2022), the only published definition of the `Partitioned` attribute, whose storage step has a user agent ignore a partitioned cookie whose secure-only-flag is false

## Configuration

```toml
[violations.cookie_partitioned_conflicting]
# A Partitioned cookie is not Secure
severity = "error"
```

## Reported By

- [cookie_attribute_consistent](../rules/cookie_attribute_consistent.md)
