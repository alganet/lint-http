<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# problem_details_member_invalid

A problem details member is not the JSON type its definition names

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 9457 §3.1](https://www.rfc-editor.org/rfc/rfc9457.html#section-3.1): Members of a Problem Details Object — the five members, the JSON type each is defined as, and the sentence that has a recipient ignore a member whose value is not that type

## Configuration

```toml
[violations.problem_details_member_invalid]
# A problem details member is not the JSON type its definition names
severity = "warn"
```

## Reported By

- [problem_details_structure_valid](../rules/problem_details_structure_valid.md)
