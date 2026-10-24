<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# json_number_invalid

A JSON number is past a double's range

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 8259 §6](https://www.rfc-editor.org/rfc/rfc8259.html#section-6): Numbers — the grammar admits any magnitude, implementations may limit range and precision, and a number past IEEE 754 double's range is named as an interoperability problem

## Configuration

```toml
[violations.json_number_invalid]
# A JSON number is past a double's range
severity = "warn"
```

## Reported By

- [json_content_valid](../rules/json_content_valid.md)
- [nel_policy_valid](../rules/nel_policy_valid.md)
- [problem_details_structure_valid](../rules/problem_details_structure_valid.md)
- [report_to_groups_valid](../rules/report_to_groups_valid.md)
