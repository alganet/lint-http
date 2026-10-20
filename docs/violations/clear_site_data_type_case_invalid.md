<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# clear_site_data_type_case_invalid

A Clear-Site-Data type is written in another case than the one a user agent matches

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [Clear-Site-Data §4.1](https://www.w3.org/TR/clear-site-data/#parsing): Parsing — each member switched on as written, quotes and all: "cache", "cookies", "storage", "executionContexts" and "*"

## Configuration

```toml
[violations.clear_site_data_type_case_invalid]
# A Clear-Site-Data type is written in another case than the one a user agent matches
severity = "warn"
```

## Reported By

- [clear_site_data_syntax_valid](../rules/clear_site_data_syntax_valid.md)
