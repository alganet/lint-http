<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# structured_field_parameter_duplicated

Structured field gives one parameter key more than once on a member

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**No one sentence sets this level.** Nothing states a requirement about this defect; or the keyword in the text it cites binds the *recipient* and so says nothing about the peer being reported; or the message cannot show that its sender is the party the keyword binds; or the defect is reported in two places that two sentences of different strength govern, and one level has to answer for both. The severity below is a judgement, argued in the catalogue entry.

## Specifications

- [RFC 9651 §4.2.3.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.2): Parsing Parameters — a key the parameters already hold has its value overwritten by the later one

## Configuration

```toml
[violations.structured_field_parameter_duplicated]
# Structured field gives one parameter key more than once on a member
severity = "warn"
```

## Reported By

- [cross_origin_embedder_policy_valid](../rules/cross_origin_embedder_policy_valid.md)
- [cross_origin_opener_policy_valid](../rules/cross_origin_opener_policy_valid.md)
- [origin_isolated_header_valid](../rules/origin_isolated_header_valid.md)
- [priority_header_syntax](../rules/priority_header_syntax.md)
- [sec_fetch_dest_value_valid](../rules/sec_fetch_dest_value_valid.md)
- [sec_fetch_storage_access_value_valid](../rules/sec_fetch_storage_access_value_valid.md)
- [structured_headers_valid](../rules/structured_headers_valid.md)
