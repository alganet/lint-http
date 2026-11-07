<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# language_tag_subtag_duplicated

Language tag repeats a variant or a singleton

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

A **`MUST`** binding the sender of the message, so a finding here reports at `error` by default.

## Specifications

- [RFC 5646 §2.2.5](https://www.rfc-editor.org/rfc/rfc5646.html#section-2.2.5): Variant subtags: the same variant MUST NOT appear twice in a tag (`de-DE-1901-1901` is the RFC's own invalid example)
- [RFC 5646 §2.2.6](https://www.rfc-editor.org/rfc/rfc5646.html#section-2.2.6): Extension subtags: each singleton MUST appear at most once outside private use (`en-a-bbb-a-ccc` is the RFC's own invalid example)

## Configuration

```toml
[violations.language_tag_subtag_duplicated]
# Language tag repeats a variant or a singleton
# MUST obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [content_disposition_parameter_valid](../rules/content_disposition_parameter_valid.md)
- [digest_auth_valid](../rules/digest_auth_valid.md)
- [language_tag_syntax](../rules/language_tag_syntax.md)
- [link_header_valid](../rules/link_header_valid.md)
