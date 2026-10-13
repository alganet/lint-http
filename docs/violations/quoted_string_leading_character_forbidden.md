<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# quoted_string_leading_character_forbidden

Quoted-string has something before its opening DQUOTE

## Message

_Written where it is reported: this defect's message names the value that caused it, so it is not fixed text._

## Obligation

**A value that does not derive from the ABNF production it cites.** The production states no keyword; what obliges it is RFC 9110 §2.2 — "A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules" — which binds the sender, so a finding here reports at `error` by default.

## Specifications

- [RFC 9110 §5.6.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.4): `quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE` — the two delimiters, the class between them, and the backslash escape

## Configuration

```toml
[violations.quoted_string_leading_character_forbidden]
# Quoted-string has something before its opening DQUOTE
# GRAMMAR obliges the sender, so this defaults to error.
severity = "error"
```

## Reported By

- [alt_svc_header_syntax](../rules/alt_svc_header_syntax.md)
- [warning_header_syntax](../rules/warning_header_syntax.md)
