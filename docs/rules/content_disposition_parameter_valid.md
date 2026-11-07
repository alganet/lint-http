<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Message Content-Disposition Parameter Validity

## Description

`Content-Disposition` parameters provide metadata about how to handle a payload (for example, the suggested filename). Malformed parameters can break user agents or enable confusing behavior. This rule validates parameter name syntax and performs focused checks on common parameters:

- `filename` — must be a `token` or a valid `quoted-string`.
- `filename*` — must be a valid RFC 8187 `ext-value` (e.g., `UTF-8''%e2%82%ac%20rates`).
- `size` — must be a numeric value (digits only), optionally quoted.

When a parameter value is syntactically invalid, the rule raises a `warn`-level violation by default.

**Scope:** this rule covers `disposition-parm` and nothing above it. An empty field value, a missing `disposition-type` and more than one `Content-Disposition` field line are all reported by `content_disposition_token_valid`, which owns that part of the grammar. Those inputs leave no parameters to inspect, so this rule stays silent on them rather than emitting a second, identical finding. Whitespace beside a parameter's `=` is not reported: RFC 6266 is written under RFC 2616's implied linear whitespace, and §4.1 says *"OPTIONAL whitespace can appear between words (token or quoted-string) and separator characters"*, so `filename = "a.txt"` conforms. RFC 9110 §5.6.6's *"not even 'bad' whitespace"* is about its own `parameters` production, which this field does not use. A backslash before a closing quote is read as RFC 2616 reads it too: that grammar's `qdtext` admits the backslash, so `filename="C:\tmp\"` is one complete parameter, where RFC 9110 §5.6.4 would read the last quote as escaped. A value carrying an octet outside visible US-ASCII is read as written. RFC 6266 §4.3 makes a `filename` exactly as wide as ISO-8859-1, so inside a quoted `filename` such an octet is one of its characters and the `quoted-string` admits it as `obs-text`; in a `token` or an `ext-value` it is the octet neither production admits, and is reported as that. Either way the line's other parameters are judged.

## Violations

- [content_disposition_parameter_duplicated](../violations/content_disposition_parameter_duplicated.md) — Content-Disposition names one parameter twice
- [content_disposition_parameter_empty](../violations/content_disposition_parameter_empty.md) — Content-Disposition writes a semicolon with no parameter behind it
- [content_disposition_size_invalid](../violations/content_disposition_size_invalid.md) — A Content-Disposition size parameter is not a number
- [ext_value_charset_forbidden](../violations/ext_value_charset_forbidden.md) — An extended parameter value names a character encoding reserved for future use
- [ext_value_malformed](../violations/ext_value_malformed.md) — An extended parameter value is no ext-value
- [ext_value_utf8_invalid](../violations/ext_value_utf8_invalid.md) — An extended parameter value's percent-escapes decode to no UTF-8
- [language_tag_character_forbidden](../violations/language_tag_character_forbidden.md) — Language tag holds a character outside letters, digits and hyphen
- [language_tag_edge_hyphen_forbidden](../violations/language_tag_edge_hyphen_forbidden.md) — Language tag starts or ends with a hyphen
- [language_tag_empty](../violations/language_tag_empty.md) — Language tag is empty
- [language_tag_leading_letter_missing](../violations/language_tag_leading_letter_missing.md) — Language tag's first subtag is not letters alone
- [language_tag_malformed](../violations/language_tag_malformed.md) — Language tag's subtags are in an order RFC 5646 does not write
- [language_tag_subtag_duplicated](../violations/language_tag_subtag_duplicated.md) — Language tag repeats a variant or a singleton
- [language_tag_subtag_empty](../violations/language_tag_subtag_empty.md) — Language tag has an empty subtag
- [language_tag_subtag_length_invalid](../violations/language_tag_subtag_length_invalid.md) — Language subtag is longer than eight characters
- [language_tag_whitespace_or_control_forbidden](../violations/language_tag_whitespace_or_control_forbidden.md) — Language tag holds whitespace or a control character
- [parameter_equals_missing](../violations/parameter_equals_missing.md) — Parameter is written without its '='
- [parameter_value_empty](../violations/parameter_value_empty.md) — Parameter is written with no value after its '='
- [quoted_pair_malformed](../violations/quoted_pair_malformed.md) — Escape is not a quoted-pair
- [quoted_string_control_character_forbidden](../violations/quoted_string_control_character_forbidden.md) — Quoted-string holds a control character
- [quoted_string_delimiter_missing](../violations/quoted_string_delimiter_missing.md) — Quoted-string is missing one of its DQUOTEs
- [quoted_string_quote_escape_missing](../violations/quoted_string_quote_escape_missing.md) — Quoted-string holds an unescaped DQUOTE
- [quoted_string_trailing_character_forbidden](../violations/quoted_string_trailing_character_forbidden.md) — Quoted-string is followed by something after its closing DQUOTE
- [token_character_forbidden](../violations/token_character_forbidden.md) — Token holds a character outside tchar
- [token_empty](../violations/token_empty.md) — Token is written with no characters in it
- [token_whitespace_or_control_forbidden](../violations/token_whitespace_or_control_forbidden.md) — Token holds whitespace or a control character

## Specifications

- [RFC 6266 §4](https://www.rfc-editor.org/rfc/rfc6266.html#section-4): Use of `Content-Disposition` in HTTP (parameters, `filename`, `filename*`, `size` notes)
- [RFC 6266 §4.1](https://www.rfc-editor.org/rfc/rfc6266.html#section-4.1): Grammar — `disposition-type *( ";" disposition-parm )`, the `filename`/`filename*` pair, the `ext-token` convention, and the sentence declaring a value with two instances of one parameter name invalid
- [RFC 8187 §3.2.1](https://www.rfc-editor.org/rfc/rfc8187.html#section-3.2.1): `ext-value = charset "'" [ language ] "'" value-chars` — the charset that may not be empty, the language that may be, and the `value-chars` made of `pct-encoded` and `attr-char`. Obsoletes RFC 5987, which older references named; the production is unchanged
- [RFC 5646 §2.1](https://www.rfc-editor.org/rfc/rfc5646.html#section-2.1): Syntax: the `Language-Tag` production, wherever a field or a parameter carries one. Its prose properties are enforced; its subtag ordering and length classes are not
- [RFC 5646 §2.2.5](https://www.rfc-editor.org/rfc/rfc5646.html#section-2.2.5): Variant subtags: the same variant MUST NOT appear twice in a tag (`de-DE-1901-1901` is the RFC's own invalid example)
- [RFC 5646 §2.2.6](https://www.rfc-editor.org/rfc/rfc5646.html#section-2.2.6): Extension subtags: each singleton MUST appear at most once outside private use (`en-a-bbb-a-ccc` is the RFC's own invalid example)
- [RFC 9110 §5.6.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.6): Parameters — `parameters = *( OWS ";" OWS [ parameter ] )`, the `name=value` pair inside it with neither half optional, and the bracketing that leaves a trailing `;` conforming
- [RFC 9110 §5.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2): Tokens — `token = 1*tchar`, and the fifteen punctuation marks besides the digits and letters that `tchar` admits
- [RFC 9110 §5.6.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.4): `quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE` — the two delimiters, the class between them, and the backslash escape

## Configuration

```toml
[rules.content_disposition_parameter_valid]
enabled = true
```

## Examples

### ✅ Good

```http
Content-Disposition: attachment; filename="example.txt"
Content-Disposition: attachment; filename*=UTF-8''%e2%82%ac%20rates
Content-Disposition: attachment; filename=example.txt; size=12345
```

### ❌ Bad

```http
Content-Disposition: attachment; filename="unclosed   # the quoted-string never closes
Content-Disposition: attachment; filename*=UTF-8'%e2%82%ac  # missing second quote
Content-Disposition: attachment; size=12a
Content-Disposition: attachment; filename=foo; filename=bar  # duplicate parameter name
```

### ❌ Bad (a semicolon with no parameter behind it)

```http
Content-Disposition: attachment; filename=example.txt;
```

### ❌ Bad (a well-formed ext-value in an encoding a producer may not use)

```http
Content-Disposition: attachment; filename*=iso-8859-1'en'%A3%20rates
```

### ❌ Bad (a language between the quotes that is no Language-Tag)

```http
Content-Disposition: attachment; filename*=UTF-8'en_US'%e2%82%ac%20rates
```

### ❌ Bad (escapes that decode to no UTF-8, in a value naming UTF-8)

```http
Content-Disposition: attachment; filename*=UTF-8''%C0%AFetc%2Fpasswd
```

### ✅ Good — whitespace beside the '=', which RFC 6266's implied whitespace admits

```http
Content-Disposition: attachment; filename = "example.txt"
```
