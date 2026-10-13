<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Preference-Applied header validity

## Description

Check the `Preference-Applied` response header against its RFC 7240 §3 grammar — `Preference-Applied = 1#applied-pref`, `applied-pref = token [ BWS "=" BWS word ]` — and against the request that produced it: the field's members are the preferences the server honored, so a member the request's `Prefer` header never asked for, or one reported with a different value than was asked for, is the message contradicting itself. The value is compared only for the four preferences RFC 7240 defines: §5.1 leaves a registered preference's values to its registration, and OData's `maxpagesize`, for one, is a cap whose applied value "may differ from the value requested by the client".

The field's lines are joined before they are split, because a client may spread `Prefer` over several lines and RFC 7240 §2 says several lines are one value; the value is read as octets, because a `word` may be a `quoted-string` and `qdtext` admits `obs-text`. Comparisons follow §2: preference names are matched case-insensitively, values case-sensitively, and a value's quoting is not part of it — `foo="bar"` and `foo=bar` name the same value, and `foo=""` and `foo` both mean no value at all.

What it does not decide: whether a value is one the preference's own definition allows (RFC 7240 §4 gives `return` and `handling` closed value sets; `prefer_header_valid` is the rule holding the request those come from), and whether the `Prefer` the capture holds is the one the responding server saw — an intermediary between this observation point and the origin may add preferences of its own, so the comparison is against this exchange as observed. When the request's `Prefer` value cannot be split into members — its quoting never closes, or a member does not parse — both comparisons stand down rather than report as unrequested what is merely unreadable; the grammar checks on the response are unaffected.

## Violations

- [bws_forbidden](../violations/bws_forbidden.md) — Whitespace written where the grammar admits BWS
- [list_member_empty](../violations/list_member_empty.md) — List holds an empty element
- [list_member_missing](../violations/list_member_missing.md) — List with a one-element floor holds no element
- [preference_applied_conflicting](../violations/preference_applied_conflicting.md) — A Preference-Applied reports a value the request did not ask for
- [preference_applied_parameter_forbidden](../violations/preference_applied_parameter_forbidden.md) — A Preference-Applied member carries a parameter its grammar has none of
- [preference_applied_unsolicited](../violations/preference_applied_unsolicited.md) — A Preference-Applied names a preference nobody asked for
- [preference_applied_value_empty](../violations/preference_applied_value_empty.md) — A Preference-Applied member writes an = with no word after it
- [quoted_pair_malformed](../violations/quoted_pair_malformed.md) — Escape is not a quoted-pair
- [quoted_string_control_character_forbidden](../violations/quoted_string_control_character_forbidden.md) — Quoted-string holds a control character
- [quoted_string_delimiter_missing](../violations/quoted_string_delimiter_missing.md) — Quoted-string is missing one of its DQUOTEs
- [quoted_string_quote_escape_missing](../violations/quoted_string_quote_escape_missing.md) — Quoted-string holds an unescaped DQUOTE
- [quoted_string_trailing_character_forbidden](../violations/quoted_string_trailing_character_forbidden.md) — Quoted-string is followed by something after its closing DQUOTE
- [token_character_forbidden](../violations/token_character_forbidden.md) — Token holds a character outside tchar
- [token_empty](../violations/token_empty.md) — Token is written with no characters in it
- [token_whitespace_or_control_forbidden](../violations/token_whitespace_or_control_forbidden.md) — Token holds whitespace or a control character

## Specifications

- [RFC 7240 §3](https://www.rfc-editor.org/rfc/rfc7240.html#section-3): `Preference-Applied` — the field's definition, its grammar, and the sentence saying it is the `Prefer` grammar without parameters
- [RFC 7240 §2](https://www.rfc-editor.org/rfc/rfc7240.html#section-2): `Prefer` — the grammar, the equivalence of several field lines with one, the equivalence of an empty value with no value, the case rules for names and values, the SHOULD NOT against repeating a token, and the server's MUST to ignore a preference it does not recognize
- [RFC 7240 §1.1](https://www.rfc-editor.org/rfc/rfc7240.html#section-1.1): Where `token`, `word`, `OWS`, `BWS` and the `#rule` extension come from. The named source is RFC 7230, which RFC 9110 obsoletes; `word` is the one name RFC 9110 did not keep, though both halves of it survive as `token` and `quoted-string`
- [RFC 9110 §5.6.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.1): The list construct — `1#element => element *( OWS "," OWS element )`, and the sender's MUST NOT against an empty element
- [RFC 9110 §5.6.1.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.2): The values a `1#element` production does not generate — the empty value among them — beside the recipient's instruction to ignore empty elements
- [RFC 9110 §5.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2): Tokens — `token = 1*tchar`, and the fifteen punctuation marks besides the digits and letters that `tchar` admits
- [RFC 9110 §5.6.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.4): `quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE` — the two delimiters, the class between them, and the backslash escape
- [RFC 9110 §5.6.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.3): Whitespace — `BWS` is printed where a grammar allows optional whitespace for historical reasons only, with a MUST NOT on the sender and a matching MUST on the recipient to remove it before interpreting the element

## Configuration

```toml
[rules.preference_applied_header_valid]
enabled = true
```

## Examples

### ✅ Good (RFC 7240 §3's own example exchange)

```http
PATCH /my-document HTTP/1.1
Host: example.org
Content-Type: application/example-patch
Prefer: return=representation

HTTP/1.1 200 OK
Content-Type: application/json
Preference-Applied: return=representation
Content-Location: /my-document
```

### ✅ Good (the value's quoting is not part of the value)

```http
GET / HTTP/1.1
Host: example.org
Prefer: return="representation"

HTTP/1.1 200 OK
Preference-Applied: return=representation
```

### ✅ Good (server names the preference and leaves its value unstated)

```http
GET / HTTP/1.1
Host: example.org
Prefer: return=representation

HTTP/1.1 200 OK
Preference-Applied: return
```

### ❌ Bad (applied preference the request never asked for)

```http
GET / HTTP/1.1
Host: example.org

HTTP/1.1 200 OK
Preference-Applied: respond-async
```

### ❌ Bad (applied-pref has no parameters)

```http
GET / HTTP/1.1
Host: example.org
Prefer: return=representation

HTTP/1.1 200 OK
Preference-Applied: return; foo=bar
```

### ❌ Bad (1#applied-pref requires one non-empty member)

```http
GET / HTTP/1.1
Host: example.org
Prefer: return=representation

HTTP/1.1 200 OK
Preference-Applied: ,
```

### ❌ Bad (BWS around the '=' is admitted by the grammar and forbidden to senders)

```http
GET / HTTP/1.1
Host: example.org
Prefer: return=representation

HTTP/1.1 200 OK
Preference-Applied: return = representation
```
