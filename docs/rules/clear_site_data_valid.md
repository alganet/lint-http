<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Clear-Site-Data Members Are Quoted

## Description

Reads each member of a `Clear-Site-Data` response header against the grammar Clear Site Data §3.1 writes: `Clear-Site-Data = 1#( quoted-string )`. §4.1's parser compares every member with its quotes — `"cache"`, `"cookies"`, `"storage"`, `"executionContexts"`, `"*"` — so a type written bare (`cache`) or inside parentheses matches nothing, and the user agent clears nothing for it while the field reads as though it asked. Each such member is reported, with the quoted form to write.

**What this rule does not decide.** A comma with nothing beside it is `list_member_empty`, once for the field. Which types a `quoted-string` names is not judged, except one §4.1 knows written in another case (`"Cache"`), which matches nothing as a bare type does and is reported at `warn`: §3.1 has a user agent ignore an unknown type, and future versions may define more. Whether the field should be sent at all is `clear_site_data_present`'s heuristic.

**Renamed after v0.1.0.** This rule was `clear_site_data_syntax_valid`; the catalogue keeps no alias, so a configuration still naming that id is refused at startup and takes `[rules.clear_site_data_valid]` instead.

## Violations

- [clear_site_data_member_malformed](../violations/clear_site_data_member_malformed.md) — A Clear-Site-Data member is no quoted-string
- [clear_site_data_type_case_invalid](../violations/clear_site_data_type_case_invalid.md) — A Clear-Site-Data type is written in another case than the one a user agent matches
- [list_member_empty](../violations/list_member_empty.md) — List holds an empty element
- [list_member_missing](../violations/list_member_missing.md) — List with a one-element floor holds no element

## Specifications

- [Clear-Site-Data §3.1](https://www.w3.org/TR/clear-site-data/#header): The `Clear-Site-Data` HTTP response header field (its purpose; §1.1.1 is the sign-out example this finding encodes)
- [Clear-Site-Data §4.1](https://www.w3.org/TR/clear-site-data/#parsing): Parsing — each member switched on as written, quotes and all: "cache", "cookies", "storage", "executionContexts" and "*"
- [RFC 9110 §5.6.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.1): The list construct — `1#element => element *( OWS "," OWS element )`, and the sender's MUST NOT against an empty element
- [RFC 9110 §5.6.1.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.2): The values a `1#element` production does not generate — the empty value among them — beside the recipient's instruction to ignore empty elements

## Configuration

```toml
[rules.clear_site_data_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Clear-Site-Data: "cache", "cookies"
```

### ❌ Bad (a type written bare, which no user agent matches)

```http
HTTP/1.1 200 OK
Clear-Site-Data: cache, cookies
```

### ❌ Bad a known type in another case, which a user agent matches as written and so clears nothing for

```http
HTTP/1.1 200 OK
Clear-Site-Data: "Cache"
```
