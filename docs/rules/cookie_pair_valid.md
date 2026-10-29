<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Cookie Pair Valid

## Description

This rule measures the `Cookie` request header against RFC 6265 §4.2.1's grammar: `cookie-string = cookie-pair *( ";" SP cookie-pair )`, `cookie-pair = cookie-name "=" cookie-value`, `cookie-name = token`, `cookie-value = *cookie-octet / ( DQUOTE *cookie-octet DQUOTE )`. Each field line is split on `;` into cookie-pairs, and each pair is judged on its own: a segment with no `=` at all, a `cookie-name` that is not a `token` (reported under the same shared id `Set-Cookie`'s cookie-name already uses), and a `cookie-value` carrying an octet outside `cookie-octet` — a comma, a backslash, a bare double-quote, whitespace, a control character, or anything above %x7E, unless the whole value is wrapped in a matching pair of double quotes, which `cookie-octet` also allows (a semicolon is never read as part of the value at all: the outer `;` split takes it as a pair boundary first, and reports it as a second, malformed pair). §4.2.1 states no keyword of its own about the value a sender constructs — it only describes what a user agent sends given that the server and the user agent already conform — so what makes a non-conforming value reportable is RFC 9110 §2.2's blanket MUST NOT on generating a protocol element outside its grammar. A `Cookie` header split across several field lines (RFC 9113 §8.2.3, HTTP/2 and HTTP/3) is judged one line at a time, since each line is independently a well-formed `cookie-string`. **The pairs are separated by `;` and one space**, the `"; "` §5.4 outputs between them: `a=1;b=2`, `a=1;  b=2`, whitespace before the `;`, and an empty pair (`a=1;;b=2`, a trailing `;`) are each reported once per separator, since the production writes the separator and the pair together. `Set-Cookie`'s attribute list is read through an empty attribute instead, because there the sender's grammar is a SHOULD NOT that §5.2 has every recipient read through; here it is §4.2.1's production under RFC 9110 §2.2. **A pair a `Set-Cookie` handed this client is not the client's to answer for.** §5.4 builds the field by outputting each stored cookie's name and value as they are, so when a response to this client set exactly that name and value, a conforming user agent had nothing else to send: the defect is the server's, and `cookie_attribute_consistent` reports it on the `Set-Cookie` that carried it. A malformed pair no response set is still the client's own. **A cookie the server set with no name comes back without an `=`.** RFC 6265bis §5.6 stores `Set-Cookie: abc` as a cookie whose name is empty and whose value is `abc`, and §5.8.3 writes it into `Cookie` as `abc` alone: the pair that lacks its `=` is the echo, and the missing `=` is the `Set-Cookie`'s finding. The draft forbids nameless cookies because user agents serialize them unpredictably, so `=abc` is read as the same echo; a nameless value §5.7 refuses to store (empty, or beginning with `__Secure-` or `__Host-`) is not one. **A pair named `$Version`, `$Path` or `$Domain` is RFC 2109's form** (§4.3.4), which RFC 6265 §1 moved to Historic: it derives as a cookie-pair, so a server reading RFC 6265 receives cookies by those names, and it is reported as advice, at `info`, the client's half of `cookie_attribute_obsolete`. Whether a request should carry a `Cookie` field at all, and whether its value matches what was last set, are different questions this rule does not ask.

## Violations

- [cookie_empty](../violations/cookie_empty.md) — A Cookie field line carries no cookie-pair
- [cookie_name_character_forbidden](../violations/cookie_name_character_forbidden.md) — Cookie name holds a character outside tchar
- [cookie_name_empty](../violations/cookie_name_empty.md) — A cookie-pair is written with an empty cookie-name
- [cookie_name_obsolete](../violations/cookie_name_obsolete.md) — A Cookie pair is named as RFC 2109's attributes were
- [cookie_pair_equals_missing](../violations/cookie_pair_equals_missing.md) — A cookie-pair is written without its '='
- [cookie_separator_malformed](../violations/cookie_separator_malformed.md) — Cookie pairs are not separated by a semicolon and one space
- [cookie_value_character_forbidden](../violations/cookie_value_character_forbidden.md) — Cookie value holds a character outside cookie-octet

## Specifications

- [RFC 6265 §4.2.1](https://www.rfc-editor.org/rfc/rfc6265.html#section-4.2.1): Cookie request header syntax — cookie-header and cookie-string; cookie-pair itself is imported from § 4.1.1
- [RFC 6265 §4.1.1](https://www.rfc-editor.org/rfc/rfc6265.html#section-4.1.1): Set-Cookie syntax — servers SHOULD NOT send a non-conforming Set-Cookie; the `cookie-av` list, where each attribute is written with or without a value, and the `path-value` that excludes control characters and `;`
- [RFC 9110 §2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-2.2): The MUST NOT that makes a value outside the field's ABNF a finding, since §4.2.1 states no keyword of its own
- [RFC 9110 §5.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2): Tokens — `token = 1*tchar`, and the fifteen punctuation marks besides the digits and letters that `tchar` admits
- [RFC 6265 §1](https://www.rfc-editor.org/rfc/rfc6265.html#section-1): Introduction — RFC 2109, already obsoleted by RFC 2965, moved to Historic along with it; neither describes the field as it is used

## Configuration

```toml
[rules.cookie_pair_valid]
enabled = true
```

## Examples

### ✅ Good (the section's own example)

```http
GET / HTTP/1.1
Cookie: SID=31d4d96e407aad42
```

### ✅ Good (more than one pair)

```http
GET / HTTP/1.1
Cookie: SID=31d4d96e407aad42; lang=en-US
```

### ✅ Good (a quoted cookie-value)

```http
GET / HTTP/1.1
Cookie: SID="31d4d96e407aad42"
```

### ✅ Good (a value the server set, sent back as set)

```http
> GET / HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Set-Cookie: pref=dark mode; Path=/

> GET /account HTTP/1.1
> Host: example.com
> Cookie: pref=dark mode

# the space is outside cookie-octet, and it is the Set-Cookie's: a user
# agent sends the stored value as it is
```

### ✅ Good (a cookie the server set with no name, sent back as set)

```http
> GET / HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Set-Cookie: abc; Path=/

> GET /account HTTP/1.1
> Host: example.com
> Cookie: abc

# RFC 6265bis stores a pair with no '=' as a cookie with no name and sends
# it back as its value alone: the missing '=' is the Set-Cookie's
```

### ❌ Bad (a Cookie line with no cookie-pair on it)

```http
GET / HTTP/1.1
Cookie: 
```

### ❌ Bad (no '=' in a pair)

```http
GET / HTTP/1.1
Cookie: SID
```

### ❌ Bad (cookie-name is not a token)

```http
GET / HTTP/1.1
Cookie: S ID=31d4d96e407aad42
```

### ❌ Bad (an empty cookie-name)

```http
GET / HTTP/1.1
Cookie: =31d4d96e407aad42
```

### ❌ Bad (a comma is not a cookie-octet)

```http
GET / HTTP/1.1
Cookie: SID=31d4,d96e
```

### ❌ Bad (RFC 2109's form: the version and the path return as cookies of their own)

```http
GET / HTTP/1.1
Cookie: $Version=1; sid=abc; $Path=/
```

### ❌ Bad (pairs are separated by a semicolon and one space)

```http
GET / HTTP/1.1
Cookie: SID=31d4d96e407aad42;lang=en-US
```
