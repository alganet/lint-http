<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Cookie Attribute Consistent

## Description

Validate `Set-Cookie` attributes for syntactic correctness and common security consistency rules. This rule parses `Set-Cookie` header values and flags:

- Invalid cookie-name tokens.
- Malformed attributes (e.g., `Max-Age` non-numeric, `Expires` not an HTTP-date).
- A `Max-Age` a user agent reads that is not the numeral § 4.1.1 asks a server for (`Max-Age=0`, `Max-Age=-1`, `Max-Age=060`), as advice: § 5.2.2 expires a cookie at zero or less, which is the deletion the sender meant, and the grammar's spelling for it is an `Expires` in the past.
- `SameSite` values other than `Strict`, `Lax`, or `None`.
- `SameSite=None` cookies that are not marked `Secure` (browser behaviour / compatibility requirement).
- A `__Secure-` or `__Host-` cookie name whose attributes do not meet the prefix (RFC 6265bis §4.1.3): `Secure` for both, and for `__Host-` no `Domain` and a `Path` of `/`. The prefix is matched in any case, as a user agent matches it.
- A `Partitioned` cookie that is not `Secure`, which the CHIPS draft defining the attribute (an expired individual Internet-Draft, the attribute's only definition) has a user agent ignore entirely.
- A `Secure` cookie set in answer to a request the target says was `http`, to a host the user agent does not trust.
- A `Domain` the request host does not domain-match; a host that is an IP address matches only itself. RFC 6265bis §5.7 has a user agent ignore all of these cookies entirely.
- `Secure` and `HttpOnly` attributes that incorrectly include a value (they must be flags).
- One attribute name written twice on a line, compared case-insensitively (`Path=/; path=/`).
- One cookie-name set on more than one `Set-Cookie` line of a response, compared exactly.

- An attribute RFC 6265 does not define holding a byte at or above %x80, as advice at `warn`: it derives only as an `extension-av`, which is US-ASCII, and §4.1.1 has a server not send a line outside the grammar.

A `Path` or `Domain` value written wrong — bare, empty, a path not starting with `/`, a domain holding a space — is `cookie_path_valid`'s or `cookie_domain_valid`'s finding, and this rule reads past it.

It also reports, at `info`, whitespace § 4.1.1's grammar does not print beside an attribute (before a `;`, past the one space after it, around an attribute's or the cookie-pair's `=`), which every user agent strips; and the attributes `Version` and `Comment`: RFC 2109 defined them, RFC 6265 did not keep them and moved RFC 2109 to Historic, and a user agent ignores both.

## Violations

- [cookie_attribute_duplicated](../violations/cookie_attribute_duplicated.md) — Set-Cookie writes one attribute name more than once
- [cookie_attribute_empty](../violations/cookie_attribute_empty.md) — Set-Cookie writes a ';' with no attribute after it
- [cookie_attribute_ignored](../violations/cookie_attribute_ignored.md) — A cookie attribute's value runs past 1024 octets
- [cookie_attribute_obsolete](../violations/cookie_attribute_obsolete.md) — Set-Cookie carries an attribute only RFC 2109 defined
- [cookie_attribute_separator_space_missing](../violations/cookie_attribute_separator_space_missing.md) — Set-Cookie separates an attribute with ';' and no space
- [cookie_attribute_whitespace_forbidden](../violations/cookie_attribute_whitespace_forbidden.md) — Set-Cookie writes whitespace beside an attribute where its grammar has none
- [cookie_domain_conflicting](../violations/cookie_domain_conflicting.md) — A cookie's Domain does not include the host that set it
- [cookie_domain_invalid](../violations/cookie_domain_invalid.md) — A cookie's Domain is a public suffix
- [cookie_expires_date_malformed](../violations/cookie_expires_date_malformed.md) — Set-Cookie Expires is not a date a user agent will read
- [cookie_expires_empty](../violations/cookie_expires_empty.md) — Set-Cookie Expires is written with no date after its '='
- [cookie_expires_malformed](../violations/cookie_expires_malformed.md) — Set-Cookie Expires is readable but is not an rfc1123-date
- [cookie_expires_missing](../violations/cookie_expires_missing.md) — Set-Cookie Expires attribute carries no value
- [cookie_expires_zone_ignored](../violations/cookie_expires_zone_ignored.md) — Set-Cookie Expires names a zone a user agent discards
- [cookie_extension_non_ascii_character_forbidden](../violations/cookie_extension_non_ascii_character_forbidden.md) — A Set-Cookie extension attribute holds a raw non-ASCII character
- [cookie_flag_value_forbidden](../violations/cookie_flag_value_forbidden.md) — Set-Cookie writes a value on a flag attribute
- [cookie_max_age_malformed](../violations/cookie_max_age_malformed.md) — Set-Cookie Max-Age is not a number a user agent will read
- [cookie_max_age_missing](../violations/cookie_max_age_missing.md) — Set-Cookie Max-Age attribute carries no value
- [cookie_max_age_numeral_malformed](../violations/cookie_max_age_numeral_malformed.md) — Set-Cookie Max-Age is readable but is not non-zero-digit *DIGIT
- [cookie_name_character_forbidden](../violations/cookie_name_character_forbidden.md) — Cookie name holds a character outside tchar
- [cookie_name_duplicated](../violations/cookie_name_duplicated.md) — One response sets the same cookie-name on more than one Set-Cookie line
- [cookie_name_empty](../violations/cookie_name_empty.md) — A cookie-pair is written with an empty cookie-name
- [cookie_pair_equals_missing](../violations/cookie_pair_equals_missing.md) — A cookie-pair is written without its '='
- [cookie_pair_invalid](../violations/cookie_pair_invalid.md) — A cookie's name and value run past 4096 octets
- [cookie_pair_missing](../violations/cookie_pair_missing.md) — Set-Cookie carries no cookie-pair
- [cookie_partitioned_conflicting](../violations/cookie_partitioned_conflicting.md) — A Partitioned cookie is not Secure
- [cookie_prefix_conflicting](../violations/cookie_prefix_conflicting.md) — A cookie name prefix asks for attributes the cookie does not carry
- [cookie_same_site_invalid](../violations/cookie_same_site_invalid.md) — Set-Cookie SameSite names no policy the grammar defines
- [cookie_same_site_missing](../violations/cookie_same_site_missing.md) — Set-Cookie SameSite attribute carries no value
- [cookie_secure_conflicting](../violations/cookie_secure_conflicting.md) — A Secure cookie is set over a connection that is not secure
- [cookie_secure_missing](../violations/cookie_secure_missing.md) — A SameSite=None cookie is not Secure
- [cookie_value_character_forbidden](../violations/cookie_value_character_forbidden.md) — Cookie value holds a character outside cookie-octet
- [http_date_day_name_conflicting](../violations/http_date_day_name_conflicting.md) — Timestamp names a weekday its own date does not fall on
- [set_cookie_empty](../violations/set_cookie_empty.md) — Set-Cookie is written with no value on it

## Specifications

- [RFC 6265 §1](https://www.rfc-editor.org/rfc/rfc6265.html#section-1): Introduction — RFC 2109, already obsoleted by RFC 2965, moved to Historic along with it; neither describes the field as it is used
- [RFC 6265 §4.1.1](https://www.rfc-editor.org/rfc/rfc6265.html#section-4.1.1): Set-Cookie syntax — servers SHOULD NOT send a non-conforming Set-Cookie; the `cookie-av` list, where each attribute is written with or without a value, and the `path-value` that excludes control characters and `;`
- [RFC 6265 §5.1.1](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.1.1): Dates — the algorithm a user agent MUST use to parse a cookie-date: delimiter-separated tokens, `-` among the delimiters, a two-to-four-digit year, and no zone read at all; and the two places it refuses, step 5's bound on each field and step 6's question of whether the fields name a day that exists
- [RFC 6265 §5.2](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.2): The Set-Cookie Header — the algorithm a user agent MUST use to parse a set-cookie-string: it discards each attribute's leading `;` and removes leading and trailing WSP from the name and value
- [RFC 6265 §5.2.2](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.2.2): The Max-Age attribute — ignored unless it is a `-`-or-DIGIT first character with an all-DIGIT remainder
- [RFC 6265 §5.2.3](https://www.rfc-editor.org/rfc/rfc6265.html#section-5.2.3): `Domain` attribute processing — an empty value is undefined (the user agent ignores it) and a leading dot is stripped; the value's *format* is § 4.1.1 and RFC 1035
- [draft-ietf-httpbis-rfc6265bis](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis): `SameSite` value grammar, the `SameSite=None` requires `Secure` rule, the `__Secure-` and `__Host-` name prefixes, and the storage model's other refusals. No section: a draft renumbers between revisions
- [draft-cutler-httpbis-partitioned-cookies-01 §2.3](https://datatracker.ietf.org/doc/html/draft-cutler-httpbis-partitioned-cookies-01#section-2.3): Cookies Having Independent Partitioned State — an expired individual Internet-Draft (revision -01, 2022), the only published definition of the `Partitioned` attribute, whose storage step has a user agent ignore a partitioned cookie whose secure-only-flag is false
- [MDN Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie): SameSite cookies (SameSite=None should be Secure) — browser compatibility guidance on `SameSite` usage
- [RFC 9110 §5.6.7](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.7): Date/Time Formats — `HTTP-date = IMF-fixdate / obs-date`, the recipient's MUST to accept all three, and the sender's MUST to generate only the first
- [RFC 5322 §3.3](https://www.rfc-editor.org/rfc/rfc5322.html#section-3.3): Date and Time Specification — the semantics § 5.6.7 borrows, including the requirement that a date-time be semantically valid
- [RFC 9110 §5.6.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.2): Tokens — `token = 1*tchar`, and the fifteen punctuation marks besides the digits and letters that `tchar` admits

## Configuration

```toml
[rules.cookie_attribute_consistent]
enabled = true
```

## Examples

### ✅ Good

```http
Set-Cookie: SID=31d4d96e407aad42; Secure; HttpOnly; Path=/; SameSite=None
```

```http
Set-Cookie: sid=abcd; Path=/login; HttpOnly
```

### ❌ Bad — every user agent strips the whitespace, and § 4.1.1 still writes '; ' before each attribute

```http
Set-Cookie: SID=1;Path=/;Secure
```

### ❌ Bad — every user agent strips it, and § 4.1.1 prints no space before a ';'

```http
Set-Cookie: SID=1; SameSite=Lax ; Secure
```

### ❌ Bad — every user agent ignores the empty attribute, and § 4.1.1 writes one after every ';'

```http
Set-Cookie: SID=1; Path=/; Secure;
```

### ❌ Bad — a user agent reads the time as GMT and discards the zone, so the cookie expires an hour later than written

```http
Set-Cookie: SID=1; Path=/; Expires=Fri Dec 03 2027 09:12:28 GMT+0100 (Central European Standard Time)
```

### ❌ Bad — every user agent deletes the cookie, and § 4.1.1's numeral opens with a non-zero digit; an Expires in the past says it within the grammar

```http
Set-Cookie: SID=; Path=/; Max-Age=0
```

### ❌ Bad — a Domain of one label is a public suffix, and every user agent ignores the cookie

```http
GET / HTTP/1.1
Host: shop.example.com

HTTP/1.1 200 OK
Set-Cookie: id=1; Path=/; Domain=com
```

### ❌ Bad — a line with nothing on it sets no cookie

```http
Set-Cookie:
```

### ❌ Bad — SameSite=None must be Secure

```http
Set-Cookie: id=1; SameSite=None
```

### ❌ Bad — an attribute RFC 6265 does not define is an extension-av, and an extension-av is US-ASCII

```http
Set-Cookie: id=1; Path=/; Theme=café
```

### ❌ Bad — a Partitioned cookie must be Secure, or a user agent implementing CHIPS ignores it

```http
Set-Cookie: id=1; Path=/; Partitioned
```

### ❌ Bad — a __Host- cookie names no Domain, so a user agent ignores this one

```http
Set-Cookie: __Host-SID=12345; Secure; Domain=example.com; Path=/
```

### ❌ Bad — a __Secure- cookie without Secure is ignored

```http
Set-Cookie: __Secure-SID=12345; Domain=example.com
```

### ✅ Good — what the __Host- prefix asks for: Secure, no Domain, Path=/

```http
Set-Cookie: __Host-SID=12345; Secure; Path=/
```

### ❌ Bad — a Secure cookie set over http is not stored

```http
> GET http://example.com/login HTTP/1.1
> Host: example.com

< HTTP/1.1 200 OK
< Set-Cookie: sid=1; Secure; Path=/
```

### ❌ Bad — a Domain that does not include the host that set it

```http
> GET https://foo.site.example/ HTTP/1.1
> Host: foo.site.example

< HTTP/1.1 200 OK
< Set-Cookie: sid=1; Domain=bar.site.example; Path=/
```

### ❌ Bad — from an IP address, a Domain naming its tail: an address domain-matches only itself

```http
> GET http://192.0.2.10/ HTTP/1.1
> Host: 192.0.2.10

< HTTP/1.1 200 OK
< Set-Cookie: sid=1; Domain=0.2.10; Path=/
```

### ✅ Good — over http to the user agent's own machine, which it counts secure

```http
> GET http://localhost:3000/login HTTP/1.1
> Host: localhost:3000

< HTTP/1.1 200 OK
< Set-Cookie: sid=1; Secure; Path=/
```

### ❌ Bad — Max-Age must be numeric

```http
Set-Cookie: SID=1; Max-Age=abc
```

### ❌ Bad — a sign a user agent does not read, so the attribute is ignored

```http
Set-Cookie: SID=1; Max-Age=+3600
```

### ✅ Good — DIGITs of any width are a lifetime; a user agent caps it

```http
Set-Cookie: SID=1; Max-Age=99999999999999999999
```

### ❌ Bad — two cookies, two findings, each naming its own

```http
Set-Cookie: a=1; Max-Age=soon
Set-Cookie: b=2; SameSite=maybe
```

### ❌ Bad — one cookie, two attributes, two findings: the attributes sit beside each other and neither is read out of the other

```http
Set-Cookie: a=1; Expires=NotADate; Max-Age=soon
```

### ❌ Bad — Version and Comment are RFC 2109's, and no user agent reads either

```http
Set-Cookie: SID=1; Version=1; Comment="session"; Path=/
```

### ❌ Bad — Expires names no instant at all

```http
Set-Cookie: SID=1; Expires=NotADate
```

### ❌ Bad — Expires is written with its '=' and no date, so a user agent ignores it

```http
Set-Cookie: SID=1; Expires=
```

### ❌ Bad — the hyphenated form every user agent reads, which is still not the rfc1123-date § 4.1.1 asks a sender for

```http
Set-Cookie: SID=1; Expires=Wed, 27-Aug-2036 02:28:19 GMT
```

### ❌ Bad — the same hyphenated form, on a day February does not have: no user agent reads it, so the expiry is dropped and the cookie lasts the session

```http
Set-Cookie: SID=1; Expires=Sat, 31-Feb-2026 00:00:00 GMT
```

### ❌ Bad — a bare token has no '=', so it is no cookie-pair at all

```http
Set-Cookie: SID
```

### ❌ Bad — a comma is outside cookie-octet

```http
Set-Cookie: SID=abc,def
```

### ❌ Bad — one attribute in two spellings: attribute names fold, so this is Path written twice

```http
Set-Cookie: SID=1; Path=/; Max-Age=3600; path=/
```

### ❌ Bad — one cookie set on two lines of one response

```http
HTTP/1.1 200 OK
Set-Cookie: SID=1; Path=/
Set-Cookie: SID=2; Path=/
```

### ✅ Good — a cookie-name does not fold: these are two cookies

```http
HTTP/1.1 200 OK
Set-Cookie: sid=1; Path=/
Set-Cookie: SID=2; Path=/
```
