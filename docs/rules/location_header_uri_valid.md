<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Server Location Header URI Valid

## Description

Validates the `Location` response header field's value against its own production, `Location = URI-reference` (RFC 9110 §10.2.2), which is RFC 3986 §4.1's `URI-reference` — a URI or a relative reference, and nothing else.

Every finding here except one is a violation rather than advice, and the sentence that makes it so is RFC 9110 §2.2's — *"A sender MUST NOT generate protocol elements that do not match the grammar defined by the corresponding ABNF rules"* — not anything in §10.2.2, which defines the field and forbids nothing about it. That is why *where* a `Location` may appear is advisory (`redirect_status_and_location_valid`) while *what it may say* is not.

The field is a **singleton**: its grammar has no comma-separated-list form, so a message carries at most one `Location` field line (RFC 9110 §5.3), and two lines are reported as that. The detection is a count of the lines rather than the join used for every other singleton, and the reason is in §10.2.2's own Note: the comma a recipient recombines field lines with is a valid data character inside a URI-reference, so joining two `Location` lines yields a *well-formed* reference — to neither of the resources the sender named. Recovering the intended value from that is, in the RFC's words, difficult and not interoperable.

Every octet is measured rather than skipped, and the finding names the octet. This is not a UTF-8 question: a URI is composed from `unreserved`, `gen-delims` and `sub-delims` characters plus `pct-encoded` triplets (RFC 3986 §2), so `obs-text` is reported for not being a URI character, which is what is wrong with it. So are `SP`, `"`, `<`, `>`, `\`, `^`, `` ` ``, `{`, `|`, `}` and every control character — each has to be percent-encoded before the URI is formed. Leading and trailing whitespace is excluded before the value is evaluated (RFC 9110 §5.5), and only `SP`/`HTAB` count as that.

A `%` must open a well-formed `pct-encoded` triplet, and a value that carries a scheme must carry a `scheme` (RFC 3986 §3.1).

**An `http` or `https` reference may not carry a userinfo.** RFC 9110 §4.2.4 forbids a sender to generate the subcomponent and its `@` in an `http` or `https` reference sent as a target URI or a field value, and tells a recipient to treat one as an error, since it is likely there to obscure the authority a redirect sends the client to. A network-path reference (`//user@host/p`) takes the target URI's scheme and is read the same way; a reference under another scheme is outside the sentence. Each field line is read, and the finding withholds whatever follows the userinfo's first colon (RFC 3986 §3.2.1).

**One finding here is advice rather than a violation, and is labelled as such in its own message: an empty value.** An empty `URI-reference` is legal — `relative-part` admits `path-empty`, making it a same-document reference that resolves to the target URI (RFC 3986 §4.4) — so no sentence forbids `Location:` with nothing after it. It is reported because a sender writing the field means to name a resource and has named the one the client already had.

**Scope: this rule reads the field's syntax and nothing else.** Whether a given status code may carry a `Location` at all is `redirect_status_and_location_valid`'s finding, and whether a redirect status arrived without one is `location_on_redirect_present`'s; both are asked of every status, so no status gate is applied here. §10.2.2's requirement that a 3xx `Location` with no fragment component inherit the fragment of the reference that generated the target URI is addressed to the *user agent* processing the redirect, not to the sender, so no captured message can be measured against it. Only the header section is read: whether any field at all may be sent in a *trailer* section is RFC 9110 §6.5.1's deny-by-default question and `trailer_fields_valid`'s finding.

## Violations

- [field_line_duplicated](../violations/field_line_duplicated.md) — A field is written on more lines than its definition allows
- [location_empty](../violations/location_empty.md) — Location is written with nothing in it
- [percent_encoding_digits_missing](../violations/percent_encoding_digits_missing.md) — Percent-encoding stops before its two hexadecimal digits
- [percent_encoding_malformed](../violations/percent_encoding_malformed.md) — Percent-encoding is not two hexadecimal digits
- [uri_authority_missing](../violations/uri_authority_missing.md) — An http or https reference names no authority
- [uri_bracket_forbidden](../violations/uri_bracket_forbidden.md) — Path, query or fragment holds a square bracket
- [uri_character_forbidden](../violations/uri_character_forbidden.md) — Value holds a character no URI is written with
- [uri_fragment_character_forbidden](../violations/uri_fragment_character_forbidden.md) — A fragment holds a number sign of its own
- [uri_host_ambiguous](../violations/uri_host_ambiguous.md) — A reference's host is read as a name by RFC 3986 and as another IPv4 address by a browser
- [uri_host_bracket_forbidden](../violations/uri_host_bracket_forbidden.md) — Host holds a square bracket outside an IP literal
- [uri_host_character_forbidden](../violations/uri_host_character_forbidden.md) — Host holds a character outside the registered-name alphabet
- [uri_host_closing_bracket_missing](../violations/uri_host_closing_bracket_missing.md) — Host opens an IP literal and never closes it
- [uri_host_empty](../violations/uri_host_empty.md) — An http or https reference names no host
- [uri_host_invalid](../violations/uri_host_invalid.md) — A reference's host ends in a number a browser's URL parser refuses as an IPv4 address
- [uri_host_ip_literal_delimiter_missing](../violations/uri_host_ip_literal_delimiter_missing.md) — An IPv6 address is written without the brackets that mark it
- [uri_host_ip_literal_malformed](../violations/uri_host_ip_literal_malformed.md) — Host is written as an IP literal and is not one
- [uri_host_trailing_character_forbidden](../violations/uri_host_trailing_character_forbidden.md) — Host carries something after the bracket that closes its IP literal
- [uri_port_character_forbidden](../violations/uri_port_character_forbidden.md) — Port holds a character that is not a digit
- [uri_port_invalid](../violations/uri_port_invalid.md) — A reference's port is past the sixteen bits a URL's port holds
- [uri_scheme_character_forbidden](../violations/uri_scheme_character_forbidden.md) — URI scheme holds a character outside letters, digits, '+', '-' and '.'
- [uri_scheme_empty](../violations/uri_scheme_empty.md) — URI scheme is empty
- [uri_scheme_leading_letter_missing](../violations/uri_scheme_leading_letter_missing.md) — URI scheme does not begin with a letter
- [uri_userinfo_character_forbidden](../violations/uri_userinfo_character_forbidden.md) — An authority holds an '@' its userinfo does not admit
- [uri_userinfo_forbidden](../violations/uri_userinfo_forbidden.md) — An http or https reference carries a userinfo

## Specifications

- [RFC 9110 §10.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.2): Location: the field definition, `Location = URI-reference`, and the Note explaining why the field cannot be a list — the comma list separator is valid data inside a URI-reference
- [RFC 9110 §2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-2.2): Conformance: a sender MUST NOT generate a protocol element that does not match its ABNF. This is what makes a malformed `Location` value a violation, since §10.2.2 itself forbids nothing
- [RFC 9110 §5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3): Field Order — a sender MUST NOT write multiple field lines of one name, in the headers or the trailers, unless at least one alternative of the field's definition allows the lines to be recombined as a comma-separated list
- [RFC 9110 §5.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.5): Field Values: singleton fields, the care a comma needs in a field carrying a URI-reference, and the MUST to exclude leading and trailing whitespace before evaluating a field value
- [RFC 3986 §2](https://www.rfc-editor.org/rfc/rfc3986.html#section-2): Characters — the limited set a URI is composed from, every other octet being percent-encoded before the reference is formed
- [RFC 3986 §4.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-4.1): `URI-reference = URI / relative-ref`. §4.4 is why an empty value is one of them, and so why the empty-value finding here is advisory
- [RFC 3986 §2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-2.1): Percent-Encoding — `pct-encoded = "%" HEXDIG HEXDIG`, the two digits every `%` still owes
- [RFC 3986 §3.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.1): Scheme — `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`, the name before the first colon
- [RFC 9110 §4.2.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.1): http URI Scheme — a TCP connection and no more, `http-URI = "http" "://" authority path-abempty [ "?" query ]`, the default port, and the MUST NOT against an empty host identifier with the recipient's MUST to reject one
- [RFC 9110 §4.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.2): https URI Scheme — what "secured" means for a resource named by one and the client's MUST to secure its requests for it, the same shape as the http scheme with TLS and port 443, and the MUST NOT against an empty host identifier
- [RFC 9110 §4.2.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.4): Deprecation of userinfo in http(s) URIs — a sender MUST NOT generate the subcomponent and its "@" in an http or https reference sent as a target URI or a field value, and a recipient SHOULD treat its presence as an error, since it is likely there to obscure the authority
- [RFC 3986 §3.2.2](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.2): Host — `host = IP-literal / IPv4address / reg-name`, where the square brackets of the IP literal are the only ones the URI syntax admits anywhere
- [RFC 3986 §3.2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.1): User Information — `userinfo = *( unreserved / pct-encoded / sub-delims / ":" )`, followed by the one `@` that delimits it from the host
- [RFC 3986 §3.2.3](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.3): Port — `port = *DIGIT`, which has no lower bound, no upper bound, and admits the empty string
- [RFC 3986 §3.5](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.5): Fragment: indicated by a number sign and terminated by the end of the URI; separated from the rest of the URI before a dereference and resolved solely by the user agent
- [URL §4.1](https://url.spec.whatwg.org/#url-representation): URL representation — a URL's port is null or a 16-bit unsigned integer, which bounds the digits a serialized origin's port may hold
- [URL §3.5](https://url.spec.whatwg.org/#host-parsing): Host parsing — a host that ends in a number is parsed as an IPv4 address, whose parts may be octal or hexadecimal and fewer than four, and which fails past 255 per part or past four parts

## Configuration

```toml
[rules.location_header_uri_valid]
enabled = true
```

## Examples

### ✅ Good (absolute URI)

```http
HTTP/1.1 302 Found
Location: https://example.com/new-location
```

### ✅ Good (relative URI-reference)

```http
HTTP/1.1 302 Found
Location: /new-location?ref=1
```

### ✅ Good (a comma is a sub-delim, so it is ordinary data here)

```http
HTTP/1.1 302 Found
Location: /archive/1996,1997
```

### ❌ Bad (an https URI with no `//`: one parser reads no host, another reads `a.example/next`)

```http
HTTP/1.1 302 Found
Location: https:a.example/next
```

### ❌ Bad (two `@` in the authority: a parser taking the first reads part of the userinfo as the host, and a browser takes the last)

```http
HTTP/1.1 302 Found
Location: ftp://user@mail@files.example/pub/
```

### ❌ Bad (two field lines — `Location` is a singleton, and joining them yields a valid reference to neither)

```http
HTTP/1.1 302 Found
Location: /first
Location: /second
```

### ❌ Bad (empty value — advice, not a violation: it resolves to the target URI)

```http
HTTP/1.1 302 Found
Location:
```

### ❌ Bad (invalid percent-encoding)

```http
HTTP/1.1 302 Found
Location: /bad%2Gencoding
```

### ❌ Bad (SP is not a URI character; it has to be written `%20`)

```http
HTTP/1.1 302 Found
Location: https://example.com/ bad
```

### ❌ Bad (text after the bracket that closes an IP literal)

```http
HTTP/1.1 302 Found
Location: http://[::1]x/new-location
```

### ❌ Bad (a number sign inside the fragment, which is data written %23)

```http
HTTP/1.1 302 Found
Location: /next#section#2
```

### ❌ Bad an `https` reference may not carry a userinfo, and a redirect to one may hide where it leads

```http
HTTP/1.1 302 Found
Location: https://www.example.com@attacker.example/login
```

### ❌ Bad a port past sixteen bits, which a browser's URL parser refuses

```http
HTTP/1.1 302 Found
Location: https://www.example.com:65536/
```

### ❌ Bad a host ending in a number no IPv4 parser accepts

```http
HTTP/1.1 302 Found
Location: https://256.1.1.1/
```

### ❌ Bad an octal IPv4 part, which a browser reads as 8.0.0.1

```http
HTTP/1.1 302 Found
Location: https://010.0.0.1/
```
