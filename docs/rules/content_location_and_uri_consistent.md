<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Content Location And Uri Consistent

## Description

Validate `Content-Location` header values. The value must derive from `Content-Location = absolute-URI / partial-URI`: written only with characters a URI is composed from (RFC 3986 §2, which excludes whitespace and the nine visible characters that are not URI characters either — less-than, greater-than, double quote, the two braces, pipe, backslash, caret and backtick — along with every octet at or above %x80), sound percent-encoding and a valid scheme where one is present, and — since neither alternative of the grammar is a comma-separated list — a message carries at most one `Content-Location` field line (RFC 9110 §5.3).

**Both messages are read.** RFC 9110 §8.7 defines the field in a request as well, where a user agent states where it originally obtained the content it encloses, and the grammar is the same production in either direction; each finding names the peer that wrote the value. What an origin server does with a request's value is its own business and is not checked.

**The value is not a `URI-reference`, and the fragment is the whole difference.** `URI` and `relative-ref` each end in an optional `[ "#" fragment ]` group; `absolute-URI` and `partial-URI` are those two rules with the group dropped, which RFC 9110 §4.1 states in as many words. So `Content-Location: /foo#frag` derives from no reading of the grammar and is reported. Unlike `Referer` — the other field carrying this production — no MUST NOT names the component here: the finding rests on the grammar and §2.2's sender requirement alone, and the message cites those. A percent-encoded `%23` is data, not a fragment.

**An `http` or `https` reference may not carry a userinfo**, in either message. RFC 9110 §4.2.4 forbids a sender to generate the subcomponent and its `@` in an `http` or `https` reference sent as a field value, and tells a recipient to treat one as an error. A network-path reference (`//user@host/p`) takes the target URI's scheme and is read the same way; a reference under another scheme is outside the sentence. Each field line is read, and the finding withholds whatever follows the userinfo's first colon (RFC 3986 §3.2.1).

For 2xx responses the rule additionally compares the value against the request target, resolving a `partial-URI` against it first as RFC 9110 §8.7 requires ("after conversion to absolute form"), so a relative reference that names the target resource is not reported. Both sides are compared in the normal form RFC 9110 §4.2.3 and RFC 3986 §6.2.2 give them — the scheme and host without regard to case, a percent-encoded `unreserved` octet decoded, dot segments removed, and a port that is empty or the scheme's default omitted — because "Two HTTP URIs that are equivalent after normalization (using any method) can be assumed to identify the same resource": `https://example.com:443/foo` names the target `https://example.com/foo`. Where neither the target nor the value states a scheme (an origin-form target and a network-path reference), the difference is reported only if it holds under both `http` and `https`.

**A difference is not a protocol error.** RFC 9110 §8.7 attaches no requirement to a differing `Content-Location`: it means "the origin server claims that the URI is an identifier for a different resource", which is exactly what a negotiated variant, a 201 pointing at the created resource, or a POST report is supposed to say. The rule reports the difference as an advisory — `config_example.toml` ships it at `info` — because the claim "can only be trusted if both identifiers share the same resource owner, which cannot be programmatically determined via HTTP", so it is worth a human glance and nothing stronger. Raise the severity only if your deployment intends `Content-Location` to always echo the target.

## Violations

- [content_location_ambiguous](../violations/content_location_ambiguous.md) — Content-Location names a resource other than the request target
- [content_location_empty](../violations/content_location_empty.md) — Content-Location is written with nothing in it
- [content_location_fragment_forbidden](../violations/content_location_fragment_forbidden.md) — Content-Location carries a fragment component
- [field_line_duplicated](../violations/field_line_duplicated.md) — A field is written on more lines than its definition allows
- [percent_encoding_digits_missing](../violations/percent_encoding_digits_missing.md) — Percent-encoding stops before its two hexadecimal digits
- [percent_encoding_malformed](../violations/percent_encoding_malformed.md) — Percent-encoding is not two hexadecimal digits
- [uri_authority_missing](../violations/uri_authority_missing.md) — An http or https reference names no authority
- [uri_bracket_forbidden](../violations/uri_bracket_forbidden.md) — Path, query or fragment holds a square bracket
- [uri_character_forbidden](../violations/uri_character_forbidden.md) — Value holds a character no URI is written with
- [uri_host_bracket_forbidden](../violations/uri_host_bracket_forbidden.md) — Host holds a square bracket outside an IP literal
- [uri_host_character_forbidden](../violations/uri_host_character_forbidden.md) — Host holds a character outside the registered-name alphabet
- [uri_host_closing_bracket_missing](../violations/uri_host_closing_bracket_missing.md) — Host opens an IP literal and never closes it
- [uri_host_empty](../violations/uri_host_empty.md) — An http or https reference names no host
- [uri_host_ip_literal_delimiter_missing](../violations/uri_host_ip_literal_delimiter_missing.md) — An IPv6 address is written without the brackets that mark it
- [uri_host_ip_literal_malformed](../violations/uri_host_ip_literal_malformed.md) — Host is written as an IP literal and is not one
- [uri_host_trailing_character_forbidden](../violations/uri_host_trailing_character_forbidden.md) — Host carries something after the bracket that closes its IP literal
- [uri_port_character_forbidden](../violations/uri_port_character_forbidden.md) — Port holds a character that is not a digit
- [uri_scheme_character_forbidden](../violations/uri_scheme_character_forbidden.md) — URI scheme holds a character outside letters, digits, '+', '-' and '.'
- [uri_scheme_empty](../violations/uri_scheme_empty.md) — URI scheme is empty
- [uri_scheme_leading_letter_missing](../violations/uri_scheme_leading_letter_missing.md) — URI scheme does not begin with a letter
- [uri_userinfo_character_forbidden](../violations/uri_userinfo_character_forbidden.md) — An authority holds an '@' its userinfo does not admit
- [uri_userinfo_forbidden](../violations/uri_userinfo_forbidden.md) — An http or https reference carries a userinfo

## Specifications

- [RFC 9110 §8.7](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.7): Content-Location — `absolute-URI / partial-URI`, the three meanings a value differing from the target URI carries, and the sentence saying such a claim can only be trusted between identifiers with one resource owner, which HTTP cannot determine
- [RFC 9110 §5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3): Field Order — a sender MUST NOT write multiple field lines of one name, in the headers or the trailers, unless at least one alternative of the field's definition allows the lines to be recombined as a comma-separated list
- [RFC 9110 §5.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.5): Field Values: singleton fields, and the US-ASCII range field values are constrained to
- [RFC 9110 §4.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.1): URI References — `partial-URI` is the rule for protocol elements carrying a relative URI but no fragment, and an element's own ABNF says which forms of reference it allows
- [RFC 9110 §2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-2.2): The sender MUST NOT behind the fragment finding: unlike Referer's, this field's section names no component, so a fragment is a protocol element matching no ABNF rule and nothing more
- [RFC 3986 §4.3](https://www.rfc-editor.org/rfc/rfc3986.html#section-4.3): Absolute URI: the form without a fragment identifier — the other half of the alternation, saying the same thing about its half
- [RFC 3986 §5.2](https://www.rfc-editor.org/rfc/rfc3986.html#section-5.2): Relative Resolution: the transform, merge and remove_dot_segments routines used to convert a partial-URI to absolute form before comparing it
- [RFC 3986 §6.2.2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-6.2.2.1): Case Normalization: scheme and host fold case, the remaining components do not, and the hexadecimal of a percent-triplet that stays encoded is folded to upper case
- [RFC 3986 §6.2.2.2](https://www.rfc-editor.org/rfc/rfc3986.html#section-6.2.2.2): Percent-Encoding Normalization: a triplet standing for an unreserved character is decoded on both sides before comparison, so `/a~b` and `/a%7Eb` are one path. Nothing else is decoded — a delimiter would move the component boundaries (§2.4)
- [RFC 3986 §6.2.2.3](https://www.rfc-editor.org/rfc/rfc3986.html#section-6.2.2.3): Path Segment Normalization: dot-segments are removed from both sides before comparison, after the decoding above — §2.3 names the period among the octets a normalizer decodes, so `%2E%2E` is a dot segment
- [RFC 9110 §4.2.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.3): http(s) Normalization and Comparison: the authorities compare in the normal form this section gives them, so a default or empty port and a percent-encoded host letter spell the target's own authority. Where neither side states a scheme, a difference is reported only if both schemes leave it
- [RFC 3986 §2](https://www.rfc-editor.org/rfc/rfc3986.html#section-2): Characters — the limited set a URI is composed from, every other octet being percent-encoded before the reference is formed
- [RFC 3986 §2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-2.1): Percent-Encoding — `pct-encoded = "%" HEXDIG HEXDIG`, the two digits every `%` still owes
- [RFC 3986 §3.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.1): Scheme — `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`, the name before the first colon
- [RFC 9110 §4.2.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.1): http URI Scheme — a TCP connection and no more, `http-URI = "http" "://" authority path-abempty [ "?" query ]`, the default port, and the MUST NOT against an empty host identifier with the recipient's MUST to reject one
- [RFC 9110 §4.2.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.2): https URI Scheme — what "secured" means for a resource named by one and the client's MUST to secure its requests for it, the same shape as the http scheme with TLS and port 443, and the MUST NOT against an empty host identifier
- [RFC 9110 §4.2.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.4): Deprecation of userinfo in http(s) URIs — a sender MUST NOT generate the subcomponent and its "@" in an http or https reference sent as a target URI or a field value, and a recipient SHOULD treat its presence as an error, since it is likely there to obscure the authority
- [RFC 3986 §3.2.2](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.2): Host — `host = IP-literal / IPv4address / reg-name`, where the square brackets of the IP literal are the only ones the URI syntax admits anywhere
- [RFC 3986 §3.2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.1): User Information — `userinfo = *( unreserved / pct-encoded / sub-delims / ":" )`, followed by the one `@` that delimits it from the host
- [RFC 3986 §3.2.3](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.3): Port — `port = *DIGIT`, which has no lower bound, no upper bound, and admits the empty string

## Configuration

```toml
[rules.content_location_and_uri_consistent]
enabled = true
```

## Examples

### ✅ Good

```http
GET /foo HTTP/1.1
Host: example.com

HTTP/1.1 200 OK
Content-Location: /foo
Content-Type: text/plain

Hello
```

### ✅ Good (absolute)

```http
GET /foo HTTP/1.1
Host: example.com

HTTP/1.1 200 OK
Content-Location: http://example.com/foo
Content-Type: text/plain

Hello
```

### ✅ Good (relative reference resolving to the target)

```http
GET /dir/foo.html HTTP/1.1
Host: example.com

HTTP/1.1 200 OK
Content-Location: foo.html
Content-Type: text/html

<p>Hello
```

### ❌ Bad (invalid percent-encoding)

```http
HTTP/1.1 200 OK
Content-Location: /bad%2G
```

### ❌ Bad (holds a character no URI is composed from)

```http
HTTP/1.1 200 OK
Content-Location: /bad path
```

### ❌ Bad (in a request: the grammar does not change with the direction)

```http
PUT /drafts/7 HTTP/1.1
Host: example.com
Content-Location: /docs/7#section-2
Content-Type: text/plain

Hello
```

### ❌ Bad (two field lines — Content-Location is a singleton)

```http
HTTP/1.1 200 OK
Content-Location: /foo
Content-Location: /bar
```

### ❌ Bad (a fragment: neither alternative of the grammar generates one)

```http
HTTP/1.1 200 OK
Content-Location: /foo#frag
```

### ❌ Bad (negotiated variant — reported as an advisory, not an error)

```http
GET /foo HTTP/1.1
Host: example.com
Accept-Language: en

HTTP/1.1 200 OK
Content-Location: /foo.en.html
Content-Type: text/html

<p>Hello
```
