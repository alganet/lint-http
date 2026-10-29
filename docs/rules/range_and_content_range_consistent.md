<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Range And Content Range Consistent

## Description

Validate the semantics and syntax of `Range` (request) and `Content-Range` (response) interactions.

**A 206 carrying a single part** MUST include a `Content-Range` describing the enclosed range, and `Content-Length` (when present) must equal that range's length.

**A 206 carrying multiple parts** is the opposite case, and RFC 9110 §15.3.7.2 is explicit about it: the parts each carry their own `Content-Range` and the header section MUST NOT carry one. A response whose `Content-Type` is `multipart/byteranges` is therefore checked for the *presence* of the field rather than its absence — and, since a client that asked for one range may not be able to read a multipart response, for having been sent to a request that asked for more than one. What is inside the parts is message content, which this rule does not read.

**A 416** (Range Not Satisfiable) is the rejection of the ranges in the request's `Range` field. To a *byte*-range request it should carry `Content-Range: bytes */<complete-length>`; both sentences asking for that field say SHOULD and both say it of byte ranges only, so its absence is not reported for other units. A `Content-Range` the server did send is checked whatever the unit: a 416 encloses no part, so the satisfied form cannot be what it means.

A 206 or a 416 that answers a `Range` in a unit other than the one asked (`items=0-9` answered `bytes 0-9/13060`) is reported the same way: a server that understood the unit would answer in it, and §14.2 has an origin server ignore a `Range` whose unit it does not understand. A 206 or a 416 whose request carried no `Range` at all contradicts the status code's own definition, and so does one whose request carried a `Range` on a method other than `GET`: RFC 9110 §14.2 defines range handling for `GET` alone and says a server MUST ignore the field on any other method, `HEAD` included, so there was no range request to answer. That is a finding about the status code, and it is reported *beside* whatever the response's `Content-Range` says rather than in place of it: the two are claims about different subjects, and a client handed `Content-Range: bytes 42-1233/1000` still has to read it to know what it was given.

**A 206 answering an `If-Range` that was false** sent the range the condition had withdrawn. RFC 9110 §13.1.5 has the recipient evaluate the field against the selected representation's own validator — an entity tag by the strong comparison against `ETag`, a date by exact match against `Last-Modified` — and MUST ignore the `Range` when the condition is false, sending the whole representation; the validator compared is the one the 206 itself carries. A client resuming a download from such a response joins a part of one representation to a copy of another, or, where only a weak mark kept two equal opaque-tags apart, to a copy the tag promises equivalent and not identical. Only a false the two messages prove is reported: nothing is said where the 206 carries no validator of the kind the `If-Range` holds, where either field is written twice or unreadably, or where a date matches, since a matching date is true only if it is also a strong validator. A 416 is not asked: §13.2.1 has a server ignore every precondition where the same request without them would not have been answered 2xx or 412, and an unsatisfiable range is a 416 either way.

A 416 answering a *partial PUT* is the exception: such a request names its range in its own `Content-Range`, and RFC 9110 §14.5 leaves that exchange to private agreement between the parties, so there is no sentence here to measure it against.

**Not this rule's findings:** a malformed `Content-Length` belongs to `content_length_valid`, which owns that field's syntax on both sides — this rule declines rather than reporting it a second time; a `Range` value that is not a `ranges-specifier` belongs to `range_header_syntax`, and leaves this rule knowing less rather than guessing.

**A 206 answering a range set none of which is satisfiable** is reported too: RFC 9110 §14.1.2 makes a `bytes` range satisfiable when it starts under the representation's length or is a suffix of at least one octet, and §14.2 asks a server to send 416 for a set with none. The length read is the complete length the 206's own `Content-Range` states, so no history is needed; a length of `*` and a multipart 206 state none, and are declined.

## Violations

- [content_range_complete_length_conflicting](../violations/content_range_complete_length_conflicting.md) — Content-Range complete-length does not exceed its last-pos
- [content_range_empty](../violations/content_range_empty.md) — Content-Range is empty
- [content_range_forbidden](../violations/content_range_forbidden.md) — Content-Range is written in the header section of a multipart 206
- [content_range_form_invalid](../violations/content_range_form_invalid.md) — Content-Range uses the form belonging to the other status code
- [content_range_incl_range_malformed](../violations/content_range_incl_range_malformed.md) — Content-Range range is not first-pos '-' last-pos
- [content_range_length_conflicting](../violations/content_range_length_conflicting.md) — Content-Range describes a range that is not the declared Content-Length
- [content_range_missing](../violations/content_range_missing.md) — Content-Range is absent from a response whose range it would describe
- [content_range_numeral_invalid](../violations/content_range_numeral_invalid.md) — Content-Range numeral is too large to represent
- [content_range_numeral_malformed](../violations/content_range_numeral_malformed.md) — Content-Range numeral is not 1*DIGIT
- [content_range_positions_conflicting](../violations/content_range_positions_conflicting.md) — Content-Range first-pos is greater than its last-pos
- [content_range_slash_missing](../violations/content_range_slash_missing.md) — Content-Range has no '/'
- [content_range_spec_missing](../violations/content_range_spec_missing.md) — Content-Range has no range after its unit
- [content_range_spec_whitespace_forbidden](../violations/content_range_spec_whitespace_forbidden.md) — Content-Range holds whitespace after its single space
- [content_range_unit_malformed](../violations/content_range_unit_malformed.md) — Content-Range unit is not a token
- [content_range_unsatisfied_range_malformed](../violations/content_range_unsatisfied_range_malformed.md) — Content-Range writes something other than '*' before its '/'
- [if_range_ignored](../violations/if_range_ignored.md) — A range is sent though the If-Range condition was false
- [status_206_multipart_forbidden](../violations/status_206_multipart_forbidden.md) — A multipart 206 answers a request that asked for a single range
- [status_206_unsolicited](../violations/status_206_unsolicited.md) — 206 Partial Content answers a request that asked for no range
- [status_416_missing](../violations/status_416_missing.md) — A 206 answers a range set no range of which is satisfiable
- [status_416_unsolicited](../violations/status_416_unsolicited.md) — 416 Range Not Satisfiable answers a request that named no range

## Specifications

- [RFC 9110 §15.3.7](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.7): 206 Partial Content: the status code is a range request being fulfilled, and a single-part 206 MUST carry a `Content-Range` describing the enclosed range
- [RFC 9110 §15.3.7.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.7.1): 206 Partial Content, single part: the response MUST carry a `Content-Range` describing the enclosed range
- [RFC 9110 §15.3.7.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.7.2): 206 Partial Content, multiple parts: the parts carry the `Content-Range` fields and the header section MUST NOT carry one; a request for a single range MUST NOT be answered with a multipart response
- [RFC 9110 §14.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.4): Content-Range: syntax of `Content-Range` and the semantics for satisfied and unsatisfiable ranges
- [RFC 9110 §14.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1): Range Units — the `range-unit` token, case-insensitive and registered
- [RFC 9110 §14.1.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1.2): Byte Ranges — positions are decimal numbers of octets, and recipients must anticipate large ones rather than overflow on them
- [RFC 9110 §15.5.17](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.17): 416 Range Not Satisfiable: the status code is the rejection of the ranges in the request's `Range` field; a server answering a *byte*-range request SHOULD include `Content-Range: bytes */<complete-length>`
- [RFC 9110 §14.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.2): `Range`: an origin server MUST ignore a `Range` field in a unit it does not understand, which is what a request outside the advertised set is likely to cost — the whole representation instead of the part asked for
- [RFC 9110 §13.1.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.5): `If-Range`: `entity-tag / HTTP-date`, the first-three-characters DQUOTE test that tells them apart, the MUST NOT on a request with no `Range`, the MUST NOT on a weak entity-tag, the MUST NOT on a date where the client holds an entity tag, the strong comparison and the exact date match a recipient evaluates the condition with, and the recipient's MUST to ignore the `Range` when it is false

## Configuration

```toml
[rules.range_and_content_range_consistent]
enabled = true
# Range units whose first-pos/last-pos may be read as octet offsets and checked
# against Content-Length. Units are an extensible token set (RFC 9110 14.1); a
# Content-Range naming a unit not listed here is still parsed and structurally
# validated, but its length is not compared to Content-Length.
# Only "bytes" is licensed by the specification: RFC 9110 14.1.2 defines its
# positions as inclusive, zero-based octet offsets, which is what makes
# last - first + 1 an octet count. Adding another unit here is you asserting
# the same of it.
units = ["bytes"]
```

## Examples

### ✅ Good

```http
GET /resource HTTP/1.1
Host: example.com
Range: bytes=0-499

HTTP/1.1 206 Partial Content
Content-Range: bytes 0-499/1234
Content-Length: 500
Content-Type: application/octet-stream

...500 bytes...
```

### ❌ Bad

```http
GET /resource HTTP/1.1
Host: example.com
Range: bytes=0-499

HTTP/1.1 206 Partial Content
Content-Length: 500

...500 bytes but missing Content-Range in headers...
```

```http
GET /resource HTTP/1.1
Host: example.com

HTTP/1.1 206 Partial Content
Content-Range: bytes 0-1/10

# 206 must not be sent if the request did not include a Range header
```

### ❌ Bad — the representation is 2 octets, so no range starting at 5 is satisfiable, and §14.2 asks for a 416

```http
GET /resource HTTP/1.1
Host: example.com
Range: bytes=5-9

HTTP/1.1 206 Partial Content
Content-Range: bytes 0-1/2
Content-Length: 2

ok
```

### ❌ Bad — range handling is defined for GET alone, so a HEAD's Range is one the server ignores

```http
HEAD /resource HTTP/1.1
Host: example.com
Range: bytes=0-1

HTTP/1.1 206 Partial Content
Content-Range: bytes 0-1/10
Content-Length: 2
```

### ❌ Bad — the If-Range names a tag this representation no longer has, so the whole was owed

```http
GET /file HTTP/1.1
Host: example.com
Range: bytes=500-999
If-Range: "v1"

HTTP/1.1 206 Partial Content
ETag: "v2"
Content-Range: bytes 500-999/8000
Content-Length: 500

...500 bytes of "v2", to be joined to the client's copy of "v1"...
```

### ✅ Good (the same request, answered with the whole representation)

```http
GET /file HTTP/1.1
Host: example.com
Range: bytes=500-999
If-Range: "v1"

HTTP/1.1 200 OK
ETag: "v2"
Content-Length: 8000

...all 8000 bytes of "v2"...
```

### ✅ Good (multiple parts: each body part carries its own Content-Range)

```http
GET /resource HTTP/1.1
Host: example.com
Range: bytes=500-999,7000-7999

HTTP/1.1 206 Partial Content
Content-Type: multipart/byteranges; boundary=THIS_STRING_SEPARATES
Content-Length: 1741

...the parts, each with its own Content-Range...
```

### ❌ Bad — a multipart 206 must not carry Content-Range in its header section

```http
GET /resource HTTP/1.1
Host: example.com
Range: bytes=500-999,7000-7999

HTTP/1.1 206 Partial Content
Content-Type: multipart/byteranges; boundary=THIS_STRING_SEPARATES
Content-Range: bytes 500-999/8000

...the parts...
```

### ❌ Bad — 416 uses the "*/complete-length" unsatisfied-range form

```http
GET /resource HTTP/1.1
Host: example.com
Range: bytes=99999-

HTTP/1.1 416 Range Not Satisfiable
Content-Range: bytes 0-1/10

# the form above describes an enclosed range, and a 416 encloses none
```
