<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Problem Details Structure Valid

## Description

Reports a response whose `Content-Type` is `application/problem+json` but whose content is not the problem details JSON object that media type identifies — content that is empty, that does not parse as JSON, or that parses as some other JSON value (an array, a string, a number). RFC 9457 defines the format; it obsoletes RFC 7807.

**Any status code.** RFC 9457 says problem details "can be used with any HTTP status code, but they most naturally fit the semantics of 4xx and 5xx responses". Whether they *suit* a status is `problem_details_content_type`'s question; this rule's is whether content labelled as problem details is problem details, and that question reads the same on a 200 as on a 500.

**Only where there is a document to read.** A response to `HEAD`, a `1xx`, `204`, `205` or `304`, and a `2xx` to `CONNECT` carry no content, so an empty capture there is what the exchange requires and not an empty document. A single-part `206` encloses one range of the representation, which is a slice of the format rather than a document in it, so it is not parsed either; a `206` whose range is the whole representation is.

**An empty JSON object is conforming and is not reported.** Every member is optional: §3.1 introduces them with "can have", §3.1.1 says that when `type` is absent "its value is assumed to be `about:blank`", and §4.2.1 confirms that "any problem details object not carrying an explicit `type` member implicitly uses this URI" — the registered type meaning the problem has no semantics beyond the status code. So `{}` is a problem details object that says exactly that.

**Then an object's members are read against their definitions.** §3.1 defines five members and the JSON type of each — `type`, `title`, `detail` and `instance` are strings, `status` is a number — and has a recipient ignore a member of another type as if it had not been sent, so one written as another type is reported once per member. A `status` number has to be the response's own status code: generic HTTP software acts on the status line and never reads the object, and §3.1.2 requires the generator to use the same code in both. `404.0` is the number 404. A `status` that is not a number is ignored, so it names no status to compare. Extension members are the sender's own and are not read.

**And a problem with no type of its own is titled with its status's phrase.** An object whose `type` is `about:blank`, or that has no `type` a recipient reads, says nothing beyond the status code, and §4.2.1 has its `title` be the phrase recommended for that code: the HTTP Status Code registry's, or one an earlier specification recommended for the same code (`Unprocessable Entity` for 422), compared without regard to case. A code the registry gives no phrase is not read, and neither is a response whose `Content-Language` names no English language, since the title may be the phrase translated.

**A relative `type` or `instance` carries its full path**, as §3.1.1 and §3.1.5 recommend: a relative reference resolves against the URI of whichever resource sends it, so `"out-of-credit"` names a different problem type at every endpoint. A reference with a scheme, one starting with `/`, and a network-path reference are not reported. Either member is also read in the URI alphabet, as every reference field's value is: a character RFC 3986 §2 gives no place (a space, `{`), a `%` not followed by two hex digits (§2.1), a square bracket anywhere but around an IP-literal host (§3.2.2), and a second `#` inside the fragment (§3.5) are each reported.

**A problem type keeps its title from one occurrence to the next**, as §3.1.3 asks: this rule reads the origin's earlier responses, and a problem of the same type — one with a scheme, or a path from the root — titled another way in the same `Content-Language` is reported, naming the request that drew it. What varies between occurrences belongs in `detail`.

**And an extension member's name is one §4 describes**: it starts with a letter, holds only letters, digits and `_`, and is three characters or longer, so the problem can be serialized in formats other than JSON. Each name that is not is one finding, naming what it breaks.

**What the finding rests on.** No RFC states a MUST that content match its `Content-Type`. RFC 9110 §8.1 defines representation data as being "in a format and encoding defined by the representation metadata header fields", §8.3 says the indicated media type "defines both the data format and how that data is intended to be processed by a recipient", and the same section calls a server that does otherwise one that has not been configured "to provide the correct Content-Type for a given representation". A finding is a contradiction between two things the message itself states, not a matter of taste — but it is definitional in origin, not a stated requirement.

**Limits.** Only the JSON serialization is checked: RFC 9457 defines an equivalent XML format (`application/problem+xml`) in Appendix B, and measuring an XML document against it needs a parser this crate does not have. A `Content-Encoding`, or a `Transfer-Encoding` naming any coding but `chunked`, means the captured octets are the coded form, since a capture removes the chunked framing and nothing else, so they are not parsed as JSON — the emptiness checks still apply, since a coded representation of nothing is still nothing. Two `Content-Type` field lines are declined: `Content-Type` is a singleton, recipients often act on the last member, and `content_type_valid` reports the duplication. A response carrying no `Content-Type` at all is `content_type_present`'s finding, and an unparseable one is `content_type_valid`'s.

Captured bodies are available to rules in memory, and `captures_include_body` decides whether they are also written to the captures file — a file written with it reads its bodies back, so this rule reaches the same content on a replay that it reached live, and a file written without it carries none. A body captured as a truncated prefix is not parsed. Nor is a counted zero read as an empty document when the reading stopped before the body's end — the zero is then where the reading stopped, not where the content ran out. Where no bytes are available at all, the emptiness half of the question is still answered from the counted octets, or failing that from a declared `Content-Length` of zero, which is evidence only when no `Transfer-Encoding` overrides it.

## Violations

- [json_number_invalid](../violations/json_number_invalid.md) — A JSON number is past a double's range
- [percent_encoding_digits_missing](../violations/percent_encoding_digits_missing.md) — Percent-encoding stops before its two hexadecimal digits
- [percent_encoding_malformed](../violations/percent_encoding_malformed.md) — Percent-encoding is not two hexadecimal digits
- [problem_details_empty](../violations/problem_details_empty.md) — A response labelled as problem details carries no content
- [problem_details_extension_name_invalid](../violations/problem_details_extension_name_invalid.md) — A problem details extension member's name is not letters, digits and "_", from a letter, three or more long
- [problem_details_invalid](../violations/problem_details_invalid.md) — Content labelled as problem details is a JSON value other than an object
- [problem_details_malformed](../violations/problem_details_malformed.md) — Content labelled as problem details is not a JSON document
- [problem_details_member_invalid](../violations/problem_details_member_invalid.md) — A problem details member is not the JSON type its definition names
- [problem_details_relative_reference_invalid](../violations/problem_details_relative_reference_invalid.md) — A problem details type or instance is a relative reference without its full path
- [problem_details_status_conflicting](../violations/problem_details_status_conflicting.md) — A problem details status member names another status than the response's
- [problem_details_title_conflicting](../violations/problem_details_title_conflicting.md) — An about:blank problem is titled with something other than its status code's phrase
- [problem_details_type_title_conflicting](../violations/problem_details_type_title_conflicting.md) — A problem type is titled differently from one occurrence to the next
- [uri_bracket_forbidden](../violations/uri_bracket_forbidden.md) — Path, query or fragment holds a square bracket
- [uri_character_forbidden](../violations/uri_character_forbidden.md) — Value holds a character no URI is written with
- [uri_fragment_character_forbidden](../violations/uri_fragment_character_forbidden.md) — A fragment holds a number sign of its own

## Specifications

- [RFC 9457 §3](https://www.rfc-editor.org/rfc/rfc9457.html#section-3): The problem details JSON object and the media type that identifies it; §3.1 and §3.1.1 are where every member is made optional and `type` is given a value for its own absence
- [RFC 9457 §3.1](https://www.rfc-editor.org/rfc/rfc9457.html#section-3.1): Members of a Problem Details Object — the five members, the JSON type each is defined as, and the sentence that has a recipient ignore a member whose value is not that type
- [RFC 9457 §3.1.2](https://www.rfc-editor.org/rfc/rfc9457.html#section-3.1.2): The "status" member — a JSON number indicating the status code, which the generator MUST also use in the actual HTTP response
- [RFC 9457 §3.1.3](https://www.rfc-editor.org/rfc/rfc9457.html#section-3.1.3): The "title" member — a short summary of the problem type, which SHOULD NOT change from occurrence to occurrence of the problem except for localization
- [RFC 9457 §3.1.5](https://www.rfc-editor.org/rfc/rfc9457.html#section-3.1.5): The "instance" member — a URI reference, resolved against the document's base URI when relative, and RECOMMENDED absolute or, when relative, carrying the full path; § 3.1.1 says the same of "type"
- [RFC 9457 §4](https://www.rfc-editor.org/rfc/rfc9457.html#section-4): Defining New Problem Types — what a definition documents, and the three SHOULDs on the name of an extension member it adds: a letter first, then letters, digits and "_", three characters or more
- [RFC 9457 §4.2.1](https://www.rfc-editor.org/rfc/rfc9457.html#section-4.2.1): `about:blank`, the registered problem type for a problem with no semantics beyond the status code — the sentence saying an object carrying no explicit `type` implicitly uses it, which is why an empty object is conforming, and the SHOULD that its title be the status code's recommended phrase
- [RFC 9110 §8.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.1): Representation data is in the format its metadata names — the sentence that makes a mismatch between the content and the `Content-Type` a contradiction rather than a preference; §8.3 adds what the recipient does with the indicated media type, and §8.4 that a content coding has to be undone first
- [RFC 8259 §2](https://www.rfc-editor.org/rfc/rfc8259.html#section-2): What a JSON text is — the measure for content that is empty or does not parse; §8.1 adds the UTF-8 requirement the parser also enforces
- [RFC 8259 §6](https://www.rfc-editor.org/rfc/rfc8259.html#section-6): Numbers — the grammar admits any magnitude, implementations may limit range and precision, and a number past IEEE 754 double's range is named as an interoperability problem
- [RFC 3986 §2](https://www.rfc-editor.org/rfc/rfc3986.html#section-2): Characters — the limited set a URI is composed from, every other octet being percent-encoded before the reference is formed
- [RFC 3986 §2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-2.1): Percent-Encoding — `pct-encoded = "%" HEXDIG HEXDIG`, the two digits every `%` still owes
- [RFC 3986 §3.2.2](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.2): Host — `host = IP-literal / IPv4address / reg-name`, where the square brackets of the IP literal are the only ones the URI syntax admits anywhere
- [RFC 3986 §3.5](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.5): Fragment: indicated by a number sign and terminated by the end of the URI; separated from the rest of the URI before a dereference and resolved solely by the user agent

## Configuration

```toml
[rules.problem_details_structure_valid]
enabled = true
```

## Examples

### ✅ Good a problem details object

```http
HTTP/1.1 403 Forbidden
Content-Type: application/problem+json
Content-Length: 70

{"type":"https://example.com/probs/out-of-credit","title":"No credit"}
```

### ✅ Good no member is required — this one means "about:blank"

```http
HTTP/1.1 404 Not Found
Content-Type: application/problem+json
Content-Length: 2

{}
```

### ✅ Good a HEAD response sends no content, whatever its Content-Length says

```http
HEAD /accounts/42 HTTP/1.1

HTTP/1.1 404 Not Found
Content-Type: application/problem+json
Content-Length: 34
```

### ❌ Bad the media type says JSON; the content is not a JSON document

```http
HTTP/1.1 500 Internal Server Error
Content-Type: application/problem+json
Content-Length: 21

Internal Server Error
```

### ❌ Bad the object names a status the response was not sent with

```http
HTTP/1.1 200 OK
Content-Type: application/problem+json
Content-Length: 46

{"title":"Internal Server Error","status":500}
```

### ❌ Bad a status member written as a string, which a recipient ignores

```http
HTTP/1.1 404 Not Found
Content-Type: application/problem+json
Content-Length: 36

{"title":"Not Found","status":"404"}
```

### ❌ Bad no type of its own, and a title that is not the status's phrase

```http
HTTP/1.1 422 Unprocessable Content
Content-Type: application/problem+json
Content-Length: 58

{"title":"Validation failed","detail":"email is required"}
```

### ❌ Bad a relative type, which names a different problem at every resource

```http
HTTP/1.1 403 Forbidden
Content-Type: application/problem+json
Content-Length: 65

{"type":"out-of-credit","title":"You do not have enough credit."}
```

### ❌ Bad a type holding spaces, which no URI reference does

```http
HTTP/1.1 403 Forbidden
Content-Type: application/problem+json
Content-Length: 76

{"type":"https://example.com/probs/out of credit","title":"No credit left."}
```

### ❌ Bad an extension member named with a hyphen

```http
HTTP/1.1 400 Bad Request
Content-Type: application/problem+json
Content-Length: 53

{"title":"Bad Request","trace-id":"4bf92f3577b34da6"}
```

### ❌ Bad one problem type, titled with each occurrence

```http
GET /users/12 HTTP/1.1
Host: example.com

HTTP/1.1 404 Not Found
Content-Type: application/problem+json
Content-Length: 77

{"type":"https://example.com/probs/no-such-user","title":"User 12 not found"}

GET /users/13 HTTP/1.1
Host: example.com

HTTP/1.1 404 Not Found
Content-Type: application/problem+json
Content-Length: 77

{"type":"https://example.com/probs/no-such-user","title":"User 13 not found"}
```

### ❌ Bad well-formed JSON, but not the object the media type names

```http
HTTP/1.1 422 Unprocessable Content
Content-Type: application/problem+json
Content-Length: 41

[{"detail":"must be a positive integer"}]
```
