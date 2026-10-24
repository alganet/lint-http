<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Json Content Valid

## Description

Reports a response whose `Content-Type` is `application/json`, or a media type carrying the `+json` suffix, but whose content is not a JSON text: content that is empty, or that does not parse as JSON. RFC 8259 §11 names `application/json` the media type for JSON text, and RFC 6839 §3.1 has a `+json` type's representation follow it; §2 defines a JSON text as a serialized value, which zero octets and a sentence of prose are not.

**`application/problem+json` is not read here.** `problem_details_structure_valid` asks it the same two questions and reads the object's members besides.

**What the finding rests on** is the footing that rule states: no RFC puts a keyword on content matching its `Content-Type`, and RFC 9110 §8.1 and §8.3 make the media type the format the content is in and the one a recipient processes it as. So the finding is a contradiction between two things the message states.

**Only where there is a document to read.** A response to `HEAD`, a `1xx`, `204`, `205` or `304`, a `2xx` to `CONNECT`, and a single-part `206` are not read, nor the answer to a CORS-preflight request, which Fetch reads for its status and CORS headers and whose content nothing parses. Neither is content a `Content-Encoding`, or a `Transfer-Encoding` other than `chunked`, leaves coded in the capture, nor a body captured as a truncated prefix or whose reading stopped early; where no bytes were captured, emptiness is still answered from the counted octets or from a `Content-Length` of zero with nothing overriding it. Two `Content-Type` lines are declined, as `content_type_valid`'s.

**A number past a double's range is JSON**, which `serde_json` refuses: such a text is reported as `json_number_invalid`, not as content that is not JSON.

## Violations

- [json_content_empty](../violations/json_content_empty.md) — A response labelled as JSON carries no content
- [json_content_malformed](../violations/json_content_malformed.md) — Content labelled as JSON is not a JSON document
- [json_number_invalid](../violations/json_number_invalid.md) — A JSON number is past a double's range

## Specifications

- [RFC 8259 §2](https://www.rfc-editor.org/rfc/rfc8259.html#section-2): What a JSON text is — the measure for content that is empty or does not parse; §8.1 adds the UTF-8 requirement the parser also enforces
- [RFC 8259 §11](https://www.rfc-editor.org/rfc/rfc8259.html#section-11): IANA Considerations — application/json is the media type for JSON text
- [RFC 6839 §3.1](https://www.rfc-editor.org/rfc/rfc6839.html#section-3.1): The +json structured syntax suffix — a media type carrying it has a representation that follows application/json's
- [RFC 8259 §6](https://www.rfc-editor.org/rfc/rfc8259.html#section-6): Numbers — the grammar admits any magnitude, implementations may limit range and precision, and a number past IEEE 754 double's range is named as an interoperability problem

## Configuration

```toml
[rules.json_content_valid]
enabled = true
```

## Examples

### ✅ Good a JSON text

```http
HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 9

{"id":42}
```

### ✅ Good a HEAD response sends no content, whatever its Content-Length says

```http
HEAD /items/42 HTTP/1.1

HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 9
```

### ❌ Bad the media type says JSON; the content is a sentence

```http
HTTP/1.1 412 Precondition Failed
Content-Type: application/json;charset=utf-8
Content-Length: 20

Precondition failed.
```

### ❌ Bad labelled as JSON, and empty

```http
HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 0
```
