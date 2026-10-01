<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Form-Data Part Content-Disposition Validity

## Description

Ensure that each part of a `multipart/form-data` body names the form field it carries. RFC 7578 §4.2 requires every part's `Content-Disposition` to carry a `name` parameter and defines its value as the original field name from the form; a receiving application associates the part's data with a field by that name, so a part with no `name`, or with a `name` of nothing, delivers data that belongs to no field.

**The parts are read, not the message's own field.** The body is split at the delimiter lines the `Content-Type`'s `boundary` names, as RFC 2046 §5.1.1 describes, and each part's header section — the lines up to its first empty one, with folded lines joined — is searched for `Content-Disposition`. A message-level `Content-Disposition: form-data` is not read: RFC 7578 says nothing about it, and RFC 6266 §4.2 has a recipient handle a disposition type it does not know as `attachment`. The preamble before the first delimiter line and the epilogue after the closing one are ignored, as §5.1.1 requires. Line ends are located on LF, so a body using bare LF is still read.

**Both `name=""` and `name=` are reported as an empty name.** A part's header is MIME's and not HTTP's, so whether `name=` is a well-formed parameter is a question for RFC 2183's grammar, which this rule does not judge; what it does judge is that either spelling gives the form field no name. A `name` whose quoted value does not parse is present and is not reported as missing; nor is a `name` hidden behind quoting that never closes, since whether that text is a parameter is exactly what the broken quoting makes unknowable.

**A part with no `form-data` disposition is reported first.** §4.2 requires each part to carry a `Content-Disposition` whose type is `form-data`, and `name` is a parameter of that field, so a part with no such field — none at all, or only one of another type such as `attachment` — is reported for that and not for its name.

**Scope:** a part is judged only once its header section is complete, so a body captured only as a prefix still has every part before the cut read. A coded content (`Content-Encoding`, or a `Transfer-Encoding` other than `chunked`) is not read, since the parts are inside the coding. A response is read when it carries its content, which is what a client parsing form data out of a response reads.

## Violations

- [content_disposition_form_data_missing](../violations/content_disposition_form_data_missing.md) — A form-data part carries no form-data Content-Disposition
- [content_disposition_name_empty](../violations/content_disposition_name_empty.md) — A form-data Content-Disposition names an empty form field
- [content_disposition_name_missing](../violations/content_disposition_name_missing.md) — A form-data Content-Disposition names no form field

## Specifications

- [RFC 7578 §4.2](https://www.rfc-editor.org/rfc/rfc7578.html#section-4.2): Each multipart/form-data *part* MUST contain a `Content-Disposition` header with disposition-type `form-data` and MUST also contain a `name` parameter — a requirement on the parts of the body, not on the message's own field
- [RFC 2046 §5.1.1](https://www.rfc-editor.org/rfc/rfc2046.html#section-5.1.1): Multipart common syntax: `dash-boundary`, `delimiter` and `close-delimiter`, the requirement that a delimiter begin a line, the instruction to compare against the beginning of a candidate line rather than the whole of it, and the ignoring of preamble and epilogue
- [RFC 6266 §4.2](https://www.rfc-editor.org/rfc/rfc6266.html#section-4.2): The disposition types HTTP messages use, and an unknown one handled as `attachment`: why a message-level `form-data` disposition owes no `name`, and is not read

## Configuration

```toml
[rules.form_data_content_disposition_valid]
enabled = true
```

## Examples

### ✅ Good

```http
POST /upload HTTP/1.1
Content-Type: multipart/form-data; boundary=B

--B
Content-Disposition: form-data; name="user"

alice
--B
Content-Disposition: form-data; name="photo"; filename="photo.png"
Content-Type: image/png

PNG
--B--
```

### ✅ Good (a message's own form-data disposition is not a part, and owes no name)

```http
HTTP/1.1 200 OK
Content-Type: text/csv
Content-Disposition: form-data; filename="report.csv"

a,b
```

### ❌ Bad (the part names no form field)

```http
POST /upload HTTP/1.1
Content-Type: multipart/form-data; boundary=B

--B
Content-Disposition: form-data; filename="photo.png"
Content-Type: image/png

PNG
--B--
```

### ❌ Bad (the part carries no Content-Disposition)

```http
POST /upload HTTP/1.1
Content-Type: multipart/form-data; boundary=B

--B
Content-Type: text/plain

alice
--B--
```

### ❌ Bad (the second part's name is empty)

```http
POST /upload HTTP/1.1
Content-Type: multipart/form-data; boundary=B

--B
Content-Disposition: form-data; name="user"

alice
--B
Content-Disposition: form-data; name=""

bob
--B--
```
