<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# A field the registry has retired is present

## Description

Reports a field line, in a request or a response, whose name the HTTP Field Name Registry records as `deprecated` or `obsoleted`, where no entry of its own names the field.

**The registry's Status column is the evidence.** RFC 9110 §16.3.1 has every registration record a status — *"permanent", "provisional", "deprecated", or "obsoleted"* — and the last two are the registry saying a field is retired. `Public` is RFC 2068's list of the server's methods, which RFC 2616 dropped in favour of `Allow`; `Cookie2` and `Set-Cookie2` are RFC 2965's, which RFC 6265 replaced. The check reads the registry snapshot rather than a list in the rule, so a field retired later is reported once the snapshot is regenerated.

**Advice, not a violation.** §16.3.1 attaches no requirement to a status, and §5.1 has a recipient ignore a field it does not recognise, so nothing in the exchange stops working. What the finding tells an operator is that the line is most likely read by nothing, and the registry's entry for the field names the document that defined it.

**The remainder, not the family.** A retired field with a rule of its own keeps that rule's entry, whose citation and sentence say what replaced it: `Pragma` (`pragma_obsolete`), `P3P`, `Expect-CT`, `Warning`, `Content-MD5`, `Digest` and `Want-Digest` (`digest_field_obsolete`), `Accept-Charset`. This rule declines those names in both directions, so no line is reported twice. A `Vary` that names a retired field is `vary_field_obsolete`'s.

**What is not read.** The value: a retired field has no current definition to read it against. Trailer sections, whose placement questions are `trailer_fields_valid`'s. A name the registry does not list, which says nothing about whether the field is in use.

## Violations

- [field_obsolete](../violations/field_obsolete.md) — A field the registry has retired is present

## Specifications

- [RFC 9110 §16.3.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-16.3.1): Field Name Registry — every registration carries a status, "permanent", "provisional", "deprecated" or "obsoleted"; the last two are the registry saying a field is retired

## Configuration

```toml
[rules.retired_field_names]
enabled = true
# RFC 9110 §16.3.1 lists the registry's statuses and attaches no requirement to
# any of them, so the finding is advice and ships at info.
```

## Examples

### ✅ Good (the methods in `Allow`, the field that replaced `Public`)

```http
HTTP/1.1 200 OK
Allow: OPTIONS, GET, HEAD, PUT
```

### ❌ Bad (`Public`, obsoleted since RFC 2616)

```http
HTTP/1.1 200 OK
Public: OPTIONS, GET, HEAD, PUT
```

### ❌ Bad (`Cookie2`, RFC 2965's, which RFC 6265 replaced)

```http
GET / HTTP/1.1
Host: example.com
Cookie2: $Version="1"
```
