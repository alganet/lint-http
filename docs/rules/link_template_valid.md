<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Link-Template Members and Parameters Typed

## Description

Reads each member of a `Link-Template` field against the types RFC 9652 §2 gives it.

**The member.** The field's value "is a List of Strings", each String a URI Template. A member of another type — a template written unquoted, which parses as a Token only while it starts with a letter and holds no `{`, an Integer, an Inner List — is reported.

**The parameters.** §2 binds two lists: the `anchor` and `rel` Parameters "MUST be Strings", and the link's other Parameters, its target attributes, "MUST be Strings, unless they contain non-ASCII characters, in which case they MUST be Display Strings". So `rel=item`, `title=1`, a bare `rel`, and `title=%"plain"` — a Display String holding nothing outside ASCII — are each reported, with what was written and what to write.

**Why it matters though the field parses.** Each of those values is a legal List member, so the field is read; RFC 9651 §2.2 then has a recipient ignore the entire field when a constraint its definition sets is violated, and RFC 9652 defines no other handling.

**What this rule does not decide.** Whether the field parses as a List is `structured_headers_valid`'s finding, and a field that does not parse is not read here. Whether a String is a URI Template RFC 6570 derives, and whether `rel` names a relation type, are not read.

## Violations

- [link_template_member_invalid](../violations/link_template_member_invalid.md) — A Link-Template member is not a String
- [link_template_parameter_invalid](../violations/link_template_parameter_invalid.md) — A Link-Template parameter is written in a type RFC 9652 refuses it

## Specifications

- [RFC 9652 §2](https://www.rfc-editor.org/rfc/rfc9652.html#section-2): The Link-Template Header Field — a List of Strings, each a URI Template; the 'anchor' and 'rel' Parameters MUST be Strings, and the target attributes MUST be Strings unless non-ASCII, when they MUST be Display Strings

## Configuration

```toml
[rules.link_template_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Link-Template: "/books/{book_id}/author"; rel="author"; anchor="#{book_id}"
```

### ❌ Bad a relation type written as a Token, where § 2 has 'rel' be a String

```http
HTTP/1.1 200 OK
Link-Template: "/{username}"; rel=item
```

### ❌ Bad a template written unquoted, a Token where the field is a List of Strings

```http
HTTP/1.1 200 OK
Link-Template: books/author; rel="author"
```
