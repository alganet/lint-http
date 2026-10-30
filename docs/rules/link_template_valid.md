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

**What this rule does not decide.** Whether the field parses as a List is `structured_headers_valid`'s finding, and a field that does not parse is not read here. Whether `rel` names a registered relation type is not read.

**The template and the relation type.** Each String "contains a URI Template", so one RFC 6570 §2 does not derive — an expression no brace closes, an operator §2.2 reserves (`=`, `,`, `!`, `@`, `|`), a variable name holding a character no `varchar` is, a prefix length outside 1 to 9999, a literal space, quote, angle bracket or brace — is `link_template_uri_template_malformed`. And §2 conveys the link's relation type in `rel` "as they are for the Link header field", where RFC 8288 §3.3 has it be present, so a member with no `rel` is `link_template_rel_missing`. Both are `warn`: RFC 9652 states neither with a keyword of its own.

## Violations

- [link_template_member_invalid](../violations/link_template_member_invalid.md) — A Link-Template member is not a String
- [link_template_parameter_invalid](../violations/link_template_parameter_invalid.md) — A Link-Template parameter is written in a type RFC 9652 refuses it
- [link_template_rel_missing](../violations/link_template_rel_missing.md) — A Link-Template member carries no rel
- [link_template_uri_template_malformed](../violations/link_template_uri_template_malformed.md) — A Link-Template String is no URI Template

## Specifications

- [RFC 9652 §2](https://www.rfc-editor.org/rfc/rfc9652.html#section-2): The Link-Template Header Field — a List of Strings, each a URI Template; the 'anchor' and 'rel' Parameters MUST be Strings, and the target attributes MUST be Strings unless non-ASCII, when they MUST be Display Strings
- [RFC 6570 §2](https://www.rfc-editor.org/rfc/rfc6570.html#section-2): URI Template syntax — literals, and expressions of an optional operator and a list of variables, each with an optional prefix or explode modifier
- [RFC 8288 §3.3](https://www.rfc-editor.org/rfc/rfc8288.html#section-3.3): The rel parameter — present, once, in every link-value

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

### ❌ Bad an expression no brace closes, so the String is no URI Template

```http
HTTP/1.1 200 OK
Link-Template: "/books/{book_id"; rel="author"
```

### ❌ Bad a templated link with no relation type

```http
HTTP/1.1 200 OK
Link-Template: "/{username}"
```
