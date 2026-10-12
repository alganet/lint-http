<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Content Encoding And Type Consistent

## Description

Validate `Content-Encoding` header members for common correctness issues: a coding repeated within the field is flagged, and so is an empty list element. Whether each member is a coding name at all — a `token`, and not `*` — is `content_encoding_registered`'s finding, and this rule reads past a member that is not.

A 1xx or 204 that carries `Content-Encoding` is flagged for sending it at all, and the finding answers to nothing: no sentence says it, and §15.3.5 leans the other way — a 204's metadata "refer to the target resource and its selected representation after the requested action was applied", which makes describing a representation the client is not receiving a defensible thing to do. The inference is kept because in traffic it is far more often a proxy adding a coding header to a response it never encoded, and it is a violation id of its own so that an operator who disagrees can silence it alone.

**A 304 is in that status set and draws nothing here.** §15.4.5's SHOULD NOT is written against *representation metadata* — a class §8.2 defines and §8.3 to §8.7 enumerate — so this rule could only ever answer for one member of it. `status_304_representation_metadata` reads the class and owns the entry; the field is still skipped by the checks here, because the advice both rules give is to take it off the message.

Repeating a coding is likewise a judgement call rather than a conformance failure — `gzip, gzip` legitimately expresses gzip applied twice — but in practice it usually means two layers each added the header.

**Note:** despite the rule's name, no `Content-Type` consistency check is performed; the rule inspects `Content-Encoding` only.

**The value is read as octets and over the whole field section.** A value the string reader refused used to be reported as *not valid UTF-8*, a claim about the whole value where the defect is one character of one member; read as octets, that member is simply one this rule passes over. The lines of a section are joined first, because `#content-coding` makes them one list, so a coding repeated across two lines is a repeat.

## Violations

- [content_coding_redundant](../violations/content_coding_redundant.md) — One coding is named twice in one field
- [list_member_empty](../violations/list_member_empty.md) — List holds an empty element
- [status_metadata_redundant](../violations/status_metadata_redundant.md) — A response that cannot carry content sends representation metadata

## Specifications

- [RFC 9110 §8.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.4): `Content-Encoding = #content-coding`, and the reservation of `identity` for Accept-Encoding — the reason it is flagged here
- [RFC 9110 §15.3.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.5): 204 No Content — the response is terminated by the end of its header section and cannot contain content, and its metadata refers to the target resource and its selected representation after the action was applied
- [RFC 9110 §5.6.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1.1): The list construct — `1#element => element *( OWS "," OWS element )`, and the sender's MUST NOT against an empty element

## Configuration

```toml
[rules.content_encoding_and_type_consistent]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Content-Encoding: gzip, br
Content-Type: application/json; charset=utf-8

...compressed JSON body...
```

### ❌ Bad (duplicate coding)

```http
HTTP/1.1 200 OK
Content-Encoding: gzip, gzip
Content-Type: application/json

...compressed JSON body...
```

### ❌ Bad (Content-Encoding on no-body response)

```http
HTTP/1.1 204 No Content
Content-Encoding: gzip
```
