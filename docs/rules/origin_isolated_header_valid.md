<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Origin Isolated Header Valid

## Description

Checks the `Origin-Agent-Cluster` response header, whose value is one structured-field boolean. `?1` requests that documents from the origin be placed in an origin-keyed agent cluster. A value that is not a boolean at all — a comma-separated list, a bare token such as `unsafe-none`, or nothing — breaks the grammar and leaves a recipient with a field it cannot read. `?0` does not: it is the field's other value, well-formed, and it is not reported. HTML ignores it, but a browser keying documents by origin when the header is absent, as Chromium does by default, reads it as a request for a site-keyed agent cluster, the one that lets `document.domain` relax the same-origin check. The header must also appear on one field line only.

(The `Origin-Isolation` name used by the original proposal never shipped; the header that browsers actually honour is `Origin-Agent-Cluster`.)

## Violations

- [field_line_duplicated](../violations/field_line_duplicated.md) — A field is written on more lines than its definition allows
- [origin_agent_cluster_empty](../violations/origin_agent_cluster_empty.md) — Origin-Agent-Cluster is written with no boolean on it
- [origin_agent_cluster_malformed](../violations/origin_agent_cluster_malformed.md) — Origin-Agent-Cluster carries something that is not a boolean
- [structured_field_inner_list_malformed](../violations/structured_field_inner_list_malformed.md) — Structured field Inner List has no closing parenthesis
- [structured_field_key_malformed](../violations/structured_field_key_malformed.md) — Structured field key is not a key production
- [structured_field_member_empty](../violations/structured_field_member_empty.md) — Structured field writes a separator with nothing after it to separate
- [structured_field_parameter_duplicated](../violations/structured_field_parameter_duplicated.md) — Structured field gives one parameter key more than once on a member
- [structured_field_value_empty](../violations/structured_field_value_empty.md) — Structured field writes a value slot with nothing in it
- [structured_field_value_malformed](../violations/structured_field_value_malformed.md) — Structured field value is none of the bare item types

## Specifications

- [HTML §7.1.2](https://html.spec.whatwg.org/multipage/browsers.html#origin-keyed-agent-clusters): `Origin-Agent-Cluster` — a structured-header boolean; only the `?1` true value requests an origin-keyed agent cluster
- [RFC 9651 §4.2.3.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.2): Parsing Parameters — a key the parameters already hold has its value overwritten by the later one
- [RFC 9651 §3](https://www.rfc-editor.org/rfc/rfc9651.html#section-3): Structured Headers boolean values (§3–§4)
- [RFC 9110 §5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3): Field Order — a sender MUST NOT write multiple field lines of one name, in the headers or the trailers, unless at least one alternative of the field's definition allows the lines to be recombined as a comma-separated list
- [RFC 9651 §4.2.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.2): Parsing a Dictionary: a member is a key and, optionally, an `=` and a value — a bare key carries the Boolean true rather than being a member without one — and the loop fails on a comma with nothing after it
- [RFC 9651 §4.2.3.3](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.3): Parsing a Key: a `key` opens with `lcalpha` or `*` and continues with `lcalpha`, DIGIT, `_`, `-`, `.` or `*` — the production every Dictionary member name and every parameter name is written in, and the one an uppercase letter fails
- [RFC 9651 §4.2.3.1](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.1): Parsing a Bare Item — seven types chosen by the value's first character, and a single step for a value that is none of them
- [RFC 9651 §4.2.1.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.1.2): Parsing an Inner List — space-separated Items between a `(` and a `)`, and the failure when the closing parenthesis never arrives

## Configuration

```toml
[rules.origin_isolated_header_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Origin-Agent-Cluster: ?1
```

### ✅ Good (the boolean written false: a request for a site-keyed agent cluster)

```http
HTTP/1.1 200 OK
Origin-Agent-Cluster: ?0
```

### ❌ Bad (a list where a boolean is due)

```http
HTTP/1.1 200 OK
Origin-Agent-Cluster: ?1, ?1
```

### ❌ Bad (a token, which no boolean admits)

```http
HTTP/1.1 200 OK
Origin-Agent-Cluster: unsafe-none
```
