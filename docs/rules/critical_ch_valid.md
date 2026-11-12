<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Critical-CH Hints Opted In and Varied On

## Description

Reads a response's `Critical-CH`, the hints its content depends on, against the same response's `Accept-CH` and `Vary`: the draft defining the field asks each hint it names to be in both.

**The value is read first.** The draft's §3 has it be an sf-list whose members are Tokens, the sentence RFC 8942 §3.1 states for `Accept-CH`. A value that fails RFC 9651 parsing is discarded by a user agent, so it is reported once, under the structured-field entry for the failure, and its hints are not read; a member that parses as a String, an Inner List or a number is `critical_ch_member_invalid`, since no hint is found in it.

**Missing from `Accept-CH`**, the hint is one a user agent does not send, so the retry `Critical-CH` exists to cause never happens. **Missing from `Vary`**, the response varies on a request field it does not name, and a cache serves the variant chosen for one client's hint to every other; a `Vary: *` names every field, and a response no cache may store (RFC 9111 §3: an OPTIONS answer, a `no-store`, a 403 stating no lifetime) is not asked, since it mixes no variants. Each is one finding per response, naming every hint it concerns. Over a plain `http` target to a host other than the user agent's own machine, RFC 8942 §3.1 has the opt-in ignored as well, so the `Accept-CH` finding's repair also says to serve the response over https. A user agent asks whether to retry only on the answer to a top-level navigation (Client Hints Infrastructure §3.3), so on the answer to a request whose `Sec-Fetch-Dest` names a subresource, a frame or a worker, each finding about the value or the opt-in says no browser reads the field there, in place of the retry it would cost, and the transport is not added to the repair; the `Vary` finding is a cache's and reads the same on any answer.

**Only hints are read.** A member that is neither `save-data` nor a `sec-ch-` name is no client hints token, so no user agent sends it and neither absence costs anything; its `Accept-CH` copy is `accept_ch_member_ignored`'s. The seven legacy names Chromium still decodes (`DPR`, `Width`, `Viewport-Width`, `Device-Memory`, `RTT`, `Downlink`, `ECT`) are the exception, and are read as hints. Names are compared without regard to case, and whether `Critical-CH` parses as a List is `structured_headers_valid`'s question.

## Violations

- [critical_ch_accept_ch_missing](../violations/critical_ch_accept_ch_missing.md) — A Critical-CH hint is not in the response's Accept-CH, so it is never sent
- [critical_ch_member_invalid](../violations/critical_ch_member_invalid.md) — A Critical-CH member is not a Token, so it names no hint
- [critical_ch_vary_missing](../violations/critical_ch_vary_missing.md) — A Critical-CH hint is not in the response's Vary, so caches mix its variants
- [structured_field_character_forbidden](../violations/structured_field_character_forbidden.md) — Structured field holds an octet outside US-ASCII
- [structured_field_inner_list_malformed](../violations/structured_field_inner_list_malformed.md) — Structured field Inner List has no closing parenthesis
- [structured_field_key_malformed](../violations/structured_field_key_malformed.md) — Structured field key is not a key production
- [structured_field_member_empty](../violations/structured_field_member_empty.md) — Structured field writes a separator with nothing after it to separate
- [structured_field_value_empty](../violations/structured_field_value_empty.md) — Structured field writes a value slot with nothing in it
- [structured_field_value_malformed](../violations/structured_field_value_malformed.md) — Structured field value is none of the bare item types

## Specifications

- [draft-davidben-http-client-hint-reliability-03 §3](https://datatracker.ietf.org/doc/html/draft-davidben-http-client-hint-reliability-03#section-3): The Critical-CH Response Header Field: an sf-list of tokens naming the client hints a response's content depends on, each of which SHOULD also be in Accept-CH and Vary
- [RFC 8942 §3.1](https://www.rfc-editor.org/rfc/rfc8942.html#section-3.1): The Accept-CH Response Header Field — its value MUST be an sf-list whose members are Tokens, each a hint the server opts in to receive
- [RFC 9651 §4.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2): Parsing — the algorithm a recipient runs over a joined field value, the `field_type` it is given, the ASCII conversion it does before choosing one, and the two answers it offers when parsing fails
- [RFC 9651 §4.2.1.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.1.2): Parsing an Inner List — space-separated Items between a `(` and a `)`, and the failure when the closing parenthesis never arrives
- [RFC 9651 §4.2.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.2): Parsing a Dictionary: a member is a key and, optionally, an `=` and a value — a bare key carries the Boolean true rather than being a member without one — and the loop fails on a comma with nothing after it
- [RFC 9651 §4.2.3.1](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.1): Parsing a Bare Item — seven types chosen by the value's first character, and a single step for a value that is none of them
- [RFC 9651 §4.2.3.3](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.3.3): Parsing a Key: a `key` opens with `lcalpha` or `*` and continues with `lcalpha`, DIGIT, `_`, `-`, `.` or `*` — the production every Dictionary member name and every parameter name is written in, and the one an uppercase letter fails

## Configuration

```toml
[rules.critical_ch_valid]
enabled = true
```

## Examples

### ✅ Good

```http
HTTP/1.1 200 OK
Accept-CH: Sec-CH-Prefers-Color-Scheme
Critical-CH: Sec-CH-Prefers-Color-Scheme
Vary: Sec-CH-Prefers-Color-Scheme
```

### ❌ Bad (caches do not learn the response varies on the hint)

```http
HTTP/1.1 200 OK
Accept-CH: Sec-CH-Prefers-Color-Scheme
Critical-CH: Sec-CH-Prefers-Color-Scheme
Vary: Accept-Encoding
```

### ❌ Bad (a critical hint the response does not opt in to)

```http
HTTP/1.1 200 OK
Accept-CH: Sec-CH-UA-Platform
Critical-CH: Sec-CH-UA-Model
Vary: Sec-CH-UA-Model
```

### ❌ Bad (a critical hint written as a String, which names no hint)

```http
HTTP/1.1 200 OK
Accept-CH: Sec-CH-UA-Model
Critical-CH: "Sec-CH-UA-Model"
Vary: Sec-CH-UA-Model
```
