<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# 451 Names Its Blocker and Explains the Demand

## Description

Reads a `451 (Unavailable For Legal Reasons)` response for the two things RFC 7725 asks it to carry.

**Who is blocking.** The answering server might not be the origin (§3), and §4 names ISPs, cache providers and DNS servers among the entities that block, so it has the entity returning the status name itself in a `Link` whose `rel` is `blocked-by`. A `451` whose `Link` lists no such relation type, or that carries no `Link`, is reported at `warn`, from the SHOULD. The relation types are read as a recipient reads them: each member's first `rel`, split on spaces, compared without regard to case. Whether the `Link` is well formed is `link_header_valid`'s question.

**Why.** §3 has the body explain the legal demand: who made it, under which legislation, and to which people and resources it applies. A capture cannot judge an explanation, so only its absence is read: a response whose content is empty, to anything but `HEAD`, is reported at `warn`. Empty means a count of zero the capture read to the end, or, where it counted nothing, a declared `Content-Length: 0`; a zero the reading stopped at, and a length neither counted nor declared, are not asked.

Scope: a response's header section and the length of its content.

## Violations

- [status_451_blocked_by_missing](../violations/status_451_blocked_by_missing.md) — A 451 does not name the entity blocking access
- [status_451_explanation_missing](../violations/status_451_explanation_missing.md) — A 451 carries no explanation of the legal demand

## Specifications

- [RFC 7725 §3](https://www.rfc-editor.org/rfc/rfc7725.html#section-3): 451 Unavailable For Legal Reasons — the explanation of the legal demand a response SHOULD carry in its body
- [RFC 7725 §4](https://www.rfc-editor.org/rfc/rfc7725.html#section-4): Identifying Blocking Entities — the entity returning a 451 SHOULD name itself in a Link whose rel is blocked-by

## Configuration

```toml
[rules.status_451_blocking_valid]
enabled = true
```

## Examples

### ✅ Good (§3's own example)

```http
HTTP/1.1 451 Unavailable For Legal Reasons
Link: <https://spqr.example.org/legislatione>; rel="blocked-by"
Content-Type: text/html
Content-Length: 120
```

### ❌ Bad (nothing names the entity blocking access, or the demand)

```http
HTTP/1.1 451 Unavailable For Legal Reasons
Content-Length: 0
```
