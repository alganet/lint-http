<!--
SPDX-FileCopyrightText: 2026 Alexandre Gomes Gaigalas <alganet@gmail.com>

SPDX-License-Identifier: ISC
-->

# Critical-CH Hints Opted In and Varied On

## Description

Reads a response's `Critical-CH`, the hints its content depends on, against the same response's `Accept-CH` and `Vary`: the draft defining the field asks each hint it names to be in both.

**Missing from `Accept-CH`**, the hint is one a user agent does not send, so the retry `Critical-CH` exists to cause never happens. **Missing from `Vary`**, the response varies on a request field it does not name, and a cache serves the variant chosen for one client's hint to every other; a `Vary: *` names every field, and a response no cache may store (RFC 9111 §3: an OPTIONS answer, a `no-store`, a 403 stating no lifetime) is not asked, since it mixes no variants. Each is one finding per response, naming every hint it concerns. Over a plain `http` target to a host other than the user agent's own machine, RFC 8942 §3.1 has the opt-in ignored as well, so the `Accept-CH` finding's repair also says to serve the response over https.

**Only hints are read.** A member that is neither `save-data` nor a `sec-ch-` name is no client hints token, so no user agent sends it and neither absence costs anything; its `Accept-CH` copy is `accept_ch_member_ignored`'s. Names are compared without regard to case, and whether `Critical-CH` parses as a List is `structured_headers_valid`'s question.

## Violations

- [critical_ch_accept_ch_missing](../violations/critical_ch_accept_ch_missing.md) — A Critical-CH hint is not in the response's Accept-CH, so it is never sent
- [critical_ch_vary_missing](../violations/critical_ch_vary_missing.md) — A Critical-CH hint is not in the response's Vary, so caches mix its variants

## Specifications

- [draft-davidben-http-client-hint-reliability-03 §3](https://datatracker.ietf.org/doc/html/draft-davidben-http-client-hint-reliability-03#section-3): The Critical-CH Response Header Field: an sf-list of tokens naming the client hints a response's content depends on, each of which SHOULD also be in Accept-CH and Vary
- [RFC 8942 §3.1](https://www.rfc-editor.org/rfc/rfc8942.html#section-3.1): The Accept-CH Response Header Field — its value MUST be an sf-list whose members are Tokens, each a hint the server opts in to receive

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
